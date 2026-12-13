using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Cryptor.Encryption;

/// <summary>
/// A stateful, continuous-stream transform that frames the byte stream into
/// fixed-size records (<c>[nonce][tag][ciphertext]</c>), so a
/// <see cref="CryptoStream"/> can process arbitrary read/write sizes while
/// keeping the record boundaries intact. Shared by the authenticated ciphers
/// (AES-GCM, AES-CCM, ChaCha20-Poly1305).
/// </summary>
/// <remarks>
/// Every record nonce carries a random per-stream identifier followed by a
/// sequential record index whose high bit marks the stream's final record.
/// Both are authenticated by the AEAD tag, so reordering, duplicating, or
/// splicing records between streams encrypted with the same key, and any
/// truncation of the stream (including down to zero records), are detected
/// and rejected before any output is committed.
/// When <c>tagSize</c> is 0 (unauthenticated ciphers such as ChaCha20) records
/// use the format <c>[nonce][ciphertext]</c>. The framing layout is
/// byte-compatible across all algorithms that share it.
/// </remarks>
internal sealed class AeadStreamTransform : ICryptoTransform
{
    /// <summary>Plaintext bytes per framed record.</summary>
    public const int DefaultRecordSize = 65_536;

    /// <summary>Bytes of the record index field inside the nonce. The high
    /// bit of the index marks the final record of the stream.</summary>
    private const int IndexSize = 4;

    private const uint EndBit = 0x8000_0000u;

    private readonly int _nonceSize;
    private readonly int _tagSize;
    private readonly int _recordSize;
    private readonly int _streamIdSize;
    private readonly bool _forEncryption;
    private readonly Action<ReadOnlySpan<byte>, ReadOnlySpan<byte>, Span<byte>, Span<byte>> _frameOperation;
    private readonly IDisposable _cipher;

    private byte[] _streamId; // encryption: generated once; decryption: taken from the first record
    private int _recordCount; // index expected for the next record
    private bool _sawEnd;     // decryption: the final record has been processed
    private byte[] _pending = [];
    private int _pendingLength;
    private bool _finalized;

    public AeadStreamTransform(
        int nonceSize,
        int tagSize,
        bool forEncryption,
        Action<ReadOnlySpan<byte>, ReadOnlySpan<byte>, Span<byte>, Span<byte>> frameOperation,
        IDisposable cipher,
        int recordSize = DefaultRecordSize)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(recordSize, nameof(recordSize));
        // The nonce must fit the random stream identifier plus the record index.
        ArgumentOutOfRangeException.ThrowIfLessThan(nonceSize, IndexSize + 4, nameof(nonceSize));
        ArgumentOutOfRangeException.ThrowIfNegative(tagSize, nameof(tagSize));

        _nonceSize = nonceSize;
        _tagSize = tagSize;
        _recordSize = recordSize;
        _streamIdSize = nonceSize - IndexSize;
        _forEncryption = forEncryption;
        _frameOperation = frameOperation;
        _cipher = cipher;

        if (forEncryption)
        {
            _streamId = new byte[_streamIdSize];
            RandomNumberGenerator.Fill(_streamId);
        }
        else
        {
            _streamId = [];
        }
    }

    public bool CanTransformMultipleBlocks => true;

    public bool CanReuseTransform => false;

    // CryptoStream sizes its internal buffers from these properties. An encrypt
    // input block is recordSize plaintext bytes yielding one framed record, and
    // a decrypt input block is one full framed record ([nonce][tag][recordSize
    // bytes]) yielding one recordSize output block, so framed output can never
    // overflow the buffers CryptoStream allocates.
    public int InputBlockSize => _forEncryption ? _recordSize : _recordSize + _nonceSize + _tagSize;

    public int OutputBlockSize => _forEncryption ? _recordSize + _nonceSize + _tagSize : _recordSize;

    public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
    {
        if (inputCount <= 0)
        {
            return 0;
        }

        Append(inputBuffer, inputOffset, inputCount);

        // Emit record framing directly into the caller-provided buffer; the
        // streaming path does not allocate a per-record intermediate array.
        return EmitCompleteRecords(outputBuffer.AsSpan(outputOffset));
    }

    public byte[] TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount)
    {
        if (inputCount <= 0)
        {
            return [];
        }

        Append(inputBuffer, inputOffset, inputCount);
        byte[] output = new byte[(_pendingLength / RecordInputSize) * RecordOutputSize];
        EmitCompleteRecords(output);
        return output;
    }

    public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
    {
        if (_finalized)
        {
            return [];
        }

        _finalized = true;

        if (inputCount > 0)
        {
            Append(inputBuffer, inputOffset, inputCount);
        }

        if (_forEncryption)
        {
            // Flush complete records, then always emit the final record so every
            // stream carries an authenticated end marker. An empty file produces
            // a final record with an empty payload, so even zero-record streams
            // are distinguishable from truncated ones.
            int complete = _pendingLength / RecordInputSize;
            int remainder = _pendingLength - complete * RecordInputSize;
            int finalFramedLength = remainder + _nonceSize + _tagSize;

            byte[] finalOutput = new byte[complete * RecordOutputSize + finalFramedLength];
            int finalWritten = EmitCompleteRecords(finalOutput);
            EncryptRecord(_pending.AsSpan(0, remainder), finalOutput.AsSpan(finalWritten, finalFramedLength), isEnd: true);
            return finalOutput;
        }

        // Decryption: CryptoStream calls this at end of stream, so the tail of
        // the pending buffer must be the stream's final record (or the stream
        // is truncated, reordered, or has trailing garbage).
        int completeRecords = _pendingLength / RecordInputSize;
        int tail = _pendingLength - completeRecords * RecordInputSize;

        // One record of slack covers the final record's payload.
        byte[] output = new byte[completeRecords * _recordSize + _recordSize];
        int written = EmitCompleteRecords(output);

        if (_sawEnd)
        {
            if (tail != 0)
            {
                throw new CryptographicException("Trailing data after the end-of-stream record.");
            }
        }
        else if (tail == 0)
        {
            throw new CryptographicException("Truncated stream: missing end-of-stream record.");
        }
        else
        {
            int headerSize = _nonceSize + _tagSize;
            if (tail < headerSize)
            {
                throw new CryptographicException("Truncated stream: incomplete end-of-stream record.");
            }

            int payloadLength = tail - headerSize;
            ProcessDecryptedRecord(_pending.AsSpan(0, tail), output.AsSpan(written, payloadLength));

            if (!_sawEnd)
            {
                throw new CryptographicException("Truncated stream: missing end-of-stream record.");
            }

            written += payloadLength;
        }

        return output.AsSpan(0, written).ToArray();
    }

    public void Dispose()
    {
        _cipher.Dispose();
        CryptographicOperations.ZeroMemory(_pending);
        _pending = [];
        CryptographicOperations.ZeroMemory(_streamId);
        _streamId = [];
    }

    private void Append(byte[] input, int offset, int count)
    {
        if (_pendingLength + count > _pending.Length)
        {
            Array.Resize(ref _pending, Math.Max(_pending.Length * 2, _pendingLength + count));
        }

        Array.Copy(input, offset, _pending, _pendingLength, count);
        _pendingLength += count;
    }

    private int RecordInputSize => _forEncryption ? _recordSize : _recordSize + _nonceSize + _tagSize;

    private int RecordOutputSize => _forEncryption ? _recordSize + _nonceSize + _tagSize : _recordSize;

    /// <summary>
    /// Frames complete pending records into <paramref name="destination"/> and
    /// returns the number of bytes written. Callers must guarantee that
    /// <paramref name="destination"/> is large enough for every complete
    /// record (CryptoStream sizes its buffers from the block-size properties).
    /// </summary>
    private int EmitCompleteRecords(Span<byte> destination)
    {
        int recordInputSize = RecordInputSize;
        int complete = _pendingLength / recordInputSize;
        if (complete == 0)
        {
            return 0;
        }

        int recordOutputSize = RecordOutputSize;
        Span<byte> pending = _pending.AsSpan(0, _pendingLength);
        Span<byte> dest = destination[..(complete * recordOutputSize)];

        for (int i = 0; i < complete; i++)
        {
            Span<byte> source = pending.Slice(i * recordInputSize, recordInputSize);
            Span<byte> target = dest.Slice(i * recordOutputSize, recordOutputSize);

            if (_forEncryption)
            {
                EncryptRecord(source, target, isEnd: false);
            }
            else
            {
                ProcessDecryptedRecord(source, target);
            }
        }

        // Compact the unconsumed tail (which starts right after the last
        // complete record, not after the remainder length) to the front.
        int consumed = complete * recordInputSize;
        int remainder = _pendingLength - consumed;
        pending[consumed..].CopyTo(_pending);
        _pendingLength = remainder;

        return complete * recordOutputSize;
    }

    private void EncryptRecord(ReadOnlySpan<byte> plaintext, Span<byte> framed, bool isEnd)
    {
        Span<byte> nonce = framed[.._nonceSize];
        _streamId.AsSpan().CopyTo(nonce);
        BinaryPrimitives.WriteUInt32BigEndian(
            nonce[_streamIdSize..],
            (uint)_recordCount | (isEnd ? EndBit : 0u));
        _recordCount++;

        Span<byte> tag = framed[_nonceSize..(_nonceSize + _tagSize)];
        _frameOperation(nonce, plaintext, framed[(_nonceSize + _tagSize)..], tag);
    }

    private void ProcessDecryptedRecord(Span<byte> framed, Span<byte> plaintext)
    {
        ReadOnlySpan<byte> nonce = framed[.._nonceSize];

        if (_streamId.Length == 0)
        {
            // First record of the stream: adopt its identifier for all records that follow.
            _streamId = nonce[.._streamIdSize].ToArray();
        }
        else if (!nonce[.._streamIdSize].SequenceEqual(_streamId))
        {
            throw new CryptographicException("Record does not belong to this stream.");
        }

        if (_sawEnd)
        {
            throw new CryptographicException("Data follows the end-of-stream record.");
        }

        uint indexAndEnd = BinaryPrimitives.ReadUInt32BigEndian(nonce[_streamIdSize..]);
        uint index = indexAndEnd & ~EndBit;
        if (index != (uint)_recordCount)
        {
            throw new CryptographicException("Corrupted or reordered record stream.");
        }

        _sawEnd = indexAndEnd >= EndBit;
        _recordCount++;

        Span<byte> tag = framed[_nonceSize..(_nonceSize + _tagSize)];
        _frameOperation(nonce, framed[(_nonceSize + _tagSize)..], plaintext, tag);
    }
}