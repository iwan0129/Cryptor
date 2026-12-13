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
/// When <c>tagSize</c> is 0 (unauthenticated ciphers such as ChaCha20) records
/// use the format <c>[nonce][ciphertext]</c>. The framing layout is
/// byte-compatible across all algorithms that share it.
/// </remarks>
internal sealed class AeadStreamTransform : ICryptoTransform
{
    /// <summary>Plaintext bytes per framed record.</summary>
    public const int DefaultRecordSize = 65_536;

    private readonly int _nonceSize;
    private readonly int _tagSize;
    private readonly int _recordSize;
    private readonly bool _forEncryption;
    private readonly Action<ReadOnlySpan<byte>, ReadOnlySpan<byte>, Span<byte>, Span<byte>> _frameOperation;
    private readonly IDisposable _cipher;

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
        ArgumentOutOfRangeException.ThrowIfNegative(nonceSize, nameof(nonceSize));
        ArgumentOutOfRangeException.ThrowIfNegative(tagSize, nameof(tagSize));

        _nonceSize = nonceSize;
        _tagSize = tagSize;
        _recordSize = recordSize;
        _forEncryption = forEncryption;
        _frameOperation = frameOperation;
        _cipher = cipher;
    }

    public bool CanTransformMultipleBlocks => true;

    public bool CanReuseTransform => false;

    // CryptoStream sizes its internal buffers from these properties, so the
    // framing overhead ([nonce][tag]) must be visible in the output block size;
    // otherwise expanded records would overflow.
    public int InputBlockSize => _recordSize;

    public int OutputBlockSize => _forEncryption ? _recordSize + _nonceSize + _tagSize : _recordSize;

    public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
    {
        if (inputCount <= 0)
        {
            return 0;
        }

        Append(inputBuffer, inputOffset, inputCount);
        byte[] output = EmitCompleteRecords();
        output.CopyTo(outputBuffer.AsSpan(outputOffset));
        return output.Length;
    }

    public byte[] TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount)
    {
        if (inputCount <= 0)
        {
            return [];
        }

        Append(inputBuffer, inputOffset, inputCount);
        return EmitCompleteRecords();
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

        byte[] output = EmitCompleteRecords();
        int remainder = _pendingLength;
        _pendingLength = 0;

        if (remainder == 0)
        {
            return output;
        }

        // Flush the final partial record. In encrypt mode the remainder is
        // raw plaintext; in decrypt mode it is a trailing partial framed
        // record ([nonce][tag][partial plaintext]).
        int framedLength = _forEncryption
            ? remainder + _nonceSize + _tagSize
            : remainder - _nonceSize - _tagSize;

        if (framedLength < 0)
        {
            throw new CryptographicException("Truncated or corrupted authenticated record stream.");
        }

        byte[] framed = new byte[framedLength];
        ProcessRecord(_pending.AsSpan(0, remainder), framed.AsSpan(0, framedLength));

        if (output.Length == 0)
        {
            return framed;
        }

        byte[] combined = new byte[output.Length + framed.Length];
        output.CopyTo(combined, 0);
        framed.CopyTo(combined, output.Length);
        return combined;
    }

    public void Dispose()
    {
        _cipher.Dispose();
        CryptographicOperations.ZeroMemory(_pending);
        _pending = [];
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

    private byte[] EmitCompleteRecords()
    {
        int recordInputSize = _forEncryption ? _recordSize : _recordSize + _nonceSize + _tagSize;
        int recordOutputSize = _forEncryption ? _recordSize + _nonceSize + _tagSize : _recordSize;

        int complete = _pendingLength / recordInputSize;
        if (complete == 0)
        {
            return [];
        }

        byte[] output = new byte[complete * recordOutputSize];

        for (int i = 0; i < complete; i++)
        {
            ProcessRecord(
                _pending.AsSpan(i * recordInputSize, recordInputSize),
                output.AsSpan(i * recordOutputSize, recordOutputSize));
        }

        // Compact the unconsumed tail to the front of the pending buffer.
        int remainder = _pendingLength - complete * recordInputSize;
        Array.Copy(_pending, complete * recordInputSize, _pending, 0, remainder);
        _pendingLength = remainder;

        return output;
    }

    private void ProcessRecord(Span<byte> source, Span<byte> destination)
    {
        if (_forEncryption)
        {
            Span<byte> nonce = destination[.._nonceSize];
            Span<byte> tag = destination[_nonceSize..(_nonceSize + _tagSize)];

            RandomNumberGenerator.Fill(nonce);
            _frameOperation(nonce, source, destination[(_nonceSize + _tagSize)..], tag);
        }
        else
        {
            Span<byte> tag = source[_nonceSize..(_nonceSize + _tagSize)];
            _frameOperation(source[.._nonceSize], source[(_nonceSize + _tagSize)..], destination, tag);
        }
    }
}