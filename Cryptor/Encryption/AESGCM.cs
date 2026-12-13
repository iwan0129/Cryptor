using Cryptor.Interfaces;
using System.Buffers;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace Cryptor.Encryption;

/// <summary>
/// Provides an implementation of the <see cref="IEncryption"/> interface using the Advanced Encryption Standard in Galois/Counter Mode (AES-GCM).
/// <para>
/// <b>Overview:</b><br/>
/// AES-GCM is a symmetric authenticated encryption algorithm that ensures both confidentiality and integrity of data.
/// This is the modern AES algorithm used across the iwan0129 projects (see the Network project) and replaces the
/// legacy AES-CBC scheme for new files.
/// </para>
/// <para>
/// <b>Buffer Format:</b><br/>
/// Encrypted data uses the format <c>[nonce][tag][ciphertext]</c>, where:
/// <list type="bullet">
/// <item><b>nonce</b>: Randomly generated per operation, required for decryption.</item>
/// <item><b>tag</b>: Authentication tag for integrity verification.</item>
/// <item><b>ciphertext</b>: The encrypted payload.</item>
/// </list>
/// </para>
/// <para>
/// <b>Key Management:</b><br/>
/// The supplied high-entropy key is expanded to 256-bit key material using HKDF-SHA256.
/// Changing the key via <see cref="ChangeKey(string)"/> clears the previous key material before replacing it.
/// </para>
/// <para>
/// <b>Exceptions:</b>
/// <list type="bullet">
/// <item><see cref="ArgumentException"/>: Thrown for invalid or empty keys.</item>
/// <item><see cref="CryptographicException"/>: Thrown if authentication fails during decryption.</item>
/// <item><see cref="ObjectDisposedException"/>: Thrown if methods are called after disposal.</item>
/// </list>
/// </para>
/// </summary>
internal sealed class AESGCM : IEncryption
{
    private const int NonceSize = 12;   // AesGcm.NonceByteSizes.MaxSize
    private const int TagSize = 16;     // AesGcm.TagByteSizes.MaxSize
    private const int KeySize = 32;     // 256-bit key material

    private byte[] keyBytes = [];

    private string key = string.Empty;

    private bool disposed;

    public AESGCM(string key)
    {
        ChangeKey(key);
    }

    /// <summary>
    /// Encrypts the specified data buffer using AES-GCM authenticated encryption and writes the result
    /// directly into the provided destination buffer in the format <c>[nonce][tag][ciphertext]</c>.
    /// </summary>
    /// <param name="source">The plaintext data.</param>
    /// <param name="destination">
    /// The destination buffer; must hold at least <c>source.Length + NonceSize + TagSize</c> bytes.
    /// </param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    /// <remarks>
    /// A fresh random nonce is generated for every call, so identical plaintexts produce different ciphertexts.
    /// </remarks>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int Apply(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        int encryptedSize = source.Length + NonceSize + TagSize;

        ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, encryptedSize, nameof(destination));

        Span<byte> nonce = destination[..NonceSize];
        Span<byte> tag = destination[NonceSize..(NonceSize + TagSize)];
        Span<byte> ciphertext = destination[(NonceSize + TagSize)..encryptedSize];

        RandomNumberGenerator.Fill(nonce);

        using var aesGcm = new AesGcm(keyBytes, TagSize);

        aesGcm.Encrypt(nonce, source, ciphertext, tag);

        return encryptedSize;
    }

    /// <summary>
    /// Decrypts the specified encrypted data buffer using AES-GCM authenticated decryption.
    /// </summary>
    /// <param name="source">The encrypted data in the format <c>[nonce][tag][ciphertext]</c>.</param>
    /// <param name="destination">The output buffer; must fit the decrypted plaintext.</param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    /// <exception cref="CryptographicException">Thrown if authentication fails or the input is malformed.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int Remove(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(source.Length, NonceSize + TagSize, nameof(source));

        int plaintextLength = source.Length - NonceSize - TagSize;

        ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, plaintextLength, nameof(destination));

        ReadOnlySpan<byte> nonce = source[..NonceSize];
        ReadOnlySpan<byte> tag = source[NonceSize..(NonceSize + TagSize)];
        ReadOnlySpan<byte> ciphertext = source[(NonceSize + TagSize)..];

        using var aesGcm = new AesGcm(keyBytes, TagSize);

        aesGcm.Decrypt(nonce, ciphertext, tag, destination[..plaintextLength]);

        return plaintextLength;
    }

    /// <summary>
    /// Changes the encryption key used by this provider, clearing the previous key material first.
    /// </summary>
    /// <remarks>
    /// The supplied high-entropy key is expanded to 256-bit AES key material using HKDF-SHA256.
    /// </remarks>
    public void ChangeKey(string key)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);

        CryptographicOperations.ZeroMemory(keyBytes);
        keyBytes = [];

        this.key = key;
        keyBytes = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            Encoding.UTF8.GetBytes(key),
            KeySize);
    }

    public string GetKey() => key;

    public new EncryptionType GetType() => EncryptionType.AESGCM;

    public ICryptoTransform? CreateTransform(bool forEncryption) =>
        new GcmStreamTransform(keyBytes, forEncryption);

    public void Dispose()
    {
        if (!disposed)
        {
            disposed = true;
            CryptographicOperations.ZeroMemory(keyBytes);
            keyBytes = [];
            key = string.Empty;
        }
    }

    public override string ToString() => $"Encryption:{(int)GetType()},EncryptionKey:{key}";

    /// <summary>
    /// A streaming AES-GCM transform that frames the byte stream into fixed-size
    /// authenticated records (<c>[nonce][tag][ciphertext]</c>), so a
    /// <see cref="CryptoStream"/> can process arbitrary read/write sizes while
    /// keeping the record boundaries intact.
    /// </summary>
    private sealed class GcmStreamTransform : ICryptoTransform
    {
        private const int RecordSize = 65_536;   // plaintext bytes per authenticated record

        private readonly AesGcm _aesGcm;
        private readonly bool _forEncryption;

        private byte[] _pending = [];
        private int _pendingLength;
        private bool _finalized;

        public GcmStreamTransform(byte[] key, bool forEncryption)
        {
            _aesGcm = new AesGcm(key, TagSize);
            _forEncryption = forEncryption;
        }

        public bool CanTransformMultipleBlocks => true;

        public bool CanReuseTransform => false;

        // CryptoStream sizes its internal buffers from these properties, so the
        // framing overhead ([nonce][tag] = 28 bytes per record) must be visible
        // in the output block size; otherwise expanded records would overflow.
        public int InputBlockSize => RecordSize;

        public int OutputBlockSize => _forEncryption ? RecordSize + NonceSize + TagSize : RecordSize;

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
                ? remainder + NonceSize + TagSize
                : remainder - NonceSize - TagSize;

            if (framedLength < 0)
            {
                throw new CryptographicException("Truncated or corrupted AES-GCM stream.");
            }

            byte[] framed = new byte[framedLength];

            if (_forEncryption)
            {
                Frame(_pending.AsSpan(0, remainder), framed);
            }
            else
            {
                Unframe(_pending.AsSpan(0, remainder), framed);
            }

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
            _aesGcm.Dispose();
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
            int recordInputSize = _forEncryption ? RecordSize : RecordSize + NonceSize + TagSize;
            int recordOutputSize = _forEncryption ? RecordSize + NonceSize + TagSize : RecordSize;

            int complete = _pendingLength / recordInputSize;
            if (complete == 0)
            {
                return [];
            }

            byte[] output = new byte[complete * recordOutputSize];

            for (int i = 0; i < complete; i++)
            {
                ReadOnlySpan<byte> record = _pending.AsSpan(i * recordInputSize, recordInputSize);
                Span<byte> transformed = output.AsSpan(i * recordOutputSize, recordOutputSize);

                if (_forEncryption)
                {
                    Frame(record, transformed);
                }
                else
                {
                    Unframe(record, transformed);
                }
            }

            // Compact the unconsumed tail to the front of the pending buffer.
            int remainder = _pendingLength - complete * recordInputSize;
            Array.Copy(_pending, complete * recordInputSize, _pending, 0, remainder);
            _pendingLength = remainder;

            return output;
        }

        private void Frame(ReadOnlySpan<byte> plaintext, Span<byte> framed)
        {
            Span<byte> nonce = framed[..NonceSize];
            Span<byte> tag = framed[NonceSize..(NonceSize + TagSize)];
            Span<byte> ciphertext = framed[(NonceSize + TagSize)..];

            RandomNumberGenerator.Fill(nonce);
            _aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
        }

        private void Unframe(ReadOnlySpan<byte> record, Span<byte> plaintext)
        {
            ReadOnlySpan<byte> nonce = record[..NonceSize];
            ReadOnlySpan<byte> tag = record[NonceSize..(NonceSize + TagSize)];
            ReadOnlySpan<byte> ciphertext = record[(NonceSize + TagSize)..];

            _aesGcm.Decrypt(nonce, ciphertext, tag, plaintext);
        }
    }
}