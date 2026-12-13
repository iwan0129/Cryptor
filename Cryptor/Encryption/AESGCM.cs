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
/// Encrypted data uses the format <c>[salt][nonce][tag][ciphertext]</c>, where:
/// <list type="bullet">
/// <item><b>salt</b>: Random 16-byte PBKDF2 salt, required for key derivation.</item>
/// <item><b>nonce</b>: Randomly generated per operation, required for decryption.</item>
/// <item><b>tag</b>: Authentication tag for integrity verification.</item>
/// <item><b>ciphertext</b>: The encrypted payload.</item>
/// </list>
/// </para>
/// <para>
/// <b>Key Management:</b><br/>
/// The supplied password is expanded to 256-bit key material using PBKDF2-SHA256
/// (see <see cref="PasswordDerivation"/>) with a random per-operation salt stored
/// in front of the payload. Changing the key via <see cref="ChangeKey(string)"/>
/// replaces the stored password.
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
    private const int SaltSize = PasswordDerivation.SaltSize;

    private string key = string.Empty;

    private bool disposed;

    public AESGCM(string key)
    {
        ChangeKey(key);
    }

    /// <summary>
    /// Encrypts the specified data buffer using AES-GCM authenticated encryption and writes the result
    /// directly into the provided destination buffer in the format <c>[salt][nonce][tag][ciphertext]</c>.
    /// </summary>
    /// <param name="source">The plaintext data.</param>
    /// <param name="destination">
    /// The destination buffer; must hold at least <c>source.Length + SaltSize + NonceSize + TagSize</c> bytes.
    /// </param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    /// <remarks>
    /// A fresh random salt and nonce are generated for every call, so identical plaintexts
    /// produce different ciphertexts.
    /// </remarks>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int Apply(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        int encryptedSize = source.Length + SaltSize + NonceSize + TagSize;

        ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, encryptedSize, nameof(destination));

        Span<byte> salt = destination[..SaltSize];
        Span<byte> nonce = destination[SaltSize..(SaltSize + NonceSize)];
        Span<byte> tag = destination[(SaltSize + NonceSize)..(SaltSize + NonceSize + TagSize)];
        Span<byte> ciphertext = destination[(SaltSize + NonceSize + TagSize)..encryptedSize];

        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);

        byte[] keyBytes = PasswordDerivation.DeriveKey(key, salt);

        using var aesGcm = new AesGcm(keyBytes, TagSize);

        aesGcm.Encrypt(nonce, source, ciphertext, tag);

        return encryptedSize;
    }

    /// <summary>
    /// Decrypts the specified encrypted data buffer using AES-GCM authenticated decryption.
    /// </summary>
    /// <param name="source">The encrypted data in the format <c>[salt][nonce][tag][ciphertext]</c>.</param>
    /// <param name="destination">The output buffer; must fit the decrypted plaintext.</param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    /// <exception cref="CryptographicException">Thrown if authentication fails or the input is malformed.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int Remove(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(source.Length, SaltSize + NonceSize + TagSize, nameof(source));

        int plaintextLength = source.Length - SaltSize - NonceSize - TagSize;

        ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, plaintextLength, nameof(destination));

        ReadOnlySpan<byte> salt = source[..SaltSize];
        ReadOnlySpan<byte> nonce = source[SaltSize..(SaltSize + NonceSize)];
        ReadOnlySpan<byte> tag = source[(SaltSize + NonceSize)..(SaltSize + NonceSize + TagSize)];
        ReadOnlySpan<byte> ciphertext = source[(SaltSize + NonceSize + TagSize)..];

        byte[] keyBytes = PasswordDerivation.DeriveKey(key, salt);

        using var aesGcm = new AesGcm(keyBytes, TagSize);

        aesGcm.Decrypt(nonce, ciphertext, tag, destination[..plaintextLength]);

        return plaintextLength;
    }

    /// <summary>
    /// Changes the encryption password used by this provider.
    /// </summary>
    /// <remarks>
    /// The password is not expanded until used; each operation derives 256-bit key
    /// material with PBKDF2-SHA256 (see <see cref="PasswordDerivation"/>) and a fresh
    /// random salt stored in front of the payload.
    /// </remarks>
    public void ChangeKey(string key)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);

        this.key = key;
    }

    public string GetKey() => key;

    public new EncryptionType GetType() => EncryptionType.AESGCM;

    public ICryptoTransform CreateTransform(bool forEncryption) =>
        new SaltedStreamTransform(
            key,
            forEncryption,
            static (derivedKey, encrypting) =>
            {
                AesGcm aesGcm = new(derivedKey, AESGCM.TagSize);

                ICryptoTransform inner = new AeadStreamTransform(
                    AESGCM.NonceSize,
                    AESGCM.TagSize,
                    encrypting,
                    encrypting
                        ? (nonce, plaintext, ciphertext, tag) => aesGcm.Encrypt(nonce, plaintext, ciphertext, tag)
                        : (nonce, ciphertext, plaintext, tag) => aesGcm.Decrypt(nonce, ciphertext, tag, plaintext),
                    aesGcm);

                return (inner, aesGcm);
            });

    public void Dispose()
    {
        if (!disposed)
        {
            disposed = true;
            key = string.Empty;
        }
    }

    public override string ToString() => $"Encryption:{(int)GetType()},EncryptionKey:{key}";
}

/// <summary>
/// Password-based key derivation for the new cipher suite (AES-GCM, AES-CCM,
/// ChaCha20-Poly1305 and ChaCha20). HKDF is a fast key-expansion function and is
/// unsuitable for low-entropy passwords, so these ciphers use PBKDF2 (RFC 2898)
/// with HMAC-SHA256 and a fixed iteration count instead. Each encryption operation
/// generates a fresh random <see cref="SaltSize"/>-byte salt that is stored in
/// front of the payload and passed back in on decryption.
/// </summary>
internal static class PasswordDerivation
{
    /// <summary>Size of the random salt in bytes.</summary>
    public const int SaltSize = 16;

    /// <summary>Fixed PBKDF2 iteration count used for every derivation (>= 100,000).</summary>
    public const int Iterations = 100_000;

    /// <summary>Size of the derived key in bytes (256-bit key material).</summary>
    public const int KeySize = 32;

    public static byte[] DeriveKey(string password, ReadOnlySpan<byte> salt) =>
        Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            salt,
            Iterations,
            HashAlgorithmName.SHA256,
            KeySize);
}

/// <summary>
/// A salt-prefixing wrapper around a continuous-stream transform: on encryption it
/// writes a random PBKDF2 salt in front of the inner stream, and on decryption it
/// consumes that salt, derives the key material, and builds the inner transform
/// lazily (the inner transform depends on the salt, which is unknown before the
/// first bytes of the stream are read).
/// </summary>
internal sealed class SaltedStreamTransform : ICryptoTransform
{
    private readonly string _password;
    private readonly bool _forEncryption;
    private readonly Func<byte[], bool, (ICryptoTransform Inner, IDisposable Cipher)> _innerFactory;
    private readonly byte[]? _salt; // encryption only

    private ICryptoTransform? _inner;
    private bool _headerWritten; // encryption only
    private bool _saltRead;      // decryption only
    private bool _finalized;
    private readonly byte[] _saltBuffer = new byte[PasswordDerivation.SaltSize]; // decryption scratch
    private int _saltCollected;  // decryption only

    public SaltedStreamTransform(
        string password,
        bool forEncryption,
        Func<byte[], bool, (ICryptoTransform Inner, IDisposable Cipher)> innerFactory)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        ArgumentNullException.ThrowIfNull(innerFactory);

        _password = password;
        _forEncryption = forEncryption;
        _innerFactory = innerFactory;

        if (forEncryption)
        {
            _salt = RandomNumberGenerator.GetBytes(PasswordDerivation.SaltSize);
            _inner = innerFactory(PasswordDerivation.DeriveKey(password, _salt), true).Inner;
        }
    }

    public bool CanTransformMultipleBlocks => true;

    public bool CanReuseTransform => false;

    // These values are only hints for CryptoStream buffer sizing; both the wrapper
    // and the inner transform tolerate arbitrary chunk sizes.
    public int InputBlockSize => 65_536;

    public int OutputBlockSize => 65_536 + PasswordDerivation.SaltSize + 64;

    public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
    {
        if (_forEncryption)
        {
            if (_headerWritten)
            {
                return _inner!.TransformBlock(inputBuffer, inputOffset, inputCount, outputBuffer, outputOffset);
            }

            // First block: emit the salt, then forward the input to the inner
            // transform. The inner transform's record framing may produce more
            // output bytes than the input, so transform into a temporary buffer
            // with headroom first.
            if (inputCount <= 0)
            {
                byte[] saltHeader = _salt!;
                saltHeader.AsSpan().CopyTo(outputBuffer.AsSpan(outputOffset, saltHeader.Length));
                _headerWritten = true;
                return saltHeader.Length;
            }

            byte[] salt = _salt!;
            ICryptoTransform inner = _inner!;
            byte[] temp = new byte[salt.Length + inputCount + inner.OutputBlockSize];
            int written = inner.TransformBlock(inputBuffer, inputOffset, inputCount, temp, salt.Length);
            salt.AsSpan().CopyTo(outputBuffer.AsSpan(outputOffset, salt.Length));
            temp.AsSpan(salt.Length, written).CopyTo(outputBuffer.AsSpan(outputOffset + salt.Length, written));
            _headerWritten = true;
            return salt.Length + written;
        }

        // Decryption: consume the salt prefix byte-by-byte, derive the key
        // material and build the inner transform lazily.
        int position = inputOffset;
        int remaining = inputCount;
        if (!_saltRead)
        {
            while (_saltCollected < PasswordDerivation.SaltSize)
            {
                if (remaining == 0)
                {
                    return 0;
                }

                _saltBuffer[_saltCollected++] = inputBuffer[position];
                position++;
                remaining--;
            }

            _saltRead = true;
            byte[] keyBytes = PasswordDerivation.DeriveKey(_password, _saltBuffer);
            _inner = _innerFactory(keyBytes, false).Inner;
        }

        return remaining > 0
            ? _inner!.TransformBlock(inputBuffer, position, remaining, outputBuffer, outputOffset)
            : 0;
    }

    public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
    {
        if (_finalized)
        {
            return [];
        }

        _finalized = true;

        if (_forEncryption)
        {
            // Always invoke the inner transform, even for zero-length input: the
            // inner record-framing transform must emit its final end-of-stream
            // record so that empty payloads remain distinguishable from truncated
            // ones. Passing a null/zero input through is safe.
            byte[] innerOutput = _inner!.TransformFinalBlock(inputBuffer, inputOffset, Math.Max(inputCount, 0));
            if (_headerWritten)
            {
                return innerOutput;
            }

            byte[] output = new byte[_salt!.Length + innerOutput.Length];
            _salt.CopyTo(output, 0);
            innerOutput.CopyTo(output, _salt.Length);
            return output;
        }

        // Decryption: finish consuming the salt prefix from the final input if
        // the inner transform has not been built yet.
        int position = inputOffset;
        int remaining = Math.Max(inputCount, 0);
        if (!_saltRead)
        {
            while (_saltCollected < PasswordDerivation.SaltSize)
            {
                if (remaining == 0)
                {
                    throw new CryptographicException("Truncated or corrupted stream: missing salt prefix.");
                }

                _saltBuffer[_saltCollected++] = inputBuffer[position];
                position++;
                remaining--;
            }

            _saltRead = true;
            byte[] keyBytes = PasswordDerivation.DeriveKey(_password, _saltBuffer);
            _inner = _innerFactory(keyBytes, false).Inner;
        }

        return _inner!.TransformFinalBlock(inputBuffer, position, remaining);
    }

    public void Dispose()
    {
        // The inner transform disposes the underlying cipher.
        _inner?.Dispose();
        CryptographicOperations.ZeroMemory(_saltBuffer);
    }
}
