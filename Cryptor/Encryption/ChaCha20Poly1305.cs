using Cryptor.Interfaces;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace Cryptor.Encryption;

/// <summary>
/// Provides an implementation of the <see cref="IEncryption"/> interface using ChaCha20-Poly1305
/// authenticated encryption (RFC 8439).
/// <para>
/// <b>Overview:</b><br/>
/// ChaCha20-Poly1305 is a stream cipher with built-in authentication. It delivers confidentiality
/// and integrity like <see cref="AESGCM"/>, with software-friendly performance that does not rely
/// on AES hardware acceleration — a strong high-performance alternative on CPUs without AES-NI.
/// </para>
/// <para>
/// <b>Buffer Format:</b><br/>
/// Encrypted data uses the format <c>[nonce][tag][ciphertext]</c>, where:
/// <list type="bullet">
/// <item><b>nonce</b>: Randomly generated per operation (12 bytes), required for decryption.</item>
/// <item><b>tag</b>: Poly1305 authentication tag for integrity verification (16 bytes).</item>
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
internal sealed class ChaCha20Poly1305 : IEncryption
{
    private const int NonceSize = 12;   // RFC 8439 fixed nonce size
    private const int TagSize = 16;     // RFC 8439 fixed Poly1305 tag size
    private const int KeySize = 32;     // 256-bit key material

    private byte[] keyBytes = [];

    private string key = string.Empty;

    private bool disposed;

    public ChaCha20Poly1305(string key)
    {
        ChangeKey(key);
    }

    /// <summary>
    /// Encrypts the specified data buffer using ChaCha20-Poly1305 authenticated encryption and writes
    /// the result directly into the provided destination buffer in the format <c>[nonce][tag][ciphertext]</c>.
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

        using var chacha20Poly1305 = new System.Security.Cryptography.ChaCha20Poly1305(keyBytes);

        chacha20Poly1305.Encrypt(nonce, source, ciphertext, tag);

        return encryptedSize;
    }

    /// <summary>
    /// Decrypts the specified encrypted data buffer using ChaCha20-Poly1305 authenticated decryption.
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

        using var chacha20Poly1305 = new System.Security.Cryptography.ChaCha20Poly1305(keyBytes);

        chacha20Poly1305.Decrypt(nonce, ciphertext, tag, destination[..plaintextLength]);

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

    public new EncryptionType GetType() => EncryptionType.ChaCha20Poly1305;

    public ICryptoTransform CreateTransform(bool forEncryption)
    {
        System.Security.Cryptography.ChaCha20Poly1305 chacha20Poly1305 = new(keyBytes);

        return new AeadStreamTransform(
            NonceSize,
            TagSize,
            forEncryption,
            forEncryption
                ? (nonce, plaintext, ciphertext, tag) => chacha20Poly1305.Encrypt(nonce, plaintext, ciphertext, tag)
                : (nonce, ciphertext, plaintext, tag) => chacha20Poly1305.Decrypt(nonce, ciphertext, tag, plaintext),
            chacha20Poly1305);
    }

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
}