using System.Security.Cryptography;
using Cryptor.Encryption;

namespace Cryptor.Interfaces;

/// <summary>
/// Common encryption contract. All transforms operate on spans over pooled or
/// caller-owned buffers, so no per-call heap allocations are required by the
/// implementations beyond what the algorithm itself needs.
/// </summary>
internal interface IEncryption : IDisposable
{
    /// <summary>
    /// Encrypts <paramref name="source"/> into <paramref name="destination"/>.
    /// </summary>
    /// <param name="source">The plaintext bytes.</param>
    /// <param name="destination">
    /// The output buffer. Symmetric block ciphers may pad the output, so callers must
    /// provide at least <c>source.Length + block size</c> bytes of capacity.
    /// </param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    int Apply(ReadOnlySpan<byte> source, Span<byte> destination);

    /// <summary>
    /// Decrypts <paramref name="source"/> into <paramref name="destination"/>.
    /// </summary>
    /// <param name="source">The ciphertext bytes.</param>
    /// <param name="destination">The output buffer; must fit the decrypted result.</param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    int Remove(ReadOnlySpan<byte> source, Span<byte> destination);

    string GetKey();

    void ChangeKey(string key);

    EncryptionType GetType();

    /// <summary>
    /// Creates a stateful, continuous-stream transform for the underlying block
    /// cipher so large files can be processed as one uninterrupted stream
    /// (matching the legacy <c>CryptoStream</c> layout). Returns <c>null</c>
    /// for algorithms that are stateless per call (XOR, SHA-256, AES-GCM framing).
    /// </summary>
    ICryptoTransform? CreateTransform(bool forEncryption);
}