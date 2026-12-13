#pragma warning disable SYSLIB0060 // Rfc2898DeriveBytes ctor kept for byte compatibility with legacy files.
using System.Security.Cryptography;
using Cryptor.Interfaces;
using Cryptor.Utilities;

namespace Cryptor.Encryption;

/// <summary>
/// XOR obfuscation with a PBKDF2-derived key stream, accelerated with SIMD instructions.
/// </summary>
/// <remarks>
/// The key derivation sequence must stay byte-compatible with legacy data:
/// GetBytes(key.Length), then GetBytes(key.Length) is used as the key stream.
/// </remarks>
internal sealed class XOR : IEncryption
{
    internal const string KeyTooShortMessage = "The Encryption Key Cannot Be Less Than 8 Chars";

    private static readonly byte[] Salt = { 1, 2, 3, 4, 5, 6, 7, 8 };

    private byte[] keyBytes = [];

    private string key = null!;

    private bool disposed;

    public XOR(string key)
    {
        this.key = ValidateKey(key);
        keyBytes = DeriveKeyBytes(key);
    }

    private static string ValidateKey(string key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length < Salt.Length)
        {
            throw new ArgumentException(KeyTooShortMessage);
        }

        return key;
    }

    private static byte[] DeriveKeyBytes(string key)
    {
        using var rfcGenerator = new Rfc2898DeriveBytes(key, Salt, 1000);

        // Consume the derivation stream in the exact legacy order.
        rfcGenerator.GetBytes(key.Length);

        return rfcGenerator.GetBytes(key.Length);
    }

    /// <summary>
    /// XORs the source into the destination. Both spans must have the same length,
    /// so the caller can supply a pooled buffer with zero additional allocations.
    /// </summary>
    public int Apply(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        SimdUtilities.XorBlock(source, destination[..source.Length], keyBytes);

        return source.Length;
    }

    public int Remove(ReadOnlySpan<byte> source, Span<byte> destination) => Apply(source, destination);

    public void ChangeKey(string key)
    {
        this.key = ValidateKey(key);
        keyBytes = DeriveKeyBytes(key);
    }

    public void Dispose()
    {
        if (!disposed)
        {
            disposed = true;
            keyBytes = [];
            key = null!;
        }
    }

    public string GetKey() => key;

    public new EncryptionType GetType() => EncryptionType.XOR;

    public System.Security.Cryptography.ICryptoTransform? CreateTransform(bool forEncryption) => null;

    public override string ToString() => $"Encryption:{(int)GetType()},EncryptionKey:{key}";
}