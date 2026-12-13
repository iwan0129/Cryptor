#pragma warning disable SYSLIB0060 // Rfc2898DeriveBytes ctor kept for byte compatibility with legacy files.
using System.Security.Cryptography;
using Cryptor.Interfaces;

namespace Cryptor.Encryption;

/// <summary>
/// Triple DES (CBC) encryption with a PBKDF2-derived key.
/// </summary>
/// <remarks>
/// The key derivation sequence must stay byte-compatible with legacy files:
/// GetBytes(keySize), GetBytes(blockSize), GetBytes(keySize) → key, GetBytes(blockSize) → IV.
/// Transforms are chunk-independent (each call creates a fresh CBC transform with the fixed
/// key and IV), which preserves the legacy encrypted-file layout.
/// </remarks>
internal sealed class TripleDES : IEncryption
{
    internal const string KeyTooShortMessage = "The Encryption Key Cannot Be Less Than 8 Chars";

    private static readonly byte[] Salt = { 1, 2, 3, 4, 5, 6, 7, 8 };

    private System.Security.Cryptography.TripleDES tripleDes;

    private string key;

    private bool disposed;

    public TripleDES(string key)
    {
        this.key = ValidateKey(key);
        tripleDes = CreateCipher(key);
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

    private static System.Security.Cryptography.TripleDES CreateCipher(string key)
    {
        var tripleDes = System.Security.Cryptography.TripleDES.Create();
        tripleDes.Mode = CipherMode.CBC;
        tripleDes.Padding = PaddingMode.PKCS7;

        int keySize = tripleDes.KeySize / Salt.Length;
        int blockSize = tripleDes.BlockSize / Salt.Length;

        using var rfcGenerator = new Rfc2898DeriveBytes(key, Salt, 1000);

        // Consume the derivation stream in the exact legacy order.
        rfcGenerator.GetBytes(keySize);
        rfcGenerator.GetBytes(blockSize);

        tripleDes.Key = rfcGenerator.GetBytes(keySize);
        tripleDes.IV = rfcGenerator.GetBytes(blockSize);

        return tripleDes;
    }

    public int Apply(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        using var transform = tripleDes.CreateEncryptor();

        return SpanCryptoTransform.Transform(transform, source, destination, tripleDes.BlockSize / 8);
    }

    public int Remove(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        using var transform = tripleDes.CreateDecryptor();

        return SpanCryptoTransform.Transform(transform, source, destination, 0);
    }

    public void ChangeKey(string key)
    {
        this.key = ValidateKey(key);
        tripleDes.Dispose();
        tripleDes = CreateCipher(key);
    }

    public void Dispose()
    {
        if (!disposed)
        {
            disposed = true;
            tripleDes.Dispose();
            key = null!;
        }
    }

    public string GetKey() => key;

    public new EncryptionType GetType() => EncryptionType.TripleDES;

    public System.Security.Cryptography.ICryptoTransform? CreateTransform(bool forEncryption) =>
        forEncryption ? tripleDes.CreateEncryptor() : tripleDes.CreateDecryptor();

    public override string ToString() => $"Encryption:{(int)GetType()},EncryptionKey:{key}";
}