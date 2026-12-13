#pragma warning disable SYSLIB0060 // Rfc2898DeriveBytes ctor kept for byte compatibility with legacy files.
using System.Security.Cryptography;
using Cryptor.Interfaces;

namespace Cryptor.Encryption;

/// <summary>
/// AES-CBC encryption with a PBKDF2-derived key.
/// </summary>
/// <remarks>
/// The key derivation sequence must stay byte-compatible with legacy files:
/// GetBytes(keySize), GetBytes(blockSize), GetBytes(keySize) → key, GetBytes(blockSize) → IV.
/// Transforms are chunk-independent (each call creates a fresh CBC transform with the fixed
/// key and IV), which preserves the legacy encrypted-file layout.
/// </remarks>
internal sealed class AES : IEncryption
{
    internal const string KeyTooShortMessage = "The Encryption Key Cannot Be Less Than 8 Chars";

    private static readonly byte[] Salt = { 1, 2, 3, 4, 5, 6, 7, 8 };

    private Aes aes;

    private string key;

    private bool disposed;

    public AES(string key)
    {
        this.key = ValidateKey(key);
        aes = CreateCipher(key);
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

    private static Aes CreateCipher(string key)
    {
        var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;

        int keySize = aes.KeySize / Salt.Length;
        int blockSize = aes.BlockSize / Salt.Length;

        using var rfcGenerator = new Rfc2898DeriveBytes(key, Salt, 1000);

        // Consume the derivation stream in the exact legacy order.
        rfcGenerator.GetBytes(keySize);
        rfcGenerator.GetBytes(blockSize);

        aes.Key = rfcGenerator.GetBytes(keySize);
        aes.IV = rfcGenerator.GetBytes(blockSize);

        return aes;
    }

    public int Apply(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        using var transform = aes.CreateEncryptor();

        return SpanCryptoTransform.Transform(transform, source, destination, aes.BlockSize / 8);
    }

    public int Remove(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        using var transform = aes.CreateDecryptor();

        return SpanCryptoTransform.Transform(transform, source, destination, 0);
    }

    public void ChangeKey(string key)
    {
        this.key = ValidateKey(key);
        aes.Dispose();
        aes = CreateCipher(key);
    }

    public void Dispose()
    {
        if (!disposed)
        {
            disposed = true;
            aes.Dispose();
            key = null!;
        }
    }

    public string GetKey() => key;

    public new EncryptionType GetType() => EncryptionType.AES;

    public ICryptoTransform? CreateTransform(bool forEncryption) =>
        forEncryption ? aes.CreateEncryptor() : aes.CreateDecryptor();

    public override string ToString() => $"Encryption:{(int)GetType()},EncryptionKey:{key}";
}