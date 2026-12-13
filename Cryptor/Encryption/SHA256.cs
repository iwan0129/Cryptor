using Cryptor.Interfaces;

namespace Cryptor.Encryption;

/// <summary>
/// SHA-256 one-way hashing (hash-only; no key, no decryption).
/// </summary>
internal sealed class SHA256 : IEncryption
{
    /// <summary>
    /// The SHA-256 digest size in bytes.
    /// </summary>
    internal const int HashSize = 32;

    public int Apply(ReadOnlySpan<byte> source, Span<byte> destination) => Hash(source, destination);

    public int Remove(ReadOnlySpan<byte> source, Span<byte> destination) => Hash(source, destination);

    private static int Hash(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        // The 32-byte digest allocation is intrinsic to hashing; the destination
        // buffer is caller-owned so no extra copy buffer is required.
        byte[] hash = System.Security.Cryptography.SHA256.HashData(source);
        hash.AsSpan().CopyTo(destination);

        return hash.Length;
    }

    public string GetKey() => null!;

    public void ChangeKey(string key)
    {
        // Hashing has no key; kept for interface compatibility.
    }

    public new EncryptionType GetType() => EncryptionType.SHA256;

    public System.Security.Cryptography.ICryptoTransform? CreateTransform(bool forEncryption) => null;

    public void Dispose()
    {
        // No unmanaged resources are held.
    }

    public override string ToString() => $"Encryption:{(int)GetType()}";
}