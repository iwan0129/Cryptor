using Cryptor.Interfaces;

namespace Cryptor.Encryption;

/// <summary>
/// Creates the encryption implementation that matches an <see cref="EncryptionType"/>.
/// </summary>
internal static class EncryptionFactory
{
    public static IEncryption Create(EncryptionType encryptionType, string? key) => encryptionType switch
    {
        EncryptionType.AES => new AES(key ?? throw new ArgumentNullException(nameof(key))),
        EncryptionType.AESGCM => new AESGCM(key ?? throw new ArgumentNullException(nameof(key))),
        EncryptionType.ChaCha20Poly1305 => new ChaCha20Poly1305(key ?? throw new ArgumentNullException(nameof(key))),
        EncryptionType.AesCcm => new AesCcm(key ?? throw new ArgumentNullException(nameof(key))),
        EncryptionType.ChaCha20 => new ChaCha20(key ?? throw new ArgumentNullException(nameof(key))),
        EncryptionType.TripleDES => new TripleDES(key ?? throw new ArgumentNullException(nameof(key))),
        EncryptionType.XOR => new XOR(key ?? throw new ArgumentNullException(nameof(key))),
        EncryptionType.SHA256 => new SHA256(),
        _ => throw new NotSupportedException($"The encryption type '{encryptionType}' is not supported."),
    };
}