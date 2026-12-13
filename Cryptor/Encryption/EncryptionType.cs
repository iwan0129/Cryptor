namespace Cryptor.Encryption;

/// <summary>
/// Identifies an encryption algorithm. The numeric values are written into
/// encrypted file headers and must remain stable for backwards compatibility.
/// </summary>
public enum EncryptionType : int
{
    None = 0,
    /// <summary>Legacy AES-CBC with a PBKDF2-derived key. Prefer <see cref="AESGCM"/> for new files.</summary>
    AES = 1,
    TripleDES = 2,
    XOR = 3,
    SHA256 = 4,
    Unknown = 5,
    Encrypting = 6,
    Decrypting = 7,
    /// <summary>
    /// Advanced Encryption Standard in Galois/Counter Mode (AES-GCM). Provides authenticated
    /// encryption with confidentiality and integrity; the modern replacement for legacy AES-CBC.
    /// </summary>
    AESGCM = 8,
}