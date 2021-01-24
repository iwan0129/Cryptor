namespace Cryptor.Encryption
{
    internal enum EncryptionType : int
    {
        None = 0,
        AES = 1,
        TripleDES = 2,
        XOR = 3,
        SHA256 = 4,
        Unknown = 5
    }
}