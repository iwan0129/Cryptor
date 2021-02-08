using System;
using System.Security.Cryptography;

namespace Cryptor.Encryption
{
    internal interface IEncryption : IDisposable
    {
        byte[] Apply(byte[] data, int offset, int length);

        byte[] Remove(byte[] data, int offset, int length);

        string GetKey();

        void ChangeKey(string key);

        ICryptoTransform CreateEncryptor();

        ICryptoTransform CreateDecryptor();

        EncryptionType GetType();
    }
}