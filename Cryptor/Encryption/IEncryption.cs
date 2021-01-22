using System;

namespace Cryptor.Encryption
{
    internal interface IEncryption : IDisposable
    {
        byte[] Apply(byte[] data, int offset, int length);

        byte[] Remove(byte[] data, int offset, int length);

        string GetKey();

        void ChangeKey(string key);

        EncryptionType GetType();
    }
}