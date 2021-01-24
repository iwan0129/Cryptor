using System;
using System.IO;

namespace Cryptor.Encryption
{
    internal interface IFileEncryption : IDisposable
    {
        void Apply(FileStream fInput, FileStream fOutput);

        void Remove(FileStream fInput, FileStream fOutput);

        string GetKey();

        void ChangeKey(string key);

        EncryptionType GetType();
    }
}
