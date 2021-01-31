using System;
using System.IO;
using System.Threading;

namespace Cryptor.Encryption
{
    internal interface IFileEncryption : IDisposable
    {
        void Apply(FileStream fInput, FileStream fOutput, int bufferSize = 65536);

        void Remove(FileStream fInput, FileStream fOutput, int bufferSize = 65536);

        void Apply(FileStream fInput, FileStream fOutput, CancellationToken token, int bufferSize = 65536);

        void Remove(FileStream fInput, FileStream fOutput, CancellationToken token, int bufferSize = 65536);

        string GetKey();

        void ChangeKey(string key);

        EncryptionType GetType();
    }
}
