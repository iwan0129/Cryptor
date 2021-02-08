using System;
using System.Security.Cryptography;

namespace Cryptor.Encryption
{
    internal class SHA256 : IEncryption
    {
        private SHA256Managed SHA;

        public SHA256()
        {
            SHA = new();
        }

        ~SHA256()
        {
            Dispose(false);
        }

        private bool Disposed;

        public byte[] Apply(byte[] data, int offset, int length)
        {
            return SHA.ComputeHash(data, offset, length);
        }

        public void ChangeKey(string key)
        {

        }

        public string GetKey()
        {
            return null;
        }

        public byte[] Remove(byte[] data, int offset, int length)
        {
            return null;
        }

        EncryptionType IEncryption.GetType()
        {
            return EncryptionType.SHA256;
        }

        public ICryptoTransform CreateEncryptor()
        {
            return null;
        }

        public ICryptoTransform CreateDecryptor()
        {
            return null;
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!Disposed)
            {
                if (disposing)
                {
                    SHA?.Dispose();
                }

                SHA = null;

                Disposed = true;
            }
        }

        public void Dispose()
        {
            Dispose(true);

            GC.SuppressFinalize(this);
        }
    }
}
