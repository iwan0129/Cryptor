using Cryptor.Interfaces;
using System;
using System.Security.Cryptography;

namespace Cryptor.Encryption
{
    internal class SHA256 : IEncryption
    {
        private SHA256Managed sha;

        public SHA256()
        {
            sha = new();
        }

        ~SHA256()
        {
            Dispose(false);
        }

        private bool Disposed;

        public byte[] Apply(byte[] data, int offset, int length)
        {
            return sha.ComputeHash(data, offset, length);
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

        public new EncryptionType GetType()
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
                    sha?.Dispose();
                }

                sha = null;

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
