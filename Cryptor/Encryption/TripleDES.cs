using System;
using System.IO;
using System.Security.Cryptography;

namespace Cryptor.Encryption
{
    internal class TripleDES : IEncryption
    {
        private readonly byte[] Salt =
        {
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8
        };

        private TripleDESCryptoServiceProvider DESCryptor;

        private string Key;

        private bool Disposed;

        public TripleDES(string key)
        {
            if (key.Length < Salt.Length)
            {
                throw new Exception("The Encryption Key Cannot Be Less Than 8 Chars");
            }

            Key = key;

            using Rfc2898DeriveBytes rfcGenerator = new Rfc2898DeriveBytes(key, Salt, 1000);

            DESCryptor = new TripleDESCryptoServiceProvider()
            {
                Mode = CipherMode.CBC,
                Padding = PaddingMode.PKCS7
            };

            int keySize = DESCryptor.KeySize / Salt.Length;

            int blockSize = DESCryptor.BlockSize / Salt.Length;

            rfcGenerator.GetBytes(keySize);

            rfcGenerator.GetBytes(blockSize);

            DESCryptor.Key = rfcGenerator.GetBytes(keySize);

            DESCryptor.IV = rfcGenerator.GetBytes(blockSize);
        }

        ~TripleDES()
        {
            Dispose(false);
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!Disposed)
            {
                Disposed = true;

                if (disposing)
                {
                    DESCryptor.Dispose();
                }

                DESCryptor = null;
            }
        }

        public byte[] Apply(byte[] data, int offset, int length)
        {
            using (MemoryStream memstream = new MemoryStream())
            using (CryptoStream cstream = new CryptoStream(memstream, DESCryptor.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cstream.Write(data, offset, length);

                cstream.FlushFinalBlock();

                return memstream.ToArray();
            }
        }

        public byte[] Remove(byte[] data, int offset, int length)
        {
            using (MemoryStream memstream = new MemoryStream())
            using (CryptoStream cstream = new CryptoStream(memstream, DESCryptor.CreateDecryptor(), CryptoStreamMode.Write))
            {
                cstream.Write(data, offset, length);

                cstream.FlushFinalBlock();

                return memstream.ToArray();
            }
        }

        public void ChangeKey(string key)
        {
            if (key.Length < Salt.Length)
            {
                throw new Exception("The Encryption Key Cannot Be Less Than 8 Chars");
            }

            DESCryptor?.Dispose();

            Key = key;

            using Rfc2898DeriveBytes rfcGenerator = new Rfc2898DeriveBytes(key, Salt, 1000);

            DESCryptor = new TripleDESCryptoServiceProvider()
            {
                Mode = CipherMode.CBC,
                Padding = PaddingMode.PKCS7
            };

            int keySize = DESCryptor.KeySize / Salt.Length;

            int blockSize = DESCryptor.BlockSize / Salt.Length;

            rfcGenerator.GetBytes(keySize);

            rfcGenerator.GetBytes(blockSize);

            DESCryptor.Key = rfcGenerator.GetBytes(keySize);

            DESCryptor.IV = rfcGenerator.GetBytes(blockSize);
        }

        public void Dispose()
        {
            Dispose(true);

            GC.SuppressFinalize(this);
        }

        public override bool Equals(object obj)
        {
            return base.Equals(obj);
        }

        public override int GetHashCode()
        {
            return base.GetHashCode();
        }

        public string GetKey()
        {
            return Key;
        }

        public new EncryptionType GetType()
        {
            return EncryptionType.TripleDES;
        }

        public override string ToString()
        {
            return $"Encryption:{(int)GetType()},EncryptionKey:{Key}";
        }
    }
}