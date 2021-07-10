using Cryptor.Interfaces;
using System;
using System.IO;
using System.Security.Cryptography;

namespace Cryptor.Encryption
{
    internal class AES : IEncryption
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

        private AesCryptoServiceProvider aesCryptor;

        private string key;

        private bool disposed;

        public AES(string key)
        {
            if (key.Length < Salt.Length)
            {
                throw new("The Encryption Key Cannot Be Less Than 8 Chars");
            }

            this.key = key;

            using Rfc2898DeriveBytes rfcGenerator = new(key, Salt, 1000);

            aesCryptor = new AesCryptoServiceProvider()
            {
                Mode = CipherMode.CBC,
                Padding = PaddingMode.PKCS7
            };

            int keySize = aesCryptor.KeySize / Salt.Length;

            int blockSize = aesCryptor.BlockSize / Salt.Length;

            rfcGenerator.GetBytes(keySize);

            rfcGenerator.GetBytes(blockSize);

            aesCryptor.Key = rfcGenerator.GetBytes(keySize);

            aesCryptor.IV = rfcGenerator.GetBytes(blockSize);
        }

        ~AES()
        {
            Dispose(false);
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!disposed)
            {
                disposed = true;

                if (disposing)
                {
                    aesCryptor.Dispose();
                }

                aesCryptor = null;
            }
        }

        public byte[] Apply(byte[] data, int offset, int length)
        {
            using (MemoryStream memstream = new())
            using (CryptoStream cstream = new(memstream, aesCryptor.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cstream.Write(data, offset, length);

                cstream.FlushFinalBlock();

                return memstream.ToArray();
            }
        }

        public byte[] Remove(byte[] data, int offset, int length)
        {
            using (MemoryStream memstream = new())
            using (CryptoStream cstream = new(memstream, aesCryptor.CreateDecryptor(), CryptoStreamMode.Write))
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
                throw new("The Encryption Key Cannot Be Less Than 8 Chars");
            }

            aesCryptor?.Dispose();

            this.key = key;

            using Rfc2898DeriveBytes rfcGenerator = new(key, Salt, 1000);

            aesCryptor = new()
            {
                Mode = CipherMode.CBC,
                Padding = PaddingMode.PKCS7
            };

            int keySize = aesCryptor.KeySize / Salt.Length;

            int blockSize = aesCryptor.BlockSize / Salt.Length;

            rfcGenerator.GetBytes(keySize);

            rfcGenerator.GetBytes(blockSize);

            aesCryptor.Key = rfcGenerator.GetBytes(keySize);

            aesCryptor.IV = rfcGenerator.GetBytes(blockSize);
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
            return key;
        }

        public new EncryptionType GetType()
        {
            return EncryptionType.AES;
        }

        public override string ToString()
        {
            return $"Encryption:{(int)GetType()},EncryptionKey:{key}";
        }

        public ICryptoTransform CreateEncryptor()
        {
            return aesCryptor.CreateEncryptor();
        }

        public ICryptoTransform CreateDecryptor()
        {
            return aesCryptor.CreateDecryptor();
        }
    }
}