using Cryptor.Interfaces;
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

        private TripleDESCryptoServiceProvider tripleDESCryptor;

        private string key;

        private bool disposed;

        public TripleDES(string key)
        {
            if (key.Length < Salt.Length)
            {
                throw new("The Encryption Key Cannot Be Less Than 8 Chars");
            }

            this.key = key;

            using Rfc2898DeriveBytes rfcGenerator = new(key, Salt, 1000);

            tripleDESCryptor = new()
            {
                Mode = CipherMode.CBC,
                Padding = PaddingMode.PKCS7
            };

            int keySize = tripleDESCryptor.KeySize / Salt.Length;

            int blockSize = tripleDESCryptor.BlockSize / Salt.Length;

            rfcGenerator.GetBytes(keySize);

            rfcGenerator.GetBytes(blockSize);

            tripleDESCryptor.Key = rfcGenerator.GetBytes(keySize);

            tripleDESCryptor.IV = rfcGenerator.GetBytes(blockSize);
        }

        ~TripleDES()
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
                    tripleDESCryptor.Dispose();
                }

                tripleDESCryptor = null;
            }
        }

        public byte[] Apply(byte[] data, int offset, int length)
        {
            using (MemoryStream memstream = new())
            using (CryptoStream cstream = new(memstream, tripleDESCryptor.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cstream.Write(data, offset, length);

                cstream.FlushFinalBlock();

                return memstream.ToArray();
            }
        }

        public byte[] Remove(byte[] data, int offset, int length)
        {
            using (MemoryStream memstream = new())
            using (CryptoStream cstream = new(memstream, tripleDESCryptor.CreateDecryptor(), CryptoStreamMode.Write))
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

            tripleDESCryptor?.Dispose();

            this.key = key;

            using Rfc2898DeriveBytes rfcGenerator = new(key, Salt, 1000);

            tripleDESCryptor = new()
            {
                Mode = CipherMode.CBC,
                Padding = PaddingMode.PKCS7
            };

            int keySize = tripleDESCryptor.KeySize / Salt.Length;

            int blockSize = tripleDESCryptor.BlockSize / Salt.Length;

            rfcGenerator.GetBytes(keySize);

            rfcGenerator.GetBytes(blockSize);

            tripleDESCryptor.Key = rfcGenerator.GetBytes(keySize);

            tripleDESCryptor.IV = rfcGenerator.GetBytes(blockSize);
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
            return EncryptionType.TripleDES;
        }

        public override string ToString()
        {
            return $"Encryption:{(int)GetType()},EncryptionKey:{key}";
        }

        public ICryptoTransform CreateEncryptor()
        {
            return tripleDESCryptor.CreateEncryptor();
        }

        public ICryptoTransform CreateDecryptor()
        {
            return tripleDESCryptor.CreateDecryptor();
        }
    }
}