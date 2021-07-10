using Cryptor.Interfaces;
using System;
using System.Security.Cryptography;

namespace Cryptor.Encryption
{
    internal class XOR : IEncryption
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

        private byte[] keyBytes;

        private string key;

        private bool Disposed;

        public XOR(string key)
        {
            if (key.Length < Salt.Length)
            {
                throw new("The Encryption Key Cannot Be Less Than 8 Chars");
            }

            this.key = key;

            Rfc2898DeriveBytes rfcGenerator = new(key, Salt, 1000);

            rfcGenerator.GetBytes(key.Length);

            keyBytes = rfcGenerator.GetBytes(key.Length);

            rfcGenerator.Dispose();
        }

        ~XOR()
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
                }

                key = null;
            }
        }

        public byte[] Apply(byte[] data, int offset, int length)
        {
            byte[] xorData = new byte[length - offset];

            int _offset = 0;

            for (; offset < length; offset++)
            {
                xorData[_offset++] = (byte)(data[offset] ^ keyBytes[offset % keyBytes.Length]);
            }

            return xorData;
        }

        public byte[] Remove(byte[] data, int offset, int length)
        {
            return Apply(data, offset, length);
        }

        public void ChangeKey(string key)
        {
            if (key.Length < Salt.Length)
            {
                throw new("The Encryption Key Cannot Be Less Than 8 Chars");
            }

            this.key = key;

            Rfc2898DeriveBytes rfcGenerator = new(key, Salt, 1000);

            rfcGenerator.GetBytes(key.Length);

            keyBytes = rfcGenerator.GetBytes(key.Length);

            rfcGenerator.Dispose();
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
            return EncryptionType.XOR;
        }

        public override string ToString()
        {
            return $"Encryption:{(int)GetType()},EncryptionKey:{key}";
        }

        public ICryptoTransform CreateEncryptor()
        {
            return null;
        }

        public ICryptoTransform CreateDecryptor()
        {
            return null;
        }
    }
}