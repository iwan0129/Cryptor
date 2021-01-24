using Cryptor.Encryption;
using System;
using System.ComponentModel;
using System.IO;
using String = Cryptor.Converters.String;

namespace Cryptor.Data
{
    internal class FileView : IDisposable, INotifyPropertyChanged
    {
        private string _FileName;

        private string _FileType;

        private EncryptionType _Encryption;

        private string _FullPath;

        private bool Disposed;

        public event PropertyChangedEventHandler PropertyChanged;

        public string FileName
        {
            get => _FileName;

            set
            {

            }
        }

        public string FileType
        {
            get => _FileType;

            set
            {

            }
        }

        public EncryptionType Encryption
        {
            get => _Encryption;

            set
            {

            }
        }

        public string FullPath
        {
            get => _FullPath;

            set
            {

            }
        }

        public FileView(string filePath)
        {
            if (File.Exists(filePath))
            {
                _FullPath = filePath;

                _FileName = Path.GetFileNameWithoutExtension(filePath);

                _FileType = Path.GetExtension(filePath);

                _Encryption = GetEncryption();
            }
        }

        public void Encrypt(IFileEncryption encryption)
        {
            if (encryption != null)
            {
                string newFile = $"{FullPath}.encrypted";

                try
                {
                    new FileStream(newFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None).Dispose();

                    using (FileStream fstream = new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                    using (FileStream _fstream = new FileStream(newFile, FileMode.Open, FileAccess.Write, FileShare.None))
                    {
                        encryption.Apply(fstream, _fstream);
                    }

                    File.Delete(FullPath);

                    File.Move(newFile, FullPath);

                    _Encryption = encryption.GetType();

                    PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);
                }
                catch
                {
                    throw new Exception("Unable To Encrypt File");
                }
                finally
                {
                    if (File.Exists(newFile))
                    {
                        File.Delete(newFile);
                    }
                }
            }
        }

        public void Decrypt(IFileEncryption encryption)
        {
            if (encryption != null)
            {
                string newFile = $"{FullPath}.encrypted";

                try
                {
                    new FileStream(newFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None).Dispose();

                    using (FileStream fstream = new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                    using (FileStream _fstream = new FileStream(newFile, FileMode.Open, FileAccess.Write, FileShare.None))
                    {
                        encryption.Remove(fstream, _fstream);
                    }

                    File.Delete(FullPath);

                    File.Move(newFile, FullPath);

                    _Encryption = EncryptionType.None;

                    PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);
                }
                catch
                {
                    throw new Exception("Unable To Decrypt File");
                }
                finally
                {
                    if (File.Exists(newFile))
                    {
                        File.Delete(newFile);
                    }
                }
            }
        }

        public EncryptionType GetEncryption()
        {
            try
            {
                using FileStream fstream = new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.None);

                byte[] header = new byte[4];

                int readBytes = fstream.Read(header, 0, header.Length);

                if (readBytes > 0)
                {
                    String data = new String(header, 0, readBytes);

                    string[] dataTypes = data.Value.Split(new[] { "\n" }, StringSplitOptions.RemoveEmptyEntries);

                    if (dataTypes.Length > 0 && int.TryParse(dataTypes[0], out int encryptionType))
                    {
                        return (EncryptionType)encryptionType;
                    }
                }

                return EncryptionType.None;
            }
            catch
            {
                return EncryptionType.Unknown;
            }
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!Disposed)
            {
                Disposed = true;

                if (disposing)
                {

                }

                _FileName = _FileType = _FullPath = null;

                _Encryption = EncryptionType.None;
            }
        }

        ~FileView()
        {
            Dispose(false);
        }

        public void Dispose()
        {
            Dispose(true);

            GC.SuppressFinalize(this);
        }
    }
}
