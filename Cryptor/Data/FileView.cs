using Cryptor.Encryption;
using System;
using System.ComponentModel;
using System.IO;
using System.Threading.Tasks;
using String = Cryptor.Converters.String;

namespace Cryptor.Data
{
    [Flags]
    internal enum CryptoStatus : int
    {
        Success = 0,
        Failed = 1
    }

    internal class FileView : IDisposable, INotifyPropertyChanged
    {
        private string _FileName;

        private string _FileType;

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

        public string FullPath
        {
            get => _FullPath;

            set
            {

            }
        }

        public EncryptionType Encryption { get; private set; }

        public bool RunningCryptoOperation { get; private set; }

        public FileView(string filePath)
        {
            if (File.Exists(filePath))
            {
                _FullPath = filePath;

                _FileName = Path.GetFileNameWithoutExtension(filePath);

                _FileType = Path.GetExtension(filePath);

                Encryption = GetEncryption();
            }
        }

        public bool IsEncrypted()
        {
            return Encryption switch
            {
                EncryptionType.None => false,
                EncryptionType.Unknown => false,
                _ => true
            };
        }

        public void Encrypt(IFileEncryption encryption, bool replaceFile = false)
        {
            if (encryption != null)
            {
                RunningCryptoOperation = true;

                string newFile = $"{FullPath}.encrypted";

                try
                {
                    new FileStream(newFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None).Dispose();

                    using (FileStream fstream = new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                    using (FileStream _fstream = new FileStream(newFile, FileMode.Open, FileAccess.Write, FileShare.None))
                    {
                        encryption.Apply(fstream, _fstream);
                    }

                    if (replaceFile)
                    {
                        File.Delete(FullPath);

                        File.Move(newFile, FullPath);
                    }

                    Encryption = encryption.GetType();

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

                RunningCryptoOperation = false;
            }
        }

        public void Decrypt(IFileEncryption encryption, bool replaceFile = false)
        {
            if (encryption != null)
            {
                RunningCryptoOperation = true;

                string newFile = $"{FullPath}.decrypted";

                try
                {
                    new FileStream(newFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None).Dispose();

                    using (FileStream fstream = new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                    using (FileStream _fstream = new FileStream(newFile, FileMode.Open, FileAccess.Write, FileShare.None))
                    {
                        encryption.Remove(fstream, _fstream);
                    }

                    if (replaceFile)
                    {
                        File.Delete(FullPath);

                        File.Move(newFile, FullPath);
                    }

                    Encryption = EncryptionType.None;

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

                RunningCryptoOperation = false;
            }
        }

        public IAsyncResult BeginEncrypt(IFileEncryption encryption, bool replaceFile = false, AsyncCallback callback = null, object state = null)
        {
            if (encryption != null)
            {
                RunningCryptoOperation = true;

                Task encryptTask = new Task<CryptoStatus>((_) =>
                {
                    string newFile = $"{FullPath}.encrypted";

                    EncryptionType oldEncryption = Encryption;

                    try
                    {
                        new FileStream(newFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None).Dispose();

                        Encryption = EncryptionType.Encrypting;

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        using (FileStream fstream = new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                        using (FileStream _fstream = new FileStream(newFile, FileMode.Open, FileAccess.Write, FileShare.None))
                        {
                            encryption.Apply(fstream, _fstream);
                        }

                        if (replaceFile)
                        {
                            File.Delete(FullPath);

                            File.Move(newFile, FullPath);
                        }

                        Encryption = replaceFile ? encryption.GetType() : oldEncryption;

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        return CryptoStatus.Success;
                    }
                    catch
                    {
                        if (File.Exists(newFile))
                        {
                            File.Delete(newFile);
                        }

                        Encryption = GetEncryption();

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        return CryptoStatus.Failed;
                    }
                    finally
                    {
                        RunningCryptoOperation = false;
                    }
                }, state);

                if (callback != null)
                {
                    encryptTask.ContinueWith((task) => callback(task));
                }

                encryptTask.Start();

                return encryptTask;
            }

            return null;
        }

        public IAsyncResult BeginDecrypt(IFileEncryption encryption, bool replaceFile = false, AsyncCallback callback = null, object state = null)
        {
            if (encryption != null)
            {
                RunningCryptoOperation = true;

                Task decryptTask = new Task<CryptoStatus>((_) =>
                {
                    string newFile = $"{FullPath}.decrypted";

                    EncryptionType oldEncryption = Encryption;

                    try
                    {
                        new FileStream(newFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None).Dispose();

                        Encryption = EncryptionType.Decrypting;

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        using (FileStream fstream = new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                        using (FileStream _fstream = new FileStream(newFile, FileMode.Open, FileAccess.Write, FileShare.None))
                        {
                            encryption.Remove(fstream, _fstream);
                        }

                        if (replaceFile)
                        {
                            File.Delete(FullPath);

                            File.Move(newFile, FullPath);
                        }

                        Encryption = GetEncryption();

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        return CryptoStatus.Success;
                    }
                    catch
                    {
                        if (File.Exists(newFile))
                        {
                            File.Delete(newFile);
                        }

                        Encryption = oldEncryption;

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        return CryptoStatus.Failed;
                    }
                    finally
                    {
                        RunningCryptoOperation = false;
                    }
                }, state);

                if (callback != null)
                {
                    decryptTask.ContinueWith((task) => callback(task));
                }

                decryptTask.Start();

                return decryptTask;
            }

            return null;
        }

        public CryptoStatus EndCrypto(IAsyncResult asyncResult)
        {
            return ((Task<CryptoStatus>)asyncResult).Result;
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

                Encryption = EncryptionType.None;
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
