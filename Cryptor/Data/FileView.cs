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
        Failed = 1,
        Canceled = 2
    }

    internal class FileView : IDisposable, INotifyPropertyChanged
    {
        private string _FileName;

        private string _FileType;

        private string _FullPath;

        private bool Disposed;

        public static int BufferSize { get; set; } = 65536;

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

        public FileTask<FileTaskResult<CryptoStatus>> CryptoTask { get; private set; }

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
                    using (FileStream fstream = new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                    using (FileStream _fstream = new FileStream(newFile, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
                    {
                        encryption.Apply(fstream, _fstream, BufferSize);
                    }

                    if (replaceFile)
                    {
                        File.Delete(FullPath);

                        File.Move(newFile, FullPath);
                    }

                    Encryption = encryption.GetType();

                    PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);
                }
                catch (Exception)
                {
                    if (File.Exists(newFile))
                    {
                        File.Delete(newFile);
                    }

                    throw;
                }
                finally
                {
                    RunningCryptoOperation = false;
                }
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
                    using (FileStream fstream = new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                    using (FileStream _fstream = new FileStream(newFile, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
                    {
                        encryption.Remove(fstream, _fstream, BufferSize);
                    }

                    if (replaceFile)
                    {
                        File.Delete(FullPath);

                        File.Move(newFile, FullPath);
                    }

                    Encryption = EncryptionType.None;

                    PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);
                }
                catch (Exception)
                {
                    if (File.Exists(newFile))
                    {
                        File.Delete(newFile);
                    }

                    throw;
                }
                finally
                {
                    RunningCryptoOperation = false;
                }
            }
        }

        public IAsyncResult BeginEncrypt(IFileEncryption encryption, bool replaceFile = false, AsyncCallback callback = null, object state = null)
        {
            if (encryption != null)
            {
                RunningCryptoOperation = true;

                CryptoTask?.Dispose();

                CryptoTask = new FileTask<FileTaskResult<CryptoStatus>>(this, () =>
                {
                    string newFile = $"{FullPath}.encrypted";

                    EncryptionType oldEncryption = Encryption;

                    CryptoStatus status;

                    try
                    {
                        Encryption = EncryptionType.Encrypting;

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        using (FileStream fstream = new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                        using (FileStream _fstream = new FileStream(newFile, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
                        {
                            encryption.Apply(fstream, _fstream, CryptoTask.TokenSource.Token, BufferSize);
                        }

                        if (!CryptoTask.TokenSource.IsCancellationRequested)
                        {
                            if (replaceFile)
                            {
                                File.Delete(FullPath);

                                File.Move(newFile, FullPath);
                            }

                            Encryption = GetEncryption();

                            status = CryptoStatus.Success;
                        }
                        else
                        {
                            if (File.Exists(newFile))
                            {
                                File.Delete(newFile);
                            }

                            Encryption = oldEncryption;

                            status = CryptoStatus.Canceled;
                        }

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        return new FileTaskResult<CryptoStatus>(status, "Operation Completed");
                    }
                    catch (Exception ex)
                    {
                        if (File.Exists(newFile))
                        {
                            File.Delete(newFile);
                        }

                        Encryption = GetEncryption();

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        return new FileTaskResult<CryptoStatus>(CryptoStatus.Failed, ex.Message);
                    }
                    finally
                    {
                        RunningCryptoOperation = false;
                    }
                }, callback, state);

                CryptoTask.Start();

                return CryptoTask;
            }

            return null;
        }

        public IAsyncResult BeginDecrypt(IFileEncryption encryption, bool replaceFile = false, AsyncCallback callback = null, object state = null)
        {
            if (encryption != null)
            {
                RunningCryptoOperation = true;

                CryptoTask?.Dispose();

                CryptoTask = new FileTask<FileTaskResult<CryptoStatus>>(this, () =>
                {
                    string newFile = $"{FullPath}.decrypted";

                    EncryptionType oldEncryption = Encryption;

                    CryptoStatus status;

                    try
                    {
                        Encryption = EncryptionType.Decrypting;

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        using (FileStream fstream = new FileStream(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                        using (FileStream _fstream = new FileStream(newFile, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
                        {
                            encryption.Remove(fstream, _fstream, CryptoTask.TokenSource.Token, BufferSize);
                        }

                        if (!CryptoTask.TokenSource.IsCancellationRequested)
                        {
                            if (replaceFile)
                            {
                                File.Delete(FullPath);

                                File.Move(newFile, FullPath);
                            }

                            Encryption = GetEncryption();

                            status = CryptoStatus.Success;
                        }
                        else
                        {
                            if (File.Exists(newFile))
                            {
                                File.Delete(newFile);
                            }

                            Encryption = oldEncryption;

                            status = CryptoStatus.Canceled;
                        }

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        return new FileTaskResult<CryptoStatus>(status, "Operation Completed");
                    }
                    catch (Exception ex)
                    {
                        if (File.Exists(newFile))
                        {
                            File.Delete(newFile);
                        }

                        Encryption = GetEncryption();

                        PropertyChanged?.BeginInvoke(this, new PropertyChangedEventArgs("Encryption"), null, null);

                        return new FileTaskResult<CryptoStatus>(CryptoStatus.Failed, ex.Message);
                    }
                    finally
                    {
                        RunningCryptoOperation = false;
                    }
                }, callback, this);

                CryptoTask.Start();

                return CryptoTask;
            }

            return null;
        }

        public FileTaskResult<CryptoStatus> EndCrypto(IAsyncResult asyncResult)
        {
            return ((Task<FileTaskResult<CryptoStatus>>)asyncResult).Result;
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
