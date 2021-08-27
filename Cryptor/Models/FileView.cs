using Cryptor.Data;
using Cryptor.Encryption;
using Cryptor.Interfaces;
using System;
using System.ComponentModel;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace Cryptor.Models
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
        private int contentOffset;

        private string fileName;
        private string fileType;
        private string fullPath;
        private string progress;

        private EncryptionType encryption;

        private bool disposed;

        public event PropertyChangedEventHandler PropertyChanged;

        public static int BufferSize { get; set; } = 65536;

        public static int FileWriteDelay { get; set; } = 1;

        public string FileName
        {
            get => fileName;

            set
            {
                fileName = value;

                PropertyChanged?.BeginInvoke(this, new(nameof(FileName)), null, null);
            }
        }

        public string FileType
        {
            get => fileType;

            set
            {
                fileType = value;

                PropertyChanged?.BeginInvoke(this, new(nameof(FileType)), null, null);
            }
        }

        public string FullPath
        {
            get => fullPath;

            set
            {
                fullPath = value;

                PropertyChanged?.BeginInvoke(this, new(nameof(FullPath)), null, null);
            }
        }

        public string Progress
        {
            get => progress;

            set
            {
                progress = value;

                PropertyChanged?.BeginInvoke(this, new(nameof(Progress)), null, null);
            }
        }

        public EncryptionType Encryption
        {
            get => encryption;

            set
            {
                encryption = value;

                PropertyChanged?.BeginInvoke(this, new(nameof(Encryption)), null, null);
            }
        }

        public bool RunningCryptoOperation { get; private set; }

        public FileTask<FileTaskResult<CryptoStatus>> CryptoTask { get; private set; }

        public FileView(string filePath)
        {
            if (File.Exists(filePath))
            {
                FullPath = filePath;

                FileName = Path.GetFileNameWithoutExtension(filePath);

                FileType = Path.GetExtension(filePath);

                UpdateEncryption();
            }
        }

        private void UpdateEncryption()
        {
            try
            {
                using FileStream fstream = new(FullPath, FileMode.Open, FileAccess.Read, FileShare.None);

                byte[] header = new byte[4];

                int readBytes = fstream.Read(header, 0, header.Length);

                if (readBytes > 0)
                {
                    string[] dataTypes = Encoding.UTF8
                        .GetString(header, 0, readBytes)
                        .Split(new[] { "\n" }, StringSplitOptions.RemoveEmptyEntries);

                    if (dataTypes.Length > 0
                        && int.TryParse(dataTypes[0], out int encryptionType))
                    {
                        Encryption = (EncryptionType)encryptionType;

                        contentOffset = dataTypes[0].Length + 1;

                        return;
                    }
                }

                Encryption = EncryptionType.None;
            }
            catch
            {
                Encryption = EncryptionType.Unknown;
            }
        }

        public bool IsEncrypted()
        {
            return Encryption switch
            {
                EncryptionType.None or EncryptionType.Unknown => false,
                _ => true
            };
        }

        public void Encrypt(IEncryption encryption, bool replaceFile = false)
        {
            if (encryption != null)
            {
                RunningCryptoOperation = true;

                string newFile = $"{FullPath}.encrypted";

                try
                {
                    using (FileStream fInput = new(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                    using (FileStream fOutput = new(newFile, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
                    using (CryptoStream cstream = new(fOutput, encryption.CreateEncryptor(), CryptoStreamMode.Write))
                    {
                        fOutput.SetLength(0);

                        byte[] header = Encoding.UTF8.GetBytes($"{(int)encryption.GetType()}\n");

                        fOutput.Write(header, 0, header.Length);

                        fOutput.Flush();

                        byte[] buffer = new byte[BufferSize];

                        int readBytes;

                        float offset = 0;

                        while ((readBytes = fInput.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            offset += readBytes;

                            Progress = (offset / fInput.Length * 100).ToString("0.##\\%");

                            cstream.Write(buffer, 0, readBytes);
                        }

                        cstream.FlushFinalBlock();
                    }

                    if (replaceFile)
                    {
                        File.Delete(FullPath);

                        File.Move(newFile, FullPath);
                    }

                    Encryption = encryption.GetType();
                }
                catch (Exception)
                {
                    if (File.Exists(newFile))
                    {
                        File.Delete(newFile);
                    }
                }
                finally
                {
                    RunningCryptoOperation = false;
                }
            }
        }

        public void Decrypt(IEncryption encryption, bool replaceFile = false)
        {
            if (encryption != null)
            {
                RunningCryptoOperation = true;

                string newFile = $"{FullPath}.decrypted";

                try
                {
                    using (FileStream fInput = new(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                    using (FileStream fOutput = new(newFile, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
                    using (CryptoStream cstream = new(fInput, encryption.CreateDecryptor(), CryptoStreamMode.Read))
                    {
                        fOutput.SetLength(0);

                        fInput.Seek(contentOffset, SeekOrigin.Begin);

                        byte[] buffer = new byte[BufferSize];

                        int readBytes;

                        float offset = 0;

                        while ((readBytes = cstream.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            offset += readBytes;

                            Progress = (offset / fInput.Length * 100).ToString("0.##\\%");

                            fOutput.Write(buffer, 0, readBytes);
                        }
                    }

                    if (replaceFile)
                    {
                        File.Delete(FullPath);

                        File.Move(newFile, FullPath);
                    }

                    Encryption = EncryptionType.None;
                }
                catch (Exception)
                {
                    if (File.Exists(newFile))
                    {
                        File.Delete(newFile);
                    }
                }
                finally
                {
                    RunningCryptoOperation = false;
                }
            }
        }

        public IAsyncResult BeginEncrypt(IEncryption encryption, bool replaceFile = false, AsyncCallback callback = null, object state = null)
        {
            if (encryption != null)
            {
                RunningCryptoOperation = true;

                CryptoTask?.Dispose();

                CryptoTask = new(this, () =>
                {
                    string newFile = $"{FullPath}.encrypted";

                    EncryptionType oldEncryption = Encryption;

                    CryptoStatus status;

                    try
                    {
                        Encryption = EncryptionType.Encrypting;

                        using (FileStream fInput = new(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                        using (FileStream fOutput = new(newFile, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
                        using (CryptoStream cstream = new(fOutput, encryption.CreateEncryptor(), CryptoStreamMode.Write))
                        {
                            fOutput.SetLength(0);

                            byte[] header = Encoding.UTF8.GetBytes($"{(int)encryption.GetType()}\n");

                            fOutput.Write(header, 0, header.Length);

                            fOutput.Flush();

                            byte[] buffer = new byte[BufferSize];

                            int readBytes;

                            float offset = 0;

                            while ((readBytes = fInput.Read(buffer, 0, buffer.Length)) > 0)
                            {
                                if (CryptoTask.IsCancellationRequested)
                                {
                                    break;
                                }
                                else if (CryptoTask.IsPauseRequested)
                                {
                                    CryptoTask.Pause();

                                    if (CryptoTask.IsCancellationRequested)
                                    {
                                        break;
                                    }
                                }

                                offset += readBytes;

                                Progress = (offset / fInput.Length * 100).ToString("0.##\\%");

                                cstream.Write(buffer, 0, readBytes);

                                CryptoTask.Sleep(FileWriteDelay);
                            }

                            cstream.FlushFinalBlock();
                        }

                        if (!CryptoTask.IsCancellationRequested)
                        {
                            if (replaceFile)
                            {
                                File.Delete(FullPath);

                                File.Move(newFile, FullPath);
                            }

                            UpdateEncryption();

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

                        return new(status, "Operation Completed");
                    }
                    catch (Exception ex)
                    {
                        if (File.Exists(newFile))
                        {
                            File.Delete(newFile);
                        }

                        UpdateEncryption();

                        return new(CryptoStatus.Failed, CryptoTask.IsCancellationRequested
                            ? null
                            : ex);
                    }
                    finally
                    {
                        RunningCryptoOperation = false;

                        Progress = null;
                    }
                }, callback, state);

                CryptoTask.Start();

                return CryptoTask;
            }

            return null;
        }

        public IAsyncResult BeginDecrypt(IEncryption encryption, bool replaceFile = false, AsyncCallback callback = null, object state = null)
        {
            if (encryption != null)
            {
                RunningCryptoOperation = true;

                CryptoTask?.Dispose();

                CryptoTask = new(this, () =>
                {
                    string newFile = $"{FullPath}.decrypted";

                    EncryptionType oldEncryption = Encryption;

                    CryptoStatus status;

                    try
                    {
                        Encryption = EncryptionType.Decrypting;

                        using (FileStream fInput = new(FullPath, FileMode.Open, FileAccess.Read, FileShare.None))
                        using (FileStream fOutput = new(newFile, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None))
                        using (CryptoStream cstream = new(fInput, encryption.CreateDecryptor(), CryptoStreamMode.Read))
                        {
                            fOutput.SetLength(0);

                            fInput.Seek(contentOffset, SeekOrigin.Begin);

                            byte[] buffer = new byte[BufferSize];

                            int readBytes;

                            float offset = 0;

                            while ((readBytes = cstream.Read(buffer, 0, buffer.Length)) > 0)
                            {
                                if (CryptoTask.IsCancellationRequested)
                                {
                                    break;
                                }
                                else if (CryptoTask.IsPauseRequested)
                                {
                                    CryptoTask.Pause();

                                    if (CryptoTask.IsCancellationRequested)
                                    {
                                        break;
                                    }
                                }

                                offset += readBytes;

                                Progress = (offset / fInput.Length * 100).ToString("0.##\\%");

                                fOutput.Write(buffer, 0, readBytes);

                                CryptoTask.Sleep(FileWriteDelay);
                            }
                        }

                        if (!CryptoTask.IsCancellationRequested)
                        {
                            if (replaceFile)
                            {
                                File.Delete(FullPath);

                                File.Move(newFile, FullPath);
                            }

                            UpdateEncryption();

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

                        return new(status, "Operation Completed");
                    }
                    catch (Exception ex)
                    {
                        if (File.Exists(newFile))
                        {
                            File.Delete(newFile);
                        }

                        UpdateEncryption();

                        return new(CryptoStatus.Failed, CryptoTask.IsCancellationRequested
                            ? null
                            : ex);
                    }
                    finally
                    {
                        RunningCryptoOperation = false;

                        Progress = null;
                    }
                }, callback, state);

                CryptoTask.Start();

                return CryptoTask;
            }

            return null;
        }

        public FileTaskResult<CryptoStatus> EndCrypto(IAsyncResult asyncResult)
        {
            return ((Task<FileTaskResult<CryptoStatus>>)asyncResult).Result;
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!disposed)
            {
                disposed = true;

                if (disposing)
                {

                }

                FileName = FileType = FullPath = null;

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
