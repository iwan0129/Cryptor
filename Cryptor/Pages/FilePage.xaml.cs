using Cryptor.Data;
using Cryptor.Encryption;
using Cryptor.Tools;
using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace Cryptor.Pages
{
    /// <summary>
    /// Interaction logic for FilePage.xaml
    /// </summary>
    public partial class FilePage : Page
    {
        private const string PauseCryptoTask = "Pause CryptoTask";
        private const string ResumeCryptoTask = "Resume CryptoTask";
        private const string EncryptFiles = "Encrypt Files";
        private const string DecryptFiles = "Decrypt Files";

        private readonly OpenFileDialog OFD = new()
        {
            Multiselect = true
        };

        private static readonly Key[] AllowedKeys =
        {
            Key.NumPad0,
            Key.NumPad1,
            Key.NumPad2,
            Key.NumPad3,
            Key.NumPad4,
            Key.NumPad5,
            Key.NumPad6,
            Key.NumPad7,
            Key.NumPad8,
            Key.NumPad9,
            Key.Back,
            Key.Left,
            Key.Right
        };

        private readonly List<FileView> Files;

        private IEncryption Encryption;

        public FilePage()
        {
            InitializeComponent();

            Encryption = new AES("12344123123213");

            EncryptionKeyBox.Text = Encryption.GetKey();

            FileWriteDelayBox.Text = $"{FileView.FileWriteDelay} ms";

            EncryptionTypeBox.ItemsSource = new EncryptionType[]
            {
                EncryptionType.AES,
                EncryptionType.TripleDES
            };

            EncryptionTypeBox.SelectedIndex = 0;

            ReplaceFileBox.IsChecked = true;

            BufferSizeBox.Text = FileView.BufferSize.ToString();

            Files = new();

            FileGrid.ItemsSource = Files;
        }

        private void OnEncryptOperation(IAsyncResult asyncResult)
        {
            FileView file = (FileView)asyncResult.AsyncState;

            try
            {
                FileTaskResult<CryptoStatus> taskResult = file.EndCrypto(asyncResult);

                switch (taskResult.Result)
                {
                    case CryptoStatus.Failed:

                        MessageBox.Show(((Exception)taskResult.Data).Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);

                        break;
                }
            }
            catch
            {

            }
        }

        private void OnDecryptOperation(IAsyncResult asyncResult)
        {
            FileView file = (FileView)asyncResult.AsyncState;

            try
            {
                FileTaskResult<CryptoStatus> taskResult = file.EndCrypto(asyncResult);

                switch (taskResult.Result)
                {
                    case CryptoStatus.Failed:

                        MessageBox.Show(((Exception)taskResult.Data).Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);

                        break;
                }
            }
            catch
            {

            }
        }

        private void AddFilesButton_Click(object sender, RoutedEventArgs e)
        {
            if (OFD.ShowDialog() ?? false)
            {
                Dispatcher.BeginInvoke((Action)(() =>
                {
                    foreach (string filePath in OFD.FileNames)
                    {
                        Files.Add(new(filePath));
                    }

                    FileGrid.CommitEdit(DataGridEditingUnit.Row, true);

                    FileGrid.Items.Refresh();

                    FileGrid.Items.RefreshSortDescriptions();
                }), DispatcherPriority.Background);
            }
        }

        private void RemoveFilesButton_Click(object sender, RoutedEventArgs e)
        {
            Dispatcher.BeginInvoke((Action)(() =>
            {
                foreach (FileView file in FileGrid.SelectedItems.ToArray<FileView>())
                {
                    Files.Remove(file);

                    file.Dispose();
                }

                FileGrid.CommitEdit(DataGridEditingUnit.Row, true);

                FileGrid.Items.Refresh();

                FileGrid.Items.RefreshSortDescriptions();
            }), DispatcherPriority.Background);
        }

        private void EncryptFilesButton_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (Encryption.GetKey() != EncryptionKeyBox.Text)
                {
                    Encryption.ChangeKey(EncryptionKeyBox.Text);
                }

                if (string.IsNullOrEmpty(BufferSizeBox.Text))
                {
                    MessageBox.Show("Please Enter Valid Buffer Size", "Error", MessageBoxButton.OK, MessageBoxImage.Error);

                    return;
                }

                foreach (FileView file in FileGrid.SelectedItems.ToArray<FileView>())
                {
                    if (!file.RunningCryptoOperation)
                    {
                        if (!file.IsEncrypted())
                        {
                            file.BeginEncrypt(Encryption, ReplaceFileBox.IsChecked ?? false, OnEncryptOperation, file);
                        }
                        else if (file.Encryption == Encryption.GetType())
                        {
                            file.BeginDecrypt(Encryption, ReplaceFileBox.IsChecked ?? false, OnDecryptOperation, file);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void EncryptionTypeBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            try
            {
                string oldKey = Encryption.GetKey() ?? EncryptionKeyBox.Text;

                Encryption?.Dispose();

                switch ((EncryptionType)EncryptionTypeBox.SelectedItem)
                {
                    case EncryptionType.AES:

                        Encryption = new AES(oldKey);

                        break;

                    case EncryptionType.TripleDES:

                        Encryption = new TripleDES(oldKey);

                        break;
                }
            }
            catch
            {
                EncryptionTypeBox.SelectedItem = e.RemovedItems[0];
            }
        }

        private void EncryptionKeyBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (EncryptionKeyBox.Text.Length >= 8 && Encryption.GetKey() != EncryptionKeyBox.Text)
            {
                Encryption.ChangeKey(EncryptionKeyBox.Text);
            }
        }

        private void FileGrid_PreviewMouseUp(object sender, MouseButtonEventArgs e)
        {
            FileGrid.Focus();
        }

        private void BufferSizeBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (int.TryParse(BufferSizeBox.Text, out int bufferSize))
            {
                if (bufferSize > 0)
                {
                    FileView.BufferSize = bufferSize;
                }
                else
                {
                    MessageBox.Show("Please Enter Buffer Size Bigger than 0", "Error", MessageBoxButton.OK, MessageBoxImage.Error);

                    BufferSizeBox.Text = null;
                }
            }
        }

        private void BufferSizeBox_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (!char.IsDigit(e.Key.ToChar()) && !e.Key.EqualsOneOf(AllowedKeys))
            {
                e.Handled = true;
            }
        }

        private void CancelCryptoTaskButton_Click(object sender, RoutedEventArgs e)
        {
            foreach (FileView file in FileGrid.SelectedItems.ToArray<FileView>())
            {
                try
                {
                    if (file.RunningCryptoOperation)
                    {
                        file.CryptoTask.Cancel();
                    }
                }
                catch
                {

                }
            }
        }

        private void FileWriteDelayBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (!string.IsNullOrEmpty(FileWriteDelayBox.Text) && int.TryParse(FileWriteDelayBox.Text, out int delay))
            {
                FileView.FileWriteDelay = delay;
            }
        }

        private void FileWriteDelayBox_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (!char.IsDigit(e.Key.ToChar()) && !e.Key.EqualsOneOf(AllowedKeys))
            {
                e.Handled = true;
            }
        }

        private void FileWriteDelayBox_LostFocus(object sender, RoutedEventArgs e)
        {
            FileWriteDelayBox.Text += " ms";
        }

        private void FileWriteDelayBox_GotFocus(object sender, RoutedEventArgs e)
        {
            FileWriteDelayBox.Text = FileWriteDelayBox.Text.Replace(" ms", null);
        }

        private void PauseCryptoTaskButton_Click(object sender, RoutedEventArgs e)
        {
            foreach (FileView file in FileGrid.SelectedItems.ToArray<FileView>())
            {
                if (file.RunningCryptoOperation)
                {
                    file.CryptoTask.IsPauseRequested = !file.CryptoTask.IsPauseRequested;
                }
            }
        }

        private void ContextMenu_Opened(object sender, RoutedEventArgs e)
        {
            if (FileGrid.SelectedItem is FileView _file && _file != null)
            {
                if (_file.CryptoTask != null)
                {
                    PauseCryptoTaskButton.Header = _file.CryptoTask.IsPauseRequested ? ResumeCryptoTask : PauseCryptoTask;
                }

                EncryptFilesButton.Header = _file.IsEncrypted() ? DecryptFiles : EncryptFiles;

                if (EncryptFilesButton.Visibility != Visibility.Visible || RemoveFilesButton.Visibility != Visibility.Visible)
                {
                    EncryptFilesButton.Visibility = RemoveFilesButton.Visibility = Visibility.Visible;
                }
            }
            else if (EncryptFilesButton.Visibility != Visibility.Hidden || RemoveFilesButton.Visibility != Visibility.Hidden)
            {
                EncryptFilesButton.Visibility = RemoveFilesButton.Visibility = Visibility.Hidden;
            }

            foreach (FileView file in FileGrid.SelectedItems.ToArray<FileView>())
            {
                if (file.RunningCryptoOperation)
                {
                    PauseCryptoTaskButton.Visibility = CancelCryptoTaskButton.Visibility = Visibility.Visible;

                    return;
                }
            }

            if (CancelCryptoTaskButton.Visibility != Visibility.Hidden || PauseCryptoTaskButton.Visibility != Visibility.Hidden)
            {
                PauseCryptoTaskButton.Visibility = CancelCryptoTaskButton.Visibility = Visibility.Hidden;
            }
        }
    }
}
