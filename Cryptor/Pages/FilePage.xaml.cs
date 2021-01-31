using Cryptor.Data;
using Cryptor.Encryption;
using Cryptor.Tools;
using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace Cryptor.Pages
{
    /// <summary>
    /// Interaction logic for FilePage.xaml
    /// </summary>
    public partial class FilePage : Page
    {
        private readonly OpenFileDialog OFD = new OpenFileDialog()
        {
            Multiselect = true
        };

        private readonly List<FileView> FileView;

        private IFileEncryption Encryption;

        public FilePage()
        {
            InitializeComponent();

            Encryption = new AES("12344123123213");

            EncryptionKeyBox.Text = Encryption.GetKey();

            EncryptionTypeBox.ItemsSource = new EncryptionType[]
            {
                EncryptionType.AES,
                EncryptionType.TripleDES
            };

            EncryptionTypeBox.SelectedIndex = 0;

            ReplaceFileBox.IsChecked = true;

            FileView = new List<FileView>();

            FileGrid.ItemsSource = FileView;
        }

        private void OnEncryptOperation(IAsyncResult asyncResult)
        {
            FileView file = (FileView)asyncResult.AsyncState;

            try
            {
                switch (file.EndCrypto(asyncResult))
                {
                    case CryptoStatus.Failed:

                        MessageBox.Show("Unable To Encrypt File", "Error", MessageBoxButton.OK, MessageBoxImage.Error);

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
                switch (file.EndCrypto(asyncResult))
                {
                    case CryptoStatus.Failed:

                        MessageBox.Show("Unable To Decrypt File", "Error", MessageBoxButton.OK, MessageBoxImage.Error);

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
                foreach (string filePath in OFD.FileNames)
                {
                    FileView.Add(new FileView(filePath));
                }

                Dispatcher.BeginInvoke((Action)(() =>
                {
                    FileGrid.CommitEdit(DataGridEditingUnit.Row, true);

                    FileGrid.Items.Refresh();
                }), DispatcherPriority.Background);
            }
        }

        private void RemoveFilesButton_Click(object sender, RoutedEventArgs e)
        {
            foreach (FileView file in FileGrid.SelectedItems.ToArray<FileView>())
            {
                FileView.Remove(file);
            }

            Dispatcher.BeginInvoke((Action)(() =>
            {
                FileGrid.CommitEdit(DataGridEditingUnit.Row, true);

                FileGrid.Items.Refresh();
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

                foreach (FileView file in FileGrid.SelectedItems.ToArray<FileView>())
                {
                    if (!file.RunningCryptoOperation && !file.IsEncrypted())
                    {
                        file.BeginEncrypt(Encryption, ReplaceFileBox.IsChecked ?? false, OnEncryptOperation, file);
                    }
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void DecryptFilesButton_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (Encryption.GetKey() != EncryptionKeyBox.Text)
                {
                    Encryption.ChangeKey(EncryptionKeyBox.Text);
                }

                foreach (FileView file in FileGrid.SelectedItems.ToArray<FileView>())
                {
                    if (!file.RunningCryptoOperation && file.IsEncrypted())
                    {
                        file.BeginDecrypt(Encryption, ReplaceFileBox.IsChecked ?? false, OnDecryptOperation, file);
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

        private void FileGrid_PreviewMouseUp(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            FileGrid.Focus();
        }
    }
}
