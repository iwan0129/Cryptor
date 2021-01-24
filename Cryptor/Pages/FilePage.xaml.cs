using Cryptor.Data;
using Cryptor.Encryption;
using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;

namespace Cryptor.Pages
{
    /// <summary>
    /// Interaction logic for FilePage.xaml
    /// </summary>
    public partial class FilePage : Page
    {
        private OpenFileDialog OFD = new OpenFileDialog();

        private List<FileView> FileView;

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

            FileView = new List<FileView>();

            FileGrid.ItemsSource = FileView;
        }

        private void AddFileButton_Click(object sender, RoutedEventArgs e)
        {
            if (OFD.ShowDialog() ?? false)
            {
                FileView.Add(new FileView(OFD.FileName));

                FileGrid.Items.Refresh();
            }
        }

        private void RemoveFileButton_Click(object sender, RoutedEventArgs e)
        {
            int index = FileGrid.SelectedIndex;

            if (index > -1)
            {
                FileView.RemoveAt(index);

                FileGrid.Items.Refresh();
            }
        }

        private void EncryptFileButton_Click(object sender, RoutedEventArgs e)
        {
            FileView file = (FileView)FileGrid.SelectedItem;

            if (file != null && Encryption != null)
            {
                try
                {
                    if (Encryption.GetKey() != EncryptionKeyBox.Text)
                    {
                        Encryption.ChangeKey(EncryptionKeyBox.Text);
                    }

                    file.BeginEncrypt(Encryption, null, null);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }

        private void DecryptFileButton_Click(object sender, RoutedEventArgs e)
        {
            FileView file = (FileView)FileGrid.SelectedItem;

            if (file != null && Encryption != null)
            {
                try
                {
                    if (Encryption.GetKey() != EncryptionKeyBox.Text)
                    {
                        Encryption.ChangeKey(EncryptionKeyBox.Text);
                    }

                    file.BeginDecrypt(Encryption, null, null);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                }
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
    }
}
