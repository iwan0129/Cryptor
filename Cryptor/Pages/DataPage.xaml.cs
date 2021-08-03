using Cryptor.Encryption;
using Cryptor.Interfaces;
using Cryptor.Models;
using System;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace Cryptor.Pages
{
    /// <summary>
    /// Interaction logic for DataPage.xaml
    /// </summary>
    public partial class DataPage : Page, IDisposable
    {
        private IEncryption encryption;

        private bool disposed;

        private StringModel inputModel = new();
        private StringModel outputModel = new();

        public DataPage()
        {
            InitializeComponent();

            encryption = new AES("1234567890");

            EncryptionTypeBox.ItemsSource = new EncryptionType[]
            {
                EncryptionType.AES,
                EncryptionType.TripleDES,
                EncryptionType.XOR,
                EncryptionType.SHA256
            };

            EncryptionTypeBox.SelectedIndex = 0;

            EncryptionKeyBox.Text = encryption.GetKey();

            InputBox.DataContext = inputModel;

            OutputBox.DataContext = outputModel;

            InputBox.Text = "Enter Data";
        }

        ~DataPage()
        {
            Dispose(false);
        }

        private void UpdateOutput()
        {
            try
            {
                byte[] bytes = (EncryptBox?.IsChecked ?? false)
                    ? Encoding.UTF8.GetBytes(inputModel)
                    : Convert.FromBase64String(inputModel);

                outputModel.Data = encryption.GetType() switch
                {
                    EncryptionType.SHA256 => BitConverter
                    .ToString(encryption.Apply(bytes, 0, bytes.Length))
                    .Replace("-", null),
                    _ => (EncryptBox?.IsChecked ?? false)
                    ? Convert.ToBase64String(encryption.Apply(bytes, 0, bytes.Length))
                    : Encoding.UTF8.GetString(encryption.Remove(bytes, 0, bytes.Length))
                };
            }
            catch
            {
                outputModel.Data = null;
            }
        }

        private void InputBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (EncryptionKeyBox.Text.Length < 8)
            {
                MessageBox.Show("The Encryption Key Cannot Be Less Than 8 Chars", "Error", MessageBoxButton.OK, MessageBoxImage.Error);

                outputModel.Data = null;
            }
            if (!string.IsNullOrEmpty(inputModel.Data) && encryption != null)
            {
                UpdateOutput();
            }
            else
            {
                outputModel.Data = null;
            }
        }

        private void InputBox_PreviewTextInput(object sender, TextCompositionEventArgs e)
        {
            try
            {
                if (encryption.GetKey() != EncryptionKeyBox.Text)
                {
                    encryption.ChangeKey(EncryptionKeyBox.Text);
                }
            }
            catch (Exception ex)
            {
                e.Handled = true;

                MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void EncryptionTypeBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            try
            {
                string oldKey = encryption.GetKey() ?? EncryptionKeyBox.Text;

                encryption?.Dispose();

                switch ((EncryptionType)EncryptionTypeBox.SelectedItem)
                {
                    case EncryptionType.SHA256:

                        DecryptBox.IsChecked = DecryptBox.IsEnabled = EncryptionKeyBox.IsEnabled = false;

                        EncryptBox.IsChecked = true;

                        break;

                    default:

                        if (!DecryptBox.IsEnabled)
                        {
                            DecryptBox.IsEnabled = true;
                        }

                        if (!EncryptionKeyBox.IsEnabled)
                        {
                            EncryptionKeyBox.IsEnabled = true;
                        }

                        break;
                }

                switch ((EncryptionType)EncryptionTypeBox.SelectedItem)
                {
                    case EncryptionType.AES:

                        encryption = new AES(oldKey);

                        break;

                    case EncryptionType.TripleDES:

                        encryption = new TripleDES(oldKey);

                        break;

                    case EncryptionType.XOR:

                        encryption = new XOR(oldKey);

                        break;

                    case EncryptionType.SHA256:

                        encryption = new SHA256();

                        break;
                }

                if (!string.IsNullOrEmpty(inputModel.Data))
                {
                    UpdateOutput();
                }
            }
            catch
            {
                EncryptionTypeBox.SelectedItem = e.RemovedItems[0];
            }
        }

        private void EncryptionKeyBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (EncryptionKeyBox.Text.Length >= 8 && encryption.GetKey() != EncryptionKeyBox.Text)
            {
                encryption.ChangeKey(EncryptionKeyBox.Text);

                if (!string.IsNullOrEmpty(inputModel.Data))
                {
                    UpdateOutput();
                }
            }
            else
            {
                switch (encryption.GetType())
                {
                    case EncryptionType.SHA256:

                        break;

                    default:

                        outputModel.Data = null;

                        break;
                }
            }
        }

        private void EncryptBox_Click(object sender, RoutedEventArgs e)
        {
            if (DecryptBox?.IsChecked ?? false)
            {
                inputModel.Data = outputModel.Data = null;
            }

            EncryptBox.IsChecked = true;

            DecryptBox.IsChecked = false;
        }

        private void DecryptBox_Click(object sender, RoutedEventArgs e)
        {
            if (EncryptBox?.IsChecked ?? false)
            {
                inputModel.Data = outputModel.Data = null;
            }

            EncryptBox.IsChecked = false;

            DecryptBox.IsChecked = true;
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!disposed)
            {
                disposed = true;

                if (disposing)
                {
                    inputModel?.Dispose();

                    outputModel?.Dispose();
                }

                inputModel = outputModel = null;
            }
        }

        public void Dispose()
        {
            Dispose(true);

            GC.SuppressFinalize(this);
        }
    }
}