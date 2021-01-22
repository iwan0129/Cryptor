using Cryptor.Encryption;
using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using String = Cryptor.Converters.String;

namespace Cryptor.Pages
{
    /// <summary>
    /// Interaction logic for DataPage.xaml
    /// </summary>
    public partial class DataPage : Page
    {
        private IEncryption Encryption;

        private String Data = new String();

        public DataPage()
        {
            InitializeComponent();

            Encryption = new AES("1234567890");

            EncryptionTypeBox.ItemsSource = Enum.GetValues(typeof(EncryptionType));

            EncryptionTypeBox.SelectedIndex = 0;

            EncryptionKeyBox.Text = Encryption.GetKey();

            InputBox.Text = "Enter Data";
        }

        private void UpdateOutput(string data)
        {
            try
            {
                Data.Value = data;

                byte[] _data = Data.ToArray();

                if (EncryptBox?.IsChecked ?? false)
                {

                    Data.Write(Encryption.Apply(_data, 0, _data.Length));
                }
                else
                {
                    Data.Write(Encryption.Remove(_data, 0, _data.Length));
                }

                OutputBox.Text = Data.Value;
            }
            catch
            {
                OutputBox.Text = null;
            }
        }

        private void InputBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (EncryptionKeyBox.Text.Length < 8)
            {
                MessageBox.Show("The Encryption Key Cannot Be Less Than 8 Chars", "Error", MessageBoxButton.OK, MessageBoxImage.Error);

                OutputBox.Text = null;
            }
            else if (!string.IsNullOrEmpty(InputBox.Text) && Encryption != null)
            {
                UpdateOutput(InputBox.Text);
            }
            else
            {
                OutputBox.Text = null;
            }
        }

        private void InputBox_PreviewTextInput(object sender, TextCompositionEventArgs e)
        {
            try
            {
                if (Encryption.GetKey() != EncryptionKeyBox.Text)
                {
                    Encryption.ChangeKey(EncryptionKeyBox.Text);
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
            string oldKey = Encryption.GetKey();

            Encryption?.Dispose();

            switch ((EncryptionType)EncryptionTypeBox.SelectedItem)
            {
                case EncryptionType.AES:

                    Encryption = new AES(oldKey);

                    break;

                case EncryptionType.TripleDES:

                    Encryption = new TripleDES(oldKey);

                    break;

                case EncryptionType.XOR:

                    Encryption = new XOR(oldKey);

                    break;
            }

            if (!string.IsNullOrEmpty(InputBox.Text))
            {
                UpdateOutput(InputBox.Text);
            }
        }

        private void EncryptionKeyBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (EncryptionKeyBox.Text.Length >= 8 && Encryption.GetKey() != EncryptionKeyBox.Text)
            {
                Encryption.ChangeKey(EncryptionKeyBox.Text);

                if (!string.IsNullOrEmpty(InputBox.Text))
                {
                    UpdateOutput(InputBox.Text);
                }
            }
            else
            {
                OutputBox.Text = null;
            }
        }

        private void EncryptBox_Click(object sender, RoutedEventArgs e)
        {
            if (DecryptBox?.IsChecked ?? false)
            {
                InputBox.Text = OutputBox.Text = null;
            }

            EncryptBox.IsChecked = true;

            DecryptBox.IsChecked = false;
        }

        private void DecryptBox_Click(object sender, RoutedEventArgs e)
        {
            if (EncryptBox?.IsChecked ?? false)
            {
                InputBox.Text = OutputBox.Text = null;
            }

            EncryptBox.IsChecked = false;

            DecryptBox.IsChecked = true;
        }
    }
}
