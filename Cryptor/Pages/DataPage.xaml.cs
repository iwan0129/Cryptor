using Cryptor.Encryption;
using System;
using System.Linq;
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

            EncryptionTypeBox.ItemsSource = new EncryptionType[]
            {
                EncryptionType.AES,
                EncryptionType.TripleDES,
                EncryptionType.XOR,
                EncryptionType.SHA256
            };

            EncryptionTypeBox.SelectedIndex = 0;

            EncryptionKeyBox.Text = Encryption.GetKey();

            InputBox.Text = "Enter Data";
        }

        private void UpdateOutput(string data)
        {
            try
            {
                switch (Encryption.GetType())
                {
                    case EncryptionType.SHA256:
                        {
                            Data.Value = data;

                            byte[] _data = Data.ToArray();

                            Data.Value = BitConverter.ToString(Encryption.Apply(_data, 0, _data.Length)).Replace("-", null);
                        }
                        break;

                    default:
                        {
                            Data.Value = data;

                            byte[] _data = Data.ToArray();

                            _data = EncryptBox?.IsChecked ?? false
                                ? Encryption.Apply(_data, 0, _data.Length)
                                : Encryption.Remove(_data, 0, _data.Length);

                            Data.Write(_data);
                        }
                        break;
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
            try
            {
                string oldKey = Encryption.GetKey() ?? EncryptionKeyBox.Text;

                Encryption?.Dispose();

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

                        Encryption = new AES(oldKey);

                        break;

                    case EncryptionType.TripleDES:

                        Encryption = new TripleDES(oldKey);

                        break;

                    case EncryptionType.XOR:

                        Encryption = new XOR(oldKey);

                        break;

                    case EncryptionType.SHA256:

                        Encryption = new SHA256();

                        break;
                }

                if (!string.IsNullOrEmpty(InputBox.Text))
                {
                    UpdateOutput(InputBox.Text);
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

                if (!string.IsNullOrEmpty(InputBox.Text))
                {
                    UpdateOutput(InputBox.Text);
                }
            }
            else
            {
                switch (Encryption.GetType())
                {
                    case EncryptionType.SHA256:
                        break;

                    default:

                        OutputBox.Text = null;

                        break;
                }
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
