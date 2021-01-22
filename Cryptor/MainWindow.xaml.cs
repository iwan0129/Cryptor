using Cryptor.Pages;
using System.Windows;

namespace Cryptor
{
    /// <summary>
    /// Interaction logic for MainWindow.xaml
    /// </summary>
    public partial class MainWindow : Window
    {
        private readonly DataPage DataPage;

        public MainWindow()
        {
            InitializeComponent();

            DataPage = new DataPage();
        }

        private void DataPageButton_Click(object sender, RoutedEventArgs e)
        {
            FrameView.Content = DataPage;
        }
    }
}
