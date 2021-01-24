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

        private readonly FilePage FilePage;

        public MainWindow()
        {
            InitializeComponent();

            DataPage = new DataPage();

            FilePage = new FilePage();
        }

        private void DataPageButton_Click(object sender, RoutedEventArgs e)
        {
            FrameView.Content = DataPage;
        }

        private void FilePageButton_Click(object sender, RoutedEventArgs e)
        {
            FrameView.Content = FilePage;
        }
    }
}
