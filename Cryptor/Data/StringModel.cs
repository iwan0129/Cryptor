using System;
using System.ComponentModel;

namespace Cryptor.Data
{
    internal delegate void OnDataChange(object sender, string data);

    internal class StringModel : IDisposable, INotifyPropertyChanged
    {
        private string data;

        private bool disposed;

        public event PropertyChangedEventHandler PropertyChanged;

        public event OnDataChange OnDataChangedEvent;

        public string Data
        {
            get => data;

            set
            {
                data = value;

                PropertyChanged?.BeginInvoke(this, new(nameof(Data)), null, null);

                OnDataChangedEvent?.BeginInvoke(this, value, null, null);
            }
        }

        public StringModel()
        {

        }

        ~StringModel()
        {
            Dispose(false);
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!disposed)
            {
                disposed = true;

                if (disposing)
                {

                }

                data = null;
            }
        }

        public void Dispose()
        {
            Dispose(true);

            GC.SuppressFinalize(this);
        }
    }
}