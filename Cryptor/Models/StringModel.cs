using System;
using System.ComponentModel;

namespace Cryptor.Models
{
    internal class StringModel : IDisposable, INotifyPropertyChanged
    {
        private string data;

        private bool disposed;

        public event PropertyChangedEventHandler PropertyChanged;

        public string Data
        {
            get => data;

            set
            {
                data = value;

                PropertyChanged?.BeginInvoke(this, new(nameof(Data)), null, null);
            }
        }

        public StringModel()
        {

        }

        ~StringModel()
        {
            Dispose(false);
        }

        public static implicit operator StringModel(string str)
        {
            return new()
            {
                Data = str
            };
        }

        public static implicit operator string(StringModel strModel)
        {
            return strModel.Data;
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