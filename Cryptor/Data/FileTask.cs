using System;
using System.Threading;
using System.Threading.Tasks;

namespace Cryptor.Data
{
    internal class FileTask<T> : IAsyncResult, IDisposable
    {
        private Task<T> Task;

        private bool Disposed;

        public FileView FileSource { get; private set; }

        public AsyncCallback Callback { get; private set; }

        public object State { get; private set; }

        public CancellationTokenSource TokenSource { get; private set; }

        public TaskStatus Status => Task?.Status ?? default;

        public T Result => Task.Result;

        public bool IsCompleted => Task.IsCompleted;

        public WaitHandle AsyncWaitHandle => ((IAsyncResult)Task).AsyncWaitHandle;

        public object AsyncState => Task.AsyncState;

        public bool CompletedSynchronously => ((IAsyncResult)Task).CompletedSynchronously;

        public FileTask(FileView fileSource, Func<T> action, AsyncCallback callback, object state)
        {
            FileSource = fileSource;

            TokenSource = new CancellationTokenSource();

            Task = new Task<T>((_) => action(), state, TokenSource.Token);

            if (callback != null)
            {
                Callback = callback;

                Task.ContinueWith((task) => callback(task));
            }

            State = state;
        }

        ~FileTask()
        {
            Dispose(false);
        }

        public void Start()
        {
            Task?.Start();
        }

        public void Cancel()
        {
            TokenSource?.Cancel();
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!Disposed)
            {
                Disposed = true;

                if (disposing)
                {
                    TokenSource?.Dispose();
                }

                TokenSource = null;

                FileSource = null;

                Task = null;

                Callback = null;

                State = null;
            }
        }

        public void Dispose()
        {
            Dispose(true);

            GC.SuppressFinalize(this);
        }
    }
}
