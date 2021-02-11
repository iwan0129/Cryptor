using System;
using System.Diagnostics;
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

        public bool IsPauseRequested { get; set; }

        public TaskStatus Status => Task?.Status ?? default;

        public T Result => Task.Result;

        public bool IsCompleted => Task.IsCompleted;

        public bool IsCancellationRequested => TokenSource.IsCancellationRequested;

        public WaitHandle AsyncWaitHandle => ((IAsyncResult)Task).AsyncWaitHandle;

        public object AsyncState => Task.AsyncState;

        public bool CompletedSynchronously => ((IAsyncResult)Task).CompletedSynchronously;

        public FileTask(FileView fileSource, Func<T> func, AsyncCallback callback, object state)
        {
            FileSource = fileSource;

            TokenSource = new();

            Task = new((_) => func(), state, TokenSource.Token);

            Callback = callback;

            State = state;

            if (callback != null)
            {
                Task.ContinueWith((task) => callback(task));
            }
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

            IsPauseRequested = false;
        }

        public void Sleep(int delay)
        {
            Stopwatch stopWatch = new Stopwatch();

            stopWatch.Start();

            while (stopWatch.ElapsedMilliseconds < delay)
            {
                if (TokenSource.IsCancellationRequested)
                {
                    break;
                }

                Thread.Sleep(1);
            }

            stopWatch.Stop();
        }

        public void Pause()
        {
            while (IsPauseRequested && !TokenSource.IsCancellationRequested)
            {
                Thread.Sleep(1);
            }
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!Disposed)
            {
                Disposed = true;

                IsPauseRequested = false;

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
