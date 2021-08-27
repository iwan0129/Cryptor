using Cryptor.Models;
using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;

namespace Cryptor.Data
{
    internal class FileTask<T> : IAsyncResult, IDisposable
    {
        private Task<T> task;

        private bool disposed;

        public FileView FileView { get; private set; }

        public AsyncCallback Callback { get; private set; }

        public object State { get; private set; }

        public CancellationTokenSource TokenSource { get; private set; }

        public bool IsPauseRequested { get; set; }

        public TaskStatus Status => task?.Status ?? default;

        public T Result => task.Result;

        public bool IsCompleted => task.IsCompleted;

        public bool IsCancellationRequested => TokenSource.IsCancellationRequested;

        public WaitHandle AsyncWaitHandle => ((IAsyncResult)task).AsyncWaitHandle;

        public object AsyncState => task.AsyncState;

        public bool CompletedSynchronously => ((IAsyncResult)task).CompletedSynchronously;

        public FileTask(FileView fileSource, Func<T> func, AsyncCallback callback, object state)
        {
            FileView = fileSource;

            TokenSource = new();

            task = new((_) => func(), state, TokenSource.Token);

            Callback = callback;

            State = state;

            if (callback != null)
            {
                task.ContinueWith((task) => callback(task));
            }
        }

        ~FileTask()
        {
            Dispose(false);
        }

        public void Start()
        {
            task?.Start();
        }

        public void Cancel()
        {
            TokenSource?.Cancel();

            IsPauseRequested = false;
        }

        public void Sleep(int delay)
        {
            Stopwatch stopWatch = new();

            stopWatch.Start();

            while (stopWatch.ElapsedMilliseconds < delay)
            {
                if (IsCancellationRequested)
                {
                    break;
                }

                Thread.Sleep(1);
            }

            stopWatch.Stop();
        }

        public void Pause()
        {
            while (IsPauseRequested && !IsCancellationRequested)
            {
                Thread.Sleep(1);
            }
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!disposed)
            {
                disposed = true;

                IsPauseRequested = false;

                if (disposing)
                {
                    TokenSource?.Dispose();
                }

                TokenSource = null;

                FileView = null;

                task = null;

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
