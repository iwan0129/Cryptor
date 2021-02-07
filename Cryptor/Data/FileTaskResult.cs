using System;

namespace Cryptor.Data
{
    internal class FileTaskResult<T> : EventArgs
    {
        public T Result { get; set; }

        public string Data { get; set; }

        public FileTaskResult(T result, string data = null)
        {
            Result = result;

            Data = data;
        }
    }
}