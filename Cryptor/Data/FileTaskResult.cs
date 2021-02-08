using System;

namespace Cryptor.Data
{
    internal class FileTaskResult<T> : EventArgs
    {
        public T Result { get; set; }

        public object Data { get; set; }

        public FileTaskResult(T result, object data = null)
        {
            Result = result;

            Data = data;
        }
    }
}