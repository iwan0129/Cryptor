using System.Text;

namespace Cryptor.Converters
{
    internal struct String
    {
        private string value;

        public int Length;
        public int Offset;

        public Char[] Data { get; private set; }

        public string Value
        {
            get => value;

            set
            {
                this.value = value;

                if (value != null)
                {
                    Data = new Char[value.Length];

                    Length = Data.Length;

                    Offset = 0;

                    for (int offset = 0; offset < Length; offset++)
                    {
                        Data[offset] = new Char(value[offset]);
                    }
                }
                else
                {
                    Data = null;

                    Length = 0;

                    Offset = 0;
                }
            }
        }

        public String(string data, int offset, int length, bool rawData = false, char separator = '-') : this()
        {
            if (!rawData)
            {
                value = data.Substring(offset, length - offset);

                Data = new Char[value.Length];

                Length = Data.Length;

                for (int _offset = 0; _offset < Data.Length; _offset++)
                {
                    Data[_offset].Value = data[offset++];
                }
            }
            else
            {
                string[] bytes = data.Substring(offset, length - offset).Split(separator);

                offset = 0;

                Data = new Char[bytes.Length / Char.Size];

                Length = Data.Length;

                for (int _offset = 0; _offset < Data.Length; _offset++)
                {
                    Data[_offset].Write(byte.Parse(bytes[offset++]), byte.Parse(bytes[offset++]));
                }

                value = ToString();
            }
        }

        public String(string data, bool rawData = false, char separator = '-') : this(data, 0, data.Length, rawData, separator)
        {

        }

        public String(StringBuilder data, int offset, int length, bool rawData = false, char separator = '-') : this()
        {
            if (!rawData)
            {
                value = data.ToString(offset, length - offset);

                Data = new Char[value.Length];

                Length = Data.Length;

                for (int _offset = 0; _offset < Data.Length; _offset++)
                {
                    Data[_offset].Value = data[offset++];
                }
            }
            else
            {
                string[] bytes = data.ToString(offset, length - offset).Split(separator);

                offset = 0;

                Data = new Char[bytes.Length / Char.Size];

                Length = Data.Length;

                for (int _offset = 0; _offset < Data.Length; _offset++)
                {
                    Data[_offset].Write(byte.Parse(bytes[offset++]), byte.Parse(bytes[offset++]));
                }

                value = ToString();
            }
        }

        public String(StringBuilder data, bool rawData = false, char separator = '-') : this(data, 0, data.Length, rawData, separator)
        {

        }

        public String(object data, bool rawData = false, char separator = '-') : this()
        {
            if (!rawData)
            {
                value = data.ToString();

                Data = new Char[value.Length];

                Length = Data.Length;

                for (int offset = 0; offset < value.Length; offset++)
                {
                    Data[offset].Value = value[offset];
                }
            }
            else
            {
                string[] bytes = data.ToString().Split(separator);

                Data = new Char[bytes.Length / Char.Size];

                Length = Data.Length;

                int _offset = 0;

                for (int offset = 0; offset < Data.Length; offset++)
                {
                    Data[offset].Write(byte.Parse(bytes[_offset++]), byte.Parse(bytes[_offset++]));
                }

                value = ToString();
            }
        }

        public String(byte[] data, int offset, int length) : this()
        {
            Data = new Char[(length - offset) / Char.Size];

            Length = Data.Length;

            for (int _offset = 0; _offset < Data.Length; _offset++)
            {
                Data[_offset].Write(data[offset++], data[offset++]);
            }

            value = ToString();
        }

        public String(byte[] data) : this(data, 0, data.Length)
        {
        }

        public static bool operator !=(String d1, String d2)
        {
            return d1.Data != d2.Data;
        }

        public static bool operator ==(String d1, String d2)
        {
            return d1.Data == d2.Data;
        }

        public void Write(string data, int offset, int length, bool rawData = false, char separator = '-')
        {
            if (!rawData)
            {
                value = data.Substring(offset, length - offset);

                Data = new Char[value.Length];

                Length = Data.Length;

                for (int _offset = 0; _offset < Data.Length; _offset++)
                {
                    Data[_offset].Value = data[offset++];
                }
            }
            else
            {
                string[] bytes = data.Substring(offset, length - offset).Split(separator);

                offset = 0;

                Data = new Char[bytes.Length / Char.Size];

                Length = Data.Length;

                for (int _offset = 0; _offset < Data.Length; _offset++)
                {
                    Data[_offset].Write(byte.Parse(bytes[offset++]), byte.Parse(bytes[offset++]));
                }

                value = ToString();
            }
        }

        public void Write(string data, bool rawData = false, char separator = '-')
        {
            Write(data, 0, data.Length, rawData, separator);
        }

        public void Write(StringBuilder data, int offset, int length, bool rawData = false, char separator = '-')
        {
            if (!rawData)
            {
                value = data.ToString(offset, length - offset);

                Data = new Char[value.Length];

                Length = Data.Length;

                for (int _offset = 0; _offset < length; _offset++)
                {
                    Data[_offset].Value = data[offset++];
                }
            }
            else
            {
                string[] bytes = data.ToString(offset, length - offset).Split(separator);

                offset = 0;

                Data = new Char[bytes.Length / Char.Size];

                Length = Data.Length;

                for (int _offset = 0; _offset < Data.Length; _offset++)
                {
                    Data[_offset].Write(byte.Parse(bytes[offset++]), byte.Parse(bytes[offset++]));
                }

                value = ToString();
            }
        }

        public void Write(StringBuilder data, bool rawData = false, char separator = '-')
        {
            Write(data, 0, data.Length, rawData, separator);
        }

        public void Write(object data, bool rawData = false, char separator = '-')
        {
            if (!rawData)
            {
                value = data.ToString();

                Data = new Char[value.Length];

                Length = Data.Length;

                for (int offset = 0; offset < value.Length; offset++)
                {
                    Data[offset].Value = value[offset];
                }
            }
            else
            {
                string[] bytes = data.ToString().Split(separator);

                Data = new Char[bytes.Length / Char.Size];

                Length = Data.Length;

                int _offset = 0;

                for (int offset = 0; offset < Data.Length; offset++)
                {
                    Data[offset].Write(byte.Parse(bytes[_offset++]), byte.Parse(bytes[_offset++]));
                }

                value = ToString();
            }
        }

        public void Write(byte[] data, int offset, int length)
        {
            Data = new Char[(length - offset) / Char.Size];

            Length = Data.Length;

            for (int _offset = 0; _offset < Data.Length; _offset++)
            {
                Data[_offset].Write(data[offset++], data[offset++]);
            }

            value = ToString();
        }

        public void Write(byte[] data)
        {
            Write(data, 0, data.Length);
        }

        public override bool Equals(object obj)
        {
            return base.Equals(obj);
        }

        public override int GetHashCode()
        {
            return base.GetHashCode();
        }

        public byte[] ToArray()
        {
            return ToArray(Offset, Length);
        }

        public byte[] ToArray(int offset, int length)
        {
            byte[] data = new byte[(length - offset) * Char.Size];

            int _offset = 0;

            for (; offset < length; offset++)
            {
                data[_offset++] = Data[offset].B0;

                data[_offset++] = Data[offset].B1;
            }

            return data;
        }

        public string ToRawString(char separator = '-')
        {
            return ToRawString(Offset, Length, separator);
        }

        public string ToRawString(int offset, int length, char separator = '-')
        {
            StringBuilder stringBuilder = new();

            for (; offset < length; offset++)
            {
                stringBuilder.Append(Data[offset].B0).Append(separator).Append(Data[offset].B1);

                if (offset < Length - 1)
                {
                    stringBuilder.Append(separator);
                }
            }

            return stringBuilder.ToString();
        }

        public override string ToString()
        {
            char[] data = new char[Length - Offset];

            int _offset = 0;

            for (int offset = Offset; offset < Length; offset++)
            {
                data[_offset++] = Data[offset].Value;
            }

            return new string(data, 0, _offset);
        }
    }
}