using System.Runtime.InteropServices;

namespace Cryptor.Converters
{
    [StructLayout(LayoutKind.Explicit)]
    internal struct Char
    {
        [FieldOffset(0)]
        public char Value;

        [FieldOffset(0)]
        public byte B0;

        [FieldOffset(1)]
        public byte B1;

        public const int Size = 2;

        public static bool operator ==(Char c1, Char c2)
        {
            return c1.Value == c2.Value;
        }

        public static bool operator !=(Char c1, Char c2)
        {
            return c1.Value != c2.Value;
        }

        public Char(char data) : this()
        {
            Value = data;
        }

        public Char(byte b0, byte b1) : this()
        {
            B0 = b0;

            B1 = b1;
        }

        public void Write(byte b0, byte b1)
        {
            B0 = b0;

            B1 = b1;
        }

        public override bool Equals(object obj)
        {
            return base.Equals(obj);
        }

        public override int GetHashCode()
        {
            return base.GetHashCode();
        }

        public override string ToString()
        {
            return base.ToString();
        }

        public byte[] ToArray()
        {
            return new[]
            {
                B0,
                B1
            };
        }
    }
}