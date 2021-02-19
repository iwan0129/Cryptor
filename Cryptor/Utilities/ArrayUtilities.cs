using System;
using System.Collections;

namespace Cryptor.Utilities
{
    internal static class ArrayUtilities
    {
        public static T Find<T>(this T[] array, Predicate<T> predict)
        {
            return Array.Find(array, predict);
        }

        public static T[] FindAll<T>(this T[] array, Predicate<T> predict)
        {
            return Array.FindAll(array, predict);
        }

        public static T[] ToArray<T>(this IList list)
        {
            T[] array = new T[list.Count];

            for (int offset = 0; offset < array.Length; offset++)
            {
                array[offset] = (T)list[offset];
            }

            return array;
        }
    }
}
