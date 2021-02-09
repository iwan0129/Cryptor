using System.Collections;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Windows.Controls;
using System.Windows.Input;

namespace Cryptor.Tools
{
    internal static class Utilities
    {
        public static char ToChar(this Key key)
        {
            if (key >= Key.A && key <= Key.Z)
            {
                return (char)('a' + (key - Key.A));
            }
            else if (key >= Key.D0 && key <= Key.D9)
            {
                return (char)('0' + (key - Key.D0));
            }

            return '\0';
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

        public static bool EqualsOneOf<T>(this T obj, params T[] objects)
        {
            return objects.Contains(obj);
        }

        public static void Sleep(int delay, CancellationTokenSource token = null)
        {
            Stopwatch stopWatch = new Stopwatch();

            stopWatch.Start();

            while (stopWatch.ElapsedMilliseconds < delay)
            {
                if (token?.IsCancellationRequested ?? false)
                {
                    break;
                }

                Thread.Sleep(1);
            }

            stopWatch.Stop();
        }

        public static void RefreshSortDescriptions(this ItemCollection itemCollection)
        {
            SortDescription[] sortDescriptions = itemCollection.SortDescriptions.ToArray();

            itemCollection.SortDescriptions.Clear();

            foreach (SortDescription sortDescription in sortDescriptions)
            {
                itemCollection.SortDescriptions.Add(sortDescription);
            }
        }
    }
}
