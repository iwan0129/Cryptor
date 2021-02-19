using System.ComponentModel;
using System.Linq;
using System.Windows.Controls;
using System.Windows.Input;

namespace Cryptor.Utilities
{
    internal static class Extensions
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

        public static bool EqualsOneOf<T>(this T obj, params T[] objects)
        {
            return objects.Contains(obj);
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
