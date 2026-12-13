namespace Cryptor.Services;

/// <summary>
/// Wraps the native file picker dialogs used by the Blazor UI.
/// </summary>
internal sealed class FileDialogService
{
    /// <summary>
    /// Shows a multi-select open dialog and returns the chosen file paths.
    /// </summary>
    public IReadOnlyList<string> PickFiles(string title, string filter)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = title,
            Filter = filter,
            Multiselect = true,
            CheckPathExists = true,
        };

        return dialog.ShowDialog() == true ? dialog.FileNames : [];
    }
}