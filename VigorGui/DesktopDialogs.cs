using System.Windows;
using Microsoft.Win32;

namespace VigorGui;

public interface IDesktopDialogs
{
    bool Confirm(Window owner, string body, string title);
    string? ChooseReportPath(Window owner);
    string? ChooseNetworkLogPath(Window owner) => null;
    IReadOnlyList<string> ChooseExclusions(Window owner, bool folders);
}

public sealed class DesktopDialogs : IDesktopDialogs
{
    public string? ChooseNetworkLogPath(Window owner)
    {
        var picker = new SaveFileDialog { Title = UiText.Current["ExportNetworkLog"], Filter = UiText.Current["NetworkLogFilter"],
            FileName = $"Vigor-IP-{DateTime.Now:yyyyMMdd-HHmmss}.json", DefaultExt = ".json", AddExtension = true, OverwritePrompt = true };
        return picker.ShowDialog(owner) == true ? picker.FileName : null;
    }
    public IReadOnlyList<string> ChooseExclusions(Window owner, bool folders)
    {
        if (folders)
        {
            var picker = new OpenFolderDialog { Title = UiText.Current["ExcludeFoldersTitle"], Multiselect = true };
            return picker.ShowDialog(owner) == true ? picker.FolderNames : [];
        }
        var files = new OpenFileDialog { Title = UiText.Current["ExcludeFilesTitle"], Multiselect = true, CheckFileExists = true };
        return files.ShowDialog(owner) == true ? files.FileNames : [];
    }

    public bool Confirm(Window owner, string body, string title) => MessageBox.Show(owner, body, title,
        MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;

    public string? ChooseReportPath(Window owner)
    {
        var picker = new SaveFileDialog { Filter = UiText.Current["HtmlFilter"],
            FileName = $"Vigor-{DateTime.Now:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}.html", OverwritePrompt = true };
        return picker.ShowDialog(owner) == true ? picker.FileName : null;
    }
}
