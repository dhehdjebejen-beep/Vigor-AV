using System.IO;
using System.Windows;
using System.Windows.Controls;
using VigorGui.Core;

namespace VigorGui;

public partial class MainWindow
{
    private void LocalRulesChanged(object sender, RoutedEventArgs e)
    {
        if (AiPathBox is null || ChooseRuleFileButton is null) return;
        var enabled = AiBox.IsChecked == true && !Busy && !integrityFailed;
        AiPathBox.IsEnabled = enabled;
        ChooseRuleFileButton.IsEnabled = enabled;
    }

    private void PickLocalRules(object sender, RoutedEventArgs e)
    {
        if (Busy) return;
        try
        {
            var picker = new Microsoft.Win32.OpenFileDialog { Filter = UiText.Current["RuleFilter"], CheckFileExists = true };
            if (picker.ShowDialog(this) == true) AiPathBox.Text = picker.FileName;
        }
        catch (Exception error) when (IsOperational(error) || error is System.ComponentModel.Win32Exception)
        { Notify(UiText.Current["RulePickerFailed"]); }
    }

    private void PickExclusions(object sender, RoutedEventArgs e)
    {
        if (Busy) return;
        try
        {
            var selected = dialogs.ChooseExclusions(this, sender is MenuItem { Tag: "folders" });
            if (selected.Count == 0) return;
            ExclusionsBox.Text = string.Join(Environment.NewLine, MergeExclusions(Lines(ExclusionsBox.Text), selected));
        }
        catch (Exception error) when (IsOperational(error) || error is System.ComponentModel.Win32Exception)
        { Notify(UiText.Current[error.Message == UiText.Current["ExclusionsLimit"] ? "ExclusionsLimit" : "InvalidExclusion"]); }
    }

    internal static IReadOnlyList<string> MergeExclusions(IEnumerable<string> current, IEnumerable<string> selected)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in current.Concat(selected))
        {
            var normalized = Path.TrimEndingDirectorySeparator(PathIdentity.Normalize(path));
            if (!seen.Add(normalized)) continue;
            if (result.Count == 256) throw new ArgumentException(UiText.Current["ExclusionsLimit"]);
            result.Add(normalized);
        }
        return result;
    }
}
