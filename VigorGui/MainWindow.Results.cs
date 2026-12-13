using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using VigorGui.Core;

namespace VigorGui;

public partial class MainWindow
{
    private IReadOnlyList<AccessIssueRow> accessIssues = [];

    internal static string CompactCount(long count)
    {
        count = Math.Max(0, count);
        var (divisor, suffix) = count switch
        {
            >= 999_950_000_000_000_000 => (1_000_000_000_000_000_000m, "E"),
            >= 999_950_000_000_000 => (1_000_000_000_000_000m, "P"),
            >= 999_950_000_000 => (1_000_000_000_000m, "T"),
            >= 999_950_000 => (1_000_000_000m, "B"),
            >= 999_950 => (1_000_000m, "M"),
            >= 10_000 => (1_000m, "K"),
            _ => (1m, "")
        };
        return (count / divisor).ToString(suffix.Length == 0 ? "0" : "0.#", CultureInfo.InvariantCulture) + suffix;
    }

    internal static IReadOnlyList<AccessIssueRow> BuildAccessIssues(ScanReport value, CancellationToken token = default)
    {
        var issues = new List<AccessIssueRow>();
        var seen = new Dictionary<string, HashSet<(string Operation, string Reason)>>(StringComparer.OrdinalIgnoreCase);
        bool Add(FileResult file)
        {
            token.ThrowIfCancellationRequested();
            if (!seen.TryGetValue(file.Path, out var reasons)) seen.Add(file.Path, reasons = []);
            if (reasons.Add((file.Status.Issue?.Operation ?? "", AccessIssueRow.ReasonText(file))))
                issues.Add(new(file));
            return issues.Count == DesktopResults.RowLimit;
        }

        // File errors are also recorded in the report's issue list. Include
        // walker/discovery failures, which have no file verdict, once each.
        foreach (var file in value.Files)
        {
            token.ThrowIfCancellationRequested();
            if (file.Status.Kind != "scanned" && Add(file)) return issues;
        }
        foreach (var issue in value.Issues)
        {
            if (Add(new() { Path = issue.Path, Status = new() { Kind = "error", Issue = issue } })) return issues;
        }
        token.ThrowIfCancellationRequested();
        return issues;
    }

    internal void DisplayScanCounts(long scanned, long threats, long suspicious)
    {
        Set(ScannedCountText, "ScannedCount", scanned);
        Set(ThreatCountText, "ThreatCount", threats);
        Set(SuspiciousCountText, "SuspiciousCount", suspicious);

        static void Set(TextBlock label, string key, long count)
        {
            count = Math.Max(0, count);
            label.Text = UiText.Current.Format(key, CompactCount(count));
            label.ToolTip = UiText.Current.Format(key, count.ToString("N0",
                CultureInfo.GetCultureInfo(UiText.Current.Language == "ru" ? "ru-RU" : "en-US")));
        }
    }

    private void RefreshAccessIssues()
    {
        if (AccessIssuesGrid is null) return;
        var showIssues = resultFilter == "access";
        AccessIssuesPanel.Visibility = showIssues ? Visibility.Visible : Visibility.Collapsed;
        ThreatGrid.Visibility = showIssues ? Visibility.Collapsed : Visibility.Visible;
        ApplyActionsButton.Visibility = showIssues ? Visibility.Collapsed : Visibility.Visible;
        ShowAllBox.Visibility = showIssues ? Visibility.Collapsed : Visibility.Visible;
        AccessIssuesFilter.Visibility = accessIssues.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        AccessIssuesFilter.Content = UiText.Current["AccessIssues"];
        if (!ReferenceEquals(accessIssueSource, accessIssues))
        {
            accessIssueSource = accessIssues;
            DesktopTableView.Replace(AccessIssuesGrid, accessIssues.ToList());
        }
        AccessIssuesCount.Text = UiText.Current.Format("AccessIssueCount", report?.Summary.Skipped ?? 0, report?.Summary.Errors ?? 0);
        if (accessIssues.Count == DesktopResults.RowLimit)
            AccessIssuesCount.Text += " " + UiText.Current.Format("AccessDisplayLimit", DesktopResults.RowLimit);
    }

    private IReadOnlyList<AccessIssueRow>? accessIssueSource;
}

internal sealed record AccessIssueRow(FileResult File) : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    public string Name
    {
        get
        {
            var name = System.IO.Path.GetFileName(System.IO.Path.TrimEndingDirectorySeparator(File.Path));
            return FileInspectorWindow.DisplayIdentity(name.Length == 0 ? File.Path : name);
        }
    }
    public string Path => FileInspectorWindow.DisplayIdentity(File.Path);
    public string Status => UiText.Current[File.Status.Kind == "error" ? "AccessError" : "AccessSkipped"];
    internal static string ReasonText(FileResult file) => !string.IsNullOrWhiteSpace(file.Status.Issue?.Message)
        ? file.Status.Issue.Message : !string.IsNullOrWhiteSpace(file.Status.Reason) ? file.Status.Reason : "";
    public string Reason => DisplayReason(File, UiText.Current);

    internal static string DisplayReason(FileResult file, UiText ui)
    {
        if (file.Status.Issue?.Kind == "NotFound") return ui["AccessMissing"];
        var reason = ReasonText(file);
        if (reason.Length == 0) return ui["AccessNoReason"];
        if (ui.Language == "en") return FileInspectorWindow.DisplayIdentity(reason);
        if (file.Status.Kind == "skipped") return reason switch
        {
            "TooLarge" or "Size limit" => "Превышен лимит размера файла.",
            "Symlink" => "Символическая ссылка.",
            "Excluded" => "Путь в списке исключений.",
            "UnsupportedFileType" => "Тип файла не поддерживается.",
            "DepthLimit" => "Достигнут предел глубины обхода.",
            "Cancelled" => "Проверка отменена.",
            "FileChanged" => "Файл изменился во время проверки.",
            _ => ui["AccessDetailsInReport"]
        };
        return DisplayError(reason, ui);
    }

    internal static string DisplayError(string reason, UiText ui)
    {
        if (string.IsNullOrWhiteSpace(reason)) return ui["AccessNoReason"];
        if (ui.Language == "en") return reason;
        const string marker = "(os error ";
        var start = reason.LastIndexOf(marker, StringComparison.Ordinal);
        if (start < 0 || !reason.EndsWith(')') || !int.TryParse(reason.AsSpan(start + marker.Length, reason.Length - start - marker.Length - 1),
            System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var code))
            return ui["AccessDetailsInReport"];
        return code switch
        {
            2 or 3 => $"Файл или папка не найдены (код {code}).",
            5 => "Отказано в доступе (код 5).",
            32 or 33 => $"Файл занят другим процессом (код {code}).",
            _ => $"Ошибка Windows (код {code})."
        };
    }
    internal void RefreshLanguage()
    {
        PropertyChanged?.Invoke(this, new(nameof(Status)));
        PropertyChanged?.Invoke(this, new(nameof(Reason)));
    }
}
