using System.ComponentModel;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Interop;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class DesktopVisualQaTests
{
    private static readonly HashSet<string> EnglishLabels = UiText.Values.Values
        .Where(pair => pair.En != pair.Ru && pair.En.Length > 2 && !pair.En.Contains('{'))
        .Select(pair => pair.En).ToHashSet(StringComparer.Ordinal);

    internal static void AssertRussianCopy(string text)
    {
        Assert.False(EnglishLabels.Contains(text.Trim()), $"English label in Russian UI: {text}");
        Assert.DoesNotContain("· build ", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("(os error ", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void RussianCatalogOnlyUsesLatinWordsForProductNamesFormatsAndTechnicalTerms()
    {
        var terms = new HashSet<string>(StringComparer.Ordinal)
        {
            "ACK", "API", "ASCII", "ATT", "CFG", "CK", "CSCB", "Ctrl", "DPAPI", "Enter", "FIN", "Forge", "HEX",
            "HTML", "IOC", "IP", "Java", "MITRE", "PDF", "PE", "PID", "PowerShell", "Run", "RunOnce",
            "SHA", "SYN", "Scanner", "TCB", "TCP", "UDP", "Vigor", "VirusTotal", "Windows", "YARA",
            "hosts", "localhost", "html", "json", "rule", "vq", "yar", "yara"
        };
        foreach (var (key, pair) in UiText.Values)
        {
            var copy = pair.Ru.Replace(".vigor/quarantine.key", "").Replace("rules/yara_forge", "");
            foreach (Match word in Regex.Matches(copy, "[a-zA-Z]{2,}"))
                Assert.True(terms.Contains(word.Value), $"Review untranslated word in {key}: {word.Value}");
            AssertRussianCopy(pair.Ru);
            Assert.Equal(Regex.Matches(pair.En, @"\{\d+").Select(match => match.Value).Order(),
                Regex.Matches(pair.Ru, @"\{\d+").Select(match => match.Value).Order());
        }
    }

    [Theory]
    [InlineData("The process cannot access the file (os error 32)", "занят другим процессом")]
    [InlineData("Access denied (os error 5)", "Отказано в доступе")]
    [InlineData("A future engine message", "в отчёте")]
    public void IssuePreviewLocalizesMessagesWithoutChangingPathsOrOriginalEvidence(string message, string translated)
    {
        var issue = new ScanIssue { Path = "ordinary.txt", Message = message };
        var ui = new UiText { Language = "ru" };
        string Preview() => EvidenceText.Issues([issue], ui["IssueDetailsLimited"], reason => AccessIssueRow.DisplayError(reason, ui));
        var preview = Preview();
        Assert.Contains(issue.Path, preview);
        Assert.Contains(translated, preview);
        Assert.DoesNotContain(message, preview);
        ui.Language = "en";
        Assert.Equal(EvidenceText.Issues([issue], ui["IssueDetailsLimited"]), Preview());
        Assert.Equal(message, issue.Message);
    }

    [Theory]
    [InlineData("TooLarge", "лимит размера")]
    [InlineData("Symlink", "ссылка")]
    [InlineData("Excluded", "исключений")]
    [InlineData("DepthLimit", "глубины")]
    [InlineData("Cancelled", "отменена")]
    [InlineData("FileChanged", "изменился")]
    [InlineData("UnsupportedFileType", "не поддерживается")]
    [InlineData("FutureReason", "в отчёте")]
    public void SkipReasonsAreTranslatedWithoutChangingReportData(string reason, string expected)
    {
        var file = new FileResult { Status = new() { Kind = "skipped", Reason = reason } };
        Assert.Contains(expected, AccessIssueRow.DisplayReason(file, new() { Language = "ru" }));
        Assert.Equal(reason, AccessIssueRow.DisplayReason(file, new() { Language = "en" }));
        Assert.Equal(reason, file.Status.Reason);
    }

    internal static void VerifyCaptionMessages(Window window)
    {
        var handle = new WindowInteropHelper(window).Handle;
        var attribute = DwmGetWindowAttribute(handle, 20, out _, sizeof(int)) >= 0 ? 20 : 19;
        var expected = SystemParameters.HighContrast ? 0 : 1;
        foreach (var message in new uint[] { 0x031A, 0x001A })
        {
            // Change only this test window's caption, never host settings.
            var reset = 1 - expected;
            Assert.Equal(0, DwmSetWindowAttribute(handle, attribute, ref reset, sizeof(int)));
            AssertCaption(reset);
            SendMessageW(handle, message, 0, 0);
            AssertCaption(expected);
        }
        WindowAppearance.SetDarkCaption(window, false);
        SendMessageW(handle, 0x031A, 0, 0);
        AssertCaption(0);
        WindowAppearance.SetDarkCaption(window, true);
        SendMessageW(handle, 0x001A, 0, 0);
        AssertCaption(expected);
        Assert.Equal("Vigor Scanner", window.Title);

        void AssertCaption(int value)
        {
            Assert.Equal(0, DwmGetWindowAttribute(handle, attribute, out var actual, sizeof(int)));
            Assert.Equal(value, actual);
        }
    }

    [Fact]
    public void SnapshotRefreshPreservesMultiColumnNumericSortingFilteringAndColumnLayout() => OnDesktopThread(() =>
    {
        var grid = new DataGrid { AutoGenerateColumns = false };
        var score = new DataGridTextColumn { Binding = new Binding(nameof(VaultEntry.ReviewedScore)),
            SortMemberPath = nameof(VaultEntry.ReviewedScore), Width = 123 };
        var size = new DataGridTextColumn { Binding = new Binding(nameof(VaultEntry.Size)),
            SortMemberPath = nameof(VaultEntry.Size), Width = 135 };
        grid.Columns.Add(score); grid.Columns.Add(size);
        DesktopTableView.Replace(grid, new[] { new VaultEntry { Size = 1 } });
        grid.Items.SortDescriptions.Add(new(nameof(VaultEntry.ReviewedScore), ListSortDirection.Descending));
        grid.Items.SortDescriptions.Add(new(nameof(VaultEntry.Size), ListSortDirection.Ascending));
        score.SortDirection = ListSortDirection.Descending;
        size.SortDirection = ListSortDirection.Ascending;
        size.DisplayIndex = 0;
        var snapshot = new[] { Entry(10, 100), Entry(90, 100), Entry(90, 2), Entry(5, 1) };
        var original = snapshot.ToArray();
        var view = DesktopTableView.Replace(grid, snapshot, item => ((VaultEntry)item).ReviewedScore >= 10);
        Assert.Null(grid.SelectedItem);
        Assert.Equal(new[] { snapshot[2], snapshot[1], snapshot[0] }, view.Cast<VaultEntry>());
        Assert.Equal(original, snapshot);
        Assert.Equal(2, grid.Items.SortDescriptions.Count);
        Assert.Equal(ListSortDirection.Descending, score.SortDirection);
        Assert.Equal(ListSortDirection.Ascending, size.SortDirection);
        Assert.Equal(0, size.DisplayIndex);
        Assert.Equal(123, score.Width.Value);
        Assert.Equal(135, size.Width.Value);
        var empty = DesktopTableView.Replace(grid, Array.Empty<VaultEntry>());
        Assert.Empty(empty.Cast<object>());
        var restored = DesktopTableView.Replace(grid, snapshot);
        Assert.Null(grid.SelectedItem);
        Assert.Equal(new[] { snapshot[2], snapshot[1], snapshot[0], snapshot[3] }, restored.Cast<VaultEntry>());
        Assert.Equal(2, grid.Items.SortDescriptions.Count);

        static VaultEntry Entry(int score, long bytes) => new() { ReviewedScore = score, Size = bytes };
    });

    private static void OnDesktopThread(Action action)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try { action(); }
            catch (Exception error) { failure = error; }
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(30)), "Desktop regression check timed out.");
        if (failure is not null) ExceptionDispatchInfo.Capture(failure).Throw();
    }

    [DllImport("dwmapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DwmGetWindowAttribute(nint window, int attribute, out int value, int size);

    [DllImport("dwmapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DwmSetWindowAttribute(nint window, int attribute, ref int value, int size);

    [DllImport("user32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint SendMessageW(nint window, uint message, nuint wparam, nint lparam);
}
