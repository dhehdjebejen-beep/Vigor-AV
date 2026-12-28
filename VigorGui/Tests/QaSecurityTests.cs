using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows.Automation;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class QaSecurityTests
{
    private static void AcceptAgreement(LiveDesktop desktop)
    {
        desktop.Invoke(desktop.Find("AcceptButton", TimeSpan.FromSeconds(60)));
        desktop.Until(() => desktop.Text("HomeStatusText") == "Готово к проверке"
            && desktop.Find("ScanButton").Current.IsEnabled, "ready dashboard after EULA");
    }

    [Fact]
    public void LiveFullScanHonorsRootExclusionsAndReturnsToDashboardResults()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        using var desktop = new LiveDesktop(application);
        AcceptAgreement(desktop);
        desktop.Click("NavSettingsButton");
        var store = new SettingsStore(Path.Combine(application, ".vigor"));
        var settingsFile = Path.Combine(application, ".vigor", "settings.json");
        var saved = File.ReadAllBytes(settingsFile);
        var russianName = RecordSettingsNames("ru");
        desktop.Set("ThreadsBox", "0");
        desktop.Click("SaveSettingsButton");
        desktop.VerifySettingError("ThreadsBox", "Выберите один или два потока.");
        Assert.Equal(saved, File.ReadAllBytes(settingsFile));
        desktop.Set("ThreadsBox", "1");
        desktop.Set("MaxSizeBox", "0");
        desktop.Click("SaveSettingsButton");
        desktop.VerifySettingError("MaxSizeBox", "Максимальный размер должен быть от 1 до 512 МиБ.");
        Assert.Equal(saved, File.ReadAllBytes(settingsFile));
        desktop.Set("MaxSizeBox", "1");
        desktop.Language("English");
        Assert.NotEqual(russianName, RecordSettingsNames("en"));
        desktop.Language("Русский");
        Assert.Equal(russianName, desktop.Find("ExclusionsBox").Current.Name);
        var roots = DriveInfo.GetDrives().Where(drive => drive.DriveType == DriveType.Fixed && drive.IsReady)
            .Select(drive => drive.RootDirectory.FullName).ToArray();
        Assert.NotEmpty(roots);
        desktop.Set("ExclusionsBox", string.Join(Environment.NewLine, roots));
        desktop.Click("SaveSettingsButton");
        desktop.Until(() => desktop.Text("NoticeText") == "Настройки сохранены для следующих проверок.", "saved drive exclusions");
        Assert.Equal(roots, store.Load().Exclusions);
        desktop.Click("NavHomeButton");
        desktop.Select("FullCard");
        desktop.Click("ScanButton");
        desktop.Confirm(yes: false);
        desktop.Until(() => desktop.FindNow("7") is null && desktop.Find("FullCard").Current.IsEnabled, "declined Full confirmation");
        Assert.True(desktop.FindNow("TargetsBox") is null || desktop.Find("TargetsBox").Current.IsOffscreen);
        desktop.Click("ScanButton");
        desktop.Confirm(yes: true);
        desktop.Until(() => desktop.Text("ScanStatus").StartsWith("Сканирование завершено", StringComparison.Ordinal)
            && desktop.Find("ExportButton").Current.IsEnabled, "completed excluded Full scan");
        var telemetry = desktop.Text("TelemetryText");
        Assert.StartsWith($"Файлов: 0 · пропущено: {roots.Length} · ошибок: 0 ·", telemetry);
        desktop.Record("Excluded Full scan: " + telemetry);
        desktop.Click("NavHomeButton");
        Assert.Equal("Результаты проверки", desktop.Text("HomeResultsButton"));
        desktop.Click("HomeResultsButton");
        Assert.Equal(telemetry, desktop.Text("TelemetryText"));
        desktop.Select("AccessIssuesFilter");
        Assert.Equal($"Пропущено: {roots.Length} · ошибок доступа: 0. Оценка не назначена.", desktop.Text("AccessIssuesCount"));
        Assert.Equal(roots.Length, GridRows(desktop, "AccessIssuesGrid").Length);
        desktop.Close();

        string RecordSettingsNames(string language)
        {
            foreach (var control in new[] { "ThreadsBox", "MaxSizeBox", "LanguageBox", "ExclusionsBox" })
                desktop.Record($"{language} {control} UIA name: {desktop.Find(control).Current.Name}");
            var name = desktop.Find("ExclusionsBox").Current.Name;
            Assert.False(string.IsNullOrWhiteSpace(name));
            return name;
        }
    }

    [Fact]
    public void LiveReadOnlySystemAuditRetainsAllDetailsAcrossLanguageChanges() => AuditAndClose(closeOnOverview: false);

    [Fact]
    public void LiveCloseFromSystemAfterBilingualAudit() => AuditAndClose(closeOnOverview: true);

    private static void AuditAndClose(bool closeOnOverview)
    {
        using var fixture = new FixtureDirectory();
        using var desktop = new LiveDesktop(LiveDesktop.StagePackage(fixture));
        AcceptAgreement(desktop);
        desktop.Click("NavDiagnosticsButton");
        desktop.Click("AuditSystemButton");
        desktop.Until(() => desktop.Text("DiagnosticsStatus").StartsWith("Последняя проверка:", StringComparison.Ordinal)
            && desktop.Find("AuditSystemButton").Current.IsEnabled, "read-only System audit");
        var completed = desktop.Text("DiagnosticsStatus");
        var russian = ReadDetails("ru");
        desktop.Click("NavSettingsButton");
        desktop.Language("English");
        desktop.Click("NavDiagnosticsButton");
        Assert.StartsWith("Last audit:", desktop.Text("DiagnosticsStatus"));
        var english = ReadDetails("en");
        foreach (var (control, text) in russian) Assert.NotEqual(text, english[control]);
        desktop.Click("NavSettingsButton");
        desktop.Language("Русский");
        desktop.Click("NavDiagnosticsButton");
        Assert.Equal(russian, ReadDetails("ru"));
        Assert.Equal(completed, desktop.Text("DiagnosticsStatus"));
        Assert.True(desktop.Find("AuditSystemButton").Current.IsEnabled);
        Assert.False(desktop.Find("CancelAuditButton").Current.IsEnabled);
        desktop.Record("System overview retained the completed audit and returned to idle after RU / EN / RU");
        if (closeOnOverview)
        {
            desktop.Record("71-06 closing directly from System after the bilingual audit");
            desktop.Close();
            return;
        }
        desktop.Click("EnvironmentTile");
        desktop.Click("ReviewProcessFilesButton");
        var quick = (SelectionItemPattern)desktop.Find("QuickCard").GetCurrentPattern(SelectionItemPattern.Pattern);
        Assert.True(quick.Current.IsSelected);
        Assert.True(desktop.Find("ScanButton").Current.IsEnabled);
        desktop.Select("FullCard");
        desktop.Click("ScanButton");
        desktop.Confirm(yes: false);
        desktop.Until(() => desktop.FindNow("7") is null && desktop.Find("FullCard").Current.IsEnabled,
            "declining Full after a System audit returns to setup");
        desktop.Close();

        Dictionary<string, string> ReadDetails(string language)
        {
            var labels = new UiText { Language = language };
            var snapshot = new Dictionary<string, string>();
            foreach (var (tile, panels) in new Dictionary<string, string[]>
            {
                ["HostsTile"] = ["Hosts"],
                ["ToolsTile"] = ["TaskManager", "RegistryEditor", "CommandPrompt"],
                ["EnvironmentTile"] = ["PowerShell"],
                ["NetworkTile"] = ["Network"]
            })
            {
                desktop.Click(tile);
                foreach (var panel in panels)
                {
                    var status = desktop.Text(panel + "Status");
                    Assert.False(string.IsNullOrWhiteSpace(status));
                    Assert.NotEqual(labels["DiagnosticsNotChecked"], status);
                    string details;
                    if (tile == "ToolsTile" && status == labels["PolicyNotRestricted"])
                    {
                        // Open access is summarized in the status. The registry evidence lives in a disclosure.
                        var disclosure = desktop.Find(panel + "RegistryExpander");
                        var expansion = (ExpandCollapsePattern)disclosure.GetCurrentPattern(ExpandCollapsePattern.Pattern);
                        expansion.Expand();
                        details = desktop.Text(panel + "Evidence");
                        expansion.Collapse();
                    }
                    else details = desktop.Text(panel + "Details");
                    Assert.False(string.IsNullOrWhiteSpace(details));
                    snapshot.Add(panel, status + " / " + details);
                    desktop.Record(panel + " status: " + status);
                }
                desktop.Click("BackToSystemButton");
                desktop.Until(() => desktop.FindNow(tile) is { Current.IsOffscreen: false }, "return to System overview");
            }
            return snapshot;
        }
    }

    private static AutomationElement[] GridRows(LiveDesktop desktop, string grid) => desktop.Find(grid)
        .FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.DataItem))
        .Cast<AutomationElement>().ToArray();

    [Fact]
    public void LiveLanguageSwitchAndExplicitSaveRecoverAfterSettingsLock() => SaveAndClose(closeOnSettings: false);

    [Fact]
    public void LiveCloseFromSettingsAfterLockedSaveAndRetry() => SaveAndClose(closeOnSettings: true);

    private static void SaveAndClose(bool closeOnSettings)
    {
        using var fixture = new FixtureDirectory();
        var document = fixture.Write("documents/readable.txt", "ordinary document");
        var excluded = fixture.Write("documents/пропустить.txt", "private document");
        var application = LiveDesktop.StagePackage(fixture);
        var directory = Path.Combine(application, ".vigor");
        var store = new SettingsStore(directory);
        using var desktop = new LiveDesktop(application);
        AcceptAgreement(desktop);
        desktop.Click("NavSettingsButton");
        var path = Path.Combine(directory, "settings.json");
        var saved = File.ReadAllBytes(path);
        using (var handle = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            desktop.Language("English");
            desktop.Until(() => desktop.Text("LanguageLabelText") == "Interface language", "live English labels");
            Assert.Equal(saved, File.ReadAllBytes(path));
            var english = new UiText { Language = "en" };
            desktop.Until(() => VisibleNotice() == english["LanguageSaveFailed"], "language save error remains visible");
            desktop.Record("Language switch with locked settings: " + VisibleNotice());
            desktop.Set("ThreadsBox", "1");
            desktop.Click("SaveSettingsButton");
            desktop.Until(() => VisibleNotice() == english["SettingsSaveFailed"], "explicit save reports locked settings");
            desktop.Record("Explicit save with locked settings: " + VisibleNotice());
            Assert.Equal(saved, File.ReadAllBytes(path));
            Assert.Empty(Directory.EnumerateFiles(directory, "settings-*.tmp"));
        }
        desktop.Click("SaveSettingsButton");
        desktop.Until(() => VisibleNotice() == "Settings saved for the next scan.", "retry after releasing settings");
        var persisted = store.Load();
        Assert.True(persisted.EulaAccepted);
        Assert.Equal("en", persisted.Language);
        Assert.Equal(1, persisted.Threads);
        Assert.Empty(persisted.Exclusions);
        desktop.ChooseExclusions(folders: false, excluded);
        desktop.Set("ThreadsBox", "2");
        Assert.Equal(excluded, desktop.Text("ExclusionsBox"));
        desktop.Click("NavScanButton");
        desktop.Select("CustomCard");
        desktop.Set("TargetsBox", Path.GetDirectoryName(document)!);
        desktop.Click("ScanButton");
        desktop.Until(() => desktop.Text("ScanStatus").StartsWith("Scan complete", StringComparison.Ordinal)
            && desktop.Find("ExportButton").Current.IsEnabled, "scan using the selected exclusion");
        Assert.StartsWith("Files: 1 · skipped: 1 · errors: 0 ·", desktop.Text("TelemetryText"));
        Assert.Empty(store.Load().Exclusions);
        desktop.Click("NavSettingsButton");
        desktop.Language("Русский");
        desktop.Until(() => desktop.Text("LanguageLabelText") == "Язык интерфейса", "restored Russian labels");
        var switched = store.Load();
        Assert.Empty(switched.Exclusions);
        Assert.Equal("ru", switched.Language);
        Assert.Equal(1, switched.Threads);
        Assert.Equal("2", desktop.Text("ThreadsBox"));
        Assert.Equal(excluded, desktop.Text("ExclusionsBox"));
        desktop.Click("SaveSettingsButton");
        desktop.Until(() => VisibleNotice() == "Настройки сохранены для следующих проверок.", "saved Russian settings");
        Assert.Equal(excluded, Assert.Single(store.Load().Exclusions));
        Assert.Equal(2, store.Load().Threads);
        if (closeOnSettings)
        {
            desktop.Record("71-06 closing directly from Settings after a locked save, retry and return to Russian");
            desktop.Close();
            return;
        }
        desktop.Click("NavScanButton");
        desktop.Select("AccessIssuesFilter");
        Assert.Equal("Пропущено: 1 · ошибок доступа: 0. Оценка не назначена.", desktop.Text("AccessIssuesCount"));
        var report = Path.Combine(fixture.Path, "settings.html");
        desktop.SaveReport(report);
        var articles = ReportArticles(report, "ru");
        Assert.Equal(2, articles.Length);
        AssertArticle(articles, document, "scanned", Digest(document));
        AssertArticle(articles, excluded, "skipped", null);
        desktop.Close();

        string VisibleNotice() => desktop.FindNow("NoticeText") is { Current.IsOffscreen: false } notice
            ? notice.Current.Name : "";
    }

    private static string[] ReportArticles(string path, string language)
    {
        var html = File.ReadAllText(path);
        Assert.Contains($"<html lang=\"{language}\">", html);
        return html.Split("<article class=\"report-file\"", StringSplitOptions.None).Skip(1)
            .Select(section => section[..section.IndexOf("</article>", StringComparison.Ordinal)]).ToArray();
    }

    private static string AssertArticle(string[] articles, string path, string status, string? digest)
    {
        var attribute = $"data-path=\"{System.Net.WebUtility.HtmlEncode(path)}\"";
        var article = Assert.Single(articles, item => item.Contains(attribute, StringComparison.Ordinal));
        Assert.Contains($"data-status=\"{status}\"", article);
        if (digest is not null) Assert.Contains($"SHA-256: {digest}<br>", article, StringComparison.OrdinalIgnoreCase);
        else
        {
            Assert.Contains("badge warning", article);
            Assert.DoesNotContain("badge clean", article);
            Assert.DoesNotContain("data-score=", article);
            Assert.DoesNotContain("/100", article);
            Assert.DoesNotContain("SHA-256:", article);
        }
        return article;
    }

    [Fact]
    public void LiveCustomRetryKeepsSameNamedDocumentsDistinctAfterMissingTargetReturns()
    {
        using var fixture = new FixtureDirectory();
        var first = fixture.Write("first/отчёт & notes.txt", "ordinary document");
        var second = Path.Combine(fixture.Path, "second", Path.GetFileName(first));
        Directory.CreateDirectory(Path.GetDirectoryName(second)!);
        var firstDigest = Digest(first);
        using var desktop = new LiveDesktop(LiveDesktop.StagePackage(fixture));
        AcceptAgreement(desktop);
        desktop.Click("NavScanButton");
        desktop.Select("CustomCard");
        desktop.Click("ScanButton");
        desktop.Until(() => desktop.Text("NoticeText") == "Добавьте хотя бы один файл или папку.", "empty Custom target guidance");
        desktop.Set("TargetsBox", first + Environment.NewLine + second);
        desktop.Click("ScanButton");
        desktop.Until(() => desktop.Text("ScanStatus") == "Завершено с ошибками · проверьте отчёт."
            && desktop.Find("ScanButton").Current.IsEnabled && desktop.Find("ExportButton").Current.IsEnabled,
            "missing target reported and retry available");
        Assert.StartsWith("Файлов: 1 · пропущено: 0 · ошибок: 1 ·", desktop.Text("TelemetryText"));
        desktop.Select("AccessIssuesFilter");
        var issue = Assert.Single(GridRows(desktop, "AccessIssuesGrid"));
        foreach (var text in new[] { second, "Файл или папка не найдены. Проверьте путь и повторите сканирование." })
            Assert.NotNull(issue.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, text)));
        var partial = Path.Combine(fixture.Path, "partial.html");
        desktop.SaveReport(partial);
        var partialArticles = ReportArticles(partial, "ru");
        Assert.Single(partialArticles);
        AssertArticle(partialArticles, first, "scanned", firstDigest);
        Assert.Contains(System.Net.WebUtility.HtmlEncode(second), File.ReadAllText(partial));
        Assert.False(File.Exists(second));
        Assert.Equal(firstDigest, Digest(first));
        File.WriteAllText(second, "second document");
        var expected = new Dictionary<string, string> { [first] = firstDigest, [second] = Digest(second) };
        desktop.Click("ScanButton");
        desktop.Until(() => desktop.Text("ScanStatus").StartsWith("Сканирование завершено", StringComparison.Ordinal)
            && desktop.Find("ExportButton").Current.IsEnabled, "same target list recovered on repeat");
        Assert.StartsWith("Файлов: 2 · пропущено: 0 · ошибок: 0 ·", desktop.Text("TelemetryText"));
        Assert.Empty(GridRows(desktop, "ThreatGrid"));
        desktop.Toggle("ShowAllBox");
        desktop.Until(() => GridRows(desktop, "ThreatGrid").Length == 2, "both recovered rows");
        foreach (var (path, digest) in expected)
        {
            var button = desktop.Find("ThreatGrid").FindFirst(TreeScope.Descendants, new AndCondition(
                new PropertyCondition(AutomationElement.AutomationIdProperty, "InspectFileButton"),
                new PropertyCondition(AutomationElement.NameProperty, path)));
            Assert.NotNull(button);
            desktop.Invoke(button);
            desktop.Until(() => desktop.Text("FileIdentityText") == path, "full inspector path for duplicate basename");
            Assert.Equal(digest, desktop.Text("FileHashText"), ignoreCase: true);
            Assert.True(desktop.Find("VirusTotalButton").Current.IsEnabled);
            Assert.False(desktop.Find("QuarantineFileButton").Current.IsEnabled);
            desktop.Click("CloseFileInspectorButton");
        }
        desktop.Click("NavHomeButton");
        desktop.Select("DeepCard");
        desktop.Click("HomeResultsButton");
        Assert.Equal("Выборочное", desktop.Text("ActiveModeText"));
        var report = Path.Combine(fixture.Path, "recovered.html");
        desktop.SaveReport(report);
        var articles = ReportArticles(report, "ru");
        Assert.Equal(2, articles.Length);
        foreach (var (path, digest) in expected)
        {
            AssertArticle(articles, path, "scanned", digest);
            Assert.Equal(digest, Digest(path));
        }
        desktop.Close();
    }

    [Fact]
    public void LiveDeepScanSeparatesAccessIssuesFromInspectableFilesAndExportsBothLanguages()
    {
        using var fixture = new FixtureDirectory();
        var document = fixture.Write("mixed/отчёт & résumé.txt", "ordinary document");
        var excluded = fixture.Write("mixed/private.txt", "excluded document");
        var locked = fixture.Write("mixed/資料-📄-\u202efdp.exe", "busy document");
        var displayPath = locked.Replace("\u202e", @"\u202E", StringComparison.Ordinal);
        var original = new[] { document, excluded, locked }.ToDictionary(path => path, Digest);
        using var desktop = new LiveDesktop(LiveDesktop.StagePackage(fixture));
        AcceptAgreement(desktop);
        desktop.Click("NavSettingsButton");
        desktop.ChooseExclusions(folders: false, excluded);
        Assert.Equal(excluded, desktop.Text("ExclusionsBox"));
        desktop.Click("NavScanButton");
        desktop.Select("DeepCard");
        desktop.Set("TargetsBox", Path.GetDirectoryName(document)!);
        using (var handle = new FileStream(locked, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            desktop.Click("ScanButton");
            desktop.Until(() => desktop.Text("ScanStatus").StartsWith("Завершено с ошибками", StringComparison.Ordinal)
                && desktop.Find("ExportButton").Current.IsEnabled, "mixed Deep scan complete");
        }
        Assert.StartsWith("Файлов: 1 · пропущено: 1 · ошибок: 1 ·", desktop.Text("TelemetryText"));
        Assert.Empty(GridRows(desktop, "ThreatGrid"));
        desktop.Toggle("ShowAllBox");
        desktop.Until(() => GridRows(desktop, "ThreatGrid").Length == 1, "only the scanned document appears in results");
        desktop.Click("InspectFileButton");
        Assert.Equal(Path.GetFileName(document), desktop.Text("FileNameText"));
        Assert.Equal(original[document], desktop.Text("FileHashText"), ignoreCase: true);
        Assert.True(desktop.Find("VirusTotalButton").Current.IsEnabled);
        Assert.False(desktop.Find("QuarantineFileButton").Current.IsEnabled);
        desktop.Click("CloseFileInspectorButton");
        desktop.Select("AccessIssuesFilter");
        Assert.Equal("Пропущено: 1 · ошибок доступа: 1. Оценка не назначена.", desktop.Text("AccessIssuesCount"));
        Assert.True(desktop.Find("RunAsAdminButton").Current.IsEnabled);
        CheckIssuesAndExport("ru", "Пропущен", "Ошибка доступа");
        desktop.Click("NavSettingsButton");
        desktop.Language("English");
        desktop.Click("NavScanButton");
        Assert.Equal("Skipped: 1 · access errors: 1. No score assigned.", desktop.Text("AccessIssuesCount"));
        CheckIssuesAndExport("en", "Skipped", "Access error");
        desktop.Click("ScanButton");
        desktop.Until(() => desktop.Text("ScanStatus").StartsWith("Scan complete", StringComparison.Ordinal)
            && desktop.Find("ExportButton").Current.IsEnabled, "unlocked repeat scan");
        Assert.StartsWith("Files: 2 · skipped: 1 · errors: 0 ·", desktop.Text("TelemetryText"));
        var inspect = desktop.Wait(() => GridRows(desktop, "ThreatGrid")
            .Select(row => row.FindFirst(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.AutomationIdProperty, "InspectFileButton")))
            .SingleOrDefault(button => button?.Current.Name == displayPath), "escaped RLO result after unlock");
        desktop.Invoke(inspect);
        Assert.Equal(@"資料-📄-\u202Efdp.exe", desktop.Text("FileNameText"));
        Assert.Equal(displayPath, desktop.Text("FileIdentityText"));
        Assert.Equal(original[locked], desktop.Text("FileHashText"), ignoreCase: true);
        desktop.Click("CloseFileInspectorButton");
        desktop.Select("AccessIssuesFilter");
        Assert.Equal("Skipped: 1 · access errors: 0. No score assigned.", desktop.Text("AccessIssuesCount"));
        var remaining = Assert.Single(GridRows(desktop, "AccessIssuesGrid"));
        Assert.NotNull(remaining.FindFirst(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.NameProperty, excluded)));
        foreach (var (path, hash) in original) Assert.Equal(hash, Digest(path));
        desktop.Close();

        void CheckIssuesAndExport(string language, string skipped, string error)
        {
            var issues = GridRows(desktop, "AccessIssuesGrid").Select(row => row.FindAll(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text))
                .Cast<AutomationElement>().Select(cell => cell.Current.Name).ToArray()).ToArray();
            Assert.Equal(2, issues.Length);
            Assert.Contains(issues, row => row.Contains(excluded) && row.Contains(skipped));
            Assert.Contains(issues, row => row.Contains(displayPath) && row.Contains(error));
            Assert.DoesNotContain(issues.SelectMany(row => row), text => text.Contains('\u202e'));
            desktop.Record($"{language} excluded row: " + string.Join(" | ", issues.Single(row => row.Contains(excluded))));
            var path = Path.Combine(fixture.Path, $"mixed-{language}.html");
            desktop.SaveReport(path);
            var sections = ReportArticles(path, language);
            Assert.Equal(3, sections.Length);
            foreach (var (file, status) in new[] { (document, "scanned"), (excluded, "skipped"), (locked, "error") })
            {
                var section = AssertArticle(sections, file, status, file == document ? original[file] : null);
                if (file == excluded) Assert.Contains(language == "ru" ? "Размер неизвестен" : "Size unavailable", section);
                if (file == locked) Assert.Contains($"<h2>{System.Net.WebUtility.HtmlEncode(displayPath)}</h2>", section);
                if (file != document)
                    Assert.DoesNotContain(original[file], section, StringComparison.OrdinalIgnoreCase);
            }
            File.Copy(path, Path.Combine(desktop.EvidenceDirectory, Path.GetFileName(path)));
        }
    }

    [Fact]
    public async Task LiveVaultDeletionRequiresConfirmationAndLeavesRestoredDocumentIntact()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var client = new EngineClient(LiveDesktop.EnginePath(application), application);
        var source = fixture.Write("targets/отчёт-\u202efdp.exe", "ordinary reviewed document");
        var digest = Digest(source);
        var scan = await client.ScanAsync(new(ScanMode.Custom, [source], new()), null, CancellationToken.None);
        var container = (await client.QuarantineAsync(Assert.Single(scan.Files), true)).Path;
        var contained = Digest(container);
        using var desktop = new LiveDesktop(application);
        AcceptAgreement(desktop);
        desktop.Click("NavVaultButton");
        SelectAndInspect();
        Assert.False(File.Exists(source));
        desktop.Click("RestoreVaultButton");
        desktop.Confirm(yes: true);
        desktop.Until(() => File.Exists(source) && desktop.Find("RefreshVaultButton").Current.IsEnabled,
            "restored source and refreshed vault");
        Assert.Equal(digest, Digest(source));
        SelectAndInspect();
        desktop.Click("DeleteVaultButton");
        desktop.Confirm(yes: false);
        desktop.Until(() => desktop.FindNow("7") is null && desktop.Find("DeleteVaultButton").Current.IsEnabled,
            "declined permanent deletion");
        Assert.Equal(contained, Digest(container));
        desktop.Click("DeleteVaultButton");
        desktop.Confirm(yes: true);
        desktop.Until(() => !File.Exists(container) && desktop.Find("RefreshVaultButton").Current.IsEnabled
            && !desktop.Find("VaultEmptyText").Current.IsOffscreen, "empty vault after confirmed deletion");
        Assert.Null(desktop.FindNow("VaultGrid"));
        Assert.Null(desktop.FindNow("DeleteVaultButton"));
        Assert.Null(desktop.FindNow("RestoreVaultButton"));
        Assert.Equal(digest, Digest(source));
        desktop.Close();

        void SelectAndInspect()
        {
            desktop.Until(() => desktop.Find("RefreshVaultButton").Current.IsEnabled && GridRows(desktop, "VaultGrid").Length == 1,
                "one listed vault entry");
            var row = Assert.Single(GridRows(desktop, "VaultGrid"));
            ((SelectionItemPattern)row.GetCurrentPattern(SelectionItemPattern.Pattern)).Select();
            desktop.Until(() => desktop.Text("InspectionState").StartsWith("SHA-256 проверен", StringComparison.Ordinal),
                "reviewed vault entry");
            Assert.Contains(digest, desktop.Text("InspectionMetadata"), StringComparison.OrdinalIgnoreCase);
            desktop.Click("CloseInspectorButton");
            desktop.Until(() => desktop.FindNow("CloseInspectorButton") is null
                && desktop.FindNow("DeleteVaultButton") is { Current.IsEnabled: true }
                && desktop.FindNow("RestoreVaultButton") is { Current.IsEnabled: true }, "vault actions after closing inspector");
        }
    }

    [Theory]
    [InlineData(3)]
    [InlineData(6)]
    [InlineData(10)]
    public void TransientNativeQueryFailuresRecoverWithoutClearingInheritedProtections(int failedPolicy)
    {
        var minima = new Dictionary<int, uint> { [3] = 3, [6] = 1, [10] = 7 };
        for (var failedRead = 0; failedRead < 3; failedRead++)
        for (var failureKind = 0; failureKind < 4; failureKind++)
        {
            var inherited = new Dictionary<int, uint> { [3] = 0x10, [6] = 0x20, [10] = 0x40 };
            var current = new Dictionary<int, uint>(inherited);
            var readCount = 0;
            uint? Read(int policy)
            {
                if (policy != failedPolicy || readCount++ != failedRead) return current[policy];
                if (failureKind == 0) return null;
                throw failureKind switch
                {
                    1 => new EntryPointNotFoundException(),
                    2 => new DllNotFoundException(),
                    _ => new BadImageFormatException()
                };
            }
            var attempts = new List<int>();
            bool Set(int policy, uint flags)
            {
                attempts.Add(policy);
                Assert.Equal(inherited[policy], flags & inherited[policy]);
                current[policy] = flags;
                return true;
            }

            Assert.Equal("partial", NativeHardening.Apply(_ => true, Set, Read));
            foreach (var policy in minima.Keys.Where(policy => policy != failedPolicy))
                Assert.Equal(minima[policy] | inherited[policy], current[policy]);
            // An unavailable initial/fresh snapshot must not authorize a write
            // that could discard flags. A failed final read retains the set.
            Assert.Equal(failedRead == 2, attempts.Contains(failedPolicy));
            attempts.Clear();
            Assert.Equal("enabled", NativeHardening.Apply(_ => true, Set, policy => current[policy]));
            Assert.Equal(failedRead == 2 ? Array.Empty<int>() : new[] { failedPolicy }, attempts);
            foreach (var policy in minima.Keys)
                Assert.Equal(minima[policy] | inherited[policy], current[policy]);
            attempts.Clear();
            Assert.Equal("enabled", NativeHardening.Apply(_ => true, Set, policy => current[policy]));
            Assert.Empty(attempts);
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void MissingNativeDependenciesAtEveryCallLeaveOtherProtectionsAttempted(int failureKind)
    {
        for (var failedCall = 0; failedCall < 4; failedCall++)
        {
            var calls = new List<(int Policy, uint Flags)>();
            bool Apply(int policy, uint flags)
            {
                calls.Add((policy, flags));
                if (calls.Count - 1 != failedCall) return true;
                throw failureKind switch
                {
                    0 => new EntryPointNotFoundException(),
                    1 => new DllNotFoundException(),
                    _ => new BadImageFormatException()
                };
            }
            Assert.Equal("partial", NativeHardening.Apply(flags => Apply(-1, flags), Apply));
            Assert.Equal(new[] { (-1, 0x800u), (3, 3u), (6, 1u), (10, 7u) }, calls);
        }
    }

    [Fact]
    public void NativeHardeningDoesNotHideProgrammingErrorsOrAcceptNullCallbacks()
    {
        var calls = 0;
        Assert.Throws<ArgumentNullException>(() => NativeHardening.Apply(null!, (_, _) => { calls++; return true; }));
        Assert.Throws<ArgumentNullException>(() => NativeHardening.Apply(_ => { calls++; return true; }, null!));
        Assert.Equal(0, calls);
        Assert.Throws<InvalidOperationException>(() => NativeHardening.Apply(_ => throw new InvalidOperationException(), (_, _) => true));
        Assert.Equal("enabled", NativeHardening.Apply(_ => true, (_, _) => true));
    }

    [Fact]
    public void NativeHardeningPreservesExistingFlagsAndVerifiesEveryPolicyAfterApplyingIt()
    {
        var current = new Dictionary<int, uint> { [3] = 0x10, [6] = 0x20, [10] = 0x40 };
        var calls = new List<string>();
        var result = NativeHardening.Apply(_ => true, (policy, flags) =>
        {
            calls.Add($"set:{policy}:{flags}");
            current[policy] = flags;
            return true;
        }, policy => { calls.Add($"get:{policy}"); return current[policy]; });
        Assert.Equal("enabled", result);
        Assert.Equal(new[] { "get:3", "get:6", "get:10", "get:3", "set:3:19", "get:6", "set:6:33", "get:10", "set:10:71", "get:3", "get:6", "get:10" }, calls);
    }

    [Fact]
    public void MitigationSettersPreserveBitsEnabledAfterTheInitialSnapshot()
    {
        var initial = new Dictionary<int, uint> { [3] = 0x10, [6] = 0x20, [10] = 0x40 };
        var current = new Dictionary<int, uint>(initial);
        var reads = new Dictionary<int, int>();
        var requested = new Dictionary<int, uint>();
        uint? Read(int policy)
        {
            var count = reads.GetValueOrDefault(policy);
            reads[policy] = count + 1;
            return count == 0 ? initial[policy] : current[policy];
        }

        Assert.Equal("enabled", NativeHardening.Apply(_ => true, (policy, flags) =>
        {
            requested[policy] = flags;
            current[policy] = flags;
            if (policy == 3) current[6] |= 0x80;
            return true;
        }, Read));
        Assert.Equal(0x13u, requested[3]);
        Assert.Equal(0xa1u, requested[6]);
        Assert.Equal(0x47u, requested[10]);
        Assert.Equal(initial[6], current[6] & initial[6]);
        Assert.Equal(0x80u, current[6] & 0x80u);
    }

    [Fact]
    public void UnavailablePreSetSnapshotSkipsOnlyThatPolicyAndReportsPartial()
    {
        var reads = new Dictionary<int, int>();
        var attempted = new List<int>();
        uint? Read(int policy)
        {
            var count = reads.GetValueOrDefault(policy);
            reads[policy] = count + 1;
            if (policy == 3 && count == 1) return null;
            return 0;
        }

        Assert.Equal("partial", NativeHardening.Apply(_ => true, (policy, _) =>
        {
            attempted.Add(policy);
            return true;
        }, Read));
        Assert.Equal(new[] { 6, 10 }, attempted);
        Assert.Equal(2, reads[3]);
        Assert.Equal(3, reads[6]);
        Assert.Equal(3, reads[10]);
    }

    [Fact]
    public void AlreadyVerifiedMitigationsAreNotReappliedAndRepeatedHardeningIsIdempotent()
    {
        var current = new Dictionary<int, uint> { [3] = 0x10, [6] = 0x20, [10] = 0x40 };
        var setters = new List<int>();
        var queries = new List<int>();
        string Apply() => NativeHardening.Apply(flags => { Assert.Equal(0x800u, flags); return true; }, (policy, flags) =>
        {
            setters.Add(policy);
            current[policy] = flags;
            return true;
        }, policy => { queries.Add(policy); return current[policy]; });
        Assert.Equal("enabled", Apply());
        Assert.Equal(new[] { 3, 6, 10 }, setters);
        setters.Clear();
        queries.Clear();
        Assert.Equal("enabled", Apply());
        Assert.Empty(setters);
        Assert.Equal(new[] { 3, 6, 10, 3, 6, 10, 3, 6, 10 }, queries);
        Assert.Equal(0x13u, current[3]);
        Assert.Equal(0x21u, current[6]);
        Assert.Equal(0x47u, current[10]);
    }

    [Fact]
    public void SeededMitigationStatesPreserveEveryExistingBitAndAttemptOnlyMissingProtections()
    {
        var random = new Random(58);
        var minima = new Dictionary<int, uint> { [3] = 3, [6] = 1, [10] = 7 };
        for (var iteration = 0; iteration < 256; iteration++)
        {
            var before = minima.Keys.ToDictionary(policy => policy, _ => (uint)random.NextInt64(1L << 32));
            var current = new Dictionary<int, uint>(before);
            var calls = new List<int>();
            Assert.Equal("enabled", NativeHardening.Apply(_ => true, (policy, flags) =>
            {
                calls.Add(policy);
                Assert.Equal(before[policy] | minima[policy], flags);
                current[policy] = flags;
                return true;
            }, policy => current[policy]));
            Assert.Equal(minima.Keys.Where(policy => (before[policy] & minima[policy]) != minima[policy]), calls);
            foreach (var policy in minima.Keys) Assert.Equal(before[policy] | minima[policy], current[policy]);
        }
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(3)]
    [InlineData(6)]
    [InlineData(10)]
    public void AlreadyEnabledPoliciesCannotHideAnIndependentProtectionFailure(int failedPolicy)
    {
        var current = new Dictionary<int, uint> { [3] = 3, [6] = 1, [10] = 7 };
        var queries = new List<int>();
        Assert.Equal("partial", NativeHardening.Apply(_ => failedPolicy != -1,
            (_, _) => throw new InvalidOperationException("An enabled or unreadable policy must not be set."),
            policy => { queries.Add(policy); return policy == failedPolicy ? null : current[policy]; }));
        var readable = new[] { 3, 6, 10 }.Where(policy => policy != failedPolicy);
        Assert.Equal(new[] { 3, 6, 10 }.Concat(readable).Concat(readable), queries);
    }

    [Fact]
    public void NativePolicyReaderAndSettersAllUseSystem32ImportsWithWindowsErrorPreservation()
    {
        const System.Reflection.BindingFlags flags = System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic;
        var types = typeof(NativeHardening).GetNestedTypes(System.Reflection.BindingFlags.NonPublic).Append(typeof(NativeHardening));
        var imports = types.SelectMany(type => type.GetMethods(flags))
            .Where(method => method.IsDefined(typeof(System.Runtime.InteropServices.DllImportAttribute), false)).ToArray();
        Assert.Equal(3, imports.Length);
        foreach (var method in imports)
        {
            var import = Assert.Single(method.GetCustomAttributes(typeof(System.Runtime.InteropServices.DllImportAttribute), false)
                .Cast<System.Runtime.InteropServices.DllImportAttribute>());
            Assert.Equal("kernel32.dll", import.Value);
            Assert.True(import.SetLastError);
            Assert.True(import.ExactSpelling);
            var search = Assert.Single(method.GetCustomAttributes(typeof(System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute), false)
                .Cast<System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute>());
            Assert.Equal(System.Runtime.InteropServices.DllImportSearchPath.System32, search.Paths);
        }
    }

    [Fact]
    public void DesktopArtifactsDoNotEmbedVendorIndicatorPlaintext()
    {
        byte[] probe = [49, 59, 41, 42, 63, 40, 41, 49, 35];
        for (var index = 0; index < probe.Length; index++) probe[index] ^= 0x5a;
        var guiAssembly = typeof(NativeHardening).Assembly.Location;
        var outputDirectory = Path.GetDirectoryName(guiAssembly)!;
        var artifacts = new[]
        {
            guiAssembly,
            typeof(QaSecurityTests).Assembly.Location,
            Path.Combine(outputDirectory, "VigorScanner.exe"),
            Path.Combine(outputDirectory, "vigor_scanner.exe")
        };
        foreach (var artifact in artifacts.Where(File.Exists))
            Assert.False(ContainsAsciiIgnoreCase(File.ReadAllBytes(artifact), probe), artifact);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(6)]
    [InlineData(10)]
    public void NativeSuccessWithoutTheRequestedFlagsIsReportedAsPartial(int failedPolicy)
    {
        var current = new Dictionary<int, uint> { [3] = 0, [6] = 0, [10] = 0 };
        var attempted = new List<int>();
        Assert.Equal("partial", NativeHardening.Apply(_ => true, (policy, flags) =>
        {
            attempted.Add(policy);
            current[policy] = policy == failedPolicy ? flags & ~1u : flags;
            return true;
        }, policy => current[policy]));
        Assert.Equal(new[] { 3, 6, 10 }, attempted);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void UnavailablePolicyQueriesNeverSkipIndependentProtectionsOrClaimFullSuccess(int failureKind)
    {
        foreach (var failedPolicy in new[] { 3, 6, 10 })
        foreach (var failReadback in new[] { false, true })
        {
            var queries = new Dictionary<int, int>();
            var applied = new Dictionary<int, uint>();
            uint? Read(int policy)
            {
                var phase = queries.GetValueOrDefault(policy);
                queries[policy] = phase + 1;
                if (policy != failedPolicy || phase != (failReadback ? 2 : 0)) return applied.GetValueOrDefault(policy);
                return failureKind switch
                {
                    0 => null,
                    1 => throw new EntryPointNotFoundException(),
                    2 => throw new DllNotFoundException(),
                    _ => throw new BadImageFormatException()
                };
            }
            Assert.Equal("partial", NativeHardening.Apply(_ => true, (policy, flags) =>
            { applied.Add(policy, flags); return true; }, Read));
            Assert.Equal(new[] { 3, 6, 10 }, queries.Keys);
            Assert.Equal(failReadback, applied.ContainsKey(failedPolicy));
            foreach (var policy in new[] { 3, 6, 10 }.Where(policy => policy != failedPolicy))
            {
                Assert.True(applied.ContainsKey(policy));
                Assert.Equal(3, queries[policy]);
            }
            Assert.Equal(failReadback ? 3 : 1, queries[failedPolicy]);
        }
    }

    [Fact]
    public void FailedMitigationSetsAreReportedAsPartialAndDoNotStopLaterPolicies()
    {
        for (var failedCall = 0; failedCall < 4; failedCall++)
        {
            var calls = 0;
            var configured = new Dictionary<int, uint>();
            bool Apply() => calls++ != failedCall;
            Assert.Equal("partial", NativeHardening.Apply(_ => Apply(), (policy, flags) =>
            { configured[policy] = flags; return Apply(); }, policy => configured.GetValueOrDefault(policy)));
            Assert.Equal(4, calls);
        }
        Assert.Throws<InvalidOperationException>(() => NativeHardening.Apply(_ => true, (_, _) => true,
            _ => throw new InvalidOperationException("invalid policy reader")));
    }

    [Theory]
    [InlineData(3, 3u)]
    [InlineData(6, 1u)]
    [InlineData(10, 7u)]
    public void NewlyEnabledPermanentPoliciesWithLostInheritedBitsAreReportedWithoutReapplying(int changedPolicy, uint minimum)
    {
        var current = new Dictionary<int, uint> { [3] = 0, [6] = 0, [10] = 0 };
        current[changedPolicy] = 0x80;
        var setters = new List<int>();
        var status = NativeHardening.Apply(_ =>
        {
            current[changedPolicy] = minimum;
            return true;
        }, (policy, flags) =>
        {
            setters.Add(policy);
            current[policy] = flags;
            return true;
        }, policy => current[policy]);

        Assert.Equal("partial", status);
        Assert.Equal(current.Keys.Where(policy => policy != changedPolicy), setters);
        Assert.Equal(new uint[] { 3, 1, 7 }, current.Values);
    }

    [Fact]
    public async Task RealEngineRestoresReviewedUnicodeItemAfterExclusiveKeyLockIsReleased()
    {
        using var fixture = new FixtureDirectory();
        var application = Directory.CreateDirectory(Path.Combine(fixture.Path, "application")).FullName;
        var client = new EngineClient(Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe"), application);
        var source = fixture.Write("targets/資料-\u202efdp.exe", "ordinary reviewed document");
        var digest = Digest(source);
        var scan = await client.ScanAsync(new(ScanMode.Custom, [source], new()), null, CancellationToken.None);
        var container = (await client.QuarantineAsync(Assert.Single(scan.Files), true)).Path;
        var reviewed = Assert.Single((await client.ListVaultAsync()).Entries);
        Assert.Null(reviewed.Error);
        Assert.Equal(source, reviewed.OriginalPath);
        Assert.Equal(digest, reviewed.Sha256, ignoreCase: true);
        var key = Path.Combine(application, ".vigor", "quarantine.key");
        var keyDigest = Digest(key);
        var containerDigest = Digest(container);
        using (var exclusive = new FileStream(key, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var unavailable = Assert.Single((await client.ListVaultAsync()).Entries);
            Assert.Equal(reviewed.File, unavailable.File);
            Assert.False(string.IsNullOrWhiteSpace(unavailable.Error));
            Assert.Empty(unavailable.Sha256);
            Assert.Empty(unavailable.OriginalPath);
            Assert.Null(unavailable.ReviewedScore);
            Assert.Null(unavailable.QuarantinedAtUnixMs);
            await Assert.ThrowsAsync<IOException>(() => client.InspectVaultAsync(reviewed, new()));
            await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(reviewed, true, true));
            await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(reviewed, false, true));
            Assert.False(File.Exists(source));
            Assert.Equal(containerDigest, Digest(container));
        }

        var recovered = Assert.Single((await client.ListVaultAsync()).Entries);
        Assert.Null(recovered.Error);
        Assert.Equal(reviewed.File, recovered.File);
        Assert.Equal(reviewed.Sha256, recovered.Sha256);
        var inspection = await client.InspectVaultAsync(recovered, new());
        Assert.True(inspection.PayloadVerified);
        Assert.Equal(source, inspection.Entry.OriginalPath);
        Assert.False(File.Exists(source));
        await client.VaultActionAsync(recovered, true, true);
        Assert.Equal(digest, Digest(source));
        await client.VaultActionAsync(recovered, false, true);
        Assert.Empty((await client.ListVaultAsync()).Entries);
        Assert.Equal(keyDigest, Digest(key));
        Directory.Move(application, Path.Combine(fixture.Path, "released"));
    }

    [Fact]
    public async Task RealEngineMixedScanKeepsUnicodeResultsDistinctAndRetriesOnlyTheLockedFile()
    {
        using var fixture = new FixtureDirectory();
        var application = Directory.CreateDirectory(Path.Combine(fixture.Path, "application")).FullName;
        var client = new EngineClient(Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe"), application);
        var first = fixture.Write("targets/résumé-📄.txt", "first");
        var second = fixture.Write("targets/re\u0301sume\u0301-📄.txt", "second");
        var locked = fixture.Write("targets/отчёт-\u202efdp.exe", "ordinary locked document");
        var root = Path.GetDirectoryName(first)!;
        var limit = Path.Combine(root, "資料.bin");
        var oversized = Path.Combine(root, "資料-2.bin");
        const int size = 1024 * 1024;
        using (var stream = File.Create(limit)) stream.SetLength(size);
        using (var stream = File.Create(oversized)) stream.SetLength(size + 1);
        var settings = new ScannerSettings { Threads = 2, MaxFileSizeMiB = 1 };
        var expected = new[] { first, second, locked, limit, oversized }.ToDictionary(path => path, Digest);
        using (var exclusive = new FileStream(locked, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var report = await client.ScanAsync(new(ScanMode.Custom, [root], settings), null, CancellationToken.None);
            Assert.False(report.Cancelled);
            Assert.Empty(report.Issues);
            Assert.Equal(3, report.Summary.Scanned);
            Assert.Equal(1, report.Summary.Skipped);
            Assert.Equal(1, report.Summary.Errors);
            Assert.Equal(size + 11, report.Summary.BytesScanned);
            var files = report.Files.ToDictionary(file => file.Path, StringComparer.Ordinal);
            Assert.Equal(expected.Count, files.Count);
            foreach (var path in new[] { first, second, limit })
            {
                Assert.Equal("scanned", files[path].Status.Kind);
                Assert.Equal(expected[path], files[path].Hashes?.Sha256, ignoreCase: true);
                Assert.DoesNotContain(files[path].Findings, finding => finding.RuleId == "filename.unicode_rlo");
            }
            Assert.Equal("error", files[locked].Status.Kind);
            Assert.Equal(locked, files[locked].Status.Issue?.Path);
            Assert.Equal("skipped", files[oversized].Status.Kind);
            foreach (var path in new[] { locked, oversized })
            {
                Assert.Null(files[path].Hashes);
                await Assert.ThrowsAsync<InvalidOperationException>(() => client.QuarantineAsync(files[path], true));
            }
            Assert.False(Directory.Exists(client.VaultDirectory));
        }

        var retry = await client.ScanAsync(new(ScanMode.Custom, [locked], settings), null, CancellationToken.None);
        var reviewed = Assert.Single(retry.Files);
        Assert.Equal(locked, reviewed.Path);
        Assert.Equal(expected[locked], reviewed.Hashes?.Sha256, ignoreCase: true);
        Assert.Contains(reviewed.Findings, finding => finding.RuleId == "filename.unicode_rlo");
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.QuarantineAsync(reviewed, false));
        Assert.False(Directory.Exists(client.VaultDirectory));
        foreach (var (path, digest) in expected) Assert.Equal(digest, Digest(path));
        Directory.Move(root, Path.Combine(fixture.Path, "released"));
    }

    [Fact]
    public async Task RealEngineExcludesTheLockedVaultButScansAndProtectsItsSibling()
    {
        using var fixture = new FixtureDirectory();
        var hidden = fixture.Write("application/Quarantine/資料-\u202efdp.exe", "ordinary vault fixture");
        var empty = fixture.Write("application/Quarantine-copy/空.txt", "");
        var visible = fixture.Write("application/Quarantine-copy/資料-\u202efdp.exe", "ordinary sibling fixture");
        var application = Path.Combine(fixture.Path, "application");
        var client = new EngineClient(Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe"), application);
        var original = new[] { hidden, empty, visible }.ToDictionary(path => path, Digest);
        using (var exclusive = new FileStream(hidden, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var report = await client.ScanAsync(new(ScanMode.Custom, [application, hidden, visible], new()), null, CancellationToken.None);
            Assert.False(report.Cancelled);
            Assert.Empty(report.Issues);
            Assert.Equal(2, report.Summary.Scanned);
            Assert.Equal(1, report.Summary.Skipped);
            Assert.Equal(0, report.Summary.Errors);
            Assert.Equal(new FileInfo(visible).Length, report.Summary.BytesScanned);
            var files = report.Files.ToDictionary(file => file.Path, StringComparer.Ordinal);
            Assert.Equal(3, files.Count);
            var skipped = files[client.VaultDirectory];
            Assert.Equal("skipped", skipped.Status.Kind);
            Assert.Equal("Excluded", skipped.Status.Reason);
            Assert.Null(skipped.Hashes);
            Assert.Empty(skipped.Findings);
            Assert.Same(skipped, Assert.Single(MainWindow.BuildAccessIssues(report)).File);
            foreach (var path in new[] { empty, visible })
            {
                Assert.Equal("scanned", files[path].Status.Kind);
                Assert.Equal(original[path], files[path].Hashes?.Sha256, ignoreCase: true);
            }
            Assert.Equal(0, files[empty].Size);
            Assert.True(files[visible].Score > 0);
            Assert.Contains(files[visible].Findings, finding => finding.RuleId == "filename.unicode_rlo");
            await Assert.ThrowsAsync<InvalidOperationException>(() => client.QuarantineAsync(files[visible], true));
        }
        Assert.Equal(hidden, Assert.Single(Directory.EnumerateFiles(client.VaultDirectory)));
        foreach (var (path, digest) in original) Assert.Equal(digest, Digest(path));
        Directory.Move(application, Path.Combine(fixture.Path, "released"));
    }

    [Fact]
    public async Task RealEngineListsHealthyLockedAndDamagedVaultEntriesIndependently()
    {
        using var fixture = new FixtureDirectory();
        var application = Directory.CreateDirectory(Path.Combine(fixture.Path, "application")).FullName;
        var client = new EngineClient(Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe"), application);
        var healthy = fixture.Write("targets/счёт-\u202efdp.exe", "ordinary reviewed document");
        var locked = fixture.Write("targets/locked.pdf.exe", "ordinary locked document");
        var damaged = fixture.Write("targets/資料.pdf.exe", new string('x', 65537));
        var report = await client.ScanAsync(new(ScanMode.Custom, [Path.GetDirectoryName(healthy)!], new()), null, CancellationToken.None);
        var containers = new Dictionary<string, string>();
        foreach (var file in report.Files) containers.Add(file.Path, (await client.QuarantineAsync(file, true)).Path);
        var reviewed = (await client.ListVaultAsync()).Entries.ToDictionary(entry => entry.OriginalPath);
        Assert.Equal(3, reviewed.Count);
        var saved = File.ReadAllBytes(containers[damaged]);
        var corrupt = (byte[])saved.Clone();
        corrupt[^1] ^= 1;
        File.WriteAllBytes(containers[damaged], corrupt);
        using (var exclusive = new FileStream(containers[locked], FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var listing = (await client.ListVaultAsync()).Entries.ToDictionary(entry => entry.File);
            Assert.Equal(3, listing.Count);
            var valid = listing[reviewed[healthy].File];
            Assert.Null(valid.Error);
            Assert.Equal(healthy, valid.OriginalPath);
            Assert.True((await client.InspectVaultAsync(valid, new())).PayloadVerified);
            foreach (var source in new[] { locked, damaged })
            {
                var unavailable = listing[reviewed[source].File];
                Assert.False(string.IsNullOrWhiteSpace(unavailable.Error));
                Assert.Empty(unavailable.Sha256);
                Assert.Empty(unavailable.OriginalPath);
                await Assert.ThrowsAsync<IOException>(() => client.InspectVaultAsync(reviewed[source], new()));
                await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(reviewed[source], true, true));
                await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(reviewed[source], false, true));
                Assert.False(File.Exists(source));
            }
        }
        Assert.Equal(corrupt, File.ReadAllBytes(containers[damaged]));
        File.WriteAllBytes(containers[damaged], saved);
        var recovered = (await client.ListVaultAsync()).Entries;
        Assert.Equal(3, recovered.Count);
        foreach (var entry in recovered)
        {
            Assert.Null(entry.Error);
            Assert.Equal(reviewed[entry.OriginalPath].Sha256, entry.Sha256);
            await client.VaultActionAsync(entry, true, true);
            Assert.Equal(entry.Sha256, Digest(entry.OriginalPath), ignoreCase: true);
            await client.VaultActionAsync(entry, false, true);
        }
        Assert.Empty((await client.ListVaultAsync()).Entries);
    }

    [Fact]
    public async Task RealEngineRejectsForgedDeletionAndLeavesNoLocksAfterFailedVaultActions()
    {
        using var fixture = new FixtureDirectory();
        var application = Path.Combine(fixture.Path, "application");
        Directory.CreateDirectory(application);
        var source = fixture.Write("targets/notice.pdf.exe", "ordinary synthetic security audit content");
        var engine = Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");
        var client = new EngineClient(engine, application);
        var report = await client.ScanAsync(new(ScanMode.Custom, [source], new()), null, CancellationToken.None);
        var file = Assert.Single(report.Files);
        var path = (await client.QuarantineAsync(file, true)).Path;
        var original = File.ReadAllBytes(path);
        var entry = Assert.Single((await client.ListVaultAsync()).Entries);
        Assert.Null(entry.Error);
        var forged = (byte[])original.Clone();
        forged[^1] ^= 1;
        File.WriteAllBytes(path, forged);
        var damaged = Assert.Single((await client.ListVaultAsync()).Entries);
        Assert.NotNull(damaged.Error);
        Assert.Empty(damaged.Sha256);
        Assert.Empty(damaged.OriginalPath);
        await Assert.ThrowsAsync<InvalidDataException>(() => client.InspectVaultAsync(damaged, new()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.VaultActionAsync(damaged, true, true));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.VaultActionAsync(damaged, false, true));
        // A previously healthy selection must also be reverified by the engine.
        await Assert.ThrowsAsync<IOException>(() => client.InspectVaultAsync(entry, new()));
        await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(entry, true, true));
        await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(entry, false, true));
        Assert.Equal(forged, File.ReadAllBytes(path));
        Assert.False(File.Exists(source));
        File.WriteAllBytes(path, original);
        Assert.True((await client.InspectVaultAsync(entry, new())).PayloadVerified);

        var pathLength = (int)(BitConverter.ToUInt32(original, 45) & 0x7fff_ffff);
        var forgedHeader = (byte[])original.Clone();
        forgedHeader[65 + pathLength + 4] ^= 1;
        File.WriteAllBytes(path, forgedHeader);
        await Assert.ThrowsAsync<IOException>(() => client.InspectVaultAsync(entry, new()));
        await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(entry, true, true));
        await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(entry, false, true));
        Assert.Equal(forgedHeader, File.ReadAllBytes(path));
        Assert.False(File.Exists(source));
        File.WriteAllBytes(path, original);

        await client.VaultActionAsync(entry, true, true);
        Assert.Equal("ordinary synthetic security audit content", File.ReadAllText(source));
        await client.VaultActionAsync(entry, false, true);
        Assert.Empty((await client.ListVaultAsync()).Entries);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4096)]
    [InlineData(64 * 1024 * 1024)]
    public async Task ReportByteLimitChecksExactBoundaryAndOneSentinelByteInBothReadModes(int limit)
    {
        foreach (var asynchronous in new[] { false, true })
        {
            foreach (var length in new[] { (long)limit, (long)limit + 1 })
            {
                using var source = new SyntheticReportStream(length, 701);
                using var bounded = new BoundedReadStream(source, limit);
                var buffer = new byte[8192];
                long received = 0;
                async Task Drain()
                {
                    int read;
                    do
                    {
                        read = asynchronous ? await bounded.ReadAsync(buffer) : bounded.Read(buffer, 0, buffer.Length);
                        received += read;
                    } while (read != 0);
                }
                if (length <= limit)
                {
                    await Drain();
                    Assert.Equal(length, received);
                }
                else
                {
                    var error = await Assert.ThrowsAsync<IOException>(Drain);
                    Assert.Contains("limit", error.Message);
                    Assert.InRange(received, 0, limit);
                }
                Assert.Equal(length, source.TotalRead);
            }
        }
    }

    [Fact]
    public async Task ValidJsonPrefixCannotConcealAnOversizedReportOrReturnAPartialObject()
    {
        const int limit = 64 * 1024 * 1024;
        // Generate the full desktop boundary without retaining a 64 MiB string.
        foreach (var length in new[] { limit - 1L, limit, limit + 1L })
        {
            using var source = new SyntheticReportStream(length, 8192);
            using var bounded = new BoundedReadStream(source, limit);
            if (length <= limit)
                Assert.NotNull(await JsonSerializer.DeserializeAsync<ScanReport>(bounded, WireJson.Options));
            else
                await Assert.ThrowsAsync<IOException>(async () => await JsonSerializer.DeserializeAsync<ScanReport>(bounded, WireJson.Options));
            Assert.Equal(length, source.TotalRead);
        }
    }

    [Fact]
    public async Task TruncatedJsonAndDeepNestingFailRatherThanProducingActionableReports()
    {
        foreach (var text in new[] { "{", "{\"files\":[{}", new string('[', 100) + new string(']', 100), "{}{}" })
        {
            using var source = new MemoryStream(Encoding.UTF8.GetBytes(text));
            using var bounded = new BoundedReadStream(source, 4096);
            await Assert.ThrowsAsync<JsonException>(async () => await JsonSerializer.DeserializeAsync<ScanReport>(bounded, WireJson.Options));
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(7)]
    [InlineData(4093)]
    public async Task FragmentedUnicodeReportsCountUtf8BytesAndRejectOneByteOverTheLimit(int chunkSize)
    {
        var path = "отчёт-文件-🛡-\u202e.txt";
        // Use raw UTF-8, including four-byte characters split across reads.
        var bytes = Encoding.UTF8.GetBytes("{\"schema_version\":1,\"summary\":{},\"files\":[{\"path\":\"" + path + "\"}]}");
        foreach (var limit in new[] { bytes.Length - 1, bytes.Length, bytes.Length + 1 })
        {
            using var source = new SyntheticReportStream(bytes.Length, chunkSize, bytes);
            using var bounded = new BoundedReadStream(source, limit);
            if (limit < bytes.Length)
                await Assert.ThrowsAsync<IOException>(async () => await JsonSerializer.DeserializeAsync<ScanReport>(bounded, WireJson.Options));
            else
            {
                var report = await JsonSerializer.DeserializeAsync<ScanReport>(bounded, WireJson.Options);
                Assert.Equal(path, Assert.Single(Assert.IsType<ScanReport>(report).Files).Path);
            }
            Assert.Equal(bytes.Length, source.TotalRead);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(17)]
    [InlineData(8192)]
    public async Task OversizedSingleJsonTokenFailsWithinOneSentinelByteWithoutReturningAReport(int chunkSize)
    {
        const int limit = 4096;
        var prefix = Encoding.UTF8.GetBytes("{\"schema_version\":1,\"summary\":{},\"files\":[{\"path\":\"" + new string('x', 16384));
        using var source = new SyntheticReportStream(prefix.Length, chunkSize, prefix);
        using var bounded = new BoundedReadStream(source, limit);
        await Assert.ThrowsAsync<IOException>(async () => await JsonSerializer.DeserializeAsync<ScanReport>(bounded, WireJson.Options));
        Assert.Equal(limit + 1, source.TotalRead);
    }

    [Fact]
    public void TruncatedAndSeededCorruptIntegrityManifestsNeverReplaceTheExistingPin()
    {
        using var fixture = new FixtureDirectory();
        var hashes = CreatePackage(fixture);
        var manifest = Path.Combine(fixture.Path, "integrity.json");
        var original = File.ReadAllBytes(manifest);
        for (var length = 0; length < original.Length; length++)
        {
            // A partial JSON object can never represent a complete manifest.
            File.WriteAllBytes(manifest, original[..length]);
            var error = Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
            Assert.IsAssignableFrom<JsonException>(error.InnerException);
            Assert.Equal(original[..length], File.ReadAllBytes(manifest));
        }
        var random = new Random(58);
        for (var iteration = 0; iteration < 128; iteration++)
        {
            var altered = new Dictionary<string, string>(hashes);
            var name = hashes.Keys.ElementAt(iteration % hashes.Count);
            var pin = altered[name].ToCharArray();
            var index = random.Next(pin.Length);
            pin[index] = pin[index] == '0' ? '1' : '0';
            altered[name] = new string(pin);
            var bytes = JsonSerializer.SerializeToUtf8Bytes(altered);
            File.WriteAllBytes(manifest, bytes);
            Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
            Assert.Equal(bytes, File.ReadAllBytes(manifest));
        }
        File.WriteAllBytes(manifest, original);
        Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
        foreach (var (name, hash) in hashes) Assert.Equal(hash, Digest(Path.Combine(fixture.Path, name)));
    }

    [Theory]
    [InlineData("vigor_scanner.exe")]
    [InlineData("VigorScanner.exe")]
    [InlineData("rules/отчёт\u202e.txt")]
    [InlineData("data/feeds.vdb")]
    public void PackagePinsDetectSameLengthTamperingInEveryResourceRole(string resource)
    {
        using var fixture = new FixtureDirectory();
        var hashes = CreatePackage(fixture);
        var file = Path.Combine(fixture.Path, resource);
        var before = File.ReadAllBytes(file);
        var timestamp = File.GetLastWriteTimeUtc(file);
        var changed = (byte[])before.Clone();
        changed[0] ^= 1;
        File.WriteAllBytes(file, changed);
        File.SetLastWriteTimeUtc(file, timestamp);
        var error = Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
        Assert.Contains("Integrity check failed", error.Message);
        Assert.Equal(hashes, JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(fixture.Path, "integrity.json"))));
        File.WriteAllBytes(file, before);
        Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
    }

    [Fact]
    public void PackageRejectsUnlistedUnicodeResourcesInvalidPinsTraversalAndOversizedManifest()
    {
        using var fixture = new FixtureDirectory();
        var hashes = CreatePackage(fixture);
        var manifest = Path.Combine(fixture.Path, "integrity.json");
        var original = File.ReadAllText(manifest);
        foreach (var tree in new[] { "rules", "data" })
        {
            var added = fixture.Write(tree + "/unlisted-\u202e文件.txt", "inert extra resource");
            Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
            File.Delete(added);
        }
        foreach (var invalid in new[] { "", new string('a', 63), new string('g', 64), new string('a', 65), new string('é', 32) })
        {
            var altered = new Dictionary<string, string>(hashes) { ["vigor_scanner.exe"] = invalid };
            File.WriteAllText(manifest, JsonSerializer.Serialize(altered));
            Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
        }
        foreach (var name in new[] { "../escape.txt", "..\\escape.txt", Path.Combine(fixture.Path, "absolute.txt") })
        {
            var altered = new Dictionary<string, string>(hashes) { [name] = new string('a', 64) };
            File.WriteAllText(manifest, JsonSerializer.Serialize(altered));
            Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
        }
        File.WriteAllText(manifest, new string(' ', 512 * 1024 + 1));
        Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
        File.WriteAllText(manifest, original);
        Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
    }

    [Fact]
    public void ReadOnlyPackageFilesVerifyAndLockedFilesFailWithoutMutation()
    {
        using var fixture = new FixtureDirectory();
        var hashes = CreatePackage(fixture);
        var paths = hashes.Keys.Append("integrity.json").Select(name => Path.Combine(fixture.Path, name)).ToArray();
        var attributes = paths.Select(File.GetAttributes).ToArray();
        try
        {
            foreach (var path in paths) File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.ReadOnly);
            Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
            foreach (var path in paths)
            {
                using (var locked = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
                    Assert.ThrowsAny<IOException>(() => IntegrityVerifier.Verify(fixture.Path));
                Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
            }
            foreach (var (name, hash) in hashes) Assert.Equal(hash, Digest(Path.Combine(fixture.Path, name)));
        }
        finally
        {
            for (var index = 0; index < paths.Length; index++) File.SetAttributes(paths[index], attributes[index]);
        }
    }

    [Fact]
    public void ReadOnlyReportDestinationIsPreservedAndExportLeavesNoStagingFiles()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("отчёт\u202e.html", "preserve reviewed report");
        var attributes = File.GetAttributes(path);
        try
        {
            File.SetAttributes(path, attributes | FileAttributes.ReadOnly);
            Assert.ThrowsAny<IOException>(() => ReportExporter.SaveNew(path, new ScanReport()));
            Assert.Equal("preserve reviewed report", File.ReadAllText(path));
            Assert.Equal([path], Directory.GetFiles(fixture.Path));
        }
        finally { File.SetAttributes(path, attributes); }
    }

    [Theory]
    [InlineData("../item.vq")]
    [InlineData("..\\item.vq")]
    [InlineData("item.vq:stream")]
    [InlineData("item.vq.exe")]
    public async Task InvalidVaultIdentifiersNeverReachEngineLaunch(string name)
    {
        using var fixture = new FixtureDirectory();
        var client = new EngineClient(Path.Combine(fixture.Path, "engine-must-not-launch.exe"), fixture.Path);
        var item = new VaultEntry { File = name, Sha256 = new string('a', 64) };
        await Assert.ThrowsAsync<InvalidDataException>(() => client.InspectVaultAsync(item, new()));
        await Assert.ThrowsAsync<InvalidDataException>(() => client.VaultActionAsync(item, false, true));
        Assert.Empty(Directory.GetFileSystemEntries(fixture.Path));
    }

    [Fact]
    public async Task EmbeddedNullVaultIdentifierFailsClosedWithoutMutatingTheVault()
    {
        using var fixture = new FixtureDirectory();
        var existing = fixture.Write("Quarantine/item.vq", "ordinary synthetic invalid container");
        var before = File.ReadAllBytes(existing);
        var engine = Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");
        var client = new EngineClient(engine, fixture.Path);
        var item = new VaultEntry { File = "item\0.vq", Sha256 = new string('a', 64) };
        await Assert.ThrowsAsync<IOException>(() => client.InspectVaultAsync(item, new()));
        await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(item, false, true));
        Assert.Equal(before, File.ReadAllBytes(existing));
        Assert.Equal([existing], Directory.GetFiles(client.VaultDirectory));
    }

    [Fact]
    public async Task RealEngineQuarantinesReadOnlyUnicodeSourcesAfterUnlockAndReadOnlyVaultsRemainRecoverable()
    {
        using var fixture = new FixtureDirectory();
        var application = Path.Combine(fixture.Path, "application");
        Directory.CreateDirectory(application);
        var source = fixture.Write("targets/счёт-文件\u202e.pdf.exe", "ordinary synthetic security audit content");
        var original = File.ReadAllBytes(source);
        var attributes = File.GetAttributes(source);
        var engine = Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");
        var client = new EngineClient(engine, application);
        string? container = null;
        FileAttributes vaultAttributes = default;
        try
        {
            var guarded = attributes | FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System;
            File.SetAttributes(source, guarded);
            var report = await client.ScanAsync(new(ScanMode.Custom, [source], new()), null, CancellationToken.None);
            Assert.Equal(0, report.Summary.Errors);
            var file = Assert.Single(report.Files);
            Assert.True(file.Score > 0);
            using (File.Open(source, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                var error = await Assert.ThrowsAsync<IOException>(() => client.QuarantineAsync(file, true));
                foreach (var language in new[] { "ru", "en" })
                {
                    var ui = new UiText { Language = language };
                    Assert.Contains(language == "ru" ? "процесс" : "process", ui.QuarantineFailure(error));
                    Assert.Equal(ui["VaultActionFailed"], ui.QuarantineFailure(new IOException("access denied")));
                }
            }
            Assert.Equal(original, File.ReadAllBytes(source));
            Assert.Equal(guarded, File.GetAttributes(source));
            Assert.False(Directory.Exists(client.VaultDirectory));

            container = (await client.QuarantineAsync(file, true)).Path;
            var encoded = File.ReadAllBytes(container);
            var entry = Assert.Single((await client.ListVaultAsync()).Entries);
            Assert.Equal(source, entry.OriginalPath);
            vaultAttributes = File.GetAttributes(container);
            File.SetAttributes(container, vaultAttributes | FileAttributes.ReadOnly);

            Assert.True((await client.InspectVaultAsync(entry, new())).PayloadVerified);
            await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(entry, false, true));
            Assert.Equal(encoded, File.ReadAllBytes(container));
            Assert.False(File.Exists(source));
            Assert.Equal(source, (await client.VaultActionAsync(entry, true, true)).Path);
            Assert.Equal(original, File.ReadAllBytes(source));
            Assert.Equal(encoded, File.ReadAllBytes(container));

            File.SetAttributes(container, vaultAttributes);
            await client.VaultActionAsync(entry, false, true);
            Assert.Empty((await client.ListVaultAsync()).Entries);
        }
        finally
        {
            if (File.Exists(source)) File.SetAttributes(source, attributes);
            if (container is not null && File.Exists(container)) File.SetAttributes(container, vaultAttributes);
        }
    }

    [Fact]
    public void MissingManifestIsExplicitlyUnanchoredAndNeverSilentlyRecreated()
    {
        using var fixture = new FixtureDirectory();
        var hashes = CreatePackage(fixture);
        var manifest = Path.Combine(fixture.Path, "integrity.json");
        File.Delete(manifest);
        var result = IntegrityVerifier.Verify(fixture.Path);
        Assert.False(result.Anchored);
        Assert.Empty(result.Hashes);
        Assert.Contains("unanchored", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(File.Exists(manifest));
        foreach (var (name, hash) in hashes) Assert.Equal(hash, Digest(Path.Combine(fixture.Path, name)));
    }

    [Fact]
    public async Task CancelledAndEmptyReportReadsConsumeNoInputOrByteBudget()
    {
        using var source = new SyntheticReportStream(4096, 701);
        using var bounded = new BoundedReadStream(source, 4096);
        var buffer = new byte[8192];
        Assert.Equal(0, bounded.Read(buffer, 0, 0));
        Assert.Equal(0, await bounded.ReadAsync(Memory<byte>.Empty));
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await bounded.ReadAsync(buffer, cancellation.Token));
        Assert.Equal(0, source.TotalRead);
        long received = 0;
        int read;
        while ((read = await bounded.ReadAsync(buffer)) != 0) received += read;
        Assert.Equal(4096, received);
        Assert.Equal(4096, source.TotalRead);
    }

    [Theory]
    [InlineData(".")]
    [InlineData(" ")]
    public async Task RealEngineRejectsVaultDirectoryAliasesAndReviewedEvidenceRemainsRecoverable(string suffix)
    {
        using var fixture = new FixtureDirectory();
        var application = Path.Combine(fixture.Path, "application");
        Directory.CreateDirectory(application);
        var source = fixture.Write("targets/notice.pdf.exe", "ordinary synthetic security audit content");
        var engine = Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");
        var client = new EngineClient(engine, application);
        var report = await client.ScanAsync(new(ScanMode.Custom, [source], new()), null, CancellationToken.None);
        var file = Assert.Single(report.Files);
        var container = (await client.QuarantineAsync(file, true)).Path;
        var original = File.ReadAllBytes(container);
        var entry = Assert.Single((await client.ListVaultAsync()).Entries);
        // Pass the spelling directly to the trusted engine: desktop path
        // normalization can erase a trailing-dot/space alias before launch.
        foreach (var action in new[] { "inspect", "restore", "delete" })
        {
            var arguments = new List<string> { "vault", action, "--directory",
                application + suffix + Path.DirectorySeparatorChar + "Quarantine",
                "--file", entry.File, "--sha256", entry.Sha256 };
            if (action != "inspect") arguments.Add("--confirm");
            using var child = new System.Diagnostics.Process
            { StartInfo = ScannerArguments.StartInfo(engine, application, arguments) };
            Assert.True(child.Start());
            var stdout = child.StandardOutput.ReadToEndAsync();
            var stderr = child.StandardError.ReadToEndAsync();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try { await child.WaitForExitAsync(deadline.Token); }
            finally
            {
                if (!child.HasExited) child.Kill(entireProcessTree: true);
                await child.WaitForExitAsync();
            }
            Assert.NotEqual(0, child.ExitCode);
            Assert.Empty(await stdout);
            Assert.Contains("ambiguous Windows filename", await stderr);
        }
        Assert.False(File.Exists(source));
        Assert.Equal(original, File.ReadAllBytes(container));
        Assert.Equal([container], Directory.GetFiles(client.VaultDirectory));

        Assert.True((await client.InspectVaultAsync(entry, new())).PayloadVerified);
        await client.VaultActionAsync(entry, true, true);
        Assert.Equal("ordinary synthetic security audit content", File.ReadAllText(source));
        Assert.Equal(original, File.ReadAllBytes(container));
        await client.VaultActionAsync(entry, false, true);
        Assert.Empty((await client.ListVaultAsync()).Entries);
        Directory.Move(application, Path.Combine(fixture.Path, "moved-application"));
    }

    [Theory]
    [InlineData(3)]
    [InlineData(6)]
    [InlineData(10)]
    public void NativeReadbackMustPreserveInheritedFlagsAsWellAsMinimumProtections(int failedPolicy)
    {
        var before = new Dictionary<int, uint> { [3] = 0x10, [6] = 0x20, [10] = 0x40 };
        var current = new Dictionary<int, uint>(before);
        var attempted = new List<int>();
        Assert.Equal("partial", NativeHardening.Apply(_ => true, (policy, requested) =>
        {
            attempted.Add(policy);
            current[policy] = policy == failedPolicy ? requested & ~before[policy] : requested;
            return true;
        }, policy => current[policy]));
        Assert.Equal(new[] { 3, 6, 10 }, attempted);
        foreach (var policy in before.Keys.Where(policy => policy != failedPolicy))
            Assert.Equal(before[policy], current[policy] & before[policy]);
    }

    [Theory]
    [InlineData(3, false)]
    [InlineData(3, true)]
    [InlineData(6, false)]
    [InlineData(6, true)]
    public void LaterPolicyChangesCannotHideTheLossOfAnEarlierProtection(int changedPolicy, bool inherited)
    {
        var current = new Dictionary<int, uint> { [3] = 0x13, [6] = 0x21, [10] = 0 };
        var queries = new List<int>();
        var setters = new List<int>();
        Assert.Equal("partial", NativeHardening.Apply(_ => true, (policy, requested) =>
        {
            setters.Add(policy);
            current[policy] = requested;
            // Model a host changing an earlier, already-enabled policy while
            // the remaining startup protections are being configured.
            current[changedPolicy] &= ~(inherited ? (changedPolicy == 3 ? 0x10u : 0x20u) : 1u);
            return true;
        }, policy => { queries.Add(policy); return current[policy]; }));
        Assert.Equal(new[] { 10 }, setters);
        Assert.Equal(new[] { 3, 6, 10, 3, 6, 10, 3, 6, 10 }, queries);
    }

    [Theory]
    [InlineData(6)]
    [InlineData(10)]
    public void EarlierPolicySettersCannotEraseInheritedProtectionsBeforeTheirSnapshot(int changedPolicy)
    {
        var initial = new Dictionary<int, uint> { [3] = 0x10, [6] = 0x20, [10] = 0x40 };
        var current = new Dictionary<int, uint>(initial);
        var calls = new List<string>();
        Assert.Equal("enabled", NativeHardening.Apply(_ => true, (policy, requested) =>
        {
            calls.Add($"set:{policy}");
            current[policy] = requested;
            if (policy == 3) current[changedPolicy] = 0;
            return true;
        }, policy => { calls.Add($"get:{policy}"); return current[policy]; }));
        foreach (var (policy, inherited) in initial)
            Assert.Equal(inherited, current[policy] & inherited);
        Assert.Equal(new[] { "get:3", "get:6", "get:10" }, calls.Take(3));
    }

    [Theory]
    [InlineData(6, false)]
    [InlineData(6, true)]
    [InlineData(10, false)]
    [InlineData(10, true)]
    public void EarlierSetterLossOfAnAlreadyEnabledPolicyIsReportedAsPartial(int changedPolicy, bool inherited)
    {
        var current = new Dictionary<int, uint> { [3] = 0x10, [6] = 0x21, [10] = 0x47 };
        var setters = new List<int>();
        Assert.Equal("partial", NativeHardening.Apply(_ => true, (policy, requested) =>
        {
            setters.Add(policy);
            current[policy] = requested;
            current[changedPolicy] &= ~(inherited ? (changedPolicy == 6 ? 0x20u : 0x40u) : 1u);
            return true;
        }, policy => current[policy]));
        Assert.Equal(new[] { 3 }, setters);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(31)]
    [InlineData(4096)]
    public async Task UnknownJsonFieldsAndEscapedUnicodeCannotHideOversizedReports(int chunkSize)
    {
        var bytes = Encoding.UTF8.GetBytes("{\"ignored\":\"" + new string('x', 65536) +
            "\",\"schema_version\":1,\"summary\":{},\"files\":[{\"path\":\"" +
            "\\u043e\\u0442\\u0447\\u0451\\u0442-\\ud83d\\udee1-\\u202e.txt\"}]}");
        foreach (var limit in new[] { bytes.Length - 1, bytes.Length, bytes.Length + 1 })
        {
            using var source = new SyntheticReportStream(bytes.Length, chunkSize, bytes);
            using var bounded = new BoundedReadStream(source, limit);
            if (limit < bytes.Length)
                await Assert.ThrowsAsync<IOException>(async () =>
                    await JsonSerializer.DeserializeAsync<ScanReport>(bounded, WireJson.Options));
            else
            {
                var report = await JsonSerializer.DeserializeAsync<ScanReport>(bounded, WireJson.Options);
                Assert.Equal("отчёт-🛡-\u202e.txt", Assert.Single(Assert.IsType<ScanReport>(report).Files).Path);
            }
            Assert.Equal(bytes.Length, source.TotalRead);
        }
    }

    [Theory]
    [InlineData(4096)]
    [InlineData(128 * 1024)]
    public async Task MixedSyncSpanAndAsyncReadsShareOneReportByteBudget(long length)
    {
        const int limit = 4096;
        using var source = new SyntheticReportStream(length, 17);
        using var bounded = new BoundedReadStream(source, limit);
        var random = new Random(62);
        var buffer = new byte[144];
        long received = 0;
        async Task Drain()
        {
            var leading = bounded.ReadByte();
            Assert.True(leading >= 0);
            received++;
            for (var iteration = 0; ; iteration++)
            {
                Array.Fill(buffer, (byte)0xcc);
                var count = random.Next(1, 129);
                var read = (iteration % 4) switch
                {
                    0 => bounded.Read(buffer, 7, count),
                    1 => bounded.Read(buffer.AsSpan(7, count)),
                    2 => await bounded.ReadAsync(buffer.AsMemory(7, count)),
                    _ => await bounded.ReadAsync(buffer, 7, count, CancellationToken.None)
                };
                Assert.All(buffer[..7], value => Assert.Equal((byte)0xcc, value));
                Assert.All(buffer[(7 + count)..], value => Assert.Equal((byte)0xcc, value));
                received += read;
                if (read == 0) return;
            }
        }
        if (length <= limit)
        {
            await Drain();
            Assert.Equal(length, received);
        }
        else
            await Assert.ThrowsAsync<IOException>(Drain);
        Assert.InRange(received, 1, limit);
        Assert.Equal(Math.Min(length, limit + 1L), source.TotalRead);
    }

    [Fact]
    public void CanonicallyDistinctUnicodeResourceNamesKeepSeparateIntegrityPins()
    {
        using var fixture = new FixtureDirectory();
        var hashes = CreatePackage(fixture);
        var manifest = Path.Combine(fixture.Path, "integrity.json");
        var names = new[] { "rules/café-\u202e.txt", "rules/cafe\u0301-\u202e.txt" };
        foreach (var name in names) hashes[name] = Digest(fixture.Write(name, "inert unicode integrity fixture"));
        File.WriteAllText(manifest, JsonSerializer.Serialize(hashes));
        var pinBytes = File.ReadAllBytes(manifest);
        Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
        foreach (var name in names)
        {
            var path = Path.Combine(fixture.Path, name);
            var original = File.ReadAllBytes(path);
            var changed = (byte[])original.Clone();
            changed[^1] ^= 1;
            File.WriteAllBytes(path, changed);
            Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
            Assert.Equal(pinBytes, File.ReadAllBytes(manifest));
            File.WriteAllBytes(path, original);
            Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
        }
    }

    [Fact]
    public void ReadOnlyIntegrityManifestsEnforceTheExactSizeBoundaryWithoutRewritingPins()
    {
        using var fixture = new FixtureDirectory();
        CreatePackage(fixture);
        var manifest = Path.Combine(fixture.Path, "integrity.json");
        var original = File.ReadAllBytes(manifest);
        var attributes = File.GetAttributes(manifest);
        const int limit = 512 * 1024;
        foreach (var length in new[] { limit, limit + 1 })
        {
            var bytes = Enumerable.Repeat((byte)' ', length).ToArray();
            original.CopyTo(bytes, 0);
            File.WriteAllBytes(manifest, bytes);
            try
            {
                File.SetAttributes(manifest, attributes | FileAttributes.ReadOnly);
                if (length == limit) Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
                else Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
                Assert.Equal(bytes, File.ReadAllBytes(manifest));
            }
            finally { File.SetAttributes(manifest, attributes); }
        }
    }

    [Theory]
    [InlineData(3)]
    [InlineData(6)]
    [InlineData(10)]
    public void DllConfigurationCannotDiscardInheritedMitigationsBeforeTheirSnapshot(int changedPolicy)
    {
        var initial = new Dictionary<int, uint> { [3] = 0x10, [6] = 0x20, [10] = 0x40 };
        var current = new Dictionary<int, uint>(initial);
        Assert.Equal("enabled", NativeHardening.Apply(_ =>
        {
            // Model a host changing mitigation state during DLL configuration.
            current[changedPolicy] = 0;
            return true;
        }, (policy, requested) =>
        {
            current[policy] = requested;
            return true;
        }, policy => current[policy]));
        foreach (var (policy, inherited) in initial)
            Assert.Equal(inherited, current[policy] & inherited);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(6)]
    [InlineData(10)]
    public void DllConfigurationLossOfAnEnabledProtectionMustBeReportedAsPartial(int changedPolicy)
    {
        var current = new Dictionary<int, uint> { [3] = 0x13, [6] = 0x21, [10] = 0x47 };
        var setters = new List<int>();
        Assert.Equal("partial", NativeHardening.Apply(_ =>
        {
            current[changedPolicy] &= ~1u;
            return true;
        }, (policy, requested) =>
        {
            setters.Add(policy);
            current[policy] = requested;
            return true;
        }, policy => current[policy]));
        Assert.Empty(setters);
    }

    [Theory]
    [InlineData(3, 3u)]
    [InlineData(6, 1u)]
    [InlineData(10, 7u)]
    public void ProtectionsEnabledDuringDllConfigurationAreVerifiedWithoutReapplyingPermanentFlags(int changedPolicy, uint minimum)
    {
        var current = new Dictionary<int, uint> { [3] = 3, [6] = 1, [10] = 7 };
        current[changedPolicy] = 0x80;
        var reads = new Dictionary<int, int>();
        Assert.Equal("enabled", NativeHardening.Apply(_ =>
        {
            current[changedPolicy] |= minimum;
            return true;
        }, (_, _) => throw new InvalidOperationException("Already enabled permanent flags must not be reapplied."), policy =>
        {
            reads[policy] = reads.GetValueOrDefault(policy) + 1;
            return current[policy];
        }));
        Assert.Equal(minimum | 0x80u, current[changedPolicy]);
        Assert.Equal(3, reads[changedPolicy]);
        foreach (var policy in current.Keys) Assert.Equal(3, reads[policy]);
    }

    [Theory]
    [InlineData(3, 3u)]
    [InlineData(6, 1u)]
    [InlineData(10, 7u)]
    public void NewlyEnabledPoliciesStillRequireFinalReadbackOfAllInheritedBits(int changedPolicy, uint minimum)
    {
        var current = new Dictionary<int, uint> { [3] = 3, [6] = 1, [10] = 7 };
        current[changedPolicy] = 0x80;
        var reads = new Dictionary<int, int>();
        Assert.Equal("partial", NativeHardening.Apply(_ =>
        {
            current[changedPolicy] |= minimum;
            return true;
        }, (_, _) => throw new InvalidOperationException("The policy was already enabled."), policy =>
        {
            var count = reads.GetValueOrDefault(policy) + 1;
            reads[policy] = count;
            // A host drops the inherited protection after the pre-set query.
            return policy == changedPolicy && count == 3 ? minimum : current[policy];
        }));
        Assert.Equal(3, reads[changedPolicy]);
    }

    [Theory]
    [InlineData(3, false)]
    [InlineData(3, true)]
    [InlineData(6, false)]
    [InlineData(6, true)]
    [InlineData(10, false)]
    [InlineData(10, true)]
    public void AlreadyEnabledPoliciesTrackProtectionsAddedDuringDllConfiguration(int changedPolicy, bool retained)
    {
        var current = new Dictionary<int, uint> { [3] = 3, [6] = 1, [10] = 7 };
        var reads = new Dictionary<int, int>();
        Assert.Equal(retained ? "enabled" : "partial", NativeHardening.Apply(_ =>
        {
            current[changedPolicy] |= 0x80;
            return true;
        }, (_, _) => throw new InvalidOperationException("Permanent flags must not be reapplied."), policy =>
        {
            var count = reads.GetValueOrDefault(policy) + 1;
            reads[policy] = count;
            // The intermediate read observes the added bit; final readback
            // must reject its loss even though the minimum stays enabled.
            var result = current[policy];
            if (!retained && policy == changedPolicy) current[policy] &= ~0x80u;
            return result;
        }));
        foreach (var policy in current.Keys) Assert.Equal(3, reads[policy]);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void UnavailableFreshReadsOfEnabledPoliciesStillVerifyIndependentProtections(int failureKind)
    {
        foreach (var failedPolicy in new[] { 3, 6, 10 })
        {
            var current = new Dictionary<int, uint> { [3] = 3, [6] = 1, [10] = 7 };
            var reads = new Dictionary<int, int>();
            Assert.Equal("partial", NativeHardening.Apply(_ => true,
                (_, _) => throw new InvalidOperationException("An enabled policy must not be set."), policy =>
                {
                    var count = reads.GetValueOrDefault(policy) + 1;
                    reads[policy] = count;
                    if (policy != failedPolicy || count != 2) return current[policy];
                    return failureKind switch
                    {
                        0 => null,
                        1 => throw new EntryPointNotFoundException(),
                        2 => throw new DllNotFoundException(),
                        _ => throw new BadImageFormatException()
                    };
                }));
            Assert.Equal(2, reads[failedPolicy]);
            foreach (var policy in current.Keys.Where(policy => policy != failedPolicy))
                Assert.Equal(3, reads[policy]);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(17)]
    [InlineData(8192)]
    public async Task ManySmallJsonValuesCannotBypassTheAggregateReportLimit(int chunkSize)
    {
        const string path = "отчёт-🛡-\u202e.txt";
        var entries = string.Join(",", Enumerable.Repeat("{\"inert\":[0,true,null,\"файл\"]}", 2048));
        var bytes = Encoding.UTF8.GetBytes("{\"ignored\":[" + entries +
            "],\"schema_version\":1,\"summary\":{},\"files\":[{\"path\":\"" + path + "\"}]}");
        foreach (var limit in new[] { bytes.Length - 1, bytes.Length, bytes.Length + 1 })
        {
            using var source = new SyntheticReportStream(bytes.Length, chunkSize, bytes);
            using var bounded = new BoundedReadStream(source, limit);
            if (limit < bytes.Length)
                await Assert.ThrowsAsync<IOException>(async () =>
                    await JsonSerializer.DeserializeAsync<ScanReport>(bounded, WireJson.Options));
            else
            {
                var report = await JsonSerializer.DeserializeAsync<ScanReport>(bounded, WireJson.Options);
                Assert.Equal(path, Assert.Single(Assert.IsType<ScanReport>(report).Files).Path);
            }
            Assert.Equal(bytes.Length, source.TotalRead);
        }
    }

    [Theory]
    [InlineData("vigor_scanner.exe")]
    [InlineData("VigorScanner.exe")]
    [InlineData("rules/отчёт\u202e.txt")]
    [InlineData("data/feeds.vdb")]
    public void ReadOnlyPackagePinsDetectStreamingTamperWithUnchangedSizeAndTimestamp(string resource)
    {
        using var fixture = new FixtureDirectory();
        var hashes = CreatePackage(fixture);
        var path = Path.Combine(fixture.Path, resource);
        const int chunk = 64 * 1024;
        var original = Enumerable.Range(0, 2 * chunk + 1).Select(index => (byte)(index * 37 % 251)).ToArray();
        File.WriteAllBytes(path, original);
        hashes[resource] = Digest(path);
        var manifest = Path.Combine(fixture.Path, "integrity.json");
        File.WriteAllText(manifest, JsonSerializer.Serialize(hashes));
        var pinBytes = File.ReadAllBytes(manifest);
        var attributes = File.GetAttributes(manifest);
        var modified = File.GetLastWriteTimeUtc(path);
        try
        {
            File.SetAttributes(manifest, attributes | FileAttributes.ReadOnly);
            Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
            foreach (var offset in new[] { 0, chunk - 1, chunk, chunk + 1, 2 * chunk - 1, 2 * chunk })
            {
                var changed = (byte[])original.Clone();
                changed[offset] ^= 1;
                File.WriteAllBytes(path, changed);
                File.SetLastWriteTimeUtc(path, modified);
                Assert.Equal(original.Length, new FileInfo(path).Length);
                Assert.Equal(modified, File.GetLastWriteTimeUtc(path));
                Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
                Assert.Equal(pinBytes, File.ReadAllBytes(manifest));
                Assert.Equal(changed, File.ReadAllBytes(path));
            }
            File.WriteAllBytes(path, original);
            Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
            Assert.Equal(pinBytes, File.ReadAllBytes(manifest));
        }
        finally { File.SetAttributes(manifest, attributes); }
    }

    [Theory]
    [InlineData("System32/drivers/etc")]
    [InlineData("WinSxS/Manifests/nested")]
    [InlineData("\u017fystem32/configuration")]
    public async Task RealEnginePreservesProtectedFilesWhenWindowsRootsPointIntoDeepSubtrees(string rootSuffix)
    {
        using var fixture = new FixtureDirectory();
        var application = Path.Combine(fixture.Path, "application");
        Directory.CreateDirectory(application);
        var source = fixture.Write("targets/notice.pdf.exe", "ordinary synthetic security audit content");
        var engine = Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");
        var client = new EngineClient(engine, application);
        var report = await client.ScanAsync(new(ScanMode.Custom, [source], new()), null, CancellationToken.None);
        var container = (await client.QuarantineAsync(Assert.Single(report.Files), true)).Path;
        var entry = Assert.Single((await client.ListVaultAsync()).Entries);
        var encoded = File.ReadAllBytes(container);
        var windows = Path.Combine(fixture.Path, "SyntheticWindows");
        var protectedSource = fixture.Write("SyntheticWindows/System32/ordinary.bin", "preserve protected synthetic source");
        var protectedBytes = File.ReadAllBytes(protectedSource);
        var protectedVault = Path.Combine(windows, "System32", "vault");
        Directory.CreateDirectory(protectedVault);
        var protectedContainer = Path.Combine(protectedVault, entry.File);
        File.Copy(container, protectedContainer);
        var destination = Path.Combine(windows, "SysWOW64", "must-not-appear.bin");
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        var ordinary = Path.Combine(windows, "Temp", "restored.bin");
        Directory.CreateDirectory(Path.GetDirectoryName(ordinary)!);

        async Task<(int ExitCode, string Output, string Error)> Run(params string[] arguments)
        {
            var info = ScannerArguments.StartInfo(engine, application, arguments);
            // Override only the disposable child's environment. Neither the
            // test runner nor the real Windows installation is modified.
            info.Environment["WINDIR"] = Path.Combine(windows, rootSuffix);
            info.Environment["SystemRoot"] = Path.Combine(windows, rootSuffix);
            using var child = new System.Diagnostics.Process { StartInfo = info };
            Assert.True(child.Start());
            var stdout = child.StandardOutput.ReadToEndAsync();
            var stderr = child.StandardError.ReadToEndAsync();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try { await child.WaitForExitAsync(deadline.Token); }
            finally
            {
                if (!child.HasExited) child.Kill(entireProcessTree: true);
                await child.WaitForExitAsync();
            }
            return (child.ExitCode, await stdout, await stderr);
        }

        var actions = new[]
        {
            new[] { "vault", "quarantine", "--directory", client.VaultDirectory, "--file", protectedSource,
                "--sha256", Digest(protectedSource), "--confirm" },
            new[] { "vault", "restore", "--directory", client.VaultDirectory, "--file", entry.File,
                "--sha256", entry.Sha256, "--destination", destination, "--confirm" },
            new[] { "vault", "delete", "--directory", protectedVault, "--file", entry.File,
                "--sha256", entry.Sha256, "--confirm" },
            new[] { "vault", "inspect", "--directory", protectedVault, "--file", entry.File,
                "--sha256", entry.Sha256 },
            new[] { "vault", "list", "--directory", protectedVault }
        };
        foreach (var arguments in actions)
        {
            var result = await Run(arguments);
            Assert.NotEqual(0, result.ExitCode);
            Assert.Empty(result.Output);
            Assert.Contains("protected system", result.Error, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(protectedBytes, File.ReadAllBytes(protectedSource));
            Assert.Equal(encoded, File.ReadAllBytes(protectedContainer));
            Assert.Equal(encoded, File.ReadAllBytes(container));
            Assert.False(File.Exists(source));
            Assert.False(File.Exists(destination));
        }

        var restored = await Run("vault", "restore", "--directory", client.VaultDirectory, "--file", entry.File,
            "--sha256", entry.Sha256, "--destination", ordinary, "--confirm");
        Assert.True(restored.ExitCode == 0, restored.Error);
        Assert.Equal("ordinary synthetic security audit content", File.ReadAllText(ordinary));
        Assert.Equal(encoded, File.ReadAllBytes(container));
        Assert.True((await client.InspectVaultAsync(entry, new())).PayloadVerified);
        await client.VaultActionAsync(entry, true, true);
        await client.VaultActionAsync(entry, false, true);
        Assert.Equal("ordinary synthetic security audit content", File.ReadAllText(source));
        Directory.Move(windows, Path.Combine(fixture.Path, "released-installation"));
        Directory.Move(application, Path.Combine(fixture.Path, "released-application"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("relative")]
    [InlineData("elsewhere")]
    public async Task RealEngineVaultListingProtectsRegisteredWindowsWithSpoofedEnvironmentRoots(string? configuredRoot)
    {
        using var fixture = new FixtureDirectory();
        using var machine = Microsoft.Win32.RegistryKey.OpenBaseKey(
            Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64);
        using var installation = machine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        var windows = Assert.IsType<string>(installation?.GetValue("SystemRoot"));
        Assert.True(Path.IsPathFullyQualified(windows));
        var engine = Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");
        var fakeRoot = Path.Combine(fixture.Path, "PretendWindows");
        var root = configuredRoot == "elsewhere" ? fakeRoot : configuredRoot;
        // Listing is read-only even if this regression fails. Do not attempt
        // quarantine, deletion or restoration inside the real installation.
        foreach (var subtree in new[] { "System32", "SysWOW64", "WinSxS" })
        {
            var info = ScannerArguments.StartInfo(engine, fixture.Path,
                ["vault", "list", "--directory", Path.Combine(windows, subtree)]);
            foreach (var variable in new[] { "WINDIR", "SystemRoot" })
            {
                if (root is null) info.Environment.Remove(variable);
                else info.Environment[variable] = root;
            }
            using var child = new System.Diagnostics.Process { StartInfo = info };
            Assert.True(child.Start());
            var stdout = child.StandardOutput.ReadToEndAsync();
            var stderr = child.StandardError.ReadToEndAsync();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try { await child.WaitForExitAsync(deadline.Token); }
            finally
            {
                if (!child.HasExited) child.Kill(entireProcessTree: true);
                await child.WaitForExitAsync();
            }
            Assert.NotEqual(0, child.ExitCode);
            Assert.Empty(await stdout);
            Assert.Contains("protected system", await stderr, StringComparison.OrdinalIgnoreCase);
        }
        Assert.False(Directory.Exists(fakeRoot));
        Assert.Empty(Directory.EnumerateFileSystemEntries(fixture.Path));
    }

    [Fact]
    public async Task RelativeVaultCommandsRemainBoundToEachChildWorkingDirectory()
    {
        using var fixture = new FixtureDirectory();
        var engine = Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");
        var roots = new[] { "first", "второй & safe" }.Select(name => Path.Combine(fixture.Path, name)).ToArray();
        var contents = new[] { "ordinary first synthetic source", "ordinary second synthetic source" };
        var sources = roots.Select(root => Path.Combine(root, "source ü.bin")).ToArray();
        for (var index = 0; index < roots.Length; index++)
        {
            Directory.CreateDirectory(roots[index]);
            File.WriteAllText(sources[index], contents[index]);
        }

        async Task<string> Run(string workingDirectory, params string[] arguments)
        {
            using var child = new System.Diagnostics.Process
            {
                StartInfo = ScannerArguments.StartInfo(engine, workingDirectory, arguments)
            };
            Assert.True(child.Start());
            var stdout = child.StandardOutput.ReadToEndAsync();
            var stderr = child.StandardError.ReadToEndAsync();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try { await child.WaitForExitAsync(deadline.Token); }
            finally
            {
                if (!child.HasExited) child.Kill(entireProcessTree: true);
                await child.WaitForExitAsync();
            }
            Assert.True(child.ExitCode == 0, await stderr);
            return await stdout;
        }

        var containers = await Task.WhenAll(roots.Select(async (root, index) =>
        {
            var digest = Digest(sources[index]);
            var json = await Run(root, "vault", "quarantine", "--directory", "vault", "--file", "source ü.bin",
                "--sha256", digest, "--confirm");
            using var response = JsonDocument.Parse(json);
            var path = response.RootElement.GetProperty("path").GetString()!;
            Assert.True(Path.IsPathFullyQualified(path));
            Assert.Equal(Path.Combine(root, "vault"), Path.GetDirectoryName(path), StringComparer.OrdinalIgnoreCase);
            Assert.False(File.Exists(sources[index]));
            return (Path: path, Digest: digest, Bytes: File.ReadAllBytes(path));
        }));

        for (var index = 0; index < roots.Length; index++)
        {
            var item = containers[index];
            var name = Path.GetFileName(item.Path);
            // A different child CWD must not redirect the absolute original
            // path or the selected vault returned by the quarantine command.
            var otherRoot = roots[1 - index];
            await Run(otherRoot, "vault", "restore", "--directory", Path.GetDirectoryName(item.Path)!,
                "--file", name, "--sha256", item.Digest, "--confirm");
            Assert.Equal(contents[index], File.ReadAllText(sources[index]));
            Assert.Equal(item.Bytes, File.ReadAllBytes(item.Path));
            await Run(roots[index], "vault", "delete", "--directory", "vault", "--file", name,
                "--sha256", item.Digest, "--confirm");
            Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(roots[index], "vault")));
        }
        foreach (var root in roots) Directory.Move(root, root + "-released");
    }

    private static Dictionary<string, string> CreatePackage(FixtureDirectory fixture)
    {
        var hashes = new Dictionary<string, string>();
        foreach (var name in new[] { "vigor_scanner.exe", "VigorScanner.exe", "rules/отчёт\u202e.txt", "data/feeds.vdb" })
            hashes[name] = Digest(fixture.Write(name, "ordinary synthetic package resource: " + name));
        fixture.Write("integrity.json", JsonSerializer.Serialize(hashes));
        Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
        return hashes;
    }

    private static bool ContainsAsciiIgnoreCase(byte[] source, byte[] probe)
    {
        if (source.Length < probe.Length) return false;
        for (var offset = 0; offset <= source.Length - probe.Length; offset++)
        {
            var match = true;
            for (var index = 0; index < probe.Length; index++)
            {
                var value = source[offset + index];
                if (value is >= (byte)'A' and <= (byte)'Z') value += 32;
                if (value == probe[index]) continue;
                match = false;
                break;
            }
            if (match) return true;
        }
        return false;
    }

    private static string Digest(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private sealed class SyntheticReportStream(long length, int chunkSize, byte[]? prefix = null) : Stream
    {
        private static readonly byte[] DefaultPrefix = "{\"schema_version\":1,\"summary\":{},\"files\":[]}"u8.ToArray();
        private readonly byte[] content = prefix ?? DefaultPrefix;
        public long TotalRead { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => TotalRead; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer)
        {
            var count = (int)Math.Min(Math.Min(buffer.Length, chunkSize), length - TotalRead);
            buffer[..count].Fill((byte)' ');
            for (var index = 0; index < count && TotalRead + index < content.Length; index++)
                buffer[index] = content[(int)TotalRead + index];
            TotalRead += count;
            return count;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Read(buffer.Span));
        }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
