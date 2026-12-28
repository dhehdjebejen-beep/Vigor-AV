using System.IO;
using System.Buffers.Binary;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Input;
using System.Windows.Threading;
using System.Windows.Controls.Primitives;
using System.Text.Json;
using System.Runtime.InteropServices;
using System.Windows.Interop;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class WindowTests
{
    [Theory]
    [InlineData("ru")]
    [InlineData("en")]
    public void Sprint129InspectorsShareLocalizedTitlesAndExplanations(string language)
    {
        var ui = new UiText { Language = language };
        var file = new FileResult { Findings = [
            new() { Engine = "filename", RuleId = "filename.double_extension", Explanation = "original filename explanation" },
            new() { Engine = "pe", RuleId = "pe.inert", Explanation = "original structure explanation", Offset = 64 },
            new() { Engine = "hash-db", RuleId = "hash.inert", Explanation = "original hash explanation" },
            new() { Engine = "signature-rules", RuleId = "yara.inert", Explanation = "original rule explanation" },
            new() { Engine = "fast-indicators", RuleId = "fast.inert", Explanation = "original fast explanation" },
            new() { Engine = "pdf", RuleId = "pdf.analysis.limit", Explanation = "original limit explanation" },
            new() { Engine = "pdf", RuleId = "pdf.malformed", Explanation = "original malformed explanation" },
            new() { Engine = "pdf", RuleId = "pdf.unsupported", Explanation = "original unsupported explanation" },
            new() { Engine = "unknown", RuleId = "inert.unknown", Explanation = "original unknown explanation" }
        ] };
        var evidence = FileInspectorEvidence.Build(file, ui);
        Assert.Equal(evidence.Findings, FileInspectorEvidence.FindingsText(file.Findings, ui, "", default));
        Assert.Equal(evidence.Parsers, FileInspectorEvidence.ParsersText(file, ui, "", default));
        foreach (var finding in file.Findings)
        {
            Assert.Contains(FileInspectorEvidence.Title(finding, ui), evidence.Findings);
            Assert.Contains(FileInspectorEvidence.Explanation(finding, ui), evidence.Findings);
            if (language == "ru")
                Assert.DoesNotMatch("[a-zA-Z]", FileInspectorEvidence.Title(finding, ui) + FileInspectorEvidence.Explanation(finding, ui));
            Assert.Equal(language != "ru", evidence.Findings.Contains(finding.Explanation, StringComparison.Ordinal));
            // Search still locates source-language evidence without displaying
            // untranslated prose in the default Russian rendering.
            var searched = FileInspectorEvidence.FindingsText(file.Findings, ui, finding.Explanation, default);
            Assert.Contains(finding.RuleId, searched);
            Assert.Equal(language == "en", searched.Contains(finding.Explanation, StringComparison.Ordinal));
        }
    }

    [Fact]
    public void RussianInspectorKeepsEngineProseOutOfSearchResultsAndPreservesEvidence()
    {
        var ui = new UiText { Language = "ru" };
        var file = new FileResult
        {
            Findings = [
                new() { Engine = "unknown engine", RuleId = "untranslated title", Explanation = "original explanation" },
                new() { Engine = "pdf", RuleId = "pdf.shortener_url", Explanation = "shortened link", Offset = 48 },
                new() { Engine = "signature-rules", RuleId = "pdf.shortener_url", Explanation = "custom rule" }
            ],
            Intelligence = new()
            {
                Iocs = new()
                {
                    Indicators = [new() { Kind = "Domain", Source = "original", Value = "example.test", Offset = 64 },
                        new() { Kind = "new type", Source = "new source", Value = "192.0.2.3" }],
                    Decoded = [new() { Transform = "char_code", Text = "verbatim file text" }]
                },
                PhishingIocs = [new() { Format = "PDF", Value = "https://example.test/", Indicators = ["pdf.shortener_url", "new label"] }]
            }
        };
        var original = JsonSerializer.Serialize(file, WireJson.Options);
        var evidence = FileInspectorEvidence.Build(file, ui);
        var summary = string.Join("\n", FileInspectorEvidence.Summary(file, ui));
        Assert.DoesNotContain("untranslated title", summary);
        Assert.DoesNotContain("original explanation", summary);
        Assert.Contains("pdf.shortener_url", summary);
        Assert.Contains("Сокращённая ссылка", evidence.Parsers);
        Assert.Contains("pdf.shortener_url @ 0x30", evidence.Parsers);
        Assert.DoesNotContain("Сокращённая ссылка", evidence.Yara);
        Assert.Contains(ui["IndicatorRuleTitle"], evidence.Yara);
        foreach (var raw in new[] { "unknown engine", "untranslated title", "original explanation", "shortened link", "custom rule" })
        {
            var result = FileInspectorEvidence.FindingsText(file.Findings, ui, raw, default);
            Assert.NotEqual(ui["NoEvidenceMatches"], result);
            Assert.DoesNotContain(raw, result);
        }
        Assert.Equal(evidence.Iocs, FileInspectorEvidence.IocsText(file.Intelligence, ui, "", default));
        Assert.Contains("Доменное имя · исходный файл @ 0x40", evidence.Iocs);
        Assert.Contains("Коды символов", evidence.Iocs);
        Assert.Contains("verbatim file text", evidence.Iocs);
        foreach (var raw in new[] { "Domain", "original", "char_code", "new type", "new source", "new label", "pdf.shortener_url" })
        {
            var result = FileInspectorEvidence.IocsText(file.Intelligence, ui, raw, default);
            Assert.NotEqual(ui["NoEvidenceMatches"], result);
            Assert.DoesNotContain(raw, result);
        }
        Assert.Contains("https://example.test/", FileInspectorEvidence.IocsText(file.Intelligence, ui, "сокращённая", default));
        Assert.Contains("example.test", FileInspectorEvidence.IocsText(file.Intelligence, ui, "доменное", default));
        Assert.Throws<OperationCanceledException>(() => FileInspectorEvidence.IocsText(file.Intelligence, ui, "", new CancellationToken(true)));
        Assert.Equal(original, JsonSerializer.Serialize(file, WireJson.Options));
    }

    [Fact]
    public void RussianAnalysisSearchAcceptsLocalizedLabelsAndUnmodifiedSourceFields()
    {
        var ui = new UiText { Language = "ru" };
        var file = new FileResult
        {
            Findings = [new() { Engine = "future", RuleId = "Untranslated", Explanation = "Original explanation", Offset = 33 }],
            Intelligence = new() { FormatSummary = [
                new() { Name = "format", Value = "PDF" },
                new() { Name = "pdf.objects", Value = "42" },
                new() { Name = "pdf.complete", Value = "false" },
                new() { Name = "pe.certificate_present", Value = "True" },
                new() { Name = "java.class", Value = "true" },
                new() { Name = "Unknown field", Value = "123" }
            ] }
        };
        string Search(string query) => FileInspectorEvidence.ParsersText(file, ui, query, default);
        var localized = Search("");
        Assert.Contains("Формат файла: PDF", localized);
        Assert.Contains("Объекты документа (pdf.objects): 42", localized);
        Assert.Contains("Анализ завершён (pdf.complete): нет", localized);
        Assert.Contains("Есть сертификат (pe.certificate_present): да", localized);
        Assert.Contains("Имя класса (java.class): true", localized);
        Assert.Contains("Свойство файла: 123", localized);
        Assert.DoesNotContain("Unknown field", localized);
        Assert.DoesNotContain("Untranslated", localized);
        Assert.DoesNotContain("Untranslated", Assert.Single(FileInspectorEvidence.Summary(file, ui)));
        Assert.Contains("@ 0x21", Search("Untranslated"));
        Assert.Equal(Search("pdf.objects"), Search("ОБЪЕКТЫ"));
        Assert.Equal(Search("false"), Search("завершён"));
        Assert.Throws<OperationCanceledException>(() => FileInspectorEvidence.ParsersText(new(), ui, "", new CancellationToken(true)));
        ui.Language = "en";
        Assert.Contains("pdf.complete: false", Search(""));
        Assert.Contains("Original explanation", Search("Untranslated"));
        Assert.Contains("Unknown field: 123", Search(""));
    }

    [Theory]
    [InlineData("pdf", "pdf.ip_url")]
    [InlineData("pdf", "pdf.shortener_url")]
    [InlineData("pdf", "pdf.lookalike_url")]
    [InlineData("pdf", "pdf.homograph_url")]
    [InlineData("pdf", "pdf.open_action")]
    [InlineData("pdf", "pdf.javascript")]
    [InlineData("pdf", "pdf.hidden_link")]
    [InlineData("pdf", "pdf.url_userinfo")]
    [InlineData("pdf", "pdf.active_uri")]
    [InlineData("pdf", "pdf.javascript_uri")]
    [InlineData("pdf", "pdf.launch_action")]
    [InlineData("pdf", "pdf.automatic_launch")]
    [InlineData("pdf", "pdf.credential_lure")]
    [InlineData("pdf", "pdf.display_uri_mismatch")]
    [InlineData("office", "office.eml.display_uri_mismatch")]
    [InlineData("office", "office.eml.suspicious_url")]
    [InlineData("office", "office.eml.reply_to_mismatch")]
    [InlineData("office", "office.eml.suspicious_attachment")]
    [InlineData("office", "office.eml.authentication_failure")]
    [InlineData("office", "office.eml.phishing_lure")]
    public void DocumentIndicatorsShareRussianCopyAcrossEvidenceViews(string engine, string rule)
    {
        var ui = new UiText { Language = "ru" };
        var finding = new Finding { Engine = engine, RuleId = rule, Explanation = "original message", Offset = 12 };
        var file = new FileResult { Findings = [finding], Intelligence = new() {
            PhishingIocs = [new() { Format = "EML", Value = "example.test", Indicators = [rule] }] } };
        var title = FileInspectorEvidence.Title(finding, ui);
        var explanation = FileInspectorEvidence.Explanation(finding, ui);
        Assert.NotNull(UiText.DocumentCopyKeys(rule));
        Assert.Equal(ui.DocumentIndicator(rule), title);
        Assert.DoesNotMatch("[a-zA-Z]", title + FileInspectorEvidence.Explanation(finding, ui));
        var evidence = FileInspectorEvidence.Build(file, ui);
        Assert.Contains(title, evidence.Findings);
        Assert.Contains(title, evidence.Parsers);
        Assert.Contains(title, evidence.Iocs);
        Assert.Contains(explanation, evidence.Iocs);
        Assert.Equal(evidence.Iocs, FileInspectorEvidence.IocsText(file.Intelligence, ui, explanation, default));
        Assert.Equal(evidence.Iocs, FileInspectorEvidence.IocsText(file.Intelligence, ui, rule, default));
        Assert.DoesNotContain(rule, evidence.Iocs);
        var localized = FileInspectorEvidence.VaultFindingsText(file, ui, rule, default);
        Assert.Contains(title, localized);
        Assert.Contains(explanation, localized);
        Assert.DoesNotMatch("[a-zA-Z]", localized);
        Assert.Contains(rule + " @ 0xc", FileInspectorEvidence.FindingsText(file.Findings, ui, title, default));
        Assert.DoesNotContain(finding.Explanation, evidence.Findings);
        ui.Language = "en";
        Assert.Contains(finding.Explanation, FileInspectorEvidence.Build(file, ui).Findings);
    }

    [Fact]
    public void VaultIndicatorsSeparateRussianCopyFromSearchableTechnicalEvidence()
    {
        var file = new FileResult { Findings = [
            new() { Engine = "filename", RuleId = "filename.windows_device_name", Explanation = "original filename" },
            new() { Engine = "pe", RuleId = "pe.section.high_entropy", Explanation = "original entropy", Offset = 48 },
            new() { Engine = "fast-indicators", RuleId = "fast.inert", Explanation = "original fast" },
            new() { Engine = "unknown engine", RuleId = "untranslated.title", Explanation = "original message" },
            new() { Engine = "signature-rules", RuleId = "pdf.hidden_link", Explanation = "original rule" }
        ] };
        var ui = new UiText();
        var before = JsonSerializer.Serialize(file, WireJson.Options);
        string Indicators(string query) => FileInspectorEvidence.VaultFindingsText(file, ui, query, default);
        var localized = Indicators("");
        Assert.DoesNotMatch("[a-zA-Z]", localized);
        Assert.Contains(ui["IndicatorDeviceTitle"], localized);
        Assert.Contains(ui["IndicatorEntropyTitle"], localized);
        Assert.Contains(ui["IndicatorFastTitle"], localized);
        Assert.Contains(ui["IndicatorObservationTitle"], localized);
        Assert.Contains(ui.Format("IndicatorByteOffset", 48), localized);
        Assert.Contains(ui["InspectorOffsetUnavailable"], localized);
        Assert.DoesNotContain(ui["IndicatorRuleTitle"], localized);
        Assert.Equal(Indicators("original entropy"), Indicators("PE.SECTION.HIGH_ENTROPY"));
        Assert.Equal(Indicators("untranslated.title"), Indicators(ui["InspectorObservationWhy"]));
        Assert.Equal(ui["NoEvidenceMatches"], Indicators("original rule"));
        var rules = FileInspectorEvidence.VaultFindingsText(file, ui, "", default, yaraOnly: true);
        Assert.Contains(ui["IndicatorRuleTitle"], rules);
        Assert.DoesNotContain(ui["IndicatorHiddenLinkTitle"], rules);
        Assert.DoesNotContain("original rule", rules);
        Assert.Contains("pe.section.high_entropy @ 0x30", FileInspectorEvidence.ParsersText(file, ui, "", default));
        ui.Language = "en";
        Assert.Contains("original message", Indicators("untranslated.title"));
        Assert.Equal(before, JsonSerializer.Serialize(file, WireJson.Options));
        Assert.Throws<OperationCanceledException>(() => FileInspectorEvidence.VaultFindingsText(file, ui, "", new CancellationToken(true)));
    }

    [Fact]
    public void RussianDocumentIndicatorsBoundUnknownLabelsAndPreserveOriginalValues()
    {
        var ui = new UiText();
        var intel = new FileIntelligence { PhishingIocs = [new() { Format = "unknown document format", Value = "192.0.2.2",
            Indicators = Enumerable.Range(0, 17).Select(index => "future.label_" + index).ToList() }] };
        var evidence = FileInspectorEvidence.IocsText(intel, ui, "future.label_16", default);
        Assert.Contains("192.0.2.2", evidence);
        Assert.Contains(ui["InspectorDocumentWhy"], evidence);
        Assert.Equal(2, evidence.Split(ui["IndicatorDocumentTitle"]).Length);
        Assert.Contains(ui["FileEvidenceLimited"], evidence);
        Assert.DoesNotContain("unknown document format", evidence);
        Assert.DoesNotContain("future.label", evidence);
        Assert.Equal(evidence, FileInspectorEvidence.IocsText(intel, ui, "unknown document format", default));
        foreach (var transform in new[] { "base64", "gzip", "xor", "hex", "byte_array", "char_code", "concatenation", "unknown" })
            Assert.DoesNotMatch("[a-zA-Z]", ui.IndicatorTransform(transform));
        ui.Language = "en";
        var original = FileInspectorEvidence.IocsText(intel, ui, "", default);
        Assert.Contains("unknown document format", original);
        Assert.Contains("future.label_15", original);
        Assert.DoesNotContain("future.label_16", original);
    }

    [Fact]
    public void Sprint129ActivePeersExcludeListenersUdpAndUnspecifiedAddresses()
    {
        var established = new NetworkSocket(false, new(IPAddress.Loopback, 1234), new(IPAddress.Parse("192.0.2.1"), 443),
            System.Net.NetworkInformation.TcpState.Established, 42);
        Assert.True(NetworkConnectionRow.HasActivePeer(established));
        Assert.True(NetworkConnectionRow.HasActivePeer(established with { Remote = new(IPAddress.Parse("2001:db8::1"), 443) }));
        foreach (var socket in new[] { established with { Udp = true }, established with { Remote = null },
            established with { State = System.Net.NetworkInformation.TcpState.Listen },
            established with { State = System.Net.NetworkInformation.TcpState.CloseWait },
            established with { Remote = new(IPAddress.Any, 443) }, established with { Remote = new(IPAddress.IPv6Any, 443) },
            established with { Remote = new(IPAddress.Any.MapToIPv6(), 443) },
            established with { Remote = new(IPAddress.Parse("192.0.2.1"), 0) } })
            Assert.False(NetworkConnectionRow.HasActivePeer(socket));
        var rows = Enumerable.Range(0, 256).Select(i => new NetworkConnectionRow(established with { ProcessId = (uint)(i % 8) }, "same-name"));
        var owners = MainWindow.TopNetworkProcesses(rows);
        Assert.Equal(5, owners.Count);
        Assert.Equal(new uint[] { 0, 1, 2, 3, 4 }, owners.Select(owner => owner.ProcessId));
        Assert.All(owners, owner => Assert.Equal(32, owner.Count));
        Assert.Empty(MainWindow.TopNetworkProcesses([]));
    }
    private static readonly string[] PresentationScreenshots = ["dashboard.png", "scanner-setup-ru.png", "results-ru-1240.png",
        "file-inspector-ru.png", "quarantine-ru.png", "settings-ru.png", "diagnostics-ru-1240-top.png",
        "diagnostics-hosts-detail-ru.png", "diagnostics-tools-detail-ru.png", "diagnostics-network-detail-ru.png"];
    private static readonly string ClickThroughLog = Path.Combine(FixtureDirectory.Workspace, "target", "ui-checks", "window-click-through.log");
    private static void Trace(string step) => File.AppendAllText(ClickThroughLog, DateTime.UtcNow.ToString("O") + " " + step + Environment.NewLine);

    [Theory]
    [InlineData(0, "0")]
    [InlineData(9999, "9999")]
    [InlineData(10000, "10K")]
    [InlineData(1200000, "1.2M")]
    [InlineData(999999, "1M")]
    [InlineData(999999999, "1B")]
    [InlineData(-1, "0")]
    [InlineData(1000000000, "1B")]
    [InlineData(999949, "999.9K")]
    [InlineData(999950, "1M")]
    [InlineData(999950000000, "1T")]
    [InlineData(1200000000000, "1.2T")]
    [InlineData(1200000000000000, "1.2P")]
    [InlineData(long.MaxValue, "9.2E")]
    public void CountersRemainCompactAcrossMillionFileBoundaries(long count, string expected) =>
        Assert.Equal(expected, MainWindow.CompactCount(count));

    [Fact]
    public void AccessErrorsIncludeDiscoveryFailuresOnceAndRetainOriginalEvidence()
    {
        var locked = new ScanIssue { Path = @"C:\inert\Copilot.vsix", Operation = "open", Message = "File in use (os error 32)" };
        var discovery = new ScanIssue { Path = @"C:\inert\unreadable\", Operation = "walk", Message = "Access denied (os error 5)" };
        var skipped = new FileResult { Path = @"C:\inert\large.txt", Status = new() { Kind = "skipped", Reason = "Size limit" } };
        var report = new ScanReport
        {
            Files = [new() { Path = locked.Path, Status = new() { Kind = "error", Issue = locked } }, skipped,
                new() { Path = @"C:\inert\ordinary.txt", Status = new() { Kind = "scanned" } }],
            Issues = [locked, discovery, new() { Path = discovery.Path.ToUpperInvariant(), Operation = discovery.Operation, Message = discovery.Message }]
        };
        var rows = MainWindow.BuildAccessIssues(report);
        Assert.Equal(3, rows.Count);
        Assert.Equal(new[] { "Copilot.vsix", "large.txt", "unreadable" }, rows.Select(row => row.Name));
        Assert.Equal(new[] { locked.Message, "Size limit", discovery.Message }, rows.Select(row => AccessIssueRow.ReasonText(row.File)));
        Assert.Equal(new[] { "Файл занят другим процессом (код 32).", "Превышен лимит размера файла.", "Отказано в доступе (код 5)." },
            rows.Select(row => AccessIssueRow.DisplayReason(row.File, new() { Language = "ru" })));
        Assert.All(rows, row => Assert.NotEqual("scanned", row.File.Status.Kind));
        Assert.Same(skipped, rows[1].File);
        Assert.Equal(3, report.Files.Count);
        Assert.Equal(3, report.Issues.Count);
    }

    [Fact]
    public void AccessErrorDisplayIsBoundedCancelableAndFallsBackForEmptyReasons()
    {
        var report = new ScanReport { Issues = Enumerable.Range(0, DesktopResults.RowLimit + 1)
            .Select(index => new ScanIssue { Path = "ordinary-" + index }).ToList() };
        Assert.Equal(DesktopResults.RowLimit, MainWindow.BuildAccessIssues(report).Count);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        Assert.Throws<OperationCanceledException>(() => MainWindow.BuildAccessIssues(report, cancellation.Token));
        var row = new AccessIssueRow(new() { Path = "ordinary.txt", Status = new() { Kind = "error", Issue = new() { Message = "  " } } });
        Assert.Equal(UiText.Current["AccessNoReason"], row.Reason);
        var fallback = new FileResult { Path = "fallback.txt", Status = new() { Kind = "error", Reason = "File in use (os error 32)", Issue = new() { Message = "  " } } };
        Assert.Equal(fallback.Status.Reason, AccessIssueRow.DisplayReason(fallback, new() { Language = "en" }));
        Assert.Single(MainWindow.BuildAccessIssues(new() { Files = [fallback], Issues = [new() { Path = fallback.Path, Message = fallback.Status.Reason }] }));
        Assert.Equal("  ", fallback.Status.Issue.Message);
        Assert.Equal(DesktopResults.RowLimit + 1, report.Issues.Count);
        Assert.Throws<OperationCanceledException>(() => MainWindow.BuildAccessIssues(new()
        {
            Files = [new() { Status = new() { Kind = "scanned" } }]
        }, cancellation.Token));
        var untrusted = new AccessIssueRow(new() { Path = "ordinary.txt", Status = new() { Kind = "error", Reason = new string('x', 100_000) } });
        Assert.True(untrusted.Reason.Length < 3000);
    }

    [Fact]
    public void SystemChangesPreserveBackupsAndRejectStaleOrOversizedHosts()
    {
        using var fixture = new FixtureDirectory();
        var hosts = fixture.Write("hosts", "# ordinary configuration\n127.0.0.1 internal.example.test\n");
        var original = File.ReadAllBytes(hosts);
        var backups = Path.Combine(fixture.Path, "backups");
        var backup = SystemSettingsChanges.WriteHosts(hosts, original, SystemSettingsChanges.DefaultHosts, backups);
        Assert.Equal(SystemSettingsChanges.DefaultHosts, File.ReadAllText(hosts));
        using var metadata = JsonDocument.Parse(File.ReadAllText(backup));
        Assert.Equal(original, Convert.FromBase64String(metadata.RootElement.GetProperty("data_base64").GetString()!));
        Assert.Equal(Convert.ToHexString(SHA256.HashData(original)), metadata.RootElement.GetProperty("sha256").GetString());
        Assert.Throws<IOException>(() => SystemSettingsChanges.WriteHosts(hosts, original, "changed", backups));
        Assert.Throws<InvalidDataException>(() => SystemSettingsChanges.WriteHosts(hosts, File.ReadAllBytes(hosts), new string('a', SystemDiagnostics.HostsLimit + 1), backups));
        Assert.Single(Directory.GetFiles(backups));
        var edited = "# edited copy\n127.0.0.1 localhost\n";
        SystemSettingsChanges.WriteHosts(hosts, File.ReadAllBytes(hosts), edited, backups);
        Assert.Equal(edited, File.ReadAllText(hosts));
        Assert.Equal(2, Directory.GetFiles(backups).Length);
    }

    [Fact]
    public void ToolRestorationUsesReviewedValuesAndRollsBackPartialFailures()
    {
        using var fixture = new FixtureDirectory();
        var policies = new TestToolPolicies();
        var initial = policies.Read("task-manager").ToArray();
        policies.FailLocation = "machine";
        Assert.Throws<IOException>(() => SystemSettingsChanges.WritePolicies(policies, "task-manager", initial, 0, fixture.Path));
        Assert.Equal(initial, policies.Read("task-manager"));
        policies.FailLocation = null;
        var backup = SystemSettingsChanges.WritePolicies(policies, "task-manager", initial, 0, fixture.Path);
        Assert.True(File.Exists(backup));
        Assert.All(policies.Read("task-manager"), entry => Assert.Equal(0, entry.Value));
        Assert.Throws<IOException>(() => SystemSettingsChanges.WritePolicies(policies, "task-manager", initial, 0, fixture.Path));
        var live = new WindowsToolPolicies();
        Assert.Throws<ArgumentException>(() => live.Read("unknown"));
        Assert.Throws<ArgumentException>(() => live.Write("task-manager", new("invalid", 0)));
        var sharedViews = new TestToolPolicies { SharedViews = true };
        var sharedSnapshot = sharedViews.Read("task-manager");
        SystemSettingsChanges.WritePolicies(sharedViews, "task-manager", sharedSnapshot, 0, fixture.Path);
        Assert.All(sharedViews.Read("task-manager"), entry => Assert.Equal(0, entry.Value));
    }

    private sealed class TestToolPolicies : IToolPolicies
    {
        private readonly List<ToolPolicyValue> values = [new("user", 1), new("machine", 2)];
        internal string? FailLocation { get; set; }
        internal bool SharedViews { get; set; }
        internal Action? BeforeRead { get; set; }
        internal Action? BeforeWrite { get; set; }
        public IReadOnlyList<ToolPolicyValue> Read(string tool) { BeforeRead?.Invoke(); return values.ToArray(); }
        public void Write(string tool, ToolPolicyValue value)
        {
            BeforeWrite?.Invoke();
            if (value.Location == FailLocation) throw new IOException("Synthetic write failure.");
            values[values.FindIndex(item => item.Location == value.Location)] = value;
            if (SharedViews)
                for (var index = 0; index < values.Count; index++) values[index] = values[index] with { Value = value.Value };
        }
    }

    [Fact]
    public void NetworkSearchCoversProcessesPortsIpv6AndLocalizedStates()
    {
        var connection = new NetworkConnectionRow(new(false, new(IPAddress.Loopback, 12345),
            new(IPAddress.IPv6Loopback, 443), System.Net.NetworkInformation.TcpState.Established, 123), "ordinary-process");
        foreach (var query in new[] { "", "ordinary-PROCESS", "123", "TCP", "12345", "[::1]:443", connection.State })
            Assert.True(MainWindow.NetworkMatches(connection, query));
        Assert.False(MainWindow.NetworkMatches(connection, "no such connection"));
        Assert.Equal(12345, connection.LocalPort);
    }

    private static void VerifyAccessErrors(MainWindow window, TestDialogs dialogs, FixtureDirectory fixture, string screenshots)
    {
        var locked = fixture.Write("locked/Copilot.vsix", "ordinary locked fixture");
        using var file = new FileStream(locked, FileMode.Open, FileAccess.Read, FileShare.None);
        ((TextBox)window.FindName("TargetsBox")).Text = locked;
        var scan = (Button)window.FindName("ScanButton");
        ((Button)window.FindName("NewScanButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        scan.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        PumpUntil(() => scan.IsEnabled);
        var findings = (DataGrid)window.FindName("ThreatGrid");
        Assert.Empty(findings.Items.Cast<object>());
        ((CheckBox)window.FindName("ShowAllBox")).IsChecked = true;
        Assert.Empty(findings.Items.Cast<object>());
        var accessTab = (RadioButton)window.FindName("AccessIssuesFilter");
        Assert.True(accessTab.IsVisible);
        Assert.False(accessTab.IsChecked);
        accessTab.IsChecked = true; window.UpdateLayout();
        var accessGrid = (DataGrid)window.FindName("AccessIssuesGrid");
        var row = Assert.IsType<AccessIssueRow>(Assert.Single(accessGrid.Items.Cast<object>()));
        Assert.Equal(locked, row.Path);
        Assert.Equal("Copilot.vsix", row.Name);
        Assert.NotEmpty(row.Reason);
        accessGrid.SelectedItem = row;
        var language = (ComboBox)window.FindName("LanguageBox");
        var items = accessGrid.ItemsSource;
        foreach (var locale in new[] { 1, 0 })
        {
            language.SelectedIndex = locale;
            window.UpdateLayout();
            Assert.Same(items, accessGrid.ItemsSource);
            Assert.Same(row, accessGrid.SelectedItem);
            Assert.Contains(Descendants<TextBlock>(accessGrid), text => text.Text == UiText.Current["AccessError"]);
            Assert.Contains(Descendants<TextBlock>(accessGrid), text => text.Text == "Copilot.vsix");
            if (locale == 0) Assert.DoesNotContain("os error", row.Reason);
            else Assert.Equal(AccessIssueRow.ReasonText(row.File), row.Reason);
        }
        Assert.Empty(Descendants<ComboBox>(accessGrid));
        Assert.Empty(Descendants<Button>(accessGrid).Where(button => button.Name.Contains("Quarantine", StringComparison.Ordinal)));
        Assert.False(findings.IsVisible);
        AssertInside(accessGrid, (Grid)window.FindName("ResultTablePanel"));
        var launch = (Button)window.FindName("RunAsAdminButton");
        var administrator = window.IsAdministrator; var launcher = window.LaunchSystemTool;
        try
        {
            window.IsAdministrator = () => false;
            var calls = 0;
            window.LaunchSystemTool = start =>
            {
                calls++;
                Assert.Equal("runas", start.Verb);
                Assert.Equal(Environment.ProcessPath, start.FileName);
                Assert.Empty(start.Arguments);
                throw new System.ComponentModel.Win32Exception(1223);
            };
            launch.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert.Equal(1, calls);
            Assert.Equal(UiText.Current["ElevationCancelled"], ((TextBlock)window.FindName("NoticeText")).Text);
            Assert.True(window.IsVisible);
            window.IsAdministrator = () => true;
            launch.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert.Equal(1, calls);
            Capture(window, Path.Combine(screenshots, "access-errors-ru.png"));
        }
        finally { window.IsAdministrator = administrator; window.LaunchSystemTool = launcher; }
        ((RadioButton)window.FindName("AllFindingsFilter")).IsChecked = true;
        ((CheckBox)window.FindName("ShowAllBox")).IsChecked = false;
        Trace("Locked file isolation and UAC cancellation verified without elevation");
    }

    private static void VerifySystemRepairControls(MainWindow window, TestDialogs dialogs, FixtureDirectory fixture, string screenshots)
    {
        var originalPath = window.HostsPath;
        var administrator = window.IsAdministrator;
        var originalPolicies = window.ToolPolicies;
        var reader = window.DiagnosticsReader;
        var hosts = fixture.Write("system-copy/hosts", "127.0.0.1 internal.example.test\n");
        var original = File.ReadAllBytes(hosts);
        var policies = new TestToolPolicies();
        var scan = (Button)window.FindName("ScanButton");
        try
        {
            window.HostsPath = hosts;
            window.ToolPolicies = policies;
            window.DiagnosticsReader = _ => Task.FromResult(new DiagnosticSnapshot(DateTimeOffset.Now,
                [SystemDiagnostics.ReadHosts(hosts), .. Enumerable.Repeat(new DiagnosticResult("PolicyNotRestricted", "PolicyNotRestrictedDetail", ""), 4)]));
            ((Button)window.FindName("NavDiagnosticsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            ((Button)window.FindName("HostsTile")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var restore = (Button)window.FindName("HostsRestoreDefaultsButton");
            window.IsAdministrator = () => false;
            restore.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert.Equal(original, File.ReadAllBytes(hosts));
            Assert.Equal(UiText.Current["SystemAdminRequired"], ((TextBlock)window.FindName("NoticeText")).Text);
            window.IsAdministrator = () => true;
            dialogs.AcceptConfirmation = false;
            restore.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => scan.IsEnabled);
            Assert.Equal(original, File.ReadAllBytes(hosts));
            dialogs.AcceptConfirmation = true;
            restore.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => scan.IsEnabled && !window.IsAuditing);
            Assert.Equal(SystemSettingsChanges.DefaultHosts, File.ReadAllText(hosts));
            Assert.Equal(UiText.Current["HostsDefault"], ((TextBlock)window.FindName("HostsStatus")).Text);

            var editCompleted = false;
            Exception? editFailure = null;
            var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(25) };
            timer.Tick += (_, _) =>
            {
                if (Application.Current.Windows.OfType<Window>().FirstOrDefault(candidate => candidate.Name == "SystemSettingEditor") is not { } editor) return;
                timer.Stop();
                try
                {
                    editor.UpdateLayout();
                    Assert.True(WindowAppearance.GetDarkCaption(editor));
                    var text = Descendants<TextBox>(editor).Single();
                    text.Text = "# edited local copy\n127.0.0.1 localhost\n";
                    Capture(editor, Path.Combine(screenshots, $"hosts-editor-{UiText.Current.Language}.png"));
                    Descendants<Button>(editor).Single(button => button.Name == "SaveSystemSettingButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    editCompleted = true;
                }
                catch (Exception error) { editFailure = error; editor.Close(); editCompleted = true; }
            };
            timer.Start();
            ((Button)window.FindName("HostsEditButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            try { PumpUntil(() => editCompleted && scan.IsEnabled && !window.IsAuditing); }
            finally { timer.Stop(); }
            Assert.Null(editFailure);
            Assert.Equal("# edited local copy\n127.0.0.1 localhost\n", File.ReadAllText(hosts));
            var language = (ComboBox)window.FindName("LanguageBox");
            var previousLocale = language.SelectedIndex;
            language.SelectedIndex = 1;
            editCompleted = false;
            timer.Start();
            ((Button)window.FindName("HostsEditButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            try { PumpUntil(() => editCompleted && scan.IsEnabled && !window.IsAuditing); }
            finally { timer.Stop(); language.SelectedIndex = previousLocale; }
            Assert.Null(editFailure);
            ((Button)window.FindName("BackToSystemButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            ((Button)window.FindName("ToolsTile")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            VerifyToolStates(window, language, screenshots);
            window.DiagnosticsReader = _ => Task.FromResult(new DiagnosticSnapshot(DateTimeOffset.Now,
                [SystemDiagnostics.ReadHosts(hosts), .. new[] { "task-manager", "registry-editor", "command-prompt" }
                    .Select(tool => SystemDiagnostics.InterpretPolicy(policies.Read(tool).Select(value => (value.Location, (object?)value.Value)))),
                    new("PowerShellAvailable", "PowerShellAvailableDetail", "")]));
            foreach (var (prefix, tool) in new[] { ("TaskManager", "task-manager"), ("RegistryEditor", "registry-editor"), ("CommandPrompt", "command-prompt") })
            {
                Assert.Null(window.FindName(prefix + "EditButton"));
                var restoreTool = (Button)window.FindName(prefix + "RestoreDefaultsButton");
                var registry = (Expander)window.FindName(prefix + "RegistryExpander");
                Assert.False(registry.IsExpanded);
                policies.Write(tool, new("user", 1));
                ((Button)window.FindName("AuditSystemButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                PumpUntil(() => !window.IsAuditing);
                Assert.True(restoreTool.IsVisible);
                Assert.Equal(UiText.Current["RestoreToolAccess"], restoreTool.Content);
                if (prefix == "TaskManager")
                {
                    foreach (var index in new[] { 0, 1 })
                    {
                        language.SelectedIndex = index;
                        Assert.Equal(UiText.Current["RestoreToolAccess"], restoreTool.Content);
                        Capture(window, Path.Combine(screenshots, $"system-tools-PolicyRestricted-{UiText.Current.Language}.png"));
                    }
                    language.SelectedIndex = previousLocale;
                    var completedReader = window.DiagnosticsReader;
                    var beforeCancel = dialogs.Confirmations;
                    registry.IsExpanded = true;
                    window.DiagnosticsReader = async token => { await Task.Delay(Timeout.Infinite, token); throw new InvalidOperationException(); };
                    var audit = (Button)window.FindName("AuditSystemButton");
                    audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    Assert.True(window.IsAuditing);
                    Assert.Equal(Visibility.Collapsed, restoreTool.Visibility);
                    Assert.False(registry.IsExpanded);
                    Assert.Equal(Visibility.Collapsed, registry.Visibility);
                    ((Button)window.FindName("CancelAuditButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    PumpUntil(() => !window.IsAuditing);
                    Assert.Equal(Visibility.Collapsed, restoreTool.Visibility);
                    restoreTool.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    Assert.Equal(beforeCancel, dialogs.Confirmations);
                    window.DiagnosticsReader = completedReader;
                    audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    PumpUntil(() => !window.IsAuditing && restoreTool.IsVisible);
                }
                registry.IsExpanded = true; window.UpdateLayout();
                Assert.True(((TextBox)window.FindName(prefix + "Evidence")).IsVisible);
                registry.IsExpanded = false;
                dialogs.AcceptConfirmation = false;
                restoreTool.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                PumpUntil(() => scan.IsEnabled);
                Assert.Equal(1, policies.Read(tool).Single(value => value.Location == "user").Value);
                dialogs.AcceptConfirmation = true;
                restoreTool.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                PumpUntil(() => scan.IsEnabled && !window.IsAuditing);
                Assert.All(policies.Read(tool), value => Assert.Equal(0, value.Value));
                Assert.Equal(Visibility.Collapsed, restoreTool.Visibility);
                Assert.Equal(UiText.Current["PolicyNotRestricted"], ((TextBlock)window.FindName(prefix + "Status")).Text);
                Assert.Equal(Visibility.Collapsed, ((TextBlock)window.FindName(prefix + "Details")).Visibility);
                var confirmations = dialogs.Confirmations;
                restoreTool.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(confirmations, dialogs.Confirmations);
            }
            window.DiagnosticsReader = _ => Task.FromResult(new DiagnosticSnapshot(DateTimeOffset.Now,
                Enumerable.Repeat(new DiagnosticResult("DiagnosticsReview", "PolicyUnknownDetail", "unexpected type", true), 5).ToArray()));
            ((Button)window.FindName("AuditSystemButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => !window.IsAuditing);
            Assert.Equal(Visibility.Collapsed, ((Button)window.FindName("TaskManagerRestoreDefaultsButton")).Visibility);
            Trace("Confirmed hosts restore/edit and blocked-only tool access recovery verified on workspace fixtures only");
        }
        finally
        {
            window.HostsPath = originalPath; window.IsAdministrator = administrator;
            window.ToolPolicies = originalPolicies; window.DiagnosticsReader = reader;
            dialogs.AcceptConfirmation = true;
            ((Button)window.FindName("BackToSystemButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        }
    }

    private static void VerifyToolStates(MainWindow window, ComboBox language, string screenshots)
    {
        var size = new Size(window.Width, window.Height);
        var originalLanguage = language.SelectedIndex;
        var scroll = (ScrollViewer)window.FindName("DiagnosticsScroll");
        var audit = (Button)window.FindName("AuditSystemButton");
        (string Name, string Policy)[] tools = [("TaskManager", "DisableTaskMgr"), ("RegistryEditor", "DisableRegistryTools"), ("CommandPrompt", "DisableCMD")];
        window.Width = 1080;
        window.Height = 760;
        foreach (var state in new[] { "PolicyNotRestricted", "PolicyRestricted", "DiagnosticsUnavailable" })
        {
            var blocked = state == "PolicyRestricted";
            var unavailable = state == "DiagnosticsUnavailable";
            var missing = new DiagnosticResult("DiagnosticsUnavailable", "DiagnosticsUnavailableDetail", "", true);
            window.DiagnosticsReader = _ => Task.FromResult(new DiagnosticSnapshot(DateTimeOffset.Now,
                [missing, .. tools.Select(tool => unavailable ? missing : SystemDiagnostics.InterpretPolicy(
                    [($@"HKCU\Policies\{tool.Policy}", blocked ? 1 : null), ($@"HKLM\Policies\{tool.Policy}", null)])), missing]));
            audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => !window.IsAuditing);
            foreach (var locale in new[] { 0, 1 })
            {
                language.SelectedIndex = locale;
                scroll.ScrollToTop();
                window.UpdateLayout();
                foreach (var (name, policy) in tools)
                {
                    var card = (Border)window.FindName(name + "DiagnosticCard");
                    var status = (TextBlock)window.FindName(name + "Status");
                    var disclosure = (Expander)window.FindName(name + "RegistryExpander");
                    var evidence = (TextBox)window.FindName(name + "Evidence");
                    var restore = (Button)window.FindName(name + "RestoreDefaultsButton");
                    AssertInside(card, scroll);
                    Assert.Equal(UiText.Current[state], status.Text);
                    Assert.Equal(AutomationLiveSetting.Polite, AutomationProperties.GetLiveSetting(status));
                    Assert.Equal(!unavailable, disclosure.IsVisible);
                    Assert.False(disclosure.IsExpanded || evidence.IsVisible);
                    if (!unavailable) Assert.Contains(policy, evidence.Text);
                    Assert.Equal(blocked, restore.IsVisible);
                    Assert.Same(restore, Assert.Single(Descendants<Button>(card)));
                    if (blocked)
                    {
                        Assert.Equal(UiText.Current["RestoreToolAccess"], restore.Content);
                        AssertInside(restore, card);
                        Assert.True(status.TranslatePoint(new Point(status.ActualWidth, 0), card).X <= restore.TranslatePoint(new Point(), card).X);
                    }
                    if (state == "PolicyNotRestricted" && locale == 0)
                        Assert.Equal("Доступ открыт · блокировок в реестре не найдено", status.Text);
                }
                Capture(window, Path.Combine(screenshots, $"system-tools-{UiText.Current.Language}-1080-{state}.png"));
            }
        }
        language.SelectedIndex = originalLanguage;
        window.Width = size.Width;
        window.Height = size.Height;
    }

    [Fact]
    public async Task WindowsMetadataVerifiesRealPublisherAndBindsTrustToScannedBytes()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("ordinary.txt", "ordinary synthetic text");
        var snapshot = new FileResult { Path = path, Hashes = new() { Sha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))) } };
        var reader = new FileFactsReader();
        var pending = reader.ReadAsync(snapshot);
        Assert.Same(pending, reader.ReadAsync(snapshot));
        var unsigned = await pending;
        Assert.Equal("UnsignedLabel", unsigned.SignatureKey);
        Assert.Empty(unsigned.Publisher);
        Assert.Empty(unsigned.Autoruns);
        Assert.True(unsigned.AutorunsComplete);
        File.WriteAllText(path, "changed ordinary text");
        Assert.Same(pending, reader.ReadAsync(snapshot));
        var refreshed = reader.ReadAsync(snapshot, refresh: true);
        Assert.NotSame(pending, refreshed);
        Assert.Equal("FileFactsChanged", (await refreshed).SignatureKey);
        Assert.Same(refreshed, reader.ReadAsync(snapshot));
        File.Delete(path);
        Assert.Equal("FileFactsUnavailable", (await reader.ReadAsync(snapshot, refresh: true)).SignatureKey);
        Assert.Equal("FileFactsUnavailable", FileFactsReader.Read(new() { Path = path + ".missing" }).SignatureKey);
        Assert.Equal("FileFactsUnavailable", FileFactsReader.Read(new() { Path = "NUL" }).SignatureKey);

        var windowsImage = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "cmd.exe");
        var signed = FileFactsReader.Read(new() { Path = windowsImage,
            Hashes = new() { Sha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(windowsImage))) } });
        Assert.Equal("SignatureValid", signed.SignatureKey);
        Assert.Contains("Microsoft", signed.Publisher, StringComparison.OrdinalIgnoreCase);
        var signedRow = new ThreatRow(new());
        signedRow.SetFacts(signed);
        Assert.Equal(signed.Publisher, signedRow.SignerLabel);
        Assert.Contains(UiText.Current["SignatureValid"], signedRow.SignerDescription);
        Assert.True(FileFactsReader.CommandTargets('"' + path + "\" --option", path));
        Assert.True(FileFactsReader.CommandTargets(path + " /quiet", path));
        Assert.False(FileFactsReader.CommandTargets(path + ".other", path));
        Assert.False(FileFactsReader.CommandTargets("another.exe \"" + path + '"', path));
    }

    [Fact]
    public async Task VirusTotalSendsOnlyHashAndKeyAndBoundsUntrustedResponses()
    {
        var digest = new string('a', 64);
        var calls = 0;
        using var handler = new LookupHandler(request =>
        {
            calls++;
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("https://www.virustotal.com/api/v3/files/" + digest, request.RequestUri!.AbsoluteUri);
            Assert.Null(request.Content);
            Assert.Equal("LocalTestKey", Assert.Single(request.Headers.GetValues("x-apikey")));
            return new(HttpStatusCode.OK) { Content = new StringContent("{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":2,\"suspicious\":1,\"undetected\":69}}}}") };
        });
        using var client = new HttpClient(handler);
        Assert.Equal(new VirusTotalResult(3, 72), await VirusTotalClient.QueryAsync(client, digest.ToUpperInvariant(), "LocalTestKey", default));
        Assert.Equal(1, calls);
        Assert.Null(VirusTotalClient.FileUri("../../invalid"));
        await Assert.ThrowsAsync<ArgumentException>(() => VirusTotalClient.QueryAsync(client, "invalid", "LocalTestKey", default));
        await Assert.ThrowsAsync<ArgumentException>(() => VirusTotalClient.QueryAsync(client, digest, "header\r\ninjection", default));
        Assert.Equal(1, calls);
        foreach (var (code, state) in new[] { (HttpStatusCode.NotFound, "VirusTotalNotFound"),
            (HttpStatusCode.Forbidden, "VirusTotalKeyRejected"), (HttpStatusCode.TooManyRequests, "VirusTotalRateLimited"),
            (HttpStatusCode.Redirect, "VirusTotalFailed") })
        {
            using var failed = new HttpClient(new LookupHandler(_ => new(code)));
            var error = await Assert.ThrowsAsync<VirusTotalException>(() => VirusTotalClient.QueryAsync(failed, digest, "LocalTestKey", default));
            Assert.Equal(state, error.StateKey);
        }
        using var oversized = new HttpClient(new LookupHandler(_ => new(HttpStatusCode.OK) { Content = new StringContent(new string(' ', 64 * 1024 + 1)) }));
        await Assert.ThrowsAsync<InvalidDataException>(() => VirusTotalClient.QueryAsync(oversized, digest, "LocalTestKey", default));
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => VirusTotalClient.QueryAsync(client, digest, "LocalTestKey", cancelled.Token));
    }

    [Fact]
    public void VirusTotalCredentialIsOptionalLocalAndSeparateFromScanSettings()
    {
        using var fixture = new FixtureDirectory();
        Assert.Equal("", VirusTotalKeyStore.Load(fixture.Path));
        VirusTotalKeyStore.Save(fixture.Path, "LocalTestKey");
        Assert.Equal("LocalTestKey", VirusTotalKeyStore.Load(fixture.Path));
        Assert.False(File.Exists(Path.Combine(fixture.Path, ".vigor", "settings.json")));
        Assert.Throws<ArgumentException>(() => VirusTotalKeyStore.Save(fixture.Path, "invalid key"));
        Assert.Equal("LocalTestKey", VirusTotalKeyStore.Load(fixture.Path));
        VirusTotalKeyStore.Save(fixture.Path, "");
        Assert.Equal("", VirusTotalKeyStore.Load(fixture.Path));
    }

    private sealed class LookupHandler(Func<HttpRequestMessage, HttpResponseMessage> response) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        { token.ThrowIfCancellationRequested(); return Task.FromResult(response(request)); }
    }

    [Fact]
    public void InspectorTechniqueChipsRequireKnownDetectorIdentity()
    {
        var snapshot = new FileResult { Findings = [new() { Engine = "pe-imports", RuleId = "pe.imports.process_hollowing" },
            new() { Engine = "pe-imports", RuleId = "pe.imports.remote_thread_injection" },
            new() { Engine = "signature-rules", RuleId = "pe.imports.process_hollowing" }] };
        Assert.Equal(new[] { "T1055", "T1055.012" }, FileInspectorWindow.Techniques(snapshot));
        Assert.Empty(FileInspectorWindow.Techniques(new FileResult { Findings = [new() { Engine = "signature-rules", RuleId = "T1055" }] }));
        var contextual = new FileResult { Findings = [
            new() { Engine = "filename", RuleId = "filename.double_extension" },
            new() { Engine = "filename", RuleId = "filename.unicode_rlo" },
            new() { Engine = "script", RuleId = "script.base64" },
            new() { Engine = "script", RuleId = "script.xor" },
            new() { Engine = "script", RuleId = "script.analysis.limit" },
            new() { Engine = "signature-rules", RuleId = "filename.double_extension" },
            new() { Engine = "filename", RuleId = "T1055" }] };
        Assert.Equal(new[] { "T1027", "T1036.002", "T1036.007" }, FileInspectorWindow.Techniques(contextual));
        Assert.Empty(FileInspectorWindow.Techniques(new FileResult { Findings = [
            new() { Engine = "signature-rules", RuleId = "script.base64", Explanation = "T1027" },
            new() { Engine = "script", RuleId = "yara.script.xor" },
            new() { Engine = "filename", RuleId = "filename.windows_device_name" }] }));
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        Assert.Throws<OperationCanceledException>(() => FileInspectorWindow.Techniques(contextual, cancelled.Token));
        var unsigned = new ThreatRow(new FileResult());
        Assert.Equal(UiText.Current["SignatureNotRecordedBadge"], unsigned.SignerLabel);
        Assert.False(unsigned.IsActionSelected);
        Assert.Equal("invoice\\u202Efdp.exe", FileInspectorWindow.DisplayIdentity("invoice\u202Efdp.exe"));
    }

    [Fact]
    public void HostsAuditIsBoundedReadOnlyAndDoesNotCallCustomMappingsMalware()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("hosts", "# ordinary configuration\n127.0.0.1 localhost\n::1 localhost\n");
        var original = File.ReadAllBytes(path);
        Assert.Equal("HostsDefault", SystemDiagnostics.ReadHosts(path).StateKey);
        Assert.Equal(original, File.ReadAllBytes(path));
        File.AppendAllText(path, "127.0.0.1 internal.example.test # intentional local override\n");
        var result = SystemDiagnostics.ReadHosts(path);
        Assert.Equal("HostsMappings", result.StateKey);
        Assert.True(result.NeedsReview);
        Assert.Contains("internal.example.test", result.Evidence);
        File.WriteAllText(path, "unexpected content\n");
        Assert.Equal("HostsMalformedDetail", SystemDiagnostics.ReadHosts(path).DetailKey);
        File.WriteAllText(path, new string(' ', SystemDiagnostics.HostsLimit + 1));
        Assert.Equal("DiagnosticsLimited", SystemDiagnostics.ReadHosts(path).StateKey);
        Assert.Equal("HostsMissing", SystemDiagnostics.ReadHosts(Path.Combine(fixture.Path, "missing")).StateKey);
    }

    [Fact]
    public void PolicyAuditDistinguishesRestrictionsUnexpectedTypesAndMissingValues()
    {
        var policy = SystemDiagnostics.InterpretPolicy([("HKCU", null), ("HKLM", "(absent)")]);
        Assert.Equal($"HKCU = (не задано){Environment.NewLine}HKLM = (absent){Environment.NewLine}", policy.DisplayEvidence(new() { Language = "ru" }));
        Assert.Equal(policy.Evidence, policy.DisplayEvidence(new() { Language = "en" }));
        Assert.Equal("PolicyNotRestricted", SystemDiagnostics.InterpretPolicy([("HKCU", null), ("HKLM", 0)]).StateKey);
        Assert.Equal("PolicyRestricted", SystemDiagnostics.InterpretPolicy([("HKCU", 0), ("HKLM", 1)]).StateKey);
        Assert.Equal("PolicyRestricted", SystemDiagnostics.InterpretPolicy([("HKCU", 2)]).StateKey);
        Assert.Equal("DiagnosticsReview", SystemDiagnostics.InterpretPolicy([("HKCU", "0")]).StateKey);
        Assert.True(SystemDiagnostics.InterpretPolicy([("HKLM", new byte[] { 0 })]).NeedsReview);
    }

    [Fact]
    public async Task PowerShellAuditBoundsOutputAndReportsPoliciesWithoutCallingThemThreats()
    {
        var result = SystemDiagnostics.ParsePowerShell("{\"Version\":\"5.1\",\"LanguageMode\":\"ConstrainedLanguage\",\"Policies\":[{\"Scope\":\"MachinePolicy\",\"ExecutionPolicy\":\"AllSigned\"}]}");
        Assert.Equal("PowerShellAvailable", result.StateKey);
        Assert.False(result.NeedsReview);
        Assert.Contains("ConstrainedLanguage", result.Evidence);
        Assert.Contains("MachinePolicy = AllSigned", result.Evidence);
        Assert.Equal(result.Evidence, result.DisplayEvidence(new() { Language = "en" }));
        var localized = result.DisplayEvidence(new() { Language = "ru" });
        Assert.Contains("Режим языка — с ограничениями типов", localized);
        Assert.Contains("Групповая политика компьютера — подпись обязательна для всех сценариев", localized);
        Assert.DoesNotContain("MachinePolicy", localized);
        Assert.Equal("DiagnosticsUnavailable", SystemDiagnostics.ParsePowerShell("{}").StateKey);
        Assert.Equal("DiagnosticsUnavailable", SystemDiagnostics.ParsePowerShell("[]").StateKey);
        Assert.Equal("DiagnosticsUnavailable", SystemDiagnostics.ParsePowerShell("{broken").StateKey);
        Assert.Equal("DiagnosticsUnavailable", SystemDiagnostics.ParsePowerShell(new string(' ', SystemDiagnostics.OutputLimit + 1)).StateKey);
        Assert.Equal("DiagnosticsUnavailable", SystemDiagnostics.ParsePowerShell("{\"Version\":\"5.1\",\"LanguageMode\":\"FullLanguage\",\"Policies\":[]}").StateKey);
        foreach (var (mode, policies) in new[] {
            ("UnexpectedMode", "[{\"Scope\":\"MachinePolicy\",\"ExecutionPolicy\":\"AllSigned\"}]"),
            ("FullLanguage", "[{\"Scope\":\"MachinePolicy\",\"ExecutionPolicy\":\"\"}]"),
            ("FullLanguage", "[{\"Scope\":\"\",\"ExecutionPolicy\":\"AllSigned\"}]"),
            ("FullLanguage", "[{\"Scope\":\"Process\",\"ExecutionPolicy\":\"Undefined\"},{\"Scope\":\"Process\",\"ExecutionPolicy\":\"Restricted\"}]") })
        {
            var invalid = "{\"Version\":\"5.1\",\"LanguageMode\":\"" + mode + "\",\"Policies\":" + policies + "}";
            var unavailable = SystemDiagnostics.ParsePowerShell(invalid);
            Assert.Equal("DiagnosticsUnavailable", unavailable.StateKey);
            Assert.True(unavailable.NeedsReview);
            Assert.Empty(unavailable.Evidence);
        }
        Assert.Equal("ordinary output", await SystemDiagnostics.ReadBoundedAsync(new StringReader("ordinary output"), CancellationToken.None));
        await Assert.ThrowsAsync<InvalidDataException>(() => SystemDiagnostics.ReadBoundedAsync(
            new StringReader(new string('a', SystemDiagnostics.OutputLimit + 1)), CancellationToken.None));
        using var cancellation = new CancellationTokenSource(); cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SystemDiagnostics.ReadAsync(cancellation.Token));
    }

    [Theory]
    [InlineData("ru")]
    [InlineData("en")]
    public void InspectorSeparatesAnalysisLimitsFromActualDetectionMatches(string language)
    {
        var text = new UiText { Language = language };
        foreach (var (engine, rule) in new[] { ("signature-rules", "rules.analysis.limit"), ("script", "script.analysis.limit"),
            ("pdf", "pdf.analysis.limit"), ("disasm", "disasm.analysis.truncated"), ("office", "office.eml.analysis_limit") })
        {
            var file = new FileResult { Status = new() { Kind = "scanned" }, Findings = [new() {
                Engine = engine, RuleId = rule, Explanation = "inert analysis budget diagnostic" }] };
            var evidence = FileInspectorEvidence.Build(file, text);
            Assert.True(evidence.Limited);
            Assert.False(evidence.DisplayLimited);
            Assert.Equal(0, evidence.ObservationCount);
            Assert.Contains(rule, evidence.Findings);
            Assert.Contains(text["InspectorAnalysisLimitWhy"], evidence.Findings);
            Assert.DoesNotContain(text["InspectorRuleWhy"], evidence.Findings);
            Assert.Contains(rule, engine == "signature-rules" ? evidence.Yara : evidence.Parsers);
        }
        // Rule names come from users too. A genuine YARA rule may contain
        // the word "limit" without being an engine diagnostic.
        var match = FileInspectorEvidence.Build(new FileResult { Findings = [new() {
            Engine = "signature-rules", RuleId = "yara.inert.analysis.limit", Offset = 0x100 }] }, text);
        Assert.Equal(1, match.YaraCount);
        Assert.False(match.Limited);
        Assert.Contains("@ 0x100", match.Yara);
        Assert.Contains(text["InspectorRuleWhy"], match.Yara);
    }

    [Theory]
    [InlineData("ru")]
    [InlineData("en")]
    public void InspectorDistinguishesParserCoverageFailuresFromDetectionMatches(string language)
    {
        var text = new UiText { Language = language };
        foreach (var engine in new[] { "pdf", "pe", "elf", "macho", "java", "dex", "office", "archive" })
        foreach (var prefix in new[] { engine + ".", engine + ".analysis." })
        foreach (var unsupported in new[] { false, true })
        {
            var rule = prefix + (unsupported ? "unsupported" : "malformed");
            var file = new FileResult { Score = unsupported ? 0 : 10, Status = new() { Kind = "scanned" },
                Findings = [new() { Engine = engine.ToUpperInvariant(), RuleId = rule, Offset = 0x321,
                    Explanation = "original format diagnostic" }] };
            var evidence = FileInspectorEvidence.Build(file, text);
            Assert.True(evidence.ParserIncomplete);
            Assert.False(evidence.Limited || evidence.DisplayLimited);
            Assert.Equal(unsupported ? 0 : 1, evidence.StructuralCount);
            Assert.Equal(evidence.StructuralCount, evidence.ObservationCount);
            Assert.Contains(rule + " @ 0x321", evidence.Parsers);
            Assert.Contains(text[unsupported ? "InspectorUnsupportedWhy" : "InspectorMalformedWhy"], evidence.Findings);
            if (language == "ru") Assert.DoesNotContain("original format diagnostic", evidence.Findings);
            else Assert.Contains("original format diagnostic", evidence.Findings);
            Assert.Equal(text["NoEvidence"], evidence.Yara);
            Assert.Equal(unsupported ? 0 : 10, file.Score);
        }
        // User-defined rules and ordinary findings must not be reclassified
        // just because their identifiers contain diagnostic words.
        foreach (var (engine, rule) in new[] { ("signature-rules", "pdf.analysis.unsupported"),
            ("pdf", "yara.pdf.analysis.unsupported"), ("pdf", "pdf.malformed_link") })
        {
            var evidence = FileInspectorEvidence.Build(new FileResult {
                Findings = [new() { Engine = engine, RuleId = rule }] }, text);
            Assert.False(evidence.ParserIncomplete || evidence.Limited);
            Assert.Equal(1, evidence.ObservationCount);
        }
    }

    [Theory]
    [InlineData("ru")]
    [InlineData("en")]
    public void InspectorKeepsExactOffsetsLocalizedContextAndHonestLocalCounts(string language)
    {
        var text = new UiText { Language = language };
        var file = new FileResult { Path = "absent-inert-file.exe", Score = 50, Status = new() { Kind = "scanned" },
            Findings = [new() { Engine = "pe-imports", RuleId = "inert.api", Offset = 0x1234, Explanation = "original API observation" },
                new() { Engine = "signature-rules", RuleId = "yara.inert", Offset = 0x4567, Explanation = "original rule observation" },
                new() { Engine = "fast-indicators", RuleId = "fast.inert", Offset = 0x5678, Explanation = "original fast observation" },
                new() { Engine = "filename", RuleId = "inert.name", Explanation = "original filename observation" }],
            Intelligence = new() {
                FormatSummary = [new() { Name = "pe.certificate_present", Value = "true" }],
                CertificateSha256 = [new string('a', 64)],
                Sections = [new() { Name = "ordinary section", Offset = 0x321, Size = 20, Entropy = 3.2 }],
                EntryInstructions = [new() { Offset = 0x987, Address = "0x140001000", Kind = "inert", Bytes = "00" }],
                Disassembly = [new() { Format = "PE", Architecture = "x64", FileOffset = 0x1000, AnalyzedBytes = 20 }],
                Iocs = new() { Indicators = [new() { Kind = "Url", Source = "inert", Value = "https://example.test/", Offset = 0x2345 },
                    new() { Kind = "Domain", Value = "example.test", Offset = 0x67, DecodedSource = 2 }],
                    Decoded = [new() { Transform = "inert", Text = "ordinary text", Depth = 1 }] },
                PhishingIocs = [new() { Format = "PDF", Value = "https://example.test/", Offset = 0x6789 }] } };
        var evidence = FileInspectorEvidence.Build(file, text);
        Assert.Equal(1, evidence.StructuralCount); // Ordinary sections/instructions are metadata, not risk findings.
        Assert.Equal(1, evidence.YaraCount);
        Assert.Equal(1, evidence.FastRuleCount);
        Assert.Equal(3, evidence.IocCount); // Decoded blocks are not counted as matches.
        Assert.Equal(6, evidence.ObservationCount);
        Assert.True(evidence.CertificatePresent && evidence.CertificateChecked);
        Assert.Equal(1, evidence.CertificateCount);
        var code = language == "ru" ? "Код признака: " : "pe-imports / ";
        Assert.Contains(code + "inert.api @ 0x1234", evidence.Findings);
        Assert.Contains(text["InspectorStructureWhy"], evidence.Findings);
        if (language == "ru") Assert.DoesNotContain("original API observation", evidence.Findings);
        else Assert.Contains("original API observation", evidence.Findings);
        Assert.Contains((language == "ru" ? code : "signature-rules / ") + "yara.inert @ 0x4567", evidence.Yara);
        Assert.Contains(text["InspectorRuleWhy"], evidence.Yara);
        Assert.Contains((language == "ru" ? code : "fast-indicators / ") + "fast.inert @ 0x5678", evidence.Yara);
        Assert.Contains(text["InspectorFastRuleWhy"], evidence.Yara);
        if (language == "ru") Assert.DoesNotContain("original fast observation", evidence.Yara);
        else Assert.Contains("original fast observation", evidence.Yara);
        Assert.Contains(text["InspectorFilenameWhy"], evidence.Findings);
        Assert.Contains(text["InspectorOffsetUnavailable"], evidence.Findings);
        Assert.Contains("ordinary section @ 0x321", evidence.Parsers);
        Assert.Contains("@ 0x987", evidence.Parsers); // Retain file offset as well as instruction VA.
        Assert.Contains("0x140001000", evidence.Parsers);
        Assert.Contains(text["PublisherUnavailable"], evidence.Parsers);
        Assert.Contains("@ 0x2345", evidence.Iocs);
        Assert.Contains("PDF @ 0x6789", evidence.Iocs); // Document IOC offsets must not disappear.
        Assert.Contains(text.Format("InspectorDecodedSource", 2), evidence.Iocs);
        Assert.DoesNotContain("yara.inert", evidence.Parsers);
        Assert.DoesNotContain("fast.inert", evidence.Parsers);
        Assert.DoesNotContain("inert.api", evidence.Yara);
        Assert.False(evidence.Limited);
        Assert.False(evidence.DisplayLimited);
        Assert.Equal(4, file.Findings.Count);
    }

    [Fact]
    public void InspectorBoundsUntrustedEvidenceWithoutLosingUnicodeOrChangingTheSnapshot()
    {
        var text = new UiText { Language = "en" };
        var longText = new string('a', EvidenceText.MaxFieldCharacters - 1) + "\U0001f6e1" + new string('b', 100_000);
        var file = new FileResult { Findings = Enumerable.Range(0, 1000).Select(index => new Finding {
            Engine = "signature-rules", RuleId = "yara.inert_" + index, Explanation = longText }).ToList(),
            Intelligence = new() { Iocs = new() { Complete = false, Indicators = [new() { Value = longText }] },
                Disassembly = [new() { Truncated = true }] } };
        var evidence = FileInspectorEvidence.Build(file, text);
        foreach (var value in new[] { evidence.Findings, evidence.Yara, evidence.Parsers, evidence.Iocs })
        {
            Assert.True(value.Length <= EvidenceText.MaxCharacters + 256);
            _ = new System.Text.UTF8Encoding(false, true).GetBytes(value);
        }
        Assert.Contains(text["FileEvidenceLimited"], evidence.Findings);
        Assert.Contains(text["FileEvidenceLimited"], evidence.Iocs);
        Assert.True(evidence.Limited);
        Assert.True(evidence.DisplayLimited);
        Assert.Equal(1000, evidence.YaraCount);
        Assert.Equal(0, evidence.StructuralCount);
        Assert.Equal(1000, file.Findings.Count);
        Assert.Same(longText, file.Findings[^1].Explanation);
        Assert.False(evidence.CertificatePresent || evidence.CertificateChecked);
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        Assert.Throws<OperationCanceledException>(() => FileInspectorEvidence.Build(file, text, cancelled.Token));
    }

    [Theory]
    [InlineData("ru")]
    [InlineData("en")]
    public void InspectorDistinguishesFastRuleCountsAndDisplayLimitsFromYaraAndAnalysis(string language)
    {
        var text = new UiText { Language = language };
        var file = new FileResult { Findings = Enumerable.Range(0, EvidenceText.MaxItems + 1).Select(index => new Finding {
            Engine = "FAST-INDICATORS", RuleId = "inert.fast_" + index, Offset = index, Explanation = "inert local match" }).ToList() };
        var evidence = FileInspectorEvidence.Build(file, text);
        Assert.Equal(file.Findings.Count, evidence.FastRuleCount);
        Assert.Equal(0, evidence.YaraCount);
        Assert.Equal(0, evidence.StructuralCount);
        Assert.Equal(file.Findings.Count, evidence.ObservationCount);
        Assert.Contains("inert.fast_0 @ 0x0", evidence.Yara);
        Assert.Contains($"inert.fast_{EvidenceText.MaxItems - 1} @ 0xff", evidence.Yara);
        Assert.DoesNotContain($"inert.fast_{EvidenceText.MaxItems} ", evidence.Yara);
        Assert.Contains(text["InspectorFastRuleWhy"], evidence.Yara);
        Assert.Contains(text["FileEvidenceLimited"], evidence.Yara);
        Assert.True(evidence.DisplayLimited);
        Assert.False(evidence.Limited); // A display cap must not claim the engine's analysis was incomplete.
        Assert.Equal(text["NoEvidence"], evidence.Parsers);

        file.Findings.RemoveAt(file.Findings.Count - 1);
        evidence = FileInspectorEvidence.Build(file, text);
        Assert.False(evidence.DisplayLimited); // Exactly the item limit still fits.
        Assert.DoesNotContain(text["FileEvidenceLimited"], evidence.Yara);
    }

    [Fact]
    public void InspectorReportsOmittedDocumentIndicatorsAsADisplayLimit()
    {
        var text = new UiText { Language = "en" };
        var indicators = Enumerable.Range(0, 17).Select(index => "inert_indicator_" + index).ToList();
        var file = new FileResult { Intelligence = new() { PhishingIocs = [new() {
            Format = "PDF", Value = "https://example.test/", Offset = 0x123, Indicators = indicators }] } };
        var evidence = FileInspectorEvidence.Build(file, text);
        Assert.Contains("inert_indicator_15", evidence.Iocs);
        Assert.DoesNotContain("inert_indicator_16", evidence.Iocs);
        Assert.Contains("PDF @ 0x123", evidence.Iocs);
        Assert.Contains(text["FileEvidenceLimited"], evidence.Iocs);
        Assert.True(evidence.DisplayLimited);
        Assert.False(evidence.Limited);
        Assert.Equal(17, indicators.Count);
    }

    [Fact]
    public void ActualWpfWindowRendersFourModesAndCompletesASyntheticReadOnlyScan()
    {
        var runStarted = DateTime.UtcNow;
        Directory.CreateDirectory(Path.GetDirectoryName(ClickThroughLog)!);
        File.WriteAllText(ClickThroughLog, "");
        File.Delete(Path.Combine(Path.GetDirectoryName(ClickThroughLog)!, "presentation-verification.json"));
        foreach (var screenshot in PresentationScreenshots)
            File.Delete(Path.Combine(Path.GetDirectoryName(ClickThroughLog)!, screenshot));
        Exception? failure = null;
        MainWindow? activeWindow = null;
        App? activeApplication = null;
        FixtureDirectory? activeFixture = null;
        var thread = new Thread(() =>
        {
            try
            {
                SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
                var fixture = new FixtureDirectory();
                activeFixture = fixture;
                var applicationDirectory = Path.Combine(fixture.Path, "application"); Directory.CreateDirectory(applicationDirectory);
                var source = fixture.Write("targets/ordinary.txt", "ordinary synthetic text");
                var application = new App { ShutdownMode = ShutdownMode.OnExplicitShutdown };
                activeApplication = application;
                application.InitializeComponent();
                application.DispatcherUnhandledException += (_, args) =>
                {
                    failure ??= args.Exception;
                    Trace("Dispatcher failure: " + args.Exception);
                    args.Handled = true;
                };
                var engine = Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");
                var dialogs = new TestDialogs { ReportPath = Path.Combine(fixture.Path, "live-report.html") };
                var window = new MainWindow(new EngineClient(engine, applicationDirectory), "enabled", dialogs)
                { ShowInTaskbar = false, ShowActivated = false, WindowStartupLocation = WindowStartupLocation.Manual, Left = -30000, Top = -30000 };
                activeWindow = window;
                window.Show();
                Trace("Main window shown");
                var scan = (Button)window.FindName("ScanButton");
                PumpUntil(() => scan.IsEnabled || failure is not null);
                Assert.Null(failure);
                Trace("Startup ready");
                Assert.Equal("ru", UiText.Current.Language);
                var hero = Assert.IsType<Viewbox>(window.FindName("HeroEmblem"));
                Assert.IsType<Grid>(hero.Child);
                Assert.Equal(5, ((TabControl)window.FindName("MainTabs")).SelectedIndex);
                Assert.False(((DataGrid)window.FindName("ThreatGrid")).IsVisible);
                VerifySymmetricSettingsIcon(window);
                VerifyPresentationAudit(window);
                VerifyNativeCaption(window);
                VerifyExclusionsPicker(window, dialogs, fixture);
                Assert.Empty(Descendants<Image>(window));
                var screenshots = Path.Combine(FixtureDirectory.Workspace, "target", "ui-checks"); Directory.CreateDirectory(screenshots);
                Capture(window, Path.Combine(screenshots, "dashboard.png"));
                Assert.Equal("Vigor Scanner", ((TextBlock)window.FindName("BrandWordmark")).Text);
                foreach (var name in new[] { "NavHomeButton", "NavScanButton", "NavVaultButton", "NavDiagnosticsButton", "NavSettingsButton", "NavHelpButton" })
                {
                    var button = (Button)window.FindName(name);
                    var icon = Assert.Single(Descendants<System.Windows.Shapes.Path>(button));
                    Assert.NotNull(icon.Data);
                    Assert.True(icon.ActualWidth >= 16);
                }
                AssertReadableLabels((FrameworkElement)window.Content);
                Assert.Matches("^v0\\.1 · сборка [1-9][0-9]*$",
                    ((TextBlock)window.FindName("BuildMetadataText")).Text);
                var metadata = (TextBlock)window.FindName("BuildMetadataText");
                var documentSurface = (FrameworkElement)window.Content;
                Assert.True(metadata.TranslatePoint(new Point(), documentSurface).Y > documentSurface.ActualHeight - 50);
                Assert.DoesNotContain("build", metadata.Text);
                Assert.Equal(Color.FromRgb(17, 19, 23), Assert.IsType<SolidColorBrush>(window.Background).Color);
                using (var eula = JsonDocument.Parse(File.ReadAllText(Path.Combine(applicationDirectory, ".vigor", "settings.json"))))
                    Assert.True(eula.RootElement.GetProperty("eula_accepted").GetBoolean());

                var cardNames = new[] { "QuickCard", "FullCard", "CustomCard", "DeepCard" };
                foreach (var name in cardNames)
                {
                    var card = Assert.IsType<RadioButton>(window.FindName(name));
                    Assert.True(card.IsVisible, name + " must be visible.");
                    Assert.True(card.ActualWidth > 100, name + " must have usable layout space.");
                    Assert.NotNull(Assert.Single(Descendants<System.Windows.Shapes.Path>(card)).Data);
                }
                var cards = (UniformGrid)window.FindName("ModeCards");
                Assert.Equal(cardNames, cards.Children.Cast<RadioButton>().Select(card => card.Name));
                ((RadioButton)window.FindName("QuickCard")).IsChecked = true;
                Assert.Equal(5, ((TabControl)window.FindName("MainTabs")).SelectedIndex);
                foreach (var name in new[] { "FullCard", "CustomCard", "DeepCard" })
                {
                    ((RadioButton)window.FindName(name)).IsChecked = true;
                    Assert.Equal(5, ((TabControl)window.FindName("MainTabs")).SelectedIndex);
                    Assert.Equal(UiText.Current["HomeStartMode"], ((Button)window.FindName("ScanButton")).Content);
                }
                ((RadioButton)window.FindName("QuickCard")).IsChecked = true;
                Assert.Equal(UiText.Current["QuickCheck"], ((Button)window.FindName("ScanButton")).Content);
                ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(5, ((TabControl)window.FindName("MainTabs")).SelectedIndex);

                var language = (ComboBox)window.FindName("LanguageBox");
                VerifyDashboard(window, language, screenshots);
                var settingsNav = (TabControl)window.FindName("MainTabs");
                ((Button)window.FindName("NavSettingsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(2, settingsNav.SelectedIndex);
                VerifySettingsCheckBox(window);
                VerifySettingsCards(window, language, screenshots);
                VerifySettingsValidation(window, language, screenshots);
                var keyBox = (PasswordBox)window.FindName("VirusTotalKeyBox");
                Assert.Equal("", keyBox.Password);
                keyBox.Password = "LocalTestKey";
                ((Button)window.FindName("SaveSettingsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal("LocalTestKey", VirusTotalKeyStore.Load(applicationDirectory));
                keyBox.Password = "";
                ((Button)window.FindName("SaveSettingsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal("", VirusTotalKeyStore.Load(applicationDirectory));
                language.SelectedIndex = 1;
                PumpUntil(() => UiText.Current.Language == "en");
                Assert.Equal("Interface language", ((TextBlock)window.FindName("LanguageLabelText")).Text);
                Assert.Equal("Windows process hardening is enabled.", ((TextBlock)window.FindName("HardeningText")).Text);
                Capture(window, Path.Combine(screenshots, "settings-en.png"));
                language.SelectedIndex = 0;
                PumpUntil(() => UiText.Current.Language == "ru");
                Assert.Equal("\u042f\u0437\u044b\u043a \u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\u0430", ((TextBlock)window.FindName("LanguageLabelText")).Text);
                window.UpdateLayout();
                var customRules = (CheckBox)window.FindName("AiBox");
                var rulePath = (TextBox)window.FindName("AiPathBox");
                var browseRules = (Button)window.FindName("ChooseRuleFileButton");
                Assert.Equal(UiText.Current["LocalRulesOption"], customRules.Content);
                Assert.False(rulePath.IsEnabled);
                Assert.False(browseRules.IsEnabled);
                customRules.IsChecked = true;
                Assert.True(rulePath.IsEnabled);
                Assert.True(browseRules.IsEnabled);
                customRules.IsChecked = false;
                Assert.False(rulePath.IsEnabled);
                Assert.False(browseRules.IsEnabled);
                Capture(window, Path.Combine(screenshots, "settings-ru.png"));
                ((Button)window.FindName("NavScanButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(0, settingsNav.SelectedIndex);
                window.UpdateLayout();
                Capture(window, Path.Combine(screenshots, "scanner-setup-ru.png"));
                language.SelectedIndex = 1;
                Capture(window, Path.Combine(screenshots, "scanner-setup-en.png"));
                language.SelectedIndex = 0;
                VerifyScannerSurface(window, presentation: false, running: false);
                Assert.False(((DataGrid)window.FindName("ThreatGrid")).IsVisible);
                Assert.False(((Button)window.FindName("ApplyActionsButton")).IsVisible);
                VerifyTargetEntry(window, language, source);

                var targetPanel = (Border)window.FindName("TargetPanel");
                var targetPicker = (Button)window.FindName("AddTargetsButton");
                ((RadioButton)window.FindName("QuickCard")).IsChecked = true;
                window.UpdateLayout();
                Assert.Equal(Visibility.Collapsed, targetPicker.Visibility);
                Assert.Equal(Visibility.Visible, ((StackPanel)window.FindName("ModeSummary")).Visibility);
                ((RadioButton)window.FindName("FullCard")).IsChecked = true;
                window.UpdateLayout();
                Assert.Equal(Visibility.Collapsed, targetPicker.Visibility);
                ((RadioButton)window.FindName("CustomCard")).IsChecked = true;
                window.UpdateLayout();
                Assert.Equal(Visibility.Visible, targetPicker.Visibility);
                Assert.True(targetPanel.AllowDrop);
                ((RadioButton)window.FindName("DeepCard")).IsChecked = true;
                ((RadioButton)window.FindName("CustomCard")).IsChecked = true;
                Assert.IsType<DataGrid>(window.FindName("VaultGrid"));
                Assert.IsType<TextBox>(window.FindName("ThreadsBox"));
                Assert.IsType<TextBox>(window.FindName("ExclusionsBox"));
                window.UpdateLayout();
                var content = (FrameworkElement)window.Content;
                var bitmap = new RenderTargetBitmap((int)content.ActualWidth, (int)content.ActualHeight, 96, 96, PixelFormats.Pbgra32);
                bitmap.Render(content);
                var encoder = new PngBitmapEncoder(); encoder.Frames.Add(BitmapFrame.Create(bitmap));
                using (var output = File.Create(Path.Combine(screenshots, "desktop.png"))) encoder.Save(output);
                VerifyDiagnostics(window, language, screenshots, dialogs);
                ((RadioButton)window.FindName("CustomCard")).IsChecked = true;
                ((TextBox)window.FindName("TargetsBox")).Text = source;
                scan.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.False(scan.IsEnabled);
                window.UpdateLayout();
                VerifyScannerSurface(window, presentation: true, running: true);
                foreach (var locale in new[] { 1, 0 })
                {
                    language.SelectedIndex = locale;
                    Assert.Equal(UiText.Current["UnchangedNotice"], ((TextBlock)window.FindName("ResultSummary")).Text);
                    Assert.Equal(UiText.Current["ScanProgress"], ((TextBlock)window.FindName("NoticeText")).ToolTip);
                }
                ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                window.UpdateLayout();
                Assert.Equal(UiText.Current["ScanPreparing"], ((TextBlock)window.FindName("HomeStatusText")).Text);
                Assert.Equal(Visibility.Collapsed, ((System.Windows.Shapes.Path)window.FindName("HeroReadyMark")).Visibility);
                var homeResults = (Button)window.FindName("HomeResultsButton");
                Assert.True(homeResults.IsVisible && homeResults.IsEnabled);
                Assert.Equal(UiText.Current["ViewScanProgress"], homeResults.Content);
                Assert.False(((DataGrid)window.FindName("ThreatGrid")).IsVisible);
                Assert.False(scan.IsEnabled);
                homeResults.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(0, settingsNav.SelectedIndex);
                Assert.True(((Button)window.FindName("CancelButton")).IsEnabled);
                Assert.False(((Expander)window.FindName("ScanSetupExpander")).IsExpanded);
                var pendingTargets = ((TextBox)window.FindName("TargetsBox")).Text;
                var rejectedDrop = RaiseTargetDrag(targetPanel, new DataObject(DataFormats.FileDrop, new[] { source + ".unused" }),
                    DragDropEffects.Copy, DragDrop.DropEvent);
                Assert.Equal(DragDropEffects.None, rejectedDrop.Effects);
                Assert.Equal(pendingTargets, ((TextBox)window.FindName("TargetsBox")).Text);
                Assert.False(targetPicker.IsEnabled);
                Assert.False(((Button)window.FindName("AuditSystemButton")).IsEnabled);
                ((Button)window.FindName("AuditSystemButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.False(window.IsAuditing);
                PumpUntil(() => scan.IsEnabled);
                var completedStatus = (TextBlock)window.FindName("ScanStatus");
                Assert.True(completedStatus.Text == UiText.Current["ScanComplete"],
                    $"Unexpected scan status: {completedStatus.Text}. {completedStatus.ToolTip}");
                Assert.True(((Button)window.FindName("ExportButton")).IsEnabled);
                Assert.False(((Expander)window.FindName("ScanSetupExpander")).IsExpanded);
                VerifyScannerSurface(window, presentation: true, running: false);
                ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                window.UpdateLayout();
                Assert.Equal(UiText.Current["ReadyToScan"], ((TextBlock)window.FindName("HomeStatusText")).Text);
                Assert.Equal(UiText.Current["ViewResults"], homeResults.Content);
                Assert.Equal(Visibility.Visible, ((System.Windows.Shapes.Path)window.FindName("HeroReadyMark")).Visibility);
                homeResults.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.False(((Expander)window.FindName("ScanSetupExpander")).IsExpanded);
                Assert.Equal("ordinary synthetic text", File.ReadAllText(source));
                Assert.False(((ScanRing)window.FindName("ScanRadar")).IsActive);
                VerifyPresentedScanIdentity(window, language, source);
                var showAll = (CheckBox)window.FindName("ShowAllBox");
                showAll.IsChecked = true;
                var benignGrid = (DataGrid)window.FindName("ThreatGrid");
                var benignRow = Assert.IsType<ThreatRow>(Assert.Single(benignGrid.Items.Cast<object>()));
                benignGrid.SelectedItem = benignRow;
                var benignItems = benignGrid.ItemsSource;
                language.SelectedIndex = 1;
                Assert.Same(benignItems, benignGrid.ItemsSource);
                Assert.Same(benignRow, benignGrid.SelectedItem);
                language.SelectedIndex = 0;
                benignRow.State = UiText.Current["IgnoreState"];
                showAll.IsChecked = false;
                Assert.Empty(benignGrid.Items.Cast<object>());
                showAll.IsChecked = true;
                Assert.Equal(UiText.Current["IgnoreState"], Assert.IsType<ThreatRow>(Assert.Single(benignGrid.Items.Cast<object>())).State);
                showAll.IsChecked = false;
                VerifyAccessErrors(window, dialogs, fixture, screenshots);

                // Cancelling before filesystem setup completes must leave a
                // usable window and keep the cancelling status across i18n.
                ((TextBox)window.FindName("TargetsBox")).Text = source;
                scan.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                var cancel = (Button)window.FindName("CancelButton");
                Assert.True(cancel.IsEnabled);
                cancel.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                language.SelectedIndex = 1;
                Assert.Equal("Cancelling safely · retaining completed results…", ((TextBlock)window.FindName("ScanStatus")).Text);
                language.SelectedIndex = 0;
                Assert.Equal(UiText.Current["Cancelling"], ((TextBlock)window.FindName("ScanStatus")).Text);
                Assert.Equal(UiText.Current["Cancelling"], ((TextBlock)window.FindName("HomeStatusText")).Text);
                PumpUntil(() => scan.IsEnabled);
                Assert.Equal(UiText.Current["ScanCancelled"], ((TextBlock)window.FindName("ScanStatus")).Text);
                Assert.False(cancel.IsEnabled);
                Assert.Equal(0, ((ProgressBar)window.FindName("ScanProgressBar")).Value);
                Assert.Equal("ordinary synthetic text", File.ReadAllText(source));

                // Exercise the actual scan, confirmed quarantine, in-vault
                // inspection and export button handlers with an inert PDF.
                var pdf = fixture.Write("targets/notice.pdf.exe", "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Marker (VIGOR_REVIEW_MARKER) /URI (https://example.test/review) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF");
                var reviewedRules = fixture.Write("reviewed.yar", "rule inert_review_marker { meta: severity = \"high\" strings: $a = \"VIGOR_REVIEW_MARKER\" condition: $a }");
                ((CheckBox)window.FindName("AiBox")).IsChecked = true;
                ((TextBox)window.FindName("AiPathBox")).Text = reviewedRules;
                ((RadioButton)window.FindName("DeepCard")).IsChecked = true;
                ((TextBox)window.FindName("TargetsBox")).Text = pdf + Environment.NewLine + source;
                scan.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.True(((ScanRing)window.FindName("ScanRadar")).IsActive);
                window.UpdateLayout();
                Assert.Equal(SystemParameters.ClientAreaAnimation, ((ScanRing)window.FindName("ScanRadar")).IsAnimating);
                Assert.Equal(SystemParameters.ClientAreaAnimation, ((ScanRing)window.FindName("ScanRadar")).IsWaveAnimating);
                // A known file count changes the progress bar to determinate;
                // the scan remains active until its engine operation completes.
                var ring = (ScanRing)window.FindName("ScanRadar");
                ((ProgressBar)window.FindName("ScanProgressBar")).IsIndeterminate = false;
                Assert.True(ring.IsActive);
                Assert.Equal(SystemParameters.ClientAreaAnimation, ring.IsAnimating);
                ((Button)window.FindName("NavSettingsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                window.UpdateLayout();
                Assert.False(ring.IsAnimating);
                Assert.False(ring.IsWaveAnimating);
                ((Button)window.FindName("NavScanButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                window.UpdateLayout();
                Assert.True(ring.IsActive);
                Assert.Equal(SystemParameters.ClientAreaAnimation, ring.IsAnimating);
                Capture(window, Path.Combine(screenshots, "scanner-active-ru.png"));
                Assert.False(((UniformGrid)window.FindName("ModeCards")).IsVisible);
                Assert.False(((Expander)window.FindName("ScanSetupExpander")).IsVisible);
                Assert.True(((Border)window.FindName("ActiveModeBadge")).IsVisible);
                Assert.False(((Button)window.FindName("NewScanButton")).IsEnabled);
                PumpUntil(() => scan.IsEnabled);
                Assert.False(ring.IsActive);
                Assert.False(ring.IsAnimating);
                Assert.False(ring.IsWaveAnimating);
                VerifyMillionFileCounters(window, language, screenshots);
                var findings = (DataGrid)window.FindName("ThreatGrid");
                var resultRow = Assert.IsType<ThreatRow>(Assert.Single(findings.Items.Cast<object>()));
                Assert.Contains(resultRow.Result.Findings, f => f.RuleId == "yara.inert_review_marker");
                findings.SelectedItem = resultRow; findings.ScrollIntoView(resultRow); window.UpdateLayout();
                showAll.IsChecked = true;
                Assert.Same(resultRow, findings.SelectedItem);
                VerifyResultFiltersAndActions(window, findings, resultRow, benignRow.Result.Path);
                VerifyFileInspector(window, findings, language, screenshots, source, dialogs);
                Trace("File inspector and results dragging verified");
                showAll.IsChecked = false;
                Assert.Same(resultRow, findings.SelectedItem);
                findings.ScrollIntoView(resultRow, findings.Columns.Last()); window.UpdateLayout();
                PumpUntil(() => Descendants<Button>(findings).Any(b => b.Name == "QuarantineResultButton"));
                var quarantineButton = Descendants<Button>(findings).Single(b => b.Name == "QuarantineResultButton");
                Assert.True(quarantineButton.IsEnabled);
                findings.ScrollIntoView(resultRow, findings.Columns[0]); window.UpdateLayout();
                Descendants<CheckBox>(findings).Single(box => ReferenceEquals(box.DataContext, resultRow)).IsChecked = true;
                var applyActions = (Button)window.FindName("ApplyActionsButton");
                Assert.True(applyActions.IsEnabled);
                applyActions.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.False(scan.IsEnabled);
                Assert.False(((Button)window.FindName("ExportButton")).IsEnabled);
                Assert.False(findings.IsEnabled);
                Assert.False(((Button)window.FindName("RefreshVaultButton")).IsEnabled);
                PumpUntil(() => resultRow.State == UiText.Current["QuarantinedState"]);
                Assert.True(scan.IsEnabled);
                Assert.True(findings.IsEnabled);
                Assert.Equal(2, dialogs.Confirmations);
                Assert.False(File.Exists(pdf));
                ((Button)window.FindName("ExportButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                PumpUntil(() => ((Button)window.FindName("ExportButton")).IsEnabled);
                var exported = File.ReadAllText(dialogs.ReportPath);
                Assert.Contains("lang=\"ru\"", exported); Assert.Contains("report-controls", exported);
                Assert.Contains("yara.inert_review_marker", exported); Assert.Contains("pdf.objects", exported);
                foreach (var locale in new[] { 1, 0 })
                {
                    language.SelectedIndex = locale;
                    var export = (Button)window.FindName("ExportButton");
                    export.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    PumpUntil(() => export.IsEnabled);
                    var notice = (TextBlock)window.FindName("NoticeText");
                    Assert.Equal(UiText.Current["ExportNewName"], notice.Text);
                    Assert.Equal(notice.Text, notice.ToolTip);
                    Assert.Equal(exported, File.ReadAllText(dialogs.ReportPath));
                }
                // Check the other native panels and the documented minimum size.
                var tabs = (TabControl)window.FindName("MainTabs");
                ((Button)window.FindName("NavVaultButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(1, tabs.SelectedIndex);
                var vaultGrid = (DataGrid)window.FindName("VaultGrid");
                Assert.False(scan.IsEnabled);
                Assert.False(((Button)window.FindName("ExportButton")).IsEnabled);
                Assert.False(((Button)window.FindName("RefreshVaultButton")).IsEnabled);
                Assert.False(vaultGrid.IsEnabled);
                PumpUntil(() => vaultGrid.ItemsSource is not null);
                Assert.True(scan.IsEnabled);
                Assert.True(((Button)window.FindName("ExportButton")).IsEnabled);
                Assert.False(((Button)window.FindName("RestoreVaultButton")).IsEnabled);
                Assert.False(((Button)window.FindName("DeleteVaultButton")).IsEnabled);
                window.UpdateLayout();
                Assert.True(vaultGrid.IsVisible);
                var entry = Assert.IsType<VaultEntry>(Assert.Single(vaultGrid.Items.Cast<object>()));
                Assert.Equal(pdf, entry.OriginalPath); Assert.Equal(resultRow.Score, entry.ReviewedScore);
                Assert.NotNull(entry.QuarantinedAtUnixMs);
                Assert.Contains(vaultGrid.Columns, column => Equals(column.Header, "Дата и время"));
                Assert.Contains(vaultGrid.Columns, column => Equals(column.Header, "SHA-256"));
                Assert.True(vaultGrid.CanUserReorderColumns);
                Assert.True(vaultGrid.CanUserResizeColumns);
                Assert.Equal(UiText.Current["ReorderColumnsHint"], AutomationProperties.GetHelpText(vaultGrid));
                VerifyVaultPresentation(window, vaultGrid, entry, language, screenshots);
                var pathColumn = vaultGrid.Columns[1];
                pathColumn.DisplayIndex = vaultGrid.Columns.Count - 1;
                window.UpdateLayout();
                DragColumn(window, vaultGrid);
                VerifyColumnResize(window, vaultGrid, vaultGrid.Columns[2]);
                language.SelectedIndex = 1;
                DragColumn(window, vaultGrid);
                VerifyColumnResize(window, vaultGrid, vaultGrid.Columns[2]);
                language.SelectedIndex = 0;
                Assert.Same(pathColumn, vaultGrid.Columns.Single(column => column.DisplayIndex == vaultGrid.Columns.Count - 1));
                Assert.Equal(Enumerable.Range(0, vaultGrid.Columns.Count), vaultGrid.Columns.Select(column => column.DisplayIndex).Order());
                Assert.All(vaultGrid.Columns, column => Assert.True(double.IsFinite(column.ActualWidth) && column.ActualWidth > 0));
                Assert.Equal(UiText.Current["ReorderColumnsHint"], vaultGrid.ToolTip);
                var container = Path.Combine(applicationDirectory, "Quarantine", entry.File);
                var encoded = File.ReadAllBytes(container);
                vaultGrid.ScrollIntoView(entry, pathColumn);
                window.UpdateLayout();
                ClickRow(window, vaultGrid, entry);
                Trace("Vault row clicked");
                Assert.Same(entry, vaultGrid.SelectedItem);
                Assert.False(scan.IsEnabled);
                Assert.False(((Button)window.FindName("ExportButton")).IsEnabled);
                Assert.False(((Button)window.FindName("RestoreVaultButton")).IsEnabled);
                Assert.False(((Button)window.FindName("DeleteVaultButton")).IsEnabled);
                Assert.True(vaultGrid.IsEnabled); // Another selection may cancel inspection.
                var inspector = (VaultInspector)window.FindName("InspectorDrawer");
                PumpUntil(() => !inspector.IsLoading);
                Assert.True(scan.IsEnabled);
                Assert.True(((Button)window.FindName("ExportButton")).IsEnabled);
                Assert.True(((Button)window.FindName("RestoreVaultButton")).IsEnabled);
                Assert.True(((Button)window.FindName("DeleteVaultButton")).IsEnabled);
                window.UpdateLayout();
                Assert.True(inspector.IsVisible);
                Assert.False(vaultGrid.IsVisible);
                Assert.False(((StackPanel)window.FindName("VaultActions")).IsVisible);
                Assert.True(((Button)inspector.FindName("CloseInspectorButton")).IsKeyboardFocused,
                    $"Expected focus on the vault back button, found {Keyboard.FocusedElement}.");
                Assert.Equal(UiText.Current["InspectionVerified"], ((TextBlock)inspector.FindName("InspectionState")).Text);
                Assert.Contains("yara.inert_review_marker", ((TextBox)inspector.FindName("YaraEvidenceText")).Text);
                Assert.Contains("pdf.objects", ((TextBox)inspector.FindName("ParserEvidenceText")).Text);
                Assert.Contains("https://example.test/review", ((TextBox)inspector.FindName("IocEvidenceText")).Text);
                Assert.Contains("%PDF-1.7", ((TextBox)inspector.FindName("HexPreviewText")).Text);
                var evidenceScroll = (ScrollViewer)inspector.FindName("EvidenceScroll");
                var hexNavigation = (Button)inspector.FindName("NavigateHexButton");
                Assert.True(hexNavigation.IsEnabled);
                hexNavigation.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                window.UpdateLayout();
                Assert.Equal(240, ((TextBox)inspector.FindName("HexPreviewText")).MaxHeight);
                Assert.Equal(0, ((TextBox)inspector.FindName("YaraEvidenceText")).MaxHeight);
                AssertInside((FrameworkElement)inspector.FindName("HexSection"), evidenceScroll);
                ((Button)inspector.FindName("NavigateYaraButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                window.UpdateLayout();
                Assert.Equal(240, ((TextBox)inspector.FindName("YaraEvidenceText")).MaxHeight);
                Assert.Equal(0, ((TextBox)inspector.FindName("HexPreviewText")).MaxHeight);
                AssertInside((FrameworkElement)inspector.FindName("YaraSection"), evidenceScroll);
                Assert.False(File.Exists(pdf)); Assert.Equal(encoded, File.ReadAllBytes(container));
                var search = (TextBox)inspector.FindName("InspectorSearchBox");
                Assert.True(search.IsEnabled);
                search.Text = "EXAMPLE.TEST";
                PumpUntil(() => !inspector.IsFiltering);
                Assert.Contains("https://example.test/review", ((TextBox)inspector.FindName("IocEvidenceText")).Text);
                Assert.Equal(UiText.Current["NoEvidenceMatches"], ((TextBox)inspector.FindName("YaraEvidenceText")).Text);
                language.SelectedIndex = 1;
                PumpUntil(() => UiText.Current.Language == "en" && !inspector.IsFiltering);
                Assert.Equal("SHA-256 verified · file remains contained", ((TextBlock)inspector.FindName("InspectionState")).Text);
                Assert.Equal("Drag a column header to change its order.", AutomationProperties.GetHelpText(vaultGrid));
                Assert.Equal("No matches. Try a different search.", ((TextBox)inspector.FindName("YaraEvidenceText")).Text);
                Assert.Equal("EXAMPLE.TEST", search.Text);
                search.Clear();
                PumpUntil(() => !inspector.IsFiltering);
                Assert.Contains("yara.inert_review_marker", ((TextBox)inspector.FindName("YaraEvidenceText")).Text);
                language.SelectedIndex = 0;
                PumpUntil(() => UiText.Current.Language == "ru" && !inspector.IsFiltering);
                Assert.Equal(UiText.Current["ReorderColumnsHint"], AutomationProperties.GetHelpText(vaultGrid));
                // Verify the real drawer has usable layout at the minimum size.
                window.Width = 1080; window.Height = 760; window.UpdateLayout();
                Assert.True(inspector.ActualWidth >= 500);
                var vaultPanel = (FrameworkElement)window.FindName("VaultPanel");
                Assert.True(inspector.ActualWidth <= vaultPanel.ActualWidth);
                Assert.True(inspector.ActualHeight > 0 && inspector.ActualHeight <= vaultPanel.ActualHeight);
                VerifyVaultInspectorPresentation(window, inspector, language, screenshots);
                Assert.Same(pathColumn, vaultGrid.Columns.Single(column => column.DisplayIndex == vaultGrid.Columns.Count - 1));
                Assert.Equal(entry, vaultGrid.SelectedItem);
                bitmap = new RenderTargetBitmap((int)content.ActualWidth, (int)content.ActualHeight, 96, 96, PixelFormats.Pbgra32);
                bitmap.Render(content); encoder = new PngBitmapEncoder(); encoder.Frames.Add(BitmapFrame.Create(bitmap));
                using (var output = File.Create(Path.Combine(screenshots, "vault-inspector.png"))) encoder.Save(output);
                ((Button)inspector.FindName("CloseInspectorButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(Visibility.Collapsed, inspector.Visibility);
                Assert.True(vaultGrid.IsVisible && vaultGrid.IsKeyboardFocusWithin);
                ((Button)window.FindName("InspectVaultButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                PumpUntil(() => !inspector.IsLoading);
                Assert.True(inspector.IsVisible);
                ((Button)inspector.FindName("CloseInspectorButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                var previousVaultItems = vaultGrid.ItemsSource;
                ((Button)window.FindName("RestoreVaultButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.False(scan.IsEnabled);
                Assert.False(((Button)window.FindName("ExportButton")).IsEnabled);
                Assert.False(vaultGrid.IsEnabled);
                PumpUntil(() => !ReferenceEquals(previousVaultItems, vaultGrid.ItemsSource));
                Assert.True(File.Exists(pdf)); Assert.True(File.Exists(container));
                entry = Assert.IsType<VaultEntry>(Assert.Single(vaultGrid.Items.Cast<object>()));
                vaultGrid.SelectedItem = entry;
                PumpUntil(() => !inspector.IsLoading);
                ((Button)inspector.FindName("CloseInspectorButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                previousVaultItems = vaultGrid.ItemsSource;
                ((Button)window.FindName("DeleteVaultButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.False(scan.IsEnabled);
                Assert.False(((Button)window.FindName("ExportButton")).IsEnabled);
                Assert.False(vaultGrid.IsEnabled);
                PumpUntil(() => !ReferenceEquals(previousVaultItems, vaultGrid.ItemsSource));
                Assert.Empty(vaultGrid.Items.Cast<object>());
                Assert.True(scan.IsEnabled);
                Assert.True(((Button)window.FindName("ExportButton")).IsEnabled);
                Assert.False(((Button)window.FindName("RestoreVaultButton")).IsEnabled);
                Assert.False(((Button)window.FindName("DeleteVaultButton")).IsEnabled);
                Assert.False(File.Exists(container)); Assert.True(File.Exists(pdf));
                Assert.Equal(4, dialogs.Confirmations);
                VerifyEmptyAndDamagedVault(window, vaultGrid, language, screenshots, container, encoded);
                VerifySystemRepairControls(window, dialogs, fixture, screenshots);
                Trace("Starting bounded vault evidence search checks");
                VerifyInspectorSearch();
                Trace("Vault evidence search checks complete");
                ((Button)window.FindName("NavSettingsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(2, tabs.SelectedIndex);
                window.UpdateLayout();
                Assert.True(((TextBox)window.FindName("ThreadsBox")).IsVisible);
                ((Button)window.FindName("NavHelpButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(3, tabs.SelectedIndex);
                window.UpdateLayout();
                Assert.Equal(UiText.Current["ModesHelpTitle"], ((TextBlock)window.FindName("ModesHelpTitleText")).Text);
                foreach (var locale in new[] { 1, 0 })
                {
                    language.SelectedIndex = locale;
                    Capture(window, Path.Combine(screenshots, $"help-{UiText.Current.Language}.png"));
                }
                VerifyPresentationArtifacts(screenshots, runStarted);
                ((Button)window.FindName("NavScanButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(0, tabs.SelectedIndex);
                window.Width = 1080; window.Height = 760; window.UpdateLayout();
                Assert.True(scan.IsVisible); Assert.True(scan.ActualWidth > 80);
                Assert.True(((DataGrid)window.FindName("ThreatGrid")).ActualHeight > 40, $"Threat grid height: {((DataGrid)window.FindName("ThreatGrid")).ActualHeight}; content: {content.ActualHeight}; window: {window.ActualHeight}");
                // Closing during an audit cancels its worker before disposing the window.
                window.DiagnosticsReader = async token => { await Task.Delay(Timeout.Infinite, token); throw new InvalidOperationException(); };
                ((Button)window.FindName("AuditSystemButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.True(window.IsAuditing);
                window.Close();
                PumpUntil(() => !window.IsAuditing && !window.IsVisible);
                application.Shutdown();
                Trace("Window and application closed cleanly");
                fixture.Dispose();
                activeFixture = null;
            }
            catch (Exception error)
            {
                failure = error;
                Trace("Failure: " + error);
                // A failed assertion during a scan must not leave cleanup
                // blocked on the interactive close-confirmation dialog.
                try
                {
                    if (activeWindow?.FindName("CancelButton") is Button { IsEnabled: true } cancel)
                    {
                        cancel.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        PumpUntil(() => ((Button)activeWindow.FindName("ScanButton")).IsEnabled);
                    }
                }
                catch (Exception cleanupError) { Trace("Cancellation cleanup: " + cleanupError.Message); }
                try { activeWindow?.Close(); } catch (InvalidOperationException) { }
                try { activeApplication?.Shutdown(); } catch (InvalidOperationException) { }
                try { activeFixture?.Dispose(); } catch (IOException cleanupError) { Trace("Fixture cleanup: " + cleanupError.Message); }
            }
            finally
            {
                try
                {
                    var dispatcher = Dispatcher.CurrentDispatcher;
                    if (!dispatcher.HasShutdownFinished)
                    {
                        // Application.Shutdown queues cleanup. This test creates
                        // its own dispatcher, so Application does not own Run's
                        // lifetime. Drain that cleanup, then detach native hooks
                        // synchronously before allowing the STA to disappear.
                        var frame = new DispatcherFrame();
                        dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() => frame.Continue = false));
                        Dispatcher.PushFrame(frame);
                        if (!dispatcher.HasShutdownFinished) dispatcher.InvokeShutdown();
                    }
                    Assert.True(dispatcher.HasShutdownFinished);
                    Trace("Window, application and dispatcher closed cleanly");
                }
                catch (Exception cleanupError)
                {
                    // Report a cleanup failure through xUnit on the caller's
                    // thread instead of terminating the whole test process.
                    failure ??= cleanupError;
                    Trace("Dispatcher cleanup failure: " + cleanupError);
                }
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(180)), "WPF smoke test timed out. " + File.ReadAllText(ClickThroughLog));
        Assert.Null(failure);
    }

    private static void VerifyTargetEntry(MainWindow window, ComboBox language, string source)
    {
        using var input = new WindowMouse(window);
        var targets = (TextBox)window.FindName("TargetsBox");
        var picker = (Button)window.FindName("AddTargetsButton");
        var tabs = (TabControl)window.FindName("MainTabs");
        var data = new DataObject(DataFormats.FileDrop, new[] { source, source.ToUpperInvariant() });
        foreach (var languageIndex in new[] { 1, 0 })
        {
            language.SelectedIndex = languageIndex;
            foreach (var cardName in new[] { "CustomCard", "DeepCard" })
            {
                ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                var card = (RadioButton)window.FindName(cardName);
                card.IsChecked = true;
                window.UpdateLayout();
                Assert.True(targets.IsEnabled);
                Assert.True(picker.IsEnabled);
                Assert.True(card.AllowDrop);
                targets.Clear();
                var ready = RaiseTargetDrag(card, data, DragDropEffects.Copy, DragDrop.DragOverEvent);
                Assert.True(ready.Handled);
                Assert.Equal(DragDropEffects.Copy, ready.Effects);
                var unsupported = RaiseTargetDrag(card, data, DragDropEffects.Move, DragDrop.DropEvent);
                Assert.Equal(DragDropEffects.None, unsupported.Effects);
                Assert.Empty(targets.Text);
                Assert.Equal(5, tabs.SelectedIndex);
                var textDrop = RaiseTargetDrag(card, new DataObject(DataFormats.Text, source), DragDropEffects.Copy, DragDrop.DropEvent);
                Assert.Equal(DragDropEffects.None, textDrop.Effects);
                var emptyDrop = RaiseTargetDrag(card, new DataObject(DataFormats.FileDrop, Array.Empty<string>()), DragDropEffects.Copy, DragDrop.DropEvent);
                Assert.Equal(DragDropEffects.None, emptyDrop.Effects);
                var accepted = RaiseTargetDrag(card, data, DragDropEffects.Copy, DragDrop.DropEvent);
                window.UpdateLayout();
                Assert.Equal(DragDropEffects.Copy, accepted.Effects);
                Assert.Equal(0, tabs.SelectedIndex);
                Assert.True(card.IsChecked);
                Assert.Equal(source, targets.Text);
                PumpUntil(() => targets.IsKeyboardFocusWithin);
                Assert.True(picker.IsEnabled && picker.IsVisible);
                Assert.True(((Button)window.FindName("ScanButton")).IsEnabled);
                Assert.Equal("ordinary synthetic text", File.ReadAllText(source));
                targets.Clear();
                ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                ((Button)window.FindName("ScanButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(0, tabs.SelectedIndex);
                Assert.Equal(UiText.Current["TargetRequired"], ((TextBlock)window.FindName("NoticeText")).Text);
                PumpUntil(() => targets.IsKeyboardFocusWithin);
                Assert.True(((Button)window.FindName("ScanButton")).IsEnabled);
            }
        }
        ((RadioButton)window.FindName("QuickCard")).IsChecked = true;
        Assert.False(picker.IsEnabled);
        Trace("First-use target picker, inert Home drops, deduplication, busy guards and missing-target focus verified in RU/EN");
    }

    private static DragEventArgs RaiseTargetDrag(FrameworkElement target, IDataObject data, DragDropEffects allowed, RoutedEvent routedEvent)
    {
        // WPF exposes these routed events but keeps their event-args constructor
        // internal. Route real data through the production handlers on the STA.
        var constructor = typeof(DragEventArgs).GetConstructors(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic).Single();
        var args = (DragEventArgs)constructor.Invoke([data, DragDropKeyStates.None, allowed, target, new Point()]);
        args.RoutedEvent = routedEvent;
        target.RaiseEvent(args);
        return args;
    }

    private static void VerifyDiagnostics(MainWindow window, ComboBox language, string screenshots, TestDialogs dialogs)
    {
        var navigation = (Button)window.FindName("NavDiagnosticsButton");
        navigation.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert.Equal(4, ((TabControl)window.FindName("MainTabs")).SelectedIndex);
        var audit = (Button)window.FindName("AuditSystemButton");
        var cancel = (Button)window.FindName("CancelAuditButton");
        var progress = (ProgressBar)window.FindName("DiagnosticsProgress");
        foreach (var prefix in new[] { "Hosts", "Tools", "Environment" })
        {
            Assert.Equal(UiText.Current["DiagnosticsNotChecked"], ((TextBlock)window.FindName(prefix + "TileStatus")).Text);
            Assert.Same(window.FindResource("Warning"), ((System.Windows.Shapes.Ellipse)window.FindName(prefix + "TileDot")).Fill);
        }
        audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert.True(window.IsAuditing && progress.IsIndeterminate && cancel.IsEnabled);
        Assert.False(audit.IsEnabled);
        Assert.False(((Button)window.FindName("ScanButton")).IsEnabled);
        Assert.False(((Button)window.FindName("RefreshVaultButton")).IsEnabled);
        PumpUntil(() => !window.IsAuditing);
        Assert.True(audit.IsEnabled && !cancel.IsEnabled && !progress.IsIndeterminate);
        Assert.True(((Button)window.FindName("ScanButton")).IsEnabled);
        var powerShell = (TextBox)window.FindName("PowerShellEvidence");
        var powerShellState = ((TextBlock)window.FindName("PowerShellStatus")).Text == UiText.Current["PowerShellAvailable"]
            ? "PowerShellAvailable" : "DiagnosticsUnavailable";
        Assert.Equal(UiText.Current[powerShellState], ((TextBlock)window.FindName("PowerShellStatus")).Text);
        if (powerShellState == "PowerShellAvailable")
        {
            Assert.Contains("PowerShell ", powerShell.Text);
            Assert.Contains("Режим языка — ", powerShell.Text);
            Assert.Contains("Групповая политика компьютера — ", powerShell.Text);
        }
        else Assert.Same(window.FindResource("Warning"), ((System.Windows.Shapes.Ellipse)window.FindName("EnvironmentTileDot")).Fill);
        Assert.Contains("DisableTaskMgr", ((TextBox)window.FindName("TaskManagerEvidence")).Text);
        var originalEvidence = powerShell.Text;
        var width = window.Width; var height = window.Height;
        var originalLanguage = language.SelectedIndex;
        var scroll = (ScrollViewer)window.FindName("DiagnosticsScroll");
        var overview = (ScrollViewer)window.FindName("SystemOverview");
        var back = (Button)window.FindName("BackToSystemButton");
        foreach (var locale in new[] { 0, 1 })
        {
            language.SelectedIndex = locale;
            Assert.Equal(UiText.Current["SystemView"], navigation.Content);
            Assert.Equal(UiText.Current[powerShellState], ((TextBlock)window.FindName("PowerShellStatus")).Text);
            if (locale == 0 || powerShellState != "PowerShellAvailable") Assert.Equal(originalEvidence, powerShell.Text);
            else
            {
                Assert.Contains("LanguageMode = ", powerShell.Text);
                Assert.Contains("MachinePolicy = ", powerShell.Text);
                Assert.Equal(originalEvidence.Split('\n')[0], powerShell.Text.Split('\n')[0]);
            }
            foreach (var size in new[] { new Size(1080, 760), new Size(1240, 880) })
            {
                window.Width = size.Width; window.Height = size.Height; window.UpdateLayout();
                AssertInside(audit, (FrameworkElement)window.Content);
                Assert.True(overview.IsVisible);
                Assert.Empty(Descendants<TextBox>(overview));
                Assert.Equal(4, Descendants<Button>(overview).Count());
                Assert.Null(window.FindName("RecoveryTile"));
                AssertReadableLabels(overview);
                VerifySystemTileAlignment(window);
                overview.ScrollToTop();
                window.UpdateLayout();
                Capture(window, Path.Combine(screenshots, $"diagnostics-{UiText.Current.Language}-{size.Width}-top.png"));
                foreach (var tileName in new[] { "HostsTile", "ToolsTile", "EnvironmentTile", "NetworkTile" })
                {
                    var tile = (Button)window.FindName(tileName);
                    var peer = UIElementAutomationPeer.CreatePeerForElement(tile)!;
                    var status = (TextBlock)window.FindName(tileName + "Status");
                    Assert.Equal(status.Text, peer.GetItemStatus());
                    Assert.False(string.IsNullOrWhiteSpace(peer.GetHelpText()));
                    tile.BringIntoView();
                    PumpUntil(() => true);
                    window.UpdateLayout();
                    AssertInside(tile, overview);
                    ClickElement(window, tile); window.UpdateLayout();
                    Assert.False(overview.IsVisible);
                    Assert.True(back.IsVisible);
                    Assert.Equal(peer.GetName(), AutomationProperties.GetName((DockPanel)window.FindName("SystemDetailPanel")));
                    VerifyBackNavigation(window, back);
                    Assert.True(scroll.ViewportWidth > 700 && scroll.ViewportHeight > 150);
                    AssertReadableLabels(scroll);
                    Assert.False(((TextBox)window.FindName("HostsEvidence")).IsVisible);
                    Assert.False(((TextBox)window.FindName("TaskManagerEvidence")).IsVisible);
                    Assert.False(((Expander)window.FindName("TaskManagerRegistryExpander")).IsExpanded);
                    Assert.False(((TextBox)window.FindName("RegistryEditorEvidence")).IsVisible);
                    Assert.False(((Expander)window.FindName("RegistryEditorRegistryExpander")).IsExpanded);
                    Assert.False(((TextBox)window.FindName("CommandPromptEvidence")).IsVisible);
                    Assert.False(((Expander)window.FindName("CommandPromptRegistryExpander")).IsExpanded);
                    Assert.Equal(tileName == "EnvironmentTile" && originalEvidence.Length != 0, powerShell.IsVisible);
                    if (powerShell.IsVisible) Assert.Equal(VerticalAlignment.Top, powerShell.VerticalContentAlignment);
                    Assert.Equal(tileName == "NetworkTile", ((DataGrid)window.FindName("NetworkGrid")).IsVisible);
                    Assert.All(Descendants<TextBox>(scroll).Where(box => box.IsVisible && box.Name != "NetworkSearchBox"), box =>
                    {
                        Assert.True(box.IsReadOnly && !box.IsUndoEnabled);
                        Assert.False(string.IsNullOrWhiteSpace(AutomationProperties.GetName(box)));
                    });
                    var icon = Assert.Single(Descendants<System.Windows.Shapes.Path>(tile).Where(path => path.Name.EndsWith("TileIcon", StringComparison.Ordinal)));
                    Assert.Equal(24, icon.Width);
                    Assert.Equal(24, icon.Height);
                    Assert.InRange(icon.ActualWidth, 18, 24);
                    Assert.InRange(icon.ActualHeight, 18, 24);
                    Assert.Null(icon.Effect);
                    Assert.Equal(Stretch.None, icon.Stretch);
                    VerifySystemDetailIcons(window, tileName, icon);
                    Assert.True(((DataGrid)window.FindName("NetworkGrid")).IsReadOnly);
                    scroll.ScrollToTop();
                    PumpUntil(() => true); window.UpdateLayout();
                    Capture(window, Path.Combine(screenshots, $"diagnostics-{UiText.Current.Language}-{size.Width}-{tileName}.png"));
                    if (locale == 0 && size.Width == 1240 && tileName is "HostsTile" or "ToolsTile" or "NetworkTile")
                        Capture(window, Path.Combine(screenshots, $"diagnostics-{tileName.Replace("Tile", "").ToLowerInvariant()}-detail-ru.png"));
                    if (tileName == "HostsTile" && ((Expander)window.FindName("HostsDisclosure")) is { IsVisible: true } disclosure)
                    {
                        var toggle = (ToggleButton)disclosure.Template.FindName("SetupToggle", disclosure);
                        var evidence = (TextBox)window.FindName("HostsEvidence");
                        Assert.Equal(UiText.Current["HostsEvidence"], AutomationProperties.GetName(toggle));
                        using var keyboard = new WindowMouse(window);
                        Assert.True(toggle.Focus());
                        keyboard.PressKey(Key.Space);
                        PumpUntil(() => disclosure.IsExpanded && evidence.IsVisible);
                        Assert.True(evidence.IsVisible && evidence.IsReadOnly && !evidence.IsUndoEnabled);
                        Assert.NotEmpty(evidence.Text);
                        keyboard.PressKey(Key.Space);
                        PumpUntil(() => !disclosure.IsExpanded && !evidence.IsVisible);
                    }
                    if (tileName == "ToolsTile")
                    {
                        using var keyboard = new WindowMouse(window);
                        foreach (var prefix in new[] { "TaskManager", "RegistryEditor", "CommandPrompt" })
                        {
                            var registry = (Expander)window.FindName(prefix + "RegistryExpander");
                            var toggle = (ToggleButton)registry.Template.FindName("SetupToggle", registry);
                            var evidence = (TextBox)window.FindName(prefix + "Evidence");
                            Assert.Equal(UiText.Current["RegistryEvidence"], AutomationProperties.GetName(toggle));
                            Assert.Equal(UiText.Current[prefix + "Title"], AutomationProperties.GetHelpText(toggle));
                            Assert.True(toggle.Focus());
                            keyboard.PressKey(Key.Space);
                            PumpUntil(() => registry.IsExpanded && evidence.IsVisible);
                            evidence.BringIntoView(); PumpUntil(() => true); window.UpdateLayout();
                            AssertInside(evidence, scroll);
                            Assert.True(evidence.IsReadOnly && !evidence.IsUndoEnabled);
                            if (prefix == "TaskManager") Capture(window, Path.Combine(screenshots,
                                $"diagnostics-tools-registry-{UiText.Current.Language}-{size.Width}.png"));
                            keyboard.PressKey(Key.Space);
                            PumpUntil(() => !registry.IsExpanded && !evidence.IsVisible);
                        }
                        scroll.ScrollToTop(); window.UpdateLayout();
                    }
                    ClickElement(window, back); window.UpdateLayout();
                    Assert.True(overview.IsVisible);
                    Assert.True(tile.IsKeyboardFocused);
                    // Deliver real HWND keyboard input through WPF's input
                    // provider; raising a Click event cannot verify activation.
                    using (var input = new WindowMouse(window))
                    foreach (var key in new[] { Key.Enter, Key.Space })
                    {
                        Assert.True(tile.Focus());
                        input.PressKey(key);
                        Assert.False(overview.IsVisible, $"Keyboard activation failed for {tileName} via {key}, focus {Keyboard.FocusedElement}.");
                        Assert.True(back.IsKeyboardFocused);
                        input.PressKey(key == Key.Enter ? Key.Escape : Key.Left, alt: key == Key.Space);
                        window.UpdateLayout();
                        Assert.True(overview.IsVisible, $"Back navigation failed for {tileName}: {key}");
                        Assert.False(scroll.IsVisible);
                        Assert.True(tile.IsKeyboardFocused);
                    }
                }
            }
        }
        var liveReader = window.DiagnosticsReader;
        var calls = 0;
        window.DiagnosticsReader = async token => { calls++; await Task.Delay(Timeout.Infinite, token); throw new InvalidOperationException(); };
        ClickElement(window, (Button)window.FindName("NetworkTile"));
        var refreshNetwork = (Button)window.FindName("RefreshNetworkButton");
        refreshNetwork.BringIntoView(); window.UpdateLayout();
        AssertInside(refreshNetwork, scroll);
        ClickElement(window, refreshNetwork);
        Assert.False(refreshNetwork.IsEnabled);
        audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert.Equal(1, calls);
        language.SelectedIndex = 1 - language.SelectedIndex;
        Assert.Equal(UiText.Current["DiagnosticsRunning"], ((TextBlock)window.FindName("DiagnosticsStatus")).Text);
        cancel.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        PumpUntil(() => !window.IsAuditing);
        Assert.True(refreshNetwork.IsEnabled);
        Assert.Equal(UiText.Current["DiagnosticsCancelled"], ((TextBlock)window.FindName("DiagnosticsStatus")).Text);
        Assert.Equal(originalEvidence, powerShell.Text);
        ClickElement(window, back);
        // Exercise a reader that completes after cancellation without throwing.
        // It must neither publish stale evidence nor retain the running status.
        var lateResult = new TaskCompletionSource<DiagnosticSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
        window.DiagnosticsReader = _ => lateResult.Task;
        audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        cancel.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        lateResult.SetResult(new(DateTimeOffset.Now, Enumerable.Repeat(
            new DiagnosticResult("DiagnosticsUnavailable", "DiagnosticsUnavailableDetail", "obsolete snapshot", true), 5).ToArray()));
        PumpUntil(() => !window.IsAuditing);
        Assert.Equal(UiText.Current["DiagnosticsCancelled"], ((TextBlock)window.FindName("DiagnosticsStatus")).Text);
        Assert.Equal(originalEvidence, powerShell.Text);
        Assert.True(audit.IsEnabled && !cancel.IsEnabled && !progress.IsIndeterminate);
        var network = (DataGrid)window.FindName("NetworkGrid");
        var networkDetails = (TextBlock)window.FindName("NetworkDetails");
        foreach (var result in new[] {
            SystemDiagnostics.FormatNetwork([], [], CancellationToken.None),
            SystemDiagnostics.FormatConnections([
                new(false, new(IPAddress.Loopback, 1234), new(IPAddress.Loopback, 443), System.Net.NetworkInformation.TcpState.Established, 42),
                new(true, new(IPAddress.Parse("fe80::1234%12"), 5353), null, null, 0),
                new(false, new(IPAddress.Any, 8080), new(IPAddress.Any, 0), System.Net.NetworkInformation.TcpState.Listen, 42)
            ], new Dictionary<uint, string> { [42] = "inert-test", [0] = "" }, CancellationToken.None),
            SystemDiagnostics.FormatNetwork(Enumerable.Repeat("TCP  bounded snapshot", 257), [], CancellationToken.None),
            new DiagnosticResult("DiagnosticsUnavailable", "NetworkUnavailable", "") })
        {
            window.DiagnosticsReader = _ => Task.FromResult(new DiagnosticSnapshot(DateTimeOffset.Now,
                Enumerable.Repeat(new DiagnosticResult("PolicyNotRestricted", "PolicyNotRestrictedDetail", ""), 5).ToArray()) { Network = result });
            audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => !window.IsAuditing);
            Assert.Equal(result.Connections, network.Items.Cast<NetworkConnectionRow>());
            var logButton = (Button)window.FindName("ExportNetworkLogButton");
            Assert.True(logButton.IsEnabled);
            dialogs.NetworkLogPath = null;
            logButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert.True(logButton.IsEnabled);
            dialogs.NetworkLogPath = Path.Combine(screenshots, "network-export.json");
            ((TextBox)window.FindName("NetworkSearchBox")).Text = "no-such-export-owner";
            logButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => logButton.IsEnabled);
            Assert.Equal(UiText.Current["NetworkLogSaved"], ((TextBlock)window.FindName("NoticeText")).Text);
            using (var log = JsonDocument.Parse(File.ReadAllText(dialogs.NetworkLogPath)))
                Assert.Equal(result.Connections.Count, log.RootElement.GetProperty("connections").GetArrayLength());
            dialogs.NetworkLogPath = screenshots; // A directory cannot become a log file.
            logButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => logButton.IsEnabled);
            Assert.Equal(UiText.Current["NetworkLogFailed"], ((TextBlock)window.FindName("NoticeText")).Text);
            ((TextBox)window.FindName("NetworkSearchBox")).Clear();
            Assert.Equal(0, network.Columns[4].DisplayIndex);
            var search = (TextBox)window.FindName("NetworkSearchBox");
            search.Text = "no-such-process-connection";
            Assert.Empty(network.Items.Cast<object>());
            search.Clear();
            Assert.Equal(result.Connections, network.Items.Cast<NetworkConnectionRow>());
            ClickElement(window, (Button)window.FindName("NetworkTile"));
            var selectedConnection = result.Connections.FirstOrDefault();
            network.SelectedItem = selectedConnection;
            var resets = 0;
            NotifyCollectionChangedEventHandler changed = (_, _) => resets++;
            ((INotifyCollectionChanged)network.Items).CollectionChanged += changed;
            try
            {
                foreach (var locale in new[] { 0, 1 })
                {
                    language.SelectedIndex = locale;
                    PumpUntil(() => true); window.UpdateLayout();
                    Assert.Equal(0, resets);
                    if (selectedConnection is not null)
                    {
                        Assert.Same(selectedConnection, network.SelectedItem);
                        Assert.Equal(UiText.Current["TcpStateEstablished"],
                            Assert.IsType<TextBlock>(network.Columns[5].GetCellContent(selectedConnection)).Text);
                    }
                    Assert.Equal(UiText.Current[result.StateKey], ((TextBlock)window.FindName("NetworkStatus")).Text);
                    Assert.Equal(UiText.Current[result.DetailKey], networkDetails.Text);
                    Assert.Equal(result.Connections, network.Items.Cast<NetworkConnectionRow>());
                    Assert.Equal(UiText.Current.Format("NetworkCount", result.Connections.Count, result.Connections.Count),
                        ((TextBlock)window.FindName("NetworkCountText")).Text);
                    Assert.Equal(UiText.Current["NetworkPort"], network.Columns[3].Header);
                    Assert.Equal(UiText.Current["ExportNetworkLog"], logButton.Content);
                    foreach (var connection in result.Connections)
                    {
                        var local = Assert.IsType<TextBlock>(network.Columns[3].GetCellContent(connection));
                        Assert.Equal(connection.LocalPort.ToString(), local.Text);
                        Assert.Equal(connection.LocalEndpoint, local.ToolTip);
                        Assert.Equal(connection.RemoteEndpoint,
                            Assert.IsType<TextBlock>(network.Columns[4].GetCellContent(connection)).Text);
                    }
                    Assert.Same(window.FindResource(result.StateKey == "NetworkCaptured" ? "Accent" : "Warning"),
                        ((TextBlock)window.FindName("NetworkStatus")).Foreground);
                    Assert.Same(((TextBlock)window.FindName("NetworkStatus")).Foreground,
                        ((System.Windows.Shapes.Ellipse)window.FindName("NetworkTileDot")).Fill);
                }
            }
            finally { ((INotifyCollectionChanged)network.Items).CollectionChanged -= changed; }
            if (selectedConnection is not null)
            {
                network.Items.SortDescriptions.Add(new(nameof(NetworkConnectionRow.State), ListSortDirection.Ascending));
                network.Columns[5].SortDirection = ListSortDirection.Ascending;
                foreach (var locale in new[] { 0, 1 })
                {
                    language.SelectedIndex = locale;
                    PumpUntil(() => true);
                    var view = Assert.IsType<ListCollectionView>(network.ItemsSource);
                    Assert.Equal(result.Connections.OrderBy(connection => connection.State,
                        StringComparer.Create(view.Culture, false)), network.Items.Cast<NetworkConnectionRow>());
                }
                var sorted = network.Items.Cast<NetworkConnectionRow>().ToArray();
                window.DiagnosticsReader = _ => Task.FromResult(new DiagnosticSnapshot(DateTimeOffset.Now,
                    Enumerable.Repeat(new DiagnosticResult("PolicyNotRestricted", "PolicyNotRestrictedDetail", ""), 5).ToArray())
                    { Network = result with { Connections = result.Connections.ToArray() } });
                audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                PumpUntil(() => !window.IsAuditing);
                Assert.Equal(sorted, network.Items.Cast<NetworkConnectionRow>());
                Assert.Equal(ListSortDirection.Ascending, network.Columns[5].SortDirection);
                Assert.Equal(nameof(NetworkConnectionRow.State), Assert.Single(network.Items.SortDescriptions).PropertyName);
                Assert.Same(selectedConnection, network.SelectedItem);
                var refreshed = result with { Connections = result.Connections.Select(connection => new NetworkConnectionRow(
                    connection.Socket with { State = connection.Socket.State is System.Net.NetworkInformation.TcpState.Established
                        ? System.Net.NetworkInformation.TcpState.CloseWait : connection.Socket.State }, "")).ToArray() };
                window.DiagnosticsReader = _ => Task.FromResult(new DiagnosticSnapshot(DateTimeOffset.Now,
                    Enumerable.Repeat(new DiagnosticResult("PolicyNotRestricted", "PolicyNotRestrictedDetail", ""), 5).ToArray())
                    { Network = refreshed });
                audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                PumpUntil(() => !window.IsAuditing);
                Assert.StartsWith(UiText.Current["DiagnosticsCompletedAt"].Split('{')[0], ((TextBlock)window.FindName("DiagnosticsStatus")).Text);
                Assert.Equal(refreshed.Connections.OrderBy(connection => connection.State,
                    StringComparer.Create(((ListCollectionView)network.ItemsSource).Culture, false)), network.Items.Cast<NetworkConnectionRow>());
                Assert.Same(refreshed.Connections[0], network.SelectedItem);
                Assert.Equal(UiText.Current["TcpStateCloseWait"], Assert.IsType<NetworkConnectionRow>(network.SelectedItem).State);
                Assert.Equal(ListSortDirection.Ascending, network.Columns[5].SortDirection);
                // A selected socket that disappears or no longer matches the
                // active filter must not silently select a different owner.
                search.Text = "inert-test";
                Assert.Null(network.SelectedItem);
                Assert.Empty(network.Items.Cast<object>());
                refreshed = result;
                audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                PumpUntil(() => !window.IsAuditing);
                Assert.Null(network.SelectedItem);
                network.SelectedItem = selectedConnection;
                refreshed = result with { Connections = result.Connections.Skip(1).ToArray() };
                audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                PumpUntil(() => !window.IsAuditing);
                Assert.Null(network.SelectedItem);
                Assert.NotEmpty(network.Items.Cast<object>());
                refreshed = result;
                audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                PumpUntil(() => !window.IsAuditing);
                Assert.Null(network.SelectedItem);
                network.Items.SortDescriptions.Clear();
                network.Columns[5].SortDirection = null;
                search.Text = "inert-test";
                network.SelectedItem = selectedConnection;
                resets = 0;
                ((INotifyCollectionChanged)network.Items).CollectionChanged += changed;
                try
                {
                    search.Text = "  INERT-TEST  ";
                    Assert.Equal(0, resets);
                    Assert.Same(selectedConnection, network.SelectedItem);
                }
                finally { ((INotifyCollectionChanged)network.Items).CollectionChanged -= changed; }
                search.Text = UiText.Current["TcpStateEstablished"];
                Assert.Same(selectedConnection, Assert.Single(network.Items.Cast<NetworkConnectionRow>()));
                language.SelectedIndex = language.SelectedIndex == 0 ? 1 : 0;
                PumpUntil(() => true);
                Assert.Empty(network.Items.Cast<object>());
                Assert.Equal(UiText.Current["NetworkNoMatches"], ((TextBlock)window.FindName("NetworkCountText")).Text);
                search.Text = "[fe80::1234%12]:5353";
                Assert.Equal("UDP", Assert.Single(network.Items.Cast<NetworkConnectionRow>()).Protocol);
                search.Clear();
            }
            ClickElement(window, back);
        }
        var activeLast = SystemDiagnostics.FormatConnections([
            new(false, new(IPAddress.Any, 8080), new(IPAddress.Any, 0), System.Net.NetworkInformation.TcpState.Listen, 42),
            new(true, new(IPAddress.Loopback, 5353), null, null, 42),
            new(false, new(IPAddress.Loopback, 1234), new(IPAddress.Parse("192.0.2.42"), 443), System.Net.NetworkInformation.TcpState.Established, 42)
        ], new Dictionary<uint, string> { [42] = "inert-test" }, default);
        window.DiagnosticsReader = _ => Task.FromResult(new DiagnosticSnapshot(DateTimeOffset.Now,
            Enumerable.Repeat(new DiagnosticResult("PolicyNotRestricted", "PolicyNotRestrictedDetail", ""), 5).ToArray()) { Network = activeLast });
        audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        PumpUntil(() => !window.IsAuditing);
        Assert.Equal("192.0.2.42:443", network.Items.Cast<NetworkConnectionRow>().First().RemoteEndpoint);
        Assert.Equal(System.Net.NetworkInformation.TcpState.Listen, activeLast.Connections[0].Socket.State);
        var activeOnly = (CheckBox)window.FindName("NetworkActiveOnlyBox");
        Assert.False(activeOnly.IsChecked);
        activeOnly.IsChecked = true;
        Assert.Single(network.Items.Cast<NetworkConnectionRow>());
        Assert.Equal(3, Assert.IsType<NetworkProcessCount>(((ItemsControl)window.FindName("NetworkTopProcesses")).Items[0]).Count);
        ((TextBox)window.FindName("NetworkSearchBox")).Text = "UDP";
        Assert.Empty(network.Items.Cast<object>());
        ((TextBox)window.FindName("NetworkSearchBox")).Clear();
        activeOnly.IsChecked = false;
        Assert.Equal(3, network.Items.Count);
        var crowded = activeLast with { Connections = Enumerable.Range(0, 256).Select(index => new NetworkConnectionRow(
            activeLast.Connections[index % 3].Socket with { ProcessId = uint.MaxValue - (uint)(index % 8) },
            index % 8 == 7 ? "" : "long-ordinary-process-name-for-layout-testing")).ToArray() };
        window.DiagnosticsReader = _ => Task.FromResult(new DiagnosticSnapshot(DateTimeOffset.Now,
            Enumerable.Repeat(new DiagnosticResult("PolicyNotRestricted", "PolicyNotRestrictedDetail", ""), 5).ToArray()) { Network = crowded });
        audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        PumpUntil(() => !window.IsAuditing);
        ClickElement(window, (Button)window.FindName("NetworkTile"));
        network.UpdateLayout();
        Assert.True(ScrollViewer.GetCanContentScroll(network));
        Assert.True(VirtualizingPanel.GetIsVirtualizing(network));
        Assert.Equal(VirtualizationMode.Recycling, VirtualizingPanel.GetVirtualizationMode(network));
        Assert.InRange(Descendants<DataGridRow>(network).Count(), 1, 40);
        var owners = (ItemsControl)window.FindName("NetworkTopProcesses");
        Assert.Equal(5, owners.Items.Count);
        var resetFilters = (Button)window.FindName("ResetNetworkFiltersButton");
        var networkSearch = (TextBox)window.FindName("NetworkSearchBox");
        foreach (var size in new[] { new Size(1080, 760), new Size(1240, 880) })
        foreach (var locale in new[] { 1, 0 })
        {
            window.Width = size.Width; window.Height = size.Height;
            language.SelectedIndex = locale;
            PumpUntil(() => true); window.UpdateLayout();
            AssertDefaultColumnsFit(network);
            AssertInside(network, scroll);
            foreach (var owner in owners.Items.Cast<NetworkProcessCount>())
            {
                var chip = (FrameworkElement)owners.ItemContainerGenerator.ContainerFromItem(owner);
                AssertInside(chip, owners);
                var labels = Descendants<TextBlock>(chip).ToArray();
                var pid = Assert.Single(labels.Where(label => label.Text == $"PID {owner.ProcessId}"));
                AssertInside(pid, chip);
                Assert.Contains(labels, label => label.Text == owner.ProcessName);
                Assert.Contains(Descendants<Border>(chip), border => Equals(border.ToolTip, owner.Label));
            }
            foreach (var row in Descendants<DataGridRow>(network).Where(row => row.IsVisible))
                AssertUntrimmed(Assert.IsType<TextBlock>(network.Columns[1].GetCellContent(row)));
            Capture(window, Path.Combine(screenshots, $"network-owners-{UiText.Current.Language}-{size.Width}.png"));
            activeOnly.IsChecked = true;
            networkSearch.Text = "UDP";
            window.UpdateLayout();
            Assert.True(resetFilters.IsVisible);
            Assert.Equal(UiText.Current["ResetNetworkFilters"], resetFilters.Content);
            AssertInside(resetFilters, network);
            Capture(window, Path.Combine(screenshots, $"network-filtered-{UiText.Current.Language}-{size.Width}.png"));
            ClickElement(window, resetFilters);
            Assert.False(activeOnly.IsChecked);
            Assert.False(resetFilters.IsVisible);
            Assert.Empty(networkSearch.Text);
            Assert.True(networkSearch.IsKeyboardFocused);
            Assert.Equal(crowded.Connections.Count, network.Items.Count);
        }
        activeOnly.IsChecked = true;
        Assert.All(network.Items.Cast<NetworkConnectionRow>(), connection => Assert.True(NetworkConnectionRow.HasActivePeer(connection.Socket)));
        activeOnly.IsChecked = false;
        window.DiagnosticsReader = _ => Task.FromResult(new DiagnosticSnapshot(DateTimeOffset.Now,
            Enumerable.Repeat(new DiagnosticResult("PolicyNotRestricted", "PolicyNotRestrictedDetail", ""), 5).ToArray()) { Network = activeLast });
        audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        PumpUntil(() => !window.IsAuditing);
        // Publish reproducible network previews with documentation-only peers,
        // never the host's private/live addresses or process inventory.
        if (((Button)window.FindName("NetworkTile")).IsVisible) ClickElement(window, (Button)window.FindName("NetworkTile"));
        foreach (var locale in new[] { 0, 1 })
        foreach (var size in new[] { new Size(1080, 760), new Size(1240, 880) })
        {
            language.SelectedIndex = locale;
            window.Width = size.Width; window.Height = size.Height;
            scroll.ScrollToTop(); window.UpdateLayout();
            PumpUntil(() => true); window.UpdateLayout();
            AssertDefaultColumnsFit(network);
            AssertInside(network, scroll);
            AssertInside(refreshNetwork, scroll);
            Assert.Equal(UiText.Current["RefreshNetwork"], refreshNetwork.Content);
            Capture(window, Path.Combine(screenshots, $"diagnostics-{UiText.Current.Language}-{size.Width}-NetworkTile.png"));
            if (locale == 0 && size.Width == 1240)
                Capture(window, Path.Combine(screenshots, "diagnostics-network-detail-ru.png"));
        }
        language.SelectedIndex = originalLanguage;
        window.Width = width; window.Height = height;
        ClickElement(window, back);
        window.DiagnosticsReader = _ => throw new IOException("inert read failure");
        audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert.False(window.IsAuditing);
        Assert.Equal(UiText.Current["DiagnosticsFailed"], ((TextBlock)window.FindName("DiagnosticsStatus")).Text);
        Assert.True(audit.IsEnabled);
        window.DiagnosticsReader = _ => Task.FromResult(new DiagnosticSnapshot(DateTimeOffset.Now,
            Enumerable.Repeat(new DiagnosticResult("DiagnosticsUnavailable", "DiagnosticsUnavailableDetail", ""), 5).ToArray()));
        audit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        PumpUntil(() => !window.IsAuditing);
        foreach (var prefix in new[] { "Hosts", "Tools", "Environment" })
        {
            Assert.Equal(UiText.Current["DiagnosticsUnavailable"], ((TextBlock)window.FindName(prefix + "TileStatus")).Text);
            Assert.Same(window.FindResource("Warning"), ((System.Windows.Shapes.Ellipse)window.FindName(prefix + "TileDot")).Fill);
        }
        ((Button)window.FindName("EnvironmentTile")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert.False(powerShell.IsVisible);
        Assert.Equal(UiText.Current["DiagnosticsUnavailableDetail"], ((TextBlock)window.FindName("PowerShellDetails")).Text);
        ((Button)window.FindName("ReviewProcessFilesButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert.Equal(0, ((TabControl)window.FindName("MainTabs")).SelectedIndex);
        Assert.True(((RadioButton)window.FindName("QuickCard")).IsChecked);
        Assert.False(((Button)window.FindName("CancelButton")).IsEnabled);
        window.DiagnosticsReader = liveReader;
        language.SelectedIndex = originalLanguage;
        window.Width = width; window.Height = height;
        ((Button)window.FindName("NavScanButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Trace("Live read-only system and PowerShell audit, bilingual layouts, cancellation and retry verified");
    }

    private static void VerifyDashboard(MainWindow window, ComboBox language, string screenshots)
    {
        var tabs = (TabControl)window.FindName("MainTabs");
        var home = (Button)window.FindName("NavHomeButton");
        foreach (var index in new[] { 1, 0 })
        {
            language.SelectedIndex = index;
            home.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            foreach (var size in new[] { new Size(1080, 760), new Size(1240, 880) })
            {
                window.Width = size.Width; window.Height = size.Height; window.UpdateLayout();
                Assert.Equal(5, tabs.SelectedIndex);
                Assert.Matches(index == 0 ? @"^v0\.1 · сборка \d+$" : @"^v0\.1 · build \d+$",
                    ((TextBlock)window.FindName("BuildMetadataText")).Text);
                Assert.False(((DataGrid)window.FindName("ThreatGrid")).IsVisible);
                Assert.Equal(UiText.Current["ReadyToScan"], ((TextBlock)window.FindName("HomeStatusText")).Text);
                Assert.Equal(UiText.Current["QuickCheck"], ((Button)window.FindName("ScanButton")).Content);
                Assert.False(((Button)window.FindName("HomeResultsButton")).IsVisible);
                Assert.Null(window.FindName("ReportModeToggle"));
                Assert.Null(window.FindName("HomeReportBar"));
                Assert.All(Descendants<System.Windows.Shapes.Shape>((Viewbox)window.FindName("HeroEmblem")), shape => Assert.Null(shape.Effect));
                var cards = (UniformGrid)window.FindName("ModeCards");
                Assert.Equal(2, cards.Rows); Assert.Equal(2, cards.Columns);
                foreach (var card in cards.Children.Cast<RadioButton>())
                    AssertInside(card, cards);
                AssertInside((Button)window.FindName("ScanButton"), (FrameworkElement)window.Content);
                AssertReadableLabels((FrameworkElement)window.Content);
                AssertPrimaryContrast(window);
                Capture(window, Path.Combine(screenshots, $"dashboard-{UiText.Current.Language}-{size.Width}.png"));
                if (index == 0 && size.Width == 1240)
                    Capture(window, Path.Combine(screenshots, "dashboard.png"));
            }
        }
        Trace("Dashboard layout, live language and primary contrast verified");
    }

    [DllImport("dwmapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DwmGetWindowAttribute(nint window, int attribute, out int value, int size);

    private static void VerifyNativeCaption(MainWindow window)
    {
        Assert.Equal("Vigor Scanner", window.Title);
        var icon = Assert.IsAssignableFrom<BitmapFrame>(window.Icon);
        Assert.NotNull(icon.Decoder);
        Assert.Equal(new[] { 16, 24, 32, 48, 64, 128, 256 },
            icon.Decoder.Frames.Select(frame => frame.PixelWidth).Order());
        Assert.All(icon.Decoder.Frames, frame => Assert.Equal(frame.PixelWidth, frame.PixelHeight));
        Assert.True(WindowAppearance.GetDarkCaption(window));
        var handle = new WindowInteropHelper(window).Handle;
        var status = DwmGetWindowAttribute(handle, 20, out var enabled, sizeof(int));
        if (status < 0) status = DwmGetWindowAttribute(handle, 19, out enabled, sizeof(int));
        Assert.Equal(0, status);
        Assert.Equal(SystemParameters.HighContrast ? 0 : 1, enabled);
        DesktopVisualQaTests.VerifyCaptionMessages(window);
        Trace("Native DWM dark caption, Vigor Scanner title and embedded icon verified");
    }

    private static void VerifyExclusionsPicker(MainWindow window, TestDialogs dialogs, FixtureDirectory fixture)
    {
        var folder = Path.Combine(fixture.Path, "targets");
        var file = fixture.Write("exclusion/обычный.txt", "ordinary text");
        var box = (TextBox)window.FindName("ExclusionsBox");
        var language = (ComboBox)window.FindName("LanguageBox");
        var saved = box.Text;
        foreach (var locale in new[] { 1, 0 })
        {
            ((Button)window.FindName("NavSettingsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            language.SelectedIndex = locale;
            VerifyNativeCaption(window);
            var button = (Button)window.FindName("AddExclusionsButton");
            button.BringIntoView(); window.UpdateLayout();
            Assert.Equal(UiText.Current["AddExclusion"], button.Content);
            AssertInside(button, (FrameworkElement)window.Content);
            ClickElement(window, button);
            var menu = button.ContextMenu!;
            Assert.True(menu.IsOpen);
            var folders = (MenuItem)window.FindName("ExcludeFoldersMenuItem");
            var files = (MenuItem)window.FindName("ExcludeFilesMenuItem");
            Assert.Equal(UiText.Current["ChooseFolder"], folders.Header);
            Assert.Equal(UiText.Current["ChooseFiles"], files.Header);
            menu.IsOpen = false;
            dialogs.Exclusions = [folder, folder.ToUpperInvariant()];
            folders.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            Assert.True(dialogs.FolderChoice);
            Assert.Equal(folder, box.Text);
            dialogs.Exclusions = [file];
            files.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            Assert.False(dialogs.FolderChoice);
            Assert.Equal(new[] { folder, file }, box.Text.Split(Environment.NewLine));
            dialogs.Exclusions = [];
            files.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            Assert.Equal(new[] { folder, file }, box.Text.Split(Environment.NewLine));
            var beforeRejectedSelection = box.Text;
            dialogs.Exclusions = Enumerable.Range(0, 256).Select(index => Path.Combine(folder, $"ordinary-{index}.txt")).ToArray();
            files.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));
            Assert.Equal(beforeRejectedSelection, box.Text);
            Assert.Equal(UiText.Current["ExclusionsLimit"], ((TextBlock)window.FindName("NoticeText")).Text);
            ((Button)window.FindName("SaveSettingsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var store = new SettingsStore(Path.Combine(fixture.Path, "application", ".vigor"));
            Assert.Equal(new[] { folder, file }, store.Load().Exclusions);
            box.Text = saved;
            ((Button)window.FindName("SaveSettingsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        }
        ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        window.UpdateLayout();
        Trace("Explorer exclusion commands, cancellation, deduplication, save and RU/EN labels verified");
    }

    private static void VerifySystemDetailIcons(MainWindow window, string tile, System.Windows.Shapes.Path source)
    {
        var cards = tile switch
        {
            "HostsTile" => new[] { "Hosts" },
            "ToolsTile" => ["TaskManager", "RegistryEditor", "CommandPrompt"],
            "EnvironmentTile" => ["Environment"],
            "NetworkTile" => ["Network"],
            "RecoveryTile" => ["Recovery"],
            _ => throw new InvalidOperationException(tile)
        };
        foreach (var name in cards)
        {
            var icon = Assert.IsType<System.Windows.Shapes.Path>(window.FindName(name + "DetailIcon"));
            Assert.True(icon.IsVisible);
            Assert.Same(source.Data, icon.Data);
            Assert.Equal(source.StrokeThickness, icon.StrokeThickness);
            Assert.Equal(Stretch.None, icon.Stretch);
            Assert.Equal(new Size(24, 24), icon.RenderSize);
            Assert.False(icon.IsHitTestVisible);
            Assert.Null(icon.Effect);
            AssertInside(icon, (Border)window.FindName(name + "DiagnosticCard"));
        }
    }

    private static void VerifySystemTileAlignment(MainWindow window)
    {
        Point? statusOrigin = null;
        Point? iconOrigin = null;
        foreach (var prefix in new[] { "Hosts", "Tools", "Environment", "Network" })
        {
            var tile = (Button)window.FindName(prefix + "Tile");
            var status = (TextBlock)window.FindName(prefix + "TileStatus");
            var icon = (System.Windows.Shapes.Path)window.FindName(prefix + "TileIcon");
            var origin = status.TranslatePoint(new Point(), tile);
            var iconPosition = icon.TranslatePoint(new Point(), tile);
            VerifyGlyphRendering(icon);
            statusOrigin ??= origin;
            iconOrigin ??= iconPosition;
            Assert.InRange(Math.Abs(origin.X - statusOrigin.Value.X), 0, 1);
            Assert.InRange(Math.Abs(origin.Y - statusOrigin.Value.Y), 0, 1);
            Assert.InRange(Math.Abs(iconPosition.X - iconOrigin.Value.X), 0, 1);
            Assert.InRange(Math.Abs(iconPosition.Y - iconOrigin.Value.Y), 0, 1);
            var dot = Assert.IsType<System.Windows.Shapes.Ellipse>(window.FindName(prefix + "TileDot"));
            Assert.InRange(Math.Abs(dot.TranslatePoint(new Point(0, dot.ActualHeight / 2), tile).Y
                - status.TranslatePoint(new Point(0, status.ActualHeight / 2), tile).Y), 0, 1);
            foreach (var label in Descendants<TextBlock>(tile)) AssertInside(label, tile);
        }
    }

    private static void VerifyBackNavigation(MainWindow window, Button button)
    {
        var bounds = new Size(button.ActualWidth, button.ActualHeight);
        var label = Assert.IsType<string>(button.Content);
        Assert.DoesNotContain("←", label);
        var peer = UIElementAutomationPeer.CreatePeerForElement(button)!;
        Assert.Equal(label, peer.GetName());
        var arrow = Assert.Single(Descendants<System.Windows.Shapes.Path>(button));
        AssertInside(arrow, button);
        Assert.Null(arrow.Effect);
        Assert.False(arrow.IsHitTestVisible);
        foreach (var text in Descendants<TextBlock>(button)) AssertInside(text, button);
        Assert.True(button.Focus()); window.UpdateLayout();
        Assert.True(button.IsKeyboardFocused);
        Assert.Equal(bounds, new Size(button.ActualWidth, button.ActualHeight));
        var frame = Assert.IsType<Border>(button.Template.FindName("BackFrame", button));
        Assert.Equal(Colors.White, Assert.IsType<SolidColorBrush>(frame.BorderBrush).Color);
    }

    private static void AssertPrimaryContrast(DependencyObject root)
    {
        static double Luminance(Color color)
        {
            static double Linear(byte component)
            {
                var value = component / 255d;
                return value <= 0.04045 ? value / 12.92 : Math.Pow((value + 0.055) / 1.055, 2.4);
            }
            return 0.2126 * Linear(color.R) + 0.7152 * Linear(color.G) + 0.0722 * Linear(color.B);
        }
        var commands = Descendants<Button>(root).Where(button => button.IsVisible && button.IsEnabled
            && button.Background is SolidColorBrush { Color: { R: 16, G: 185, B: 129 } }).ToArray();
        Assert.NotEmpty(commands);
        foreach (var button in commands)
        {
            var background = Luminance(((SolidColorBrush)button.Background).Color);
            var labels = Descendants<TextBlock>(button).Where(label => label.IsVisible && label.Text.Length > 0).ToArray();
            Assert.NotEmpty(labels);
            foreach (var label in labels)
            {
                var foreground = Luminance(Assert.IsType<SolidColorBrush>(label.Foreground).Color);
                Assert.True((Math.Max(background, foreground) + 0.05) / (Math.Min(background, foreground) + 0.05) >= 4.5,
                    $"Primary command must meet 4.5:1 text contrast: {button.Name} / {label.Text}");
            }
        }
    }

    private static void AssertDefaultColumnsFit(DataGrid grid)
    {
        var scroll = Descendants<ScrollViewer>(grid).First();
        Assert.True(scroll.ScrollableWidth <= 1, $"{grid.Name} overflows by {scroll.ScrollableWidth} at {grid.ActualWidth}.");
        var headers = Descendants<DataGridColumnHeader>(grid).Where(header => header.Column is not null && header.IsVisible).ToArray();
        Assert.Equal(grid.Columns.Count, headers.Length);
        foreach (var header in headers)
        {
            AssertInside(header, grid);
            var label = Assert.Single(Descendants<TextBlock>(header));
            AssertInside(label, header);
            Assert.Equal(header.Column.Header, label.Text);
            AssertUntrimmed(label);
        }
    }

    private static void AssertUntrimmed(TextBlock label)
    {
        var text = new FormattedText(label.Text, UiText.Current.Culture, label.FlowDirection,
            new Typeface(label.FontFamily, label.FontStyle, label.FontWeight, label.FontStretch),
            label.FontSize, label.Foreground, VisualTreeHelper.GetDpi(label).PixelsPerDip);
        Assert.True(text.WidthIncludingTrailingWhitespace <= label.ActualWidth + 0.5,
            $"Truncated {label.Text} requires {text.WidthIncludingTrailingWhitespace}, got {label.ActualWidth}.");
    }

    private static void AssertReadableLabels(DependencyObject root)
    {
        var labels = Descendants<TextBlock>(root).Where(label => label.IsVisible && label.Text.Length > 0).ToArray();
        foreach (var label in labels)
        {
            Assert.False(Assert.IsType<SolidColorBrush>(label.Foreground).Color == Colors.Black,
                $"Dark page text must not inherit system black: {label.Text}");
        }
        foreach (var label in labels)
        {
            Assert.True(label.ActualWidth > 0, $"No width for {label.Text}");
            var measured = new TextBlock { Text = label.Text, FontFamily = label.FontFamily, FontSize = label.FontSize,
                FontWeight = label.FontWeight, FontStyle = label.FontStyle, FontStretch = label.FontStretch,
                TextWrapping = label.TextWrapping, LineHeight = label.LineHeight, LineStackingStrategy = label.LineStackingStrategy };
            // Layout rounding may round a one-line status down by a fraction
            // of a DIP. Keep that fraction from inventing an extra wrap here.
            measured.Measure(new Size(label.ActualWidth + 1, double.PositiveInfinity));
            Assert.True(label.ActualHeight + 1 >= measured.DesiredSize.Height,
                $"Clipped label: {label.Text} requires {measured.DesiredSize.Height}, got {label.ActualHeight}.");
        }
        foreach (var label in labels.Where(label => label.TextWrapping == TextWrapping.NoWrap
            && label.TextTrimming == TextTrimming.None))
        {
            var measured = new TextBlock { Text = label.Text, FontFamily = label.FontFamily, FontSize = label.FontSize,
                FontWeight = label.FontWeight, FontStyle = label.FontStyle, FontStretch = label.FontStretch };
            measured.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            Assert.True(label.ActualWidth + 1 >= measured.DesiredSize.Width,
                $"Label needs wrapping or explicit ellipsis: {label.Text} ({measured.DesiredSize.Width:N1} > {label.ActualWidth:N1}).");
        }
    }

    private static void AssertCleanPresentation(DependencyObject root)
    {
        foreach (var element in Descendants<FrameworkElement>(root).Prepend(root).OfType<FrameworkElement>().Where(element => element.IsVisible))
        foreach (var text in new[] { element is TextBlock label ? label.Text : null,
            element is TextBox box ? box.Text : null,
            element is ContentControl { Content: string content } ? content : null,
            element is HeaderedContentControl { Header: string header } ? header : null,
            element.ToolTip as string, AutomationProperties.GetName(element), AutomationProperties.GetHelpText(element),
            AutomationProperties.GetItemStatus(element) }.OfType<string>())
        {
            Assert.DoesNotContain("\uFFFD", text);
            if (UiText.Current.Language == "ru") DesktopVisualQaTests.AssertRussianCopy(text);
            foreach (var forbidden in new[] { "Режим отчёта", "Только отчёт", "Report mode", "Report Only",
                "Report-only", "Report only mode",
                "Нулевая оценка не гарантирует безопасность.", "нулевая оценка не доказывает безопасность",
                "это не доказывает безопасность", "A zero score does not establish safety", "this does not prove safety" })
                Assert.DoesNotContain(forbidden, text, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static void VerifySettingsCards(MainWindow window, ComboBox language, string screenshots)
    {
        var original = new Size(window.Width, window.Height);
        var locale = language.SelectedIndex;
        var scroll = (ScrollViewer)window.FindName("SettingsScroll");
        try
        {
            foreach (var size in new[] { new Size(1080, 760), new Size(1240, 880) })
            foreach (var index in new[] { 0, 1 })
            {
                window.Width = size.Width; window.Height = size.Height;
                language.SelectedIndex = index;
                scroll.ScrollToTop(); window.UpdateLayout();
                var cards = new[] { "SettingsGeneralCard", "SettingsRulesCard", "SettingsAccessCard" }
                    .Select(name => (Border)window.FindName(name)).ToArray();
                Assert.All(cards, card => Assert.InRange(card.ActualWidth, cards[0].ActualWidth - 1, cards[0].ActualWidth + 1));
                Assert.All(cards, card => Assert.InRange(card.ActualHeight, cards[0].ActualHeight - 1, cards[0].ActualHeight + 1));
                Assert.Equal(new[] { "SettingsGeneral", "SettingsRules", "SettingsAccess" }.Select(key => UiText.Current[key]),
                    cards.Select(card => AutomationProperties.GetName(card)));
                var sectionTops = cards.Select(card => Assert.Single(((Grid)card.Child).Children.OfType<StackPanel>()
                    .Where(panel => Grid.GetRow(panel) == 1)).TranslatePoint(new Point(), scroll).Y).ToArray();
                Assert.InRange(sectionTops.Max() - sectionTops.Min(), 0, 1);
                var path = (TextBox)window.FindName("AiPathBox");
                var browse = (Button)window.FindName("ChooseRuleFileButton");
                Assert.Equal(UiText.Current["ChooseRuleFile"], AutomationProperties.GetName(browse));
                Assert.True(path.ActualWidth >= 120);
                Assert.True(path.TranslatePoint(new Point(path.ActualWidth, 0), scroll).X < browse.TranslatePoint(new Point(), scroll).X);
                foreach (var card in cards)
                    foreach (var control in Descendants<Control>(card).Where(control => control is TextBox or PasswordBox or ComboBox or Button or CheckBox))
                        AssertInside(control, card);
                AssertReadableLabels((FrameworkElement)window.Content);
                Capture(window, Path.Combine(screenshots, $"settings-{UiText.Current.Language}-{size.Width}.png"));
                Assert.InRange(scroll.ScrollableHeight, 0, 1);
                var save = (Button)window.FindName("SaveSettingsButton");
                AssertInside(save, (FrameworkElement)window.Content);
                Assert.True(save.TranslatePoint(new Point(), scroll).Y >= scroll.ActualHeight);
                Assert.Equal(5, Descendants<Label>(scroll).Count(label => label.Target is not null));
                Assert.Equal(UiText.Current["LanguageLabel"], AutomationProperties.GetName(language));
                VerifyTextMenu((TextBox)window.FindName("ThreadsBox"), ApplicationCommands.Cut, ApplicationCommands.Copy,
                    ApplicationCommands.Paste, ApplicationCommands.SelectAll);
                VerifyTextMenu((PasswordBox)window.FindName("VirusTotalKeyBox"), ApplicationCommands.Paste, ApplicationCommands.SelectAll);
            }
        }
        finally
        {
            window.Width = original.Width; window.Height = original.Height;
            language.SelectedIndex = locale; scroll.ScrollToTop(); window.UpdateLayout();
        }
    }

    private static void VerifyTextMenu(Control field, params RoutedUICommand[] commands)
    {
        var menu = Assert.IsType<ContextMenu>(field.ContextMenu);
        menu.PlacementTarget = field;
        try
        {
            menu.IsOpen = true;
            menu.UpdateLayout();
            var items = menu.Items.OfType<MenuItem>().ToArray();
            Assert.Equal(commands, items.Select(item => item.Command));
            foreach (var item in items)
            {
                var command = Assert.IsType<RoutedUICommand>(item.Command);
                Assert.Equal(UiText.Current[command.Name + "Text"], item.Header);
                Assert.True(item.IsVisible);
            }
            AssertCleanPresentation(menu);
        }
        finally
        {
            menu.IsOpen = false;
            menu.ClearValue(ContextMenu.PlacementTargetProperty);
        }
    }

    private static void VerifySettingsValidation(MainWindow window, ComboBox language, string screenshots)
    {
        var save = (Button)window.FindName("SaveSettingsButton");
        var threads = (TextBox)window.FindName("ThreadsBox");
        var size = (TextBox)window.FindName("MaxSizeBox");
        var custom = (CheckBox)window.FindName("AiBox");
        var path = (TextBox)window.FindName("AiPathBox");
        var exclusions = (TextBox)window.FindName("ExclusionsBox");
        var credential = (PasswordBox)window.FindName("VirusTotalKeyBox");
        var locale = language.SelectedIndex;
        var original = (Threads: threads.Text, Size: size.Text, Exclusions: exclusions.Text);
        void VerifyError(Control field, string key)
        {
            ClickElement(window, save);
            window.UpdateLayout();
            Assert.True(field.IsKeyboardFocused, field.Name);
            Assert.Equal(UiText.Current[key], AutomationProperties.GetItemStatus(field));
            Assert.Single(Descendants<TextBlock>(window).Where(label => label.IsVisible && label.Text == UiText.Current[key]));
        }

        threads.Text = "3";
        size.Text = "0";
        VerifyError(threads, "ThreadsValidation");
        foreach (var index in new[] { 0, 1 })
        {
            language.SelectedIndex = index;
            window.UpdateLayout();
            Assert.Equal(UiText.Current["ThreadsValidation"], AutomationProperties.GetItemStatus(threads));
            Capture(window, Path.Combine(screenshots, $"settings-validation-{UiText.Current.Language}.png"));
        }
        language.SelectedIndex = locale;
        threads.Text = original.Threads;
        Assert.Empty(AutomationProperties.GetItemStatus(threads));
        VerifyError(size, "SizeValidation");
        size.Text = "not numeric";
        VerifyError(size, "SizeValidation");
        size.Text = original.Size;
        custom.IsChecked = true;
        VerifyError(path, "InvalidRulesPath");
        custom.IsChecked = false;
        Assert.Empty(AutomationProperties.GetItemStatus(path));
        exclusions.Text = string.Join(Environment.NewLine, Enumerable.Repeat("ordinary", 257));
        VerifyError(exclusions, "ExclusionsLimit");
        exclusions.Text = original.Exclusions;
        credential.Password = "invalid-synthetic-key";
        VerifyError(credential, "VirusTotalKeyInvalid");
        credential.Clear();
        Assert.Empty(AutomationProperties.GetItemStatus(credential));
        Trace("Settings validation, error focus and live translation verified");
    }

    private static void VerifySettingsCheckBox(MainWindow window)
    {
        var box = (CheckBox)window.FindName("ForgeBox");
        window.UpdateLayout();
        Assert.False(box.IsChecked);
        var peer = UIElementAutomationPeer.CreatePeerForElement(box)!;
        var toggle = Assert.IsAssignableFrom<IToggleProvider>(peer.GetPattern(PatternInterface.Toggle));
        var frame = (Border)box.Template.FindName("CheckFrame", box);
        var mark = (System.Windows.Shapes.Path)box.Template.FindName("CheckMark", box);
        var focus = (Border)box.Template.FindName("CheckFocus", box);
        Assert.Equal(Color.FromRgb(20, 23, 28), Assert.IsType<SolidColorBrush>(frame.Background).Color);
        Assert.False(mark.IsVisible);
        Assert.True(box.Focus());
        Assert.True(focus.IsVisible);
        toggle.Toggle(); window.UpdateLayout();
        Assert.True(box.IsChecked);
        Assert.True(mark.IsVisible);
        Assert.Equal(Color.FromRgb(16, 185, 129), Assert.IsType<SolidColorBrush>(frame.Background).Color);
        AssertInside(mark, box);
        box.IsEnabled = false;
        Assert.Equal(0.4, box.Opacity);
        box.IsEnabled = true;
        toggle.Toggle(); window.UpdateLayout();
        Assert.False(box.IsChecked);
        Assert.False(mark.IsVisible);
        Assert.Equal(1, box.Opacity);
    }

    private static void VerifySymmetricSettingsIcon(MainWindow window)
    {
        var icon = Assert.Single(Descendants<System.Windows.Shapes.Path>((Button)window.FindName("NavSettingsButton")));
        var geometry = icon.Data;
        var bounds = geometry.Bounds;
        Assert.InRange(Math.Abs(bounds.Width - bounds.Height), 0, 0.001);
        var center = new Point(bounds.X + bounds.Width / 2, bounds.Y + bounds.Height / 2);
        for (var angle = 0; angle < 360; angle += 5)
        foreach (var radius in new[] { 2.0, 5, 8, 9.5, 10.5, 11.5, 12.5 })
        {
            Point Sample(double degrees) => new(center.X + radius * Math.Cos(degrees * Math.PI / 180),
                center.Y + radius * Math.Sin(degrees * Math.PI / 180));
            Assert.Equal(geometry.FillContains(Sample(angle)), geometry.FillContains(Sample(angle + 45)));
        }
        Assert.Null(icon.Effect);
        VerifyGlyphRendering(icon);
    }

    private static void VerifyGlyphRendering(System.Windows.Shapes.Path icon)
    {
        var pen = new Pen(icon.Stroke, icon.StrokeThickness) { StartLineCap = icon.StrokeStartLineCap,
            EndLineCap = icon.StrokeEndLineCap, LineJoin = icon.StrokeLineJoin };
        var bounds = icon.RenderedGeometry.GetRenderBounds(pen);
        Assert.True(bounds.Left >= -0.01 && bounds.Top >= -0.01 && bounds.Right <= icon.ActualWidth + 0.01
            && bounds.Bottom <= icon.ActualHeight + 0.01, $"Clipped glyph: {icon.Name} / {bounds}");
        foreach (var scale in new[] { 1d, 1.5, 2 })
        {
            var width = (int)Math.Ceiling(icon.ActualWidth * scale);
            var height = (int)Math.Ceiling(icon.ActualHeight * scale);
            var bitmap = new RenderTargetBitmap(width, height, 96 * scale, 96 * scale, PixelFormats.Pbgra32);
            bitmap.Render(icon);
            var pixels = new byte[width * height * 4];
            bitmap.CopyPixels(pixels, width * 4, 0);
            var painted = Enumerable.Range(0, width * height).Count(pixel => pixels[pixel * 4 + 3] > 0);
            Assert.InRange(painted, (int)(16 * scale * scale), width * height - 1);
        }
    }

    private static void VerifyPresentationAudit(MainWindow window)
    {
        var surface = (Grid)window.Content;
        var probe = new StackPanel();
        surface.Children.Add(probe);
        try
        {
            foreach (var control in new FrameworkElement[] { new TextBlock { Text = "Report Only" },
                new Button { Content = "Refresh vault" }, new Border { ToolTip = "Audit system" },
                new TextBlock { Text = "v0.1 · build 10" },
                new Button { Content = "Report-only" }, new TextBox { Text = "Только отчёт", IsReadOnly = true },
                new Border { ToolTip = "Режим отчёта" },
                new HeaderedContentControl { Header = "Report mode" }, new Border() })
            {
                if (control is Border { ToolTip: null }) AutomationProperties.SetHelpText(control, "Report Only");
                probe.Children.Add(control); window.UpdateLayout();
                Assert.ThrowsAny<Xunit.Sdk.XunitException>(() => AssertCleanPresentation(probe));
                control.Visibility = Visibility.Collapsed;
                AssertCleanPresentation(probe);
                probe.Children.Clear();
            }
        }
        finally { surface.Children.Remove(probe); }
    }

    [Fact]
    public void NetworkOwnerTablesIdentifyLiveLoopbackSocketsWithoutContactingPeers()
    {
        foreach (var (family, address) in new[] { (2, IPAddress.Loopback), (23, IPAddress.IPv6Loopback) })
        {
            if (family == 23 && !System.Net.Sockets.Socket.OSSupportsIPv6) continue;
            using var udp = new System.Net.Sockets.UdpClient(new IPEndPoint(address, 0));
            var tcp = new System.Net.Sockets.TcpListener(address, 0);
            tcp.Start();
            try
            {
                var datagram = Assert.Single(NetworkSnapshotReader.ReadTable(family, true, default)
                    .Where(socket => socket.Local.Equals(udp.Client.LocalEndPoint)));
                var listener = Assert.Single(NetworkSnapshotReader.ReadTable(family, false, default)
                    .Where(socket => socket.Local.Equals(tcp.LocalEndpoint)));
                Assert.Equal((uint)Environment.ProcessId, datagram.ProcessId);
                Assert.Equal(datagram.ProcessId, listener.ProcessId);
                Assert.Equal(System.Net.NetworkInformation.TcpState.Listen, listener.State);
                Assert.True(datagram.Udp);
                Assert.Null(datagram.Remote);
                Assert.False(listener.Udp);
                var formatted = NetworkSnapshotReader.Format(listener, new Dictionary<uint, string>());
                Assert.Contains("PID " + Environment.ProcessId, formatted);
                using var process = System.Diagnostics.Process.GetCurrentProcess();
                Assert.Contains(process.ProcessName, formatted);
            }
            finally { tcp.Stop(); }
        }
    }

    [Fact]
    public void NetworkRowsPreserveIpv6ScopesAndPortsAndRejectTruncation()
    {
        var row = new byte[28];
        IPAddress.Parse("fe80::1234").GetAddressBytes().CopyTo(row, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(row.AsSpan(16), 12);
        BinaryPrimitives.WriteUInt16BigEndian(row.AsSpan(20), 5353);
        BinaryPrimitives.WriteUInt32LittleEndian(row.AsSpan(24), uint.MaxValue);
        var socket = NetworkSnapshotReader.Decode(row, 0, 23, true);
        Assert.Equal(new IPEndPoint(IPAddress.Parse("fe80::1234%12"), 5353), socket.Local);
        Assert.Equal(uint.MaxValue, socket.ProcessId);
        Assert.Null(socket.Remote);
        Assert.Null(socket.State);
        var unavailable = NetworkSnapshotReader.Format(socket, new Dictionary<uint, string>());
        Assert.EndsWith("PID 4294967295", unavailable);
        Assert.EndsWith("PID 0", NetworkSnapshotReader.Format(socket with { ProcessId = 0 }, new Dictionary<uint, string>()));
        foreach (var family in new[] { 2, 23 })
        foreach (var udp in new[] { false, true })
        {
            var length = udp ? family == 2 ? 12 : 28 : family == 2 ? 24 : 56;
            for (var size = 0; size < length; size++)
                Assert.Throws<InvalidDataException>(() => NetworkSnapshotReader.Decode(new byte[size], 0, family, udp));
            Assert.Throws<InvalidDataException>(() => NetworkSnapshotReader.Decode(new byte[length], -1, family, udp));
            Assert.Throws<InvalidDataException>(() => NetworkSnapshotReader.Decode(new byte[length], int.MaxValue, family, udp));
        }
        using var cancellation = new CancellationTokenSource(); cancellation.Cancel();
        Assert.Throws<OperationCanceledException>(() => NetworkSnapshotReader.Read(false, cancellation.Token).ToArray());
    }

    [Fact]
    public void NetworkSnapshotsAreBoundedCancelableAndDoNotInventProcessOwnership()
    {
        var result = SystemDiagnostics.FormatNetwork(["TCP  127.0.0.1:1234  →  127.0.0.1:443  Established"], ["UDP  [::]:53"], CancellationToken.None);
        Assert.Equal("NetworkCaptured", result.StateKey);
        Assert.Contains("127.0.0.1:443", result.Evidence);
        Assert.Contains("UDP  [::]:53", result.Evidence);
        Assert.DoesNotContain("PID", result.Evidence);
        Assert.False(result.NeedsReview);
        var empty = SystemDiagnostics.FormatNetwork([], [], CancellationToken.None);
        Assert.Equal("NetworkEmpty", empty.DetailKey);
        Assert.Empty(empty.Evidence);
        var limited = SystemDiagnostics.FormatNetwork(Enumerable.Repeat(new string('x', 1000), 100_000), [], CancellationToken.None);
        Assert.Equal("DiagnosticsLimited", limited.StateKey);
        Assert.Equal("NetworkLimited", limited.DetailKey);
        Assert.True(limited.Evidence.Length <= SystemDiagnostics.OutputLimit);
        var boundary = SystemDiagnostics.FormatNetwork(Enumerable.Repeat("TCP", 256), [], CancellationToken.None);
        Assert.Equal("NetworkCaptured", boundary.StateKey);
        Assert.Equal("NetworkScope", boundary.DetailKey);
        Assert.Equal("DiagnosticsLimited", SystemDiagnostics.FormatNetwork(Enumerable.Repeat("TCP", 257), [], CancellationToken.None).StateKey);
        var sampled = 0;
        IEnumerable<NetworkSocket> BusyHost()
        {
            for (var index = 0; index < 100_000; index++)
            {
                sampled++;
                yield return new(false, new(IPAddress.Loopback, 1234), null, System.Net.NetworkInformation.TcpState.Listen, 0);
            }
        }
        var table = SystemDiagnostics.FormatConnections(BusyHost(), new Dictionary<uint, string> { [0] = "" }, default);
        Assert.Equal(257, sampled);
        Assert.Equal(256, table.Connections.Count);
        Assert.Equal("DiagnosticsLimited", table.StateKey);
        Assert.Equal("NetworkLimited", table.DetailKey);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        Assert.Throws<OperationCanceledException>(() => SystemDiagnostics.FormatNetwork(["TCP"], [], cancellation.Token));
        Assert.Throws<OperationCanceledException>(() => SystemDiagnostics.ReadNetwork(cancellation.Token));
    }

    private static void Capture(Window window, string path)
    {
        window.UpdateLayout();
        AssertCleanPresentation(window);
        AssertReadableLabels(window);
        if (window is MainWindow)
            Assert.Contains(Descendants<TextBlock>(window), label => label.IsVisible
                && AutomationProperties.GetHeadingLevel(label) == AutomationHeadingLevel.Level1 && !string.IsNullOrWhiteSpace(label.Text));
        foreach (var control in Descendants<Control>(window).Where(control => control.IsVisible
            && control is TextBox or ComboBox or PasswordBox or DataGrid or ProgressBar))
        {
            Assert.False(string.IsNullOrWhiteSpace(AutomationProperties.GetName(control)), $"Missing accessible name for {control.Name} in {path}");
            if (control is DataGrid grid) Assert.True(grid.EnableRowVirtualization && grid.EnableColumnVirtualization);
        }
        if (window is MainWindow main) VerifyPresentationView(main, Path.GetFileName(path));
        var content = (FrameworkElement)window.Content;
        // Render the visual into its own bounds. Direct Render(content)
        // retains a root Margin offset and clips agreement buttons/text.
        var width = content.ActualWidth + content.Margin.Left + content.Margin.Right;
        var height = content.ActualHeight + content.Margin.Top + content.Margin.Bottom;
        var drawing = new DrawingVisual();
        using (var context = drawing.RenderOpen())
        {
            context.DrawRectangle(window.Background, null, new Rect(0, 0, width, height));
            var bounds = new Rect(content.Margin.Left, content.Margin.Top, content.ActualWidth, content.ActualHeight);
            var brush = new VisualBrush(content) { ViewboxUnits = BrushMappingMode.Absolute, Viewbox = bounds };
            context.DrawRectangle(brush, null, bounds);
        }
        var bitmap = new RenderTargetBitmap((int)width, (int)height, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(drawing);
        var encoder = new PngBitmapEncoder(); encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var output = File.Create(path); encoder.Save(output);
    }

    private static void VerifyPresentationView(MainWindow window, string screenshot)
    {
        if (!PresentationScreenshots.Contains(screenshot, StringComparer.Ordinal)) return;
        Assert.Equal("ru", UiText.Current.Language);
        Assert.Equal(1240, window.Width);
        Assert.Equal(880, window.Height);
        (int TabIndex, string Control) page = screenshot switch
        {
            "dashboard.png" => (5, "ModeCards"),
            "scanner-setup-ru.png" => (0, "ScannerModeHost"),
            "results-ru-1240.png" => (0, "ThreatGrid"),
            "file-inspector-ru.png" => (0, "FileInspectorHost"),
            "quarantine-ru.png" => (1, "VaultGrid"),
            "settings-ru.png" => (2, "LanguageBox"),
            "diagnostics-ru-1240-top.png" => (4, "SystemOverview"),
            "diagnostics-hosts-detail-ru.png" => (4, "HostsDiagnosticCard"),
            "diagnostics-tools-detail-ru.png" => (4, "TaskManagerDiagnosticCard"),
            "diagnostics-network-detail-ru.png" => (4, "NetworkDiagnosticCard"),
            _ => throw new InvalidOperationException("Presentation view is not mapped: " + screenshot)
        };
        Assert.Equal(page.TabIndex, ((TabControl)window.FindName("MainTabs")).SelectedIndex);
        var surface = (FrameworkElement)window.FindName(page.Control);
        Assert.True(surface.IsVisible, screenshot + " must show its intended view.");
        AssertInside(surface, (FrameworkElement)window.Content);
        if (screenshot == "results-ru-1240.png")
        {
            VerifyScannerSurface(window, presentation: true, running: false);
            Assert.NotEmpty(((DataGrid)surface).Items.Cast<ThreatRow>());
            Assert.False(((FrameworkElement)window.FindName("ModeCards")).IsVisible);
            Assert.False(((FrameworkElement)window.FindName("FileInspectorHost")).IsVisible);
        }
        if (screenshot == "scanner-setup-ru.png") VerifyScannerSurface(window, presentation: false, running: false);
        if (screenshot == "file-inspector-ru.png")
        {
            var inspector = Assert.IsType<FileInspectorWindow>(window.ActiveFileInspector);
            Assert.False(inspector.IsRendering);
            Assert.False(((DataGrid)window.FindName("ThreatGrid")).IsVisible);
        }
        if (screenshot.StartsWith("diagnostics-", StringComparison.Ordinal))
        {
            var overview = screenshot == "diagnostics-ru-1240-top.png";
            Assert.Equal(overview, ((FrameworkElement)window.FindName("SystemOverview")).IsVisible);
            Assert.Equal(!overview, ((FrameworkElement)window.FindName("SystemDetailPanel")).IsVisible);
        }
        Trace("Presentation view verified: " + screenshot);
    }

    private static void VerifyPresentationArtifacts(string screenshots, DateTime runStarted)
    {
        var artifacts = PresentationScreenshots.Select(name =>
        {
            var bytes = File.ReadAllBytes(Path.Combine(screenshots, name));
            using var image = new MemoryStream(bytes);
            var frame = BitmapFrame.Create(image, BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
            Assert.True(frame.PixelWidth >= 1000 && frame.PixelHeight >= 700, name);
            Assert.Equal(96, frame.DpiX, precision: 1);
            Assert.Equal(96, frame.DpiY, precision: 1);
            return new { file = name, width = frame.PixelWidth, height = frame.PixelHeight,
                language = "ru", sha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant() };
        }).ToArray();
        Assert.Single(artifacts.Select(item => (item.width, item.height)).Distinct());
        Assert.Equal(PresentationScreenshots.Length, artifacts.Select(item => item.sha256).Distinct().Count());
        File.WriteAllText(Path.Combine(screenshots, "presentation-verification.json"),
            JsonSerializer.Serialize(artifacts, new JsonSerializerOptions { WriteIndented = true }));
        Trace("All ten presentation views verified; PNG dimensions, unique content and SHA-256 recorded");
        string[] views = ["dashboard-{0}-1080", "scanner-setup-{0}", "results-{0}-1080", "file-inspector-{0}",
            "quarantine-{0}-1080", "vault-inspector-{0}-1080", "settings-{0}-1080", "diagnostics-{0}-1080-top",
            "diagnostics-{0}-1080-HostsTile", "diagnostics-{0}-1080-ToolsTile", "diagnostics-{0}-1080-EnvironmentTile",
            "diagnostics-{0}-1080-NetworkTile", "hosts-editor-{0}", "help-{0}", "eula-{0}"];
        var captures = new HashSet<string>();
        foreach (var view in views)
        foreach (var locale in new[] { "ru", "en" })
        {
            var name = string.Format(view, locale) + ".png";
            var capture = new FileInfo(Path.Combine(screenshots, name));
            Assert.True(capture.Exists && capture.LastWriteTimeUtc >= runStarted, name);
            Assert.True(captures.Add(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(capture.FullName)))), name);
        }
        Trace($"Verified {views.Length} distinct screens in both Russian and English");
    }

    private static void VerifyPresentedScanIdentity(MainWindow window, ComboBox language, string source)
    {
        ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        ((RadioButton)window.FindName("QuickCard")).IsChecked = true;
        ((TextBox)window.FindName("TargetsBox")).Text = source + ".unused-draft";
        ((Button)window.FindName("HomeResultsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        var badge = (TextBlock)window.FindName("ActiveModeText");
        Assert.Equal(UiText.Current["CustomModeLabel"], badge.Text);
        foreach (var locale in new[] { 1, 0 })
        {
            language.SelectedIndex = locale;
            Assert.Equal(UiText.Current["CustomModeLabel"], badge.Text);
            Assert.False(((TextBlock)window.FindName("NoticeText")).IsVisible);
        }
        var scan = (Button)window.FindName("ScanButton");
        scan.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        PumpUntil(() => scan.IsEnabled);
        Assert.Equal(UiText.Current["ScanComplete"], ((TextBlock)window.FindName("ScanStatus")).Text);
        var showAll = (CheckBox)window.FindName("ShowAllBox");
        showAll.IsChecked = true;
        var row = Assert.IsType<ThreatRow>(Assert.Single(((DataGrid)window.FindName("ThreatGrid")).Items.Cast<object>()));
        Assert.Equal(source, row.Result.Path);
        showAll.IsChecked = false;
        // Restore the draft for the rest of the workflow.
        ((RadioButton)window.FindName("CustomCard")).IsChecked = true;
        ((TextBox)window.FindName("TargetsBox")).Text = source;
        // Dropping onto the already selected card must open a fresh setup,
        // even when the previous results are still available on Overview.
        foreach (var locale in new[] { 1, 0 })
        {
            language.SelectedIndex = locale;
            ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            ((Button)window.FindName("HomeResultsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var targets = (TextBox)window.FindName("TargetsBox");
            targets.Clear();
            var drop = RaiseTargetDrag((RadioButton)window.FindName("CustomCard"),
                new DataObject(DataFormats.FileDrop, new[] { source }), DragDropEffects.Copy, DragDrop.DropEvent);
            Assert.Equal(DragDropEffects.Copy, drop.Effects);
            window.UpdateLayout();
            Assert.True(targets.IsVisible && targets.IsEnabled);
            Assert.True(((Expander)window.FindName("ScanSetupExpander")).IsExpanded);
            Assert.False(((Border)window.FindName("ActiveModeBadge")).IsVisible);
            Assert.False(((DataGrid)window.FindName("ThreatGrid")).IsVisible);
            Assert.Equal(source, targets.Text);
            Assert.Equal(UiText.Current["StartScan"], scan.Content);
            PumpUntil(() => targets.IsKeyboardFocusWithin);
        }
        ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        ((Button)window.FindName("HomeResultsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        showAll.IsChecked = true;
        var retained = Assert.IsType<ThreatRow>(Assert.Single(((DataGrid)window.FindName("ThreatGrid")).Items.Cast<object>()));
        Assert.Equal(source, retained.Result.Path);
        showAll.IsChecked = false;
        foreach (var locale in new[] { 1, 0 })
        {
            language.SelectedIndex = locale;
            var elapsed = ((TextBlock)window.FindName("ScanElapsedText")).Text;
            var telemetry = ((TextBlock)window.FindName("TelemetryText")).Text;
            var progress = ((ProgressBar)window.FindName("ScanProgressBar")).Value;
            ((Button)window.FindName("NewScanButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            window.UpdateLayout();
            PumpUntil(() => ((RadioButton)window.FindName("CustomCard")).IsKeyboardFocused);
            VerifyScannerSurface(window, presentation: false, running: false);
            // Navigation and live translation must not expose the previous
            // scan's counters in setup or discard its report.
            language.SelectedIndex = 1 - locale;
            ((Button)window.FindName("NavSettingsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            ((Button)window.FindName("NavScanButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            window.UpdateLayout();
            VerifyScannerSurface(window, presentation: false, running: false);
            language.SelectedIndex = locale;
            Assert.True(((UniformGrid)window.FindName("ModeCards")).IsVisible);
            Assert.False(((DataGrid)window.FindName("ThreatGrid")).IsVisible);
            ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            ((Button)window.FindName("HomeResultsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            window.UpdateLayout();
            VerifyScannerSurface(window, presentation: true, running: false);
            Assert.Equal(elapsed, ((TextBlock)window.FindName("ScanElapsedText")).Text);
            Assert.Equal(telemetry, ((TextBlock)window.FindName("TelemetryText")).Text);
            Assert.Equal(progress, ((ProgressBar)window.FindName("ScanProgressBar")).Value);
            showAll.IsChecked = true;
            Assert.Same(retained, Assert.Single(((DataGrid)window.FindName("ThreatGrid")).Items.Cast<object>()));
            showAll.IsChecked = false;
        }
        Trace("Presented scan identity, repeat targets and fresh dropped-target setup verified in RU/EN");
    }

    private static void VerifyScannerSurface(MainWindow window, bool presentation, bool running)
    {
        Assert.Equal(0, ((TabControl)window.FindName("MainTabs")).SelectedIndex);
        foreach (var name in new[] { "ScanProgressCard", "ScanStatus", "TelemetryText", "ScanElapsedText", "ScanPercentText",
            "ThreatCountText", "SuspiciousCountText", "ScannedCountText", "ActiveModeBadge", "NewScanButton", "ThreatGrid" })
        {
            // Percent is intentionally hidden while discovery is indeterminate.
            if (name == "ScanPercentText" && running) continue;
            Assert.Equal(presentation, ((FrameworkElement)window.FindName(name)).IsVisible);
        }
        foreach (var name in new[] { "ModeCards", "ScanSetupExpander", "ScannerSetupActionHost" })
            Assert.Equal(!presentation, ((FrameworkElement)window.FindName(name)).IsVisible);
        var scan = (Button)window.FindName("ScanButton");
        Assert.Equal(!running, scan.IsVisible);
        Assert.Equal(presentation, ((Button)window.FindName("CancelButton")).IsVisible);
        Assert.Equal(presentation ? "ScannerActionHost" : "ScannerSetupActionHost", ((FrameworkElement)scan.Parent).Name);
        if (!running) AssertInside(scan, (FrameworkElement)window.Content);
    }

    private static void VerifyVaultInspectorPresentation(MainWindow window, VaultInspector inspector, ComboBox language, string screenshots)
    {
        var originalSize = new Size(window.Width, window.Height);
        var browser = inspector.OpenBrowser;
        var scroll = (ScrollViewer)inspector.FindName("EvidenceScroll");
        var virusTotal = (Button)inspector.FindName("VaultVirusTotalButton");
        try
        {
            Uri? opened = null;
            inspector.OpenBrowser = uri => opened = uri;
            Assert.True(virusTotal.IsEnabled);
            virusTotal.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert.Equal(VirusTotalClient.FileUri(((TextBox)inspector.FindName("InspectionMetadata")).Text), opened);
            inspector.OpenBrowser = _ => throw new System.ComponentModel.Win32Exception();
            virusTotal.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Assert.Equal(UiText.Current["VirusTotalBrowserFailed"], ((TextBlock)inspector.FindName("InspectionState")).Text);
            inspector.RefreshLanguage();
            ((Button)inspector.FindName("NavigateFindingsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            foreach (var size in new[] { new Size(1080, 760), new Size(1240, 880) })
            foreach (var locale in new[] { 1, 0 })
            {
                window.Width = size.Width; window.Height = size.Height;
                language.SelectedIndex = locale;
                PumpUntil(() => !inspector.IsLoading);
                window.UpdateLayout();
                scroll.ScrollToTop(); window.UpdateLayout();
                Assert.True(scroll.ViewportHeight >= 230, $"Evidence viewport is too small: {scroll.ViewportHeight}");
                foreach (var name in new[] { "CloseInspectorButton", "VaultVirusTotalButton", "InspectorSearchBox", "NavigateFindingsButton", "NavigateHexButton" })
                    AssertInside((FrameworkElement)inspector.FindName(name), inspector);
                Assert.Equal(UiText.Current["VirusTotalLookup"], virusTotal.Content);
                Assert.True(((Grid)inspector.FindName("VaultFactsRow")).IsVisible);
                Assert.True(((Grid)inspector.FindName("VaultDigestRow")).IsVisible);
                VerifyTextMenu((TextBox)inspector.FindName("InspectionMetadata"), ApplicationCommands.Copy, ApplicationCommands.SelectAll);
                AssertInside((FrameworkElement)inspector.FindName("FindingsSection"), scroll);
                // Jump straight from the first body to the final body. Native
                // UIA must scroll using the newly expanded HEX bounds.
                ClickElement(window, (Button)inspector.FindName("NavigateHexButton"));
                PumpUntil(() => scroll.VerticalOffset > 0);
                var hex = (TextBox)inspector.FindName("HexPreviewText");
                AssertInside((FrameworkElement)inspector.FindName("HexSection"), scroll);
                AssertInside(hex, scroll);
                ClickElement(window, (Button)inspector.FindName("NavigateFindingsButton"));
                PumpUntil(() => scroll.VerticalOffset == 0);
                foreach (var (buttonName, cardName, textName) in new[]
                {
                    ("NavigateYaraButton", "YaraCard", "YaraEvidenceText"),
                    ("NavigateParsersButton", "ParserCard", "ParserEvidenceText"),
                    ("NavigateIocsButton", "IocCard", "IocEvidenceText"),
                    ("NavigateHexButton", "HexCard", "HexPreviewText")
                })
                {
                    var button = (Button)inspector.FindName(buttonName);
                    ClickElement(window, button);
                    window.UpdateLayout();
                    Assert.Equal(UiText.Current["EvidenceSectionSelected"], AutomationProperties.GetItemStatus(button));
                    foreach (var name in new[] { "NavigateFindingsButton", "NavigateYaraButton", "NavigateParsersButton", "NavigateIocsButton", "NavigateHexButton" })
                    {
                        var shortcut = (Button)inspector.FindName(name);
                        var selected = ReferenceEquals(shortcut, button);
                        Assert.Equal(selected, Selector.GetIsSelected(shortcut));
                        Assert.Equal(selected ? UiText.Current["EvidenceSectionSelected"] : "", AutomationProperties.GetItemStatus(shortcut));
                        Assert.Equal(selected ? "#FF1A332B" : "#00FFFFFF", shortcut.Background.ToString());
                    }
                    AssertInside((FrameworkElement)inspector.FindName(cardName.Replace("Card", "Section")), scroll);
                    Assert.True(((TextBox)inspector.FindName(textName)).IsKeyboardFocusWithin);
                    if (cardName == "ParserCard")
                    {
                        var parserText = ((TextBox)inspector.FindName(textName)).Text;
                        Assert.Contains(locale == 0 ? "Объекты документа (pdf.objects):" : "pdf.objects:", parserText);
                    }
                    Capture(window, Path.Combine(screenshots, $"vault-{cardName}-{UiText.Current.Language}-{size.Width}.png"));
                    foreach (var other in new[] { "FindingsEvidenceText", "YaraEvidenceText", "ParserEvidenceText", "IocEvidenceText", "HexPreviewText" })
                    {
                        var body = (TextBox)inspector.FindName(other);
                        Assert.Equal(other == textName ? 240 : 0, body.MaxHeight);
                        Assert.Equal(other == textName, body.IsTabStop);
                    }
                }
                ((Button)inspector.FindName("NavigateFindingsButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                window.UpdateLayout();
                AssertInside((FrameworkElement)inspector.FindName("FindingsSection"), scroll);
                if (locale == 0)
                {
                    var localized = ((TextBox)inspector.FindName("FindingsEvidenceText")).Text;
                    Assert.Contains(UiText.Current["IndicatorDoubleExtensionTitle"], localized);
                    Assert.Contains(UiText.Current["VaultDoubleExtensionWhy"], localized);
                    Assert.DoesNotMatch("[a-zA-Z]", localized);
                }
                Capture(window, Path.Combine(screenshots, $"vault-inspector-{UiText.Current.Language}-{size.Width}.png"));
            }
        }
        finally
        {
            inspector.OpenBrowser = browser;
            language.SelectedIndex = 0;
            window.Width = originalSize.Width; window.Height = originalSize.Height;
            PumpUntil(() => !inspector.IsLoading);
            scroll.ScrollToTop(); window.UpdateLayout();
        }
    }

    private static void VerifyMillionFileCounters(MainWindow window, ComboBox language, string screenshots)
    {
        var original = new Size(window.Width, window.Height);
        try
        {
            window.Width = window.MinWidth; window.Height = window.MinHeight;
            foreach (var locale in new[] { 1, 0 })
            {
                language.SelectedIndex = locale;
                window.DisplayScanCounts(1_234_567, 12_345, 123_456);
                window.UpdateLayout();
                var card = (Border)window.FindName("ScanProgressCard");
                foreach (var name in new[] { "ScannedCountText", "ThreatCountText", "SuspiciousCountText" })
                {
                    var label = (TextBlock)window.FindName(name);
                    AssertInside(label, card);
                    Assert.Equal(TextWrapping.NoWrap, label.TextWrapping);
                    Assert.True(label.ActualHeight < 24);
                }
                var scanned = (TextBlock)window.FindName("ScannedCountText");
                Assert.Contains("1.2M", scanned.Text);
                Assert.Contains(1_234_567L.ToString("N0", System.Globalization.CultureInfo.GetCultureInfo(locale == 0 ? "ru-RU" : "en-US")),
                    Assert.IsType<string>(scanned.ToolTip));
                Assert.True(((ProgressBar)window.FindName("ScanProgressBar")).ActualWidth >= 90);
                Capture(window, Path.Combine(screenshots, $"scanner-million-{UiText.Current.Language}.png"));
            }
        }
        finally
        {
            language.SelectedIndex = 1; language.SelectedIndex = 0;
            window.Width = original.Width; window.Height = original.Height;
            window.UpdateLayout();
        }
    }

    private static void VerifyEmptyAndDamagedVault(MainWindow window, DataGrid grid, ComboBox language,
        string screenshots, string container, byte[] encoded)
    {
        var empty = (TextBlock)window.FindName("VaultEmptyText");
        var refresh = (Button)window.FindName("RefreshVaultButton");
        var inspector = (VaultInspector)window.FindName("InspectorDrawer");
        var original = new Size(window.Width, window.Height);
        var sizes = new[] { new Size(1080, 760), new Size(1240, 880) };
        foreach (var size in sizes)
        foreach (var locale in new[] { 1, 0 })
        {
            window.Width = size.Width; window.Height = size.Height;
            language.SelectedIndex = locale; window.UpdateLayout();
            Assert.True(empty.IsVisible && !grid.IsVisible && refresh.IsEnabled);
            Assert.False(((StackPanel)window.FindName("VaultActions")).IsVisible);
            Assert.Equal(UiText.Current["VaultEmpty"], empty.Text);
            AssertInside(empty, (FrameworkElement)window.Content);
            Capture(window, Path.Combine(screenshots, $"quarantine-empty-{UiText.Current.Language}-{size.Width}.png"));
        }
        var damaged = encoded.ToArray();
        damaged[^1] ^= 1;
        File.WriteAllBytes(container, damaged);
        ClickElement(window, refresh);
        PumpUntil(() => refresh.IsEnabled && grid.Items.Count == 1);
        var entry = Assert.IsType<VaultEntry>(grid.Items[0]);
        Assert.True(entry.PayloadHashMismatch);
        Assert.Null(grid.SelectedItem);
        Assert.True(grid.IsVisible && !empty.IsVisible);
        foreach (var size in sizes)
        foreach (var locale in new[] { 1, 0 })
        {
            window.Width = size.Width; window.Height = size.Height;
            language.SelectedIndex = locale; window.UpdateLayout();
            Assert.Equal(UiText.Current.Format("VaultInventoryPartial", "1", 1, 0), ((TextBlock)window.FindName("VaultInventoryText")).Text);
            var row = Assert.IsType<DataGridRow>(grid.ItemContainerGenerator.ContainerFromItem(entry));
            var labels = Descendants<TextBlock>(row).ToArray();
            Assert.Contains(labels, label => label.Text == entry.File);
            Assert.Contains(labels, label => label.Name == "VaultItemSize" && label.Text == "—");
            var status = Assert.Single(labels.Where(label => label.Name == "VaultItemStatus"));
            Assert.Equal(UiText.Current["VaultHashError"], status.Text);
            Assert.Equal(UiText.Current["VaultHashMismatch"], status.ToolTip);
            AssertInside(status, row);
            Capture(window, Path.Combine(screenshots, $"quarantine-damaged-{UiText.Current.Language}-{size.Width}.png"));
        }
        ClickRow(window, grid, entry);
        PumpUntil(() => inspector.IsVisible && !inspector.IsLoading);
        window.UpdateLayout();
        Assert.True(inspector.IsVisible);
        Assert.True(((Button)inspector.FindName("CloseInspectorButton")).IsKeyboardFocused);
        Assert.False(((Grid)inspector.FindName("VaultFactsRow")).IsVisible);
        Assert.False(((Grid)inspector.FindName("VaultDigestRow")).IsVisible);
        Assert.Equal(entry.File, ((TextBlock)inspector.FindName("VaultNameText")).Text);
        Assert.Equal(UiText.Current["VaultHashMismatch"], ((TextBlock)inspector.FindName("InspectionState")).Text);
        Assert.False(((TextBox)inspector.FindName("InspectionErrorText")).IsVisible);
        Assert.False(((ScrollViewer)inspector.FindName("EvidenceScroll")).IsVisible);
        foreach (var name in new[] { "InspectVaultButton", "RestoreVaultButton", "DeleteVaultButton" })
            Assert.False(((Button)window.FindName(name)).IsEnabled);
        foreach (var size in sizes)
        foreach (var locale in new[] { 1, 0 })
        {
            window.Width = size.Width; window.Height = size.Height;
            language.SelectedIndex = locale; window.UpdateLayout();
            Assert.Equal(UiText.Current["VaultHashMismatch"], ((TextBlock)inspector.FindName("InspectionState")).Text);
            Assert.Equal(UiText.Current["VaultContainer"], ((TextBlock)inspector.FindName("VaultPathText")).Text);
            AssertInside((CheckBox)inspector.FindName("ShowInspectionError"), inspector);
            Capture(window, Path.Combine(screenshots, $"vault-unverified-{UiText.Current.Language}-{size.Width}.png"));
        }
        Capture(window, Path.Combine(screenshots, "vault-unverified-ru.png"));
        ClickElement(window, (Button)inspector.FindName("CloseInspectorButton"));
        Assert.Equal(damaged, File.ReadAllBytes(container));
        window.Width = original.Width; window.Height = original.Height;
        Trace("Empty and damaged quarantine layouts, live translation and blocked actions verified");
    }

    private static void VerifyVaultPresentation(MainWindow window, DataGrid grid, VaultEntry entry, ComboBox language, string screenshots)
    {
        Assert.Equal(nameof(VaultEntry.QuarantinedAtUnixMs), grid.Columns[0].SortMemberPath);
        var originalSize = new Size(window.Width, window.Height);
        try
        {
            window.Width = 1240; window.Height = 880;
            foreach (var locale in new[] { 1, 0 })
            {
                language.SelectedIndex = locale;
                window.UpdateLayout(); PumpUntil(() => true); window.UpdateLayout();
                Assert.Equal(6, grid.Columns.Count);
                AssertDefaultColumnsFit(grid);
                var row = Assert.IsType<DataGridRow>(grid.ItemContainerGenerator.ContainerFromItem(entry));
                Assert.Contains(Descendants<TextBlock>(row), label => label.Text == FileInspectorWindow.DisplayIdentity(Path.GetFileName(entry.OriginalPath)));
                foreach (var value in new[] { entry.OriginalPath, entry.Sha256, entry.Timestamp })
                {
                    var label = Assert.Single(Descendants<TextBlock>(row).Where(label => label.Text == value));
                    Assert.Equal(value, label.ToolTip);
                    Assert.Equal(TextTrimming.CharacterEllipsis, label.TextTrimming);
                }
                AssertReadableLabels(grid);
                Assert.Equal(UiText.Current.Format("VaultInventory", "1", entry.Size),
                    ((TextBlock)window.FindName("VaultInventoryText")).Text);
                Capture(window, Path.Combine(screenshots, $"quarantine-{UiText.Current.Language}-1240.png"));
            }
            Capture(window, Path.Combine(screenshots, "quarantine-ru.png"));
            window.Width = window.MinWidth; window.Height = window.MinHeight;
            foreach (var locale in new[] { 1, 0 })
            {
                language.SelectedIndex = locale;
                window.UpdateLayout(); PumpUntil(() => true); window.UpdateLayout();
                var scroll = Descendants<ScrollViewer>(grid).First();
                AssertDefaultColumnsFit(grid);
                var row = Assert.IsType<DataGridRow>(grid.ItemContainerGenerator.ContainerFromItem(entry));
                var status = Assert.Single(Descendants<TextBlock>(row).Where(label => label.Text == UiText.Current["ContainedStatus"]));
                AssertInside(status, grid);
                AssertReadableLabels(row);
                var fullStatus = new TextBlock { Text = status.Text, FontFamily = status.FontFamily, FontSize = status.FontSize,
                    FontWeight = status.FontWeight };
                fullStatus.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                Assert.True(status.ActualWidth + 1 >= fullStatus.DesiredSize.Width, "The quarantine status must be readable without truncation.");
                grid.ScrollIntoView(entry, grid.Columns[^1]);
                window.UpdateLayout();
                var lastHeader = Descendants<DataGridColumnHeader>(grid).Single(header => ReferenceEquals(header.Column, grid.Columns[^1]));
                AssertInside(lastHeader, grid);
                foreach (var name in new[] { "RefreshVaultButton", "InspectVaultButton", "RestoreVaultButton", "DeleteVaultButton" })
                    AssertInside((FrameworkElement)window.FindName(name), (FrameworkElement)window.Content);
                scroll.ScrollToHorizontalOffset(0); window.UpdateLayout();
                var firstHeader = Descendants<DataGridColumnHeader>(grid).Single(header => ReferenceEquals(header.Column, grid.Columns[0]));
                AssertInside(firstHeader, grid);
                Capture(window, Path.Combine(screenshots, $"quarantine-{UiText.Current.Language}-1080.png"));
            }
        }
        finally
        {
            window.Width = originalSize.Width; window.Height = originalSize.Height;
            window.UpdateLayout();
        }
    }

    private static void VerifyResultFiltersAndActions(MainWindow window, DataGrid grid, ThreatRow review, string source)
    {
        grid.SelectedItem = review;
        var original = File.ReadAllBytes(review.Result.Path);
        var counts = ((TextBlock)window.FindName("ThreatCountText")).Text;
        ((RadioButton)window.FindName("ThreatsFilter")).IsChecked = true;
        Assert.Same(review, Assert.Single(grid.Items.Cast<ThreatRow>()));
        ((RadioButton)window.FindName("SuspiciousFilter")).IsChecked = true;
        Assert.Empty(grid.Items.Cast<object>());
        Assert.Equal(counts, ((TextBlock)window.FindName("ThreatCountText")).Text);
        ((RadioButton)window.FindName("AllFindingsFilter")).IsChecked = true;
        Assert.Equal(2, grid.Items.Count);
        Assert.Same(review, grid.SelectedItem);
        grid.ScrollIntoView(review, grid.Columns[0]); window.UpdateLayout();
        var selection = Descendants<CheckBox>(grid).Single(box => ReferenceEquals(box.DataContext, review));
        selection.IsChecked = true;
        Assert.True(review.IsActionSelected);
        var apply = (Button)window.FindName("ApplyActionsButton");
        Assert.True(apply.IsEnabled); // Selected actions remain explicit and quarantine still confirms.
        ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        window.UpdateLayout();
        Assert.False(grid.IsVisible);
        Assert.Equal(2, ((UniformGrid)window.FindName("ModeCards")).Columns);
        Assert.Null(window.FindName("ReportModeToggle"));
        ((Button)window.FindName("NavScanButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        window.UpdateLayout();
        Assert.True(apply.IsEnabled);
        Assert.Same(review, grid.SelectedItem);
        grid.ScrollIntoView(review, grid.Columns[3]); window.UpdateLayout();
        var action = Descendants<ComboBox>(grid).Single(box => ReferenceEquals(box.DataContext, review));
        action.SelectedIndex = 1;
        Assert.Equal(1, review.PendingAction);
        Assert.Equal(UiText.Current["ReportOnlyState"], review.State);
        ClickElement(window, apply);
        Assert.Equal(UiText.Current["IgnoreState"], review.State);
        Assert.False(review.IsActionSelected);
        Assert.Equal(original, File.ReadAllBytes(review.Result.Path));
        Assert.Equal("ordinary synthetic text", File.ReadAllText(source));
        review.StateKey = "ReportOnlyState";
        action.SelectedIndex = 0;
        Trace("Filters, preserved selection, Home layout and deferred batch-ignore verified");
    }

    private static void VerifyFileInspector(MainWindow window, DataGrid grid, ComboBox language, string screenshots, string source, TestDialogs dialogs)
    {
        Assert.True(grid.CanUserReorderColumns && grid.CanUserResizeColumns);
        var review = grid.Items.Cast<ThreatRow>().Single(row => row.Score > 0);
        var benign = grid.Items.Cast<ThreatRow>().Single(row => row.Result.Path == source);
        var original = File.ReadAllBytes(review.Result.Path);
        var fileColumn = grid.Columns[0];
        FileInspectorWindow Open(ThreatRow row)
        {
            window.ActiveFileInspector?.Close();
            grid.ScrollIntoView(row, fileColumn); window.UpdateLayout();
            var link = Descendants<Button>(grid).Single(button => button.Name == "InspectFileButton" && ReferenceEquals(button.DataContext, row));
            ClickElement(window, link);
            var inspector = Assert.IsType<FileInspectorWindow>(window.ActiveFileInspector);
            PumpUntil(() => !inspector.IsRendering);
            Assert.Same(row, grid.SelectedItem);
            Assert.Contains(row.Result.Path, ((TextBox)inspector.FindName("FileMetadata")).Text);
            Assert.Empty(window.OwnedWindows);
            Assert.False(grid.IsVisible);
            return inspector;
        }
        var left = window.Left; var top = window.Top;
        window.Left = 0; window.Top = 0;
        try
        {
            foreach (var index in new[] { 0, 1 })
            {
                language.SelectedIndex = index;
                window.UpdateLayout();
                VerifyAssetLayout(window, grid, review, benign, screenshots);
                VerifyResultClickGuards(window, grid, review, benign);
                DragColumn(window, grid);
                VerifyColumnResize(window, grid, grid.Columns[2]);
                var order = grid.Columns.Select(column => column.DisplayIndex).ToArray();
                grid.ScrollIntoView(review, grid.Columns[2]); window.UpdateLayout();
                var keyboardRow = Assert.IsType<DataGridRow>(grid.ItemContainerGenerator.ContainerFromItem(review));
                var input = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(window), 0, Key.Enter) { RoutedEvent = Keyboard.PreviewKeyDownEvent };
                Descendants<DataGridCell>(keyboardRow).Single(cell => cell.Column == grid.Columns[2]).RaiseEvent(input);
                Assert.True(input.Handled);
                var inspector = Assert.IsType<FileInspectorWindow>(window.ActiveFileInspector);
                PumpUntil(() => !inspector.IsRendering);
                inspector.Close();
                inspector = Open(review);
                VerifyBackNavigation(window, (Button)inspector.FindName("CloseFileInspectorButton"));
                if (index == 0) VerifyVirusTotalControls(window, inspector, review.Result, benign.Result);
                Assert.Equal(review.Result.Hashes!.Sha256, ((TextBox)inspector.FindName("FileHashText")).Text);
                Assert.True(((Button)inspector.FindName("QuarantineFileButton")).IsEnabled);
                ((Button)inspector.FindName("SkipFileButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Equal(UiText.Current["IgnoreState"], review.State);
                Assert.Equal(original, File.ReadAllBytes(review.Result.Path));
                review.StateKey = "ReportOnlyState";
                if (index == 0)
                {
                    dialogs.AcceptConfirmation = false;
                    ((Button)inspector.FindName("QuarantineFileButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    Assert.Equal(original, File.ReadAllBytes(review.Result.Path));
                    Assert.Equal(UiText.Current["ReportOnlyState"], review.State);
                    dialogs.AcceptConfirmation = true;
                }
                AssertReadableLabels(inspector);
                AssertPrimaryContrast(inspector);
                var previousSize = new Size(window.Width, window.Height);
                window.Width = 1080; window.Height = 760; window.UpdateLayout();
                AssertReadableLabels(inspector);
                VerifyFactCardAlignment(inspector);
                Assert.True(((TabControl)inspector.FindName("FileEvidenceTabs")).ActualHeight > 100);
                window.Width = previousSize.Width; window.Height = previousSize.Height; window.UpdateLayout();
                VerifyFactCardAlignment(inspector);
                Assert.True(((Button)inspector.FindName("CopyHashButton")).IsEnabled);
                Assert.Contains("yara.inert_review_marker", ((TextBox)inspector.FindName("FileYaraText")).Text);
                Assert.Contains("example.test", ((TextBox)inspector.FindName("FileIocsText")).Text);
                Assert.Contains(UiText.Current["PublisherUnavailable"], ((TextBlock)inspector.FindName("PublisherValue")).Text);
                Assert.Equal(UiText.Current["UnsignedLabel"], ((TextBlock)inspector.FindName("DigitalSignatureValue")).Text);
                Assert.Equal(UiText.Current["StartupAbsent"], ((TextBlock)inspector.FindName("StartupValue")).Text);
                Assert.True(((StackPanel)inspector.FindName("MitreSummary")).IsVisible);
                Assert.Equal(new[] { "T1036.007" }, ((ItemsControl)inspector.FindName("MitreChips")).Items.Cast<string>());
                Assert.True(((ProgressBar)inspector.FindName("YaraIocMatchesProgress")).Value > 0);
                Assert.Equal(4, ((UniformGrid)inspector.FindName("EvidenceBars")).Columns);
                var tabs = (TabControl)inspector.FindName("FileEvidenceTabs");
                Assert.Equal(5, tabs.Items.Count);
                foreach (TabItem tab in tabs.Items)
                {
                    ((ISelectionItemProvider)new TabItemAutomationPeer(tab, new TabControlAutomationPeer(tabs)).GetPattern(PatternInterface.SelectionItem)).Select();
                    window.UpdateLayout();
                    Assert.True(tab.IsSelected);
                    var header = Assert.Single(Descendants<ContentPresenter>(tab));
                    var headerOrigin = header.TranslatePoint(new Point(), tab);
                    var tabSize = new Size(tab.ActualWidth, tab.ActualHeight);
                    Assert.True(tab.Focus()); window.UpdateLayout();
                    Assert.Equal(tabSize, new Size(tab.ActualWidth, tab.ActualHeight));
                    Assert.Equal(headerOrigin, header.TranslatePoint(new Point(), tab));
                    Assert.True(((FrameworkElement)tab.Content).ActualHeight > 60);
                    foreach (var text in Descendants<TextBox>((FrameworkElement)tab.Content))
                    {
                        Assert.True(text.IsReadOnly && !text.IsUndoEnabled);
                        text.SelectAll(); Assert.Equal(text.Text, text.SelectedText);
                    }
                }
                Assert.Contains(UiText.Current["PreviewSnapshotOnly"], ((TextBox)inspector.FindName("FilePreviewText")).Text);
                Assert.Contains(Descendants<TextBlock>((UniformGrid)inspector.FindName("EvidenceBars")),
                    label => label.Text == UiText.Current["FactStructure"]);
                Assert.Equal(UiText.Current["PeImportsTab"], ((TabItem)tabs.Items[2]).Header);
                Assert.DoesNotContain("PE", UiText.Current["FactStructure"], StringComparison.OrdinalIgnoreCase);
                language.SelectedIndex = 1 - index;
                PumpUntil(() => !inspector.IsRendering);
                Assert.Equal(4, tabs.SelectedIndex);
                Assert.Contains(UiText.Current["Score"], ((TextBox)inspector.FindName("FileMetadata")).Text);
                Assert.Equal(UiText.Current["BackToResults"], ((Button)inspector.FindName("CloseFileInspectorButton")).Content);
                language.SelectedIndex = index; PumpUntil(() => !inspector.IsRendering);
                tabs.SelectedIndex = 0; window.UpdateLayout();
                var observations = (ItemsControl)inspector.FindName("SummaryObservations");
                var labels = Descendants<TextBlock>(observations).Where(label => label.Name == "SummaryObservationText").ToArray();
                Assert.Equal(Math.Min(6, review.Result.Findings.Count), labels.Length);
                Assert.All(labels, label => Assert.False(string.IsNullOrWhiteSpace(label.Text)));
                Assert.Contains(labels, label => label.Text.Contains("yara.inert_review_marker", StringComparison.Ordinal));
                Capture(window, Path.Combine(screenshots, "file-inspector-" + UiText.Current.Language + ".png"));
                ((Button)inspector.FindName("CloseFileInspectorButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Null(window.ActiveFileInspector);
                var staleBrowserOpened = false;
                inspector.OpenBrowser = _ => staleBrowserOpened = true;
                ((Button)inspector.FindName("VirusTotalButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.False(staleBrowserOpened);
                Assert.True(grid.IsVisible);
                Assert.Equal(order, grid.Columns.Select(column => column.DisplayIndex));
                Assert.Same(review, grid.SelectedItem);
                Trace("Inspector back and i18n verified: " + UiText.Current.Language);
                inspector = Open(benign);
                Assert.Equal(Visibility.Collapsed, ((StackPanel)inspector.FindName("MitreSummary")).Visibility);
                Assert.Equal(UiText.Current["NoEvidence"], ((TextBox)inspector.FindName("FileFindingsText")).Text);
                Assert.Equal(0, ((ProgressBar)inspector.FindName("YaraIocMatchesProgress")).Value);
                inspector.Close();
                grid.ScrollIntoView(review, grid.Columns[3]); window.UpdateLayout();
                var action = Descendants<ComboBox>(grid).Single(box => ReferenceEquals(box.DataContext, review));
                var state = review.State;
                Trace("Testing deferred ignore action: " + UiText.Current.Language);
                action.SelectedIndex = 1;
                Assert.Equal(1, review.PendingAction);
                PumpUntil(() => true);
                Assert.Equal(1, review.PendingAction);
                Assert.Null(window.ActiveFileInspector);
                Assert.Equal(state, review.State); // Choosing an action never mutates a file.
                var apply = Descendants<Button>(grid).Single(button => button.Name == "QuarantineResultButton" && ReferenceEquals(button.DataContext, review));
                ClickElement(window, apply);
                Assert.Equal(UiText.Current["IgnoreState"], review.State);
                ClickElement(window, apply);
                Assert.Equal(state, review.State);
                action.SelectedIndex = 0;
                Trace("Deferred ignore action verified: " + UiText.Current.Language);
                Assert.Equal(original, File.ReadAllBytes(review.Result.Path));
            }
            // A new inspection after close must not retain event handlers or
            // depend on the source still existing on disk.
            var benignBytes = File.ReadAllBytes(benign.Result.Path);
            try
            {
                File.WriteAllText(benign.Result.Path, "changed ordinary text");
                var changed = Open(benign);
                Assert.Equal(UiText.Current["FileFactsChanged"], ((TextBlock)changed.FindName("DigitalSignatureValue")).Text);
                Assert.Equal(UiText.Current["FileFactsUnavailable"], ((TextBlock)changed.FindName("StartupValue")).Text);
                changed.Close();
            }
            finally { File.WriteAllBytes(benign.Result.Path, benignBytes); }
            var restored = Open(benign);
            Assert.Equal(UiText.Current["UnsignedLabel"], ((TextBlock)restored.FindName("DigitalSignatureValue")).Text);
            Assert.Equal(UiText.Current["StartupAbsent"], ((TextBlock)restored.FindName("StartupValue")).Text);
            restored.Close();
            Trace("Reopened file inspection refreshed metadata after source change and restoration");
            var reopened = Open(review);
            var mappedSnapshot = new FileResult { Path = "synthetic-capabilities.exe", Score = 35, Severity = "Suspicious",
                Status = new() { Kind = "scanned" }, Findings = [
                    new() { Engine = "pe-imports", RuleId = "pe.imports.process_hollowing" },
                    new() { Engine = "pe-imports", RuleId = "pe.imports.remote_thread_injection" }] };
            reopened.ShowFile(mappedSnapshot);
            PumpUntil(() => !reopened.IsRendering);
            window.UpdateLayout();
            var chips = (ItemsControl)reopened.FindName("MitreChips");
            Assert.Equal(new[] { "T1055", "T1055.012" }, chips.Items.Cast<string>());
            Assert.True(((StackPanel)reopened.FindName("MitreSummary")).IsVisible);
            Assert.All(Descendants<TextBlock>(chips), label => Assert.True(label.IsVisible));
            Assert.Contains(UiText.Current["MitreLimit"], ((TextBlock)reopened.FindName("MitreNotice")).Text);
            AssertReadableLabels(reopened);
            Capture(window, Path.Combine(screenshots, "file-inspector-mitre-" + UiText.Current.Language + ".png"));
            var longSnapshot = new FileResult { Path = new string('x', 4000), Status = new() { Kind = "skipped", Reason = "inert size limit" },
                Findings = Enumerable.Range(0, 100_000).Select(i => new Finding { Engine = "signature-rules", RuleId = "yara.inert_" + i, Explanation = "inert evidence" }).ToList() };
            reopened.ShowFile(longSnapshot);
            reopened.ShowFile(benign.Result);
            language.SelectedIndex = 1; language.SelectedIndex = 0;
            PumpUntil(() => !reopened.IsRendering);
            Assert.Contains(benign.Result.Path, ((TextBox)reopened.FindName("FileMetadata")).Text);
            Assert.Equal(Visibility.Collapsed, ((StackPanel)reopened.FindName("MitreSummary")).Visibility);
            Assert.Equal(UiText.Current["NoEvidence"], ((TextBox)reopened.FindName("FileFindingsText")).Text);
            reopened.ShowFile(longSnapshot);
            PumpUntil(() => !reopened.IsRendering);
            Assert.Contains(UiText.Current["FileEvidenceLimited"], ((TextBox)reopened.FindName("FileYaraText")).Text);
            Assert.Equal(UiText.Current["FileEvidenceLimited"], ((TextBlock)reopened.FindName("FileEvidenceState")).Text);
            Assert.Contains(UiText.Current["AccessDetailsInReport"], ((TextBox)reopened.FindName("FileMetadata")).Text);
            Assert.Equal("inert size limit", longSnapshot.Status.Reason);
            Assert.Equal(UiText.Current["InspectorStatusExplanation"], ((TextBlock)reopened.FindName("FileVerdictExplanation")).Text);
            Assert.Equal(UiText.Current["InspectorIncompleteVerdict"], ((TextBlock)reopened.FindName("FileVerdictLabel")).Text);
            Assert.Contains($"{UiText.Current["Score"]}: {UiText.Current["Unavailable"]}", ((TextBox)reopened.FindName("FileMetadata")).Text);
            Assert.DoesNotContain("0/100", ((TextBox)reopened.FindName("FileMetadata")).Text);
            Assert.False(((Button)reopened.FindName("CopyHashButton")).IsEnabled);
            // Both the engine's analysis cap and the UI's display cap must
            // remain visible, including after live translation on this window.
            longSnapshot.Intelligence.SectionsTruncated = true;
            reopened.ShowFile(benign.Result);
            reopened.ShowFile(longSnapshot);
            foreach (var languageIndex in new[] { 1, 0 })
            {
                language.SelectedIndex = languageIndex;
                PumpUntil(() => !reopened.IsRendering);
                var limits = ((TextBlock)reopened.FindName("FileEvidenceState")).Text;
                Assert.Contains(UiText.Current["EvidenceLimited"], limits);
                Assert.Contains(UiText.Current["FileEvidenceLimited"], limits);
                Assert.Equal(UiText.Current["InspectorIncompleteVerdict"], ((TextBlock)reopened.FindName("FileVerdictLabel")).Text);
            }
            reopened.ShowFile(new FileResult { Path = "inert signed snapshot", Score = 0, Status = new() { Kind = "scanned" },
                Intelligence = new() { CertificateSha256 = [new string('b', 64)], Sections = [new() { Name = "ordinary section" }] } });
            PumpUntil(() => !reopened.IsRendering);
            Assert.Equal(0, ((ProgressBar)reopened.FindName("DigitalSignatureProgress")).Value);
            Assert.Equal(UiText.Current["FileFactsUnavailable"], ((TextBlock)reopened.FindName("DigitalSignatureValue")).Text);
            Assert.Equal(0, ((ProgressBar)reopened.FindName("StructuralIndicatorsProgress")).Value);
            Assert.Equal(UiText.Current["PublisherUnavailable"], ((TextBlock)reopened.FindName("PublisherValue")).Text);
            Assert.Equal(UiText.Current["InspectorCleanExplanation"], ((TextBlock)reopened.FindName("FileVerdictExplanation")).Text);
            foreach (var present in new[] { false, true })
            {
                reopened.ShowFile(new FileResult { Path = "inert certificate table snapshot", Status = new() { Kind = "scanned" },
                    Intelligence = new() { FormatSummary = [new() { Name = "pe.certificate_present", Value = present.ToString() }] } });
                PumpUntil(() => !reopened.IsRendering);
                Assert.Equal(0, ((ProgressBar)reopened.FindName("DigitalSignatureProgress")).Value);
                Assert.Equal(UiText.Current["FileFactsUnavailable"], ((TextBlock)reopened.FindName("DigitalSignatureValue")).Text);
                Assert.Equal(UiText.Current["PublisherUnavailable"], ((TextBlock)reopened.FindName("PublisherValue")).Text);
            }
            reopened.ShowFile(new FileResult { Path = "inert partial scan", Status = new() { Kind = "scanned" },
                Findings = [new() { Engine = "signature-rules", RuleId = "rules.analysis.limit", Explanation = "inert analysis budget diagnostic" }] });
            PumpUntil(() => !reopened.IsRendering);
            Assert.Equal(0, ((ProgressBar)reopened.FindName("YaraIocMatchesProgress")).Value);
            Assert.Equal(UiText.Current.Format("YaraIocCount", 0, 0, 0), ((TextBlock)reopened.FindName("YaraIocMatchesValue")).Text);
            Assert.Equal(UiText.Current["EvidenceLimited"], ((TextBlock)reopened.FindName("FileEvidenceState")).Text);
            Assert.Equal(UiText.Current.Format("InspectorPartialExplanation", 0), ((TextBlock)reopened.FindName("FileVerdictExplanation")).Text);
            Assert.Contains(UiText.Current["InspectorAnalysisLimitWhy"], ((TextBox)reopened.FindName("FileYaraText")).Text);
            foreach (var unsupported in new[] { false, true })
            {
                var partial = new FileResult { Path = "inert incomplete format snapshot", Score = unsupported ? 0 : 10,
                    Status = new() { Kind = "scanned" }, Findings = [new() { Engine = "pdf",
                        RuleId = unsupported ? "pdf.analysis.unsupported" : "pdf.analysis.malformed", Offset = 0x321 }] };
                reopened.ShowFile(partial);
                foreach (var languageIndex in new[] { 1, 0 })
                {
                    language.SelectedIndex = languageIndex;
                    PumpUntil(() => !reopened.IsRendering);
                    Assert.Equal(UiText.Current["InspectorParserIncomplete"], ((TextBlock)reopened.FindName("FileEvidenceState")).Text);
                    Assert.Equal(UiText.Current.Format("InspectorPartialExplanation", partial.Score),
                        ((TextBlock)reopened.FindName("FileVerdictExplanation")).Text);
                    Assert.Equal(unsupported ? 0 : 1, ((ProgressBar)reopened.FindName("StructuralIndicatorsProgress")).Value);
                    var findings = ((TextBox)reopened.FindName("FileFindingsText")).Text;
                    Assert.Contains(UiText.Current[unsupported ? "InspectorUnsupportedWhy" : "InspectorMalformedWhy"], findings);
                    Assert.Contains("@ 0x321", findings);
                }
            }
            foreach (var kind in new[] { "skipped", "error" })
            {
                var incomplete = new ThreatRow(new FileResult { Status = new() { Kind = kind } });
                Assert.Equal(UiText.Current["Unavailable"], incomplete.ScoreLabel);
                Assert.False(incomplete.CanQuarantine);
            }
            Assert.Equal($"{review.Score}/100", review.ScoreLabel);
            reopened.ShowFile(new FileResult { Path = "inert fast scan snapshot", Score = 50, Status = new() { Kind = "scanned" },
                Findings = [new() { Engine = "fast-indicators", RuleId = "inert.fast", Offset = 0x100, Explanation = "inert local match" }] });
            PumpUntil(() => !reopened.IsRendering);
            Assert.Equal(1, ((ProgressBar)reopened.FindName("YaraIocMatchesProgress")).Value);
            Assert.Equal(UiText.Current.Format("YaraIocCount", 0, 1, 0), ((TextBlock)reopened.FindName("YaraIocMatchesValue")).Text);
            Assert.Contains("inert.fast @ 0x100", ((TextBox)reopened.FindName("FileYaraText")).Text);
            reopened.ShowFile(review.Result);
            reopened.Close(); // Closing also cancels an in-flight rendering.
            Assert.Equal(original, File.ReadAllBytes(review.Result.Path));
            Assert.Equal("ordinary synthetic text", File.ReadAllText(source));
        }
        finally
        {
            window.ActiveFileInspector?.Close();
            window.Left = left; window.Top = top;
            language.SelectedIndex = 0;
        }
    }

    [DllImport("user32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetKeyboardState([Out] byte[] state);

    [DllImport("user32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetKeyboardState(byte[] state);

    [DllImport("user32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint SendMessageW(nint window, uint message, nuint wparam, nint lparam);

    // Feed the real HWND input pipeline without depending on an interactive
    // desktop or moving the user's pointer. Restore this thread's button state
    // and release any unfinished drag even when an assertion fails.
    private sealed class WindowMouse : IDisposable
    {
        private readonly Window window;
        private readonly HwndSource source;
        private readonly byte[] keyboard = new byte[256];
        private readonly byte[] pressed;
        private readonly byte[] released;
        private readonly double left;
        private readonly double top;
        private Point last;
        private bool down;

        public WindowMouse(Window window)
        {
            this.window = window;
            source = Assert.IsType<HwndSource>(PresentationSource.FromVisual(window));
            Assert.True(GetKeyboardState(keyboard));
            // Keep physical modifiers and buttons out of this test thread's
            // synthetic gestures. Dispose restores the original state.
            pressed = new byte[256]; pressed[1] = 0x80;
            released = new byte[256];
            left = window.Left; top = window.Top;
            window.Left = 0; window.Top = 0;
            window.Activate();
            ActivateProvider();
            Mouse.Capture(null);
            window.UpdateLayout();
        }

        // A layout or focus change can deactivate the provider between the
        // initial window activation and the next gesture on a headless desktop.
        private void ActivateProvider()
        {
            SendMessageW(source.Handle, 0x0006, 1, 0); // WM_ACTIVATE / WA_ACTIVE
            SendMessageW(source.Handle, 0x0007, 0, 0); // WM_SETFOCUS
        }

        public Point Position(FrameworkElement element, Point offset) => source.CompositionTarget.TransformToDevice.Transform(element.TranslatePoint(offset, window));

        public void PressKey(Key key, bool alt = false)
        {
            var virtualKey = KeyInterop.VirtualKeyFromKey(key);
            var state = new byte[256];
            if (alt) state[0x12] = state[0xA4] = 0x80;
            state[virtualKey] = 0x80;
            Assert.True(SetKeyboardState(state));
            var context = alt ? 1 << 29 : 0;
            SendMessageW(source.Handle, alt ? 0x0104u : 0x0100u, (nuint)virtualKey, (nint)context);
            // Dispatch both halves before pumping. A physical mouse move
            // during Space can otherwise cancel the button's capture.
            state[virtualKey] = 0;
            Assert.True(SetKeyboardState(state));
            SendMessageW(source.Handle, alt ? 0x0105u : 0x0101u, (nuint)virtualKey,
                unchecked((nint)(context | (int)0xC0000000)));
            Assert.True(SetKeyboardState(keyboard));
            PumpUntil(() => true);
        }

        public void Send(uint message, Point point, bool buttonDown, bool drain = true)
        {
            // WPF ignores the first move when the physical pointer is outside
            // an inactive HWND. Subtree capture still hit-tests the real controls.
            if (message == 0x0200 && !buttonDown)
            {
                ActivateProvider();
                Assert.True(Mouse.Capture(window, CaptureMode.SubTree));
            }
            last = point; down = buttonDown;
            Assert.True(SetKeyboardState(buttonDown ? pressed : released));
            var coordinates = (nint)(((int)point.X & 0xffff) | (((int)point.Y & 0xffff) << 16));
            SendMessageW(source.Handle, message, buttonDown ? (nuint)1 : 0, coordinates);
            if (drain) PumpUntil(() => true);
        }

        public void Dispose()
        {
            try { if (down) Send(0x0202, last, false); }
            finally
            {
                Assert.True(SetKeyboardState(keyboard));
                Mouse.Capture(null);
                window.Left = left; window.Top = top;
            }
        }
    }

    private static void ClickRow(Window window, DataGrid grid, object item)
    {
        using var mouse = new WindowMouse(window);
        grid.ScrollIntoView(item, grid.Columns.OrderBy(column => column.DisplayIndex).First());
        window.UpdateLayout();
        Descendants<ScrollViewer>(grid).First().ScrollToHorizontalOffset(0);
        PumpUntil(() => true);
        window.UpdateLayout();
        var row = Assert.IsType<DataGridRow>(grid.ItemContainerGenerator.ContainerFromItem(item));
        var point = mouse.Position(row, new Point(12, row.ActualHeight / 2));
        mouse.Send(0x0200, point, false, drain: false);
        // Observe the immediate busy state before an asynchronous inspection
        // can finish on a fast machine. SendMessage dispatches these controls
        // synchronously; the assertions below own the next dispatcher pump.
        mouse.Send(0x0201, point, true, drain: false);
        mouse.Send(0x0202, point, false, drain: false);
    }

    private static void ClickElement(Window window, FrameworkElement element)
    {
        window.UpdateLayout();
        Assert.True(element.IsVisible && element.IsEnabled);
        var button = Assert.IsType<Button>(element);
        var peer = UIElementAutomationPeer.CreatePeerForElement(button) ?? new ButtonAutomationPeer(button);
        var invoke = Assert.IsAssignableFrom<IInvokeProvider>(peer.GetPattern(PatternInterface.Invoke));
        invoke.Invoke();
        PumpUntil(() => true);
    }

    private static void ClickResultCell(Window window, DataGrid grid, ThreatRow row, DataGridColumn column)
    {
        grid.ScrollIntoView(row, column); window.UpdateLayout();
        PumpUntil(() => true); window.UpdateLayout();
        var cell = Descendants<DataGridCell>(grid).Single(value => ReferenceEquals(value.Column, column) && ReferenceEquals(value.DataContext, row));
        // Route input from the rendered cell's content through the real WPF
        // row. Links are also invoked through UI Automation in Open(). Native
        // messages can be dropped on a headless desktop after a thumb drag.
        var target = Assert.IsAssignableFrom<UIElement>(cell.Content);
        target.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left) { RoutedEvent = Mouse.PreviewMouseDownEvent });
        target.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left) { RoutedEvent = Mouse.PreviewMouseUpEvent });
        PumpUntil(() => true);
    }

    private static void VerifyResultClickGuards(MainWindow window, DataGrid grid, ThreatRow review, ThreatRow benign)
    {
        var height = window.Height;
        try
        {
            window.Height = 1000;
            grid.ScrollIntoView(review, grid.Columns[2]); window.UpdateLayout();
            UIElement Target(ThreatRow row) => Assert.IsAssignableFrom<UIElement>(Descendants<DataGridCell>(grid)
                .Single(cell => ReferenceEquals(cell.Column, grid.Columns[2]) && ReferenceEquals(cell.DataContext, row)).Content);
            void Send(UIElement target, RoutedEvent routedEvent) => target.RaiseEvent(
                new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left) { RoutedEvent = routedEvent });
            var first = Target(review);
            var second = Target(benign);
            // Releasing a header/scrollbar drag over a row is not a click.
            Send(first, Mouse.PreviewMouseUpEvent);
            Assert.Null(window.ActiveFileInspector);
            var header = Descendants<DataGridColumnHeader>(grid).Single(value => ReferenceEquals(value.Column, grid.Columns[2]));
            Send(header, Mouse.PreviewMouseDownEvent);
            Send(first, Mouse.PreviewMouseUpEvent);
            Assert.Null(window.ActiveFileInspector);
            var link = Descendants<Button>(grid).Single(value => value.Name == "InspectFileButton"
                && ReferenceEquals(value.DataContext, review));
            // Crossing between a link/action button and a row must not turn
            // either half of the gesture into a whole-row activation.
            Send(link, Mouse.PreviewMouseDownEvent);
            Send(first, Mouse.PreviewMouseUpEvent);
            Assert.Null(window.ActiveFileInspector);
            Send(first, Mouse.PreviewMouseDownEvent);
            Send(link, Mouse.PreviewMouseUpEvent);
            Assert.Null(window.ActiveFileInspector);
            // Leaving and returning to the same row cancels the gesture even
            // when no intermediate move reaches the grid (for example during
            // capture by another window or when crossing a screen edge).
            Send(first, Mouse.PreviewMouseDownEvent);
            grid.RaiseEvent(new MouseEventArgs(Mouse.PrimaryDevice, 0) { RoutedEvent = Mouse.MouseLeaveEvent });
            Send(first, Mouse.PreviewMouseUpEvent);
            Assert.Null(window.ActiveFileInspector);
            // A press on one row and release on another must only select.
            Send(first, Mouse.PreviewMouseDownEvent);
            Send(second, Mouse.PreviewMouseUpEvent);
            Assert.Null(window.ActiveFileInspector);
            // Losing the pressed button cancels the pending gesture too.
            Send(first, Mouse.PreviewMouseDownEvent);
            first.RaiseEvent(new MouseEventArgs(Mouse.PrimaryDevice, 0) { RoutedEvent = Mouse.PreviewMouseMoveEvent });
            Send(first, Mouse.PreviewMouseUpEvent);
            Assert.Null(window.ActiveFileInspector);
            // Use the same live routed input as ClickResultCell: native row
            // messages can be dropped by WPF on a headless desktop. Header
            // dragging/resizing remains covered through the HWND pipeline.
            ClickResultCell(window, grid, review, grid.Columns[2]);
            var inspector = Assert.IsType<FileInspectorWindow>(window.ActiveFileInspector);
            PumpUntil(() => !inspector.IsRendering);
            Assert.Equal(review.Result.Path, ((TextBlock)inspector.FindName("FileIdentityText")).Text);
            inspector.Close();
        }
        finally { window.Height = height; window.UpdateLayout(); }
        Trace("Row click/drag guards verified: " + UiText.Current.Language);
    }

    private static void VerifyAssetLayout(MainWindow window, DataGrid grid, ThreatRow review, ThreatRow benign, string screenshots)
    {
        var width = window.Width; var height = window.Height;
        var selected = grid.SelectedItem;
        var displayOrder = grid.Columns.Select(column => column.DisplayIndex).ToArray();
        try
        {
            for (var index = 0; index < grid.Columns.Count; index++) grid.Columns[index].DisplayIndex = index;
            foreach (var size in new[] { new Size(1080, 760), new Size(1240, 880) })
            {
                window.Width = size.Width; window.Height = size.Height; window.UpdateLayout();
                // Let native column measurement finish before checking the rendered viewport.
                PumpUntil(() => true); window.UpdateLayout();
                var setup = (Expander)window.FindName("ScanSetupExpander");
                Assert.False(setup.IsVisible);
                Assert.False(((UniformGrid)window.FindName("ModeCards")).IsVisible);
                Assert.True(((Border)window.FindName("ActiveModeBadge")).IsVisible);
                var newScan = (Button)window.FindName("NewScanButton");
                Assert.True(newScan.IsVisible && newScan.IsEnabled);
                var viewport = Descendants<ScrollContentPresenter>(grid).First();
                Assert.True(viewport.ActualHeight >= grid.RowHeight, $"Full result row must fit at {size}: {viewport.ActualHeight}");
                Assert.False(((TextBox)window.FindName("TargetsBox")).IsVisible);
                AssertDefaultColumnsFit(grid);
                AssertReadableLabels(grid);
                Assert.DoesNotContain(Descendants<TextBlock>(grid).Where(label => label.IsVisible && label.TemplatedParent is null),
                    label => label.Text.Contains('\n') || label.Text.Contains('\r'));
                AssertInside((Button)window.FindName("ScanButton"), (FrameworkElement)window.Content);
                AssertInside((Button)window.FindName("ApplyActionsButton"), (FrameworkElement)window.Content);
                AssertInside((Button)window.FindName("ExportButton"), (FrameworkElement)window.Content);
                Assert.Empty(Descendants<Image>(window));
                grid.ScrollIntoView(review, grid.Columns[0]); window.UpdateLayout();
                var row = Assert.IsType<DataGridRow>(grid.ItemContainerGenerator.ContainerFromItem(review));
                var check = Descendants<CheckBox>(row).Single();
                var icon = Descendants<System.Windows.Shapes.Path>(row).Single(path => path.Name == "ResultSeverityIcon");
                var filename = Descendants<TextBlock>(row).Single(label => label.Name == "ResultFileName");
                var preview = Descendants<TextBlock>(row).Single(label => label.Name == "ResultEvidenceText");
                Assert.Equal(review.Evidence, preview.Text);
                Assert.True(preview.IsVisible);
                Assert.Contains("yara.inert_review_marker", preview.Text);
                Assert.True(check.TranslatePoint(new Point(check.ActualWidth, 0), row).X <= icon.TranslatePoint(new Point(), row).X);
                Assert.True(icon.TranslatePoint(new Point(icon.ActualWidth, 0), row).X <= filename.TranslatePoint(new Point(), row).X);
                Assert.InRange(Math.Abs(check.TranslatePoint(new Point(0, check.ActualHeight / 2), row).Y
                    - icon.TranslatePoint(new Point(0, icon.ActualHeight / 2), row).Y), 0, 1);
                var surface = Assert.IsType<SolidColorBrush>(row.Background).Color;
                Assert.InRange(Math.Abs(surface.G - surface.R), 0, 16); // Neutral selection, never the old green band.
                var signer = Descendants<Border>(row).Single(border => border.Name == "ResultSignerPill");
                var risk = Descendants<Border>(row).Single(border => border.Name == "ResultRiskPill");
                Assert.True(signer.TranslatePoint(new Point(), row).X > filename.TranslatePoint(new Point(), row).X);
                Assert.True(risk.TranslatePoint(new Point(), row).X > signer.TranslatePoint(new Point(), row).X);
                AssertInside(Descendants<Button>(row).Single(button => button.Name == "ResultDetailsButton"), grid);
                var badge = Assert.Single(Descendants<TextBlock>(signer));
                var fullBadge = new TextBlock { Text = badge.Text, FontFamily = badge.FontFamily, FontSize = badge.FontSize };
                fullBadge.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                Assert.True(fullBadge.DesiredSize.Width <= badge.ActualWidth + 1, "Signer badges must remain fully readable.");
                var action = Descendants<ComboBox>(row).Single(box => box.Name == "ResultActionBox");
                var apply = Descendants<Button>(row).Single(button => button.Name == "QuarantineResultButton");
                var applyIcon = Assert.IsType<System.Windows.Shapes.Path>(apply.Content);
                Assert.NotNull(applyIcon.Data);
                Assert.Null(applyIcon.Effect);
                Assert.Equal(UiText.Current["ApplyAction"], AutomationProperties.GetName(apply));
                AssertInside(applyIcon, apply);
                var pending = action.SelectedIndex;
                try
                {
                    for (var index = 0; index < action.Items.Count; index++)
                    {
                        action.SelectedIndex = index;
                        window.UpdateLayout();
                        var label = Assert.Single(Descendants<TextBlock>(action).Where(text => text.IsVisible && text.Text.Length > 0));
                        var measured = new TextBlock { Text = label.Text, FontFamily = label.FontFamily,
                            FontSize = label.FontSize, FontWeight = label.FontWeight };
                        measured.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                        Assert.True(measured.DesiredSize.Width <= label.ActualWidth + 1,
                            $"Action label must fit at {size} / {UiText.Current.Language}: {label.Text} needs {measured.DesiredSize.Width}, has {label.ActualWidth}.");
                        AssertInside(label, action);
                    }
                }
                finally { action.SelectedIndex = pending; window.UpdateLayout(); }
                Capture(window, Path.Combine(screenshots, $"results-{UiText.Current.Language}-{size.Width}.png"));
            }
            Assert.Same(selected, grid.SelectedItem);
            ClickElement(window, (Button)window.FindName("NewScanButton"));
            window.UpdateLayout();
            Assert.True(((UniformGrid)window.FindName("ModeCards")).IsVisible);
            Assert.True(((Expander)window.FindName("ScanSetupExpander")).IsVisible);
            Assert.False(grid.IsVisible);
            Assert.Equal(2, grid.Items.Count);
            Assert.Same(selected, grid.SelectedItem);
            // Starting another scan is unnecessary: restore the presentation by
            // returning to the report through its explicit Home command.
            ((Button)window.FindName("NavHomeButton")).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            ClickElement(window, (Button)window.FindName("HomeResultsButton"));
            window.UpdateLayout();
        }
        finally
        {
            foreach (var index in Enumerable.Range(0, displayOrder.Length).OrderBy(index => displayOrder[index]))
                grid.Columns[index].DisplayIndex = displayOrder[index];
            window.Width = width; window.Height = height; window.UpdateLayout();
        }
    }

    private static void VerifyVirusTotalControls(MainWindow window, FileInspectorWindow inspector, FileResult review, FileResult benign)
    {
        var keyBox = (PasswordBox)window.FindName("VirusTotalKeyBox");
        var save = (Button)window.FindName("SaveSettingsButton");
        var browser = (Button)inspector.FindName("VirusTotalButton");
        var lookup = (Button)inspector.FindName("VirusTotalLinkButton");
        var status = (TextBlock)inspector.FindName("VirusTotalStatus");
        var link = (Button)inspector.FindName("VirusTotalLinkButton");
        Uri? opened = null;
        inspector.OpenBrowser = uri => opened = uri;
        var calls = 0;
        inspector.VirusTotalQuery = (hash, key, _) =>
        {
            calls++;
            Assert.Equal(review.Hashes!.Sha256, hash);
            Assert.Equal("LocalTestKey", key);
            return Task.FromResult(new VirusTotalResult(3, 72));
        };
        Assert.Equal(0, calls);
        ClickElement(window, browser);
        Assert.Equal(VirusTotalClient.FileUri(review.Hashes!.Sha256), opened);
        Assert.Equal(0, calls);
        keyBox.Password = "LocalTestKey"; save.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        inspector.RefreshVirusTotal();
        opened = null;
        ClickElement(window, browser);
        Assert.Equal(VirusTotalClient.FileUri(review.Hashes!.Sha256), opened);
        Assert.Equal(0, calls);
        ClickElement(window, lookup);
        PumpUntil(() => lookup.IsEnabled);
        Assert.Equal(1, calls);
        Assert.Equal(UiText.Current.Format("VirusTotalRatio", 3, 72), status.Text);
        Assert.True(link.IsVisible);
        opened = null;
        ClickElement(window, browser);
        Assert.Equal(VirusTotalClient.FileUri(review.Hashes.Sha256), opened);
        inspector.VirusTotalQuery = (_, _, _) => Task.FromException<VirusTotalResult>(new VirusTotalException("VirusTotalRateLimited"));
        ClickElement(window, lookup);
        PumpUntil(() => lookup.IsEnabled);
        Assert.Equal(UiText.Current["VirusTotalRateLimited"], status.Text);
        Assert.True(link.IsVisible);
        // An older response must not leak into a newly selected file.
        var delayed = new TaskCompletionSource<VirusTotalResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        CancellationToken queryToken = default;
        inspector.VirusTotalQuery = (_, _, token) => { queryToken = token; return delayed.Task; };
        ClickElement(window, lookup);
        Assert.False(lookup.IsEnabled);
        inspector.ShowFile(benign);
        Assert.True(queryToken.IsCancellationRequested);
        delayed.SetResult(new(9, 72));
        PumpUntil(() => lookup.IsEnabled && !inspector.IsRendering);
        Assert.Equal("", status.Text);
        Assert.True(link.IsVisible);
        inspector.ShowFile(review); PumpUntil(() => !inspector.IsRendering);
        keyBox.Password = ""; save.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Trace("VirusTotal browser lookup, API ratio, retry and stale-response cancellation verified");
    }

    private static void VerifyFactCardAlignment(FileInspectorWindow inspector)
    {
        var cards = (UniformGrid)inspector.FindName("EvidenceBars");
        var bars = Descendants<ProgressBar>(cards).ToArray();
        Assert.Equal(4, bars.Length);
        var baselines = bars.Select(bar => bar.TranslatePoint(new Point(0, bar.ActualHeight), cards).Y).ToArray();
        Assert.InRange(baselines.Max() - baselines.Min(), 0, 1);
        Assert.All(cards.Children.Cast<FrameworkElement>(), card => AssertInside(card, cards));
        Assert.Equal(0, ((ProgressBar)inspector.FindName("StartupProgress")).Value);
        Assert.Empty(Descendants<Image>(inspector));
    }

    private static void AssertInside(FrameworkElement element, FrameworkElement container)
    {
        var position = element.TranslatePoint(new Point(), container);
        Assert.InRange(position.X, -1, container.ActualWidth);
        Assert.InRange(position.Y, -1, container.ActualHeight);
        Assert.True(position.X + element.ActualWidth <= container.ActualWidth + 1);
        Assert.True(position.Y + element.ActualHeight <= container.ActualHeight + 1);
    }

    private static void VerifyColumnResize(MainWindow window, DataGrid grid, DataGridColumn column)
    {
        Trace("Starting real column resize: " + grid.Name + " / " + UiText.Current.Language);
        var originalWidth = column.Width;
        var originalOrder = grid.Columns.Select(value => value.DisplayIndex).ToArray();
        var scroll = Descendants<ScrollViewer>(grid).First();
        Assert.Equal(ScrollBarVisibility.Auto, ScrollViewer.GetHorizontalScrollBarVisibility(grid));
        Assert.All(grid.Columns, value => Assert.True(value.MinWidth >= (grid.Name == "VaultGrid" && ReferenceEquals(value, grid.Columns[2]) ? 80 : 100),
            "Every column needs a readable hard minimum."));
        try
        {
            DragResize(400);
            Assert.True(column.ActualWidth >= column.MinWidth + 200, $"The rating column must actually grow during the drag: width {column.ActualWidth}, minimum {column.MinWidth}.");
            window.UpdateLayout();
            Assert.True(scroll.ScrollableWidth > 100, "Wide columns must overflow horizontally instead of squashing their neighbors.");
            scroll.ScrollToRightEnd(); PumpUntil(() => true); window.UpdateLayout();
            Assert.True(scroll.HorizontalOffset > 0);
            Assert.All(grid.Columns, value => Assert.True(value.ActualWidth >= value.MinWidth - 1));
            foreach (var header in Descendants<DataGridColumnHeader>(grid).Where(value => value.Column is not null))
            {
                var label = Descendants<TextBlock>(header).First();
                Assert.Equal(TextWrapping.NoWrap, label.TextWrapping);
                Assert.True(label.ActualHeight < 30, "Headers must stay on one line after resizing.");
            }
            foreach (var button in Descendants<Button>(grid).Where(button => button.Name is "QuarantineResultButton" or "IgnoreResultButton"))
            {
                Assert.True(button.ActualWidth >= 32);
                Assert.True(button.ActualHeight < 35, "Action labels must never wrap letter by letter.");
            }
            DragResize(-1000);
            Assert.InRange(column.ActualWidth, column.MinWidth - 1, column.MinWidth + 1);
            Assert.Equal(originalOrder, grid.Columns.Select(value => value.DisplayIndex));
            Assert.Null(window.ActiveFileInspector); // Header input never opens file details.
        }
        finally
        {
            column.Width = originalWidth;
            scroll.ScrollToHorizontalOffset(0); window.UpdateLayout();
        }
        Trace("Column resize completed: " + grid.Name);

        void DragResize(double distance)
        {
            using var mouse = new WindowMouse(window);
            grid.ScrollIntoView(grid.Items[0], column); window.UpdateLayout();
            PumpUntil(() => true);
            var header = Descendants<DataGridColumnHeader>(grid).Single(value => ReferenceEquals(value.Column, column));
            var gripper = Assert.IsType<Thumb>(header.Template.FindName("PART_RightHeaderGripper", header));
            Assert.True(gripper.IsVisible);
            // WPF's header grip straddles the column boundary. Its exact
            // midpoint can hit the neighboring header after pixel rounding.
            // Press the interior quarter and verify the rendered hit target.
            var gripPoint = new Point(gripper.ActualWidth / 4, gripper.ActualHeight / 2);
            var hit = window.InputHitTest(gripper.TranslatePoint(gripPoint, window)) as DependencyObject;
            Assert.True(IsWithin(hit, gripper), $"Resize input must hit the live thumb, not an adjacent header: {hit}.");
            var start = mouse.Position(gripper, gripPoint);
            mouse.Send(0x0200, start, false, drain: false);
            mouse.Send(0x0201, start, true, drain: false);
            Assert.True(gripper.IsDragging, $"Header grip did not capture: width {header.ActualWidth}, capture {Mouse.Captured}.");
            var finish = mouse.Position(gripper, new Point(gripPoint.X + distance, gripPoint.Y));
            mouse.Send(0x0200, finish, true, drain: false);
            mouse.Send(0x0202, finish, false);
            Assert.False(gripper.IsDragging);
            window.UpdateLayout();
        }

        static bool IsWithin(DependencyObject? element, DependencyObject parent)
        {
            while (element is not null)
            {
                if (ReferenceEquals(element, parent)) return true;
                element = VisualTreeHelper.GetParent(element);
            }
            return false;
        }
    }

    private static void DragColumn(MainWindow window, DataGrid grid)
    {
        Trace("Starting header drag: " + grid.Name + " / " + UiText.Current.Language);
        var selected = grid.SelectedItem;
        var widths = grid.Columns.Select(column => column.ActualWidth).ToArray();
        using var mouse = new WindowMouse(window);
        grid.ScrollIntoView(grid.Items[0], grid.Columns.OrderBy(column => column.DisplayIndex).First());
        window.UpdateLayout();
        Descendants<ScrollViewer>(grid).First().ScrollToHorizontalOffset(0);
        PumpUntil(() => true);
        window.UpdateLayout();
        var headers = Descendants<DataGridColumnHeader>(grid).Where(header => header.Column is not null).OrderBy(header => header.Column.DisplayIndex).ToArray();
        Assert.True(headers.Length >= 2);
        var from = headers[1]; var to = headers[0];
        var column = from.Column;
        var previous = column.DisplayIndex;
        var start = mouse.Position(from, new Point(from.ActualWidth / 2, from.ActualHeight / 2));
        var finish = mouse.Position(to, new Point(8, to.ActualHeight / 2));
        Trace($"Header coordinates {start} -> {finish}; display index {previous}");
        // Keep the gesture together. Pumping between captured moves lets WPF
        // resynchronize with the physical cursor on an unattended desktop.
        mouse.Send(0x0200, start, false, drain: false);
        mouse.Send(0x0201, start, true, drain: false);
        Assert.Same(from, Mouse.Captured);
        for (var step = 1; step <= 12; step++)
            mouse.Send(0x0200, new Point(start.X + (finish.X - start.X) * step / 12, finish.Y), true, drain: false);
        mouse.Send(0x0202, finish, false);
        Assert.Equal(0, column.DisplayIndex);
        Trace("Header drag completed: " + grid.Name + " / " + column.DisplayIndex);
        window.UpdateLayout();
        Assert.Equal(Enumerable.Range(0, grid.Columns.Count), grid.Columns.Select(c => c.DisplayIndex).Order());
        Assert.All(grid.Columns, c => Assert.True(double.IsFinite(c.ActualWidth) && c.ActualWidth > 0));
        Assert.Same(selected, grid.SelectedItem);
        for (var index = 0; index < widths.Length; index++)
            Assert.InRange(grid.Columns[index].ActualWidth, widths[index] - 1, widths[index] + 1);
        Assert.Null(window.ActiveFileInspector);
    }

    private static void VerifyInspectorSearch()
    {
        var drawer = new VaultInspector();
        var file = new FileResult { Findings = Enumerable.Range(0, 100_000).Select(i => new Finding
        { Engine = "signature-rules", RuleId = "yara.inert_" + i, Explanation = "ordinary evidence" }).ToList() };
        file.Intelligence = new()
        {
            Sections = [new() { Name = ".text", Size = 32 }],
            Disassembly = [new() { Format = "PE", Architecture = "x64", InstructionCount = 3 }],
            CertificateSha256 = [new string('a', 64)],
            Iocs = new() { Decoded = [new() { Transform = "base64", Depth = 1, Text = "inert decoded text" }] }
        };
        drawer.Show(new() { Entry = new() { OriginalPath = "inert fixture" }, PayloadVerified = true,
            Report = new() { Files = [file] } });
        var vaultLanguage = UiText.Current.Language;
        foreach (var language in new[] { "ru", "en", "ru" })
        {
            UiText.Current.Language = language;
            drawer.RefreshLanguage();
            PumpUntil(() => !drawer.IsFiltering);
            var parsers = ((TextBox)drawer.FindName("ParserEvidenceText")).Text;
            var iocs = ((TextBox)drawer.FindName("IocEvidenceText")).Text;
            Assert.Contains(language == "ru" ? "байт" : "bytes", parsers);
            Assert.Contains(language == "ru" ? "инструкций" : "instructions", parsers);
            Assert.Contains(language == "ru" ? "SHA-256 сертификата" : "Certificate SHA-256", parsers);
            Assert.Contains(language == "ru" ? "глубина" : "depth", iocs);
            if (language == "ru")
                foreach (var leak in new[] { "bytes", "instructions", "blocks", "edges", "Certificate", "depth", "parent" })
                    Assert.DoesNotContain(leak, parsers + iocs);
        }
        UiText.Current.Language = vaultLanguage;
        drawer.RefreshLanguage();
        PumpUntil(() => !drawer.IsFiltering);
        Assert.Null(drawer.FindName("OriginalDescriptionsBox"));
        var originalQuery = (TextBox)drawer.FindName("InspectorSearchBox");
        UiText.Current.Language = "ru"; drawer.RefreshLanguage();
        originalQuery.Text = "ordinary evidence";
        PumpUntil(() => !drawer.IsFiltering);
        Assert.Contains("yara.inert_0", ((TextBox)drawer.FindName("YaraEvidenceText")).Text);
        Assert.DoesNotContain("ordinary evidence", ((TextBox)drawer.FindName("YaraEvidenceText")).Text);
        UiText.Current.Language = "en"; drawer.RefreshLanguage();
        PumpUntil(() => !drawer.IsFiltering);
        Assert.Contains("ordinary evidence", ((TextBox)drawer.FindName("YaraEvidenceText")).Text);
        UiText.Current.Language = "ru"; drawer.RefreshLanguage();
        Assert.Empty(((TextBox)drawer.FindName("YaraEvidenceText")).Text);
        PumpUntil(() => !drawer.IsFiltering);
        Assert.DoesNotContain("ordinary evidence", ((TextBox)drawer.FindName("YaraEvidenceText")).Text);
        originalQuery.Clear(); UiText.Current.Language = vaultLanguage; drawer.RefreshLanguage();
        var query = (TextBox)drawer.FindName("InspectorSearchBox");
        var evidence = (TextBox)drawer.FindName("YaraEvidenceText");
        for (var i = 0; i < 10_000; i++) query.Text = "absent_" + i;
        query.Text = "INERT_99999";
        Assert.True(drawer.IsFiltering);
        Assert.Equal("", evidence.Text);
        var inputBeforeSearch = false;
        drawer.Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(() => inputBeforeSearch = drawer.IsFiltering));
        PumpUntil(() => !drawer.IsFiltering);
        Assert.True(inputBeforeSearch);
        Assert.Contains("yara.inert_99999", evidence.Text);
        Assert.DoesNotContain("yara.inert_99998", evidence.Text);
        var cachedEvidence = evidence.Text;
        drawer.RefreshLanguage();
        Assert.False(drawer.IsFiltering);
        Assert.Same(cachedEvidence, evidence.Text);
        query.Text = "  INERT_99999  ";
        Assert.False(drawer.IsFiltering); // Equivalent query reuses the bounded snapshot.
        Assert.Same(cachedEvidence, evidence.Text);
        query.Text = "absent";
        Assert.True(drawer.IsFiltering);
        Assert.Equal("", evidence.Text);
        query.Text = "INERT_99999";
        Assert.False(drawer.IsFiltering);
        PumpUntil(() => !drawer.IsFiltering);
        Assert.Same(cachedEvidence, evidence.Text);
        var clear = (Button)drawer.FindName("InspectorClearSearchButton");
        Assert.True(clear.IsEnabled);
        clear.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Assert.Equal("", query.Text);
        PumpUntil(() => !drawer.IsFiltering);
        Assert.False(clear.IsEnabled);
        Assert.Contains("yara.inert_0", evidence.Text);
        Assert.Contains(UiText.Current["FileEvidenceLimited"], evidence.Text);
        void Press(Key key) => query.RaiseEvent(new KeyEventArgs(Keyboard.PrimaryDevice,
            PresentationSource.FromVisual(Application.Current.MainWindow)!, 0, key) { RoutedEvent = Keyboard.PreviewKeyDownEvent });
        query.Text = "INERT_99999";
        var buttonEnter = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(Application.Current.MainWindow)!, 0, Key.Enter)
            { RoutedEvent = Keyboard.PreviewKeyDownEvent };
        clear.RaiseEvent(buttonEnter);
        Assert.False(buttonEnter.Handled); // Search must not swallow another button's keyboard activation.
        Press(Key.Enter);
        PumpUntil(() => !drawer.IsFiltering);
        Assert.Contains("yara.inert_99999", evidence.Text);
        var closed = 0;
        drawer.CloseRequested += (_, _) => closed++;
        Press(Key.Escape);
        Assert.Equal("", query.Text);
        Assert.Equal(0, closed);
        PumpUntil(() => !drawer.IsFiltering);
        Press(Key.Escape);
        Assert.Equal(1, closed);

        // Replacing the selected vault item clears evidence and invalidates
        // pending queries; no old result may repopulate a new item's drawer.
        query.Text = "absent";
        drawer.Loading(new() { OriginalPath = "next fixture" });
        Assert.Empty(query.Text);
        Assert.Equal(UiText.Current["VaultVerifying"], ((TextBlock)drawer.FindName("VaultStatusText")).Text);
        PumpUntil(() => !drawer.IsFiltering);
        Assert.Equal("", evidence.Text);
        Assert.Contains("next fixture", ((TextBlock)drawer.FindName("VaultNameText")).Text);
        drawer.Show(new() { Entry = new(), PayloadVerified = true, Report = new() { Files = [file] } });
        query.Text = "absent";
        drawer.Reset();
        Assert.Empty(query.Text);
        PumpUntil(() => !drawer.IsFiltering);
        Assert.Equal(Visibility.Collapsed, drawer.Visibility);
        Assert.Equal("", evidence.Text);
        Assert.Equal(100_000, file.Findings.Count);
        drawer.Show(new() { Entry = new(), PayloadVerified = true, Report = new() { Files = [file] } });
        Assert.Equal(Visibility.Visible, drawer.Visibility);
        PumpUntil(() => !drawer.IsFiltering);
        Assert.Contains("yara.inert_0", evidence.Text);
        drawer.Show(new() { Entry = new(), PayloadVerified = false, Report = new() { Files = [file] }, HexAscii = "unverified preview" });
        Assert.False(drawer.IsLoading);
        Assert.Equal(UiText.Current["InspectionUnverified"], ((TextBlock)drawer.FindName("InspectionState")).Text);
        Assert.Equal(UiText.Current["VaultUnverified"], ((TextBlock)drawer.FindName("VaultStatusText")).Text);
        Assert.Equal("", evidence.Text);
        Assert.Equal("", ((TextBox)drawer.FindName("HexPreviewText")).Text);
        Assert.False(query.IsEnabled);
        Assert.False(clear.IsEnabled);
        foreach (var name in new[] { "NavigateYaraButton", "NavigateParsersButton", "NavigateIocsButton", "NavigateHexButton" })
            Assert.False(((Button)drawer.FindName(name)).IsEnabled);
        var originalLanguage = UiText.Current.Language;
        UiText.Current.Language = originalLanguage == "ru" ? "en" : "ru";
        drawer.RefreshLanguage();
        Assert.Equal(UiText.Current["InspectionUnverified"], ((TextBlock)drawer.FindName("InspectionState")).Text);
        Assert.Equal(UiText.Current["VaultUnverified"], ((TextBlock)drawer.FindName("VaultStatusText")).Text);
        UiText.Current.Language = originalLanguage;
        drawer.Show(new() { Entry = new(), PayloadVerified = true, HexAscii = "ordinary preview" });
        Assert.Equal(UiText.Current["ContainedStatus"], ((TextBlock)drawer.FindName("VaultStatusText")).Text);
        Assert.True(((Button)drawer.FindName("NavigateHexButton")).IsEnabled);
        foreach (var name in new[] { "NavigateYaraButton", "NavigateParsersButton", "NavigateIocsButton" })
            Assert.False(((Button)drawer.FindName(name)).IsEnabled);
        Assert.False(query.IsEnabled);
        Assert.Equal("ordinary preview", ((TextBox)drawer.FindName("HexPreviewText")).Text);
        Assert.Equal(UiText.Current["EvidenceSectionSelected"], AutomationProperties.GetItemStatus((Button)drawer.FindName("NavigateHexButton")));
        Assert.Equal(240, ((TextBox)drawer.FindName("HexPreviewText")).MaxHeight);
        Assert.Equal(0, ((TextBox)drawer.FindName("FindingsEvidenceText")).MaxHeight);
        Assert.Equal(Visibility.Collapsed, ((Border)drawer.FindName("FindingsCard")).Visibility);
        Assert.Equal(Visibility.Visible, ((Border)drawer.FindName("HexCard")).Visibility);
        file.Findings.Add(new() { Engine = "format", RuleId = "inert.structure", Offset = 123,
            Explanation = "ordinary structural evidence" });
        drawer.Show(new() { Entry = new() { Sha256 = new string('a', 64) }, PayloadVerified = true, Report = new() { Files = [file] } });
        query.Text = "STRUCTURAL";
        PumpUntil(() => !drawer.IsFiltering);
        var findings = (TextBox)drawer.FindName("FindingsEvidenceText");
        Assert.DoesNotMatch("[a-zA-Z]", findings.Text);
        Assert.Contains(UiText.Current.Format("IndicatorByteOffset", 123), findings.Text);
        Assert.Contains("inert.structure @ 0x7b", ((TextBox)drawer.FindName("ParserEvidenceText")).Text);
        Assert.Contains(UiText.Current["InspectorObservationWhy"], findings.Text);
        Assert.DoesNotContain("ordinary structural evidence", findings.Text);
        UiText.Current.Language = "en"; drawer.RefreshLanguage();
        PumpUntil(() => !drawer.IsFiltering);
        Assert.Contains("ordinary structural evidence", findings.Text);
        UiText.Current.Language = "ru"; drawer.RefreshLanguage();
        PumpUntil(() => !drawer.IsFiltering);
        Assert.DoesNotContain("ordinary structural evidence", findings.Text);
        Assert.Equal(UiText.Current["NoEvidenceMatches"], evidence.Text);
        Assert.True(((Button)drawer.FindName("NavigateFindingsButton")).IsEnabled);
        Assert.True(((Button)drawer.FindName("VaultVirusTotalButton")).IsEnabled);
        Assert.True(findings.IsReadOnly && !findings.IsUndoEnabled);
        var replacement = new VaultEntry { File = "next.vq", OriginalPath = "next.txt", Sha256 = new string('b', 64) };
        drawer.Show(new() { Entry = replacement, PayloadVerified = true, Report = new() { Files = [file] } });
        PumpUntil(() => !drawer.IsFiltering);
        Assert.DoesNotContain("ordinary structural evidence", findings.Text);
        Assert.Empty(query.Text);
        Assert.Contains(UiText.Current["IndicatorObservationTitle"], findings.Text);
        Assert.DoesNotContain("inert.structure", findings.Text);
        Assert.Equal(UiText.Current["EvidenceSectionSelected"], AutomationProperties.GetItemStatus((Button)drawer.FindName("NavigateFindingsButton")));
        query.Text = "structural";
        PumpUntil(() => !drawer.IsFiltering);
        drawer.Show(new() { Entry = replacement, PayloadVerified = true, Report = new() { Files = [file] } });
        PumpUntil(() => !drawer.IsFiltering);
        Assert.DoesNotContain("ordinary structural evidence", findings.Text);
        Assert.Equal("structural", query.Text);
        Assert.Contains(UiText.Current["IndicatorObservationTitle"], findings.Text);
        Assert.Contains("inert.structure", ((TextBox)drawer.FindName("ParserEvidenceText")).Text);
        drawer.Fail("inert inspection error");
        Assert.Equal(UiText.Current["InspectionFailed"], ((TextBlock)drawer.FindName("InspectionState")).Text);
        var errorText = (TextBox)drawer.FindName("InspectionErrorText");
        Assert.Equal(Visibility.Collapsed, errorText.Visibility);
        Assert.Equal("inert inspection error", errorText.Text);
        Assert.True(errorText.IsReadOnly && !errorText.IsUndoEnabled);
        var errorToggle = (CheckBox)drawer.FindName("ShowInspectionError");
        errorToggle.IsChecked = true;
        Assert.Equal(Visibility.Visible, errorText.Visibility);
        drawer.Fail("next inspection error");
        Assert.False(errorToggle.IsChecked);
        Assert.Equal(Visibility.Collapsed, errorText.Visibility);
        Assert.Equal(UiText.Current["VaultUnverified"], ((TextBlock)drawer.FindName("VaultStatusText")).Text);
        Assert.False(((Button)drawer.FindName("NavigateHexButton")).IsEnabled);
        Assert.Equal("", ((TextBox)drawer.FindName("HexPreviewText")).Text);
        Assert.Empty(findings.Text);
        Assert.False(((Button)drawer.FindName("NavigateFindingsButton")).IsEnabled);
        Assert.False(((Button)drawer.FindName("VaultVirusTotalButton")).IsEnabled);
        drawer.Reset();
    }

    private static IEnumerable<T> Descendants<T>(DependencyObject root) where T : DependencyObject
    {
        for (var index = 0; index < VisualTreeHelper.GetChildrenCount(root); index++)
        {
            var child = VisualTreeHelper.GetChild(root, index);
            if (child is T match) yield return match;
            foreach (var descendant in Descendants<T>(child)) yield return descendant;
        }
    }

    private sealed class TestDialogs : IDesktopDialogs
    {
        public string ReportPath { get; set; } = "";
        public int Confirmations { get; private set; }
        public bool AcceptConfirmation { get; set; } = true;
        public bool Confirm(Window owner, string body, string title) { Confirmations++; return AcceptConfirmation; }
        public string? ChooseReportPath(Window owner) => ReportPath;
        public string? NetworkLogPath { get; set; }
        public string? ChooseNetworkLogPath(Window owner) => NetworkLogPath;
        public IReadOnlyList<string> Exclusions { get; set; } = [];
        public bool? FolderChoice { get; private set; }
        public IReadOnlyList<string> ChooseExclusions(Window owner, bool folders) { FolderChoice = folders; return Exclusions; }
    }

    private static void PumpUntil(Func<bool> done)
    {
        var frame = new DispatcherFrame();
        var started = DateTime.UtcNow;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(25) };
        var timedOut = false;
        timer.Tick += (_, _) =>
        {
            if (Application.Current?.Windows.OfType<EulaWindow>().FirstOrDefault() is { } dialog
                && dialog.FindName("AcceptButton") is Button accept)
            {
                var locale = UiText.Current.Language;
                foreach (var language in new[] { "ru", "en" })
                {
                    UiText.Current.Language = language;
                    Capture(dialog, Path.Combine(Path.GetDirectoryName(ClickThroughLog)!, $"eula-{language}.png"));
                }
                UiText.Current.Language = locale;
                accept.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            }
            timedOut = DateTime.UtcNow - started > TimeSpan.FromSeconds(15);
            if (done() || timedOut) frame.Continue = false;
        };
        timer.Start(); Dispatcher.PushFrame(frame); timer.Stop();
        Assert.False(timedOut, "Desktop operation did not finish.");
    }
}
