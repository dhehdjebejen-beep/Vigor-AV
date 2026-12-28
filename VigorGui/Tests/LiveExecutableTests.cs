using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows.Automation;
using VigorGui.Core;
using Xunit;
using Xunit.Abstractions;

namespace VigorGui.Tests;

public sealed class LiveExecutableTests(ITestOutputHelper output)
{
    [Fact]
    public async Task PublishedEngineUsesDesktopNativeBoundaryToProtectItsOwnDaclAndRetainsParentCancellation()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var start = new System.Diagnostics.ProcessStartInfo(LiveDesktop.EnginePath(application))
            { UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = application };
        start.Environment["VIGOR_PROCESS_HARDENING"] = "1";
        // The public CLI deliberately rejects port zero. Ask Windows for an
        // available loopback port instead of changing production validation.
        var reservation = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        reservation.Start();
        var port = ((System.Net.IPEndPoint)reservation.LocalEndpoint).Port;
        reservation.Stop();
        start.ArgumentList.Add("serve"); start.ArgumentList.Add("--port");
        start.ArgumentList.Add(port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        using var child = System.Diagnostics.Process.Start(start)!;
        var errors = child.StandardError.ReadToEndAsync();
        try
        {
            var ready = await child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20));
            Assert.True(ready is not null, "Engine exited before readiness: " + (child.HasExited ? await errors : "still running"));
            Assert.Contains("http://127.0.0.1:", ready);
            var descriptor = ProcessAccessGuard.Read(child.Handle);
            Assert.NotNull(descriptor);
            Assert.Equal(descriptor, ProcessAccessGuard.Harden(descriptor));
            foreach (var right in new uint[] { 1, 2, 8, 0x20, 0x40, 0x800 })
            {
                using var denied = LiveDesktop.OpenProcess(right, false, child.Id);
                Assert.True(denied.IsInvalid, $"Engine access 0x{right:x} must be denied.");
            }
            using var query = LiveDesktop.OpenProcess(0x1000, false, child.Id);
            Assert.False(query.IsInvalid);
            // The server deliberately does not consume the scan cancellation
            // pipe. Exercise the actual five-second fallback against a hardened
            // engine, retaining the launcher's existing termination handle.
            using var cancellation = new CancellationTokenSource();
            var cancellationTask = EngineClient.WatchCancellationAsync(child, cancellation.Token);
            cancellation.Cancel();
            await cancellationTask.WaitAsync(TimeSpan.FromSeconds(15));
            await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(child.HasExited);
        }
        finally
        {
            // The launcher's preexisting handle remains available for a stuck
            // child. Normal scans use the JSON cancellation pipe first.
            if (!child.HasExited) child.Kill();
            await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
        }
        Assert.DoesNotContain("DACL protection unavailable", await errors);
    }

    [Fact]
    public async Task PublishedDiagnosticsAuditRepairAndVerifySignaturesWithoutChangingHostOrOpeningAWindow()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var snapshot = Path.Combine(fixture.Path, "registry.vsh");
        // VIGSH1 length-delimited mock registry values, XOR masked at rest.
        var original = Convert.FromBase64String("VklHU0gxVlpaWjM0Pygudyg/LDM/LXlaWlp/CSMpLj83CDU1Ln8GKSMpLj83aWgGLyk/KDM0My50PyI/dl1aWlp4f2t4en9w");
        File.WriteAllBytes(snapshot, original);
        var reviewed = Digest(snapshot);
        var audit = await Run("--system-audit", "--fixture", fixture.Path);
        Assert.Equal(0, audit.Code);
        using (var json = JsonDocument.Parse(audit.Json))
        {
            Assert.Equal("review_required", json.RootElement.GetProperty("status").GetString());
            Assert.Equal("offline_fixture", json.RootElement.GetProperty("scope").GetString());
            Assert.Equal(reviewed, json.RootElement.GetProperty("sha256").GetString());
        }
        Assert.Equal(original, File.ReadAllBytes(snapshot));
        var refused = await Run("--system-repair", "--fixture", fixture.Path, "--expected-sha256", reviewed);
        Assert.Equal(2, refused.Code); Assert.Equal("", refused.Json);
        Assert.Equal(original, File.ReadAllBytes(snapshot));
        var repaired = await Run("--system-repair", "--fixture", fixture.Path, "--expected-sha256", reviewed, "--confirm");
        Assert.Equal(0, repaired.Code);
        using (var json = JsonDocument.Parse(repaired.Json))
        {
            Assert.Equal("healthy", json.RootElement.GetProperty("status").GetString());
            Assert.Equal(original, File.ReadAllBytes(json.RootElement.GetProperty("backup").GetString()!));
        }
        var signed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "cmd.exe");
        var before = Digest(signed);
        var signature = await Run("--verify-authenticode", signed);
        Assert.Equal(0, signature.Code);
        using (var json = JsonDocument.Parse(signature.Json))
        {
            Assert.Equal("valid", json.RootElement.GetProperty("status").GetString());
            Assert.Equal(before, json.RootElement.GetProperty("sha256").GetString(), ignoreCase: true);
            Assert.Contains(json.RootElement.GetProperty("signature_kind").GetString(), new[] { "embedded", "catalog" });
            Assert.Contains("revocation not checked", json.RootElement.GetProperty("policy").GetString());
            var signer = json.RootElement.GetProperty("signer");
            Assert.Contains("Microsoft", signer.GetProperty("name").GetString(), StringComparison.OrdinalIgnoreCase);
            Assert.Matches("^[a-f0-9]{64}$", signer.GetProperty("sha256").GetString()!);
        }
        Assert.Equal(before, Digest(signed));
        var network = await Run("--network-connections");
        Assert.Equal(0, network.Code);
        using (var json = JsonDocument.Parse(network.Json))
        {
            Assert.True(json.RootElement.GetProperty("complete").GetBoolean(), network.Json);
            Assert.NotEmpty(json.RootElement.GetProperty("connections").EnumerateArray());
        }
        var invalid = await Run("--verify-authenticode", fixture.Path);
        Assert.Equal(1, invalid.Code);
        using (var json = JsonDocument.Parse(invalid.Json))
            Assert.Equal("error", json.RootElement.GetProperty("status").GetString());
        Assert.False(File.Exists(Path.Combine(application, ".vigor", "settings.json")));
        output.WriteLine("Published CLI: isolated audit/confirmed repair/backup, catalog trust and structured error exit verified; no GUI settings created.");

        async Task<(int Code, string Json)> Run(params string[] args)
        {
            var start = new System.Diagnostics.ProcessStartInfo(LiveDesktop.EnginePath(application))
                { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = fixture.Path };
            foreach (var arg in args) start.ArgumentList.Add(arg);
            using var child = System.Diagnostics.Process.Start(start)!;
            var stdout = child.StandardOutput.ReadToEndAsync(); var stderr = child.StandardError.ReadToEndAsync();
            try
            {
                await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(25));
                output.WriteLine(await stderr);
                return (child.ExitCode, await stdout);
            }
            finally { if (!child.HasExited) { child.Kill(true); await child.WaitForExitAsync(); } }
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLink(string filename, string existing, nint reserved);

    [Fact]
    public void RealExecutableCompletesFirstLaunchScanVaultAndReportWorkflow()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var ordinary = fixture.Write("targets/обычный & safe.txt", "ordinary synthetic text");
        var source = fixture.Write("targets/notice.pdf.exe", "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Marker (VIGOR_REVIEW_MARKER) /URI (https://example.test/review) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF");
        var expectedSignature = AuthenticodeVerifier.Verify(source);
        var sourceHash = Digest(source);
        var rules = fixture.Write("reviewed.yar", "rule inert_review_marker { meta: severity = \"high\" strings: $a = \"VIGOR_REVIEW_MARKER\" condition: $a }\n"
            + string.Join("\n", Enumerable.Range(0, 13).Select(index =>
                $"rule inert_extra_{index} {{ strings: $a = \"VIGOR_REVIEW_MARKER\" condition: $a }}")));
        var settingsPath = Path.Combine(application, ".vigor", "settings.json");
        using (var ui = new LiveDesktop(application))
        {
            output.WriteLine("Live UI evidence: " + ui.EvidenceDirectory);
            ui.Record("Desktop SHA-256 " + Digest(Path.Combine(application, "VigorScanner.exe")));
            ui.Record("Engine SHA-256 " + Digest(LiveDesktop.EnginePath(application)));
            Assert.False(File.Exists(settingsPath));
            ui.Invoke(ui.Find("AcceptButton", TimeSpan.FromSeconds(60)));
            ui.VerifyWindowsHardening();
            ui.Until(() => ui.Find("ScanButton").Current.IsEnabled, "EULA acceptance and initialization");
            ui.VerifyWindowAppearance();
            AssertSettings(settingsPath, "ru");
            Assert.Equal("Сканирование", ui.Text("NavScanButton"));
            if (File.Exists(Path.Combine(application, "integrity.json")))
                Assert.Equal("Целостность пакета проверена по локальному манифесту.", ui.Text("IntegrityText"));
            ui.Record("Accepted real first-launch EULA; Russian default persisted");
            ui.RecordResources("Initialized desktop");

            VisitViews(ui, russian: true);
            VerifyNetworkView(ui);
            ui.Click("NavSettingsButton");
            VerifySettingsAccessibility(ui, settingsPath, "ru");
            ui.Language("English");
            ui.Until(() => ui.Text("LanguageLabelText") == "Interface language", "live English translation");
            VerifySettingsAccessibility(ui, settingsPath, "en");
            ui.VerifyWindowAppearance();
            AssertSettings(settingsPath, "en");
            VisitViews(ui, russian: false);
            ui.Click("NavSettingsButton");
            ui.Language("Русский");
            ui.Until(() => ui.Text("LanguageLabelText") == "Язык интерфейса", "live Russian translation");
            VerifySettingsAccessibility(ui, settingsPath, "ru");
            ui.VerifyWindowAppearance();
            AssertSettings(settingsPath, "ru");
            ui.Record("Visited all four views in RU and EN; switched RU -> EN -> RU in the same process");

            ui.ChooseExclusions(folders: false, path: null);
            Assert.Equal("", ui.Text("ExclusionsBox"));
            ui.ChooseExclusions(folders: false, ordinary);
            ui.ChooseExclusions(folders: true, Path.GetDirectoryName(ordinary)!);
            var selectedExclusions = ui.Text("ExclusionsBox");
            foreach (var folders in new[] { false, true })
            {
                ui.ChooseExclusions(folders, path: null);
                Assert.Equal(selectedExclusions, ui.Text("ExclusionsBox"));
            }
            ui.Click("SaveSettingsButton");
            ui.Until(() => new SettingsStore(Path.GetDirectoryName(settingsPath)!).Load().Exclusions.Count == 2, "persisted Explorer exclusions");
            Assert.Equal(new[] { ordinary, Path.GetDirectoryName(ordinary)! }, new SettingsStore(Path.GetDirectoryName(settingsPath)!).Load().Exclusions);
            ui.Set("ExclusionsBox", "");
            ui.Click("SaveSettingsButton");
            ui.Set("ThreadsBox", "2");
            ui.Set("MaxSizeBox", "32");
            ui.Toggle("AiBox");
            ui.Set("AiPathBox", rules);
            ui.Click("NavScanButton");
            foreach (var mode in new[] { "QuickCard", "FullCard" })
            {
                ui.Select(mode);
                Assert.True(ui.FindNow("TargetsBox") is null || ui.Find("TargetsBox").Current.IsOffscreen);
            }
            ui.Select("QuickCard");
            var quickClock = System.Diagnostics.Stopwatch.StartNew();
            ui.Click("ScanButton");
            // Real host processes/autoruns may be locked or disappear. Both
            // completed states are valid; cancelled/failed scans must not pass.
            // The host inventory and cold file reads vary independently of
            // control responsiveness. Keep a separate bounded scan deadline.
            ui.Until(() => (ui.Text("ScanStatus").StartsWith("Сканирование завершено", StringComparison.Ordinal)
                    || ui.Text("ScanStatus").StartsWith("Завершено с ошибками", StringComparison.Ordinal))
                && ui.Find("ScanButton").Current.IsEnabled, "live Quick Triage completion", TimeSpan.FromSeconds(90));
            Assert.False(ui.Find("CancelButton").Current.IsEnabled);
            ui.Record($"Completed a real Quick Triage scan through the published executable and native UI controls in {quickClock.Elapsed.TotalSeconds:F3}s; {ui.Text("TelemetryText")}");
            ui.Click("NewScanButton");
            ui.Select("CustomCard");
            Assert.False(ui.Find("TargetsBox").Current.IsOffscreen);
            ui.Set("TargetsBox", Path.GetDirectoryName(source)!);
            ui.Click("ScanButton");
            ui.Until(() => ui.Text("ScanStatus").StartsWith("Сканирование завершено", StringComparison.Ordinal)
                && ui.Find("ExportButton").Current.IsEnabled && ui.Find("ScanButton").Current.IsEnabled
                && ui.Text("TelemetryText").StartsWith("Файлов: 2 · пропущено: 0 · ошибок: 0", StringComparison.Ordinal), "actual engine scan completion");
            Assert.Equal(sourceHash, Digest(source));
            Assert.Equal("ordinary synthetic text", File.ReadAllText(ordinary));
            Assert.StartsWith("Файлов: 2 · пропущено: 0 · ошибок: 0", ui.Text("TelemetryText"));
            var grid = ui.Find("ThreatGrid");
            var row = ui.Wait(() => grid.FindFirst(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.DataItem)), "scored finding row");
            ((SelectionItemPattern)row.GetCurrentPattern(SelectionItemPattern.Pattern)).Select();
            var findingText = FindingText(row);
            Assert.Contains("yara.inert_review_marker", findingText);
            Assert.Contains("Просмотр ограничен.", findingText);
            Assert.DoesNotContain("yara.inert_extra_12", findingText);
            ui.Toggle("ShowAllBox");
            Assert.Single(((SelectionPattern)grid.GetCurrentPattern(SelectionPattern.Pattern)).Current.GetSelection());
            ui.Toggle("ShowAllBox");
            Assert.Single(((SelectionPattern)grid.GetCurrentPattern(SelectionPattern.Pattern)).Current.GetSelection());
            ui.Record("Selected finding remained selected when clean rows were shown and hidden");
            ui.Click("NavSettingsButton");
            ui.Language("English");
            ui.Click("NavScanButton");
            ui.Until(() => FindingText(row).Contains("Preview limited.", StringComparison.Ordinal), "live English result preview");
            Assert.DoesNotContain("Просмотр ограничен.", FindingText(row));
            ui.Click("NavSettingsButton");
            ui.Language("Русский");
            ui.Click("NavScanButton");
            ui.Until(() => FindingText(row).Contains("Просмотр ограничен.", StringComparison.Ordinal), "live Russian result preview");
            ui.Record("Bounded finding preview switched RU -> EN -> RU without losing the result selection or full export evidence");
            ui.RecordResources("Completed scan and result filtering");
            ui.Record("Custom folder scan completed through real engine; selected YARA finding; target bytes unchanged");

            // Cancel a streaming scan through the actual native controls.
            // Hard links keep the fixture at 128 MiB on disk while providing
            // enough streaming work for remote UIA to deliver the click even
            // on a fast machine. No extra payload buffers or copies are used.
            var cancellationDirectory = Path.Combine(fixture.Path, "cancel-stream");
            Directory.CreateDirectory(cancellationDirectory);
            var cancellationTarget = Path.Combine(cancellationDirectory, "source.bin");
            using (var large = File.Create(cancellationTarget)) large.SetLength(128L * 1024 * 1024);
            for (var index = 1; index < 128; index++)
                Assert.True(CreateHardLink(Path.Combine(cancellationDirectory, "inert-" + index + ".bin"), cancellationTarget, 0),
                    "Cannot create workspace-local synthetic scan link: " + Marshal.GetLastPInvokeError());
            var cancellationHash = Digest(cancellationTarget);
            ui.Click("NavSettingsButton");
            ui.Set("MaxSizeBox", "256");
            ui.Click("NavScanButton");
            ui.Click("NewScanButton");
            ui.Set("TargetsBox", cancellationDirectory);
            ui.Click("ScanButton");
            ui.Until(() => ui.Find("CancelButton").Current.IsEnabled, "cancellable streaming scan");
            Assert.False(ui.Find("ExportButton").Current.IsEnabled);
            Assert.False(ui.Find("ThreatGrid").Current.IsEnabled);
            ui.Click("CancelButton");
            // ScanButton is collapsed while cancellation finishes. Poll the
            // persistent status control so locating a hidden button cannot
            // shorten the operation's completion deadline to Find's deadline.
            ui.Until(() => ui.Text("ScanStatus") == "Отменено · результаты частичные.", "cancelled streaming scan completed");
            Assert.True(ui.Find("ScanButton").Current.IsEnabled);
            Assert.Equal("Отменено · результаты частичные.", ui.Text("ScanStatus"));
            Assert.False(ui.Find("CancelButton").Current.IsEnabled);
            Assert.Equal(128L * 1024 * 1024, new FileInfo(cancellationTarget).Length);
            Assert.Equal(cancellationHash, Digest(cancellationTarget));
            Assert.Equal(128, Directory.GetFiles(cancellationDirectory).Length);
            ui.Record("Cancelled real streaming scan; controls recovered, 128 inert hard links remained and their shared payload digest stayed unchanged");

            // Custom uses the fast Smart profile. Generate the report from a
            // subsequent Deep scan so it also contains structural PDF evidence.
            ui.Click("NewScanButton");
            ui.Select("DeepCard");
            ui.Set("TargetsBox", source);
            ui.Click("ScanButton");
            ui.Until(() => ui.Text("ScanStatus").StartsWith("Сканирование завершено", StringComparison.Ordinal)
                && ui.Text("TelemetryText").StartsWith("Файлов: 1 · пропущено: 0 · ошибок: 0", StringComparison.Ordinal)
                && ui.Find("ScanButton").Current.IsEnabled, "fresh Deep scan with PDF analysis");
            Assert.Equal(sourceHash, Digest(source));
            ui.Record("Deep file scan completed with structural analysis and unchanged source bytes");

            // Drive both branches of the real confirmation.
            ui.Click("QuarantineResultButton");
            ui.Confirm(yes: false);
            ui.Until(() => ui.Find("QuarantineResultButton").Current.IsEnabled, "declined quarantine dialog");
            Assert.Equal(sourceHash, Digest(source));
            using (File.Open(source, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                ui.Click("QuarantineResultButton");
                ui.Confirm(yes: true);
                var guidance = new UiText { Language = "ru" }["QuarantineLocked"];
                ui.Until(() => ui.FindNow("NoticeText") is { Current.IsOffscreen: false } notice
                    && notice.Current.Name == guidance && ui.Find("QuarantineResultButton").Current.IsEnabled,
                    "visible lock guidance and retryable action");
                ui.Record("Exclusive lock reported without closing the owner or marking the file quarantined");
            }
            Assert.Equal(sourceHash, Digest(source));
            ui.Click("QuarantineResultButton");
            ui.Confirm(yes: true);
            ui.Until(() => !File.Exists(source) && !ui.Find("QuarantineResultButton").Current.IsEnabled, "confirmed quarantine");
            var vault = Directory.GetFiles(Path.Combine(application, "Quarantine"), "*.vq");
            var container = Assert.Single(vault);
            var containerHash = Digest(container);
            Assert.Equal("VIGQ1", System.Text.Encoding.ASCII.GetString(File.ReadAllBytes(container), 0, 5));
            ui.Record("Declined then accepted native quarantine confirmation; only inert fixture contained");

            ui.Click("NavVaultButton");
            var vaultGrid = ui.Find("VaultGrid");
            var vaultRow = ui.Wait(() => vaultGrid.Current.IsEnabled && !vaultGrid.Current.IsOffscreen ? vaultGrid.FindFirst(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.DataItem)) : null, "loaded vault item");
            ((SelectionItemPattern)vaultRow.GetCurrentPattern(SelectionItemPattern.Pattern)).Select();
            ui.Until(() => ui.Text("InspectionState") == "SHA-256 проверен · файл остаётся в карантине"
                && ui.Text("EvidenceSearchState") == "", "verified in-vault inspector");
            Assert.Equal("В карантине", ui.Text("VaultStatusText"));
            Assert.Contains(sourceHash, ui.Text("InspectionMetadata"), StringComparison.OrdinalIgnoreCase);
            Assert.Contains("yara.inert_review_marker", ui.Text("YaraEvidenceText"));
            Assert.Contains("pdf.objects", ui.Text("ParserEvidenceText"));
            Assert.Contains("https://example.test/review", ui.Text("IocEvidenceText"));
            Assert.Contains("%PDF-1.7", ui.Text("HexPreviewText"));
            ui.Click("NavigateHexButton");
            var evidenceScroll = (ScrollPattern)ui.Find("EvidenceScroll").GetCurrentPattern(ScrollPattern.Pattern);
            ui.Until(() => evidenceScroll.Current.VerticalScrollPercent > 0, "navigated to contained hex preview");
            var hexPosition = evidenceScroll.Current.VerticalScrollPercent;
            ui.Click("NavigateYaraButton");
            ui.Until(() => evidenceScroll.Current.VerticalScrollPercent < hexPosition, "returned to YARA evidence");
            ui.Click("NavigateParsersButton");
            ui.Click("NavigateIocsButton");
            Assert.Equal(containerHash, Digest(container));
            ui.Record("Clicked all inspector evidence shortcuts without restoring or changing the container");
            ui.Set("InspectorSearchBox", "INERT_REVIEW");
            ui.Until(() => ui.Text("YaraEvidenceText").Contains("yara.inert_review_marker", StringComparison.Ordinal)
                && ui.Text("IocEvidenceText").StartsWith("Совпадений нет", StringComparison.Ordinal), "live evidence filtering");
            ui.Set("InspectorSearchBox", "EXAMPLE.TEST");
            ui.Until(() => ui.Text("IocEvidenceText").Contains("https://example.test/review", StringComparison.Ordinal)
                && ui.Text("YaraEvidenceText").StartsWith("Совпадений нет", StringComparison.Ordinal), "case insensitive IOC filter");
            var retainedIocs = ui.Text("IocEvidenceText");
            var retainedParsers = ui.Text("ParserEvidenceText");
            ui.Click("NavHelpButton");
            ui.Until(() => !ui.Find("ModesHelpTitleText").Current.IsOffscreen, "help while vault query is retained");
            ui.Click("NavVaultButton");
            ui.Until(() => ui.Text("EvidenceSearchState") == ""
                && ui.Text("IocEvidenceText") == retainedIocs, "reopened unchanged vault evidence");
            Assert.Equal(retainedParsers, ui.Text("ParserEvidenceText"));
            Assert.Equal("EXAMPLE.TEST", ui.Text("InspectorSearchBox"));
            Assert.Equal(containerHash, Digest(container));
            ui.Record("Revisited Help and vault with the same query and exact evidence; verified container bytes stayed unchanged");
            ui.Click("NavSettingsButton");
            ui.Language("English");
            ui.Click("NavVaultButton");
            ui.Until(() => ui.Text("EvidenceSearchState") == ""
                && ui.Text("YaraEvidenceText").StartsWith("No matches", StringComparison.Ordinal), "resumed English evidence search");
            Assert.Equal("EXAMPLE.TEST", ui.Text("InspectorSearchBox"));
            Assert.Contains("https://example.test/review", ui.Text("IocEvidenceText"));
            ui.Click("NavSettingsButton");
            ui.Language("Русский");
            ui.Click("NavVaultButton");
            ui.Until(() => ui.Text("EvidenceSearchState") == ""
                && ui.Text("YaraEvidenceText").StartsWith("Совпадений нет", StringComparison.Ordinal), "resumed Russian evidence search");
            ui.Record("Inspector search survived view changes and live translation without reopening the payload");
            ui.Click("InspectorClearSearchButton");
            ui.Until(() => ui.Text("InspectorSearchBox") == ""
                && !ui.Find("InspectorClearSearchButton").Current.IsEnabled, "clear-search button updated the query");
            ui.Until(() => ui.Text("YaraEvidenceText").Contains("yara.inert_review_marker", StringComparison.Ordinal), "clear evidence filter");
            Assert.False(File.Exists(source));
            Assert.Equal(containerHash, Digest(container));
            ui.Click("CloseInspectorButton");
            ui.Until(() => ui.FindNow("CloseInspectorButton") is not { } close || close.Current.IsOffscreen, "closed inspector before reopening");
            ui.Until(() => ui.Find("RestoreVaultButton").Current.IsEnabled
                && ui.Find("DeleteVaultButton").Current.IsEnabled, "vault actions restored after inspection");
            ui.Click("InspectVaultButton");
            ui.Until(() => ui.Text("InspectionState").StartsWith("SHA-256 проверен", StringComparison.Ordinal)
                && ui.Text("EvidenceSearchState") == "", "reopened inspector");
            ui.Click("CloseInspectorButton");
            ui.Until(() => ui.FindNow("CloseInspectorButton") is not { } close || close.Current.IsOffscreen, "closed reopened inspector");
            ui.Record("Inspected verified SHA-256, YARA, PDF, IOC and bounded hex evidence without restoring or modifying vault bytes");

            ui.Click("NavScanButton");
            var russianReport = Path.Combine(fixture.Path, "отчёт & safe.html");
            ui.SaveReport(russianReport);
            File.Copy(russianReport, Path.Combine(ui.EvidenceDirectory, "report-ru.html"));
            VerifyReport(russianReport, "ru", expectedSignature.Status);
            ui.Click("NavSettingsButton");
            ui.Language("English");
            ui.Click("NavScanButton");
            Assert.StartsWith("Files: 1 · skipped: 0 · errors: 0", ui.Text("TelemetryText"));
            var englishReport = Path.Combine(fixture.Path, "report-en.html");
            ui.SaveReport(englishReport);
            File.Copy(englishReport, Path.Combine(ui.EvidenceDirectory, "report-en.html"));
            VerifyReport(englishReport, "en", expectedSignature.Status);
            ui.Record("Exported RU and EN self-contained reports through real native Save dialogs; verified evidence and inert URLs");
            ui.RecordResources("Completed inspector and reports");

            ui.Click("NavVaultButton");
            ui.Until(() => ui.Text("InspectionState").StartsWith("SHA-256 verified", StringComparison.Ordinal), "English inspector");
            Assert.Contains(sourceHash, ui.Text("InspectionMetadata"), StringComparison.OrdinalIgnoreCase);
            ui.Click("CloseInspectorButton");
            vaultGrid = ui.Find("VaultGrid");
            Assert.Single(((SelectionPattern)vaultGrid.GetCurrentPattern(SelectionPattern.Pattern)).Current.GetSelection());
            ui.Click("RestoreVaultButton");
            ui.Confirm(yes: true);
            ui.Until(() => File.Exists(source), "confirmed restore");
            ui.Until(() => ui.Text("NoticeText").StartsWith("Restored and SHA-256 verified", StringComparison.Ordinal)
                && vaultGrid.Current.IsEnabled, "restore and vault refresh completion");
            Assert.Equal(sourceHash, Digest(source));
            Assert.Equal(containerHash, Digest(container));
            ui.Record("Restored inert fixture with explicit native confirmation; original digest preserved");
            ui.Close();
        }

        // A second actual process must retain acceptance and language, without
        // an EULA reappearing or depending on a developer's existing settings.
        AssertSettings(settingsPath, "en");
        using var reopened = new LiveDesktop(application);
        output.WriteLine("Reopen evidence: " + reopened.EvidenceDirectory);
        // Startup verifies the complete portable package before loading settings.
        // Allow the same cold-start budget as the first-launch EULA check.
        reopened.Until(() => reopened.Find("ScanButton").Current.IsEnabled,
            "persisted EULA on second launch", TimeSpan.FromSeconds(60));
        Assert.Null(reopened.FindNow("AcceptButton"));
        Assert.Equal("Scan", reopened.Text("NavScanButton"));
        reopened.VerifyWindowAppearance();
        AssertSettings(settingsPath, "en");
        reopened.Record("Second process retained EULA acceptance and English; no first-launch dialog");
        reopened.Close();
    }

    private static void VisitViews(LiveDesktop ui, bool russian)
    {
        foreach (var (button, content, ru, en) in new[]
        {
            ("NavScanButton", "ScanButton", "Сканирование", "Scan"),
            ("NavVaultButton", "RefreshVaultButton", "Карантин", "Quarantine"),
            ("NavDiagnosticsButton", "AuditSystemButton", "Система", "System"),
            ("NavSettingsButton", "LanguageBox", "Настройки", "Settings"),
            ("NavHelpButton", "ModesHelpTitleText", "Справка", "Help")
        })
        {
            Assert.Equal(russian ? ru : en, ui.Text(button));
            ui.Click(button);
            ui.Until(() => !ui.Find(content).Current.IsOffscreen, "visible view " + button);
        }
    }

    private static void VerifyNetworkView(LiveDesktop ui)
    {
        ui.Click("NavDiagnosticsButton");
        ui.Click("NetworkTile");
        ui.Until(() => !ui.Find("NetworkGrid").Current.IsOffscreen, "live network table");
        ui.Until(() => ui.Find("RefreshNetworkButton").Current.IsEnabled, "network refresh enabled");
        ui.Click("RefreshNetworkButton");
        ui.Until(() => ui.Text("DiagnosticsStatus").StartsWith("Последняя проверка:", StringComparison.Ordinal)
            && ui.Find("RefreshNetworkButton").Current.IsEnabled, "read-only live network audit");
        var count = ui.Text("NetworkCountText");
        ui.Set("NetworkSearchBox", "vigor-no-such-network-owner-122");
        ui.Until(() => ui.Text("NetworkCountText") == "Нет подключений по запросу" || ui.Text("NetworkCountText").Contains("0 из 0", StringComparison.Ordinal),
            "live network search");
        ui.Set("NetworkSearchBox", "");
        ui.Until(() => ui.Text("NetworkCountText") == count, "restored network snapshot");
        Assert.Equal("Записать логи IP", ui.Text("ExportNetworkLogButton"));
        var logPath = Path.Combine(ui.EvidenceDirectory, "ip-log.json");
        ui.SaveIpLog(logPath);
        using var json = JsonDocument.Parse(File.ReadAllText(logPath));
        Assert.Equal(1, json.RootElement.GetProperty("schema_version").GetInt32());
        Assert.Equal(JsonValueKind.Array, json.RootElement.GetProperty("connections").ValueKind);
        ui.Record("Read-only Network Connections table, refresh and search verified through the real executable");
    }

    private static void VerifySettingsAccessibility(LiveDesktop ui, string path, string language)
    {
        var labels = new UiText { Language = language };
        Assert.Equal(labels["LanguageLabel"], ui.Find("LanguageBox").Current.Name);
        Assert.Equal(labels["ThreadsLabel"], ui.Find("ThreadsBox").Current.Name);
        Assert.Equal(labels["MaxSizeLabel"], ui.Find("MaxSizeBox").Current.Name);
        var saved = File.ReadAllBytes(path);
        foreach (var (control, message) in new[] { ("ThreadsBox", "ThreadsValidation"), ("MaxSizeBox", "SizeValidation") })
        {
            var original = ui.Text(control);
            ui.Set(control, "0");
            ui.Click("SaveSettingsButton");
            ui.VerifySettingError(control, labels[message]);
            Assert.Equal(saved, File.ReadAllBytes(path));
            ui.Set(control, original);
        }
        ui.Record("Verified localized Settings names, errors and unchanged persisted values in " + language);
    }

    private static void AssertSettings(string path, string language)
    {
        using var json = JsonDocument.Parse(File.ReadAllText(path));
        Assert.True(json.RootElement.GetProperty("eula_accepted").GetBoolean());
        Assert.Equal(language, json.RootElement.GetProperty("language").GetString());
    }

    private static string FindingText(AutomationElement row) => string.Join("\n",
        row.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text))
            .Cast<AutomationElement>().Select(element => element.Current.Name));

    private static void VerifyReport(string path, string language, string signatureStatus)
    {
        var html = File.ReadAllText(path);
        Assert.Contains("lang=\"" + language + "\"", html);
        Assert.Contains("report-controls", html);
        Assert.Contains(language == "ru" ? "Издатель / подпись" : "Publisher / signature", html);
        Assert.Contains(language == "ru" ? "Автозапуск" : "Startup configuration", html);
        Assert.Contains(System.Net.WebUtility.HtmlEncode(ScanContextText.Signature(new FileSignature { Status = signatureStatus }, language)), html);
        Assert.Contains("yara.inert_review_marker", html);
        Assert.Contains("yara.inert_extra_12", html);
        Assert.Contains("pdf.objects", html);
        Assert.Contains("https://example.test/review", html);
        Assert.DoesNotContain("href=\"https://example.test", html);
        Assert.DoesNotContain("<script src=", html);
    }

    private static string Digest(string path)
    {
        using var input = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant();
    }
}
