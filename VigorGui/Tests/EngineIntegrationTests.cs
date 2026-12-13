using System.IO;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class EngineIntegrationTests
{
    private static string Executable => Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");

    [Fact]
    public async Task MultipleTargetsKeepAllProgressCountersMonotonicAndFinishAtReportTotals()
    {
        using var fixture = new FixtureDirectory();
        var first = fixture.Write("a/ordinary.txt", "ordinary synthetic text");
        var excluded = fixture.Write("a/excluded.txt", "not inspected");
        var locked = fixture.Write("b/locked.txt", "ordinary locked text");
        var last = fixture.Write("c/ordinary.txt", "ordinary final text");
        using var exclusive = new FileStream(locked, FileMode.Open, FileAccess.Read, FileShare.None);
        var telemetry = new List<ScanProgress>();
        var report = await new EngineClient(Executable, fixture.Path).ScanAsync(
            new(ScanMode.Custom, [Path.GetDirectoryName(first)!, Path.GetDirectoryName(locked)!, Path.GetDirectoryName(last)!],
                new() { Exclusions = [excluded] }), new Collector(telemetry), CancellationToken.None);
        Assert.Equal(2, report.Summary.Scanned);
        Assert.Equal(1, report.Summary.Skipped);
        Assert.Equal(1, report.Summary.Errors);
        Assert.True(telemetry.Count >= 2);
        for (var i = 1; i < telemetry.Count; i++)
        {
            Assert.True(telemetry[i].Scanned >= telemetry[i - 1].Scanned);
            Assert.True(telemetry[i].Skipped >= telemetry[i - 1].Skipped);
            Assert.True(telemetry[i].Errors >= telemetry[i - 1].Errors);
            Assert.True(telemetry[i].BytesScanned >= telemetry[i - 1].BytesScanned);
            Assert.True(telemetry[i].ElapsedMs >= telemetry[i - 1].ElapsedMs);
        }
        Assert.Equal(report.Summary.Scanned, telemetry[^1].Scanned);
        Assert.Equal(report.Summary.Skipped, telemetry[^1].Skipped);
        Assert.Equal(report.Summary.Errors, telemetry[^1].Errors);
        Assert.Equal(report.Summary.BytesScanned, telemetry[^1].BytesScanned);
    }

    [Fact]
    public async Task NativeBridgeParsesRealEngineProgressReportsExclusionsAndUnicodePaths()
    {
        using var fixture = new FixtureDirectory();
        var application = Path.Combine(fixture.Path, "application"); Directory.CreateDirectory(application);
        var target = fixture.Write("targets/space & ü.txt", "ordinary synthetic text");
        var excluded = fixture.Write("targets/skipped.txt", "not inspected");
        var telemetry = new List<ScanProgress>();
        var client = new EngineClient(Executable, application);
        var report = await client.ScanAsync(new(ScanMode.Custom, [Path.GetDirectoryName(target)!], new() { Exclusions = [excluded] }), new Collector(telemetry), CancellationToken.None);
        Assert.Equal(1, report.Summary.Scanned); Assert.Equal(1, report.Summary.Skipped);
        Assert.Equal(0, report.Summary.Errors); Assert.False(report.Cancelled);
        Assert.Contains(report.Files, file => file.Path == target && file.Hashes?.Sha256.Length == 64);
        Assert.NotEmpty(telemetry); Assert.Equal(1, telemetry[^1].Scanned); Assert.Equal(23, telemetry[^1].BytesScanned);
        Assert.Equal("ordinary synthetic text", File.ReadAllText(target));
    }

    [Fact]
    public async Task RealVaultManagerContainsRestoresAndDeletesOnlyConfirmedReviewedItems()
    {
        using var fixture = new FixtureDirectory();
        var application = Path.Combine(fixture.Path, "application"); Directory.CreateDirectory(application);
        var source = fixture.Write("targets/notice.pdf.exe", "ordinary synthetic content");
        var client = new EngineClient(Executable, application);
        var report = await client.ScanAsync(new(ScanMode.Custom, [source], new()), null, CancellationToken.None);
        var file = Assert.Single(report.Files); Assert.True(file.Score > 0);
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.QuarantineAsync(file, false));
        var quarantined = await client.QuarantineAsync(file, true);
        Assert.False(File.Exists(source)); Assert.True(File.Exists(quarantined.Path));
        Assert.Equal("VIGQ1", System.Text.Encoding.ASCII.GetString(File.ReadAllBytes(quarantined.Path), 0, 5));
        var entry = Assert.Single((await client.ListVaultAsync()).Entries);
        Assert.Equal(source, entry.OriginalPath); Assert.Null(entry.Error);
        Assert.NotNull(entry.QuarantinedAtUnixMs); Assert.Equal(file.Score, entry.ReviewedScore);
        var encoded = File.ReadAllBytes(quarantined.Path);
        var inspected = await client.InspectVaultAsync(entry, new());
        Assert.True(inspected.PayloadVerified);
        Assert.Equal(entry.Sha256, Assert.Single(inspected.Report!.Files).Hashes!.Sha256);
        Assert.Equal(entry.Size, inspected.PreviewBytes);
        Assert.False(inspected.PreviewTruncated);
        Assert.Equal(encoded, File.ReadAllBytes(quarantined.Path));
        Assert.False(File.Exists(source));
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.VaultActionAsync(entry, true, false));
        var restored = await client.VaultActionAsync(entry, true, true);
        Assert.Equal(source, restored.Path); Assert.Equal("ordinary synthetic content", File.ReadAllText(source));
        Assert.True(File.Exists(quarantined.Path));
        await Assert.ThrowsAsync<IOException>(() => client.VaultActionAsync(entry, true, true));
        await client.VaultActionAsync(entry, false, true);
        Assert.Empty((await client.ListVaultAsync()).Entries); Assert.True(File.Exists(source));
    }

    [Fact]
    public async Task VaultInspectionCarriesPdfYaraIocsAndRefusesCorruptPayloads()
    {
        using var fixture = new FixtureDirectory();
        var application = Path.Combine(fixture.Path, "application"); Directory.CreateDirectory(application);
        var source = fixture.Write("targets/notice.pdf.exe", "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Marker (VIGOR_REVIEW_MARKER) /URI (https://example.test/review) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF");
        var rules = fixture.Write("reviewed.yar", "rule inert_review_marker { meta: severity = \"high\" strings: $a = \"VIGOR_REVIEW_MARKER\" condition: $a }");
        var settings = new ScannerSettings { EnableAiRules = true, AiRulesPath = rules };
        var client = new EngineClient(Executable, application);
        var report = await client.ScanAsync(new(ScanMode.Deep, [source], settings), null, CancellationToken.None);
        var file = Assert.Single(report.Files);
        await client.QuarantineAsync(file, true);
        var entry = Assert.Single((await client.ListVaultAsync()).Entries);
        var inspected = await client.InspectVaultAsync(entry, settings);
        var result = Assert.Single(inspected.Report!.Files);
        Assert.Contains(result.Findings, f => f.RuleId == "yara.inert_review_marker");
        Assert.Contains(result.Intelligence.FormatSummary, p => p.Name == "format" && p.Value == "PDF");
        Assert.Contains(result.Intelligence.Iocs.Indicators, i => i.Value == "https://example.test/review");
        Assert.Contains("%PDF-1.7", inspected.HexAscii);
        Assert.False(File.Exists(source));
        var container = Path.Combine(client.VaultDirectory, entry.File);
        var corrupt = File.ReadAllBytes(container); corrupt[^1] ^= 0x80; File.WriteAllBytes(container, corrupt);
        await Assert.ThrowsAsync<IOException>(() => client.InspectVaultAsync(entry, settings));
        Assert.False(File.Exists(source));
        await Assert.ThrowsAsync<OperationCanceledException>(() => client.InspectVaultAsync(entry, settings, new CancellationToken(true)));
        entry.File = "../escape.vq";
        await Assert.ThrowsAsync<InvalidDataException>(() => client.InspectVaultAsync(entry, settings));
    }

    [Fact]
    public async Task FileReplacedAfterScanCannotBeRemovedByAStaleAction()
    {
        using var fixture = new FixtureDirectory();
        var application = Path.Combine(fixture.Path, "application"); Directory.CreateDirectory(application);
        var source = fixture.Write("targets/notice.pdf.exe", "ordinary synthetic content");
        var client = new EngineClient(Executable, application);
        var report = await client.ScanAsync(new(ScanMode.Custom, [source], new()), null, CancellationToken.None);
        File.WriteAllText(source, "changed after review");
        await Assert.ThrowsAsync<IOException>(() => client.QuarantineAsync(report.Files.Single(), true));
        Assert.Equal("changed after review", File.ReadAllText(source));
        Assert.Empty((await client.ListVaultAsync()).Entries);
    }

    [Fact]
    public async Task PreCancelledScanDoesNotLaunchAndIsNeverReportedComplete()
    {
        using var fixture = new FixtureDirectory();
        var client = new EngineClient("nonexistent engine", fixture.Path);
        var report = await client.ScanAsync(new(ScanMode.Custom, [fixture.Path], new()), null, new CancellationToken(true));
        Assert.True(report.Cancelled); Assert.Empty(report.Files);
    }

    private sealed class Collector(List<ScanProgress> values) : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value) { lock (values) values.Add(value); }
    }

    [Fact]
    public async Task ActiveCancellationReachesTheRealEngineAndReturnsAPartialReport()
    {
        using var fixture = new FixtureDirectory();
        var source = Path.Combine(fixture.Path, "large.bin");
        using (var output = File.Create(source)) output.SetLength(16 * 1024 * 1024);
        var client = new EngineClient(Executable, fixture.Path);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var report = await client.ScanAsync(new(ScanMode.Custom, [source], new()), new CancelOnProgress(cancellation), cancellation.Token);
        Assert.True(report.Cancelled);
        Assert.Equal(16 * 1024 * 1024, new FileInfo(source).Length);
    }

    [Fact]
    public async Task EngineStartupFailuresBecomeExplicitReportIssues()
    {
        using var fixture = new FixtureDirectory();
        var client = new EngineClient(Path.Combine(fixture.Path, "absent.exe"), fixture.Path);
        var report = await client.ScanAsync(new(ScanMode.Custom, [fixture.Path], new()), null, CancellationToken.None);
        Assert.Equal(1, report.Summary.Errors); Assert.Single(report.Issues);
        Assert.Contains("Windows error 2", report.Issues[0].Message);
        Assert.Contains("build_release.ps1", report.Issues[0].Message);
        Assert.Empty(report.Files); Assert.False(report.Cancelled);
    }

    private sealed class CancelOnProgress(CancellationTokenSource source) : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value) => source.Cancel();
    }
}
