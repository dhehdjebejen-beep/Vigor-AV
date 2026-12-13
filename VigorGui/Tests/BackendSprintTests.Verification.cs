using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed partial class BackendSprintTests
{
    [Theory]
    [InlineData("quick")]
    [InlineData("smart")]
    [InlineData("deep")]
    public async Task PackagedBackendHelpersClassifyMaskedSyntheticEvidenceConsistently(string profile)
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var targets = Path.Combine(fixture.Path, "targets");
        Directory.CreateDirectory(targets);
        (string RuleSeverity, int Score, string Severity)[] levels = [
            ("low", 0, "Clean"), ("medium", 25, "Suspicious"),
            ("high", 60, "Malicious"), ("critical", 85, "Critical")];
        string[] families = ["Heuristic", "Trojan", "Ransomware", "Dropper", "Downloader", "HackTool", "PUP", "Suspicious.Filename"];
        var cases = (from family in families from level in levels
            select (Family: family, level.RuleSeverity, level.Score, level.Severity)).ToArray();
        var rules = new StringBuilder();
        var expected = new Dictionary<string, (int Score, string Severity, string Hash, string? Family)>();
        for (var index = 0; index < cases.Length + 2; index++)
        {
            // Deterministic, low-entropy inert bytes, XOR masked before writing.
            // The rules match only these masked bytes, never a malware pattern.
            var payload = Enumerable.Range(0, 64).Select(i => (byte)((index * 4 + i % 4) ^ 0x5a)).ToArray();
            var name = index < cases.Length ? cases[index].Family + "-" + cases[index].RuleSeverity + ".bin"
                : index == cases.Length ? "ordinary.bin" : "notice.pdf.exe";
            var path = Path.Combine(targets, name);
            File.WriteAllBytes(path, payload);
            var score = index < cases.Length ? cases[index].Score : index == cases.Length ? 0 : 20;
            var severity = index < cases.Length ? cases[index].Severity : index == cases.Length ? "Clean" : "Suspicious";
            var family = score == 0 ? null : index < cases.Length ? cases[index].Family : "Suspicious.Filename";
            expected.Add(path, (score, severity, DigestBytes(payload), family));
            if (index < cases.Length)
            {
                var pattern = string.Join(" ", payload.Select(value => value.ToString("X2", CultureInfo.InvariantCulture)));
                rules.AppendLine($"rule fixture_{index} {{ meta: severity = \"{cases[index].RuleSeverity}\" threat_family = \"{cases[index].Family}\" strings: $m = {{ {pattern} }} condition: $m }}");
                // A separate informational match must never upgrade a scored
                // family, even when its metadata names a higher-priority one.
                rules.AppendLine($"rule inventory_{index} {{ meta: severity = \"low\" threat_family = \"Ransomware\" strings: $m = {{ {pattern} }} condition: $m }}");
            }
        }
        var rulePath = fixture.Write("masked-fixtures.yar", rules.ToString());
        var result = await Run(LiveDesktop.EnginePath(application), application, "scan", targets,
            "--profile", profile, "--threads", "1", "--no-forge", "--rules", rulePath, "--json", "-");
        Assert.True(result.Code == 0, result.Error);
        var report = JsonSerializer.Deserialize<ScanReport>(result.Output, WireJson.Options)!;
        Assert.False(report.Cancelled);
        Assert.Equal(expected.Count, report.Summary.Scanned);
        Assert.Equal(0, report.Summary.Errors);
        Assert.Equal(0, report.Summary.Skipped);
        Assert.Equal(85, report.Summary.MaxScore);
        Assert.Equal(expected.Count, report.Files.Count);
        foreach (var file in report.Files)
        {
            var reviewed = expected[file.Path];
            Assert.Equal("scanned", file.Status.Kind);
            Assert.Equal(reviewed.Score, file.Score);
            Assert.Equal(reviewed.Severity, file.Severity);
            Assert.Equal(reviewed.Family, file.ThreatFamily);
            Assert.NotEmpty(file.SummaryRu);
            Assert.Equal(reviewed.Hash, file.Hashes!.Sha256);
            Assert.Equal(reviewed.Hash, DigestBytes(File.ReadAllBytes(file.Path)));
            if (Path.GetFileName(file.Path) == "ordinary.bin") Assert.Empty(file.Findings);
            else Assert.Contains(file.Findings, finding => finding.RuleId.StartsWith("yara.fixture_", StringComparison.Ordinal)
                || finding.RuleId == "filename.double_extension");
            if (Path.GetFileName(file.Path) is not ("ordinary.bin" or "notice.pdf.exe"))
                Assert.Equal(2, file.Findings.Count(finding => finding.Engine == "signature-rules"));
        }
        Assert.False(Directory.Exists(Path.Combine(application, ".vigor")));
    }

    [Fact]
    public async Task PackagedBackendHelpersObserveALiveInvocationWithoutPublishingItsCommandText()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        // Start a known test helper with inert, in-memory synchronization code.
        // The scanner only observes it; no scanned fixture is ever executed.
        var interpreter = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32", "WindowsPowerShell", "v1.0", Masked(42, 53, 45, 63, 40, 41, 50, 63, 54, 54, 116, 63, 34, 63));
        var sentinel = "vigor-private-" + Guid.NewGuid().ToString("N");
        var start = new ProcessStartInfo(interpreter) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", Masked(119, 45, 51, 52, 62, 53, 45, 41, 46, 35, 54, 63),
            Masked(50, 51, 62, 62, 63, 52), "-Command", $"[Console]::WriteLine('{sentinel}'); $null = [Console]::ReadLine()" })
            start.ArgumentList.Add(arg);
        var imagePin = DigestBytes(File.ReadAllBytes(interpreter));
        using var child = Process.Start(start)!;
        var errors = child.StandardError.ReadToEndAsync();
        try
        {
            Assert.Equal(sentinel, await child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20)));
            var result = await Run(LiveDesktop.EnginePath(application), application, "--system-audit");
            Assert.True(result.Code == 0, result.Error);
            using var json = JsonDocument.Parse(result.Output);
            var audit = json.RootElement;
            Assert.Equal("live_read_only", audit.GetProperty("scope").GetString());
            Assert.True(audit.GetProperty("processes_checked").GetInt32() > 0);
            var location = $"pid:{child.Id} (";
            Assert.Contains(audit.GetProperty("observations").EnumerateArray(), observation =>
                observation.GetProperty("rule_id").GetString() == "process.script_command"
                && observation.GetProperty("location").GetString()!.StartsWith(location, StringComparison.Ordinal));
            Assert.DoesNotContain(sentinel, result.Output, StringComparison.Ordinal);
            // Include this live image within the read budget, while keeping
            // larger host images out of this focused integration workflow.
            var imageLimit = new FileInfo(interpreter).Length.ToString(CultureInfo.InvariantCulture);
            var quick = await Run(LiveDesktop.EnginePath(application), application, "scan", application,
                "--system-triage", "--profile", "quick", "--max-file-size", imageLimit, "--threads", "1", "--no-forge", "--json", "-");
            Assert.Contains(quick.Code, new[] { 0, 1 });
            var quickReport = JsonSerializer.Deserialize<ScanReport>(quick.Output, WireJson.Options)!;
            Assert.NotNull(quickReport.LiveProcessAudit);
            Assert.True(quickReport.LiveProcessAudit.ProcessesChecked > 0);
            Assert.Contains(quickReport.LiveProcessAudit.Observations, observation =>
                observation.RuleId == "process.script_command" && observation.Location.StartsWith(location, StringComparison.Ordinal));
            Assert.DoesNotContain(sentinel, quick.Output, StringComparison.Ordinal);
            Assert.All(quickReport.Files, file => Assert.DoesNotContain(file.Findings,
                finding => finding.RuleId == "process.script_command"));
            var quickImage = Assert.Single(quickReport.Files.Where(file => string.Equals(
                PathIdentity.Normalize(file.Path), PathIdentity.Normalize(interpreter), StringComparison.OrdinalIgnoreCase)));
            Assert.Equal("scanned", quickImage.Status.Kind);
            Assert.Equal(0, quickImage.Score);
            Assert.Equal(imagePin, quickImage.Hashes!.Sha256);
            Assert.False(child.HasExited);
            var scanned = await Run(LiveDesktop.EnginePath(application), application, "scan", interpreter,
                "--profile", "smart", "--threads", "1", "--no-forge", "--json", "-");
            Assert.True(scanned.Code == 0, scanned.Error);
            var report = JsonSerializer.Deserialize<ScanReport>(scanned.Output, WireJson.Options)!;
            var file = Assert.Single(report.Files);
            Assert.Equal("scanned", file.Status.Kind);
            Assert.Equal(0, file.Score);
            Assert.Equal("Clean", file.Severity);
            Assert.Equal(imagePin, file.Hashes!.Sha256);
            Assert.Equal(imagePin, DigestBytes(File.ReadAllBytes(interpreter)));
            Assert.False(Directory.Exists(Path.Combine(application, ".vigor")));
        }
        finally
        {
            child.StandardInput.Close();
            try { await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10)); }
            finally { if (!child.HasExited) { child.Kill(true); await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10)); } }
        }
        Assert.Equal(0, child.ExitCode);
        Assert.Equal("", await errors);
    }

    [Theory]
    [InlineData("hosts", "VklHU0gyeXoxPz8qei4yMyl6OTU3Nz80LldQa2htdGp0anRrejY1OTs2MjUpLldQanRqdGp0anovKj47Lj90NzM5KDUpNTwudDk1N3o8MyIuLyg/dDY1OTs2enl6KD8uOzM0ejs2MzspV1A=")]
    [InlineData("policies", "VklHU0gyEhEZD1MJNTwuLTsoPwYGFzM5KDUpNTwuBgYNMzQ+NS0pBgYZLygoPzQuDD8oKTM1NAYGCjU2MzkzPykGBgkjKS4/N1MeMyk7ODY/DjspMRc9KFM+LTUoPmBrUBIRGQ9TCTU8Li07KD8GBhczOSg1KTU8LgYGDTM0PjUtKQYGGS8oKD80Lgw/KCkzNTQGBgo1NjM5Mz8pBgYJIykuPzdTHjMpOzg2Pwg/PTMpLigjDjU1NilTPi01KD5ga1ASERkPUwk1PC4tOyg/BgYKNTYzOTM/KQYGFzM5KDUpNTwuBgYNMzQ+NS0pBgYJIykuPzdTHjMpOzg2PxkXHlM+LTUoPmBoUBIRFhdTCTU8Li07KD8GBhczOSg1KTU8LgYGDTM0PjUtKQYGGS8oKD80Lgw/KCkzNTQGBgo1NjM5Mz8pBgYJIykuPzdTHjMpOzg2Pw47KTEXPShTPi01KD5ga1ASERYXUwk1PC4tOyg/BgYXMzkoNSk1PC4GBg0zND41LSkGBhkvKCg/NC4MPygpMzU0BgYKNTYzOTM/KQYGCSMpLj83Ux4zKTs4Nj8IPz0zKS4oIw41NTYpUz4tNSg+YGtQEhEWF1MJNTwuLTsoPwYGCjU2MzkzPykGBhczOSg1KTU8LgYGDTM0PjUtKQYGCSMpLj83Ux4zKTs4Nj8ZFx5TPi01KD5gaFASERkPUwk1PC4tOyg/BgYMMz01KBwzIi4vKD9TET8/KlMuPyIuYC80OTI7ND0/Pg==")]
    public async Task PackagedBackendHelpersRepairAndRestoreOnlyReviewedMaskedHostsAndToolsFixtures(string target, string encoded)
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var engine = LiveDesktop.EnginePath(application);
        var original = Convert.FromBase64String(encoded);
        var path = Path.Combine(fixture.Path, target + ".vsh");
        File.WriteAllBytes(path, original);
        var originalPin = DigestBytes(original);
        var audit = await Run(engine, fixture.Path, "--system-audit", "--fixture", fixture.Path);
        Assert.True(audit.Code == 0, audit.Error);
        Assert.Equal("review_required", Status(audit.Output));
        Assert.Equal(original, File.ReadAllBytes(path));
        var refused = await Run(engine, fixture.Path, "--system-repair", target, "--fixture", fixture.Path, "--expected-sha256", originalPin);
        Assert.NotEqual(0, refused.Code);
        Assert.Equal("", refused.Output);
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Single(Directory.GetFiles(fixture.Path, "*.vsh*"));
        var stale = await Run(engine, fixture.Path, "--system-repair", target, "--fixture", fixture.Path,
            "--expected-sha256", new string('0', 64), "--confirm");
        Assert.NotEqual(0, stale.Code);
        Assert.Equal("", stale.Output);
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Single(Directory.GetFiles(fixture.Path, "*.vsh*"));
        var backup = path + "-" + originalPin + ".bak";
        using (var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            // Allow analysis but deny replacement to exercise a real failed
            // publication. The next attempt must reuse its verified backup.
            var locked = await Run(engine, fixture.Path, "--system-repair", target, "--fixture", fixture.Path,
                "--expected-sha256", originalPin, "--confirm");
            Assert.NotEqual(0, locked.Code);
            Assert.Equal("", locked.Output);
            Assert.Equal(original, File.ReadAllBytes(path));
            Assert.Equal(original, File.ReadAllBytes(backup));
            Assert.Empty(Directory.GetFiles(fixture.Path, "*.stage"));
        }
        var repaired = await Run(engine, fixture.Path, "--system-repair", target, "--fixture", fixture.Path,
            "--expected-sha256", originalPin, "--confirm");
        Assert.True(repaired.Code == 0, repaired.Error);
        Assert.Equal("healthy", Status(repaired.Output));
        var repairedBytes = File.ReadAllBytes(path);
        var repairedPin = DigestBytes(repairedBytes);
        Assert.NotEqual(originalPin, repairedPin);
        Assert.Equal(original, File.ReadAllBytes(backup));
        var decoded = Encoding.UTF8.GetString(repairedBytes.Skip(6).Select(value => (byte)(value ^ 0x5a)).ToArray());
        Assert.StartsWith("VIGSH2", Encoding.ASCII.GetString(repairedBytes, 0, 6));
        if (target == "hosts")
        {
            Assert.Contains("127.0.0.1 localhost\r\n", decoded);
            Assert.Contains("fixture.local # retain alias\r\n", decoded);
        }
        else
        {
            Assert.Contains("Keep\ttext:unchanged", decoded);
            Assert.Equal(6, decoded.Split('\n').Count(line => line.EndsWith("\tdword:0", StringComparison.Ordinal)));
        }

        // Backup identity, current identity and sibling validation are separate
        // requirements. None of these rejections may create another artifact.
        File.WriteAllBytes(backup, original.Append((byte)0).ToArray());
        await RejectRestore(repairedPin, originalPin);
        Assert.Equal(original.Append((byte)0), File.ReadAllBytes(backup));
        File.WriteAllBytes(backup, original);
        await RejectRestore(repairedPin, originalPin, confirmed: false);
        await RejectRestore(new string('0', 64), originalPin);
        await RejectRestore(repairedPin, new string('0', 64));
        var sibling = Path.Combine(fixture.Path, "registry.vsh");
        File.WriteAllBytes(sibling, "VIGSH1"u8.ToArray());
        await RejectRestore(repairedPin, originalPin, 3);
        File.Delete(sibling);
        var restored = await Restore(repairedPin, originalPin);
        Assert.True(restored.Code == 0, restored.Error);
        Assert.Equal("review_required", Status(restored.Output));
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Equal(original, File.ReadAllBytes(backup));
        Assert.Equal(repairedBytes, File.ReadAllBytes(path + "-" + repairedPin + ".bak"));
        // Repeat against the same backups: verified recovery data is reusable.
        var secondRepair = await Run(engine, fixture.Path, "--system-repair", target, "--fixture", fixture.Path,
            "--expected-sha256", originalPin.ToUpperInvariant(), "--confirm");
        Assert.True(secondRepair.Code == 0, secondRepair.Error);
        Assert.Equal(repairedBytes, File.ReadAllBytes(path));
        var secondRestore = await Restore(repairedPin.ToUpperInvariant(), originalPin.ToUpperInvariant());
        Assert.True(secondRestore.Code == 0, secondRestore.Error);
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Equal(original, File.ReadAllBytes(backup));
        Assert.Equal(3, Directory.GetFiles(fixture.Path, "*.vsh*").Length);
        Assert.Empty(Directory.GetFiles(fixture.Path, "*.stage"));
        // A damaged current target can be recovered only with its exact pin
        // and a separately reviewed, valid backup. Preserve the damaged bytes.
        var damaged = original.Append((byte)0).ToArray();
        File.WriteAllBytes(path, damaged);
        var damagedPin = DigestBytes(damaged);
        var recovered = await Restore(damagedPin, originalPin);
        Assert.True(recovered.Code == 0, recovered.Error);
        Assert.Equal("review_required", Status(recovered.Output));
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Equal(damaged, File.ReadAllBytes(path + "-" + damagedPin + ".bak"));
        Assert.Equal(original, File.ReadAllBytes(backup));
        Assert.Empty(Directory.GetFiles(fixture.Path, "*.stage"));
        Assert.False(Directory.Exists(Path.Combine(application, ".vigor")));

        Task<(int Code, string Output, string Error)> Restore(string currentPin, string backupPin, bool confirmed = true)
        {
            string[] args = ["--system-repair", target, "--fixture", fixture.Path, "--expected-sha256", currentPin,
                "--restore-backup", backupPin];
            return Run(engine, fixture.Path, confirmed ? [.. args, "--confirm"] : args);
        }
        async Task RejectRestore(string currentPin, string backupPin, int count = 2, bool confirmed = true)
        {
            var result = await Restore(currentPin, backupPin, confirmed);
            Assert.NotEqual(0, result.Code);
            Assert.Equal("", result.Output);
            Assert.Equal(repairedBytes, File.ReadAllBytes(path));
            Assert.Equal(count, Directory.GetFiles(fixture.Path, "*.vsh*").Length);
        }
        static string? Status(string report)
        {
            using var json = JsonDocument.Parse(report);
            Assert.Equal("offline_fixture", json.RootElement.GetProperty("scope").GetString());
            return json.RootElement.GetProperty("status").GetString();
        }
    }

    private static string DigestBytes(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    private static string Masked(params byte[] bytes) => Encoding.UTF8.GetString(bytes.Select(value => (byte)(value ^ 0x5a)).ToArray());
}
