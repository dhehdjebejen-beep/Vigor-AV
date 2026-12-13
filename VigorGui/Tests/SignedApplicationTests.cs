using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using VigorGui.Core;
using Xunit;
using Xunit.Abstractions;

namespace VigorGui.Tests;

public sealed class SignedApplicationTests(ITestOutputHelper output)
{
    [Fact]
    public async Task AvailableVerifiedProductImagesKeepCapabilityObservationsWithoutFastProfileAlerts()
    {
        using var fixture = new FixtureDirectory();
        var engine = Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");
        var verified = 0;
        foreach (var path in Candidates().Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!File.Exists(path)) continue;
            if (new FileInfo(path).Length > 128L * 1024 * 1024)
            {
                output.WriteLine("Outside the offline verifier's 128 MiB budget: " + path);
                continue;
            }
            // Bind verification, both scans and the final digest to the same
            // immutable on-disk image while product updaters may be running.
            using var snapshot = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var signature = AuthenticodeVerifier.Verify(path);
            if (signature.Status != "valid")
            {
                output.WriteLine($"No verified-publisher coverage for {path}: {signature.Status}");
                continue;
            }
            var before = Convert.ToHexString(SHA256.HashData(snapshot));
            foreach (var profile in new[] { "quick", "smart" })
            {
                var start = new ProcessStartInfo(engine)
                {
                    UseShellExecute = false, RedirectStandardOutput = true,
                    RedirectStandardError = true, WorkingDirectory = fixture.Path
                };
                foreach (var arg in new[] { "scan", path, "--profile", profile, "--threads", "1",
                    "--max-file-size", "134217728", "--no-forge", "--json", "-" }) start.ArgumentList.Add(arg);
                using var child = Process.Start(start)!;
                var stdout = child.StandardOutput.ReadToEndAsync();
                var stderr = child.StandardError.ReadToEndAsync();
                try { await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(45)); }
                finally
                {
                    if (!child.HasExited)
                    {
                        child.Kill();
                        await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
                    }
                }
                Assert.True(child.ExitCode == 0, await stderr);
                var report = JsonSerializer.Deserialize<ScanReport>(await stdout, WireJson.Options)!;
                var file = Assert.Single(report.Files);
                Assert.Equal("scanned", file.Status.Kind);
                Assert.True(file.Score == 0, $"{path} ({profile}): {string.Join(", ", file.Findings.Select(f => f.RuleId))}");
                Assert.Equal(before, file.Hashes!.Sha256, ignoreCase: true);
                output.WriteLine($"Verified image, {profile}: score {file.Score}, {file.Findings.Count} retained observations; {path}");
            }
            Assert.Equal(before, Digest(path));
            verified++;
        }
        // Windows supplies this baseline even when optional products are not
        // installed. Never call an absent/unverified product a passing sample.
        Assert.True(verified > 0, "At least the Windows baseline must be verified and scanned.");
        output.WriteLine($"Observed zero fast-profile alerts in {verified} verified images; this is a bounded local corpus, not a population guarantee.");
    }

    private static IEnumerable<string> Candidates()
    {
        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "cmd.exe");
        foreach (var root in new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) }.Where(root => root.Length > 0))
        {
            yield return Path.Combine(root, "Microsoft", "Edge", "Application", "msedge.exe");
            foreach (var version in new[] { "2022", "18" })
                foreach (var edition in new[] { "Community", "Professional", "Enterprise", "Insiders" })
                    yield return Path.Combine(root, "Microsoft Visual Studio", version, edition, "Common7", "IDE", "devenv.exe");
        }
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        yield return Path.Combine(local, "Microsoft", "Teams", "current", "Teams.exe");
        yield return Path.Combine(local, "Microsoft", "Teams", "current", "d3dcompiler_47.dll");
        yield return Path.Combine(local, "Programs", "Claude", "Claude.exe");
        yield return Path.Combine(local, "AnthropicClaude", "claude.exe");
    }

    private static string Digest(string path)
    {
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexString(SHA256.HashData(input));
    }
}
