using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class Iteration24SecurityTests
{
    [Fact]
    public async Task VerifiedWindowsSignatureNeverSuppressesAnExplicitHashDetection()
    {
        using var fixture = new FixtureDirectory();
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "cmd.exe");
        using var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var signature = AuthenticodeVerifier.Verify(path);
        Assert.Equal("valid", signature.Status);
        var hashes = fixture.Write("hashes.txt", signature.Sha256 + "\n");
        var certificates = fixture.Write("certificates.txt", "");
        var database = Path.Combine(fixture.Path, "synthetic.vdb");
        var engine = Path.Combine(FixtureDirectory.Workspace, "target", "debug", "vigor_scanner.exe");
        var built = await Run(engine, fixture.Path, "db-build", hashes, certificates, database);
        Assert.True(built.Code == 0, built.Error);
        foreach (var profile in new[] { "quick", "smart", "deep" })
        {
            var scanned = await Run(engine, fixture.Path, "scan", path, "--profile", profile,
                "--threads", "1", "--no-forge", "--db", database, "--json", "-");
            Assert.True(scanned.Code == 0, scanned.Error);
            var report = JsonSerializer.Deserialize<ScanReport>(scanned.Json, WireJson.Options)!;
            var file = Assert.Single(report.Files);
            Assert.Equal(100, file.Score);
            Assert.Contains(file.Findings, finding => finding.RuleId == "db.sha256");
            Assert.Equal(signature.Sha256, file.Hashes!.Sha256, ignoreCase: true);
        }
        held.Position = 0;
        Assert.Equal(signature.Sha256, Convert.ToHexString(SHA256.HashData(held)), ignoreCase: true);
    }

    [Fact]
    public async Task PublishedEngineRefusesMissingPinsAndTamperingWithoutRestoringOrMutatingResources()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var engine = LiveDesktop.EnginePath(application);
        // A minimal inert package exercises the engine guard in development
        // too. Published runs retain and verify their actual packaged rules.
        var primary = Path.Combine(application, "rules", "builtin.pack.xor");
        Directory.CreateDirectory(Path.GetDirectoryName(primary)!);
        if (!File.Exists(primary)) File.WriteAllBytes(primary, [0x31, 0x23, 0x14]);
        var original = File.ReadAllBytes(primary);
        var recovery = Path.Combine(application, ".recovery", "rules", "builtin.pack.xor");
        Directory.CreateDirectory(Path.GetDirectoryName(recovery)!);
        if (!File.Exists(recovery)) File.WriteAllBytes(recovery, original);
        var pin = Convert.ToHexString(SHA256.HashData(original)).ToLowerInvariant();
        var manifest = primary + ".manifest";
        File.WriteAllText(manifest, $"VIGORM1\n{pin}\n");
        var packageManifest = Path.Combine(application, "integrity.json");
        if (!File.Exists(packageManifest)) File.WriteAllText(packageManifest, "{}");
        var originalManifest = File.ReadAllBytes(manifest);
        var packageBytes = File.ReadAllBytes(packageManifest);
        foreach (var scenario in new[] { "changed_primary", "missing_primary", "missing_pin", "malformed_pin" })
        {
            if (scenario == "changed_primary") File.WriteAllBytes(primary, [0x20, 0x21, 0x22]);
            if (scenario == "missing_primary") File.Delete(primary);
            if (scenario == "missing_pin") File.Delete(manifest);
            if (scenario == "malformed_pin") File.WriteAllText(manifest, "invalid pin");
            var result = await Run(engine, application, "--help");
            Assert.Equal(1, result.Code);
            Assert.Equal("", result.Json);
            Assert.Contains("Resource", result.Error);
            Assert.Equal(original, File.ReadAllBytes(recovery));
            Assert.Equal(packageBytes, File.ReadAllBytes(packageManifest));
            if (scenario == "missing_primary") Assert.False(File.Exists(primary));
            if (scenario == "changed_primary") Assert.Equal(new byte[] { 0x20, 0x21, 0x22 }, File.ReadAllBytes(primary));
            if (scenario == "missing_pin") Assert.False(File.Exists(manifest));
            if (scenario == "malformed_pin") Assert.Equal("invalid pin", File.ReadAllText(manifest));
            File.WriteAllBytes(primary, original);
            File.WriteAllBytes(manifest, originalManifest);
        }
        var healthy = await Run(engine, application, "--help");
        Assert.True(healthy.Code == 0, healthy.Error);
        Assert.Contains("Usage:", healthy.Json);
        Assert.False(File.Exists(Path.Combine(application, ".vigor", "settings.json")));
    }

    private static async Task<(int Code, string Json, string Error)> Run(string engine, string directory, params string[] args)
    {
        var start = new ProcessStartInfo(engine)
            { WorkingDirectory = directory, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        try
        {
            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
            return (process.ExitCode, await output, await error);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill();
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            }
        }
    }
}
