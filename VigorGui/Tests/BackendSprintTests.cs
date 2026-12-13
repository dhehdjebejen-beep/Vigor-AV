using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed partial class BackendSprintTests
{
    [Fact]
    public async Task BuildCounterIncrementsAndRejectsMalformedOrExhaustedCountersWithoutChangingThem()
    {
        using var fixture = new FixtureDirectory();
        var counter = fixture.Write("BUILD_NUMBER", "24\n");
        // Exercise the actual release script in one isolated process to avoid
        // repeatedly starting PowerShell on this resource-limited test host.
        var harness = fixture.Write("counter-tests.ps1", """
            param([string]$Script, [string]$Counter)
            $ErrorActionPreference = 'Stop'
            foreach ($expected in @(25, 26)) {
                $actual = & $Script -Path $Counter
                if ($actual -ne $expected -or [IO.File]::ReadAllText($Counter) -cne "$expected`n") { throw 'Increment failed.' }
            }
            foreach ($invalid in @('', '-1', '01', '65534', '2147483648', "24`n25", '11111111111111111')) {
                [IO.File]::WriteAllText($Counter, $invalid)
                $rejected = $false
                try { & $Script -Path $Counter | Out-Null } catch { $rejected = $true }
                if (-not $rejected -or [IO.File]::ReadAllText($Counter) -cne $invalid) { throw 'Invalid counter was accepted or changed.' }
                # Failure must release the exclusive handle for a corrected counter.
                [IO.File]::WriteAllText($Counter, "24`n")
                if ((& $Script -Path $Counter) -ne 25) { throw 'Counter stayed locked after rejection.' }
            }
            [IO.File]::WriteAllText($Counter, "41`n")
            $held = [IO.File]::Open($Counter, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            try {
                $rejected = $false
                try { & $Script -Path $Counter | Out-Null } catch { $rejected = $true }
                if (-not $rejected -or [IO.File]::ReadAllText($Counter) -cne "41`n") { throw 'Locked valid counter was changed.' }
            } finally { $held.Dispose() }
            if ((& $Script -Path $Counter) -ne 42) { throw 'Counter failed after lock release.' }
            [IO.File]::WriteAllText($Counter, "65533`n")
            if ((& $Script -Path $Counter) -ne 65534) { throw 'Counter boundary failed.' }
            $held = [IO.File]::Open($Counter, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            try {
                $rejected = $false
                try { & $Script -Path $Counter | Out-Null } catch { $rejected = $true }
                if (-not $rejected) { throw 'Locked counter was accepted.' }
            } finally { $held.Dispose() }
            Write-Output 'Counter tests passed.'
            """);
        var result = await Run("powershell.exe", fixture.Path, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", harness, "-Script", Path.Combine(FixtureDirectory.Workspace, "scripts", "increment_build.ps1"), "-Counter", counter);
        Assert.True(result.Code == 0, result.Error);
        Assert.Equal("Counter tests passed.", result.Output.Trim());
        Assert.Equal("65534\n", File.ReadAllText(counter));
    }

    [Fact]
    public async Task BuildCounterAdvancesPastPublishedBuildWithoutChangingThePackage()
    {
        using var fixture = new FixtureDirectory();
        var counter = fixture.Write("BUILD_NUMBER", "24\n");
        var published = fixture.Write("dist/BUILD_NUMBER", "30\n");
        var harness = fixture.Write("published-counter-tests.ps1", """
            param([string]$Script, [string]$Counter, [string]$Published)
            $ErrorActionPreference = 'Stop'
            foreach ($expected in @(31, 32)) {
                $actual = & $Script -Path $Counter -PublishedPath $Published
                if ($actual -ne $expected -or [IO.File]::ReadAllText($Published) -cne "30`n") {
                    throw 'Release reused an ID or changed the existing package.'
                }
            }
            foreach ($invalid in @('', '01', '65534', '11111111111111111')) {
                [IO.File]::WriteAllText($Published, $invalid)
                $rejected = $false
                try { & $Script -Path $Counter -PublishedPath $Published | Out-Null } catch { $rejected = $true }
                if (-not $rejected -or [IO.File]::ReadAllText($Published) -cne $invalid) {
                    throw 'Invalid published build was accepted or changed.'
                }
            }
            """);
        var result = await Run("powershell.exe", fixture.Path, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", harness, "-Script", Path.Combine(FixtureDirectory.Workspace, "scripts", "increment_build.ps1"),
            "-Counter", counter, "-Published", published);
        Assert.True(result.Code == 0, result.Error);
        Assert.Equal("32\n", File.ReadAllText(counter));
    }

    [Fact]
    public async Task BuildCounterRejectsOutsidePathsAndJunctionAncestorsWithoutChangingTheCounter()
    {
        using var fixture = new FixtureDirectory();
        var counter = fixture.Write("counter-target/BUILD_NUMBER", "24\n");
        var link = Path.Combine(fixture.Path, "counter-link");
        var harness = fixture.Write("counter-path-tests.ps1", """
            param([string]$Script, [string]$Counter, [string]$Link, [string]$Outside)
            $ErrorActionPreference = 'Stop'
            New-Item -ItemType Junction -Path $Link -Target ([IO.Path]::GetDirectoryName($Counter)) | Out-Null
            try {
                $cases = @(
                    @{ Path = $Outside; Message = 'Build counter must stay inside the workspace.' },
                    @{ Path = (Join-Path $Link 'BUILD_NUMBER'); Message = 'Build counter cannot traverse a link.' }
                )
                foreach ($case in $cases) {
                    $message = $null
                    try { & $Script -Path $case.Path | Out-Null } catch { $message = $_.Exception.Message }
                    if ($message -cne $case.Message -or [IO.File]::ReadAllText($Counter) -cne "24`n") {
                        throw 'Counter path guard failed.'
                    }
                }
            } finally { [IO.Directory]::Delete($Link) }
            if ((& $Script -Path $Counter) -ne 25) { throw 'Direct counter increment failed.' }
            Write-Output 'Counter path tests passed.'
            """);
        // This sibling prefix deliberately resembles the workspace. It is only
        // an argument: the script must refuse it before any filesystem access.
        var outside = FixtureDirectory.Workspace + "-outside\\BUILD_NUMBER";
        var result = await Run("powershell.exe", fixture.Path, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", harness, "-Script", Path.Combine(FixtureDirectory.Workspace, "scripts", "increment_build.ps1"),
            "-Counter", counter, "-Link", link, "-Outside", outside);
        Assert.True(result.Code == 0, result.Error);
        Assert.Equal("Counter path tests passed.", result.Output.Trim());
        Assert.Equal("25\n", File.ReadAllText(counter));
        Assert.False(Directory.Exists(link));
    }

    [Fact]
    public async Task PackagedBackendHelpersExposeTheBuildAndRealNetworkSnapshotWithoutOpeningWindows()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var launcher = Path.Combine(application, "VigorScanner.exe");
        var version = await Run(launcher, application, "--version");
        Assert.True(version.Code == 0, version.Error);
        using (var json = JsonDocument.Parse(version.Output))
        {
            Assert.Equal(BuildInfo.Number, json.RootElement.GetProperty("build_number").GetInt32());
            Assert.Equal(BuildInfo.Version, json.RootElement.GetProperty("version").GetString());
        }
        Assert.True(BuildInfo.Number > 0);
        if (File.Exists(Path.Combine(application, "BUILD_NUMBER")))
            Assert.Equal(BuildInfo.Number.ToString(), File.ReadAllText(Path.Combine(application, "BUILD_NUMBER")).Trim());
        Assert.Equal(BuildInfo.Number, Assembly.GetAssembly(typeof(App))!.GetCustomAttribute<AssemblyFileVersionAttribute>() is { } attribute
            ? int.Parse(attribute.Version.Split('.')[3]) : -1);
        var network = await Run(launcher, application, "--network-connections");
        Assert.True(network.Code == 0, network.Error);
        using var snapshot = JsonDocument.Parse(network.Output);
        Assert.True(snapshot.RootElement.GetProperty("complete").GetBoolean(), network.Output);
        Assert.NotEmpty(snapshot.RootElement.GetProperty("connections").EnumerateArray());
        Assert.NotEmpty(snapshot.RootElement.GetProperty("services").EnumerateArray());
        Assert.Contains(snapshot.RootElement.GetProperty("connections").EnumerateArray(),
            connection => connection.GetProperty("process_name").ValueKind == JsonValueKind.String);
        var liveAudit = await Run(LiveDesktop.EnginePath(application), application, "--system-audit");
        Assert.True(liveAudit.Code == 0, liveAudit.Error);
        using var audit = JsonDocument.Parse(liveAudit.Output);
        Assert.Equal("live_read_only", audit.RootElement.GetProperty("scope").GetString());
        var activity = audit.RootElement.GetProperty("network_activity");
        Assert.True(activity.GetProperty("complete").GetBoolean(), liveAudit.Output);
        Assert.NotEmpty(activity.GetProperty("connections").EnumerateArray());
        Assert.NotEmpty(activity.GetProperty("services").EnumerateArray());
        Assert.False(Directory.Exists(Path.Combine(application, ".vigor")));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PackagedBackendHelpersPreserveRealSocketOwnershipAcrossProcessBoundaries(bool ipv6)
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var address = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        using var listener = new TcpListener(address, 0);
        listener.Start();
        var serverPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new TcpClient(address.AddressFamily);
        await client.ConnectAsync(address, serverPort).WaitAsync(TimeSpan.FromSeconds(5));
        using var accepted = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(5));
        using var udp = new UdpClient(new IPEndPoint(address, 0));
        var clientPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;
        var udpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        using var owner = Process.GetCurrentProcess();
        // Both entry points must identify the test host that owns these sockets,
        // rather than assigning the diagnostic child process's PID to each row.
        foreach (var executable in new[] { Path.Combine(application, "VigorScanner.exe"), LiveDesktop.EnginePath(application) })
        {
            var result = await Run(executable, application, "--network-connections");
            Assert.True(result.Code == 0, result.Error + result.Output);
            var snapshot = JsonSerializer.Deserialize<NetworkSnapshot>(result.Output, WireJson.Options)!;
            Assert.True(snapshot.Complete, result.Output);
            var tcp = Assert.Single(snapshot.Connections.Where(row => row.Protocol == (ipv6 ? "TCP6" : "TCP4")
                && row.LocalPort == clientPort && row.RemotePort == serverPort && row.State == "Established"));
            Assert.Equal((uint)owner.Id, tcp.ProcessId);
            Assert.Equal(owner.ProcessName, tcp.ProcessName);
            Assert.Equal(address.ToString(), tcp.LocalAddress);
            Assert.Equal(address.ToString(), tcp.RemoteAddress);
            var bound = Assert.Single(snapshot.Connections.Where(row => row.Protocol == (ipv6 ? "UDP6" : "UDP4")
                && row.LocalPort == udpPort));
            Assert.Equal((uint)owner.Id, bound.ProcessId);
            Assert.Equal(owner.ProcessName, bound.ProcessName);
            Assert.Equal(address.ToString(), bound.LocalAddress);
            Assert.Equal("Bound", bound.State);
            Assert.Null(bound.RemoteAddress);
            Assert.Null(bound.RemotePort);
        }
        Assert.False(Directory.Exists(Path.Combine(application, ".vigor")));
    }

    [Fact]
    public async Task PackagedBackendHelpersPopulateTheActualEmbeddedAndCatalogSigners()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var runtime = System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory();
        var embedded = Path.GetFullPath(Path.Combine(runtime, "..", "..", "..", "dotnet.exe"));
        var catalog = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "cmd.exe");
        foreach (var (path, kind) in new[] { (embedded, "embedded"), (catalog, "catalog") })
        {
            using var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var before = Convert.ToHexString(SHA256.HashData(held)).ToLowerInvariant();
            var expected = AuthenticodeVerifier.Verify(path);
            Assert.Equal("valid", expected.Status);
            Assert.Equal(kind, expected.SignatureKind);
            Assert.NotNull(expected.Signer);
            foreach (var executable in new[] { Path.Combine(application, "VigorScanner.exe"), LiveDesktop.EnginePath(application) })
            {
                var result = await Run(executable, application, "--verify-authenticode", path);
                Assert.True(result.Code == 0, result.Error + result.Output);
                var signature = JsonSerializer.Deserialize<AuthenticodeResult>(result.Output, WireJson.Options)!;
                Assert.Equal(expected, signature);
                Assert.Equal(before, signature.Sha256);
                Assert.Equal("0x00000000", signature.HResult);
                Assert.False(string.IsNullOrWhiteSpace(signature.Signer!.Name));
                Assert.False(string.IsNullOrWhiteSpace(signature.Signer.Subject));
                Assert.False(string.IsNullOrWhiteSpace(signature.Signer.Issuer));
                Assert.False(string.IsNullOrWhiteSpace(signature.Signer.SerialNumber));
                Assert.Matches("^[a-f0-9]{64}$", signature.Signer.Sha256);
                Assert.Contains("revocation not checked", signature.Policy);
            }
            held.Position = 0;
            Assert.Equal(before, Convert.ToHexString(SHA256.HashData(held)).ToLowerInvariant());
        }
        Assert.False(Directory.Exists(Path.Combine(application, ".vigor")));
    }

    [Fact]
    public async Task PackagedBackendHelpersRejectTamperedSignaturesAndUnsignedFiles()
    {
        using var fixture = new FixtureDirectory();
        var application = LiveDesktop.StagePackage(fixture);
        var launcher = Path.Combine(application, "VigorScanner.exe");
        var runtime = System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory();
        var source = Path.GetFullPath(Path.Combine(runtime, "..", "..", "..", "dotnet.exe"));
        using var held = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read);
        var original = Convert.ToHexString(SHA256.HashData(held)).ToLowerInvariant();
        var altered = Path.Combine(fixture.Path, "inert-altered-image.exe");
        File.Copy(source, altered);
        // Change an authenticated reserved header byte. This copy is only read.
        using (var output = new FileStream(altered, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            output.Position = 0x20;
            var value = output.ReadByte();
            output.Position = 0x20;
            output.WriteByte((byte)(value ^ 1));
        }
        foreach (var (path, status, kind) in new[] { (altered, "digest_mismatch", "embedded"), (launcher, "unsigned", "none") })
        {
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var hash = Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant();
            foreach (var executable in new[] { launcher, LiveDesktop.EnginePath(application) })
            {
                var result = await Run(executable, application, "--verify-authenticode", path);
                // Verification ran successfully; the JSON conveys failed trust.
                Assert.True(result.Code == 0, result.Error + result.Output);
                var signature = JsonSerializer.Deserialize<AuthenticodeResult>(result.Output, WireJson.Options)!;
                Assert.Equal(path, signature.Path);
                Assert.Equal(status, signature.Status);
                Assert.Equal(kind, signature.SignatureKind);
                Assert.Equal(hash, signature.Sha256);
                Assert.NotEqual("0x00000000", signature.HResult);
                Assert.Null(signature.Signer);
            }
            input.Position = 0;
            Assert.Equal(hash, Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant());
        }
        held.Position = 0;
        Assert.Equal(original, Convert.ToHexString(SHA256.HashData(held)).ToLowerInvariant());
        Assert.False(Directory.Exists(Path.Combine(application, ".vigor")));
    }

    internal static async Task<(int Code, string Output, string Error)> Run(string executable, string directory, params string[] args)
    {
        // Host-wide scans include changing process/autorun images and cold
        // reads. Use the same bounded deadline as the real desktop workflow;
        // selected-file scans and fixture operations retain their 25s limit.
        var timeout = args.Contains("--system-triage", StringComparer.Ordinal) ? TimeSpan.FromSeconds(90)
            : args is ["--system-audit"] ? TimeSpan.FromSeconds(60) : TimeSpan.FromSeconds(25);
        var start = new ProcessStartInfo(executable) { WorkingDirectory = directory, UseShellExecute = false,
            RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        // Triage intentionally visits TEMP/TMP. Give each staged fixture its
        // own empty staging area so this test never scans the host's shared
        // tool/build temporary trees or creates helper files outside the repo.
        var temporary = Path.Combine(directory, "temporary");
        Directory.CreateDirectory(temporary);
        start.Environment["TEMP"] = temporary;
        start.Environment["TMP"] = temporary;
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var child = Process.Start(start)!;
        var output = child.StandardOutput.ReadToEndAsync();
        var error = child.StandardError.ReadToEndAsync();
        try
        {
            await child.WaitForExitAsync().WaitAsync(timeout);
            Assert.Equal(0, child.MainWindowHandle);
            return (child.ExitCode, await output, await error);
        }
        finally
        {
            if (!child.HasExited) { child.Kill(true); await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10)); }
        }
    }
}
