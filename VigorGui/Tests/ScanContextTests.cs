using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Xml.Linq;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class ScanContextTests
{
    private static readonly string Hash = new('a', 64);
    private static FileResult File(string path) => new()
    { Path = path, Size = 10, Score = 35, Severity = "Suspicious", Status = new() { Kind = "scanned" }, Hashes = new() { Sha256 = Hash } };
    private static AuthenticodeResult Signature(string path, string hash, string status = "valid") =>
        new(path, status, "0x00000000", hash, "catalog", new("Example <Publisher>", "subject", "issuer", "1", new('b', 64)));

    [Fact]
    public void VerificationBindsPathAndRawHashAndNeverChangesVerdicts()
    {
        using var fixture = new FixtureDirectory();
        var file = File(fixture.Write("inert.exe", "synthetic"));
        ScanContext.Bind(file, Signature(file.Path, Hash.ToUpperInvariant()));
        Assert.Equal("valid", file.Signature.Status);
        Assert.Equal("Example <Publisher>", file.Signature.Publisher);
        Assert.Equal(35, file.Score); Assert.Equal("Suspicious", file.Severity);
        foreach (var changed in new[] { Signature(file.Path, new('c', 64)), Signature(file.Path + ".other", Hash) })
        {
            ScanContext.Bind(file, changed);
            Assert.Equal("file_changed", file.Signature.Status);
            Assert.Null(file.Signature.Publisher);
        }
        ScanContext.Bind(file, Signature(file.Path, Hash, "untrusted"));
        Assert.Null(file.Signature.Publisher);
    }

    [Fact]
    public void StartupPathsAreExactNormalizedAndPreserveSharedSourcesAndIncompleteCoverage()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("space folder/inert.exe", "synthetic");
        var inventory = new AutorunInventory();
        inventory.AddCommand('"' + path + "\" --inert", "Run/test");
        inventory.AddCommand(path + " --inert", "Service/test");
        inventory.AddCommand('"' + path + "\" --inert", "Run/test");
        foreach (var invalid in new[] { "inert.exe", "\"unterminated", @"\\host\share\inert.exe", path + ":stream" })
            inventory.AddCommand(invalid, "invalid");
        var observed = inventory.ForPath(path.ToUpperInvariant());
        Assert.Equal("observed", observed.Status);
        Assert.Equal(new[] { "Run/test", "Service/test" }, observed.Sources);
        Assert.NotEmpty(observed.Scope);
        Assert.Equal("not_observed", inventory.ForPath(path + ".other").Status);
        inventory.Issues.Add("synthetic denied source");
        Assert.Equal("incomplete", inventory.ForPath(path + ".other").Status);
        Assert.Single(inventory.ForPath(path).Issues);
    }

    [Fact]
    public void StartupCommandFindsTheExecutableAfterDirectoryNamesContainingExe()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("tools.exe/archive.exe-cache/inert.EXE", "synthetic");
        var inventory = new AutorunInventory();
        inventory.AddCommand(path + " --inert", "Run/test");
        Assert.Equal("observed", inventory.ForPath(path).Status);
        Assert.Equal("not_observed", inventory.ForPath(Path.Combine(fixture.Path, "tools.exe")).Status);
        Assert.Single(inventory.Paths);
    }

    [Fact]
    public void StandaloneStartupAndServiceDllPathsKeepTheirExactIdentity()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("tools.exe cache/inert.dll", "synthetic");
        var inventory = new AutorunInventory();
        inventory.AddFilePath(path, "Service DLL/test");
        inventory.AddFilePath(" \"" + path + "\" ", "Startup/test");
        foreach (var invalid in new[] { path + ":stream", "inert.dll", "\"unterminated", @"\\host\share\inert.dll" })
            inventory.AddFilePath(invalid, "invalid");
        var observed = inventory.ForPath(path);
        Assert.Equal("observed", observed.Status);
        Assert.Equal(new[] { "Service DLL/test", "Startup/test" }, observed.Sources);
        Assert.Equal("not_observed", inventory.ForPath(Path.Combine(fixture.Path, "tools.exe")).Status);
        Assert.Single(inventory.Paths);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AmbiguousTaskSettingsNeverInventStartupEvidence(bool duplicateSettings)
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("inert.exe", "synthetic");
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        var settings = new XElement(ns + "Settings", new XElement(ns + "Enabled", "true"));
        var task = new XDocument(new XElement(ns + "Task", settings,
            new XElement(ns + "Actions", new XElement(ns + "Exec", new XElement(ns + "Command", path)))));
        if (duplicateSettings)
            task.Root!.Add(new XElement(ns + "Settings", new XElement(ns + "Enabled", "false")));
        else
            settings.Add(new XElement(ns + "Enabled", "false"));
        var inventory = new AutorunInventory();
        inventory.AddTask(task, "Scheduled task/test");
        Assert.Empty(inventory.Paths);
        Assert.Single(inventory.Issues);
        Assert.Equal("incomplete", inventory.ForPath(path).Status);
    }

    [Fact]
    public void ScheduledTaskActionsRespectTaskSettingsWithoutConfusingDisabledTriggersOrMetadata()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("task.exe", "synthetic");
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        var task = new XDocument(new XElement(ns + "Task",
            new XElement(ns + "Settings", new XElement(ns + "Enabled", "true")),
            new XElement(ns + "Triggers", new XElement(ns + "LogonTrigger", new XElement(ns + "Enabled", "false"))),
            new XElement(ns + "Actions", new XElement(ns + "Exec", new XElement(ns + "Command", path))),
            new XElement(ns + "Description", new XElement(ns + "Exec", new XElement(ns + "Command", path + ".other")))));
        var inventory = new AutorunInventory();
        inventory.AddTask(task, "Scheduled task/test");
        Assert.Equal("observed", inventory.ForPath(path).Status);
        Assert.Equal("not_observed", inventory.ForPath(path + ".other").Status);
        task.Root!.Element(ns + "Settings")!.Element(ns + "Enabled")!.Value = "false";
        var disabled = new AutorunInventory(); disabled.AddTask(task, "disabled");
        Assert.Empty(disabled.Paths);
        disabled.AddTask(new XDocument(new XElement("Other")), "invalid");
        Assert.Single(disabled.Issues);
    }

    [Theory]
    [InlineData("true", true, false)]
    [InlineData("1", true, false)]
    [InlineData("false", false, false)]
    [InlineData("0", false, false)]
    [InlineData("invalid", false, true)]
    public void ScheduledTasksUseXmlBooleanSettingsAndKeepTheirExactExecutablePath(string enabled, bool observed, bool incomplete)
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("tools.exe cache/inert.exe", "synthetic");
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        var task = new XDocument(new XElement(ns + "Task",
            new XElement(ns + "Settings", new XElement(ns + "Enabled", " " + enabled + " ")),
            new XElement(ns + "Actions", new XElement(ns + "Exec", new XElement(ns + "Command", path),
                new XElement(ns + "Arguments", "--inert")))));
        var inventory = new AutorunInventory();
        inventory.AddTask(task, "Scheduled task/test");
        Assert.Equal(observed ? "observed" : incomplete ? "incomplete" : "not_observed", inventory.ForPath(path).Status);
        Assert.Equal(observed ? 1 : 0, inventory.Paths.Count);
        Assert.DoesNotContain(Path.Combine(fixture.Path, "tools.exe"), inventory.Paths.Keys);
        Assert.Equal(incomplete, inventory.Issues.Count > 0);
    }

    [Fact]
    public void RepeatedEnrichmentClearsPublisherAndStartupEvidenceWhenVerificationCannotRun()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("inert.exe", "synthetic");
        foreach (var reason in new[] { "budget", "skipped", "missing_hash", "cancelled", "report_cancelled" })
        {
            var file = File(path);
            var report = new ScanReport { Files = [file] };
            var inventory = new AutorunInventory();
            inventory.AddCommand('"' + path + '"', "Run/test");
            ScanContext.Enrich(report, inventory, _ => Signature(path, Hash), CancellationToken.None);
            Assert.Equal("valid", file.Signature.Status);
            Assert.Equal("observed", file.Autorun.Status);
            switch (reason)
            {
                case "budget": file.Size = 128L * 1024 * 1024 + 1; break;
                case "skipped": file.Status.Kind = "skipped"; break;
                case "missing_hash": file.Hashes = null; break;
                case "report_cancelled": report.Cancelled = true; break;
            }
            ScanContext.Enrich(report, new(), _ => throw new Exception("Unexpected verification"), new(reason == "cancelled"));
            Assert.Equal("not_checked", file.Signature.Status);
            Assert.Null(file.Signature.Publisher);
            Assert.Null(file.Signature.Sha256);
            Assert.Null(file.Signature.SignerSha256);
            Assert.Empty(file.Autorun.Sources);
            Assert.Equal(reason is "cancelled" or "report_cancelled" ? "not_checked" : "not_observed", file.Autorun.Status);
            Assert.Equal(35, file.Score);
        }
    }

    [Fact]
    public void OfflineEnrichmentRespectsByteBudgetSkippedFilesFailuresAndCancellation()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("inert.exe", "synthetic");
        var first = File(path);
        var large = File(path); large.Size = 128L * 1024 * 1024 + 1;
        var skipped = File(path); skipped.Status.Kind = "skipped";
        var unsupported = File(path + ".txt");
        var failed = File(path); failed.Score = 1;
        var changed = File(path); changed.Score = 0;
        var report = new ScanReport { Files = [first, large, skipped, unsupported, failed, changed] };
        var calls = 0;
        ScanContext.Enrich(report, new(), _ => ++calls switch
        {
            1 => Signature(path, Hash),
            2 => throw new IOException("synthetic locked file"),
            _ => throw new InvalidDataException("synthetic changed file exceeded the verifier limit")
        }, CancellationToken.None);
        Assert.Equal(3, calls);
        Assert.Equal("valid", first.Signature.Status);
        Assert.Equal("not_checked", large.Signature.Status); Assert.NotNull(large.Signature.Reason);
        Assert.Equal("not_checked", skipped.Signature.Status);
        Assert.Equal("not_applicable", unsupported.Signature.Status);
        Assert.Equal("verification_error", failed.Signature.Status);
        Assert.Equal("verification_error", changed.Signature.Status);
        Assert.Equal(6, report.Files.Count);
        ScanContext.Enrich(report, new(), _ => throw new Exception("Unexpected verification"), new(true));
    }

    [Fact]
    public void CancellationDuringFinalVerificationDiscardsItsResultAndMarksTheReportCancelled()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("inert.exe", "synthetic");
        foreach (var fail in new[] { false, true })
        {
            using var cancellation = new CancellationTokenSource();
            var file = File(path);
            var report = new ScanReport { Files = [file] };
            var calls = 0;

            ScanContext.Enrich(report, new(), _ =>
            {
                calls++;
                cancellation.Cancel();
                if (fail) throw new IOException("synthetic verification failure after cancellation");
                return Signature(path, Hash);
            }, cancellation.Token);

            Assert.Equal(1, calls);
            Assert.True(report.Cancelled);
            Assert.Equal("not_checked", file.Signature.Status);
            Assert.Null(file.Signature.Publisher);
            Assert.Null(file.Signature.Sha256);
            Assert.Null(file.Signature.SignerSha256);
            Assert.Equal(35, file.Score);
            Assert.Equal("Suspicious", file.Severity);
        }
    }

    [Fact]
    public void RealSignedImageProducesPublisherContextAndRoundTripsIntoEscapedLocalizedReports()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "cmd.exe");
        using var input = System.IO.File.OpenRead(path);
        var hash = Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant();
        var file = File(path); file.Hashes!.Sha256 = hash;
        var report = new ScanReport { Files = [file] };
        ScanContext.Enrich(report, new(), AuthenticodeVerifier.Verify, CancellationToken.None);
        Assert.Equal("valid", file.Signature.Status);
        Assert.Contains("Microsoft", file.Signature.Publisher!, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("revocation not checked", file.Signature.Policy);
        var roundTrip = JsonSerializer.Deserialize<ScanReport>(JsonSerializer.Serialize(report, WireJson.Options), WireJson.Options)!;
        Assert.Equal(hash, roundTrip.Files[0].Signature.Sha256);
        Assert.Equal("not_observed", roundTrip.Files[0].Autorun.Status);
        file.Signature.Publisher = "Example <Publisher>";
        foreach (var language in new[] { "ru", "en" })
        {
            var html = ReportExporter.Render(report, language);
            Assert.Contains("Example &lt;Publisher&gt;", html);
            Assert.DoesNotContain("Example <Publisher>", html);
            Assert.Contains(language == "ru" ? "Издатель / подпись" : "Publisher / signature", html);
        }
        Assert.Equal(35, file.Score);
    }

    [Fact]
    public void ProcessAndSharedServiceHostsAreMappedWithoutInventingTrafficAttribution()
    {
        var snapshot = new NetworkSnapshot(DateTimeOffset.UtcNow,
            [new("TCP4", "127.0.0.1", 80, "127.0.0.1", 1234, "Established", 42),
             new("UDP4", "0.0.0.0", 53, null, null, "Bound", 99)], []);
        var owners = new ActivityOwners(new Dictionary<uint, string> { [42] = "shared-host" },
            [new("beta", "Beta service", "Running", 42), new("alpha", "Alpha service", "Running", 42),
             new("stopping", "Stopping service", "StopPending", 0)], ["partial inventory"]);
        var result = NetworkConnections.WithOwners(snapshot, owners);
        Assert.False(result.Complete);
        Assert.Equal("shared-host", result.Connections[0].ProcessName);
        Assert.Equal(new[] { "alpha", "beta" }, result.Connections[0].ServiceNames);
        Assert.Null(result.Connections[1].ProcessName); Assert.Empty(result.Connections[1].ServiceNames!);
        Assert.Null(result.Connections[1].RemoteAddress);
        Assert.Equal(3, result.Services.Count);
    }
}
