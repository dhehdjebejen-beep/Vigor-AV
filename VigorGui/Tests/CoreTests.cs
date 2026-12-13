using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class CoreTests
{
    [Theory]
    [InlineData(0, 100)] [InlineData(3, 100)] [InlineData(1, 0)] [InlineData(2, 513)]
    public void SettingsRejectOutOfBudgetValues(int threads, int size) => Assert.Throws<ArgumentException>(() => new ScannerSettings { Threads = threads, MaxFileSizeMiB = size }.Validate());

    [Theory]
    [InlineData(1, 1)] [InlineData(2, 512)] [InlineData(2, 100)]
    public void SettingsAcceptInclusiveLimits(int threads, int size) => new ScannerSettings { Threads = threads, MaxFileSizeMiB = size }.Validate();

    [Theory]
    [InlineData("ru", false)]
    [InlineData("en", true)]
    public void SettingsPersistLanguageAndAgreementAcceptance(string language, bool accepted)
    {
        using var fixture = new FixtureDirectory();
        var store = new SettingsStore(fixture.Path);
        store.Save(new ScannerSettings { Language = language, EulaAccepted = accepted });
        var loaded = store.Load();
        Assert.Equal(language, loaded.Language);
        Assert.Equal(accepted, loaded.EulaAccepted);
    }

    [Theory]
    [InlineData("")]
    [InlineData("fr")]
    public void SettingsRejectUnsupportedLanguages(string language) =>
        Assert.Throws<ArgumentException>(() => new ScannerSettings { Language = language }.Validate());

    [Fact]
    public void SettingsRoundTripAndInvalidSettingsNeverOverwritePreviousFile()
    {
        using var fixture = new FixtureDirectory();
        var store = new SettingsStore(fixture.Path);
        store.Save(new ScannerSettings { Threads = 1, MaxFileSizeMiB = 20, Exclusions = [fixture.Path] });
        var loaded = store.Load();
        Assert.Equal(1, loaded.Threads); Assert.Equal(20, loaded.MaxFileSizeMiB); Assert.Equal([fixture.Path], loaded.Exclusions);
        Assert.Throws<ArgumentException>(() => store.Save(new ScannerSettings { Threads = 8 }));
        Assert.Equal(1, store.Load().Threads);
        Assert.Single(Directory.GetFiles(fixture.Path));
    }

    [Fact]
    public void SettingsDetectMalformedOrOversizedInputAndRequireReviewedAiRules()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("settings.json", "{invalid");
        Assert.Throws<JsonException>(() => new SettingsStore(fixture.Path).Load());
        File.WriteAllText(path, new string(' ', 128 * 1024 + 1));
        Assert.Throws<InvalidDataException>(() => new SettingsStore(fixture.Path).Load());
        Assert.Throws<ArgumentException>(() => new ScannerSettings { EnableAiRules = true }.Validate());
        Assert.Throws<ArgumentException>(() => new ScannerSettings { Exclusions = Enumerable.Repeat("x", 257).ToList() }.Validate());
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\example.dll")]
    [InlineData(@"c:\WINDOWS\SysWOW64\example.dll")]
    [InlineData(@"C:\Windows\WinSxS\example.dll")]
    [InlineData(@"C:\Windows\Boot\example.dll")]
    [InlineData(@"C:\Windows\System32\drivers\example.sys")]
    [InlineData(@"C:\Boot\example")]
    [InlineData(@"C:\pagefile.sys")]
    [InlineData(@"C:\Scanner\VigorScanner.exe")]
    [InlineData(@"\\?\C:\Windows\System32\example.dll")]
    [InlineData(@"\\?\C:\Scanner\VigorScanner.exe")]
    public void SystemAndScannerPathsAreProtected(string path) => Assert.True(ActionPolicy.IsProtected(path, @"C:\Windows", @"C:\Scanner"));

    [Theory]
    [InlineData(@"C:\Users\example\Downloads\file.bin")]
    [InlineData(@"C:\Windows-other\file.bin")]
    [InlineData(@"C:\Scanner-other\file.bin")]
    public void ProtectionUsesWholeComponents(string path) => Assert.False(ActionPolicy.IsProtected(path, @"C:\Windows", @"C:\Scanner"));

    [Fact]
    public void QuarantineRequiresConfirmationACompleteResultAndAReviewedDigest()
    {
        using var fixture = new FixtureDirectory();
        var file = new FileResult { Path = fixture.Write("input", "ordinary text"), Score = 10, Status = new() { Kind = "scanned" }, Hashes = new() { Sha256 = new string('a', 64) } };
        Assert.Throws<InvalidOperationException>(() => ActionPolicy.RequireQuarantine(file, false, @"C:\Windows", @"C:\Scanner"));
        ActionPolicy.RequireQuarantine(file, true, @"C:\Windows", @"C:\Scanner");
        file.Status.Kind = "skipped";
        Assert.Throws<InvalidOperationException>(() => ActionPolicy.RequireQuarantine(file, true, @"C:\Windows", @"C:\Scanner"));
        file.Status.Kind = "scanned"; file.Score = 0;
        Assert.Throws<InvalidOperationException>(() => ActionPolicy.RequireQuarantine(file, true, @"C:\Windows", @"C:\Scanner"));
        file.Score = 10; file.Hashes.Sha256 = "invalid";
        Assert.Throws<InvalidOperationException>(() => ActionPolicy.RequireQuarantine(file, true, @"C:\Windows", @"C:\Scanner"));
    }

    [Theory]
    [InlineData(ScanMode.Quick, "quick")]
    [InlineData(ScanMode.Custom, "smart")]
    [InlineData(ScanMode.Full, "smart")]
    [InlineData(ScanMode.Deep, "deep")]
    public void FourModesMapToActualEngineProfiles(ScanMode mode, string expected)
    {
        using var fixture = new FixtureDirectory();
        var target = fixture.Write("space & ' name.txt", "ordinary text");
        var arguments = ScannerArguments.ForScan(new(mode, [target], new()), target, fixture.Path);
        Assert.Contains(expected, arguments); Assert.Equal(target, arguments[^1]);
        Assert.Contains("--json", arguments); Assert.Contains("--progress-json", arguments);
        Assert.Equal(mode == ScanMode.Quick, arguments.Contains("--system-triage"));
        var start = ScannerArguments.StartInfo("engine.exe", fixture.Path, arguments);
        Assert.False(start.UseShellExecute); Assert.True(start.CreateNoWindow);
        Assert.Equal(arguments, start.ArgumentList); Assert.Empty(start.Arguments);
    }

    [Theory]
    [InlineData(ScanMode.Quick, 100, 16)]
    [InlineData(ScanMode.Quick, 1, 1)]
    [InlineData(ScanMode.Quick, 512, 16)]
    [InlineData(ScanMode.Custom, 100, 100)]
    [InlineData(ScanMode.Deep, 512, 512)]
    public void QuickHasABoundedFileBudgetAndOtherModesRespectTheConfiguredLimit(ScanMode mode, int configuredMiB, int expectedMiB)
    {
        using var fixture = new FixtureDirectory();
        var settings = new ScannerSettings { MaxFileSizeMiB = configuredMiB };
        var arguments = ScannerArguments.ForScan(new(mode, [fixture.Path], settings), fixture.Path, fixture.Path).ToList();
        Assert.Equal(((long)expectedMiB * 1024 * 1024).ToString(System.Globalization.CultureInfo.InvariantCulture),
            arguments[arguments.IndexOf("--max-file-size") + 1]);
        Assert.Equal(configuredMiB, settings.MaxFileSizeMiB);
    }

    [Fact]
    public void ForgeAndAiSettingsChangeRealArgumentsAndMissingForgeIsAnError()
    {
        using var fixture = new FixtureDirectory();
        var settings = new ScannerSettings { EnableForge = true };
        Assert.Throws<DirectoryNotFoundException>(() => ScannerArguments.ForScan(new(ScanMode.Deep, [fixture.Path], settings), fixture.Path, fixture.Path));
        Directory.CreateDirectory(Path.Combine(fixture.Path, "rules", "yara_forge"));
        settings.EnableAiRules = true; settings.AiRulesPath = fixture.Write("reviewed.yar", "// inert local rules");
        var arguments = ScannerArguments.ForScan(new(ScanMode.Deep, [fixture.Path], settings), fixture.Path, fixture.Path);
        Assert.Contains("--external-rules", arguments); Assert.Contains("--ai-rules", arguments);
        Assert.Single(arguments.Where(value => value == "--no-forge"));
    }

    [Theory]
    [InlineData(ScanMode.Quick)]
    [InlineData(ScanMode.Custom)]
    [InlineData(ScanMode.Full)]
    public void FastProfilesDoNotLoadTheOptionalForgePack(ScanMode mode)
    {
        using var fixture = new FixtureDirectory();
        Directory.CreateDirectory(Path.Combine(fixture.Path, "rules", "yara_forge"));
        var settings = new ScannerSettings { EnableForge = true };
        var arguments = ScannerArguments.ForScan(new(mode, [fixture.Path], settings), fixture.Path, fixture.Path);
        Assert.Contains("--no-forge", arguments);
        Assert.DoesNotContain("--external-rules", arguments);
    }

    [Fact]
    public void MultipleTargetsShareOneInvocationAndPreserveLiteralPaths()
    {
        using var fixture = new FixtureDirectory();
        var first = fixture.Write("-literal & ü.txt", "ordinary text");
        var second = fixture.Write("nested/space name.txt", "ordinary text");
        var settings = new ScannerSettings { EnableAiRules = true, AiRulesPath = fixture.Write("reviewed.yar", "// inert") };
        var arguments = ScannerArguments.ForScan(new(ScanMode.Custom, [first, second], settings), new[] { first, second }, fixture.Path);
        Assert.Equal(first, arguments[^1]);
        Assert.Equal("--", arguments[^2]);
        Assert.Equal(second, arguments[arguments.ToList().IndexOf("--target") + 1]);
        Assert.Single(arguments.Where(value => value == "--ai-rules"));
        Assert.Single(arguments.Where(value => value == "--profile"));
        Assert.Throws<ArgumentException>(() => ScannerArguments.ForScan(new(ScanMode.Custom, [], new()), Array.Empty<string>(), fixture.Path));
    }

    [Fact]
    public void TargetNormalizationDeduplicatesOverlapsWithoutLosingSiblingPrefixes()
    {
        using var fixture = new FixtureDirectory();
        var child = fixture.Write("folder/input.txt", "hello");
        var sibling = fixture.Write("folder-other/input.txt", "hello");
        var parent = Path.GetDirectoryName(child)!;
        var result = EngineClient.NormalizeTargets([child, parent, parent.ToUpperInvariant(), sibling]);
        Assert.Equal(2, result.Count); Assert.Contains(parent, result); Assert.Contains(sibling, result);
    }

    [Fact]
    public void HtmlExportEscapesAllUntrustedEvidenceAndNeverTruncatesExistingOutputs()
    {
        using var fixture = new FixtureDirectory();
        var report = new ScanReport { Cancelled = true, Files = [new() { Path = "<script>bad</script>", Findings = [new() { RuleId = "a&b", Explanation = "<img src=x>" }] }], EngineMessages = ["<unsafe>"] };
        var html = ReportExporter.Render(report);
        Assert.DoesNotContain("<script>", html); Assert.DoesNotContain("<img src=x>", html);
        Assert.Contains("&lt;script&gt;", html); Assert.Contains("partial report", html); Assert.Contains("&lt;unsafe&gt;", html);
        var path = Path.Combine(fixture.Path, "report.html");
        ReportExporter.SaveNew(path, report);
        Assert.Throws<IOException>(() => ReportExporter.SaveNew(path, new()));
        Assert.Equal(html, File.ReadAllText(path));
        Assert.Single(Directory.GetFiles(fixture.Path));
    }

    [Fact]
    public void FailedHtmlExportPublishesNothingAndRemovesItsStagingFile()
    {
        using var fixture = new FixtureDirectory();
        var path = Path.Combine(fixture.Path, "report.html");
        var malformed = new ScanReport { Files = [null!] };
        Assert.Throws<NullReferenceException>(() => ReportExporter.SaveNew(path, malformed));
        Assert.Empty(Directory.GetFiles(fixture.Path));
    }

    [Theory]
    [InlineData("ru", "Результаты сканирования")]
    [InlineData("en", "Scan findings")]
    public void InteractiveReportsRetainEscapedParserIocAndDisassemblyEvidence(string language, string heading)
    {
        var file = new FileResult { Path = "a\"<unsafe>.pdf", Score = 81, Severity = "Critical", Status = new() { Kind = "scanned" },
            Intelligence = new() {
                FormatSummary = [new() { Name = "java.class", Value = "class<probe>" }],
                Iocs = new() { Complete = false, Indicators = [new() { Kind = "Url", Value = "https://example.test/<inert>", Source = "document" }] },
                Disassembly = [new() { Format = "PE", Architecture = "x64", BasicBlockCount = 3, ControlFlowEdges = 4 }],
                EntryInstructions = [new() { Address = "0xffffffffffffffff", Kind = "ret", Bytes = "c3" }] },
            Findings = [new() { Engine = "signature-rules", RuleId = "yara.inert_marker", Explanation = "<img src=x>", Offset = 17 }] };
        var report = new ScanReport { Files = [file] };
        var html = ReportExporter.Render(report, language);
        Assert.Contains($"lang=\"{language}\"", html); Assert.Contains(heading, html);
        Assert.Contains("id=\"report-controls\" hidden", html);
        Assert.Contains("report-search", html); Assert.Contains("report-sort", html);
        Assert.Contains("&lt;inert&gt;", html); Assert.Contains("class&lt;probe&gt;", html);
        Assert.Contains("0xffffffffffffffff", html); Assert.Contains("yara.inert_marker", html);
        Assert.Contains("@ 0x11", html); Assert.DoesNotContain("<img src=x>", html);
        Assert.Contains("data-path=\"a&quot;&lt;unsafe&gt;.pdf\"", html);
        Assert.DoesNotContain("href=", html);
    }

    [Fact]
    public void VaultTimestampIncludesMillisecondsAndOffsetAndLegacyMetadataIsUnknown()
    {
        var entry = new VaultEntry();
        Assert.Equal("—", entry.Timestamp); Assert.Null(entry.ReviewedScore);
        entry.QuarantinedAtUnixMs = 1800000000123;
        Assert.Contains(".123 ", entry.Timestamp);
        Assert.Matches(@"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.123 [+-]\d{2}:\d{2}", entry.Timestamp);
        entry.QuarantinedAtUnixMs = long.MaxValue;
        Assert.Equal("—", entry.Timestamp);
    }

    [Fact]
    public void IntegrityManifestVerifiesBothBinariesAndDetectsTamperingAndTraversal()
    {
        using var fixture = new FixtureDirectory();
        Assert.False(IntegrityVerifier.Verify(fixture.Path).Anchored);
        var engine = fixture.Write("vigor_scanner.exe", "inert synthetic engine placeholder");
        var gui = fixture.Write("VigorScanner.exe", "inert synthetic gui placeholder");
        string Hash(string file) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file)));
        var hashes = new Dictionary<string, string> { ["vigor_scanner.exe"] = Hash(engine), ["VigorScanner.exe"] = Hash(gui) };
        var manifest = fixture.Write("integrity.json", JsonSerializer.Serialize(hashes));
        Assert.True(IntegrityVerifier.Verify(fixture.Path).Anchored);
        var addedRule = fixture.Write("rules/unlisted.yar", "// inert added resource");
        Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
        File.Delete(addedRule);
        File.AppendAllText(engine, "changed");
        Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
        hashes["vigor_scanner.exe"] = Hash(engine); hashes["../escape"] = new string('a', 64);
        File.WriteAllText(manifest, JsonSerializer.Serialize(hashes));
        Assert.Throws<InvalidDataException>(() => IntegrityVerifier.Verify(fixture.Path));
    }

    [Fact]
    public void ReportAggregationPreservesPartialStateErrorsAndTotals()
    {
        var result = new ScanReport();
        result.Append(new() { Cancelled = true, Summary = new() { Scanned = 1, Skipped = 2, Errors = 3, BytesScanned = 42, MaxScore = 70 }, Issues = [new() { Message = "locked" }] });
        result.Append(new() { Summary = new() { Scanned = 4, BytesScanned = 8 } });
        Assert.True(result.Cancelled); Assert.Equal(5, result.Summary.Scanned); Assert.Equal(50, result.Summary.BytesScanned);
        Assert.Equal(70, result.Summary.MaxScore); Assert.Single(result.Issues);
        Assert.Throws<InvalidDataException>(() => result.Append(new() { SchemaVersion = 2 }));
    }
}
