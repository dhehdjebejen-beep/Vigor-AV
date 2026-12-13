using System.IO;
using VigorGui.Core;
using Xunit;
using Xunit.Abstractions;

namespace VigorGui.Tests;

public sealed class ReportExportTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData("ru", "Без оценки", "Размер неизвестен", "байт", "Исключено", "0,40 с")]
    [InlineData("en", "Not scored", "Size unavailable", "bytes", "Excluded", "0.40 s")]
    public void OnlyScannedFilesGetVerdictsAndObservedZeroIsDistinctFromUnknown(
        string language, string unscored, string unknown, string bytes, string excluded, string elapsed)
    {
        var report = new ScanReport
        {
            Root = "Deep", Summary = new() { Scanned = 1, Skipped = 2, Errors = 2 }, ElapsedMs = 400,
            Issues = [new() { Path = "missing-\u202E.txt", Operation = "read root metadata", Message = "missing & inaccessible" }],
            Files = [
                new() { Path = "empty", Status = new() { Kind = "scanned" }, Hashes = new() { Sha256 = "empty-digest" } },
                new() { Path = "private", Status = new() { Kind = "skipped", Reason = "Excluded" } },
                new() { Path = "busy-\u202E.txt", Size = 13, Status = new() { Kind = "error", Issue = new() { Operation = "open file", Message = "busy <file>" } } },
                new() { Path = "large", Size = 5, Status = new() { Kind = "skipped", Reason = "TooLarge" } },
                new() { Path = "missing", Status = new() { Kind = "error", Issue = new() { Operation = "read metadata" } } }
            ]
        };
        var html = ReportExporter.Render(report, language);
        Assert.Contains(elapsed + " · " + (language == "ru" ? "Глубокий анализ" : "Deep"), html);
        Assert.Contains(@"missing-\u202E.txt · read root metadata: missing &amp; inaccessible", html);
        var rows = html.Split("<article class=\"report-file\"").Skip(1).Select(row => row.Split("</article>")[0]).ToArray();
        Assert.Equal(5, rows.Length);
        Assert.Contains("0/100", rows[0]);
        Assert.Contains("SHA-256: empty-digest", rows[0]);
        Assert.Contains($"0 {bytes}", rows[0]);
        Assert.All(rows.Skip(1), row =>
        {
            Assert.Contains(unscored, row);
            Assert.DoesNotContain("/100", row);
            Assert.DoesNotContain("badge clean", row);
            Assert.DoesNotContain("data-score", row);
            Assert.DoesNotContain("SHA-256", row);
            Assert.DoesNotContain("<details>", row);
        });
        Assert.Contains("data-status=\"skipped\"", rows[1]);
        Assert.Contains(excluded, rows[1]);
        Assert.Contains(unknown, rows[1]);
        Assert.DoesNotContain($"0 {bytes}", rows[1]);
        Assert.Contains("data-status=\"error\"", rows[2]);
        Assert.Contains("data-path=\"busy-\u202E.txt\"", rows[2]);
        Assert.Contains("<h2>busy-\\u202E.txt</h2>", rows[2]);
        Assert.Contains($"13 {bytes}", rows[2]);
        Assert.Contains("busy &lt;file&gt;", rows[2]);
        Assert.Contains($"5 {bytes}", rows[3]);
        Assert.Contains(unknown, rows[4]);
    }

    [Fact]
    public void ExportNeverCreatesAMissingScanInput()
    {
        using var fixture = new FixtureDirectory();
        var missing = Path.Combine(fixture.Path, "отчёт.html");
        var report = new ScanReport
        {
            Summary = new() { Errors = 1 },
            Issues = [new() { Path = missing, Kind = "NotFound", Operation = "read root metadata" }]
        };
        Assert.Throws<IOException>(() => ReportExporter.SaveNew(missing.ToUpperInvariant(), report));
        Assert.Empty(Directory.GetFiles(fixture.Path));
        var separate = Path.Combine(fixture.Path, "partial.html");
        ReportExporter.SaveNew(separate, report);
        Assert.Contains(missing, File.ReadAllText(separate));
        Assert.False(File.Exists(missing));
    }

    [Fact]
    public void StreamedLargeExportMatchesRenderedHtmlWithLowerManagedAllocation()
    {
        using var fixture = new FixtureDirectory();
        // Inert evidence shares its input storage; output is approximately 4 MiB.
        var report = new ScanReport { EngineMessages = Enumerable.Repeat(new string('x', 16 * 1024), 256).ToList() };
        _ = ReportExporter.Render(new()); // Initialize embedded resources outside measurement.
        var before = GC.GetAllocatedBytesForCurrentThread();
        var html = ReportExporter.Render(report);
        var renderedBytes = GC.GetAllocatedBytesForCurrentThread() - before;
        var path = Path.Combine(fixture.Path, "large.html");
        before = GC.GetAllocatedBytesForCurrentThread();
        ReportExporter.SaveNew(path, report);
        var streamedBytes = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(html, File.ReadAllText(path));
        Assert.True(streamedBytes < renderedBytes,
            $"Streaming allocated {streamedBytes:N0} bytes; in-memory rendering allocated {renderedBytes:N0}.");
        Assert.Single(Directory.GetFiles(fixture.Path));
        output.WriteLine($"HTML: {html.Length:N0} characters; managed allocation: render {renderedBytes:N0} B, stream {streamedBytes:N0} B.");
    }
}
