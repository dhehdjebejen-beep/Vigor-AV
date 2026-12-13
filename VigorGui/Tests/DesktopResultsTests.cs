using System.Diagnostics;
using System.IO;
using VigorGui.Core;
using Xunit;
using Xunit.Abstractions;

namespace VigorGui.Tests;

public sealed class DesktopResultsTests(ITestOutputHelper output)
{
    [Fact]
    public void BoundedViewsMatchStableReferenceOrderAcrossEveryScoreAndStatus()
    {
        var random = new Random(71);
        var files = Enumerable.Range(0, 50_000).Select(index => File(index, random.Next(101),
            index % 3 == 0 ? "error" : index % 3 == 1 ? "scanned" : "skipped")).ToArray();
        var original = files.ToArray();
        var results = new DesktopResults(files);
        Assert.Equal(files.OrderByDescending(file => file.Score).Take(DesktopResults.RowLimit), results.All.Select(row => row.Result));
        Assert.Equal(files.Where(file => file.Score > 0 || file.Status.Kind == "error")
            .OrderByDescending(file => file.Score).Take(DesktopResults.RowLimit), results.Review.Select(row => row.Result));
        Assert.Equal(files.Count(file => file.Score > 0), results.ScoredCount);
        Assert.Equal(files.Count(file => file.Score > 0 || file.Status.Kind == "error"), results.ReviewCount);
        Assert.Equal(original, files);
        var common = results.All.Join(results.Review, row => row.Result, row => row.Result, (all, review) => (all, review));
        Assert.All(common, pair => Assert.Same(pair.all, pair.review));
    }

    [Fact]
    public void LateErrorsRemainVisibleWhenCleanRowsFillTheAllView()
    {
        var files = Enumerable.Range(0, DesktopResults.RowLimit + 30).Select(index => File(index, 0, "scanned")).ToList();
        var error = File(999_999, 0, "error");
        files.Add(error);
        var results = new DesktopResults(files);
        Assert.Equal(DesktopResults.RowLimit, results.All.Count);
        Assert.Same(error, Assert.Single(results.Review).Result);
        Assert.Equal(1, results.ReviewCount);
        Assert.Equal(0, results.ScoredCount);
    }

    [Fact]
    public void SharedRowsRetainReviewStateAndKeepDuplicatePathsIndependent()
    {
        var first = File(1, 80, "scanned");
        var duplicate = File(1, 80, "scanned");
        var results = new DesktopResults([first, duplicate]);
        results.Review[0].StateKey = "IgnoreState";
        results.Review[1].StateKey = "QuarantinedState";
        Assert.Same(results.Review[0], results.All[0]);
        Assert.Equal("IgnoreState", results.All[0].StateKey);
        Assert.Equal("QuarantinedState", results.All[1].StateKey);
        Assert.False(results.All[1].CanQuarantine);
        Assert.Empty(new DesktopResults([]).All);
        Assert.Empty(new DesktopResults([]).Review);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(101)]
    [InlineData(int.MaxValue)]
    public void InvalidEngineScoreProducesAnOperationalError(int score) =>
        Assert.Throws<InvalidDataException>(() => new DesktopResults([File(0, score, "scanned")]));

    [Fact]
    public void LargeFindingCellsAreBoundedCachedAndLiveTranslatedWithoutLosingSourceEvidence()
    {
        var originalLanguage = UiText.Current.Language;
        try
        {
            var explanation = new string('a', 511) + "\U0001f6e1" + new string('b', 100_000);
            var file = File(0, 80, "scanned");
            file.Findings = Enumerable.Range(0, 10_000).Select(index => new Finding
            { Engine = "synthetic", RuleId = $"inert_{index}", Explanation = explanation }).ToList();
            var row = new ThreatRow(file);
            UiText.Current.Language = "ru";
            var before = GC.GetAllocatedBytesForCurrentThread();
            var preview = row.Evidence;
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Assert.Same(preview, row.Evidence);
            Assert.True(preview.Length < 2300);
            Assert.Contains("inert_0", preview);
            Assert.Contains(UiText.Current["ResultEvidenceLimited"], preview);
            _ = new System.Text.UTF8Encoding(false, true).GetBytes(preview);
            Assert.True(allocated < 64 * 1024, $"Cell preview allocated {allocated:N0} B.");
            UiText.Current.Language = "en";
            row.RefreshLanguage();
            Assert.Contains("Preview limited.", row.Evidence);
            Assert.DoesNotContain("Просмотр ограничен", row.Evidence);
            Assert.Equal(10_000, file.Findings.Count);
            Assert.Same(explanation, file.Findings[^1].Explanation);
            var report = new ScanReport { Files = [file] };
            // Export retains more evidence than the compact table cell.
            Assert.Contains("inert_4", ReportExporter.Render(report));
            output.WriteLine($"10,000 findings with a 100 KiB field: cell {preview.Length:N0} characters / {allocated:N0} B allocation; repeated reads reuse the string.");
        }
        finally { UiText.Current.Language = originalLanguage; }
    }

    [Fact]
    public void LargeInventoryUsesLessAllocationThanFullSortAndRebuild()
    {
        var files = Enumerable.Range(0, 150_000).Select(index => File(index, index % 101, "scanned")).ToArray();
        _ = new DesktopResults([File(0, 0, "scanned")]);
        var clock = Stopwatch.StartNew();
        var before = GC.GetAllocatedBytesForCurrentThread();
        var results = new DesktopResults(files);
        var boundedBytes = GC.GetAllocatedBytesForCurrentThread() - before;
        var boundedMs = clock.Elapsed.TotalMilliseconds;
        before = GC.GetAllocatedBytesForCurrentThread();
        clock.Restart();
        var reference = files.OrderByDescending(file => file.Score).Take(DesktopResults.RowLimit).Select(file => new ThreatRow(file)).ToArray();
        var sortBytes = GC.GetAllocatedBytesForCurrentThread() - before;
        clock.Stop();
        Assert.Equal(reference.Select(row => row.Result), results.All.Select(row => row.Result));
        Assert.True(boundedBytes < sortBytes, $"Bounded views allocated {boundedBytes:N0} B; sorting allocated {sortBytes:N0} B.");
        output.WriteLine($"150,000 files: bounded views {boundedMs:F2} ms / {boundedBytes:N0} B; full sort {clock.Elapsed.TotalMilliseconds:F2} ms / {sortBytes:N0} B.");
    }

    private static FileResult File(int index, int score, string status) => new()
    {
        Path = $"synthetic-{index}.txt", Score = score, Status = new() { Kind = status }
    };
}
