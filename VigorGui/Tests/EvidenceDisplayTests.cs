using System.Text;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class EvidenceDisplayTests
{
    [Fact]
    public void ErrorTooltipBoundsEnumerationFieldsAndAllocationWithoutChangingExportEvidence()
    {
        var message = new string('a', 1023) + "\U0001f6e1" + new string('b', 100_000);
        var visited = 0;
        IEnumerable<ScanIssue> Issues()
        {
            for (var index = 0; index < 100_000; index++)
            {
                Assert.True(++visited <= 33, "Tooltip enumerated more than its display budget.");
                yield return new() { Path = $"inert-{index}", Message = message };
            }
        }
        const string notice = "Error preview limited.";
        // Initialize formatting before measuring the bounded path.
        _ = EvidenceText.Issues([], notice);
        var before = GC.GetAllocatedBytesForCurrentThread();
        var preview = EvidenceText.Issues(Issues(), notice);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.True(preview.Length <= 8192 + Environment.NewLine.Length + notice.Length);
        Assert.Contains("inert-0", preview);
        Assert.EndsWith(notice, preview);
        Assert.True(allocated < 128 * 1024, $"Error tooltip allocated {allocated:N0} B.");
        _ = new System.Text.UTF8Encoding(false, true).GetBytes(preview);
        Assert.Equal("", EvidenceText.Issues([], notice));

        var report = new ScanReport { Issues = [new() { Path = "inert", Message = message + " FINAL_EVIDENCE" }] };
        Assert.DoesNotContain("FINAL_EVIDENCE", EvidenceText.Issues(report.Issues, notice));
        Assert.Contains("FINAL_EVIDENCE", ReportExporter.Render(report));
        Assert.EndsWith(" FINAL_EVIDENCE", report.Issues[0].Message);

        visited = 0;
        IEnumerable<ScanIssue> ShortIssues()
        {
            for (var index = 0; index < 100_000; index++)
            {
                visited++;
                yield return new() { Path = $"short-{index}", Message = "ordinary error" };
            }
        }
        preview = EvidenceText.Issues(ShortIssues(), notice);
        Assert.Equal(33, visited); // One lookahead establishes that the list is incomplete.
        Assert.Contains("short-31:", preview);
        Assert.DoesNotContain("short-32:", preview);
        Assert.EndsWith(notice, preview);
    }

    [Fact]
    public void ParserFindingsKeepTheirExactByteOffsetsInTheInspectorAndExport()
    {
        var file = new FileResult { Findings = [new() { Engine = "inert-parser", RuleId = "fixture.offset", Offset = 0x1234, Explanation = "ordinary evidence" }] };
        Assert.Contains("inert-parser / fixture.offset @ 0x1234", EvidenceText.Parsers(file, "empty"));
        Assert.Contains("fixture.offset @ 0x1234", ReportExporter.Render(new() { Files = [file] }, "en"));
    }

    [Fact]
    public void CancelledSearchStopsEvenWhenNoEvidenceMatches()
    {
        using var cancellation = new CancellationTokenSource();
        var visited = 0;
        IEnumerable<Finding> Values()
        {
            while (true)
            {
                if (++visited == 100) cancellation.Cancel();
                if (visited > 100) throw new InvalidOperationException("Search ignored cancellation");
                yield return new Finding { Explanation = "ordinary evidence" };
            }
        }
        Assert.Throws<OperationCanceledException>(() => EvidenceText.Findings(Values(), "empty", query: "absent", cancellation: cancellation.Token));
        Assert.Equal(100, visited);
        var file = new FileResult { Intelligence = new() { FormatSummary = [new() { Name = "pdf.objects" }],
            Iocs = new() { Indicators = [new() { Value = "https://example.test" }] } } };
        Assert.Throws<OperationCanceledException>(() => EvidenceText.Parsers(file, "empty", cancellation: cancellation.Token));
        Assert.Throws<OperationCanceledException>(() => EvidenceText.Iocs(file.Intelligence, "empty", cancellation: cancellation.Token));
    }

    [Fact]
    public void DisplayLimitsPreserveSearchAccessToLaterFindingsWithoutMutatingEvidence()
    {
        var findings = Enumerable.Range(0, 1024).Select(i => new Finding {
            Engine = "signature-rules", RuleId = "yara.inert_" + i, Explanation = "ordinary evidence " + i, Offset = i
        }).ToList();
        var all = EvidenceText.Findings(findings, "empty", "LIMIT");
        Assert.Contains("LIMIT", all);
        Assert.Contains("yara.inert_255", all);
        Assert.DoesNotContain("yara.inert_256", all);
        var filtered = EvidenceText.Findings(findings, "empty", "LIMIT", "INERT_900");
        Assert.Contains("yara.inert_900 @ 0x384", filtered);
        Assert.DoesNotContain("LIMIT", filtered);
        Assert.Equal("empty", EvidenceText.Findings(findings, "empty", "LIMIT", "absent"));
        Assert.Equal(1024, findings.Count);
        Assert.Equal("ordinary evidence 900", findings[900].Explanation);
    }

    [Fact]
    public void CharacterAndFieldLimitsPreserveUnicodeAndExplicitlyMarkOmittedEvidence()
    {
        var longText = new string('a', EvidenceText.MaxFieldCharacters - 1) + "😀" + new string('b', 100_000);
        var findings = Enumerable.Range(0, 50).Select(i => new Finding { RuleId = "rule_" + i, Explanation = longText });
        var text = EvidenceText.Findings(findings, "empty", "LIMIT");
        Assert.EndsWith("LIMIT", text);
        Assert.True(text.Length <= EvidenceText.MaxCharacters + 16);
        Assert.DoesNotContain(new string('b', 100), text);
        // A strict encoder rejects split surrogate pairs rather than silently
        // replacing them. Both per-field and aggregate truncation retain UTF-16.
        _ = new UTF8Encoding(false, true).GetBytes(text);
        Assert.Equal(longText, findings.First().Explanation);
    }

    [Fact]
    public void EvidenceEnumerationStopsAtTheDisplayBudget()
    {
        var visited = 0;
        IEnumerable<Finding> Values()
        {
            while (true)
            {
                if (++visited > EvidenceText.MaxItems + 1) throw new InvalidOperationException("Unbounded enumeration");
                yield return new Finding { Explanation = "ordinary" };
            }
        }
        Assert.Contains("LIMIT", EvidenceText.Findings(Values(), "empty", "LIMIT"));
        Assert.Equal(EvidenceText.MaxItems + 1, visited);
    }

    [Fact]
    public void ParserAndIocFiltersKeepEvidenceContextAndBoundEveryTextSource()
    {
        var file = new FileResult { Intelligence = new() {
            FormatSummary = [new() { Name = "pdf.objects", Value = "4" }],
            Iocs = new() {
                Indicators = [new() { Kind = "Url", Source = "document", Value = "https://example.test/review", Offset = 99 }],
                Decoded = [new() { Transform = "base64", Depth = 2, Parent = 0, Text = new string('x', 100_000) }]
            },
            PhishingIocs = [new() { Format = "PDF", Value = "https://other.test", Indicators = Enumerable.Repeat("ordinary", 1000).ToList() }]
        } };
        Assert.Contains("pdf.objects: 4", EvidenceText.Parsers(file, "empty", "LIMIT", "PDF"));
        Assert.Equal("empty", EvidenceText.Parsers(file, "empty", "LIMIT", "absent"));
        var url = EvidenceText.Iocs(file.Intelligence, "empty", "LIMIT", "EXAMPLE.TEST");
        Assert.Contains("Url · document @ 0x63", url);
        Assert.DoesNotContain("other.test", url);
        var decoded = EvidenceText.Iocs(file.Intelligence, "empty", "LIMIT", "base64");
        Assert.Contains("base64 · depth 2 · parent 0", decoded);
        Assert.EndsWith("LIMIT", decoded);
        Assert.True(decoded.Length < EvidenceText.MaxCharacters);
        Assert.EndsWith("LIMIT", EvidenceText.Iocs(file.Intelligence, "empty", "LIMIT"));
    }

    [Theory]
    [InlineData("ru", "Отображение данных ограничено.")]
    [InlineData("en", "Evidence display limited.")]
    public void ReportDisplayLimitsAreLocalizedAndKeepHtmlInert(string language, string notice)
    {
        var file = new FileResult { Findings = Enumerable.Range(0, 1024).Select(i => new Finding {
            Engine = "signature-rules", RuleId = "yara.inert_" + i, Explanation = "<img src=x>"
        }).ToList() };
        var html = ReportExporter.Render(new() { Files = [file] }, language);
        Assert.Contains(notice, html);
        Assert.Contains("&lt;img src=x&gt;", html);
        Assert.DoesNotContain("<img src=x>", html);
        Assert.DoesNotContain("yara.inert_256", html);
        Assert.Equal(1024, file.Findings.Count);
    }
}
