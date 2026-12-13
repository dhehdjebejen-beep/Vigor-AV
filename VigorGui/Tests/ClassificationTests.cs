using System.Text.Json;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class ClassificationTests
{
    [Fact]
    public void ProcessAuditSummaryAndBoundedPreviewSwitchLanguagesWithoutLosingReportEvidence()
    {
        var audit = new LiveProcessAudit { ProcessesChecked = 40, CommandsUnavailable = 3,
            Observations = Enumerable.Range(0, 40).Select(i => new ProcessObservation
                { Location = $"pid:{i} (ordinary.exe)", RuleId = "process.shell_command" }).ToList() };
        Assert.Contains("для проверки: 40", LiveProcessText.Summary(audit, "ru"));
        Assert.Contains("review items: 40", LiveProcessText.Summary(audit, "en"));
        Assert.Contains("HTML report", LiveProcessText.Details(audit, "en"));
        Assert.DoesNotContain("pid:39", LiveProcessText.Details(audit, "en"));
        var report = new ScanReport { LiveProcessAudit = audit };
        Assert.Contains("pid:39", ReportExporter.Render(report, "en"));
        audit.Observations[0].Location = new string('x', 100000);
        Assert.True(LiveProcessText.Details(audit, "ru").Length < 8300);
        Assert.Equal("", LiveProcessText.Summary(null, "ru"));
        Assert.Equal("", LiveProcessText.Details(null, "en"));
    }
    [Theory]
    [InlineData("Heuristic")]
    [InlineData("Trojan")]
    [InlineData("Ransomware")]
    [InlineData("Dropper")]
    [InlineData("Downloader")]
    [InlineData("HackTool")]
    [InlineData("PUP")]
    [InlineData("Suspicious.Filename")]
    public void CategoriesSurviveWireSerializationAndLiveLanguageSwitching(string category)
    {
        var file = new FileResult { Path = "ordinary.bin", Score = 60, Severity = "Malicious", ThreatFamily = category,
            Status = new() { Kind = "scanned" }, SummaryRu = "Требуется проверка: " + category };
        var report = new ScanReport { Files = [file], LiveProcessAudit = new() { ProcessesChecked = 7,
            CommandsUnavailable = 2, Observations = [new() { RuleId = "process.script_command", Location = "pid:123 (<image>)", Explanation = "review & verify" }] } };
        var copy = JsonSerializer.Deserialize<ScanReport>(JsonSerializer.Serialize(report, WireJson.Options), WireJson.Options)!;
        var aggregate = new ScanReport(); aggregate.Append(copy);
        Assert.Equal(category, Assert.Single(aggregate.Files).ThreatFamily);
        Assert.Equal(7, aggregate.LiveProcessAudit!.ProcessesChecked);
        Assert.Contains("Требуется проверка", ThreatText.Summary(file, "ru"));
        Assert.Contains("execution is unconfirmed", ThreatText.Summary(file, "en"));
        var ru = ReportExporter.Render(aggregate, "ru");
        var en = ReportExporter.Render(aggregate, "en");
        Assert.Contains(category, ru); Assert.Contains(category, en);
        Assert.Contains("Running process audit", en);
        Assert.Contains("&lt;image&gt;", en); Assert.DoesNotContain("(<image>)", en);
        Assert.DoesNotContain("Требуется проверка", en);
        file.Score = 0; Assert.Equal("", ThreatText.Summary(file, "ru"));
    }
}
