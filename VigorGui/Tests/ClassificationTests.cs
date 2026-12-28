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
    [InlineData("ru")]
    [InlineData("en")]
    public void TriageAndDocumentEvidenceKeepsRawIdentitiesAndLocalizedReviewText(string language)
    {
        var ui = new UiText { Language = language };
        const string path = @"C:\Отчёты & logs\1,2.pdf";
        const string original = "Проверка \"PDF\" & <review>";
        var file = new FileResult { Path = path, Status = new() { Kind = "scanned" },
            Intelligence = new() { FormatSummary = [new() { Name = "pdf.object_streams", Value = "2" }] },
            Autorun = new() { Status = "observed", Sources = ["Scheduled task/one", "Active Setup/two", "Service DLL/three"] } };
        var audit = new LiveProcessAudit();
        var report = new ScanReport { Files = [file], LiveProcessAudit = audit };
        foreach (var rule in new[] { "task.suspicious_action", "winlogon.shell", "winlogon.userinit", "registry.appinit",
            "registry.debugger_override", "registry.exit_monitor", "registry.exit_monitor_flag", "registry.defender_exclusion",
            "registry.defender_realtime", "registry.defender_tamper", "registry.firewall_disabled", "process.missing_image",
            "process.staged_interpreter" })
            audit.Observations.Add(new() { RuleId = rule, Location = path, Explanation = original });
        foreach (var rule in new[] { "html.blob_delivery", "html.data_download", "html.data_refresh", "html.web_refresh",
            "html.svg_active", "script.hta_shell", "script.hta_execute", "script.staged_shell", "office.ole_native",
            "office.ole.limit", "office.ole.malformed", "office.vba_malformed", "office.vba_project", "office.vba_directory",
            "office.vba_shell", "office.vba_autoexec", "office.msi_binary", "office.msi_custom_action", "pdf.active_attachment" })
            file.Findings.Add(new() { Engine = rule.StartsWith("html.") ? "script" : rule.Split('.')[0], RuleId = rule, Explanation = original });
        var evidence = FileInspectorEvidence.Build(file, ui);
        var html = ReportExporter.Render(report, language);
        var details = LiveProcessText.Details(audit, language);
        Assert.Contains("/ObjStm", evidence.Parsers);
        Assert.Contains("/ObjStm", html);
        Assert.Contains(System.Net.WebUtility.HtmlEncode(path), html);
        Assert.Contains(System.Net.WebUtility.HtmlEncode(original), html);
        Assert.DoesNotContain("<review>", html);
        foreach (var rule in file.Findings.Select(f => f.RuleId).Concat(audit.Observations.Select(o => o.RuleId))
            .Concat(["task.executable", "registry.active_setup", "registry.service_dll"]))
        {
            var copy = EvidenceText.Describe(rule, language == "ru")!.Value;
            Assert.NotEqual(copy, EvidenceText.Describe(rule, language != "ru")!.Value);
            Assert.Contains(System.Net.WebUtility.HtmlEncode(copy.Title), html);
            Assert.Contains(System.Net.WebUtility.HtmlEncode(copy.Explanation), html);
            if (file.Findings.Any(f => f.RuleId == rule)) Assert.Contains(copy.Explanation, evidence.Findings);
            else if (audit.Observations.Any(o => o.RuleId == rule)) Assert.Contains(copy.Explanation, details);
        }
        var json = JsonSerializer.Serialize(report, WireJson.Options);
        var restored = JsonSerializer.Deserialize<ScanReport>(json, WireJson.Options)!;
        Assert.Equal(path, restored.Files[0].Path);
        Assert.Equal(original, restored.LiveProcessAudit!.Observations[0].Explanation);
        Assert.Equal(original, restored.Files[0].Findings[0].Explanation);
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
