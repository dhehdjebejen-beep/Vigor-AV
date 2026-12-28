using System.Globalization;
using System.Net;
using System.Text;

namespace VigorGui.Core;

public static class ReportExporter
{
    private static readonly string Styles = Asset("ReportAssets.css");
    private static readonly string Script = Asset("ReportInteraction.js") + "\n" + Asset("ReportAssets.js");
    private static string Asset(string name)
    {
        using var source = typeof(ReportExporter).Assembly.GetManifestResourceStream("VigorGui.Core." + name)
            ?? throw new InvalidOperationException("Report asset is missing: " + name);
        using var reader = new StreamReader(source);
        return reader.ReadToEnd();
    }

    public static string Render(ScanReport report, string language = "en")
    {
        using var text = new StringWriter();
        WriteTo(text, report, language);
        return text.ToString();
    }

    private static void WriteTo(TextWriter text, ScanReport report, string language)
    {
        static string E(string? value) => WebUtility.HtmlEncode(value ?? "");
        var ru = language == "ru";
        var culture = CultureInfo.GetCultureInfo(ru ? "ru-RU" : "en-US");
        string T(string english) => ReportText.Translate(english, ru);
        string Verdict(string value) => value switch
        {
            "Clean" => T("Clean"), "Suspicious" => T("Suspicious"),
            "Malicious" => T("Malicious"), "Critical" => T("Critical"), _ => value
        };
        var none = T("No evidence found within the analysis performed.");
        text.Write($"<!doctype html><html lang=\"{(ru ? "ru" : "en")}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\"><title>Vigor \u00b7 {T("Scan report")}</title><style>{Styles}</style></head><body><main>");
        text.Write($"<header><span class=\"eyebrow\">VIGOR / {T("STATIC ANALYSIS")}</span><h1>{T("Scan findings")}</h1><p>{T("Read-only static analysis - Findings require review. A zero score is not a safety guarantee.")}</p></header>");
        text.Write("<section class=\"cards\">");
        foreach (var (label, value) in new[] {
            (T("Scanned"), report.Summary.Scanned),
            (T("Scored files"), (long)report.Files.Count(file => file.Status.Kind == "scanned" && file.Score > 0)),
            (T("Skipped"), report.Summary.Skipped), (T("Errors"), report.Summary.Errors) })
            text.Write($"<article><strong>{value.ToString("N0", culture)}</strong><span>{label}</span></article>");
        var elapsed = (report.ElapsedMs / 1000).ToString("F2", culture);
        var scope = report.Root is "Quick" or "Full" or "Custom" or "Deep" ? T(report.Root) : report.Root;
        text.Write($"</section><p class=\"warning\">{(report.Cancelled ? T("Cancelled - partial report") : T("Scan completed; review skips, errors and analysis limits."))}</p><p class=\"muted\">{report.Summary.BytesScanned.ToString("N0", culture)} {T("bytes")} · {elapsed} {(ru ? "с" : "s")} · {E(scope)}</p>");
        text.Write($"<div id=\"report-controls\" hidden><label>{T("Search files and evidence")}<input id=\"report-search\" type=\"search\" autocomplete=\"off\"></label><label>{T("Filter")}<select id=\"report-filter\"><option value=\"all\">{T("All files")}</option><option value=\"scored\">{T("Scored files")}</option><option value=\"critical\">{T("Critical")}</option><option value=\"errors\">{T("Errors / skipped")}</option></select></label><label>{T("Order")}<select id=\"report-sort\"><option value=\"score\">{T("Highest score")}</option><option value=\"path\">{T("Path")}</option></select></label><button id=\"report-reset\" type=\"button\">{T("Reset")}</button><output id=\"report-count\" aria-live=\"polite\"></output></div><p id=\"report-empty\" role=\"status\" aria-live=\"polite\" hidden>{T("No files match these filters.")}</p><section id=\"report-files\">");
        foreach (var file in report.Files)
        {
            var status = file.Status;
            var scanned = status.Kind == "scanned";
            var score = scanned ? $" data-score=\"{file.Score}\"" : "";
            text.Write($"<article class=\"report-file\"{score} data-path=\"{E(file.Path)}\" data-status=\"{E(status.Kind)}\"><div class=\"file-heading\"><h2>{E(EvidenceText.DisplayIdentity(file.Path))}</h2>");
            if (scanned)
            {
                var severity = file.Score switch { 0 => "clean", < 50 => "suspicious", < 80 => "malicious", _ => "critical" };
                text.Write($"<span class=\"badge {severity}\">{file.Score}/100 · {E(Verdict(file.Severity))}</span>");
            }
            else
            {
                var label = status.Kind switch { "skipped" => T("Skipped"), "error" => T("Error"), _ => "" };
                text.Write($"<span class=\"badge warning\">{(label == "" ? "" : label + " · ")}{T("Not scored")}</span>");
            }
            text.Write("</div><p class=\"digest\">");
            if (scanned && !string.IsNullOrEmpty(file.Hashes?.Sha256)) text.Write($"SHA-256: {E(file.Hashes.Sha256)}<br>");
            var unknownSize = status is { Kind: "skipped", Reason: "Excluded" or "DepthLimit" } && file.Size == 0
                || status is { Kind: "error", Issue.Operation: "read metadata" };
            text.Write(unknownSize ? T("Size unavailable") : $"{file.Size.ToString("N0", culture)} {T("bytes")}");
            if (scanned) text.Write($" · {T("Scanned")}");
            if (status.Reason is { Length: > 0 } reason) text.Write($" · {E(T(reason))}");
            if (status.Issue?.Message is { Length: > 0 } message) text.Write($" · {E(message)}");
            text.Write("</p>");
            if (status.Kind is "skipped" or "error")
            {
                text.Write("</article>");
                continue;
            }
            if (scanned && !string.IsNullOrEmpty(file.ThreatFamily)) text.Write($"<p class=\"threat-summary\">{E(ThreatText.Summary(file, language))}</p>");
            text.Write($"<p>{T("Publisher / signature")}</p><pre>{E(ScanContextText.Signature(file.Signature, language))}</pre><p>{T("Startup configuration")}</p><pre>{E(ScanContextText.Autorun(file.Autorun, language))}</pre>");
            text.Write($"<details><summary>{T("Analysis evidence")} \u00b7 {file.Findings.Count}</summary><h3>YARA</h3><pre>{E(EvidenceText.Findings(file.Findings.Where(f => f.Engine == "signature-rules"), none, T(EvidenceText.DefaultLimitNotice)))}</pre><h3>PE / PDF / Java / CFG</h3><pre>{E(EvidenceText.Parsers(file, none, T(EvidenceText.DefaultLimitNotice), language: language))}</pre><h3>IOC</h3><pre>{E(EvidenceText.Iocs(file.Intelligence, none, T(EvidenceText.DefaultLimitNotice), language: language))}</pre>");
            if (file.Intelligence.Limited) text.Write($"<p class=\"warning\">{T("Some evidence reached analysis limits.")}</p>");
            text.Write("</details></article>");
        }
        text.Write("</section>");
        if (report.LiveProcessAudit is { } audit)
        {
            text.Write($"<section class=\"process-audit\"><h2>{(ru ? "Проверка процессов, автозапуска и защиты" : "Running process audit, startup and protection settings")}</h2><p>{E(LiveProcessText.Summary(audit, language))}</p>");
            foreach (var observation in audit.Observations) text.Write($"<pre>{E(LiveProcessText.Observation(observation, language, includeOriginal: true))}</pre>");
            foreach (var issue in audit.Issues) text.Write($"<pre class=\"warning\">{E(issue)}</pre>");
            text.Write("</section>");
        }
        foreach (var issue in report.Issues) text.Write($"<pre class=\"warning\">{E(EvidenceText.DisplayIdentity(issue.Path))} \u00b7 {E(issue.Operation)}: {E(issue.Message)}</pre>");
        foreach (var message in report.EngineMessages) text.Write($"<pre class=\"muted\">{E(message)}</pre>");
        text.Write($"</main><script type=\"text/javascript\">{Script}</script></body></html>");
    }

    public static void SaveNew(string path, ScanReport report, string language = "en")
    {
        StorageGuard.RejectLinks(path);
        var destination = PathIdentity.Normalize(path).TrimEnd('.', ' ');
        // A missing root only appears in Issues. File.Move's no-overwrite
        // check alone would let a report become the input on the next scan.
        foreach (var issue in report.Issues)
        {
            if (issue.Kind == "NotFound" && !string.IsNullOrEmpty(issue.Path)
                && string.Equals(PathIdentity.Normalize(issue.Path).TrimEnd('.', ' '),
                    destination, StringComparison.OrdinalIgnoreCase))
                throw new IOException("The report path matches a missing scan input.");
        }
        var directory = Path.GetDirectoryName(Path.GetFullPath(path))!;
        var staging = Path.Combine(directory, ".vigor-report-" + Guid.NewGuid().ToString("N") + ".tmp");
        var ownsStaging = false;
        try
        {
            // Stream evidence instead of retaining a second complete HTML report.
            // Publish only a closed, complete file; Move never overwrites a destination.
            using (var output = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                ownsStaging = true;
                using var writer = new StreamWriter(output, new UTF8Encoding(false));
                WriteTo(writer, report, language);
            }
            StorageGuard.RejectLinks(path);
            File.Move(staging, path, overwrite: false);
            ownsStaging = false;
        }
        finally
        {
            try { if (ownsStaging) File.Delete(staging); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
