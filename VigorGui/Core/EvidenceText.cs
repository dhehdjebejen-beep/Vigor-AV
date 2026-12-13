using System.Globalization;
using System.Text;

namespace VigorGui.Core;

/// <summary>Bounded, inert, selectable evidence shared by the drawer and HTML export.</summary>
public static class EvidenceText
{
    public const int MaxCharacters = 64 * 1024;
    public const int MaxItems = 256;
    public const int MaxFieldCharacters = 8192;
    public const string DefaultLimitNotice = "Evidence display limited.";

    public static string DisplayIdentity(string value)
    {
        StringBuilder? visible = null;
        for (var index = 0; index < value.Length; index++)
        {
            var character = value[index];
            if (char.IsControl(character) || char.GetUnicodeCategory(character) == UnicodeCategory.Format)
            {
                visible ??= new StringBuilder(value.Length).Append(value, 0, index);
                visible.Append("\\u").Append(((int)character).ToString("X4", CultureInfo.InvariantCulture));
            }
            else visible?.Append(character);
        }
        return visible?.ToString() ?? value;
    }

    public static string Findings(IEnumerable<Finding> findings, string empty, string limited = DefaultLimitNotice, string query = "", CancellationToken cancellation = default, Func<Finding, string>? explanation = null)
        => FormatFindings(findings, new Display(), empty, limited, query, cancellation, explanation);

    // A table cell must stay small even when a file carries many findings.
    // The inspector and export retain their separate, larger evidence budgets.
    public static string Preview(IEnumerable<Finding> findings, string limited)
        => FormatFindings(findings, new Display(2048, 8, 512), "", limited, "", default);

    public static string Issues(IEnumerable<ScanIssue> issues, string limited, Func<string, string>? formatMessage = null)
    {
        var display = new Display(8192, 32, 1024);
        return display.Join(issues.Select(issue => $"{display.Field(issue.Path)}: {display.Field(formatMessage?.Invoke(issue.Message) ?? issue.Message)}"), "", limited);
    }

    private static string FormatFindings(IEnumerable<Finding> findings, Display display, string empty, string limited, string query, CancellationToken cancellation, Func<Finding, string>? explanation = null)
    {
        return display.Join(findings.Where(f => Matches(cancellation, query, f.Engine, f.RuleId, f.Explanation)).Select(f =>
            $"{display.Field(f.Engine)} / {display.Field(f.RuleId)}" + (f.Offset is { } offset ? $" @ 0x{offset:x}" : "")
            + $"\n{display.Field(explanation is null ? f.Explanation : explanation(f))}"), empty, limited);
    }

    public static string Parsers(FileResult file, string empty, string limited = DefaultLimitNotice, string query = "", CancellationToken cancellation = default, string language = "en", Func<Finding, string>? explanation = null)
    {
        var display = new Display();
        var intel = file.Intelligence;
        var ru = language == "ru";
        return display.Join(intel.FormatSummary.Where(p => Matches(cancellation, query, p.Name, p.Value)).Select(p => $"{display.Field(p.Name)}: {display.Field(p.Value)}")
            .Concat(file.Findings.Where(f => f.Engine != "signature-rules" && Matches(cancellation, query, f.Engine, f.RuleId, f.Explanation))
                .Select(f => $"{display.Field(f.Engine)} / {display.Field(f.RuleId)}" + (f.Offset is { } offset ? $" @ 0x{offset:x}" : "")
                    + $"\n{display.Field(explanation is null ? f.Explanation : explanation(f))}"))
            .Concat(intel.Sections.Where(s => Matches(cancellation, query, s.Name)).Select(s => $"{display.Field(s.Name)} @ 0x{s.Offset:x} · {s.Size} {(ru ? "байт" : "bytes")} · H={s.Entropy.ToString("F3", System.Globalization.CultureInfo.GetCultureInfo(ru ? "ru-RU" : "en-US"))}"))
            .Concat(intel.Disassembly.Where(c => Matches(cancellation, query, c.Format, c.Architecture)).Select(c => $"{display.Field(c.Format)} / {display.Field(c.Architecture)} @ 0x{c.FileOffset:x} · {c.InstructionCount} {(ru ? "инструкций" : "instructions")} · {c.BasicBlockCount} {(ru ? "блоков" : "blocks")} · {c.ControlFlowEdges} {(ru ? "рёбер" : "edges")} · CFG {c.CyclomaticComplexity}"))
            .Concat(intel.EntryInstructions.Where(i => Matches(cancellation, query, i.Address, i.Bytes, i.Kind, i.Target)).Select(i => $"{display.Field(i.Address)}  {display.Field(i.Bytes)}  {display.Field(i.Kind)} {display.Field(i.Target)}"))
            .Concat(intel.CertificateSha256.Where(c => Matches(cancellation, query, c)).Select(c => (ru ? "SHA-256 сертификата: " : "Certificate SHA-256: ") + display.Field(c))), empty, limited);
    }

    public static string Iocs(FileIntelligence intel, string empty, string limited = DefaultLimitNotice, string query = "", CancellationToken cancellation = default, string language = "en")
    {
        var display = new Display();
        return display.Join(intel.Iocs.Indicators.Where(i => Matches(cancellation, query, i.Kind, i.Source, i.Value)).Select(i =>
            $"{display.Field(i.Kind)} · {display.Field(i.Source)}" + (i.DecodedSource is { } decoded ? $" [{decoded}]" : "")
            + (i.Offset is { } offset ? $" @ 0x{offset:x}" : "") + $"\n{display.Field(i.Value)}")
            .Concat(intel.PhishingIocs.Where(i => Matches(cancellation, query, i.Format, i.Value) || i.Indicators.Any(s => Matches(cancellation, query, s)))
                .Select(i => $"{display.Field(i.Format)} · {display.Labels(i.Indicators)}\n{display.Field(i.Value)}"))
            .Concat(intel.Iocs.Decoded.Where(d => Matches(cancellation, query, d.Transform, d.Text)).Select(d => $"{display.Field(d.Transform)} · {(language == "ru" ? "глубина" : "depth")} {d.Depth} · {(language == "ru" ? "родительский блок" : "parent")} {d.Parent?.ToString() ?? "—"}\n{display.Field(d.Text)}")), empty, limited);
    }

    private static bool Matches(CancellationToken cancellation, string query, string? first,
        string? second = null, string? third = null, string? fourth = null)
    {
        cancellation.ThrowIfCancellationRequested();
        return query.Length == 0 || first?.Contains(query, StringComparison.OrdinalIgnoreCase) == true
            || second?.Contains(query, StringComparison.OrdinalIgnoreCase) == true
            || third?.Contains(query, StringComparison.OrdinalIgnoreCase) == true
            || fourth?.Contains(query, StringComparison.OrdinalIgnoreCase) == true;
    }

    private sealed class Display(int maxCharacters = MaxCharacters, int maxItems = MaxItems, int maxFieldCharacters = MaxFieldCharacters)
    {
        private bool truncated;
        public string Field(string? value)
        {
            value ??= "";
            if (value.Length <= maxFieldCharacters) return value;
            truncated = true;
            return value[..Boundary(value, maxFieldCharacters)] + "…";
        }

        public string Labels(IReadOnlyList<string> values)
        {
            var text = new StringBuilder();
            for (var i = 0; i < values.Count; i++)
            {
                if (i == maxItems || text.Length + 2 >= maxFieldCharacters) { truncated = true; break; }
                if (i > 0) text.Append(", ");
                var value = values[i];
                var remaining = maxFieldCharacters - text.Length;
                if (value.Length > remaining)
                {
                    text.Append(value.AsSpan(0, Boundary(value, remaining)));
                    truncated = true;
                    break;
                }
                text.Append(value);
            }
            return text.ToString();
        }

        public string Join(IEnumerable<string> values, string empty, string limited)
        {
            var text = new StringBuilder();
            var count = 0;
            using var rows = values.GetEnumerator();
            while (rows.MoveNext())
            {
                if (count == maxItems) { truncated = true; break; }
                var separatorLength = count > 0 ? Environment.NewLine.Length * 2 : 0;
                if (maxCharacters - text.Length <= separatorLength) { truncated = true; break; }
                if (count++ > 0) text.AppendLine().AppendLine();
                var remaining = maxCharacters - text.Length;
                var row = rows.Current;
                if (row.Length > remaining)
                {
                    text.Append(row.AsSpan(0, Boundary(row, Math.Max(0, remaining))));
                    truncated = true;
                    break;
                }
                text.Append(row);
            }
            if (truncated) text.AppendLine().Append(limited);
            return text.Length == 0 ? empty : text.ToString();
        }

        private static int Boundary(string value, int length) => length > 0 && length < value.Length
            && char.IsHighSurrogate(value[length - 1]) && char.IsLowSurrogate(value[length]) ? length - 1 : length;
    }
}
