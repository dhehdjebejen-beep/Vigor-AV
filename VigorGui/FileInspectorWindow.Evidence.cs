using System.Text;
using VigorGui.Core;

namespace VigorGui;

/// <summary>Formats the retained scan snapshot only. No filesystem or network access.</summary>
internal sealed record FileInspectorEvidence(string Findings, string Yara, string Parsers, string Iocs,
    long StructuralCount, long YaraCount, long FastRuleCount, long IocCount, bool CertificatePresent, bool CertificateChecked,
    int CertificateCount, bool Limited, bool ParserIncomplete, bool DisplayLimited)
{
    // These two bars share a denominator of recorded observations, never a
    // fabricated risk percentage or a guessed contribution to the engine score.
    public long ObservationCount => StructuralCount + YaraCount + FastRuleCount + IocCount;

    internal static IReadOnlyList<string> Summary(FileResult file, UiText text) => file.Findings.Take(6).Select(finding =>
    {
        var (title, explanation) = Copy(finding, text);
        var code = text.Language == "ru" && !IsIndicatorCode(finding.RuleId) ? ""
            : $"\n{FileInspectorWindow.DisplayIdentity(Clip(finding.RuleId, 160))}";
        var original = text.Language == "ru" || string.IsNullOrWhiteSpace(finding.Explanation) ? ""
            : $"\n{FileInspectorWindow.DisplayIdentity(Clip(finding.Explanation, 500))}";
        return $"• {title}{code}\n{explanation}{original}";
    }).ToArray();

    private static bool IsIndicatorCode(string value) => value.Length is > 2 and <= EvidenceText.MaxFieldCharacters
        && value.IndexOf('.') is > 0 && value[^1] != '.'
        && value.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-' or ':');

    private static readonly HashSet<string> StructuralEngines = new(StringComparer.OrdinalIgnoreCase)
    { "pe", "pe-imports", "elf", "macho", "binary", "script", "java", "pdf", "office", "dex", "archive", "disasm" };

    internal static FileInspectorEvidence Build(FileResult file, UiText text, CancellationToken cancellation = default)
    {
        cancellation.ThrowIfCancellationRequested();
        long structural = 0, yara = 0, fastRules = 0;
        var limited = file.Intelligence.Limited;
        var parserIncomplete = false;
        foreach (var finding in file.Findings)
        {
            cancellation.ThrowIfCancellationRequested();
            // The engine records skipped/truncated analysis in the findings
            // collection too. Those diagnostics are not detection matches.
            var parserIssue = ParserIssue(finding);
            parserIncomplete |= parserIssue != ParserIssueKind.None;
            if (IsAnalysisLimit(finding)) limited = true;
            // Unsupported formats are coverage diagnostics. Malformed format
            // findings can contribute to the engine score and remain counted
            // as structural observations, with an explicit incomplete notice.
            else if (parserIssue == ParserIssueKind.Unsupported) continue;
            else if (IsYara(finding)) yara++;
            else if (IsFastRule(finding)) fastRules++;
            else if (StructuralEngines.Contains(finding.Engine)) structural++;
        }
        var intel = file.Intelligence;
        var certificatePresent = intel.CertificateSha256.Count > 0;
        var certificateChecked = false;
        foreach (var property in intel.FormatSummary)
        {
            cancellation.ThrowIfCancellationRequested();
            if (property.Name == "pe.certificate_present" && bool.TryParse(property.Value, out var present))
            {
                certificateChecked = true;
                certificatePresent |= present;
            }
        }
        foreach (var region in intel.Disassembly)
        {
            cancellation.ThrowIfCancellationRequested();
            limited |= region.Truncated;
        }

        var findings = Format(d => FindingRows(file.Findings, text, d, cancellation), text, cancellation);
        var rules = Format(d => FindingRows(file.Findings, text, d, cancellation, FindingView.Rules), text, cancellation);
        var parsers = Format(d => ParserRows(file, text, d, cancellation), text, cancellation);
        var iocs = Format(d => IocRows(intel, text, d, cancellation), text, cancellation);
        return new(findings.Text, rules.Text, parsers.Text, iocs.Text,
            structural, yara, fastRules, (long)intel.Iocs.Indicators.Count + intel.PhishingIocs.Count,
            certificatePresent, certificateChecked, intel.CertificateSha256.Count, limited, parserIncomplete,
            findings.Limited || rules.Limited || parsers.Limited || iocs.Limited);
    }

    internal static bool IsYara(Finding finding) => string.Equals(finding.Engine, "signature-rules", StringComparison.OrdinalIgnoreCase);
    private static bool IsFastRule(Finding finding) => string.Equals(finding.Engine, "fast-indicators", StringComparison.OrdinalIgnoreCase);
    private static bool IsRule(Finding finding) => IsYara(finding) || IsFastRule(finding);

    private static bool IsAnalysisLimit(Finding finding)
    {
        if (finding.Engine == "office" && finding.RuleId is "office.ole.limit" or "office.xml_limit" or "office.xml_nesting_limit") return true;
        if (IsYara(finding)) return string.Equals(finding.RuleId, "rules.analysis.limit", StringComparison.OrdinalIgnoreCase);
        if (!StructuralEngines.Contains(finding.Engine)) return false;
        return string.Equals(finding.RuleId, finding.Engine + ".analysis.limit", StringComparison.OrdinalIgnoreCase)
            || string.Equals(finding.RuleId, finding.Engine + ".analysis.truncated", StringComparison.OrdinalIgnoreCase)
            || (string.Equals(finding.Engine, "office", StringComparison.OrdinalIgnoreCase)
                && string.Equals(finding.RuleId, "office.eml.analysis_limit", StringComparison.OrdinalIgnoreCase));
    }

    private enum ParserIssueKind { None, Malformed, Unsupported }

    private static ParserIssueKind ParserIssue(Finding finding)
    {
        if (finding.Engine == "office" && finding.RuleId is "office.ole.malformed" or "office.vba_malformed" or "office.xml_malformed")
            return ParserIssueKind.Malformed;
        if (!StructuralEngines.Contains(finding.Engine)) return ParserIssueKind.None;
        var separator = finding.RuleId.IndexOf('.');
        if (separator < 0 || !finding.RuleId.AsSpan(0, separator).Equals(finding.Engine, StringComparison.OrdinalIgnoreCase))
            return ParserIssueKind.None;
        var suffix = finding.RuleId.AsSpan(separator + 1);
        if (suffix.Equals("malformed", StringComparison.OrdinalIgnoreCase)
            || suffix.Equals("analysis.malformed", StringComparison.OrdinalIgnoreCase)) return ParserIssueKind.Malformed;
        if (suffix.Equals("unsupported", StringComparison.OrdinalIgnoreCase)
            || suffix.Equals("analysis.unsupported", StringComparison.OrdinalIgnoreCase)) return ParserIssueKind.Unsupported;
        return ParserIssueKind.None;
    }

    private static (string Title, string Explanation) CopyKeys(Finding finding) => ParserIssue(finding) switch
    {
        ParserIssueKind.Malformed => ("IndicatorMalformedTitle", "InspectorMalformedWhy"),
        ParserIssueKind.Unsupported => ("IndicatorUnsupportedTitle", "InspectorUnsupportedWhy"),
        _ when IsAnalysisLimit(finding) => ("IndicatorLimitTitle", "InspectorAnalysisLimitWhy"),
        _ when IsYara(finding) => ("IndicatorRuleTitle", "InspectorRuleWhy"),
        _ when IsFastRule(finding) => ("IndicatorFastTitle", "InspectorFastRuleWhy"),
        _ => (finding.Engine, finding.RuleId) switch
        {
            ("filename", "filename.double_extension") => ("IndicatorDoubleExtensionTitle", "VaultDoubleExtensionWhy"),
            ("filename", "filename.unicode_rlo") => ("IndicatorRloTitle", "VaultRloWhy"),
            ("filename", "filename.windows_device_name") => ("IndicatorDeviceTitle", "InspectorDeviceWhy"),
            ("filename", _) => ("IndicatorFilenameTitle", "InspectorFilenameWhy"),
            ("hash-db", _) => ("IndicatorHashTitle", "InspectorHashWhy"),
            ("pdf" or "office", var rule) when rule.StartsWith(finding.Engine + ".", StringComparison.Ordinal)
                && UiText.DocumentCopyKeys(rule) is { } keys => keys,
            ("pe", "pe.section.rwx") or ("elf", "elf.section.rwx") => ("IndicatorSectionTitle", "InspectorSectionWhy"),
            ("pe", "pe.section.high_entropy") or ("elf", "elf.section.high_entropy") or ("macho", "macho.section.high_entropy")
                => ("IndicatorEntropyTitle", "InspectorEntropyWhy"),
            ("pe", "pe.overlay.present") => ("IndicatorOverlayTitle", "InspectorOverlayWhy"),
            _ when StructuralEngines.Contains(finding.Engine) => ("IndicatorStructureTitle", "InspectorStructureWhy"),
            _ => ("IndicatorObservationTitle", "InspectorObservationWhy")
        }
    };

    private static (string Title, string Explanation) Copy(Finding finding, UiText text)
    {
        if (text.FindingText(finding) is { } copy) return copy;
        var keys = CopyKeys(finding);
        return (text[keys.Title], text[keys.Explanation]);
    }

    internal static string Title(Finding finding, UiText text) => Copy(finding, text).Title;
    internal static string Explanation(Finding finding, UiText text) => Copy(finding, text).Explanation;

    internal static string FindingsText(IEnumerable<Finding> findings, UiText text, string query,
        CancellationToken cancellation) => Format(display => FindingRows(findings, text, display, cancellation,
            query: query), text, cancellation, query).Text;

    internal static string VaultFindingsText(FileResult file, UiText text, string query, CancellationToken cancellation,
        bool yaraOnly = false) => Format(display => FindingRows(file.Findings, text, display, cancellation,
            yaraOnly ? FindingView.VaultYara : FindingView.VaultIndicators, query), text, cancellation, query).Text;

    internal static string ParsersText(FileResult file, UiText text, string query,
        CancellationToken cancellation) => Format(display => ParserRows(file, text, display, cancellation,
            query), text, cancellation, query).Text;

    internal static string IocsText(FileIntelligence intel, UiText text, string query,
        CancellationToken cancellation) => Format(display => IocRows(intel, text, display, cancellation,
            query), text, cancellation, query).Text;

    private static string Position(long? offset, UiText text) => offset is >= 0
        ? $" @ 0x{offset.Value:x}" : $" · {text["InspectorOffsetUnavailable"]}";

    private enum FindingView { All, Rules, Structure, VaultIndicators, VaultYara }

    private static IEnumerable<string> FindingRows(IEnumerable<Finding> findings, UiText text, Display display,
        CancellationToken cancellation, FindingView view = FindingView.All, string query = "")
    {
        foreach (var finding in findings)
        {
            cancellation.ThrowIfCancellationRequested();
            if (view switch
            {
                FindingView.Rules => !IsRule(finding),
                FindingView.Structure => IsRule(finding),
                FindingView.VaultIndicators => IsYara(finding),
                FindingView.VaultYara => !IsYara(finding),
                _ => false
            }) continue;
            var (title, explanation) = Copy(finding, text);
            if (!Matches(query, finding.Engine, finding.RuleId, finding.Explanation, title, explanation)) continue;
            if (text.Language == "ru" && view == FindingView.VaultIndicators)
            {
                var offset = finding.Offset is >= 0 ? text.Format("IndicatorByteOffset", finding.Offset) : text["InspectorOffsetUnavailable"];
                yield return $"{title} · {offset}\n{explanation}";
                continue;
            }
            var position = Position(finding.Offset, text);
            if (text.Language == "ru")
            {
                var code = IsIndicatorCode(finding.RuleId) ? $"\n{text["IndicatorCode"]} {display.Field(finding.RuleId)}" : "";
                yield return $"{title}\n{explanation}{code}{position}";
            }
            else yield return $"{title}\n{display.Field(finding.Engine)} / {display.Field(finding.RuleId)}{position}\n"
                + $"{explanation}\n{display.Field(finding.Explanation)}";
        }
    }

    private static IEnumerable<string> ParserRows(FileResult file, UiText text, Display display, CancellationToken cancellation,
        string query = "")
    {
        var intel = file.Intelligence;
        foreach (var property in intel.FormatSummary)
        {
            cancellation.ThrowIfCancellationRequested();
            var (label, value) = text.FormatPropertyText(property);
            if (!Matches(query, property.Name, property.Value, label, value)) continue;
            var code = text.Language == "ru" && IsIndicatorCode(property.Name) ? $" ({property.Name})" : "";
            yield return $"{display.Field(label)}{code}: {display.Field(value)}";
        }
        foreach (var certificate in intel.CertificateSha256)
        {
            cancellation.ThrowIfCancellationRequested();
            if (!Matches(query, certificate, text["InspectorCertificateDigest"])) continue;
            yield return $"{text["InspectorCertificateDigest"]}: {display.Field(certificate)}\n"
                + (file.Signature.Status == "not_checked" ? text["PublisherUnavailable"] : ScanContextText.Signature(file.Signature, text.Language));
        }
        foreach (var finding in FindingRows(file.Findings, text, display, cancellation, FindingView.Structure, query)) yield return finding;
        foreach (var section in intel.Sections)
        {
            cancellation.ThrowIfCancellationRequested();
            if (!Matches(query, section.Name)) continue;
            yield return $"{display.Field(section.Name)}{Position(section.Offset, text)}\n"
                + text.Format("InspectorSection", section.Size, section.Entropy);
        }
        foreach (var code in intel.Disassembly)
        {
            cancellation.ThrowIfCancellationRequested();
            if (!Matches(query, code.Format, code.Architecture)) continue;
            yield return $"{display.Field(code.Format)} / {display.Field(code.Architecture)}{Position(code.FileOffset, text)}\n"
                + text.Format("InspectorCode", code.AnalyzedBytes, code.InstructionCount, code.BasicBlockCount,
                    code.ControlFlowEdges, code.CyclomaticComplexity) + (code.Truncated ? $"\n{text["EvidenceLimited"]}" : "");
        }
        foreach (var instruction in intel.EntryInstructions)
        {
            cancellation.ThrowIfCancellationRequested();
            if (!Matches(query, instruction.Address, instruction.Bytes, instruction.Kind, instruction.Target)) continue;
            yield return $"{text["InspectorInstruction"]}{Position(instruction.Offset, text)}\n"
                + $"{display.Field(instruction.Address)}  {display.Field(instruction.Bytes)}  {display.Field(instruction.Kind)} {display.Field(instruction.Target)}";
        }
    }

    private static IEnumerable<string> IocRows(FileIntelligence intel, UiText text, Display display, CancellationToken cancellation,
        string query = "")
    {
        foreach (var ioc in intel.Iocs.Indicators)
        {
            cancellation.ThrowIfCancellationRequested();
            var kind = text.IndicatorKind(ioc.Kind);
            var origin = text.IndicatorSource(ioc.Source);
            if (!Matches(query, ioc.Kind, ioc.Source, ioc.Value, kind, origin, text["InspectorIocWhy"])) continue;
            yield return $"{display.Field(kind)} · {display.Field(origin)}{Position(ioc.Offset, text)}"
                + (ioc.DecodedSource is { } source ? $"\n{text.Format("InspectorDecodedSource", source)}" : "")
                + $"\n{display.Field(ioc.Value)}\n{text["InspectorIocWhy"]}";
        }
        foreach (var ioc in intel.PhishingIocs)
        {
            cancellation.ThrowIfCancellationRequested();
            var format = text.DocumentFormat(ioc.Format);
            if (!Matches(query, ioc.Format, format, ioc.Value, text["InspectorIocWhy"]) && !ioc.Indicators.Any(label =>
                {
                    cancellation.ThrowIfCancellationRequested();
                    return Matches(query, label, text.DocumentIndicator(label, includeExplanation: true));
                })) continue;
            display.Limited |= ioc.Indicators.Count > 16;
            var labels = ioc.Indicators.Take(16).Select(label => display.Field(text.DocumentIndicator(label, includeExplanation: true), 512));
            var descriptions = text.Language == "ru" ? string.Join("\n\n", labels.Distinct(StringComparer.Ordinal)) : string.Join(", ", labels);
            yield return $"{display.Field(format)}{Position(ioc.Offset, text)}\n{display.Field(ioc.Value)}"
                + (descriptions.Length == 0 ? "" : "\n" + display.Field(descriptions))
                + $"\n{text["InspectorIocWhy"]}";
        }
        foreach (var decoded in intel.Iocs.Decoded)
        {
            cancellation.ThrowIfCancellationRequested();
            var transform = text.IndicatorTransform(decoded.Transform);
            if (!Matches(query, decoded.Transform, decoded.Text, transform)) continue;
            yield return $"{display.Field(transform)} · "
                + text.Format("InspectorDecode", decoded.Depth, decoded.Parent?.ToString(text.Culture) ?? "—")
                + $"\n{display.Field(decoded.Text)}";
        }
    }

    private static bool Matches(string query, params string?[] values) => query.Length == 0
        || values.Any(value => value?.Contains(query, StringComparison.OrdinalIgnoreCase) == true);

    private static (string Text, bool Limited) Format(Func<Display, IEnumerable<string>> rows, UiText text, CancellationToken cancellation,
        string query = "")
    {
        cancellation.ThrowIfCancellationRequested();
        var display = new Display();
        var result = new StringBuilder();
        var count = 0;
        foreach (var row in rows(display))
        {
            cancellation.ThrowIfCancellationRequested();
            var separator = count > 0 ? Environment.NewLine.Length * 2 : 0;
            if (count == EvidenceText.MaxItems || result.Length + separator >= EvidenceText.MaxCharacters)
            { display.Limited = true; break; }
            if (count++ > 0) result.AppendLine().AppendLine();
            var remaining = EvidenceText.MaxCharacters - result.Length;
            result.Append(row.AsSpan(0, Boundary(row, Math.Min(row.Length, remaining))));
            if (row.Length > remaining) { display.Limited = true; break; }
        }
        if (display.Limited) result.AppendLine().Append(text["FileEvidenceLimited"]);
        return (result.Length == 0 ? text[query.Length == 0 ? "NoEvidence" : "NoEvidenceMatches"] : result.ToString(), display.Limited);
    }

    internal static string Clip(string value, int maximum = EvidenceText.MaxFieldCharacters) => value.Length <= maximum
        ? value : value[..Boundary(value, maximum)] + "…";

    private static int Boundary(string value, int count) => count > 0 && count < value.Length
        && char.IsHighSurrogate(value[count - 1]) && char.IsLowSurrogate(value[count]) ? count - 1 : count;

    private sealed class Display
    {
        public bool Limited { get; set; }
        public string Field(string? value, int maximum = EvidenceText.MaxFieldCharacters)
        {
            value ??= "";
            Limited |= value.Length > maximum;
            return Clip(value, maximum);
        }
    }
}
