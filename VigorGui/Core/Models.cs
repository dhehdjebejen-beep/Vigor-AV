using System.Text.Json;
using System.Text.Json.Serialization;

namespace VigorGui.Core;

public static class WireJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        MaxDepth = 64
    };
}

public sealed class ScanReport
{
    [JsonRequired] public int SchemaVersion { get; set; } = 1;
    public string Root { get; set; } = "";
    [JsonRequired] public ScanSummary Summary { get; set; } = new();
    public double ElapsedMs { get; set; }
    public bool Cancelled { get; set; }
    [JsonRequired] public List<FileResult> Files { get; set; } = [];
    public List<ScanIssue> Issues { get; set; } = [];
    public List<string> EngineMessages { get; set; } = [];
    public LiveProcessAudit? LiveProcessAudit { get; set; }

    public void Append(ScanReport report)
    {
        if (report.SchemaVersion != 1) throw new InvalidDataException("Unsupported scanner report version.");
        Files.AddRange(report.Files);
        Issues.AddRange(report.Issues);
        EngineMessages.AddRange(report.EngineMessages);
        Summary.Scanned += report.Summary.Scanned;
        Summary.Skipped += report.Summary.Skipped;
        Summary.Errors += report.Summary.Errors;
        Summary.BytesScanned += report.Summary.BytesScanned;
        Summary.MaxScore = Math.Max(Summary.MaxScore, report.Summary.MaxScore);
        ElapsedMs += report.ElapsedMs;
        Cancelled |= report.Cancelled;
        if (report.LiveProcessAudit is { } audit)
        {
            LiveProcessAudit ??= new();
            LiveProcessAudit.ProcessesChecked += audit.ProcessesChecked;
            LiveProcessAudit.CommandsUnavailable += audit.CommandsUnavailable;
            LiveProcessAudit.Observations.AddRange(audit.Observations);
            LiveProcessAudit.Issues.AddRange(audit.Issues);
        }
    }
}

public sealed class ScanSummary
{
    public long Scanned { get; set; }
    public long Skipped { get; set; }
    public long Errors { get; set; }
    public long BytesScanned { get; set; }
    public int MaxScore { get; set; }
}

public sealed class FileResult
{
    public string Path { get; set; } = "";
    public long Size { get; set; }
    public int Score { get; set; }
    public string Severity { get; set; } = "Clean";
    public string? ThreatFamily { get; set; }
    public string SummaryRu { get; set; } = "";
    public FileState Status { get; set; } = new();
    public FileHashes? Hashes { get; set; }
    public List<Finding> Findings { get; set; } = [];
    public FileIntelligence Intelligence { get; set; } = new();
    public FileSignature Signature { get; set; } = new();
    public AutorunEvidence Autorun { get; set; } = new();
}

public sealed class LiveProcessAudit
{
    public int ProcessesChecked { get; set; }
    public int CommandsUnavailable { get; set; }
    public List<ProcessObservation> Observations { get; set; } = [];
    public List<string> Issues { get; set; } = [];
}

public sealed class ProcessObservation
{
    public string RuleId { get; set; } = "";
    public string Location { get; set; } = "";
    public string Explanation { get; set; } = "";
}

public sealed class FileSignature
{
    public string Status { get; set; } = "not_checked";
    public string? Publisher { get; set; }
    public string? SignerSha256 { get; set; }
    public string? Sha256 { get; set; }
    public string? SignatureKind { get; set; }
    public string? Policy { get; set; }
    public string? Reason { get; set; }
}

public sealed class AutorunEvidence
{
    public string Status { get; set; } = "not_checked";
    public string Scope { get; set; } = "";
    public List<string> Sources { get; set; } = [];
    public List<string> Issues { get; set; } = [];
}

public sealed class FileState
{
    public string Kind { get; set; } = "";
    public string? Reason { get; set; }
    public ScanIssue? Issue { get; set; }
}

public sealed class FileHashes { public string Sha256 { get; set; } = ""; }
public sealed class ScanIssue
{
    public string Path { get; set; } = "";
    public string Operation { get; set; } = "";
    public string Kind { get; set; } = "";
    public string Message { get; set; } = "";
}
public sealed class Finding
{
    public string Engine { get; set; } = "";
    public string RuleId { get; set; } = "";
    public string Explanation { get; set; } = "";
    public long? Offset { get; set; }
}

public sealed class ScanProgress
{
    public string Type { get; set; } = "progress";
    public long Scanned { get; set; }
    public long Skipped { get; set; }
    public long Errors { get; set; }
    public long BytesScanned { get; set; }
    public double ElapsedMs { get; set; }
    public double FilesPerSecond { get; set; }
    public double MibPerSecond { get; set; }
}

public sealed class VaultListing { public List<VaultEntry> Entries { get; set; } = []; }
public sealed class VaultEntry
{
    public string File { get; set; } = "";
    public string OriginalPath { get; set; } = "";
    public long Size { get; set; }
    public string Sha256 { get; set; } = "";
    public string? Error { get; set; }
    [JsonIgnore] public bool PayloadHashMismatch => Error?.EndsWith("payload SHA-256 mismatch", StringComparison.Ordinal) == true;
    public long? QuarantinedAtUnixMs { get; set; }
    public int? ReviewedScore { get; set; }
    public string Timestamp => QuarantinedAtUnixMs is >= 0 and <= 253402300799999
        ? DateTimeOffset.FromUnixTimeMilliseconds(QuarantinedAtUnixMs.Value).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.fff zzz", System.Globalization.CultureInfo.InvariantCulture) : "—";
}

public sealed class VaultInspection
{
    [JsonRequired] public VaultEntry Entry { get; set; } = new();
    [JsonRequired] public bool PayloadVerified { get; set; }
    public int AnalysisLimitBytes { get; set; }
    public int PreviewBytes { get; set; }
    public bool PreviewTruncated { get; set; }
    public string HexAscii { get; set; } = "";
    public ScanReport? Report { get; set; }
}

public sealed class FileIntelligence
{
    public List<FormatProperty> FormatSummary { get; set; } = [];
    public List<CodeRegion> Disassembly { get; set; } = [];
    public bool DisassemblyTruncated { get; set; }
    public List<SectionDetail> Sections { get; set; } = [];
    public bool SectionsTruncated { get; set; }
    public List<EntryInstruction> EntryInstructions { get; set; } = [];
    public bool EntryInstructionsTruncated { get; set; }
    public List<DocumentIoc> PhishingIocs { get; set; } = [];
    public bool PhishingIocsTruncated { get; set; }
    public IocDetails Iocs { get; set; } = new();
    public List<string> CertificateSha256 { get; set; } = [];
    public bool Limited => DisassemblyTruncated || SectionsTruncated || EntryInstructionsTruncated || PhishingIocsTruncated || !Iocs.Complete;
}
public sealed class FormatProperty
{
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
}
public sealed class CodeRegion
{
    public string Format { get; set; } = "";
    public string Architecture { get; set; } = "";
    public long FileOffset { get; set; }
    public long AnalyzedBytes { get; set; }
    public int InstructionCount { get; set; }
    public int BasicBlockCount { get; set; }
    public int ControlFlowEdges { get; set; }
    public int CyclomaticComplexity { get; set; }
    public bool Truncated { get; set; }
}
public sealed class SectionDetail
{
    public string Name { get; set; } = "";
    public long Offset { get; set; }
    public long Size { get; set; }
    public double Entropy { get; set; }
}
public sealed class EntryInstruction
{
    public long Offset { get; set; }
    public string Address { get; set; } = "";
    public string Bytes { get; set; } = "";
    public string Kind { get; set; } = "";
    public string? Target { get; set; }
}
public sealed class IocDetails
{
    public bool Complete { get; set; } = true;
    public List<IocIndicator> Indicators { get; set; } = [];
    public List<DecodedDetail> Decoded { get; set; } = [];
}
public sealed class IocIndicator
{
    public string Kind { get; set; } = "";
    public string Value { get; set; } = "";
    public string Source { get; set; } = "";
    public long? Offset { get; set; }
    public int? DecodedSource { get; set; }
}
public sealed class DocumentIoc
{
    public string Format { get; set; } = "";
    public string Value { get; set; } = "";
    public long? Offset { get; set; }
    public List<string> Indicators { get; set; } = [];
}
public sealed class DecodedDetail
{
    public string Transform { get; set; } = "";
    public int Depth { get; set; }
    public int? Parent { get; set; }
    public string Text { get; set; } = "";
}

public enum ScanMode { Quick, Custom, Full, Deep }
public sealed record ScanRequest(ScanMode Mode, IReadOnlyList<string> Targets, ScannerSettings Settings);
