using System.ComponentModel;
using System.Windows;
using System.Windows.Media;
using System.Windows.Controls;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Input;
using VigorGui.Core;

namespace VigorGui;

/// <summary>Displays scan evidence with read-only, digest-bound Windows metadata.</summary>
public partial class FileInspectorWindow : UserControl, IDisposable
{
    private FileResult? file;
    private CancellationTokenSource? rendering;
    private bool closed;
    private bool actionsEnabled;
    private readonly FileFactsReader factsReader;
    private readonly bool ownsFactsReader;
    private Task<FileFacts>? currentFacts;
    internal bool IsRendering => rendering is not null;
    internal FileResult? Snapshot => file;
    internal event Action<FileResult>? QuarantineRequested;
    internal event Action<FileResult>? SkipRequested;

    internal void SetActionsEnabled(bool enabled)
    {
        actionsEnabled = enabled;
        QuarantineFileButton.IsEnabled = enabled && file is { Score: > 0, Status.Kind: "scanned" } snapshot
            && ActionPolicy.ValidDigest(snapshot.Hashes?.Sha256);
        SkipFileButton.IsEnabled = enabled;
    }

    private void QuarantineFile(object sender, RoutedEventArgs e)
    {
        if (QuarantineFileButton.IsEnabled && file is { } snapshot) QuarantineRequested?.Invoke(snapshot);
    }

    private void SkipFile(object sender, RoutedEventArgs e)
    {
        if (SkipFileButton.IsEnabled && file is { } snapshot) SkipRequested?.Invoke(snapshot);
    }

    public FileInspectorWindow(FileResult value) : this(value, new FileFactsReader(), () => "", true) { }

    internal FileInspectorWindow(FileResult value, FileFactsReader factsReader, Func<string> apiKey, bool ownsFactsReader = false)
    {
        ArgumentNullException.ThrowIfNull(value);
        this.factsReader = factsReader;
        this.ownsFactsReader = ownsFactsReader;
        virusTotalApiKey = apiKey;
        InitializeComponent();
        DataContext = UiText.Current;
        UiText.Current.PropertyChanged += LanguageChanged;
        ShowFile(value);
    }

    internal void ShowFile(FileResult value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (closed) return;
        if (ReferenceEquals(file, value)) return;
        file = value;
        currentFacts = factsReader.ReadAsync(value, refresh: true);
        ResetVirusTotal();
        SetActionsEnabled(actionsEnabled);
        FileEvidenceTabs.SelectedIndex = 0;
        FileOverviewScroll.ScrollToTop();
        RefreshEvidence();
    }

    private void LanguageChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(UiText.Language)) { RefreshEvidence(); RefreshVirusTotal(); }
    }

    private async void RefreshEvidence()
    {
        if (closed || file is not { } snapshot) return;
        rendering?.Cancel();
        var cancellation = new CancellationTokenSource();
        rendering = cancellation;
        // Keep this render's translations stable while another render cancels
        // it in response to a live language change.
        var ui = new UiText { Language = UiText.Current.Language };
        var status = snapshot.Status.Kind == "scanned" ? ui[snapshot.Severity] : ui["Unavailable"];
        FileIdentityText.Text = DisplayIdentity(snapshot.Path);
        FileVerdictLabel.Text = snapshot.Status.Kind == "scanned"
            ? $"{status} · {snapshot.Score}/100" : ui["InspectorIncompleteVerdict"];
        FileVerdictLabel.Foreground = (Brush)FindResource(snapshot.Status.Kind != "scanned" || snapshot.Score == 0 ? "Muted" : snapshot.Severity == "Suspicious" ? "Warning" : "Danger");
        FileVerdictPill.Background = (Brush)FindResource(snapshot.Status.Kind != "scanned" || snapshot.Score == 0
            ? "VerdictNeutral" : snapshot.Severity == "Suspicious" ? "VerdictWarning" : "VerdictDanger");
        FileNameText.Text = DisplayIdentity(System.IO.Path.GetFileName(snapshot.Path));
        FileHashText.Text = FileInspectorEvidence.Clip(snapshot.Hashes?.Sha256 ?? ui["Unavailable"]);
        CopyHashButton.IsEnabled = ActionPolicy.ValidDigest(snapshot.Hashes?.Sha256);
        VirusTotalButton.IsEnabled = CopyHashButton.IsEnabled && virusTotalRequest is null;
        MitreSummary.Visibility = Visibility.Collapsed;
        MitreChips.ItemsSource = null;
        SummaryObservations.ItemsSource = null;
        SummaryLimitText.Visibility = Visibility.Collapsed;
        MitreNotice.Text = ui["FileEvidenceLoading"];
        var score = snapshot.Status.Kind == "scanned" ? $"{snapshot.Score}/100 · {status}" : ui["Unavailable"];
        FileMetadata.Text = $"{DisplayIdentity(snapshot.Path)}\n{ui["Score"]}: {score}\n{ui["Bytes"]}: {snapshot.Size:N0}\nSHA-256: {FileInspectorEvidence.Clip(snapshot.Hashes?.Sha256 ?? ui["Unavailable"])}";
        // Failure reasons are inert text, just like findings and extracted URLs.
        if (AccessIssueRow.ReasonText(snapshot).Length > 0) FileMetadata.AppendText("\n" + AccessIssueRow.DisplayReason(snapshot, ui));
        FileVerdictExplanation.Text = snapshot.Status.Kind != "scanned"
            ? ui["InspectorStatusExplanation"] : snapshot.Score == 0 ? ui["InspectorCleanExplanation"]
            : ui.Format("InspectorScoreExplanation", snapshot.Score, snapshot.Findings.Count);
        DigitalSignatureProgress.Value = StructuralIndicatorsProgress.Value = YaraIocMatchesProgress.Value = 0;
        DigitalSignatureValue.Text = StructuralIndicatorsValue.Text = YaraIocMatchesValue.Text = ui["FileEvidenceLoading"];
        PublisherValue.Text = ui["PublisherUnavailable"];
        StartupValue.Text = ui["FileEvidenceLoading"];
        StartupValue.ToolTip = null;
        StartupProgress.Value = 0;
        FileEvidenceState.Text = ui["FileEvidenceLoading"];
        FilePreviewText.Text = ui["PreviewSnapshotOnly"];
        FileFindingsText.Clear(); FileYaraText.Clear(); FileParsersText.Clear(); FileIocsText.Clear();
        try
        {
            var token = cancellation.Token;
            var factsTask = currentFacts!;
            var prepared = await Task.Run(() => (Evidence: FileInspectorEvidence.Build(snapshot, ui, token),
                Techniques: Techniques(snapshot, token), Preview: Preview(snapshot, ui, token)), token);
            var facts = await factsTask;
            var text = prepared.Evidence;
            if (closed || cancellation.IsCancellationRequested || !ReferenceEquals(rendering, cancellation)) return;
            FileFindingsText.Text = text.Findings;
            FileYaraText.Text = text.Yara;
            FileParsersText.Text = text.Parsers;
            FileIocsText.Text = text.Iocs;
            RenderEvidenceSummary(text, ui);
            DigitalSignatureValue.Text = ui[facts.SignatureKey];
            PublisherValue.Text = facts.Publisher.Length > 0 ? facts.Publisher : ui["PublisherUnavailable"];
            DigitalSignatureProgress.Value = facts.SignatureKey == "SignatureValid" ? 1 : 0;
            StartupValue.Text = facts.Startup(ui);
            StartupValue.ToolTip = facts.Startup(ui, details: true);
            StartupProgress.Value = facts.Autoruns.Length > 0 ? 1 : 0;
            var observations = FileInspectorEvidence.Summary(snapshot, ui);
            SummaryObservations.ItemsSource = observations;
            SummaryLimitText.Text = ui.Format("InspectorSummaryCount", observations.Count, snapshot.Findings.Count);
            SummaryLimitText.Visibility = snapshot.Findings.Count > observations.Count ? Visibility.Visible : Visibility.Collapsed;
            FilePreviewText.Text = prepared.Preview;
            MitreChips.ItemsSource = prepared.Techniques;
            MitreSummary.Visibility = prepared.Techniques.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            MitreNotice.Text = prepared.Techniques.Count > 0 ? ui["MitreLimit"] : "";
            // Analysis and display limits can occur together. Neither notice
            // should hide the other or imply the exported scan is complete.
            var notices = new List<string>(3);
            if (text.Limited) notices.Add(ui["EvidenceLimited"]);
            if (text.ParserIncomplete) notices.Add(ui["InspectorParserIncomplete"]);
            if (text.DisplayLimited) notices.Add(ui["FileEvidenceLimited"]);
            FileEvidenceState.Text = notices.Count > 0 ? string.Join(" ", notices) : ui["InspectorEvidenceScale"];
        }
        catch (OperationCanceledException) { }
        catch (Exception error) when (error is InvalidOperationException or ArgumentException)
        {
            if (!closed && ReferenceEquals(rendering, cancellation))
            {
                FileEvidenceState.Text = ui["InspectorEvidenceFailed"];
                DigitalSignatureValue.Text = StructuralIndicatorsValue.Text = YaraIocMatchesValue.Text = ui["Unavailable"];
            }
        }
        finally
        {
            if (ReferenceEquals(rendering, cancellation)) rendering = null;
            cancellation.Dispose();
        }
    }

    private void RenderEvidenceSummary(FileInspectorEvidence evidence, UiText ui)
    {
        if ((evidence.Limited || evidence.ParserIncomplete) && file is { Status.Kind: "scanned" } snapshot)
            FileVerdictExplanation.Text = ui.Format("InspectorPartialExplanation", snapshot.Score);
        DigitalSignatureProgress.Maximum = 1;
        StructuralIndicatorsProgress.Maximum = YaraIocMatchesProgress.Maximum = Math.Max(1, evidence.ObservationCount);
        StructuralIndicatorsProgress.Value = evidence.StructuralCount;
        YaraIocMatchesProgress.Value = evidence.YaraCount + evidence.FastRuleCount + evidence.IocCount;
        StructuralIndicatorsValue.Text = ui.Format("EvidenceCount", evidence.StructuralCount);
        YaraIocMatchesValue.Text = ui.Format("YaraIocCount", evidence.YaraCount, evidence.FastRuleCount, evidence.IocCount);
    }

    public event EventHandler? CloseRequested;
    internal void FocusBack() => CloseFileInspectorButton.Focus();
    private void CloseInspector(object sender, RoutedEventArgs e) => Close();
    internal void Close() => CloseRequested?.Invoke(this, EventArgs.Empty);
    private void InspectorKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Escape) return;
        e.Handled = true;
        Close();
    }

    public void Dispose()
    {
        if (closed) return;
        closed = true;
        UiText.Current.PropertyChanged -= LanguageChanged;
        rendering?.Cancel();
        virusTotalRequest?.Cancel();
        if (ownsFactsReader) factsReader.Stop();
    }

    private void CopyHash(object sender, RoutedEventArgs e)
    {
        if (!ActionPolicy.ValidDigest(file?.Hashes?.Sha256)) return;
        try { Clipboard.SetText(file!.Hashes!.Sha256); FileEvidenceState.Text = UiText.Current["HashCopied"]; }
        catch (ExternalException) { FileEvidenceState.Text = UiText.Current["CopyUnavailable"]; }
    }

    internal static string DisplayIdentity(string value) => EvidenceText.DisplayIdentity(FileInspectorEvidence.Clip(value, 2048));

    internal static IReadOnlyList<string> Techniques(FileResult snapshot, CancellationToken cancellation = default)
    {
        // Exact detector IDs only: these are static capability mappings, never
        // evidence of execution. Arbitrary user rule names must not add badges.
        var mapped = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var finding in snapshot.Findings)
        {
            cancellation.ThrowIfCancellationRequested();
            switch (finding.Engine, finding.RuleId)
            {
                case ("pe-imports", "pe.imports.process_hollowing"): mapped.Add("T1055.012"); break;
                case ("pe-imports", "pe.imports.remote_thread_injection"):
                case ("pe-imports", "pe.imports.reflective_injection"):
                case ("pe-imports", "pe.imports.apc_injection"):
                case ("pe-imports", "pe.imports.section_injection"): mapped.Add("T1055"); break;
                case ("filename", "filename.unicode_rlo"): mapped.Add("T1036.002"); break;
                case ("filename", "filename.double_extension"): mapped.Add("T1036.007"); break;
                case ("script", "script.base64"):
                case ("script", "script.char_code"):
                case ("script", "script.concatenation"):
                case ("script", "script.xor"): mapped.Add("T1027"); break;
            }
        }
        return mapped.ToArray();
    }

    private static string Preview(FileResult snapshot, UiText ui, CancellationToken token)
    {
        const int limit = 16 * 1024;
        var text = new StringBuilder(ui["PreviewSnapshotOnly"]);
        foreach (var instruction in snapshot.Intelligence.EntryInstructions.Take(64))
        {
            token.ThrowIfCancellationRequested();
            text.Append('\n').Append($"0x{instruction.Offset:X}: ").Append(FileInspectorEvidence.Clip(instruction.Bytes, 128));
        }
        foreach (var decoded in snapshot.Intelligence.Iocs.Decoded.Take(16))
        {
            token.ThrowIfCancellationRequested();
            text.Append('\n').Append(FileInspectorEvidence.Clip(decoded.Transform, 64)).Append(": ")
                .Append(FileInspectorEvidence.Clip(decoded.Text, 512));
        }
        return text.Length <= limit ? text.ToString() : FileInspectorEvidence.Clip(text.ToString(), limit) + "\n" + ui["FileEvidenceLimited"];
    }
}
