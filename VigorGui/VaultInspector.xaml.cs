using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using VigorGui.Core;

namespace VigorGui;

public partial class VaultInspector : UserControl
{
    private VaultEntry? entry;
    private VaultInspection? inspection;
    private string? failure;
    private string? failureKey;
    private readonly DispatcherTimer searchTimer;
    private readonly SemaphoreSlim searchGate = new(1, 1);
    private CancellationTokenSource? searchCancellation;
    // Keep only the last bounded rendering. Returning to the view or restoring
    // the same query need not rescan the verified payload's evidence lists.
    private sealed record SearchSnapshot(FileResult File, string Language, string Query, string Findings, string Yara, string Parsers, string Iocs);
    private SearchSnapshot? searchSnapshot;
    private sealed record SearchRequest(FileResult File, string Language, string Query);
    private SearchRequest? searchRequest;
    private bool evidenceSuspended;
    private string evidenceSection = "Findings";
    internal bool IsFiltering { get; private set; }
    internal Action<Uri> OpenBrowser { get; set; } = uri => Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
    public bool IsLoading => InspectionProgress.IsIndeterminate || IsFiltering;
    public event EventHandler? CloseRequested;
    public VaultInspector()
    {
        InitializeComponent();
        searchTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
        searchTimer.Tick += RunSearch;
        IsVisibleChanged += (_, _) =>
        {
            if (!IsVisible) return;
            Dispatcher.InvokeAsync(() =>
            {
                if (IsVisible && !IsKeyboardFocusWithin) CloseInspectorButton.Focus();
            }, DispatcherPriority.Loaded);
        };
        Loaded += (_, _) => { evidenceSuspended = false; RefreshLanguage(); };
        Unloaded += (_, _) => { evidenceSuspended = true; CancelSearch(); };
    }

    public void Loading(VaultEntry value)
    {
        searchSnapshot = null;
        evidenceSection = "Findings";
        entry = value; inspection = null; failure = null; failureKey = null;
        InspectorSearchBox.Clear();
        EvidenceScroll.ScrollToTop();
        Visibility = Visibility.Visible;
        InspectionProgress.IsIndeterminate = true;
        InspectionProgress.Visibility = Visibility.Visible;
        RefreshLanguage();
    }
    public void Show(VaultInspection value)
    {
        var sameEntry = entry is not null && entry.File == value.Entry.File && entry.Sha256 == value.Entry.Sha256
            && entry.OriginalPath == value.Entry.OriginalPath;
        searchSnapshot = null;
        inspection = value.PayloadVerified ? value : null;
        entry = value.Entry; failure = null;
        failureKey = value.PayloadVerified ? null : "InspectionUnverified";
        if (!sameEntry)
        {
            evidenceSection = "Findings";
            InspectorSearchBox.Clear();
            EvidenceScroll.ScrollToTop();
        }
        // Older containers may have a verified preview without an attached
        // report. Open the available evidence instead of a disabled section.
        if (inspection is not null && inspection.Report?.Files.SingleOrDefault() is null) evidenceSection = "Hex";
        Visibility = Visibility.Visible;
        InspectionProgress.IsIndeterminate = false;
        InspectionProgress.Visibility = Visibility.Collapsed;
        RefreshLanguage();
    }
    public void Fail(string message)
    {
        searchSnapshot = null;
        ShowInspectionError.IsChecked = false;
        inspection = null; failure = message; failureKey = null;
        InspectionProgress.IsIndeterminate = false;
        InspectionProgress.Visibility = Visibility.Collapsed;
        RefreshLanguage();
    }
    public void Reset()
    {
        searchSnapshot = null;
        evidenceSection = "Findings";
        entry = null; inspection = null; failure = null; failureKey = null;
        InspectorSearchBox.Clear();
        InspectionProgress.IsIndeterminate = false;
        InspectionProgress.Visibility = Visibility.Collapsed;
        Visibility = Visibility.Collapsed;
        RefreshLanguage();
    }

    private void ShowEvidenceSection(string section)
    {
        var changed = evidenceSection != section;
        evidenceSection = section;
        var cards = new (string Key, Border Card)[]
        {
            ("Findings", FindingsCard), ("Yara", YaraCard), ("Parser", ParserCard),
            ("Ioc", IocCard), ("Hex", HexCard)
        };
        var previewOnly = inspection is not null && inspection.Report?.Files.Count is not > 0;
        foreach (var item in cards)
        {
            item.Card.Visibility = previewOnly && item.Key != "Hex" ? Visibility.Collapsed : Visibility.Visible;
            item.Card.BorderBrush = (System.Windows.Media.Brush)FindResource(item.Key == section ? "Accent" : "Line");
        }
        foreach (var (key, text) in new (string, TextBox)[]
        {
            ("Findings", FindingsEvidenceText), ("Yara", YaraEvidenceText), ("Parser", ParserEvidenceText),
            ("Ioc", IocEvidenceText), ("Hex", HexPreviewText)
        })
        {
            // Retain the read-only automation values while folding the visual
            // bodies. Assistive tools can still inspect the complete snapshot.
            text.MinHeight = key == section ? 220 : 0;
            text.MaxHeight = key == section ? 240 : 0;
            text.IsTabStop = key == section;
        }
        PreviewNotice.Visibility = section == "Hex" ? Visibility.Visible : Visibility.Collapsed;
        foreach (var button in new[] { NavigateFindingsButton, NavigateYaraButton, NavigateParsersButton, NavigateIocsButton, NavigateHexButton })
        {
            var selected = button.Tag as string == section + "Section";
            // Visual selection must not depend on translated automation prose.
            System.Windows.Controls.Primitives.Selector.SetIsSelected(button, selected);
            System.Windows.Automation.AutomationProperties.SetItemStatus(button,
                selected ? UiText.Current["EvidenceSectionSelected"] : "");
        }
        if (changed) EvidenceScroll.ScrollToTop();
    }
    public void RefreshLanguage()
    {
        if (InspectionState is null) return;
        var ui = new UiText { Language = UiText.Current.Language };
        var file = inspection?.Report?.Files.SingleOrDefault();
        InspectorSearchBox.IsEnabled = file is not null;
        InspectorClearSearchButton.IsEnabled = file is not null && InspectorSearchBox.Text.Length != 0;
        NavigateFindingsButton.IsEnabled = NavigateYaraButton.IsEnabled = NavigateParsersButton.IsEnabled = NavigateIocsButton.IsEnabled = file is not null;
        NavigateHexButton.IsEnabled = inspection is not null;
        VaultVirusTotalButton.IsEnabled = inspection is not null && ActionPolicy.ValidDigest(entry?.Sha256);
        var state = failureKey is { } key ? ui[key] : failure is not null ? ui[entry?.PayloadHashMismatch == true ? "VaultHashMismatch" : "InspectionFailed"]
            : ui[InspectionProgress.IsIndeterminate ? "InspectionLoading" : inspection?.Report is null ? "InspectionLimited" : "InspectionVerified"];
        InspectionState.Text = entry is null ? "" : state;
        InspectionErrorText.Text = failure ?? "";
        InspectionFailurePanel.Visibility = failure is null ? Visibility.Collapsed : Visibility.Visible;
        EvidenceSearchPanel.Visibility = EvidenceNavigation.Visibility = EvidenceScroll.Visibility =
            failure is null && failureKey is null ? Visibility.Visible : Visibility.Collapsed;
        var verified = inspection is not null;
        var loading = InspectionProgress.IsIndeterminate;
        VaultStatusText.Text = entry is null ? "" : ui[loading ? "VaultVerifying" : verified ? "ContainedStatus" : "VaultUnverified"];
        VaultStatusText.Foreground = (System.Windows.Media.Brush)FindResource(loading ? "Muted" : verified ? "Accent" : "Warning");
        VaultStatusBorder.Background = (System.Windows.Media.Brush)FindResource(loading ? "Panel" : verified ? "VerifiedSurface" : "UnverifiedSurface");
        InspectionState.Foreground = (System.Windows.Media.Brush)FindResource(
            failure is not null || failureKey is not null ? "Warning" : inspection is not null ? "Accent" : "Muted");
        InspectionMetadata.Text = entry?.Sha256 ?? "";
        VaultDigestRow.Visibility = InspectionMetadata.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        VaultFactsRow.Visibility = entry is { Error: null } ? Visibility.Visible : Visibility.Collapsed;
        VaultNameText.Text = entry is null ? "" : FileInspectorWindow.DisplayIdentity(System.IO.Path.GetFileName(
            entry.OriginalPath.Length == 0 ? entry.File : entry.OriginalPath));
        VaultPathText.Text = entry is null ? "" : entry.OriginalPath.Length == 0 ? ui["VaultContainer"] : FileInspectorWindow.DisplayIdentity(entry.OriginalPath);
        VaultTimeText.Text = entry?.Timestamp ?? "—";
        VaultScoreText.Text = entry?.ReviewedScore is { } score ? $"{score}/100" : "—";
        VaultSizeText.Text = entry is { Error: null } ? entry.Size.ToString("N0", ui.Culture) : "—";
        RefreshEvidence(delay: false);
        PreviewNotice.Text = inspection is null ? "" : ui.Format("PreviewBound", inspection.PreviewBytes, inspection.Entry.Size)
            + (inspection.PreviewTruncated ? " · " + ui["PreviewTruncated"] : "");
        HexPreviewText.Text = inspection?.HexAscii ?? "";
        ShowEvidenceSection(evidenceSection);
    }
    private void SearchEvidenceChanged(object sender, TextChangedEventArgs e)
    {
        if (InspectorClearSearchButton is not null)
            InspectorClearSearchButton.IsEnabled = InspectorSearchBox.IsEnabled && InspectorSearchBox.Text.Length != 0;
        RefreshEvidence(delay: true);
    }
    private void ClearSearch(object sender, RoutedEventArgs e)
    {
        InspectorSearchBox.Clear();
        InspectorSearchBox.Focus();
    }
    private void OpenVirusTotal(object sender, RoutedEventArgs e)
    {
        if (Visibility != Visibility.Visible || inspection is null || VirusTotalClient.FileUri(entry?.Sha256) is not { } uri) return;
        try { OpenBrowser(uri); }
        catch (Exception error) when (error is Win32Exception or InvalidOperationException)
        { InspectionState.Text = UiText.Current["VirusTotalBrowserFailed"]; }
    }
    private void NavigateEvidence(object sender, RoutedEventArgs e)
    {
        if (sender is Button { IsEnabled: true, Tag: string name } && FindName(name) is FrameworkElement section)
        {
            ShowEvidenceSection(name switch
            {
                "YaraSection" => "Yara", "ParserSection" => "Parser", "IocSection" => "Ioc", "HexSection" => "Hex", _ => "Findings"
            });
            // Folding the old body changes every following card's bounds.
            // Native/UIA invocation need not produce a mouse layout pass, so
            // measure the new bodies before requesting the visible rectangle.
            EvidenceScroll.UpdateLayout();
            var textName = name switch
            {
                "FindingsSection" => "FindingsEvidenceText",
                "YaraSection" => "YaraEvidenceText",
                "ParserSection" => "ParserEvidenceText",
                "IocSection" => "IocEvidenceText",
                "HexSection" => "HexPreviewText",
                _ => null
            };
            // Keyboard users can immediately select/copy the evidence reached
            // by a shortcut instead of remaining focused on the toolbar.
            if (textName is not null && FindName(textName) is TextBox text) text.Focus();
            // Include the card's top padding when navigating, so its heading
            // does not sit against a clipped border at the viewport edge.
            if ((section.Parent as FrameworkElement)?.Parent is Border card)
            {
                card.BringIntoView(new Rect(0, 0, card.ActualWidth, Math.Min(card.ActualHeight, EvidenceScroll.ViewportHeight)));
            }
            else section.BringIntoView();
        }
    }
    private void InspectorKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Handled || e.Key is Key.ImeProcessed or Key.DeadCharProcessed) return;
        if (e.Key == Key.F && Keyboard.Modifiers == ModifierKeys.Control && InspectorSearchBox.IsEnabled)
        {
            InspectorSearchBox.Focus();
            InspectorSearchBox.SelectAll();
            e.Handled = true;
        }
        else if (e.Key == Key.Escape && Keyboard.Modifiers == ModifierKeys.None)
        {
            if (InspectorSearchBox.Text.Length != 0) InspectorSearchBox.Clear();
            else CloseRequested?.Invoke(this, EventArgs.Empty);
            e.Handled = true;
        }
        else if (e.Key == Key.Enter && Keyboard.Modifiers == ModifierKeys.None && e.OriginalSource is DependencyObject source
            && (ReferenceEquals(source, InspectorSearchBox) || InspectorSearchBox.IsAncestorOf(source)))
        {
            // An explicit search bypasses the typing debounce without running
            // another worker alongside a search that has already started.
            if (searchTimer.IsEnabled) RunSearch(null, EventArgs.Empty);
            e.Handled = true;
        }
    }
    private void CancelSearch()
    {
        var pending = searchTimer?.IsEnabled == true;
        searchTimer?.Stop();
        searchCancellation?.Cancel();
        // Pending timers have no async continuation to release their source.
        // Running searches own theirs until the worker has observed cancellation.
        if (pending) searchCancellation?.Dispose();
        searchCancellation = null;
        searchRequest = null;
        SetFiltering(false);
        if (EvidenceSearchState is not null) EvidenceSearchState.Text = "";
    }
    private void RefreshEvidence(bool delay)
    {
        if (YaraEvidenceText is null) return;
        var file = inspection?.Report?.Files.SingleOrDefault();
        var query = InspectorSearchBox.Text.Trim();
        var language = UiText.Current.Language;
        // Refreshing the view or typing equivalent whitespace/case must not
        // cancel an identical queued/running search and restart its worker.
        if (file is not null && IsFiltering && searchRequest is { } requested
            && ReferenceEquals(requested.File, file) && requested.Language == language
            && string.Equals(requested.Query, query, StringComparison.OrdinalIgnoreCase)) return;
        CancelSearch();
        if (file is null)
        {
            FindingsEvidenceText.Clear(); YaraEvidenceText.Clear(); ParserEvidenceText.Clear(); IocEvidenceText.Clear();
            EvidenceSearchState.Text = "";
            return;
        }
        // Language changes while another view is visible invalidate on load;
        // they must not format large, hidden evidence collections in the interim.
        if (evidenceSuspended) return;
        if (searchSnapshot is { } cached && ReferenceEquals(cached.File, file)
            && cached.Language == language && string.Equals(cached.Query, query, StringComparison.OrdinalIgnoreCase))
        {
            ApplyEvidence(cached);
            return;
        }
        SetFiltering(true);
        FindingsEvidenceText.Clear(); YaraEvidenceText.Clear(); ParserEvidenceText.Clear(); IocEvidenceText.Clear();
        EvidenceSearchState.Text = UiText.Current["SearchingEvidence"];
        searchCancellation = new();
        searchRequest = new(file, language, query);
        searchTimer.Interval = TimeSpan.FromMilliseconds(delay ? 120 : 1);
        searchTimer.Start();
    }
    private void ApplyEvidence(SearchSnapshot snapshot)
    {
        // Equivalent cached queries keep the user's selection and text scroll.
        if (FindingsEvidenceText.Text != snapshot.Findings) FindingsEvidenceText.Text = snapshot.Findings;
        if (YaraEvidenceText.Text != snapshot.Yara) YaraEvidenceText.Text = snapshot.Yara;
        if (ParserEvidenceText.Text != snapshot.Parsers) ParserEvidenceText.Text = snapshot.Parsers;
        if (IocEvidenceText.Text != snapshot.Iocs) IocEvidenceText.Text = snapshot.Iocs;
    }
    private void SetFiltering(bool value)
    {
        IsFiltering = value;
        if (EvidenceSearchProgress is null) return;
        EvidenceSearchProgress.IsIndeterminate = value;
        EvidenceSearchProgress.Visibility = value ? Visibility.Visible : Visibility.Collapsed;
    }
    private async void RunSearch(object? sender, EventArgs e)
    {
        searchTimer.Stop();
        var cancellation = searchCancellation;
        var file = inspection?.Report?.Files.SingleOrDefault();
        if (cancellation is null || file is null) return;
        var ui = new UiText { Language = UiText.Current.Language };
        var language = ui.Language;
        var query = InspectorSearchBox.Text.Trim();
        var analysisLimit = file.Intelligence.Limited ? "\n" + ui["EvidenceLimited"] : "";
        var entered = false;
        try
        {
            // One formatting worker per drawer. A changed query, item,
            // language or closed drawer invalidates both pending and active work.
            await searchGate.WaitAsync(cancellation.Token);
            entered = true;
            var result = await Task.Run(() => (
                Findings: FileInspectorEvidence.VaultFindingsText(file, ui, query, cancellation.Token),
                Yara: FileInspectorEvidence.VaultFindingsText(file, ui, query, cancellation.Token, yaraOnly: true),
                Parsers: FileInspectorEvidence.ParsersText(file, ui, query, cancellation.Token) + analysisLimit,
                Iocs: FileInspectorEvidence.IocsText(file.Intelligence, ui, query, cancellation.Token)), cancellation.Token);
            if (!ReferenceEquals(searchCancellation, cancellation) || cancellation.IsCancellationRequested) return;
            searchSnapshot = new(file, language, query, result.Findings, result.Yara, result.Parsers, result.Iocs);
            ApplyEvidence(searchSnapshot);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        finally
        {
            if (entered) searchGate.Release();
            if (ReferenceEquals(searchCancellation, cancellation))
            {
                searchCancellation = null;
                searchRequest = null;
                SetFiltering(false);
                EvidenceSearchState.Text = "";
            }
            cancellation.Dispose();
        }
    }
    private void CloseInspector(object sender, RoutedEventArgs e) => CloseRequested?.Invoke(this, EventArgs.Empty);
}
