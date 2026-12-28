using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using VigorGui.Core;

namespace VigorGui;

public partial class MainWindow : Window
{
    private readonly EngineClient engine;
    private readonly SettingsStore settingsStore;
    private readonly IDesktopDialogs dialogs;
    private readonly SemaphoreSlim inspectionGate = new(1, 1);
    private CancellationTokenSource? inspectionCancellation;
    private int pendingInspections;
    private ScannerSettings settings = new();
    private ScanMode mode = ScanMode.Quick;
    private CancellationTokenSource? scanCancellation;
    private ScanReport? report;
    private bool actionInProgress;
    private bool exporting;
    private bool integrityFailed;
    private bool closeWhenIdle;
    private bool initializing = true;
    private bool initializationStarted;
    private bool closed;
    private bool integrityAnchored;
    private bool vaultNeedsRefresh = true;
    private bool vaultRefreshRequested;
    private bool vaultRefreshQueued;
    private IReadOnlyList<ThreatRow> rows = [];
    private DesktopResults? results;
    private readonly Stopwatch scanClock = new();
    private readonly DispatcherTimer telemetryTimer;
    private ScanProgress? latestProgress;
    private string scanStatusKey = "Ready";
    private FileInspectorWindow? fileInspector;
    private ThreatRow? pressedThreatRow;
    private Point threatPressPosition;
    private bool? compactLayout;
    private bool scanPresentation;
    private (ScanMode Mode, string[] Targets)? presentedScan;
    private string resultFilter = "all";
    private int threatCount;
    private int suspiciousCount;
    private ThreatRow? retainedSelection;
    private IReadOnlyList<ThreatRow>? filteredSource;
    private string? filteredKind;
    private IReadOnlyList<ThreatRow>? filteredRows;
    internal FileInspectorWindow? ActiveFileInspector => fileInspector;

    public MainWindow(EngineClient engine, string hardeningStatus) : this(engine, hardeningStatus, new DesktopDialogs()) { }

    public MainWindow(EngineClient engine, string hardeningStatus, IDesktopDialogs dialogs)
    {
        this.engine = engine;
        this.dialogs = dialogs;
        settingsStore = new SettingsStore(Path.Combine(engine.ApplicationDirectory, ".vigor"));
        InitializeComponent();
        telemetryTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(500), DispatcherPriority.Background,
            (_, _) => RefreshTelemetry(), Dispatcher);
        telemetryTimer.Stop();
        DataContext = UiText.Current;
        RefreshDiagnostics();
        ThreatGrid.ItemsSource = rows;
        ModeChanged(QuickCard, new RoutedEventArgs());
        HardeningText.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding(
            hardeningStatus == "enabled" ? "[HardeningEnabled]" : "[HardeningPartial]"));
        UpdateScanActions();
        Closed += (_, _) => { closed = true; telemetryTimer.Stop(); fileInspector?.Dispose(); fileFacts.Stop(); };
        Loaded += (_, _) => ArrangeScanControls();
        Loaded += InitializeAsync;
    }

    private double fittedIdentityWidth = double.NaN;
    private double fittedVaultIdentityWidth = double.NaN;
    private double fittedEndpointWidth = double.NaN;

    private void FitResultIdentityColumn(object sender, SizeChangedEventArgs e) =>
        FitIdentityColumn(ThreatGrid, 0, 4, ref fittedIdentityWidth);

    private void FitVaultIdentityColumn(object sender, SizeChangedEventArgs e) =>
        FitIdentityColumn(VaultGrid, 1, 6, ref fittedVaultIdentityWidth);

    private void FitNetworkEndpointColumn(object sender, SizeChangedEventArgs e) =>
        FitIdentityColumn(NetworkGrid, 4, 6, ref fittedEndpointWidth);

    private static void FitIdentityColumn(DataGrid grid, int index, int count, ref double fittedWidth)
    {
        if (grid.Columns.Count != count || grid.ActualWidth <= 0) return;
        var identity = grid.Columns[index];
        // Pixel columns allow native resizing to overflow instead of silently
        // absorbing the drag into a star column. Preserve a user's own width.
        if (!double.IsNaN(fittedWidth) && Math.Abs(identity.Width.Value - fittedWidth) > 0.5) return;
        var others = grid.Columns.Where(column => !ReferenceEquals(column, identity)).ToArray();
        if (others.Any(column => column.ActualWidth < column.MinWidth)) return;
        var width = Math.Max(identity.MinWidth, grid.ActualWidth - others.Sum(column => column.ActualWidth)
            - SystemParameters.VerticalScrollBarWidth - 2);
        if (Math.Abs(width - fittedWidth) < 0.5) return;
        fittedWidth = width;
        identity.Width = new DataGridLength(width);
    }

    private void UpdateCompactLayout(object sender, SizeChangedEventArgs e)
    {
        var compact = ActualHeight < 820;
        if (compactLayout == compact) return;
        compactLayout = compact;
        ThreatGrid.RowHeight = compact ? 88 : 92;
        NetworkGrid.Height = compact ? 182 : 230;
        // Keep a complete result row visible with target setup expanded at the
        // supported minimum height, while preserving comfortable row spacing.
        ScanProgressCard.Padding = compact ? new Thickness(12, 8, 12, 8) : new Thickness(14);
        ResultActionsBar.Padding = compact ? new Thickness(10, 8, 10, 8) : new Thickness(14);
    }

    private void ShowHome(object sender, RoutedEventArgs e) => MainTabs.SelectedIndex = 5;

    private void ShowResults(object sender, RoutedEventArgs e)
    {
        scanPresentation = report is not null || scanCancellation is not null;
        MainTabs.SelectedIndex = 0;
        RefreshScanPresentation();
        ScanSetupExpander.IsExpanded = false;
        if (scanCancellation is not null) CancelButton.Focus();
        else ThreatGrid.Focus();
    }

    private void RefreshHomeStatus()
    {
        if (HomeStatusText is null) return;
        var scanning = scanCancellation is not null;
        var ready = !initializing && !integrityFailed && !scanning;
        HomeStatusText.Text = UiText.Current[integrityFailed ? "IntegrityFailed"
            : initializing ? "IntegrityChecking" : scanning ? scanStatusKey : "ReadyToScan"];
        HomeStatusDescription.Text = UiText.Current[scanning ? "HomeScanInProgress" : "HomeDescription"];
        HeroReadyMark.Visibility = ready ? Visibility.Visible : Visibility.Collapsed;
        HomeResultsButton.Visibility = scanning || report is not null ? Visibility.Visible : Visibility.Collapsed;
        HomeResultsButton.SetBinding(ContentControl.ContentProperty,
            new System.Windows.Data.Binding(scanning ? "[ViewScanProgress]" : "[ViewResults]"));
    }

    private void NavigationChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!ReferenceEquals(e.Source, MainTabs) || HomeModeHost is null) return;
        CloseFileDetails();
        if (!Busy && !integrityFailed) Notify("");
        ArrangeScanControls();
    }

    private void ArrangeScanControls()
    {
        if (HomeModeHost is null || ModeCards is null || ScanButton is null) return;
        var home = MainTabs.SelectedIndex == 5;
        MoveScanControl(ModeCards, home ? HomeModeHost : ScannerModeHost);
        ModeCards.Columns = home ? 2 : 4;
        ModeCards.Rows = home ? 2 : 1;
        foreach (var card in new[] { QuickCard, FullCard, CustomCard, DeepCard })
        {
            card.Padding = new Thickness(home ? 22 : 10);
            card.MinHeight = home ? 144 : 44;
        }
        foreach (var (title, key) in new[] { (QuickCardTitle, "Quick"), (FullCardTitle, "Full"), (CustomCardTitle, "Custom"), (DeepCardTitle, "Deep") })
        {
            title.FontSize = home ? 17 : 13;
            title.Margin = home ? new Thickness(0, 0, 0, 8) : new Thickness(0);
            title.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding($"[{key}{(home ? "Title" : "ModeLabel")}]"));
        }
        foreach (var label in new[] { QuickCardDescription, FullCardDescription, CustomCardDescription, DeepCardDescription })
            label.Visibility = home ? Visibility.Visible : Visibility.Collapsed;
        foreach (var icon in new[] { QuickModeIcon, FullModeIcon, CustomModeIcon, DeepModeIcon })
        {
            icon.Width = home ? 30 : 18;
            icon.Height = home ? 32 : 20;
            icon.Margin = new Thickness(0, 0, home ? 18 : 10, 0);
        }
        ScanButton.SetBinding(ContentControl.ContentProperty,
            new System.Windows.Data.Binding(home ? mode == ScanMode.Quick ? "[QuickCheck]" : "[HomeStartMode]" : "[StartScan]"));
        RefreshHomeStatus();
        RefreshScanPresentation();
    }

    private static void MoveScanControl(FrameworkElement child, Panel destination, bool first = false)
    {
        if (ReferenceEquals(child.Parent, destination)) return;
        if (child.Parent is Panel previous) previous.Children.Remove(child);
        if (first) destination.Children.Insert(0, child);
        else destination.Children.Add(child);
    }

    private void NewScan(object sender, RoutedEventArgs e)
    {
        if (Busy || integrityFailed) return;
        scanPresentation = false;
        MainTabs.SelectedIndex = 0;
        ArrangeScanControls();
        ScanSetupExpander.IsExpanded = true;
        var selected = new[] { QuickCard, FullCard, CustomCard, DeepCard }.First(card => card.IsChecked == true);
        Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(() =>
        {
            if (!closed && !Busy && !scanPresentation && MainTabs.SelectedIndex == 0
                && selected.IsChecked == true && selected.IsVisible && selected.IsEnabled) selected.Focus();
        }));
    }

    private void RefreshScanPresentation()
    {
        if (ActiveModeBadge is null || ScannerSetupActionHost is null || HomeActionHost is null) return;
        var home = MainTabs.SelectedIndex == 5;
        var active = scanPresentation && !home;
        // Retain the last report and its telemetry for View results. A fresh
        // setup shows only the chooser, targets and launch action.
        ScanProgressCard.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
        ScannerSetupActionHost.Visibility = active ? Visibility.Collapsed : Visibility.Visible;
        MoveScanControl(ScanButton, home ? HomeActionHost : active ? ScannerActionHost : ScannerSetupActionHost, first: home);
        ScanButton.Visibility = active && scanCancellation is not null ? Visibility.Collapsed : Visibility.Visible;
        CancelButton.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
        ModeCards.Visibility = active ? Visibility.Collapsed : Visibility.Visible;
        ScanSetupExpander.Visibility = active ? Visibility.Collapsed : Visibility.Visible;
        ActiveModeBadge.Visibility = NewScanButton.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
        ActiveModeText.Text = UiText.Current[(presentedScan?.Mode ?? mode) + "ModeLabel"];
        if (!home)
            ScanButton.SetBinding(ContentControl.ContentProperty,
                new System.Windows.Data.Binding(active ? "[RepeatScan]" : "[StartScan]"));
        NewScanButton.IsEnabled = !Busy && !integrityFailed;
        foreach (var panel in new FrameworkElement[] { ResultFiltersBar, ResultTablePanel, ResultActionsBar })
            panel.Visibility = scanPresentation ? Visibility.Visible : Visibility.Collapsed;
    }

    private string? systemDetail;
    private Button? systemDetailInvoker;

    private void ShowSystemOverview(object sender, RoutedEventArgs e)
    {
        BackToSystem(sender, e);
        ShowDiagnostics(sender, e);
    }

    private void ShowSystemDetail(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string detail } button) return;
        systemDetail = detail;
        systemDetailInvoker = button;
        SystemOverview.Visibility = Visibility.Collapsed;
        SystemDetailPanel.Visibility = Visibility.Visible;
        SystemDetailPanel.SetBinding(System.Windows.Automation.AutomationProperties.NameProperty,
            new System.Windows.Data.Binding { Source = button,
                Path = new PropertyPath(System.Windows.Automation.AutomationProperties.NameProperty) });
        HostsDiagnosticCard.Visibility = detail == "hosts" ? Visibility.Visible : Visibility.Collapsed;
        foreach (var card in new[] { TaskManagerDiagnosticCard, RegistryEditorDiagnosticCard, CommandPromptDiagnosticCard })
            card.Visibility = detail == "tools" ? Visibility.Visible : Visibility.Collapsed;
        NetworkDiagnosticCard.Visibility = detail == "network" ? Visibility.Visible : Visibility.Collapsed;
        EnvironmentDiagnosticCard.Visibility = detail == "environment" ? Visibility.Visible : Visibility.Collapsed;
        DiagnosticsScroll.ScrollToTop();
        BackToSystemButton.Focus();
    }


    private void BackToSystem(object sender, RoutedEventArgs e)
    {
        systemDetail = null;
        SystemDetailPanel.Visibility = Visibility.Collapsed;
        SystemOverview.Visibility = Visibility.Visible;
        systemDetailInvoker?.Focus();
    }

    private void ReviewProcessFiles(object sender, RoutedEventArgs e)
    {
        if (Busy || integrityFailed) return;
        scanPresentation = false;
        QuickCard.IsChecked = true;
        MainTabs.SelectedIndex = 0;
        ArrangeScanControls();
        ScanButton.Focus();
    }

    private void RefreshSystemTiles()
    {
        if (HostsTileStatus is null) return;
        void Render(TextBlock label, System.Windows.Shapes.Ellipse dot, params int[] indexes)
        {
            var observations = indexes.Select(index => diagnostics?.Results.ElementAtOrDefault(index)).ToArray();
            var state = observations.Any(item => item is null) ? "DiagnosticsNotChecked"
                : observations.All(item => item?.StateKey == "DiagnosticsUnavailable") ? "DiagnosticsUnavailable"
                : observations.Any(item => item?.StateKey == "DiagnosticsLimited") ? "DiagnosticsLimited"
                : observations.Any(item => item is { NeedsReview: true } or { StateKey: "DiagnosticsReview" or "DiagnosticsUnavailable" })
                    ? "SystemNeedsReview" : "SystemNormal";
            label.Text = UiText.Current[state];
            dot.Fill = (Brush)FindResource(state == "SystemNormal" ? "Accent" : "Warning");
        }
        Render(HostsTileStatus, HostsTileDot, 0);
        Render(ToolsTileStatus, ToolsTileDot, 1, 2, 3);
        Render(EnvironmentTileStatus, EnvironmentTileDot, 4);
        NetworkTileStatus.Text = UiText.Current[diagnostics?.Network?.StateKey ?? "DiagnosticsNotChecked"];
        NetworkStatus.Text = NetworkTileStatus.Text;
        NetworkStatus.Foreground = (Brush)FindResource(diagnostics?.Network?.StateKey switch
        {
            "DiagnosticsUnavailable" or "DiagnosticsLimited" => "Warning",
            "NetworkCaptured" => "Accent",
            _ => "Muted"
        });
        NetworkTileDot.Fill = NetworkStatus.Foreground;
        NetworkDetails.Text = UiText.Current[diagnostics?.Network?.DetailKey ?? "DiagnosticsNotCheckedDetail"];
        RefreshNetworkView();
        ReviewProcessFilesButton.IsEnabled = !Busy && !integrityFailed;
    }

    private void SystemDetailKeyDown(object sender, KeyEventArgs e)
    {
        var back = e.Key == Key.Escape || e.Key == Key.System && e.SystemKey == Key.Left
            && Keyboard.Modifiers == ModifierKeys.Alt;
        if (!back || systemDetail is null) return;
        BackToSystem(sender, e);
        e.Handled = true;
    }

    private void CloseFileDetails()
    {
        if (FileInspectorHost is null) return;
        if (fileInspector is not null) { fileInspector.Dispose(); fileInspector = null; }
        FileInspectorHost.Child = null;
        FileInspectorHost.Visibility = Visibility.Collapsed;
        MainTabs.Visibility = Visibility.Visible;
    }

    private async void InitializeAsync(object sender, RoutedEventArgs e)
    {
        if (initializationStarted) return;
        initializationStarted = true;
        try
        {
            var startup = await Task.Run(() =>
            {
                var integrity = IntegrityVerifier.Verify(engine.ApplicationDirectory);
                ScannerSettings loaded;
                string? warning = null;
                try { loaded = settingsStore.Load(); }
                catch (Exception error) when (IsOperational(error)) { loaded = new(); warning = "SettingsFallback"; }
                var apiKey = "";
                try { apiKey = VirusTotalKeyStore.Load(engine.ApplicationDirectory); }
                catch (Exception error) when (IsOperational(error) || error is KeyNotFoundException)
                { warning ??= "VirusTotalSettingsFailed"; }
                return (Integrity: integrity, Settings: loaded, Warning: warning, ApiKey: apiKey);
            });
            if (closed) return;
            var integrity = startup.Integrity;
            integrityAnchored = integrity.Anchored;
            settings = startup.Settings;
            virusTotalApiKey = startup.ApiKey;
            UiText.Current.Language = settings.Language;
            IntegrityText.Text = UiText.Current[integrity.Anchored ? "IntegrityVerified" : "IntegrityDev"];
            if (startup.Warning is { } warning) Notify(UiText.Current[warning]);
            if (!settings.EulaAccepted)
            {
                var agreement = new EulaWindow { Owner = this };
                if (agreement.ShowDialog() != true)
                {
                    Close();
                    return;
                }
                settings.EulaAccepted = true;
                await Task.Run(() => settingsStore.Save(settings));
                if (closed) return;
            }
            PopulateSettings();
            initializing = false;
        }
        catch (Exception error) when (IsOperational(error))
        {
            integrityFailed = true;
            IntegrityText.Text = UiText.Current["IntegrityFailed"];
            Notify(UiText.Current["StartupFailed"]);
        }
        finally { if (!closed) UpdateScanActions(); }
    }

    private static bool IsOperational(Exception error) => error is IOException or UnauthorizedAccessException or ArgumentException
        or InvalidOperationException or System.Text.Json.JsonException or System.Security.SecurityException;

    private void Notify(string message)
    {
        NoticeText.Text = message;
        NoticeText.ToolTip = message;
        NoticeText.Visibility = string.IsNullOrEmpty(message) ? Visibility.Collapsed : Visibility.Visible;
    }
    private bool Busy => initializing || scanCancellation is not null || actionInProgress || exporting || pendingInspections > 0 || IsAuditing || systemEditorPreparing;

    private void UpdateScanActions()
    {
        ScanRadar.IsActive = scanCancellation is not null;
        RefreshHomeStatus();
        RefreshScanPresentation();
        var idle = !integrityFailed && !Busy;
        ScanButton.IsEnabled = idle;
        ExportButton.IsEnabled = idle && report is not null;
        ModeCards.IsEnabled = idle;
        TargetsBox.IsEnabled = idle && (mode is ScanMode.Custom or ScanMode.Deep);
        AddTargetsButton.IsEnabled = TargetsBox.IsEnabled;
        AddExclusionsButton.IsEnabled = idle;
        AiBox.IsEnabled = idle;
        LocalRulesChanged(this, new RoutedEventArgs());
        ThreatGrid.IsEnabled = idle;
        RefreshVaultButton.IsEnabled = idle;
        InspectVaultButton.IsEnabled = idle && VaultGrid.SelectedItem is VaultEntry { Error: null };
        RestoreVaultButton.IsEnabled = InspectVaultButton.IsEnabled;
        DeleteVaultButton.IsEnabled = InspectVaultButton.IsEnabled;
        AuditSystemButton.IsEnabled = idle;
        RefreshSystemTiles();
        if (fileInspector is { Snapshot: { } inspected })
            fileInspector.SetActionsEnabled(idle && results?.All.Any(row => ReferenceEquals(row.Result, inspected) && row.CanQuarantine) == true);
        if (ApplyActionsButton is not null) UpdateActionSelection();
        // Selection changes may supersede a pending inspection. Other work
        // owns the vault inventory until its refresh/action has completed.
        VaultGrid.IsEnabled = !initializing && !integrityFailed && scanCancellation is null && !actionInProgress && !exporting && !IsAuditing;
        // A navigation click during startup/another operation must not leave an
        // empty vault view. Queue one retry when idle, without retrying failures.
        if (idle && vaultRefreshRequested && vaultNeedsRefresh && MainTabs.SelectedIndex == 1 && !vaultRefreshQueued)
        {
            vaultRefreshQueued = true;
            Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(async () =>
            {
                vaultRefreshQueued = false;
                if (!closed && vaultRefreshRequested && vaultNeedsRefresh && MainTabs.SelectedIndex == 1) await LoadVaultAsync();
            }));
        }
    }

    private string FormatTelemetry(long scanned, long skipped, long errors, double filesPerSecond, double mibPerSecond) =>
        UiText.Current.Format("Telemetry", CompactCount(scanned), CompactCount(skipped), CompactCount(errors), filesPerSecond, mibPerSecond);

    private void SetScanStatus(string key)
    {
        scanStatusKey = key;
        var text = UiText.Current[key];
        if (ScanStatus.Text != text) ScanStatus.Text = text;
        RefreshHomeStatus();
    }

    private void RefreshTelemetry()
    {
        var elapsed = report is null ? scanClock.Elapsed : TimeSpan.FromMilliseconds(report.ElapsedMs);
        ScanElapsedText.Text = FormatElapsed(elapsed);
        var seconds = Math.Max(elapsed.TotalSeconds, .001);
        if (report is { } complete)
            TelemetryText.Text = FormatTelemetry(complete.Summary.Scanned, complete.Summary.Skipped, complete.Summary.Errors,
                complete.Summary.Scanned / seconds, complete.Summary.BytesScanned / 1048576d / seconds);
        else if (latestProgress is { } value)
            TelemetryText.Text = FormatTelemetry(value.Scanned, value.Skipped, value.Errors,
                value.Scanned / seconds, value.BytesScanned / 1048576d / seconds);
        else TelemetryText.Text = UiText.Current["TelemetryZero"];
        RefreshResultCounts();
    }

    internal static string FormatElapsed(TimeSpan elapsed)
    {
        if (elapsed < TimeSpan.Zero) elapsed = TimeSpan.Zero;
        return string.Create(CultureInfo.InvariantCulture,
            $"{(long)elapsed.TotalHours:00}:{elapsed.Minutes:00}:{elapsed.Seconds:00}.{elapsed.Milliseconds / 100}");
    }

    internal static ScannerSettings PrepareScanSettings(ScanMode selectedMode, ScannerSettings value) => new()
    {
        Language = value.Language,
        EulaAccepted = value.EulaAccepted,
        Threads = value.Threads,
        MaxFileSizeMiB = selectedMode == ScanMode.Quick ? Math.Min(value.MaxFileSizeMiB, 32) : value.MaxFileSizeMiB,
        EnableForge = value.EnableForge,
        EnableAiRules = value.EnableAiRules,
        AiRulesPath = value.AiRulesPath,
        Exclusions = [.. value.Exclusions]
    };

    private string FormatResultSummary(ScanReport value)
    {
        var threats = results?.ScoredCount ?? 0;
        return (threats > 0 ? UiText.Current.Format("SummaryScored", threats, value.Summary.Errors)
            : UiText.Current.Format("SummaryDefault", value.Summary.Errors))
            + ((ShowAllBox.IsChecked == true ? value.Files.Count : results?.ReviewCount ?? 0) > DesktopResults.RowLimit
                ? UiText.Current["SummaryTruncated"] : "")
            + (value.LiveProcessAudit is null ? "" : " · " + LiveProcessText.Summary(value.LiveProcessAudit, UiText.Current.Language));
    }


    private void ShowScan(object sender, RoutedEventArgs e)
    {
        CloseFileDetails();
        MainTabs.SelectedIndex = 0;
        ArrangeScanControls();
        ScanSetupExpander.IsExpanded = !scanPresentation;
    }
    private async void ShowVault(object sender, RoutedEventArgs e)
    {
        MainTabs.SelectedIndex = 1;
        // Returning to an unchanged inventory preserves selection and avoids
        // another listing query, even when the inspector has been closed.
        if (vaultNeedsRefresh)
        {
            vaultRefreshRequested = true;
            await LoadVaultAsync();
        }
        else if (InspectorDrawer.Visibility != Visibility.Visible && VaultGrid.SelectedItem is VaultEntry)
        {
            // A retained selection does not raise SelectionChanged again.
            // Returning to its view must reopen details after an explicit close.
            await InspectSelectedVaultAsync();
        }
    }
    private void ShowSettings(object sender, RoutedEventArgs e) => MainTabs.SelectedIndex = 2;
    private void ShowHelp(object sender, RoutedEventArgs e) => MainTabs.SelectedIndex = 3;

    private void ModeChanged(object sender, RoutedEventArgs e)
    {
        if (sender is not RadioButton { Tag: string tag } || !Enum.TryParse<ScanMode>(tag, out var selected)) return;
        if (Busy && !initializing) return;
        mode = selected;
        scanPresentation = false;
        if (TargetsBox is null) return;
        if (ScanSetupExpander is not null) ScanSetupExpander.IsExpanded = true;
        if (MainTabs.SelectedIndex == 5 && ScanButton is not null)
            ScanButton.SetBinding(ContentControl.ContentProperty,
                new System.Windows.Data.Binding(mode == ScanMode.Quick ? "[QuickCheck]" : "[HomeStartMode]"));
        var hasTargets = mode is ScanMode.Custom or ScanMode.Deep;
        TargetsBox.IsEnabled = hasTargets && !Busy && !integrityFailed;
        AddTargetsButton.IsEnabled = TargetsBox.IsEnabled;

        TargetEditor.Visibility = hasTargets ? Visibility.Visible : Visibility.Collapsed;
        AddTargetsButton.Visibility = hasTargets ? Visibility.Visible : Visibility.Collapsed;
        ModeSummary.Visibility = hasTargets ? Visibility.Collapsed : Visibility.Visible;
        UpdateModeSummary();
        RefreshScanPresentation();
        TargetLabel.Text = UiText.Current["TargetLabel"];
    }

    private void UpdateModeSummary()
    {
        ModeSummaryTitle.Text = UiText.Current[mode == ScanMode.Quick ? "QuickTitle" : "FullTitle"];
        ModeSummaryDescription.Text = UiText.Current[mode == ScanMode.Quick ? "QuickSummary" : "FullSummary"];
    }

    private void OpenTargetPicker(object sender, RoutedEventArgs e)
    {
        if (!Busy && sender is Button button && button.ContextMenu is { } menu)
        {
            menu.PlacementTarget = button;
            menu.IsOpen = true;
        }
    }

    private void PickFolder(object sender, RoutedEventArgs e)
    {
        if (Busy) return;
        var picker = new OpenFolderDialog { Title = UiText.Current["FolderTitle"], Multiselect = true };
        if (picker.ShowDialog(this) == true) AddTargets(picker.FolderNames);
    }

    private void PickFiles(object sender, RoutedEventArgs e)
    {
        if (Busy) return;
        var picker = new OpenFileDialog { Title = UiText.Current["RestoreFileTitle"], Multiselect = true, CheckFileExists = true };
        if (picker.ShowDialog(this) == true) AddTargets(picker.FileNames);
    }

    private void AddTargets(IEnumerable<string> paths)
    {
        // A drop can reuse the selected card, so no Checked event will fire.
        // Explicitly leave the previous scan's presentation before navigation.
        scanPresentation = false;
        if (mode is ScanMode.Quick or ScanMode.Full) CustomCard.IsChecked = true;
        ScanSetupExpander.IsExpanded = true;
        TargetsBox.Text = string.Join(Environment.NewLine, Lines(TargetsBox.Text).Concat(paths).Distinct(StringComparer.OrdinalIgnoreCase));
        RefreshScanPresentation();
    }

    private void TargetsDragOver(object sender, DragEventArgs e)
    {
        e.Effects = CanAcceptTargets(e) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void TargetsDrop(object sender, DragEventArgs e)
    {
        e.Effects = DragDropEffects.None;
        if (CanAcceptTargets(e) && e.Data.GetData(DataFormats.FileDrop, false) is string[] { Length: > 0 } paths)
        {
            if (sender is RadioButton card) card.IsChecked = true;
            AddTargets(paths);
            ShowScan(sender, e);
            FocusTargets();
            e.Effects = DragDropEffects.Copy;
        }
        e.Handled = true;
    }

    private bool CanAcceptTargets(DragEventArgs e) => !Busy && !integrityFailed
        && (e.AllowedEffects & DragDropEffects.Copy) != 0 && e.Data.GetDataPresent(DataFormats.FileDrop, false);

    private void FocusTargets() => Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(() =>
    {
        // The target editor is mounted after navigation; focus it once WPF has
        // finished layout, unless the user has already left or started work.
        if (!closed && MainTabs.SelectedIndex == 0 && TargetsBox.IsVisible && TargetsBox.IsEnabled) TargetsBox.Focus();
    }));

    private static string[] Lines(string text) => text.Split(['\r', '\n'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    private async void StartScan(object sender, RoutedEventArgs e)
    {
        if (Busy || integrityFailed) return;
        try
        {
            // Repeat the presented scan, preserving its identity and targets
            // even when a different setup has been drafted on Overview.
            var repeat = scanPresentation && MainTabs.SelectedIndex == 0 ? presentedScan : null;
            if (MainTabs.SelectedIndex == 5)
            {
                MainTabs.SelectedIndex = 0;
            }
            CloseFileDetails();
            // Language changes persist the saved preferences. A scan may use
            // the form draft without committing its exclusions or other edits.
            var draft = ReadSettings();
            var selectedMode = repeat?.Mode ?? mode;
            var requestedTargets = repeat?.Targets ?? Lines(TargetsBox.Text);
            if (selectedMode is ScanMode.Custom or ScanMode.Deep && requestedTargets.Length == 0)
            {
                ScanSetupExpander.IsExpanded = true;
                Notify(UiText.Current["TargetRequired"]);
                FocusTargets();
                return;
            }
            if (selectedMode == ScanMode.Full && MessageBox.Show(this,
                UiText.Current["ConfirmFullBody"],
                UiText.Current["ConfirmFullTitle"], MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            ScanSetupExpander.IsExpanded = false;
            var scanSettings = PrepareScanSettings(selectedMode, draft);
            presentedScan = (selectedMode, requestedTargets);
            scanPresentation = true;
            scanCancellation = new CancellationTokenSource();
            var token = scanCancellation.Token;
            scanClock.Restart();
            latestProgress = null;
            accessIssues = [];
            AllFindingsFilter.IsChecked = true;
            RefreshAccessIssues();
            telemetryTimer.Start();
            UpdateScanActions();
            CancelButton.IsEnabled = true;
            ScanProgressBar.IsIndeterminate = true;
            ScanProgressBar.Value = 0;
            SetScanStatus("ScanPreparing");
            ScanElapsedText.Text = "00:00:00.0";
            TelemetryText.Text = UiText.Current["TelemetryZero"];
            rows = [];
            results = null;
            filteredSource = null;
            retainedSelection = null;
            threatCount = suspiciousCount = 0;
            ThreatGrid.ItemsSource = rows;
            ResultSummary.Text = UiText.Current["UnchangedNotice"];
            ResultSummary.ToolTip = null;
            report = null;
            RefreshResultCounts();
            Notify(UiText.Current["ScanProgress"]);
            using var progress = new DesktopProgress(Dispatcher, value =>
            {
                var first = latestProgress is null;
                latestProgress = value;
                // Empty heartbeats include rule preparation and discovery. Keep
                // that truthful status until file bytes or a verdict show work.
                // Batched byte counters also reveal activity in large files
                // before their first verdict completes.
                var hasWork = value.Scanned > 0 || value.Skipped > 0 || value.Errors > 0 || value.BytesScanned > 0;
                if (hasWork && !token.IsCancellationRequested && scanStatusKey == "ScanPreparing") SetScanStatus("ScanProgress");
                // The timer renders the latest counters twice per second. Pipe
                // snapshots need not each reformat text or invalidate layout.
                if (first) RefreshTelemetry();
            });
            var completed = await Task.Run(async () =>
            {
                // Drive readiness and target normalization can block on the
                // filesystem. They run with the scan, never on the dispatcher.
                IReadOnlyList<string> targets = selectedMode switch
                {
                    ScanMode.Quick => [],
                    ScanMode.Full => DriveInfo.GetDrives().Where(drive => drive.DriveType == DriveType.Fixed && drive.IsReady)
                        .Select(drive => drive.RootDirectory.FullName).ToArray(),
                    _ => requestedTargets
                };
                token.ThrowIfCancellationRequested();
                if (selectedMode != ScanMode.Quick && targets.Count == 0) throw new ArgumentException(UiText.Current["TargetRequired"]);
                var request = new ScanRequest(selectedMode, targets, scanSettings);
                var scanned = await engine.ScanAsync(request, progress, token).ConfigureAwait(false);
                // Bind offline signature and startup evidence to these exact
                // scan hashes before publishing rows or allowing report export.
                // Inventory and native trust calls stay off the dispatcher.
                ScanContext.Enrich(scanned, token);
                return (Report: scanned, Results: new DesktopResults(scanned.Files.Where(file => file.Status.Kind == "scanned").ToArray()),
                    Access: BuildAccessIssues(scanned),
                    Threats: scanned.Files.Count(f => f.Status.Kind == "scanned" && f.Severity is "Malicious" or "Critical"),
                    Suspicious: scanned.Files.Count(f => f.Status.Kind == "scanned" && f.Severity == "Suspicious"));
            });
            report = completed.Report;
            // Include target discovery, engine startup and result preparation in
            // the same wall clock used by live throughput and the exported report.
            scanClock.Stop();
            report.ElapsedMs = scanClock.Elapsed.TotalMilliseconds;
            results = completed.Results;
            accessIssues = completed.Access;
            AllFindingsFilter.IsChecked = true;
            threatCount = completed.Threats;
            suspiciousCount = completed.Suspicious;
            progress.Dispose();
            SetScanStatus(report.Cancelled ? "ScanCancelled" : report.Summary.Errors > 0 ? "ScanErrors" : "ScanComplete");
            ScanProgressBar.Value = report.Cancelled ? 0 : 100;
            RefreshTelemetry();
            RefreshRows();
            Notify("");
        }
        catch (OperationCanceledException)
        {
            SetScanStatus("ScanCancelled");
        }
        catch (Exception error) when (IsOperational(error))
        {
            SetScanStatus("ScanFailed");
            ScanSetupExpander.IsExpanded = true;
            Notify(error is SettingValidationException ? error.Message : UiText.Current[error is FileNotFoundException
                or DirectoryNotFoundException or UnauthorizedAccessException ? "ScanTargetUnavailable" : "ScanRetry"]);
        }
        finally
        {
            telemetryTimer.Stop();
            scanClock.Stop();
            RefreshTelemetry();
            scanCancellation?.Dispose();
            scanCancellation = null;
            ScanProgressBar.IsIndeterminate = false;
            CancelButton.IsEnabled = false;
            UpdateScanActions();
            if (closeWhenIdle) Close();
        }
    }

    private void CancelScan(object sender, RoutedEventArgs e)
    {
        scanCancellation?.Cancel();
        CancelButton.IsEnabled = false;
        SetScanStatus("Cancelling");
    }

    private void FilterChanged(object sender, RoutedEventArgs e) { if (ThreatGrid is not null) RefreshRows(); }

    private void InspectFile(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ThreatRow row }) return;
        OpenFileInspector(row);
    }

    // Keep the file path a convenient link, while also making the whole result
    // row discoverable for keyboard and mouse users. Action buttons are left
    // alone so quarantine/ignore never opens a second window as a side effect.
    private static ThreatRow? InspectableRow(object source) => source is DependencyObject element
        && FindAncestor<ButtonBase>(element) is null
        && FindAncestor<ComboBox>(element) is null
        && FindAncestor<DataGridColumnHeader>(element) is null
        ? FindAncestor<DataGridRow>(element)?.Item as ThreatRow : null;

    private void BeginThreatGridClick(object sender, MouseButtonEventArgs e)
    {
        pressedThreatRow = Busy || Keyboard.Modifiers != ModifierKeys.None ? null : InspectableRow(e.OriginalSource);
        threatPressPosition = e.GetPosition(ThreatGrid);
    }

    private bool IsThreatGridDrag(Point position) =>
        Math.Abs(position.X - threatPressPosition.X) >= SystemParameters.MinimumHorizontalDragDistance
        || Math.Abs(position.Y - threatPressPosition.Y) >= SystemParameters.MinimumVerticalDragDistance;

    private void MoveThreatGridClick(object sender, MouseEventArgs e)
    {
        // A drag can return to its starting point. Once it has crossed the
        // system threshold, releasing it must never activate a result.
        if (pressedThreatRow is not null && (e.LeftButton != MouseButtonState.Pressed
            || Keyboard.Modifiers != ModifierKeys.None || IsThreatGridDrag(e.GetPosition(ThreatGrid))))
            pressedThreatRow = null;
    }

    private void CancelThreatGridClick(object sender, MouseEventArgs e) => pressedThreatRow = null;

    private void InspectThreatGridRow(object sender, MouseButtonEventArgs e)
    {
        var row = pressedThreatRow;
        pressedThreatRow = null;
        if (Busy || row is null || Keyboard.Modifiers != ModifierKeys.None
            || !ReferenceEquals(row, InspectableRow(e.OriginalSource))
            || IsThreatGridDrag(e.GetPosition(ThreatGrid))) return;
        OpenFileInspector(row);
    }

    private void InspectThreatGridKey(object sender, KeyEventArgs e)
    {
        if (Busy || e.Key != Key.Enter || Keyboard.Modifiers != ModifierKeys.None
            || e.OriginalSource is not DependencyObject source
            || FindAncestor<ButtonBase>(source) is not null
            || FindAncestor<ComboBox>(source) is not null
            || FindAncestor<DataGridColumnHeader>(source) is not null) return;
        var row = FindAncestor<DataGridRow>(source)?.Item as ThreatRow ?? ThreatGrid.SelectedItem as ThreatRow;
        if (row is null) return;
        e.Handled = true;
        OpenFileInspector(row);
    }

    private static T? FindAncestor<T>(DependencyObject? source) where T : DependencyObject
    {
        while (source is not null)
        {
            if (source is T match) return match;
            source = source is Visual ? VisualTreeHelper.GetParent(source) : LogicalTreeHelper.GetParent(source);
        }
        return null;
    }

    private void OpenFileInspector(ThreatRow row)
    {
        if (Busy) return;
        Notify("");
        ThreatGrid.SelectedItem = row;
        if (fileInspector is null)
        {
            fileInspector = new FileInspectorWindow(row.Result, fileFacts, () => virusTotalApiKey);
            fileInspector.CloseRequested += (_, _) =>
            {
                CloseFileDetails();
                ThreatGrid.Focus();
            };
            fileInspector.QuarantineRequested += async snapshot =>
            {
                if (results?.All.FirstOrDefault(row => ReferenceEquals(row.Result, snapshot)) is { } inspected)
                    await QuarantineRowAsync(inspected);
            };
            fileInspector.SkipRequested += snapshot =>
            {
                if (Busy || integrityFailed || results?.All.FirstOrDefault(row => ReferenceEquals(row.Result, snapshot)) is not { CanQuarantine: true } inspected) return;
                inspected.StateKey = "IgnoreState";
                inspected.IsActionSelected = false;
                Notify(UiText.Current["IgnoreNotice"]);
                UpdateActionSelection();
            };
            FileInspectorHost.Child = fileInspector;
        }
        else fileInspector.ShowFile(row.Result);
        MainTabs.Visibility = Visibility.Collapsed;
        FileInspectorHost.Visibility = Visibility.Visible;
        UpdateScanActions();
        fileInspector.FocusBack();
    }

    private void ResultFilterChanged(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton { Tag: string kind }) resultFilter = kind;
        if (ThreatGrid is not null) RefreshRows();
    }

    private void RefreshResultCounts()
    {
        if (ThreatCountText is null) return;
        // Counts use the full immutable report, not the capped/filtered display.
        DisplayScanCounts(report?.Summary.Scanned ?? latestProgress?.Scanned ?? 0, threatCount, suspiciousCount);
    }

    private void ActionSelectionChanged(object sender, RoutedEventArgs e) => UpdateActionSelection();

    private void UpdateActionSelection()
    {
        if (ApplyActionsButton is null) return;
        var count = results?.All.Count(row => row.IsActionSelected && row.CanQuarantine) ?? 0;
        ApplyActionsButton.Content = UiText.Current.Format("ApplyActionsCount", count);
        ApplyActionsButton.IsEnabled = !Busy && !integrityFailed && count > 0;
        ApplyActionsButton.ToolTip = UiText.Current["ReviewActions"];
    }

    private async void ApplyRowAction(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ThreatRow row } || Busy || integrityFailed) return;
        if (row.PendingAction == 1) IgnoreItem(sender, e);
        else await QuarantineRowAsync(row);
    }

    private async void ApplySelectedActions(object sender, RoutedEventArgs e)
    {
        if (Busy || integrityFailed || results is null) return;
        // Capture identity and disposition before any asynchronous confirmation.
        var actions = results.All.Where(row => row.IsActionSelected && row.CanQuarantine)
            .Select(row => (Row: row, Action: row.PendingAction)).ToArray();
        foreach (var action in actions)
        {
            if (closed || integrityFailed) break;
            if (action.Action == 1) action.Row.StateKey = "IgnoreState";
            else if (!await QuarantineRowAsync(action.Row)) break;
            action.Row.IsActionSelected = false;
        }
        UpdateActionSelection();
    }

    private void RefreshRows()
    {
        if (report is null || results is null) return;
        if (ThreatGrid.SelectedItem is ThreatRow selectedRow) retainedSelection = selectedRow;
        var selected = retainedSelection;
        var source = ShowAllBox.IsChecked == true ? results.All : results.Review;
        if (resultFilter == "all") rows = source;
        else
        {
            if (!ReferenceEquals(filteredSource, source) || filteredKind != resultFilter)
            {
                filteredSource = source;
                filteredKind = resultFilter;
                filteredRows = source.Where(row => row.Result.Status.Kind == "scanned" &&
                    (resultFilter == "threats" ? row.Result.Severity is "Malicious" or "Critical" : row.Result.Severity == "Suspicious")).ToArray();
            }
            rows = filteredRows!;
        }
        if (!ReferenceEquals(ThreatGrid.ItemsSource, rows))
        {
            ThreatGrid.ItemsSource = rows;
            if (selected is not null && rows.Contains(selected)) ThreatGrid.SelectedItem = selected;
        }
        RefreshResultCounts();
        RefreshAccessIssues();
        UpdateActionSelection();
        ResultSummary.Text = FormatResultSummary(report);
        var issues = EvidenceText.Issues(report.Issues, UiText.Current["IssueDetailsLimited"],
            message => AccessIssueRow.DisplayError(message, UiText.Current));
        var processes = LiveProcessText.Details(report.LiveProcessAudit, UiText.Current.Language);
        if (processes.Length > 0) issues = processes + (issues.Length > 0 ? Environment.NewLine + issues : "");
        ResultSummary.ToolTip = issues.Length == 0 ? null : issues;
    }

    private async Task<bool> QuarantineRowAsync(ThreatRow row)
    {
        if (Busy || integrityFailed) return false;
        var file = row.Result;
        try
        {
            // Check before presenting a dialog so protected files have no active
            // action route even if a user manually selects the row.
            ActionPolicy.RequireQuarantine(file, true, Environment.GetFolderPath(Environment.SpecialFolder.Windows), engine.ApplicationDirectory);
            var confirmed = dialogs.Confirm(this,
                UiText.Current.Format("QuarantineConfirmBody", file.Path, file.Hashes!.Sha256),
                UiText.Current["QuarantineConfirmTitle"]);
            if (!confirmed) return false;
            actionInProgress = true;
            UpdateScanActions();
            var result = await Task.Run(() => engine.QuarantineAsync(file, confirmed));
            vaultNeedsRefresh = true;
            row.State = UiText.Current["QuarantinedState"];
            row.IsActionSelected = false;
            Notify(UiText.Current.Format("Quarantined", result.Path));
            return true;
        }
        catch (Exception error) when (IsOperational(error))
        {
            Notify(UiText.Current.QuarantineFailure(error));
            return false;
        }
        finally { actionInProgress = false; UpdateScanActions(); }
    }

    private void IgnoreItem(object sender, RoutedEventArgs e)
    {
        if (Busy || sender is not Button { DataContext: ThreatRow row }) return;
        if (row.State == UiText.Current["QuarantinedState"]) return;
        row.State = row.State == UiText.Current["IgnoreState"] ? UiText.Current["ReportOnlyState"] : UiText.Current["IgnoreState"];
        Notify(UiText.Current["IgnoreNotice"]);
    }

    private async Task LoadVaultAsync()
    {
        if (Busy || integrityFailed) return;
        vaultRefreshRequested = false;
        try
        {
            actionInProgress = true;
            UpdateScanActions();
            InspectorDrawer.Reset();
            var entries = await Task.Run(async () => (await engine.ListVaultAsync().ConfigureAwait(false)).Entries
                .OrderByDescending(entry => entry.QuarantinedAtUnixMs).ThenBy(entry => entry.File, StringComparer.Ordinal).ToArray());
            DesktopTableView.Replace(VaultGrid, entries);
            RefreshVaultInventory();
            VaultEmptyPanel.Visibility = entries.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
            VaultActions.Visibility = VaultGrid.Visibility = entries.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            vaultNeedsRefresh = false;
        }
        catch (Exception error) when (IsOperational(error)) { Notify(UiText.Current["VaultReadFailed"]); }
        finally { vaultRefreshRequested = false; actionInProgress = false; UpdateScanActions(); }
    }
    private async void RefreshVault(object sender, RoutedEventArgs e) => await LoadVaultAsync();
    private async void RestoreItem(object sender, RoutedEventArgs e) => await VaultActionAsync(true);
    private async void DeleteItem(object sender, RoutedEventArgs e) => await VaultActionAsync(false);

    private async Task VaultActionAsync(bool restore)
    {
        if (Busy || integrityFailed) return;
        if (VaultGrid.SelectedItem is not VaultEntry entry) { Notify(UiText.Current["SelectVault"]); return; }
        if (entry.Error is not null) return;
        var prompt = restore
            ? UiText.Current.Format("RestoreConfirmBody", entry.OriginalPath)
            : UiText.Current.Format("DeleteConfirmBody", entry.OriginalPath, entry.File);
        if (!dialogs.Confirm(this, prompt, restore ? UiText.Current["RestoreConfirmTitle"] : UiText.Current["DeleteConfirmTitle"])) return;
        try
        {
            actionInProgress = true;
            UpdateScanActions();
            var result = await Task.Run(() => engine.VaultActionAsync(entry, restore, true));
            Notify(restore ? UiText.Current.Format("Restored", result.Path) : UiText.Current["Deleted"]);
        }
        catch (Exception error) when (IsOperational(error)) { Notify(UiText.Current["VaultActionFailed"]); }
        finally { actionInProgress = false; UpdateScanActions(); }
        await LoadVaultAsync();
    }

    private async void VaultSelectionChanged(object sender, SelectionChangedEventArgs e) => await InspectSelectedVaultAsync();
    private async void InspectSelectedVault(object sender, RoutedEventArgs e) => await InspectSelectedVaultAsync();

    private async Task InspectSelectedVaultAsync()
    {
        inspectionCancellation?.Cancel();
        inspectionCancellation = null;
        if (VaultGrid.SelectedItem is not VaultEntry entry) { InspectorDrawer.Reset(); UpdateScanActions(); return; }
        if (scanCancellation is not null || actionInProgress || exporting || integrityFailed) return;
        InspectorDrawer.Loading(entry);
        if (entry.Error is not null) { InspectorDrawer.Fail(entry.Error); UpdateScanActions(); return; }
        var cancellation = new CancellationTokenSource();
        inspectionCancellation = cancellation;
        pendingInspections++;
        UpdateScanActions();
        var entered = false;
        try
        {
            // Rapid selection changes cancel queued work and serialize decoding.
            await inspectionGate.WaitAsync(cancellation.Token);
            entered = true;
            var inspectionSettings = ReadSettings();
            var result = await Task.Run(() => engine.InspectVaultAsync(entry, inspectionSettings, cancellation.Token));
            if (ReferenceEquals(inspectionCancellation, cancellation) && !cancellation.IsCancellationRequested) InspectorDrawer.Show(result);
        }
        catch (OperationCanceledException) { }
        catch (Exception error) when (IsOperational(error))
        {
            if (ReferenceEquals(inspectionCancellation, cancellation) && !cancellation.IsCancellationRequested)
                InspectorDrawer.Fail(error.Message);
        }
        finally
        {
            if (entered) inspectionGate.Release();
            if (ReferenceEquals(inspectionCancellation, cancellation)) inspectionCancellation = null;
            cancellation.Dispose();
            pendingInspections--;
            UpdateScanActions();
            if (closeWhenIdle && !Busy) Close();
        }
    }

    private void CloseInspector(object? sender, EventArgs e)
    {
        inspectionCancellation?.Cancel();
        inspectionCancellation = null;
        InspectorDrawer.Reset();
        if (VaultGrid.IsVisible && VaultGrid.IsEnabled) VaultGrid.Focus();
    }

    private Control? invalidSetting;

    private void ClearSettingError()
    {
        invalidSetting?.ClearValue(AutomationProperties.ItemStatusProperty);
        invalidSetting = null;
    }

    private void SettingEdited(object sender, RoutedEventArgs args)
    {
        if (args.Source == invalidSetting || (args.Source == AiBox && invalidSetting == AiPathBox)) ClearSettingError();
    }

    private sealed class SettingValidationException(string key) : ArgumentException(UiText.Current[key]);

    private SettingValidationException InvalidSetting(Control field, string key)
    {
        if (field.IsVisible)
        {
            Notify("");
            invalidSetting = field;
            field.SetBinding(AutomationProperties.ItemStatusProperty, new System.Windows.Data.Binding($"[{key}]"));
            field.Focus();
            field.BringIntoView();
        }
        return new SettingValidationException(key);
    }

    private ScannerSettings ReadSettings()
    {
        ClearSettingError();
        if (!int.TryParse(ThreadsBox.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var threads) || threads is < 1 or > 2)
            throw InvalidSetting(ThreadsBox, "ThreadsValidation");
        if (!int.TryParse(MaxSizeBox.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var size) || size is < 1 or > 512)
            throw InvalidSetting(MaxSizeBox, "SizeValidation");
        var value = new ScannerSettings { Language = settings.Language, EulaAccepted = settings.EulaAccepted, Threads = threads, MaxFileSizeMiB = size, EnableForge = ForgeBox.IsChecked == true,
            EnableAiRules = AiBox.IsChecked == true, AiRulesPath = AiPathBox.Text.Trim(), Exclusions = [.. Lines(ExclusionsBox.Text)] };
        if (value.Exclusions.Count > 256) throw InvalidSetting(ExclusionsBox, "ExclusionsLimit");
        try { value.Validate(); }
        catch (ArgumentException) when (value.EnableAiRules && !File.Exists(value.AiRulesPath))
        { throw InvalidSetting(AiPathBox, "InvalidRulesPath"); }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException)
        { throw InvalidSetting(ExclusionsBox, "InvalidExclusion"); }
        return value;
    }

    private void PopulateSettings()
    {
        ThreadsBox.Text = settings.Threads.ToString(CultureInfo.InvariantCulture);
        MaxSizeBox.Text = settings.MaxFileSizeMiB.ToString(CultureInfo.InvariantCulture);
        LanguageBox.SelectedIndex = settings.Language == "en" ? 1 : 0;
        ForgeBox.IsChecked = settings.EnableForge;
        AiBox.IsChecked = settings.EnableAiRules;
        AiPathBox.Text = settings.AiRulesPath;
        ExclusionsBox.Text = string.Join(Environment.NewLine, settings.Exclusions);
        VirusTotalKeyBox.Password = virusTotalApiKey;
    }

    private void LanguageChanged(object sender, SelectionChangedEventArgs e)
    {
        if (initializing || LanguageBox.SelectedItem is not ComboBoxItem { Tag: string language }) return;
        UiText.Current.Language = language;
        settings.Language = language;
        if (ModeSummary is not null) UpdateModeSummary();
        IntegrityText.Text = UiText.Current[integrityFailed ? "IntegrityFailed" : integrityAnchored ? "IntegrityVerified" : "IntegrityDev"];
        SetScanStatus(scanStatusKey);
        RefreshTelemetry();
        if (report is not null) RefreshRows();
        else ResultSummary.Text = UiText.Current["UnchangedNotice"];
        if (integrityFailed) Notify(UiText.Current["StartupFailed"]);
        else if (exporting) Notify(UiText.Current[closeWhenIdle ? "ExportCloseWait" : "ExportProgress"]);
        else if (scanCancellation is not null) Notify(UiText.Current["ScanProgress"]);
        else Notify("");
        try { settingsStore.Save(settings); }
        catch (Exception error) when (IsOperational(error)) { Notify(UiText.Current["LanguageSaveFailed"]); }
        RefreshScanPresentation();
        foreach (var row in rows) row.RefreshLanguage();
        foreach (var issue in accessIssues) issue.RefreshLanguage();
        InspectorDrawer.RefreshLanguage();
        RefreshVaultInventory();
        foreach (var connection in diagnostics?.Network?.Connections ?? []) connection.RefreshLanguage();
        RefreshDiagnostics();
        RefreshSystemTiles();
    }

    private void SaveSettings(object sender, RoutedEventArgs e)
    {
        if (Busy || integrityFailed) { Notify(UiText.Current["SaveWait"]); return; }
        try
        {
            var updated = ReadSettings();
            var key = VirusTotalKeyBox.Password.Trim();
            if (!VirusTotalKeyStore.ValidKey(key)) throw InvalidSetting(VirusTotalKeyBox, "VirusTotalKeyInvalid");
            updated.Language = UiText.Current.Language;
            VirusTotalKeyStore.Save(engine.ApplicationDirectory, key);
            settingsStore.Save(updated);
            settings = updated;
            virusTotalApiKey = key;
            fileInspector?.RefreshVirusTotal();
            Notify(UiText.Current["SettingsSaved"]);
        }
        catch (Exception error) when (IsOperational(error))
        {
            if (invalidSetting is null) Notify(UiText.Current["SettingsSaveFailed"]);
        }
    }

    private void ViewEula(object sender, RoutedEventArgs e)
    {
        var dialog = new EulaWindow { Owner = this };
        _ = dialog.ShowDialog();
    }

    private async void ExportReport(object sender, RoutedEventArgs e)
    {
        if (Busy || report is null) return;
        var path = dialogs.ChooseReportPath(this);
        if (path is null) return;
        var snapshot = report;
        var language = UiText.Current.Language;
        try
        {
            exporting = true;
            UpdateScanActions();
            Notify(UiText.Current["ExportProgress"]);
            await Task.Run(() => ReportExporter.SaveNew(path, snapshot, language));
            Notify(UiText.Current.Format("ExportSuccess", path));
        }
        catch (Exception error) when (IsOperational(error)) { Notify(UiText.Current["ExportNewName"]); }
        finally
        {
            exporting = false;
            UpdateScanActions();
            if (closeWhenIdle) Close();
        }
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (IsAuditing)
        {
            e.Cancel = true;
            closeWhenIdle = true;
            diagnosticsCancellation?.Cancel();
            return;
        }
        if (exporting)
        {
            e.Cancel = true;
            closeWhenIdle = true;
            Notify(UiText.Current["ExportCloseWait"]);
            return;
        }
        if (pendingInspections > 0)
        {
            e.Cancel = true;
            closeWhenIdle = true;
            inspectionCancellation?.Cancel();
            return;
        }
        if (actionInProgress) { e.Cancel = true; Notify(UiText.Current["VaultCloseWait"]); return; }
        if (scanCancellation is null) return;
        e.Cancel = true;
        if (MessageBox.Show(this, UiText.Current["ScanCloseBody"], UiText.Current["ScanCloseTitle"], MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        closeWhenIdle = true;
        CancelScan(this, new RoutedEventArgs());
    }
}

public sealed class ThreatRow(FileResult result) : INotifyPropertyChanged
{
    public FileResult Result { get; } = result;
    public string DisplayPath => Result.Path + Environment.NewLine + (Result.Status.Kind == "scanned" ? Result.Severity : Result.Status.Kind + ": " + (Result.Status.Reason ?? Result.Status.Issue?.Message));
    public string FileName => FileInspectorWindow.DisplayIdentity(Path.GetFileName(Result.Path));
    public string IdentityPath => FileInspectorWindow.DisplayIdentity(Result.Path);
    private FileFacts? facts;
    internal void SetFacts(FileFacts value) { facts = value; RefreshLanguage(); }
    public string SignerLabel => facts?.Signer(UiText.Current) ?? UiText.Current["SignatureNotRecordedBadge"];
    public string SignerDescription => facts is null ? UiText.Current["FileEvidenceLoading"]
        : facts.SignatureDescription(UiText.Current) + " · " + UiText.Current["FactStartup"] + ": " + facts.Startup(UiText.Current, details: true);
    public string AutorunLabel => UiText.Current["FactStartup"] + ": "
        + (facts?.Startup(UiText.Current) ?? UiText.Current["FileEvidenceLoading"]);
    private bool selected;
    public bool IsActionSelected { get => selected; set { selected = value; Changed(); } }
    private int pendingAction;
    public int PendingAction { get => pendingAction; set { pendingAction = value is 1 ? 1 : 0; Changed(); Changed(nameof(CanApplyAction)); } }
    public int Score => Result.Score;
    public string ScoreLabel => Result.Status.Kind == "scanned" ? $"{Score}/100" : UiText.Current["Unavailable"];
    public string Verdict => UiText.Current[Result.Status.Kind == "scanned" ? Result.Severity : "Unavailable"]
        + (Result.Status.Kind == "scanned" && Result.Score > 0 && Result.ThreatFamily is { Length: > 0 } family ? " · " + family : "");
    public string StatusDescription => Result.Status.Kind == "scanned" ? Verdict
        : Result.Status.Kind + ": " + (Result.Status.Reason ?? Result.Status.Issue?.Message);
    public string VerdictColor => Result.Status.Kind != "scanned" ? "#40516B" : Result.Score switch
    { 0 => "#252932", < 50 => "#332A1D", _ => "#352126" };
    public string ScoreColor => Result.Status.Kind != "scanned" || Result.Score == 0 ? "#CBD0D8" : Result.Score < 50 ? "#F59E0B" : "#EF4444";
    public string VerdictIcon => Result.Status.Kind == "scanned" && Result.Score == 0
        ? "M1,8 L6,13 15,3" : "M8,1 L15,14 1,14 Z M8,5 L8,9 M8,11 L8,12";
    private string? evidence;
    private string? evidenceLanguage;
    public string Evidence
    {
        get
        {
            if (evidence is null || evidenceLanguage != UiText.Current.Language)
            {
                // A virtualized row preview is one compact, ellipsized line.
                // The inspector owns multi-line detail and the complete export.
                evidence = EvidenceText.Preview(Result.Findings, UiText.Current["ResultEvidenceLimited"], UiText.Current.Language)
                    .ReplaceLineEndings(" · ");
                var summary = ThreatText.Summary(Result, UiText.Current.Language);
                if (summary.Length > 0) evidence = summary + " · " + evidence;
                evidenceLanguage = UiText.Current.Language;
            }
            return evidence;
        }
    }
    public bool HasDisposition => stateKey != "ReportOnlyState";
    private string stateKey = "ReportOnlyState";
    internal string StateKey { get => stateKey; set { stateKey = value; Changed(nameof(State)); Changed(nameof(HasDisposition)); Changed(nameof(CanQuarantine)); Changed(nameof(CanApplyAction)); } }
    public string State
    {
        get => UiText.Current[stateKey];
        set
        {
            stateKey = value == UiText.Current["IgnoreState"] ? "IgnoreState"
                : value == UiText.Current["QuarantinedState"] ? "QuarantinedState" : "ReportOnlyState";
            Changed();
            Changed(nameof(HasDisposition));
            Changed(nameof(CanQuarantine)); Changed(nameof(CanApplyAction));
        }
    }
    public bool CanApplyAction => Result.Status.Kind == "scanned" && (pendingAction == 1 ? stateKey != "QuarantinedState" : CanQuarantine);
    public bool CanQuarantine => stateKey != "QuarantinedState" && Result.Score > 0 && Result.Status.Kind == "scanned" && ActionPolicy.ValidDigest(Result.Hashes?.Sha256);
    public void RefreshLanguage() { Changed(nameof(State)); Changed(nameof(Verdict)); Changed(nameof(ScoreLabel)); Changed(nameof(StatusDescription)); Changed(nameof(Evidence)); Changed(nameof(SignerLabel)); Changed(nameof(SignerDescription)); Changed(nameof(AutorunLabel)); }
    public event PropertyChangedEventHandler? PropertyChanged;
    private void Changed([CallerMemberName] string? property = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(property));
}
