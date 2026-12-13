# Focused iteration-18 checks. Keep the generated runner, inert inputs and
# settings under target; no test dependencies or automation modes enter the app.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$workspace = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location -LiteralPath $workspace
if (-not (Test-Path -LiteralPath (Join-Path $workspace 'target/debug/vigor_scanner.exe') -PathType Leaf)) {
    throw 'Build the debug engine first: cargo build -j 1'
}
$env:DOTNET_CLI_HOME = Join-Path $workspace 'target/dotnet-home'
$env:NUGET_PACKAGES = Join-Path $workspace 'target/nuget'
$env:NUGET_HTTP_CACHE_PATH = Join-Path $workspace 'target/nuget-http'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_PROCESSOR_COUNT = '2'
$env:MSBUILDDISABLENODEREUSE = '1'
$env:DOTNET_CLI_USE_MSBUILD_SERVER = '0'
$env:TEMP = Join-Path $workspace 'target/tmp'
$env:TMP = $env:TEMP
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
$checks = Join-Path $workspace 'target/iteration18-gui-checks'
New-Item -ItemType Directory -Force -Path $checks | Out-Null
$project = [Security.SecurityElement]::Escape((Join-Path $PSScriptRoot 'VigorGui.csproj'))
@"
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType><TargetFramework>net8.0-windows</TargetFramework>
    <UseWPF>true</UseWPF><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors><UseSharedCompilation>false</UseSharedCompilation>
  </PropertyGroup>
  <ItemGroup><ProjectReference Include="$project" /></ItemGroup>
</Project>
"@ | Set-Content -LiteralPath (Join-Path $checks 'SprintChecks.csproj') -Encoding UTF8
@'
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using VigorGui;
using VigorGui.Core;

internal static class Program
{
    private static readonly BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic;
    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }
    private static T Control<T>(FrameworkElement owner, string name) where T : class => (T)owner.FindName(name);
    private static object? Field(object owner, string name) => owner.GetType().GetField(name, Private)!.GetValue(owner);
    private static bool Filtering(VaultInspector drawer) => (bool)typeof(VaultInspector).GetProperty("IsFiltering", Private)!.GetValue(drawer)!;
    private static void PumpUntil(Func<bool> ready)
    {
        var clock = Stopwatch.StartNew();
        var frame = new DispatcherFrame();
        var timeout = false;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(10) };
        timer.Tick += (_, _) =>
        {
            timeout = clock.Elapsed > TimeSpan.FromSeconds(30);
            if (ready() || timeout) frame.Continue = false;
        };
        timer.Start();
        try { Dispatcher.PushFrame(frame); }
        finally { timer.Stop(); }
        Check(!timeout, "Window operation timed out.");
    }
    [STAThread]
    public static int Main(string[] args)
    {
        SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext());
        var app = new App { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        MainWindow? window = null;
        try
        {
            app.InitializeComponent();
            var fixture = Path.Combine(args[0], "target", "test-fixtures", "iteration18-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(fixture);
            var application = Path.Combine(fixture, "application");
            new SettingsStore(Path.Combine(application, ".vigor")).Save(new() { EulaAccepted = true });
            var first = Path.Combine(fixture, "first.txt");
            File.WriteAllText(first, "ordinary inert fixture");
            var large = Path.Combine(fixture, "large.txt");
            using (var output = File.Create(large))
            {
                var chunk = Enumerable.Repeat((byte)' ', 65536).ToArray();
                for (var i = 0; i < 1024; i++) output.Write(chunk);
            }
            var client = new EngineClient(Path.Combine(args[0], "target", "debug", "vigor_scanner.exe"), application);
            window = new MainWindow(client, "enabled")
                { ShowInTaskbar = false, ShowActivated = false, Left = -30000, Top = -30000 };
            var scan = Control<Button>(window, "ScanButton");
            Check(!scan.IsEnabled, "Startup integrity/settings preparation must still be in progress.");
            Control<Button>(window, "NavVaultButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            window.Show();
            var vaultGrid = Control<DataGrid>(window, "VaultGrid");
            PumpUntil(() => scan.IsEnabled && vaultGrid.ItemsSource is not null);
            var inventory = vaultGrid.ItemsSource;
            Check(vaultGrid.Items.Count == 0, "A vault request made during startup must complete when idle.");
            Control<Button>(window, "NavHelpButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Control<Button>(window, "NavVaultButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Check(ReferenceEquals(inventory, vaultGrid.ItemsSource) && scan.IsEnabled,
                "Revisiting an unchanged vault with a closed inspector must retain its inventory without another engine startup.");
            Control<Button>(window, "NavScanButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Console.WriteLine("PASS: deferred startup vault request and unchanged inventory reuse.");
            Control<TextBox>(window, "TargetsBox").Text = first + Environment.NewLine + large;
            scan.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Check(Control<TextBlock>(window, "ScanStatus").Text == UiText.Current["ScanPreparing"], "Scan must start in preparation.");
            PumpUntil(() => Field(window, "latestProgress") is ScanProgress);
            var firstSnapshot = (ScanProgress)Field(window, "latestProgress")!;
            if (firstSnapshot.Scanned == 0 && firstSnapshot.Skipped == 0 && firstSnapshot.Errors == 0 && firstSnapshot.BytesScanned == 0)
                Check(Control<TextBlock>(window, "ScanStatus").Text == UiText.Current["ScanPreparing"], "An empty startup heartbeat must not claim file scanning has begun.");
            PumpUntil(() => Field(window, "latestProgress") is ScanProgress { Scanned: > 0 } or ScanProgress { BytesScanned: > 0 });
            Check(Control<TextBlock>(window, "ScanStatus").Text == UiText.Current["ScanProgress"], "File work must leave the preparation state before the large file completes.");
            PumpUntil(() => Field(window, "latestProgress") is ScanProgress { Scanned: 1, BytesScanned: >= 262144 });
            Check(!scan.IsEnabled, "Byte telemetry must arrive while the large file is still being read.");
            PumpUntil(() => Control<TextBlock>(window, "ScanElapsedText").Text != "00:00:00.0");
            Check(!scan.IsEnabled, "Large inert file must still be scanning during the live-language check.");
            var language = Control<ComboBox>(window, "LanguageBox");
            Control<Button>(window, "NavSettingsButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            language.SelectedIndex = 1;
            Check(Control<TextBlock>(window, "ScanStatus").Text == UiText.Current["ScanProgress"], "Active status must translate live.");
            Check(Control<TextBlock>(window, "TelemetryText").Text.StartsWith("Files: ", StringComparison.Ordinal), "Telemetry must translate before the next engine update.");
            Control<Button>(window, "NavScanButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Control<Button>(window, "CancelButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => scan.IsEnabled);
            var report = (ScanReport)Field(window, "report")!;
            Check(report.Cancelled && report.Summary.Scanned >= 1, "Cancellation must preserve completed targets.");
            var elapsed = Control<TextBlock>(window, "ScanElapsedText").Text;
            Check(report.ElapsedMs >= 1000 && elapsed != "00:00:00.0", "Final elapsed time must retain startup and scan wall time.");
            Check(Control<TextBlock>(window, "ScanStatus").Text == UiText.Current["ScanCancelled"], "Late progress must not overwrite cancellation.");
            language.SelectedIndex = 0;
            Check(Control<TextBlock>(window, "ScanStatus").Text == UiText.Current["ScanCancelled"], "Partial status must survive a language change.");
            Check(Control<TextBlock>(window, "ScanElapsedText").Text == elapsed, "Language changes must retain the completed clock.");
            Check(report.Summary.BytesScanned >= 262144, "Cancelled scan must retain all published primary-read bytes.");
            Console.WriteLine("PASS: real scan preparation, in-flight bytes, elapsed time, live translation and cancellation.");

            Control<Button>(window, "NavVaultButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var drawer = Control<VaultInspector>(window, "InspectorDrawer");
            PumpUntil(() => drawer.IsLoaded);
            // An inert double-extension fixture exercises a real contained item.
            // Closing details must not make an unchanged selected row inert on
            // return merely because SelectionChanged no longer fires.
            var vaultSource = Path.Combine(fixture, "ordinary.pdf.exe");
            File.WriteAllText(vaultSource, "ordinary inert document");
            var reviewed = Task.Run(() => client.ScanAsync(new(ScanMode.Custom, [vaultSource], new()),
                null, CancellationToken.None)).GetAwaiter().GetResult();
            var reviewedFile = reviewed.Files.Single();
            Check(reviewedFile.Score > 0, "Synthetic filename evidence must allow the explicit vault test action.");
            Task.Run(() => client.QuarantineAsync(reviewedFile, true)).GetAwaiter().GetResult();
            Control<Button>(window, "RefreshVaultButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => scan.IsEnabled && vaultGrid.Items.Count == 1);
            var vaultItem = (VaultEntry)vaultGrid.Items[0];
            vaultGrid.SelectedItem = vaultItem;
            PumpUntil(() => !drawer.IsLoading && Control<TextBlock>(drawer, "InspectionState").Text == UiText.Current["InspectionVerified"]);
            var containedBytes = File.ReadAllBytes(Path.Combine(client.VaultDirectory, vaultItem.File));
            var selectedInventory = vaultGrid.ItemsSource;
            Control<Button>(drawer, "CloseInspectorButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Control<Button>(window, "NavHelpButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Control<Button>(window, "NavVaultButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => drawer.Visibility == Visibility.Visible && !drawer.IsLoading);
            Check(ReferenceEquals(selectedInventory, vaultGrid.ItemsSource) && ReferenceEquals(vaultItem, vaultGrid.SelectedItem)
                && Control<TextBlock>(drawer, "InspectionState").Text == UiText.Current["InspectionVerified"],
                "Returning to a retained vault selection must reopen verified details without reloading the inventory.");
            Check(!File.Exists(vaultSource) && containedBytes.SequenceEqual(File.ReadAllBytes(Path.Combine(client.VaultDirectory, vaultItem.File))),
                "Reopening details must leave the original contained and vault bytes unchanged.");
            Console.WriteLine("PASS: real selected vault item reopened after close/navigation; inventory, selection and containment retained.");
            var file = new FileResult { Findings = Enumerable.Range(0, 32000).Select(i => new Finding
                { Engine = "signature-rules", RuleId = "yara.inert_" + i, Explanation = "ordinary evidence" }).ToList() };
            drawer.Show(new() { Entry = new(), PayloadVerified = true, Report = new() { Files = [file] } });
            var query = Control<TextBox>(drawer, "InspectorSearchBox");
            query.Text = "INERT_31999";
            var searchProgress = Control<ProgressBar>(drawer, "EvidenceSearchProgress");
            Check(searchProgress.IsIndeterminate && searchProgress.Visibility == Visibility.Visible,
                "A pending evidence search must show activity.");
            var pending = Field(drawer, "searchCancellation");
            for (var i = 0; i < 100; i++)
            {
                query.Text = i % 2 == 0 ? " inert_31999 " : "INERT_31999";
                drawer.RefreshLanguage();
                Check(ReferenceEquals(pending, Field(drawer, "searchCancellation")), "Equivalent pending queries must share one search.");
            }
            PumpUntil(() => !Filtering(drawer));
            var evidence = Control<TextBox>(drawer, "YaraEvidenceText");
            var rendered = evidence.Text;
            Check(rendered.Contains("yara.inert_31999", StringComparison.Ordinal), "Latest search result must render.");
            Check(!searchProgress.IsIndeterminate && searchProgress.Visibility == Visibility.Collapsed,
                "Completed evidence searches must stop their activity indicator.");
            evidence.Select(5, 10);
            query.Text = "  inert_31999  ";
            Check(!Filtering(drawer) && ReferenceEquals(rendered, evidence.Text), "Equivalent completed queries must reuse the bounded rendering.");
            Check(evidence.SelectionStart == 5 && evidence.SelectionLength == 10,
                "Cached evidence must retain the selected text for copying.");
            Control<Button>(drawer, "NavigateYaraButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Check(evidence.IsKeyboardFocused || ReferenceEquals(FocusManager.GetFocusedElement(window), evidence),
                "Section navigation must focus selectable evidence.");
            foreach (var name in new[] { "InspectionMetadata", "YaraEvidenceText", "ParserEvidenceText", "IocEvidenceText", "HexPreviewText" })
                Check(!Control<TextBox>(drawer, name).IsUndoEnabled && !Control<TextBox>(drawer, name).CanUndo, "Read-only evidence must not retain undo history.");
            query.Text = "missing";
            Control<Button>(window, "NavSettingsButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => !drawer.IsLoaded);
            language.SelectedIndex = 1;
            drawer.RefreshLanguage();
            Check(!Filtering(drawer) && Field(drawer, "searchCancellation") is null
                && !searchProgress.IsIndeterminate, "Hidden inspector must defer new language/search workers.");
            Control<Button>(window, "NavVaultButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            PumpUntil(() => drawer.IsLoaded);
            PumpUntil(() => !Filtering(drawer));
            Check(evidence.Text == UiText.Current["NoEvidenceMatches"], "A superseded language/query must not publish stale evidence.");
            query.Text = "INERT_31999";
            drawer.Loading(new() { OriginalPath = "next inert item" });
            PumpUntil(() => !Filtering(drawer));
            Check(evidence.Text.Length == 0 && query.Text.Length == 0, "Changing vault items must clear the old query and evidence.");
            drawer.Reset();
            Check(!searchProgress.IsIndeterminate && searchProgress.Visibility == Visibility.Collapsed,
                "Closing/changing an item must stop obsolete search activity.");
            Console.WriteLine("PASS: inspector activity, keyboard focus, retained selection, hidden-worker deferral, cached queries and language/item invalidation.");
            window.Close();
            window = null;
            Console.WriteLine("PASS: WPF window closed cleanly.");
            return 0;
        }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
        finally
        {
            if (window is not null)
            {
                // Failures must also close a running scan without leaving a
                // confirmation modal or an engine process behind the runner.
                if (Field(window, "scanCancellation") is CancellationTokenSource cancellation)
                {
                    cancellation.Cancel();
                    PumpUntil(() => Field(window, "scanCancellation") is null);
                }
                window.Close();
            }
            app.Shutdown();
        }
    }
}
'@ | Set-Content -LiteralPath (Join-Path $checks 'Program.cs') -Encoding UTF8
& dotnet build (Join-Path $checks 'SprintChecks.csproj') -c Release -m:1 --disable-build-servers --nologo
if ($LASTEXITCODE -ne 0) { throw 'Sprint window-check build failed.' }
& dotnet run --project (Join-Path $checks 'SprintChecks.csproj') -c Release --no-build --no-restore -- $workspace
if ($LASTEXITCODE -ne 0) { throw 'Sprint window checks failed.' }
