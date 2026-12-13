using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;

namespace VigorGui;

public partial class MainWindow
{
    private CancellationTokenSource? diagnosticsCancellation;
    private DiagnosticSnapshot? diagnostics;
    private string diagnosticsState = "DiagnosticsReady";
    internal Func<CancellationToken, Task<DiagnosticSnapshot>> DiagnosticsReader { get; set; } = SystemDiagnostics.ReadAsync;
    internal bool IsAuditing => diagnosticsCancellation is not null;

    private void ShowDiagnostics(object sender, RoutedEventArgs e) => MainTabs.SelectedIndex = 4;

    private async void AuditSystem(object sender, RoutedEventArgs e)
    {
        if (Busy || integrityFailed || closed) return;
        using var cancellation = new CancellationTokenSource();
        diagnosticsCancellation = cancellation;
        diagnosticsState = "DiagnosticsRunning";
        UpdateScanActions();
        RefreshDiagnostics();
        try
        {
            var snapshot = await DiagnosticsReader(cancellation.Token);
            // A reader may finish successfully just as cancellation arrives.
            // Keep the previous snapshot and leave the running state in both cases.
            cancellation.Token.ThrowIfCancellationRequested();
            if (closed) return;
            diagnostics = snapshot;
            diagnosticsState = "DiagnosticsComplete";
        }
        catch (OperationCanceledException) { diagnosticsState = "DiagnosticsCancelled"; }
        catch (Exception error) when (IsOperational(error) || error is System.ComponentModel.Win32Exception)
        {
            diagnosticsState = "DiagnosticsFailed";
        }
        finally
        {
            diagnosticsCancellation = null;
            if (!closed)
            {
                UpdateScanActions();
                RefreshDiagnostics();
                if (closeWhenIdle) Close();
            }
        }
    }

    private void CancelAudit(object sender, RoutedEventArgs e) => diagnosticsCancellation?.Cancel();

    private void RefreshDiagnostics()
    {
        if (DiagnosticsStatus is null) return;
        var ui = UiText.Current;
        DiagnosticsStatus.Text = diagnosticsState == "DiagnosticsComplete" && diagnostics is { } snapshot
            ? ui.Format("DiagnosticsCompletedAt", snapshot.CompletedAt.ToLocalTime().ToString("G", ui.Culture))
            : ui[diagnosticsState];
        AuditSystemButton.IsEnabled = !Busy && !integrityFailed;
        CancelAuditButton.IsEnabled = IsAuditing;
        DiagnosticsProgress.IsIndeterminate = IsAuditing;
        DiagnosticsProgress.Visibility = IsAuditing ? Visibility.Visible : Visibility.Collapsed;
        var cards = new[] { HostsStatus, TaskManagerStatus, RegistryEditorStatus, CommandPromptStatus, PowerShellStatus };
        var details = new[] { HostsDetails, TaskManagerDetails, RegistryEditorDetails, CommandPromptDetails, PowerShellDetails };
        var evidence = new[] { HostsEvidence, TaskManagerEvidence, RegistryEditorEvidence, CommandPromptEvidence, PowerShellEvidence };
        for (var index = 0; index < cards.Length; index++)
        {
            var result = diagnostics?.Results[index];
            cards[index].Text = ui[result?.StateKey ?? "DiagnosticsNotChecked"];
            cards[index].Foreground = (Brush)FindResource(result?.NeedsReview == true ? "Warning" : "Muted");
            details[index].Text = ui[result?.DetailKey ?? "DiagnosticsNotCheckedDetail"];
            evidence[index].Text = result?.DisplayEvidence(ui) ?? "";
        }
        HostsDisclosure.Visibility = HostsEvidence.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        PowerShellEvidence.Visibility = PowerShellEvidence.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        if (HostsDisclosure.Visibility == Visibility.Collapsed) HostsDisclosure.IsExpanded = false;
        var restoreButtons = new[] { TaskManagerRestoreDefaultsButton, RegistryEditorRestoreDefaultsButton, CommandPromptRestoreDefaultsButton };
        var disclosures = new[] { TaskManagerRegistryExpander, RegistryEditorRegistryExpander, CommandPromptRegistryExpander };
        for (var index = 0; index < restoreButtons.Length; index++)
        {
            var result = diagnostics?.Results[index + 1];
            restoreButtons[index].Visibility = diagnosticsState == "DiagnosticsComplete" && result?.StateKey == "PolicyRestricted"
                ? Visibility.Visible : Visibility.Collapsed;
            details[index + 1].Visibility = result?.StateKey == "PolicyNotRestricted" ? Visibility.Collapsed : Visibility.Visible;
            var hasEvidence = !IsAuditing && !string.IsNullOrWhiteSpace(evidence[index + 1].Text);
            disclosures[index].Visibility = hasEvidence ? Visibility.Visible : Visibility.Collapsed;
            if (!hasEvidence) disclosures[index].IsExpanded = false;
        }
    }
}

internal sealed record DiagnosticResult(string StateKey, string DetailKey, string Evidence, bool NeedsReview = false)
{
    internal IReadOnlyList<NetworkConnectionRow> Connections { get; init; } = [];
    internal IReadOnlyList<(string Source, string? Value)>? PolicyValues { get; init; }
    internal PowerShellSnapshot? PowerShell { get; init; }
    internal string DisplayEvidence(UiText ui) => PowerShell?.Format(ui) ?? (PolicyValues is null ? Evidence
        : SystemDiagnostics.FormatPolicy(PolicyValues, ui["RegistryAbsent"]));
}

internal sealed record PowerShellSnapshot(string Version, string LanguageMode, IReadOnlyList<(string Scope, string Policy)> Policies)
{
    internal string Format(UiText ui)
    {
        var text = new StringBuilder().Append("PowerShell ").AppendLine(Version);
        var separator = ui.Language == "ru" ? " — " : " = ";
        text.Append(ui["PowerShellLanguageMode"]).Append(separator).AppendLine(ui[LanguageMode]);
        foreach (var (scope, policy) in Policies)
            text.Append(ui[scope]).Append(separator).AppendLine(ui[policy]);
        return text.ToString();
    }
}
internal sealed record DiagnosticSnapshot(DateTimeOffset CompletedAt, IReadOnlyList<DiagnosticResult> Results)
{
    internal DiagnosticResult? Network { get; init; }
}

/// <summary>Bounded, read-only observations. Never edits a policy, launches a target or requests elevation.</summary>
internal static class SystemDiagnostics
{
    internal const int HostsLimit = 64 * 1024;
    internal const int OutputLimit = 16 * 1024;
    private const string SystemPolicies = @"Software\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string CommandPolicies = @"Software\Policies\Microsoft\Windows\System";

    internal static Task<DiagnosticSnapshot> ReadAsync(CancellationToken token) => Task.Run(async () =>
    {
        token.ThrowIfCancellationRequested();
        var hosts = ReadHosts(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts"));
        token.ThrowIfCancellationRequested();
        var taskManager = ReadPolicy(SystemPolicies, "DisableTaskMgr");
        var registryEditor = ReadPolicy(SystemPolicies, "DisableRegistryTools");
        var commandPrompt = ReadPolicy(CommandPolicies, "DisableCMD");
        token.ThrowIfCancellationRequested();
        var powerShell = await ReadPowerShellAsync(token);
        token.ThrowIfCancellationRequested();
        var network = ReadNetwork(token);
        return new DiagnosticSnapshot(DateTimeOffset.Now, [hosts, taskManager, registryEditor, commandPrompt, powerShell]) { Network = network };
    }, token);

    internal static DiagnosticResult ReadNetwork(CancellationToken token)
    {
        try
        {
            token.ThrowIfCancellationRequested();
            var processes = new Dictionary<uint, string>();
            // Prioritize established peers before applying the display budget.
            // Native tables already have a strict byte cap; no DNS is involved.
            var sockets = NetworkSnapshotReader.Read(false, token).Concat(NetworkSnapshotReader.Read(true, token))
                .OrderBy(socket => NetworkConnectionRow.HasActivePeer(socket) ? 0 : 1);
            return FormatConnections(sockets, processes, token);
        }
        catch (Exception error) when (error is System.ComponentModel.Win32Exception or System.Security.SecurityException
            or UnauthorizedAccessException or IOException)
        { return new("DiagnosticsUnavailable", "NetworkUnavailable", ""); }
    }

    internal static DiagnosticResult FormatConnections(IEnumerable<NetworkSocket> sockets, IDictionary<uint, string> processes, CancellationToken token)
    {
        var rows = new List<NetworkConnectionRow>();
        // Reuse the evidence budget for the table. Only entries accepted by the
        // bounded formatter become rows; the extra sampled entry signals limits.
        IEnumerable<string> Lines()
        {
            foreach (var socket in sockets)
            {
                token.ThrowIfCancellationRequested();
                var line = NetworkSnapshotReader.Format(socket, processes);
                rows.Add(new(socket, processes[socket.ProcessId]));
                yield return line;
            }
        }
        var result = FormatNetworkLines(Lines(), token, out var accepted);
        return result with { Connections = rows.Take(accepted).ToArray() };
    }

    internal static DiagnosticResult FormatNetwork(IEnumerable<string> tcp, IEnumerable<string> udp, CancellationToken token) =>
        FormatNetworkLines(tcp.Concat(udp), token, out _);

    private static DiagnosticResult FormatNetworkLines(IEnumerable<string> entries, CancellationToken token, out int count)
    {
        token.ThrowIfCancellationRequested();
        // The OS table is sampled once on the audit worker. Bound rendered text
        // and enumeration; never resolve peers or infer service ownership from
        // a shared host process. Native owner PIDs accompany available names.
        var output = new StringBuilder();
        count = 0;
        foreach (var entry in entries)
        {
            token.ThrowIfCancellationRequested();
            var line = Clip(entry, 256);
            if (count == 256 || output.Length + line.Length + Environment.NewLine.Length > OutputLimit)
                return new("DiagnosticsLimited", "NetworkLimited", output.ToString());
            output.AppendLine(line);
            count++;
        }
        return new("NetworkCaptured", count == 0 ? "NetworkEmpty" : "NetworkScope", output.ToString());
    }

    internal static DiagnosticResult ReadHosts(string path)
    {
        try
        {
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var bytes = new byte[HostsLimit + 1];
            var count = 0;
            while (count < bytes.Length)
            {
                var read = input.Read(bytes, count, bytes.Length - count);
                if (read == 0) break;
                count += read;
            }
            // Reject oversized snapshots rather than describing a prefix as a complete audit.
            if (count > HostsLimit) return new("DiagnosticsLimited", "HostsLimitedDetail", path, true);
            using var reader = new StreamReader(new MemoryStream(bytes, 0, count), Encoding.UTF8, true);
            var content = reader.ReadToEnd();
            var mapping = false;
            var malformed = false;
            foreach (var line in content.Split('\n'))
            {
                var fields = line.Split('#')[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length == 0) continue;
                if (fields.Length < 2 || !IPAddress.TryParse(fields[0], out var address)) { malformed = true; continue; }
                if (!IPAddress.IsLoopback(address) || fields.Skip(1).Any(name =>
                    !name.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                    && !name.Equals("localhost.localdomain", StringComparison.OrdinalIgnoreCase))) mapping = true;
            }
            return new(malformed ? "DiagnosticsReview" : mapping ? "HostsMappings" : "HostsDefault",
                malformed ? "HostsMalformedDetail" : mapping ? "HostsMappingsDetail" : "HostsDefaultDetail",
                path + Environment.NewLine + Clip(content), malformed || mapping);
        }
        catch (FileNotFoundException) { return new("HostsMissing", "HostsMissingDetail", path); }
        catch (Exception error) when (IsReadError(error)) { return Unavailable(path); }
    }

    internal static DiagnosticResult InterpretPolicy(IEnumerable<(string Source, object? Value)> values)
    {
        var entries = new List<(string Source, string? Value)>();
        var restricted = false;
        var unknown = false;
        foreach (var (source, value) in values)
        {
            entries.Add((source, value is null ? null : Clip(Convert.ToString(value, CultureInfo.InvariantCulture) ?? "", 128)));
            // Windows policy values are REG_DWORD. A string "0" is an unexpected type, not proof of an unrestricted tool.
            if (value is null) continue;
            if (value is int number) restricted |= number != 0;
            else unknown = true;
        }
        return new(unknown ? "DiagnosticsReview" : restricted ? "PolicyRestricted" : "PolicyNotRestricted",
            unknown ? "PolicyUnknownDetail" : restricted ? "PolicyRestrictedDetail" : "PolicyNotRestrictedDetail",
            FormatPolicy(entries, "(absent)"), restricted || unknown) { PolicyValues = entries };
    }

    internal static string FormatPolicy(IReadOnlyList<(string Source, string? Value)> entries, string absent)
    {
        var evidence = new StringBuilder();
        foreach (var (source, value) in entries)
            evidence.Append(source).Append(" = ").Append(value ?? absent).AppendLine();
        return Clip(evidence.ToString());
    }

    private static DiagnosticResult ReadPolicy(string path, string name)
    {
        try
        {
            var values = new List<(string, object?)>();
            foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
            foreach (var view in Environment.Is64BitOperatingSystem ? new[] { RegistryView.Registry64, RegistryView.Registry32 } : new[] { RegistryView.Registry32 })
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var key = root.OpenSubKey(path, writable: false);
                values.Add(($"{hive} ({view})\\{path}\\{name}", key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)));
            }
            return InterpretPolicy(values);
        }
        catch (Exception error) when (IsReadError(error)) { return Unavailable(path + "\\" + name); }
    }

    private static async Task<DiagnosticResult> ReadPowerShellAsync(CancellationToken token)
    {
        var executable = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(6));
        using var process = new Process { StartInfo = new(executable) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8 } };
        foreach (var argument in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); [pscustomobject]@{Version=$PSVersionTable.PSVersion.ToString(); LanguageMode=$ExecutionContext.SessionState.LanguageMode.ToString(); Policies=@(Get-ExecutionPolicy -List | ForEach-Object { [pscustomobject]@{Scope=$_.Scope.ToString(); ExecutionPolicy=$_.ExecutionPolicy.ToString()} })} | ConvertTo-Json -Depth 4 -Compress" })
            process.StartInfo.ArgumentList.Add(argument);
        try
        {
            if (!process.Start()) return Unavailable(executable);
            var output = ReadBoundedAsync(process.StandardOutput, deadline.Token);
            var errors = ReadBoundedAsync(process.StandardError, deadline.Token);
            // Both pipes are drained concurrently; a full stderr pipe cannot block the process.
            var streams = await Task.WhenAll(output, errors);
            await process.WaitForExitAsync(deadline.Token);
            if (process.ExitCode != 0 || !string.IsNullOrWhiteSpace(streams[1])) return Unavailable(Clip(streams[1]));
            return ParsePowerShell(streams[0]);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        { return new("DiagnosticsUnavailable", "PowerShellTimeoutDetail", executable, true); }
        catch (Exception error) when (IsReadError(error) || error is System.ComponentModel.Win32Exception or JsonException or InvalidOperationException)
        { return Unavailable(executable); }
        finally
        {
            // Cancellation and malformed/oversized output must never leave a probe behind.
            try { if (process.Id > 0 && !process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); } }
            catch (Exception error) when (error is InvalidOperationException or System.ComponentModel.Win32Exception) { }
        }
    }

    internal static DiagnosticResult ParsePowerShell(string json)
    {
        if (json.Length > OutputLimit) return Unavailable("");
        try { return ParsePowerShellSnapshot(json); }
        catch (JsonException) { return Unavailable(""); }
    }

    private static DiagnosticResult ParsePowerShellSnapshot(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("Version", out var version) || version.ValueKind != JsonValueKind.String
            || !Version.TryParse(version.GetString(), out _)
            || !root.TryGetProperty("LanguageMode", out var mode) || mode.ValueKind != JsonValueKind.String
            || mode.GetString() is not ("FullLanguage" or "RestrictedLanguage" or "ConstrainedLanguage" or "NoLanguage")
            || !root.TryGetProperty("Policies", out var policies) || policies.ValueKind != JsonValueKind.Array
            || policies.GetArrayLength() is < 1 or > 8)
            return Unavailable("");
        var values = new List<(string Scope, string Policy)>();
        var scopes = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in policies.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object
                || !item.TryGetProperty("Scope", out var scope) || scope.ValueKind != JsonValueKind.String
                || scope.GetString() is not ("MachinePolicy" or "UserPolicy" or "Process" or "CurrentUser" or "LocalMachine")
                || !scopes.Add(scope.GetString()!)
                || !item.TryGetProperty("ExecutionPolicy", out var policy) || policy.ValueKind != JsonValueKind.String
                || policy.GetString() is not ("Undefined" or "Restricted" or "AllSigned" or "RemoteSigned" or "Unrestricted" or "Bypass" or "Default"))
                return Unavailable("");
            values.Add((scope.GetString()!, policy.GetString()!));
        }
        var snapshot = new PowerShellSnapshot(version.GetString()!, mode.GetString()!, values);
        return new("PowerShellAvailable", "PowerShellAvailableDetail", snapshot.Format(new() { Language = "en" }))
            { PowerShell = snapshot };
    }

    internal static async Task<string> ReadBoundedAsync(TextReader reader, CancellationToken token)
    {
        var result = new StringBuilder();
        var buffer = new char[512];
        while (true)
        {
            var count = await reader.ReadAsync(buffer.AsMemory(), token);
            if (count == 0) return result.ToString();
            if (result.Length + count > OutputLimit) throw new InvalidDataException("Diagnostic output limit reached.");
            result.Append(buffer, 0, count);
        }
    }

    private static string Clip(string text, int limit = OutputLimit) => text.Length <= limit ? text
        : text[..(char.IsHighSurrogate(text[limit - 1]) ? limit - 1 : limit)] + "…";
    private static DiagnosticResult Unavailable(string evidence) => new("DiagnosticsUnavailable", "DiagnosticsUnavailableDetail", evidence, true);
    private static bool IsReadError(Exception error) => error is IOException or UnauthorizedAccessException or System.Security.SecurityException;
}
