using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using VigorGui.Core;

namespace VigorGui;

public partial class MainWindow
{
    private bool systemEditorOpen;
    private bool systemEditorPreparing;
    internal string HostsPath { get; set; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
    internal IToolPolicies ToolPolicies { get; set; } = new WindowsToolPolicies();
    private string SystemBackupDirectory => Path.Combine(engine.ApplicationDirectory, ".vigor", "system-backups");

    private async void RestoreSystemDefaults(object sender, RoutedEventArgs e)
    {
        if (Busy || integrityFailed || systemEditorOpen || sender is not Button { Tag: string target }) return;
        var policyIndex = target switch { "task-manager" => 1, "registry-editor" => 2, "command-prompt" => 3, _ => -1 };
        if (target != "hosts" && (diagnosticsState != "DiagnosticsComplete" || policyIndex < 0
            || diagnostics?.Results[policyIndex].StateKey != "PolicyRestricted")) return;
        if (!IsAdministrator()) { Notify(UiText.Current["SystemAdminRequired"]); return; }
        if (await ApplySystemChange(target, null)) AuditSystem(sender, e);
    }

    private async void EditSystemSetting(object sender, RoutedEventArgs e)
    {
        if (Busy || integrityFailed || systemEditorOpen || sender is not Button { Tag: "hosts" }) return;
        if (!IsAdministrator()) { Notify(UiText.Current["SystemAdminRequired"]); return; }
        systemEditorOpen = true;
        systemEditorPreparing = true;
        UpdateScanActions();
        try
        {
            var original = await Task.Run(() => SystemSettingsChanges.ReadHosts(HostsPath));
            systemEditorPreparing = false;
            if (!closed) UpdateScanActions();
            if (Busy || closed) return;
            var editor = new Window { Name = "SystemSettingEditor", Owner = this, Title = UiText.Current["EditSetting"], Width = 720, Height = 500,
                MinWidth = 520, MinHeight = 300, WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Style = (Style)FindResource(typeof(Window)) };
            var panel = new DockPanel { Margin = new Thickness(22) };
            var save = new Button { Name = "SaveSystemSettingButton", Content = UiText.Current["SaveSystemSetting"], HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Thickness(0, 14, 0, 0), IsDefault = true };
            DockPanel.SetDock(save, Dock.Bottom); panel.Children.Add(save);
            var saving = false;
            var text = new TextBox { Name = "SystemValueBox", Text = Encoding.UTF8.GetString(original).TrimStart('\uFEFF'), AcceptsReturn = true, AcceptsTab = true,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto, FontFamily = new("Consolas"), MaxLength = SystemDiagnostics.HostsLimit,
                VerticalContentAlignment = VerticalAlignment.Top };
            System.Windows.Automation.AutomationProperties.SetName(text, UiText.Current["HostsTitle"]);
            panel.Children.Add(text);
            // Retain the reviewed snapshot and editor until the confirmed write
            // finishes. Selection/input changes cannot start a second save.
            editor.Closing += (_, args) => args.Cancel = saving;
            save.Click += async (_, _) =>
            {
                if (saving) return;
                saving = true;
                save.IsEnabled = false;
                text.IsReadOnly = true;
                var applied = false;
                try
                {
                    applied = await ApplySystemChange("hosts", text.Text, original, editor);
                }
                finally
                {
                    saving = false;
                    text.IsReadOnly = false;
                    save.IsEnabled = true;
                }
                if (applied)
                {
                    editor.Close();
                    AuditSystem(sender, e);
                }
            };
            editor.Content = new Grid { Background = editor.Background, Children = { panel } };
            editor.ShowDialog();
        }
        catch (Exception error) when (IsOperational(error)) { Notify(UiText.Current["HostsReadFailed"]); }
        finally
        {
            systemEditorPreparing = false;
            systemEditorOpen = false;
            if (!closed) UpdateScanActions();
        }
    }

    private async Task<bool> ApplySystemChange(string target, string? hostsText, byte[]? reviewedHosts = null, Window? owner = null)
    {
        if (Busy || integrityFailed || !IsAdministrator() || closed) return false;
        actionInProgress = true;
        UpdateScanActions();
        try
        {
            // Capture before confirmation; stale content must never be overwritten.
            var hosts = target == "hosts" ? reviewedHosts ?? await Task.Run(() => SystemSettingsChanges.ReadHosts(HostsPath)) : null;
            var policies = target == "hosts" ? null : await Task.Run(() => ToolPolicies.Read(target));
            var description = target == "hosts" ? HostsPath : string.Join(Environment.NewLine, policies!.Select(item => item.Location));
            if (closed || !dialogs.Confirm(owner ?? this, UiText.Current.Format(target == "hosts" ? "HostsChangeConfirm" : "PolicyChangeConfirm", description),
                UiText.Current[target == "hosts" ? "RestoreDefaults" : "RestoreToolAccess"])) return false;
            var backup = await Task.Run(() => hosts is not null
                ? SystemSettingsChanges.WriteHosts(HostsPath, hosts, hostsText ?? SystemSettingsChanges.DefaultHosts, SystemBackupDirectory)
                : SystemSettingsChanges.WritePolicies(ToolPolicies, target, policies!, 0, SystemBackupDirectory));
            Notify(UiText.Current.Format("SystemChangeSaved", backup));
            return true;
        }
        catch (Exception error) when (IsOperational(error))
        {
            var ui = UiText.Current;
            Notify(error.Message == ui["SystemSnapshotChanged"] || error.Message == ui["PolicyUnknownDetail"]
                ? error.Message : ui["SystemChangeFailed"]);
            return false;
        }
        finally { actionInProgress = false; UpdateScanActions(); }
    }
}

internal sealed record ToolPolicyValue(string Location, int? Value);
internal interface IToolPolicies
{
    IReadOnlyList<ToolPolicyValue> Read(string tool);
    void Write(string tool, ToolPolicyValue value);
}

/// <summary>Only the three tool-blocking DWORDs; no broad registry reset.</summary>
internal sealed class WindowsToolPolicies : IToolPolicies
{
    private static (string Key, string Name) Identify(string tool) => tool switch
    {
        "task-manager" => (@"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr"),
        "registry-editor" => (@"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools"),
        "command-prompt" => (@"Software\Policies\Microsoft\Windows\System", "DisableCMD"),
        _ => throw new ArgumentException("Unknown system tool.")
    };

    public IReadOnlyList<ToolPolicyValue> Read(string tool)
    {
        var (path, name) = Identify(tool);
        var result = new List<ToolPolicyValue>();
        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
        foreach (var view in Environment.Is64BitOperatingSystem ? new[] { RegistryView.Registry64, RegistryView.Registry32 } : new[] { RegistryView.Registry32 })
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            using var key = root.OpenSubKey(path, false);
            var value = key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (value is not null && (value is not int || key!.GetValueKind(name) != RegistryValueKind.DWord))
                throw new InvalidDataException(UiText.Current["PolicyUnknownDetail"]);
            result.Add(new(hive + "/" + view, (int?)value));
        }
        return result;
    }

    public void Write(string tool, ToolPolicyValue value)
    {
        var (path, name) = Identify(tool);
        var parts = value.Location.Split('/');
        if (parts.Length != 2 || !Enum.TryParse<RegistryHive>(parts[0], out var hive)
            || hive is not (RegistryHive.CurrentUser or RegistryHive.LocalMachine)
            || !Enum.TryParse<RegistryView>(parts[1], out var view) || view is not (RegistryView.Registry32 or RegistryView.Registry64))
            throw new ArgumentException("Unknown policy location.");
        using var root = RegistryKey.OpenBaseKey(hive, view);
        if (value.Value is { } number)
        {
            using var key = root.CreateSubKey(path, true);
            key.SetValue(name, number, RegistryValueKind.DWord);
        }
        else
        {
            using var key = root.OpenSubKey(path, true);
            key?.DeleteValue(name, false);
        }
    }
}

internal static class SystemSettingsChanges
{
    internal const string DefaultHosts = "# Windows hosts\r\n# Localhost resolution is handled by DNS.\r\n# 127.0.0.1 localhost\r\n# ::1 localhost\r\n";

    internal static byte[] ReadHosts(string path)
    {
        StorageGuard.RejectLinks(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Read(input);
    }

    private static byte[] Read(FileStream input)
    {
        if (input.Length > SystemDiagnostics.HostsLimit) throw new InvalidDataException(UiText.Current["HostsLimitedDetail"]);
        var bytes = new byte[(int)input.Length];
        input.ReadExactly(bytes);
        // Do not silently transcode an unexpected/binary file in the editor.
        var content = new UTF8Encoding(false, true).GetString(bytes);
        if (content.Contains('\0')) throw new InvalidDataException("Invalid hosts text.");
        return bytes;
    }

    internal static string WriteHosts(string path, byte[] expected, string content, string backupDirectory)
    {
        var replacement = new UTF8Encoding(false, true).GetBytes(content);
        if (replacement.Length > SystemDiagnostics.HostsLimit || content.Contains('\0')) throw new InvalidDataException("Invalid hosts text.");
        StorageGuard.RejectLinks(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var current = Read(file);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(current), SHA256.HashData(expected)))
            throw new IOException(UiText.Current["SystemSnapshotChanged"]);
        var backup = SaveBackup(backupDirectory, new { kind = "hosts", path, sha256 = Convert.ToHexString(SHA256.HashData(current)), data_base64 = Convert.ToBase64String(current) });
        try { Replace(replacement); }
        catch (IOException) { Replace(current); throw; }
        return backup;

        void Replace(byte[] bytes) { file.Position = 0; file.Write(bytes); file.SetLength(bytes.Length); file.Flush(true); }
    }

    internal static string WritePolicies(IToolPolicies store, string tool, IReadOnlyList<ToolPolicyValue> expected, int value, string backupDirectory)
    {
        if (value is not (0 or 1)) throw new ArgumentOutOfRangeException(nameof(value));
        if (!store.Read(tool).SequenceEqual(expected)) throw new IOException(UiText.Current["SystemSnapshotChanged"]);
        var backup = SaveBackup(backupDirectory, new { kind = "tool-policy", tool, values = expected });
        var changed = new List<ToolPolicyValue>();
        try
        {
            foreach (var prior in expected)
            {
                if (prior.Value is null && value == 0 || prior.Value == value) continue;
                var current = store.Read(tool).SingleOrDefault(item => item.Location == prior.Location);
                // Windows shares some policy keys between the 32/64-bit views.
                // A previous write can already have updated the other view.
                if (current?.Value == value) continue;
                if (current != prior) throw new IOException(UiText.Current["SystemSnapshotChanged"]);
                store.Write(tool, prior with { Value = value });
                changed.Add(prior);
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            foreach (var prior in changed.AsEnumerable().Reverse()) store.Write(tool, prior);
            throw;
        }
        return backup;
    }

    private static string SaveBackup<T>(string directory, T value)
    {
        StorageGuard.EnsureDirectory(directory);
        var path = Path.Combine(directory, "system-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N") + ".json");
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        JsonSerializer.Serialize(stream, value); stream.Flush(true);
        return path;
    }
}
