using System.IO;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Win32;
using VigorGui.Core;

namespace VigorGui;

/// <summary>Read-only startup context; no registry writes, COM activation,
/// shell resolution or execution. A missing match is explicitly scope limited.</summary>
internal sealed class AutorunInventory
{
    internal const string Scope = "Run/RunOnce (current user + machine, 32/64 bit), Active Setup, service images/DLLs, startup files, scheduled task executables";
    internal Dictionary<string, List<string>> Paths { get; } = new(StringComparer.OrdinalIgnoreCase);
    internal List<string> Issues { get; } = [];
    private void Issue(string message) { if (Issues.Count < 32) Issues.Add(message); }

    internal void AddCommand(string? command, string source)
    {
        if (string.IsNullOrWhiteSpace(command) || command.Length > 32_768) return;
        command = ExpandPath(command.Trim());
        if (command.Length is 0 or > 32_768) return;
        string path;
        if (command[0] == '"')
        {
            var end = command.IndexOf('"', 1);
            if (end < 0) return;
            if (end + 1 < command.Length && !char.IsWhiteSpace(command[end + 1])) return;
            path = command[1..end];
        }
        else
        {
            var end = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            // A directory may contain ".exe" too. Only terminate at an
            // executable suffix followed by the end of the command or space.
            while (end >= 0 && end + 4 < command.Length && !char.IsWhiteSpace(command[end + 4]))
                end = command.IndexOf(".exe", end + 4, StringComparison.OrdinalIgnoreCase);
            path = end >= 0 ? command[..(end + 4)] : command;
        }
        AddPath(path, source);
    }

    internal void AddFilePath(string? path, string source)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > 32_768) return;
        // These fields contain a standalone path, not a command plus arguments.
        // A directory ending in ".exe " must remain part of the file identity.
        path = path.Trim();
        if (path.Length >= 2 && path[0] == '"' && path[^1] == '"') path = path[1..^1];
        AddPath(ExpandPath(path), source);
    }

    private static string ExpandPath(string path)
    {
        path = Environment.ExpandEnvironmentVariables(path);
        if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            path = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + path[11..];
        return path.StartsWith(@"\??\", StringComparison.Ordinal) ? path[4..] : path;
    }

    private void AddPath(string path, string source)
    {
        try
        {
            if (path.Length is 0 or > 32_768 || path.Contains('"') || !Path.IsPathFullyQualified(path)
                || path.StartsWith(@"\\", StringComparison.Ordinal) || path.AsSpan(2).Contains(':')) return;
            path = PathIdentity.Normalize(path);
            if (!Paths.TryGetValue(path, out var sources)) Paths[path] = sources = [];
            if (sources.Count < 32 && !sources.Contains(source, StringComparer.Ordinal)) sources.Add(source);
        }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or IOException) { }
    }

    internal AutorunEvidence ForPath(string path)
    {
        Paths.TryGetValue(PathIdentity.Normalize(path), out var sources);
        return new() { Status = sources is not null ? "observed" : Issues.Count == 0 ? "not_observed" : "incomplete", Scope = Scope,
            Sources = sources?.ToList() ?? [], Issues = Issues.Take(32).ToList() };
    }

    internal void AddTask(XDocument task, string source)
    {
        if (task.Root is not { Name.LocalName: "Task" } root) { Issue("Invalid scheduled task document."); return; }
        var settings = root.Elements().Where(node => node.Name.LocalName == "Settings").ToArray();
        if (settings.Length > 1) { Issue("Ambiguous scheduled task settings."); return; }
        var enabled = settings.SingleOrDefault()?.Elements().Where(node => node.Name.LocalName == "Enabled").ToArray() ?? [];
        if (enabled.Length > 1) { Issue("Ambiguous scheduled task enabled setting."); return; }
        if (enabled.Length == 1)
        {
            try { if (!XmlConvert.ToBoolean(enabled[0].Value.Trim())) return; }
            catch (FormatException) { Issue("Invalid scheduled task enabled setting."); return; }
        }
        // Trigger-level Enabled=false disables that trigger, not the task.
        foreach (var command in root.Elements().Where(node => node.Name.LocalName == "Actions")
            .Elements().Where(node => node.Name.LocalName == "Exec")
            .Elements().Where(node => node.Name.LocalName == "Command"))
            AddFilePath(command.Value, source);
    }

    internal static AutorunInventory Capture(CancellationToken cancellation)
    {
        var result = new AutorunInventory();
        void Read(string scope, Action action)
        {
            cancellation.ThrowIfCancellationRequested();
            try { action(); }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or System.Security.SecurityException or XmlException)
            { result.Issue(scope + ": " + error.Message); }
        }
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
        Read($"{hive}/{view}", () =>
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            foreach (var suffix in new[] { "Run", "RunOnce" })
            {
                using var key = root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\" + suffix, writable: false);
                if (key is null) continue;
                var names = key.GetValueNames();
                if (names.Length > 1024) result.Issue("Startup registry value limit reached.");
                foreach (var name in names.Take(1024))
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string command)
                        result.AddCommand(command, $"{hive}/{view}/{suffix}/{name}");
                }
            }
            using var components = root.OpenSubKey(@"Software\Microsoft\Active Setup\Installed Components", writable: false);
            if (components is null) return;
            var componentNames = components.GetSubKeyNames();
            if (componentNames.Length > 1024) result.Issue("Active Setup component limit reached.");
            foreach (var component in componentNames.Take(1024))
            Read("Active Setup/" + component, () =>
            {
                using var key = components.OpenSubKey(component, writable: false);
                if (key?.GetValue("StubPath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string command)
                    result.AddCommand(command, $"Active Setup/{hive}/{view}/{component}");
            });
        });
        Read("Services", () =>
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var services = machine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", writable: false);
            if (services is null) return;
            var names = services.GetSubKeyNames();
            if (names.Length > 4096) result.Issue("Service registry limit reached.");
            foreach (var name in names.Take(4096))
            Read("Service " + name, () =>
            {
                using var key = services.OpenSubKey(name, writable: false);
                // Disabled services are configured but cannot currently auto-start.
                if (key?.GetValue("Start") is not int start || start is < 0 or > 2) return;
                result.AddCommand(key.GetValue("ImagePath") as string, "Service/" + name);
                using var parameters = key.OpenSubKey("Parameters", writable: false);
                result.AddFilePath(parameters?.GetValue("ServiceDll") as string, "Service DLL/" + name);
            });
        });
        foreach (var folder in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup })
        Read(folder.ToString(), () =>
        {
            var path = Environment.GetFolderPath(folder);
            if (!Directory.Exists(path)) return;
            StorageGuard.RejectLinks(path);
            var count = 0;
            foreach (var file in Directory.EnumerateFiles(path))
            {
                cancellation.ThrowIfCancellationRequested();
                if (++count > 1024) { result.Issue("Startup folder limit reached."); break; }
                result.AddFilePath(file, folder.ToString());
            }
        });
        Read("Scheduled tasks", () =>
        {
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
            if (!Directory.Exists(root)) return;
            var pending = new Stack<(string Path, int Depth)>();
            pending.Push((root, 0));
            var count = 0;
            while (pending.TryPop(out var directory))
            {
                if (directory.Depth > 16) { result.Issue("Scheduled task depth limit reached."); continue; }
                Read("Task folder", () =>
                {
                    StorageGuard.RejectLinks(directory.Path);
                    foreach (var path in Directory.EnumerateFileSystemEntries(directory.Path))
                    {
                        cancellation.ThrowIfCancellationRequested();
                        if (++count > 4096) { pending.Clear(); result.Issue("Scheduled task count limit reached."); break; }
                        if (Directory.Exists(path)) { pending.Push((path, directory.Depth + 1)); continue; }
                        Read("Task " + Path.GetFileName(path), () =>
                        {
                            StorageGuard.RejectLinks(path);
                            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                            if (input.Length > 256 * 1024) { result.Issue("Scheduled task size limit reached."); return; }
                            using var reader = XmlReader.Create(input, new XmlReaderSettings
                            { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 256 * 1024 });
                            result.AddTask(XDocument.Load(reader), "Scheduled task/" + Path.GetRelativePath(root, path));
                        });
                    }
                });
            }
        });
        return result;
    }
}
