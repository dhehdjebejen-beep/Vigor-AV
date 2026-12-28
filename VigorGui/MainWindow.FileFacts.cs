using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Windows.Controls;
using Microsoft.Win32;
using VigorGui.Core;

namespace VigorGui;

public partial class MainWindow
{
    private readonly FileFactsReader fileFacts = new();

    private async void LoadResultFacts(object sender, DataGridRowEventArgs e)
    {
        if (e.Row.Item is not ThreatRow row) return;
        var facts = await fileFacts.ReadAsync(row.Result);
        if (!closed) row.SetFacts(facts);
    }
}

/// <summary>Live, read-only Windows metadata, kept separate from immutable scan evidence.</summary>
internal sealed record FileFacts(string SignatureKey, string Publisher, string[] Autoruns, bool AutorunsComplete)
{
    internal static readonly FileFacts Unavailable = new("FileFactsUnavailable", "", [], false);
    internal string Signer(UiText ui) => Publisher.Length > 0 ? Publisher : ui[SignatureKey];
    internal string SignatureDescription(UiText ui) => Publisher.Length > 0
        ? $"{ui[SignatureKey]} ({Publisher})" : ui[SignatureKey];
    internal string Startup(UiText ui, bool details = false) => Autoruns.Length > 0
        ? string.Join(details ? Environment.NewLine : " · ", Autoruns.Select(source => ScanContextText.StartupSource(source, ui.Language, details)))
        : ui[AutorunsComplete ? "StartupAbsent" : "FileFactsUnavailable"];
}

internal sealed class FileFactsReader
{
    private readonly ConditionalWeakTable<FileResult, Task<FileFacts>> cache = new();
    private readonly SemaphoreSlim workers = new(2, 2);
    private readonly CancellationTokenSource lifetime = new();
    internal void Stop() => lifetime.Cancel();

    internal Task<FileFacts> ReadAsync(FileResult file, bool refresh = false)
    {
        // Rows reuse their completed check; opening the inspector requests a
        // fresh observation. Share in-flight work, including concurrent row
        // loads, so one file never consumes both metadata workers at once.
        lock (cache)
        {
            if (refresh && cache.TryGetValue(file, out var previous) && previous.IsCompleted) cache.Remove(file);
            return cache.GetValue(file, ReadQueuedAsync);
        }
    }

    private async Task<FileFacts> ReadQueuedAsync(FileResult file)
    {
        try { await workers.WaitAsync(lifetime.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) { return FileFacts.Unavailable; }
        try { return await Task.Run(() => Read(file)).ConfigureAwait(false); }
        finally { workers.Release(); }
    }

    internal static FileFacts Read(FileResult file)
    {
        try
        {
            var path = PathIdentity.Normalize(file.Path);
            var signature = AuthenticodeVerifier.Verify(path);
            if (ActionPolicy.ValidDigest(file.Hashes?.Sha256)
                && !signature.Sha256.Equals(file.Hashes!.Sha256, StringComparison.OrdinalIgnoreCase))
                return new("FileFactsChanged", "", [], false);
            var blocked = AuthenticodeVerifier.CertificateBlocked(file);
            var publisher = !blocked && signature is { Status: "valid", Signer: { } signer }
                ? FileInspectorWindow.DisplayIdentity(signer.Name) : "";
            var (autoruns, complete) = ReadAutoruns(path);
            if (file.Autorun.Status == "observed" && ActionPolicy.ValidDigest(file.Hashes?.Sha256))
                autoruns = autoruns.Concat(file.Autorun.Sources.Take(32)).Distinct(StringComparer.Ordinal).ToArray();
            return new(blocked ? "SignatureBlocked" : signature.Status switch {
                "valid" => "SignatureValid", "unsigned" or "unsupported" => "UnsignedLabel",
                "revoked" => "SignatureRevoked", "distrusted" => "SignatureDistrusted",
                "expired" => "SignatureExpired", "untrusted" => "SignatureUntrusted",
                "invalid" or "digest_mismatch" => "SignatureInvalid", _ => "FileFactsUnavailable"
            }, publisher, autoruns, complete);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException
            or InvalidOperationException or System.Security.SecurityException or CryptographicException)
        { return FileFacts.Unavailable; }
    }

    private static (string[], bool) ReadAutoruns(string path)
    {
        var matches = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var complete = true;
        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        foreach (var name in new[] { "Run", "RunOnce" })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var key = root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\" + name, false);
                if (key is null) continue;
                var names = key.GetValueNames();
                if (names.Length > 1024) complete = false;
                foreach (var value in names.Take(1024))
                    if (key.GetValue(value) is string command && CommandTargets(command, path))
                        matches.Add((hive == RegistryHive.CurrentUser ? "HKCU\\" : "HKLM\\") + name);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            { complete = false; }
        }
        foreach (var folder in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup })
        {
            try
            {
                var directory = Environment.GetFolderPath(folder);
                if (directory.Length == 0 || !Directory.Exists(directory)) continue;
                // Direct startup files are read without following links. Shortcut
                // contents are never activated; their target is resolved by COM.
                StorageGuard.RejectLinks(directory);
                var entries = Directory.EnumerateFiles(directory).Take(1025).ToArray();
                if (entries.Length > 1024) complete = false;
                foreach (var entry in entries.Take(1024))
                {
                    if (StringComparer.OrdinalIgnoreCase.Equals(entry, path)) matches.Add("Startup");
                    else if (Path.GetExtension(entry).Equals(".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        var target = StartupShortcut.Target(entry);
                        if (target is null) complete = false;
                        else if (StringComparer.OrdinalIgnoreCase.Equals(target, path)) matches.Add("Startup");
                    }
                }
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            { complete = false; }
        }
        return (matches.ToArray(), complete);
    }

    internal static bool CommandTargets(string command, string path)
    {
        if (command.Length > 32 * 1024) return false;
        command = Environment.ExpandEnvironmentVariables(command).Trim();
        if (command.StartsWith('"'))
        {
            var end = command.IndexOf('"', 1);
            return end > 1 && StringComparer.OrdinalIgnoreCase.Equals(command[1..end], path);
        }
        return command.StartsWith(path, StringComparison.OrdinalIgnoreCase)
            && (command.Length == path.Length || char.IsWhiteSpace(command[path.Length]));
    }
}

internal static class StartupShortcut
{
    internal static string? Target(string path)
    {
        object? shell = null, shortcut = null;
        try
        {
            StorageGuard.RejectLinks(path);
            if (new FileInfo(path).Length > 64 * 1024) return null;
            shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", throwOnError: true)!);
            shortcut = ((dynamic)shell!).CreateShortcut(path);
            return (string)((dynamic)shortcut).TargetPath;
        }
        catch (Exception error) when (error is COMException or IOException or UnauthorizedAccessException
            or System.Security.SecurityException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
        { return null; }
        finally
        {
            if (shortcut is not null && Marshal.IsComObject(shortcut)) Marshal.FinalReleaseComObject(shortcut);
            if (shell is not null && Marshal.IsComObject(shell)) Marshal.FinalReleaseComObject(shell);
        }
    }
}
