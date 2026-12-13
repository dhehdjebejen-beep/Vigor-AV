using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
    internal string Startup(UiText ui) => Autoruns.Length > 0 ? string.Join(" · ", Autoruns)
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
            ValidateLocalFile(path);
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (input.Length > 128L * 1024 * 1024) return FileFacts.Unavailable;
            if (ActionPolicy.ValidDigest(file.Hashes?.Sha256)
                && !Convert.ToHexString(SHA256.HashData(input)).Equals(file.Hashes!.Sha256, StringComparison.OrdinalIgnoreCase))
                return new("FileFactsChanged", "", [], false);
            // Verify under this handle's write/delete lock to bind trust and
            // publisher identity to the same bytes as the scanned digest.
            var signature = AuthenticodeVerifier.Verify(path);
            var publisher = signature.Status == "valid" ? SignaturePublisher.Read(path, input) : "";
            var (autoruns, complete) = ReadAutoruns(path);
            return new(signature.Status switch {
                "valid" => "SignatureValid", "unsigned" or "unsupported" => "UnsignedLabel",
                "verification_error" => "FileFactsUnavailable", _ => "SignatureInvalid"
            }, publisher, autoruns, complete);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException
            or InvalidOperationException or System.Security.SecurityException or CryptographicException)
        { return FileFacts.Unavailable; }
    }

    private static void ValidateLocalFile(string path)
    {
        if (path.Length < 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\'
            || path.AsSpan(2).Contains(':')) throw new InvalidDataException("Expected a local file.");
        foreach (var part in path[3..].Split(['\\', '/']))
        {
            var name = part.Split('.')[0].ToUpperInvariant();
            if (part.EndsWith(' ') || part.EndsWith('.') || name is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
                || (name.Length == 4 && (name.StartsWith("COM", StringComparison.Ordinal) || name.StartsWith("LPT", StringComparison.Ordinal))
                    && "123456789???".Contains(name[3]))) throw new InvalidDataException("Ambiguous filename.");
        }
        StorageGuard.RejectLinks(path);
        if (Directory.Exists(path)) throw new InvalidDataException("Expected a regular file.");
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

/// <summary>Extracts certificate subjects, including Windows catalog signers.
/// Called only after offline Authenticode trust succeeds for the locked file.</summary>
internal static class SignaturePublisher
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Path;
    }
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(out nint admin, nint subsystem, string algorithm, nint policy, uint flags);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(nint admin, nint file, ref uint size, [Out] byte[]? hash, uint flags);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint CryptCATAdminEnumCatalogFromHash(nint admin, byte[] hash, uint size, uint flags, nint previous);
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(nint catalog, ref CatalogInfo info, uint flags);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(nint admin, nint catalog, uint flags);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(nint admin, uint flags);

    private static string Embedded(string path)
    {
        try
        {
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
            return FileInspectorWindow.DisplayIdentity(certificate.GetNameInfo(X509NameType.SimpleName, false));
        }
        catch (CryptographicException) { return ""; }
    }

    internal static string Read(string path, FileStream input)
    {
        var embedded = Embedded(path);
        if (embedded.Length > 0) return embedded;
        foreach (var algorithm in new[] { "SHA256", "SHA1" })
        {
            if (!CryptCATAdminAcquireContext2(out var admin, 0, algorithm, 0, 0)) continue;
            try
            {
                input.Position = 0;
                var handle = input.SafeFileHandle.DangerousGetHandle();
                uint size = 0;
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref size, null, 0) || size is 0 or > 64) continue;
                var hash = new byte[size];
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref size, hash, 0)) continue;
                var catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, 0);
                if (catalog == 0) continue;
                try
                {
                    var info = new CatalogInfo { Size = (uint)Marshal.SizeOf<CatalogInfo>(), Path = "" };
                    if (!CryptCATCatalogInfoFromContext(catalog, ref info, 0)) continue;
                    if (AuthenticodeVerifier.Verify(info.Path).Status != "valid") continue;
                    var publisher = Embedded(info.Path);
                    if (publisher.Length > 0) return publisher;
                }
                finally { CryptCATAdminReleaseCatalogContext(admin, catalog, 0); }
            }
            finally { CryptCATAdminReleaseContext(admin, 0); }
        }
        return "";
    }
}
