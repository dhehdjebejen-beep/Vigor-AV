using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace VigorGui.Core;

/// <summary>Launches only the configured scanner engine. Scanned paths are
/// passed through ArgumentList, never to a shell or to Process.Start directly.</summary>
public sealed class EngineClient(string executable, string applicationDirectory)
{
    public string ApplicationDirectory { get; } = Path.GetFullPath(applicationDirectory);
    public string VaultDirectory => Path.Combine(ApplicationDirectory, "Quarantine");

    public async Task<ScanReport> ScanAsync(ScanRequest request, IProgress<ScanProgress>? progress, CancellationToken cancellation)
    {
        request.Settings.Validate();
        var targets = request.Mode == ScanMode.Quick ? new[] { ApplicationDirectory } : NormalizeTargets(request.Targets);
        if (targets.Count == 0) throw new ArgumentException("Choose at least one file or folder.");
        var aggregate = new ScanReport { Root = request.Mode.ToString() };
        var clock = Stopwatch.StartNew();
        if (cancellation.IsCancellationRequested)
        {
            aggregate.Cancelled = true;
        }
        else
        {
            // All selected roots share one engine startup, rule compilation
            // and bounded worker pool. Telemetry counts come from that pool.
            var combined = new InlineProgress(value =>
            {
                value.ElapsedMs = clock.Elapsed.TotalMilliseconds;
                value.FilesPerSecond = value.Scanned / Math.Max(clock.Elapsed.TotalSeconds, .001);
                value.MibPerSecond = value.BytesScanned / 1048576d / Math.Max(clock.Elapsed.TotalSeconds, .001);
                progress?.Report(value);
            });
            try
            {
                var report = await RunAsync<ScanReport>(ScannerArguments.ForScan(request, targets, ApplicationDirectory), combined, cancellation, true).ConfigureAwait(false);
                aggregate.Append(report);
            }
            catch (IOException error)
            {
                aggregate.Issues.Add(new() { Path = string.Join(Environment.NewLine, targets), Operation = "scan targets", Message = error.Message });
                aggregate.Summary.Errors++;
                aggregate.Cancelled |= cancellation.IsCancellationRequested;
            }
        }
        aggregate.ElapsedMs = clock.Elapsed.TotalMilliseconds;
        aggregate.Cancelled |= cancellation.IsCancellationRequested;
        progress?.Report(new ScanProgress
        {
            Type = "progress", Scanned = aggregate.Summary.Scanned, Skipped = aggregate.Summary.Skipped,
            Errors = aggregate.Summary.Errors, BytesScanned = aggregate.Summary.BytesScanned,
            ElapsedMs = aggregate.ElapsedMs,
            FilesPerSecond = aggregate.Summary.Scanned / Math.Max(clock.Elapsed.TotalSeconds, .001),
            MibPerSecond = aggregate.Summary.BytesScanned / 1048576d / Math.Max(clock.Elapsed.TotalSeconds, .001)
        });
        return aggregate;
    }

    public Task<VaultListing> ListVaultAsync() => RunAsync<VaultListing>(["vault", "list", "--directory", VaultDirectory], null, CancellationToken.None);

    public async Task<VaultInspection> InspectVaultAsync(VaultEntry entry, ScannerSettings settings, CancellationToken cancellation = default)
    {
        ValidateVaultEntry(entry);
        settings.Validate();
        var args = new List<string> { "vault", "inspect", "--directory", VaultDirectory, "--file", entry.File, "--sha256", entry.Sha256 };
        if (settings.EnableForge)
        {
            var forge = Path.Combine(ApplicationDirectory, "rules", "yara_forge");
            if (!Directory.Exists(forge)) throw new DirectoryNotFoundException("YARA-Forge rule folder is missing.");
            args.AddRange(["--external-rules", forge]);
        }
        if (settings.EnableAiRules) args.AddRange(["--ai-rules", Path.GetFullPath(settings.AiRulesPath)]);
        var database = Path.Combine(ApplicationDirectory, "data", "feeds.vdb");
        if (File.Exists(database)) args.AddRange(["--db", database]);
        cancellation.ThrowIfCancellationRequested();
        var result = await RunAsync<VaultInspection>(args, null, cancellation).ConfigureAwait(false);
        cancellation.ThrowIfCancellationRequested();
        if (!result.PayloadVerified || result.Entry is null || result.Entry.Error is not null
            || result.Entry.File != entry.File || !string.Equals(result.Entry.Sha256, entry.Sha256, StringComparison.OrdinalIgnoreCase)
            || result.Entry.Size != entry.Size || result.PreviewBytes is < 0 or > 4096 || result.PreviewBytes > entry.Size
            || result.AnalysisLimitBytes != 32 * 1024 * 1024 || result.HexAscii.Length > 32768
            || result.PreviewTruncated != (entry.Size > result.PreviewBytes))
            throw new InvalidDataException("Invalid vault inspection response.");
        if (result.Report is { } report)
        {
            ValidateReport(report);
            if (report.Files.Count != 1 || report.Files[0].Status.Kind != "scanned"
                || !string.Equals(report.Files[0].Hashes?.Sha256, entry.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Vault analysis does not match the verified payload.");
        }
        else if (entry.Size <= result.AnalysisLimitBytes) throw new InvalidDataException("Vault analysis is missing.");
        result.Entry.OriginalPath = PathIdentity.Normalize(result.Entry.OriginalPath);
        return result;
    }

    public Task<ActionResult> QuarantineAsync(FileResult file, bool confirmed)
    {
        ActionPolicy.RequireQuarantine(file, confirmed, Environment.GetFolderPath(Environment.SpecialFolder.Windows), ApplicationDirectory);
        return RunAsync<ActionResult>(["vault", "quarantine", "--directory", VaultDirectory, "--file", file.Path,
            "--sha256", file.Hashes!.Sha256, "--score", file.Score.ToString(System.Globalization.CultureInfo.InvariantCulture), "--confirm"], null, CancellationToken.None);
    }

    public Task<ActionResult> VaultActionAsync(VaultEntry entry, bool restore, bool confirmed)
    {
        if (!confirmed || entry.Error is not null || !ActionPolicy.ValidDigest(entry.Sha256))
            throw new InvalidOperationException("Select a valid vault item and explicitly confirm the action.");
        ValidateVaultEntry(entry);
        if (restore && ActionPolicy.IsProtected(entry.OriginalPath, Environment.GetFolderPath(Environment.SpecialFolder.Windows), ApplicationDirectory))
            throw new InvalidOperationException("Restoring into a protected system or scanner directory is blocked.");
        return RunAsync<ActionResult>(["vault", restore ? "restore" : "delete", "--directory", VaultDirectory,
            "--file", entry.File, "--sha256", entry.Sha256, "--confirm"], null, CancellationToken.None);
    }

    private static void ValidateVaultEntry(VaultEntry entry)
    {
        if (entry.Error is not null || !ActionPolicy.ValidDigest(entry.Sha256) || string.IsNullOrEmpty(entry.File)
            || Path.GetFileName(entry.File) != entry.File || entry.File.IndexOfAny(['/', '\\', ':']) >= 0
            || !entry.File.EndsWith(".vq", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Invalid vault item. Refresh the vault.");
    }

    private static void ValidateReport(ScanReport report)
    {
        if (report.SchemaVersion != 1 || report.Summary is null || report.Files is null || report.Issues is null
            || report.Summary.Scanned < 0 || report.Summary.Errors < 0 || report.Summary.Skipped < 0 || report.Summary.BytesScanned < 0
            || report.Files.Any(file => file is null || file.Status is null || file.Findings is null || file.Intelligence is null
                || file.Signature is null || file.Autorun is null || file.Autorun.Sources is null || file.Autorun.Issues is null
                || file.Size < 0 || file.Score is < 0 or > 100)
            || report.LiveProcessAudit is { } audit && (audit.ProcessesChecked < 0 || audit.CommandsUnavailable < 0
                || audit.CommandsUnavailable > audit.ProcessesChecked || audit.Observations is null || audit.Issues is null
                || audit.Observations.Any(item => item is null || item.RuleId is null || item.Location is null || item.Explanation is null)))
            throw new InvalidDataException("Scanner returned an unsupported or invalid report.");
    }

    private async Task<T> RunAsync<T>(IReadOnlyList<string> arguments, IProgress<ScanProgress>? progress, CancellationToken cancellation, bool allowPartial = false)
    {
        StorageGuard.RejectLinks(executable);
        var info = ScannerArguments.StartInfo(Path.GetFullPath(executable), ApplicationDirectory, arguments);
        var integrity = IntegrityVerifier.Verify(ApplicationDirectory);
        var engineKey = Path.GetRelativePath(ApplicationDirectory, Path.GetFullPath(executable)).Replace('\\', '/');
        if (integrity.Hashes.TryGetValue(engineKey, out var pin)) info.Environment["VIGOR_EXPECTED_SELF_SHA256"] = pin;
        if (File.Exists(Path.Combine(ApplicationDirectory, "VigorScanner.exe")))
            info.Environment["VIGOR_PROCESS_HARDENING"] = "1";
        using var child = new Process { StartInfo = info };
        try { if (!child.Start()) throw new IOException("The scanner could not start."); }
        catch (Win32Exception error)
        {
            var hint = error.NativeErrorCode is 2 or 3 ? " Run build_release.ps1 to create the portable package." : "";
            throw new IOException($"Scanner engine could not start (Windows error {error.NativeErrorCode}): {error.Message}{hint}", error);
        }
        var warnings = new StringBuilder();
        var stderr = EngineDiagnostics.DrainAsync(child.StandardError, progress, warnings);
        var cancellationTask = WatchCancellationAsync(child, cancellation);
        T? result;
        try
        {
            // A runaway or corrupted engine cannot fill desktop memory with an
            // unlimited JSON response. Never apply actions to a partial parse.
            using var bounded = new BoundedReadStream(child.StandardOutput.BaseStream, 64 * 1024 * 1024);
            result = await JsonSerializer.DeserializeAsync<T>(bounded, WireJson.Options).ConfigureAwait(false);
            await child.WaitForExitAsync().ConfigureAwait(false);
            await stderr.ConfigureAwait(false);
            await cancellationTask.ConfigureAwait(false);
        }
        catch (Exception error) when (error is JsonException or IOException)
        {
            TryKill(child);
            await child.WaitForExitAsync().ConfigureAwait(false);
            await stderr.ConfigureAwait(false);
            if (cancellation.IsCancellationRequested && allowPartial && typeof(T) == typeof(ScanReport))
                return (T)(object)new ScanReport { Cancelled = true };
            throw new IOException($"Scanner did not return a complete valid report. {warnings}", error);
        }
        if (result is null || (child.ExitCode != 0 && !(allowPartial && child.ExitCode == 1 && result is ScanReport)))
            throw new IOException($"Scanner failed (exit {child.ExitCode}). {warnings}");
        if (result is ScanReport report)
        {
            ValidateReport(report);
            if (warnings.Length > 0) report.EngineMessages.Add(warnings.ToString());
        }
        if (result is VaultListing listing)
            foreach (var entry in listing.Entries.Where(entry => entry.Error is null)) entry.OriginalPath = PathIdentity.Normalize(entry.OriginalPath);
        if (result is ActionResult action) action.Path = PathIdentity.Normalize(action.Path);
        return result;
    }

    internal static async Task WatchCancellationAsync(Process child, CancellationToken cancellation)
    {
        var exited = child.WaitForExitAsync();
        var signal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var registration = cancellation.Register(() => signal.TrySetResult());
        if (await Task.WhenAny(exited, signal.Task).ConfigureAwait(false) == exited) return;
        try { await child.StandardInput.WriteLineAsync("cancel").ConfigureAwait(false); await child.StandardInput.FlushAsync().ConfigureAwait(false); }
        catch (Exception error) when (error is IOException or InvalidOperationException or ObjectDisposedException) { }
        // Cooperative completion normally preserves results. A blocked OS read
        // has a bounded fallback, and the caller labels the result partial.
        if (await Task.WhenAny(exited, Task.Delay(TimeSpan.FromSeconds(5))).ConfigureAwait(false) != exited) TryKill(child);
    }

    private static void TryKill(Process child)
    {
        // The engine's DACL denies newly opened termination handles. Keep using
        // the handle obtained at launch; tree termination reopens the process
        // and can fail even though this parent still owns a valid handle.
        try { if (!child.HasExited) child.Kill(); }
        catch (InvalidOperationException) { }
        catch (Win32Exception) { }
    }

    public static IReadOnlyList<string> NormalizeTargets(IEnumerable<string> targets)
    {
        var result = new List<string>();
        var directories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in targets.Select(PathIdentity.Normalize).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(path => path.Length))
        {
            // Walk lexical ancestors without probing every accepted sibling.
            var identity = Path.TrimEndingDirectorySeparator(target);
            var covered = directories.Contains(identity);
            if (directories.Count > 0)
                for (var parent = Path.GetDirectoryName(identity); !covered && parent is not null; parent = Path.GetDirectoryName(parent))
                    covered = directories.Contains(parent);
            // A walk cannot discover a missing child. Keep it as an explicit
            // root so the engine reports the path alongside successful scans.
            var directory = Directory.Exists(target);
            if (covered && (directory || File.Exists(target))) continue;
            result.Add(target);
            if (directory) directories.Add(identity);
        }
        return result;
    }

    private sealed class InlineProgress(Action<ScanProgress> report) : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value) => report(value);
    }
}

public sealed class ActionResult { public string Path { get; set; } = ""; }

internal sealed class BoundedReadStream(Stream source, long limit) : Stream
{
    private long remaining = limit;
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    private void Count(int read) { remaining -= read; if (remaining < 0) throw new IOException("Scanner report exceeds the 64 MiB desktop limit. Scan a smaller selection."); }
    public override int Read(byte[] buffer, int offset, int count) { var read = source.Read(buffer, offset, (int)Math.Min(count, Math.Max(1, remaining + 1))); Count(read); return read; }
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var read = await source.ReadAsync(buffer[..(int)Math.Min(buffer.Length, Math.Max(1, remaining + 1))], cancellationToken).ConfigureAwait(false);
        Count(read); return read;
    }
    public override void Flush() => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
