using System.Diagnostics;
using System.Globalization;

namespace VigorGui.Core;

public static class ScannerArguments
{
    public const int QuickFileLimitMiB = 16;

    public static IReadOnlyList<string> ForScan(ScanRequest request, string target, string applicationDirectory)
        => ForScan(request, new[] { target }, applicationDirectory);

    public static IReadOnlyList<string> ForScan(ScanRequest request, IReadOnlyList<string> targets, string applicationDirectory)
    {
        request.Settings.Validate();
        if (targets.Count is < 1 or > 512) throw new ArgumentException("Choose between 1 and 512 scan targets.", nameof(targets));
        var profile = request.Mode switch { ScanMode.Quick => "quick", ScanMode.Deep => "deep", _ => "smart" };
        // Match the CLI's Quick default instead of overriding it with the
        // general 100 MiB setting for every running process image.
        var maxFileSize = request.Mode == ScanMode.Quick
            ? Math.Min(request.Settings.MaxFileSizeMiB, QuickFileLimitMiB)
            : request.Settings.MaxFileSizeMiB;
        var args = new List<string> { "scan", "--profile", profile, "--threads", request.Settings.Threads.ToString(CultureInfo.InvariantCulture),
            "--max-file-size", ((long)maxFileSize * 1024 * 1024).ToString(CultureInfo.InvariantCulture),
            "--json", "-", "--progress-json", "--cancel-stdin" };
        if (request.Mode == ScanMode.Quick) args.Add("--system-triage");
        if (request.Mode != ScanMode.Deep || !request.Settings.EnableForge) args.Add("--no-forge");
        if (request.Mode == ScanMode.Deep && request.Settings.EnableForge)
        {
            var forge = Path.Combine(applicationDirectory, "rules", "yara_forge");
            if (!Directory.Exists(forge)) throw new DirectoryNotFoundException("YARA-Forge is enabled but its rule folder is missing. Install the optional pack or disable it in Settings.");
            // --no-forge prevents a second automatic load in the deep profile.
            args.AddRange(["--no-forge", "--external-rules", forge]);
        }
        if (request.Settings.EnableAiRules) args.AddRange(["--ai-rules", Path.GetFullPath(request.Settings.AiRulesPath)]);
        foreach (var path in request.Settings.Exclusions) args.AddRange(["--exclude", PathIdentity.Normalize(path)]);
        var database = Path.Combine(applicationDirectory, "data", "feeds.vdb");
        if (File.Exists(database)) args.AddRange(["--db", database]);
        args.AddRange(["--exclude", Path.Combine(applicationDirectory, "Quarantine")]);
        foreach (var target in targets.Skip(1)) args.AddRange(["--target", Path.GetFullPath(target)]);
        args.AddRange(["--", Path.GetFullPath(targets[0])]);
        return args;
    }

    public static ProcessStartInfo StartInfo(string executable, string directory, IEnumerable<string> arguments)
    {
        var info = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = directory,
            RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8, StandardErrorEncoding = System.Text.Encoding.UTF8
        };
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        return info;
    }
}
