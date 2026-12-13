using System.Security.Cryptography;
using System.Text.Json;

namespace VigorGui.Core;

public sealed record IntegrityResult(bool Anchored, string Message, IReadOnlyDictionary<string, string> Hashes);

public static class IntegrityVerifier
{
    private const int MaximumManifestBytes = 512 * 1024;

    public static IntegrityResult Verify(string directory)
    {
        var path = Path.Combine(directory, "integrity.json");
        if (!File.Exists(path)) return new(false, "Development build: no integrity manifest. Hashes are unanchored.", new Dictionary<string, string>());
        StorageGuard.RejectLinks(path);
        var entries = ReadManifest(path);
        if (entries.Count is < 2 or > 4096 || (!entries.ContainsKey("engine/vigor_scanner.exe") && !entries.ContainsKey("vigor_scanner.exe")) || !entries.ContainsKey("VigorScanner.exe"))
            throw new InvalidDataException("Integrity manifest does not cover both scanner executables.");
        var root = Path.GetFullPath(directory).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        foreach (var (name, expected) in entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, name));
            if (Path.IsPathRooted(name) || !full.StartsWith(root, StringComparison.OrdinalIgnoreCase) || !ActionPolicy.ValidDigest(expected))
                throw new InvalidDataException("Invalid integrity manifest entry.");
            StorageGuard.RejectLinks(full);
            using var input = File.OpenRead(full);
            var actual = Convert.ToHexString(SHA256.HashData(input));
            if (!actual.Equals(expected, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException($"Integrity check failed: {name}. Rebuild or replace the distribution from a trusted source.");
        }
        // A newly planted rule/database file must not silently join a verified
        // package. Operator settings, reports and vaults live outside these trees.
        foreach (var (name, pin) in entries.Where(pair => pair.Key.StartsWith(".recovery/", StringComparison.OrdinalIgnoreCase)))
        {
            var original = name[".recovery/".Length..];
            if (!entries.TryGetValue(original, out var primaryPin) || !pin.Equals(primaryPin, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Recovery copy must match the primary resource pin: " + name);
        }
        var pending = new Stack<string>(new[] { "rules", "data", "engine", ".recovery" }.Select(name => Path.Combine(root, name)).Where(Directory.Exists));
        var visited = 0;
        while (pending.TryPop(out var current))
        {
            StorageGuard.RejectLinks(current);
            foreach (var item in Directory.EnumerateFileSystemEntries(current))
            {
                if (++visited > 8192) throw new InvalidDataException("Package resource count exceeds its limit.");
                StorageGuard.RejectLinks(item);
                if (Directory.Exists(item)) pending.Push(item);
                else if (!entries.ContainsKey(Path.GetRelativePath(root, item).Replace('\\', '/')))
                    throw new InvalidDataException("Unlisted package resource: " + Path.GetFileName(item));
            }
        }
        return new(true, "Package hashes verified against the local manifest (not a publisher signature).", entries);
    }

    private static Dictionary<string, string> ReadManifest(string path)
    {
        // Pin one read-only handle while checking and consuming its exact size.
        // A replacement or growing manifest must not bypass the allocation cap.
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length > MaximumManifestBytes) throw new InvalidDataException("Integrity manifest exceeds its size limit.");
        var bytes = new byte[checked((int)input.Length)];
        input.ReadExactly(bytes);
        if (input.ReadByte() != -1) throw new InvalidDataException("Integrity manifest changed during verification.");
        try
        {
            ReadOnlyMemory<byte> json = bytes;
            if (bytes.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf })) json = json[3..];
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Integrity manifest must be an object.");
            var entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var property in document.RootElement.EnumerateObject())
            {
                // The release writer emits slash-separated relative names.
                // Reject aliases and duplicate JSON keys before opening any
                // resource so no pin or recovery comparison can be bypassed.
                if (!ValidResourceName(property.Name) || property.Value.ValueKind != JsonValueKind.String
                    || !ActionPolicy.ValidDigest(property.Value.GetString())
                    || !entries.TryAdd(property.Name, property.Value.GetString()!))
                    throw new InvalidDataException("Invalid or duplicate integrity manifest entry.");
                if (entries.Count > 4096) throw new InvalidDataException("Integrity manifest has too many entries.");
            }
            return entries;
        }
        catch (JsonException error)
        {
            throw new InvalidDataException("Integrity manifest contains invalid JSON.", error);
        }
    }

    private static bool ValidResourceName(string name) => !string.IsNullOrEmpty(name)
        && !name.Contains('\\') && !Path.IsPathRooted(name)
        && name.Split('/').All(part => part.Length > 0 && part is not ("." or "..")
            && !part.EndsWith('.') && !part.EndsWith(' ')
            && part.IndexOfAny(Path.GetInvalidFileNameChars()) < 0
            && !IsDeviceName(part));

    private static bool IsDeviceName(string part)
    {
        // Win32 interprets these names as devices even with an extension.
        // Reject them before any resource is opened: a console read can block.
        var stem = part.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
        return stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
            || (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal))
                && stem.Length == 4 && "123456789¹²³".Contains(stem[3]);
    }
}
