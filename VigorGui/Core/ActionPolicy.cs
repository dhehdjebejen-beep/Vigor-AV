namespace VigorGui.Core;

public static class ActionPolicy
{
    public static bool IsProtected(string path, string windowsDirectory, string applicationDirectory)
    {
        var full = PathIdentity.Normalize(path).TrimEnd(Path.DirectorySeparatorChar);
        static bool Under(string path, string root) => path.Equals(root, StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        if (Under(full, PathIdentity.Normalize(windowsDirectory)) || Under(full, PathIdentity.Normalize(applicationDirectory))) return true;
        var volume = Path.GetPathRoot(full)!;
        return new[] { "Boot", "Recovery", "System Volume Information", "$Recycle.Bin" }.Any(name => Under(full, Path.Combine(volume, name)))
            || new[] { "bootmgr", "pagefile.sys", "hiberfil.sys", "swapfile.sys" }.Any(name => full.Equals(Path.Combine(volume, name), StringComparison.OrdinalIgnoreCase));
    }

    public static void RequireQuarantine(FileResult file, bool confirmed, string windowsDirectory, string applicationDirectory)
    {
        if (!confirmed) throw new InvalidOperationException("Explicit confirmation is required.");
        if (file.Status.Kind != "scanned" || file.Score <= 0 || !ValidDigest(file.Hashes?.Sha256))
            throw new InvalidOperationException("Only a completed, scored result with its reviewed SHA-256 can be quarantined.");
        if (IsProtected(file.Path, windowsDirectory, applicationDirectory))
            throw new InvalidOperationException("System and scanner application files are protected. Keep this result report-only.");
        StorageGuard.RejectLinks(file.Path);
    }

    public static bool ValidDigest(string? digest) => digest is { Length: 64 } && digest.All(Uri.IsHexDigit);
}
