namespace VigorGui.Core;

/// <summary>Compares ordinary and Win32 verbatim paths consistently. The Rust
/// canonicalizer returns the latter on Windows, including for vault metadata.</summary>
public static class PathIdentity
{
    public static string Normalize(string path)
    {
        var full = Path.GetFullPath(path);
        if (full.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + full[8..];
        if (full.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            if (full.Length < 7 || !char.IsAsciiLetter(full[4]) || full[5] != ':') throw new ArgumentException("Unsupported device namespace path.");
            return full[4..];
        }
        if (full.StartsWith(@"\\.\", StringComparison.Ordinal)) throw new ArgumentException("Device paths are not regular scan targets.");
        return full;
    }
}
