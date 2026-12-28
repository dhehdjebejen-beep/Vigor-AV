using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace VigorGui.Core;

public sealed record AuthenticodeResult(string Path, string Status, string HResult, string Sha256, string SignatureKind,
    AuthenticodeSigner? Signer = null,
    string Policy = "embedded/catalog signature; offline cached trust; revocation not checked");

public sealed record AuthenticodeSigner(string Name, string Subject, string Issuer, string SerialNumber, string Sha256);
internal sealed record TrustVerification(int HResult, AuthenticodeSigner? Signer = null);

/// <summary>Offline Windows trust verification. Certificate presence alone never
/// grants trust, and a valid signature never overrides a scanner finding.</summary>
public static class AuthenticodeVerifier
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FileInfo
    {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string Path;
        public nint Handle, Subject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public nint Callback, Client;
        public uint Ui, Revocation, Union;
        public nint File;
        public uint Action;
        public nint State, Url;
        public uint Flags, Context;
        public nint SignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(nint window, ref Guid action, ref TrustData data);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint WTHelperProvDataFromStateData(nint state);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint WTHelperGetProvSignerFromChain(nint provider, uint index,
        [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint counterIndex);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint WTHelperGetProvCertFromChain(nint signer, uint index);

    // Prefix of CRYPT_PROVIDER_CERT; Windows owns the pointed-to certificate.
    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderCertificate { public uint Size; public nint Certificate; }

    // Native trust providers cannot be cancelled safely. Bound both the wait
    // and outstanding work. A late worker owns and closes all its own handles.
    private static readonly SemaphoreSlim Providers = new(2, 2);
    public static AuthenticodeResult Verify(string path)
    {
        if (!Providers.Wait(0)) throw new IOException("Signature verification busy.");
        var work = Task.Run(() =>
        {
            try { return VerifyLocal(path); }
            finally { Providers.Release(); }
        });
        try { return work.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult(); }
        catch (TimeoutException error) { throw new IOException("Signature verification timed out.", error); }
    }

    private static AuthenticodeResult VerifyLocal(string path)
    {
        path = PathIdentity.Normalize(path);
        // Exclude device/stream aliases and directories before passing a file
        // to Windows. Deny write/delete sharing for the whole verification.
        if (path.Length < 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\'
            || path.AsSpan(2).Contains(':')) throw new InvalidDataException("Signature verification requires a local regular file.");
        foreach (var part in path[3..].Split(['\\', '/']))
        {
            var name = part.Split('.')[0].ToUpperInvariant();
            if (part.EndsWith(' ') || part.EndsWith('.') || name is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
                || (name.Length == 4 && (name.StartsWith("COM", StringComparison.Ordinal) || name.StartsWith("LPT", StringComparison.Ordinal))
                    && "123456789¹²³".Contains(name[3])))
                throw new InvalidDataException("Signature verification rejects ambiguous/device filenames.");
        }
        if (new DriveInfo(path[..3]).DriveType is DriveType.Network or DriveType.Unknown or DriveType.NoRootDirectory)
            throw new InvalidDataException("Signature verification requires a local drive.");
        StorageGuard.RejectLinks(path);
        if (Directory.Exists(path)) throw new InvalidDataException("Signature verification requires a regular file.");
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length > 128L * 1024 * 1024) throw new InvalidDataException("Signature verification limit is 128 MiB.");
        var file = new FileInfo { Size = (uint)Marshal.SizeOf<FileInfo>(), Path = path, Handle = input.SafeFileHandle.DangerousGetHandle() };
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfo>());
        try
        {
            Marshal.StructureToPtr(file, pointer, false);
            var result = VerifyTrust(pointer, 1);
            var kind = "embedded";
            if (unchecked((uint)result.HResult) == 0x800B0100)
            {
                var catalog = CatalogTrust.Verify(input, path);
                kind = catalog is not null ? "catalog" : "none";
                result = catalog ?? result;
            }
            else if (unchecked((uint)result.HResult) == 0x800B0003) kind = "none";
            // The identity accompanies trust so callers can bind subsequent
            // evidence to these exact bytes, including catalog-only images.
            input.Position = 0;
            var digest = Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant();
            return new(path, Classify(result.HResult), $"0x{unchecked((uint)result.HResult):X8}", digest, kind, result.Signer);
        }
        finally
        {
            Marshal.DestroyStructure<FileInfo>(pointer);
            Marshal.FreeHGlobal(pointer);
            GC.KeepAlive(input);
        }
    }

    internal static TrustVerification VerifyTrust(nint subject, uint kind)
    {
        var action = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        const uint WtdUiNone = 2, WtdRevokeNone = 0;
        const uint WtdCacheOnlyUrlRetrieval = 0x1000, WtdRevocationCheckNone = 0x10;
        var data = new TrustData
        {
            Size = (uint)Marshal.SizeOf<TrustData>(), Ui = WtdUiNone, Revocation = WtdRevokeNone,
            Union = kind, File = subject, Action = 1, Flags = WtdCacheOnlyUrlRetrieval | WtdRevocationCheckNone
        };
        try
        {
            var result = WinVerifyTrust(new nint(-1), ref action, ref data);
            // Read the actual verified leaf while its provider state is alive.
            // This also works for catalog signatures; reading the image's
            // embedded certificate alone would miss most Windows applications.
            return new(result, result == 0 ? ReadSigner(data.State) : null);
        }
        finally { data.Action = 2; WinVerifyTrust(new nint(-1), ref action, ref data); }
    }

    private static AuthenticodeSigner? ReadSigner(nint state)
    {
        if (state == 0) return null;
        var provider = WTHelperProvDataFromStateData(state);
        if (provider == 0) return null;
        var signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if (signer == 0) return null;
        var pointer = WTHelperGetProvCertFromChain(signer, 0);
        if (pointer == 0) return null;
        var certificate = Marshal.PtrToStructure<ProviderCertificate>(pointer).Certificate;
        if (certificate == 0) return null;
        using var leaf = new X509Certificate2(certificate);
        return new(leaf.GetNameInfo(X509NameType.SimpleName, false), leaf.Subject, leaf.Issuer,
            leaf.SerialNumber, Convert.ToHexString(leaf.GetCertHash(HashAlgorithmName.SHA256)).ToLowerInvariant());
    }

    // The local feed matches embedded certificates, possibly a different
    // certificate from the verified leaf. Do not claim Windows revoked it.
    public static bool CertificateBlocked(FileResult file) => file.Findings.Any(f =>
        f.Engine == "hash-db" && f.RuleId == "db.certificate.sha256");

    internal static string Classify(int result) => unchecked((uint)result) switch
    {
        0 => "valid",
        0x800B0100 => "unsigned",
        0x800B0003 => "unsupported",
        0x80096010 => "digest_mismatch",
        0x800B0004 or 0x800B0109 or 0x800B010A => "untrusted",
        0x800B0101 => "expired",
        0x800B010C or 0x80092010 => "revoked",
        0x800B0111 => "distrusted",
        0x80096004 or 0x80090006 => "invalid",
        _ => "verification_error"
    };
}
