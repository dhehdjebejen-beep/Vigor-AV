using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using VigorGui.Core;

namespace VigorGui;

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

    public static AuthenticodeResult Verify(string path)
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
        var data = new TrustData
        {
            Size = (uint)Marshal.SizeOf<TrustData>(), Ui = 2, Union = kind, File = subject,
            Action = 1, Flags = 0x1010 // cache only + no revocation, no network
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

    internal static string Classify(int result) => unchecked((uint)result) switch
    {
        0 => "valid",
        0x800B0100 => "unsigned",
        0x800B0003 => "unsupported",
        0x80096010 => "digest_mismatch",
        0x800B0004 or 0x800B0109 or 0x800B010A => "untrusted",
        0x800B0101 => "expired",
        0x800B010C => "revoked",
        _ => "verification_error"
    };
}
