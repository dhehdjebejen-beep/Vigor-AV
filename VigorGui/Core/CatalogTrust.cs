using System.IO;
using System.Runtime.InteropServices;

namespace VigorGui.Core;

/// <summary>Windows apps commonly carry catalog signatures rather than an
/// embedded certificate. Hash and verify catalog membership on the same locked
/// file handle; never treat catalog membership alone as successful trust.</summary>
internal static class CatalogTrust
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Path;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogSubject
    {
        public uint Size, Version;
        [MarshalAs(UnmanagedType.LPWStr)] public string CatalogPath;
        [MarshalAs(UnmanagedType.LPWStr)] public string Tag;
        [MarshalAs(UnmanagedType.LPWStr)] public string MemberPath;
        public nint File, Hash;
        public uint HashLength;
        public nint Context, Admin;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(out nint admin, nint subsystem, string algorithm, nint policy, uint flags);
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(nint admin, nint file, ref uint size, [Out] byte[]? hash, uint flags);
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint CryptCATAdminEnumCatalogFromHash(nint admin, byte[] hash, uint size, uint flags, ref nint previous);
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(nint catalog, ref CatalogInfo info, uint flags);
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(nint admin, nint catalog, uint flags);
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(nint admin, uint flags);

    internal static TrustVerification? Verify(FileStream input, string path)
    {
        TrustVerification? failure = null;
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
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref size, hash, 0) || size is 0 || size > hash.Length) continue;
                var result = SelectVerification(VerifyCatalogs(admin, input, path, hash, size));
                if (result?.HResult == 0) return result;
                failure ??= result;
            }
            finally { CryptCATAdminReleaseContext(admin, 0); GC.KeepAlive(input); }
        }
        return failure;
    }

    // A stale/untrusted first catalog must not hide a later trusted catalog.
    // Stop at the first success; exhaustion/budget never turns failure to trust.
    internal static int? SelectResult(IEnumerable<int> results) =>
        SelectVerification(results.Select(result => new TrustVerification(result)))?.HResult;

    internal static TrustVerification? SelectVerification(IEnumerable<TrustVerification> results)
    {
        TrustVerification? failure = null;
        foreach (var result in results.Take(64))
        {
            if (result.HResult == 0) return result;
            failure ??= result;
        }
        return failure;
    }

    private static IEnumerable<TrustVerification> VerifyCatalogs(nint admin, FileStream input, string path, byte[] hash, uint size)
    {
        nint catalog = 0;
        try
        {
            while (true)
            {
                // Enumeration consumes the previous context, including on
                // exhaustion. Only the currently owned context is released
                // here when iteration stops early or verification throws.
                var previous = catalog;
                catalog = 0;
                catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, ref previous);
                if (catalog == 0) yield break;
                var info = new CatalogInfo { Size = (uint)Marshal.SizeOf<CatalogInfo>(), Path = "" };
                if (!CryptCATCatalogInfoFromContext(catalog, ref info, 0))
                {
                    yield return new(unchecked((int)0x800B0001));
                    continue;
                }
                TrustVerification result;
                var subject = new CatalogSubject
                {
                    Size = (uint)Marshal.SizeOf<CatalogSubject>(), CatalogPath = info.Path,
                    Tag = Convert.ToHexString(hash.AsSpan(0, (int)size)), MemberPath = path,
                    File = input.SafeFileHandle.DangerousGetHandle(), Admin = admin
                };
                var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<CatalogSubject>());
                try
                {
                    Marshal.StructureToPtr(subject, pointer, false);
                    result = AuthenticodeVerifier.VerifyTrust(pointer, 2);
                }
                finally { Marshal.DestroyStructure<CatalogSubject>(pointer); Marshal.FreeHGlobal(pointer); }
                yield return result;
            }
        }
        finally { if (catalog != 0) CryptCATAdminReleaseCatalogContext(admin, catalog, 0); }
    }
}
