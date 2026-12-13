using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace VigorGui;

/// <summary>Best-effort process DACL protection. Existing handles and the
/// current-process pseudo handle retain normal UI exit and cancellation.</summary>
internal static class ProcessAccessGuard
{
    internal const int BlockedRights = 0x1 | 0x2 | 0x8 | 0x20 | 0x40 | 0x800;
    private const uint DaclInformation = 4;

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetKernelObjectSecurity(nint handle, uint information,
        [Out] byte[]? descriptor, uint length, out uint required);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint SetSecurityInfo(nint handle, int objectType, uint information,
        nint owner, nint group, nint dacl, nint sacl);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern Microsoft.Win32.SafeHandles.SafeProcessHandle OpenProcess(uint access,
        [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    internal static byte[]? Read(nint process)
    {
        GetKernelObjectSecurity(process, DaclInformation, null, 0, out var length);
        if (length is 0 or > 65536) return null;
        var bytes = new byte[length];
        return GetKernelObjectSecurity(process, DaclInformation, bytes, length, out _) ? bytes : null;
    }

    internal static byte[] Harden(byte[] bytes)
    {
        var descriptor = new RawSecurityDescriptor(bytes, 0);
        var acl = descriptor.DiscretionaryAcl;
        // A null/absent ACL grants broad access. Never replace it with a deny-
        // only ACL, which would also remove ordinary query access.
        if (acl is null) throw new InvalidDataException("Process DACL is unavailable.");
        var world = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        // A matching deny after an allow can be ineffective: Windows walks
        // ACEs in order and may grant all requested rights before reaching it.
        // Require our unconditional deny first, preserving every existing ACE.
        if (acl.Count == 0 || acl[0] is not CommonAce ace || ace.IsCallback || ace.AceQualifier != AceQualifier.AccessDenied
            || ace.AceFlags != AceFlags.None || ace.SecurityIdentifier != world || (ace.AccessMask & BlockedRights) != BlockedRights)
            acl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessDenied, BlockedRights, world, false, null));
        var output = new byte[descriptor.BinaryLength]; descriptor.GetBinaryForm(output, 0); return output;
    }

    internal static bool Apply()
        => Apply(new nint(-1)); // borrowed current-process pseudo handle

    internal static bool ApplyToEngine(int processId, string expectedHash)
    {
        if (!VigorGui.Core.ActionPolicy.ValidDigest(expectedHash) || processId <= 0) return false;
        using var process = System.Diagnostics.Process.GetProcessById(processId);
        var path = process.MainModule?.FileName;
        if (path is null) return false;
        // Capture the original process identity before hashing/opening another
        // handle. Reading StartTime for the first time after OpenProcess could
        // observe a replacement process if the original PID has been reused.
        var started = process.StartTime;
        var directory = AppContext.BaseDirectory;
        var allowed = new[] { Path.Combine(directory, "engine", "vigor_scanner.exe"), Path.Combine(directory, "vigor_scanner.exe") };
        if (!allowed.Any(candidate => Path.GetFullPath(candidate).Equals(path, StringComparison.OrdinalIgnoreCase))) return false;
        VigorGui.Core.StorageGuard.RejectLinks(path);
        using var image = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(image)).Equals(expectedHash, StringComparison.OrdinalIgnoreCase)) return false;
        // No termination or memory-access handle is requested. PID reuse after
        // acquisition cannot retarget this stable handle to another process.
        using var handle = OpenProcess(0x20000 | 0x40000 | 0x1000, false, processId);
        if (handle.IsInvalid || process.HasExited) return false;
        using var held = System.Diagnostics.Process.GetProcessById(processId);
        if (!string.Equals(held.MainModule?.FileName, path, StringComparison.OrdinalIgnoreCase)
            || held.StartTime != started) return false;
        return Apply(handle.DangerousGetHandle());
    }

    private static bool Apply(nint handle)
    {
        try
        {
            var before = Read(handle);
            if (before is null) return false;
            var acl = new RawSecurityDescriptor(Harden(before), 0).DiscretionaryAcl!;
            var bytes = new byte[acl.BinaryLength]; acl.GetBinaryForm(bytes, 0);
            var buffer = Marshal.AllocHGlobal(bytes.Length);
            try
            {
                Marshal.Copy(bytes, 0, buffer, bytes.Length);
                if (SetSecurityInfo(handle, 6 /* SE_KERNEL_OBJECT */, DaclInformation, 0, 0, buffer, 0) != 0) return false;
            }
            finally { Marshal.FreeHGlobal(buffer); }
            var actual = Read(handle);
            return actual is not null && actual.SequenceEqual(Harden(actual));
        }
        catch (Exception error) when (error is EntryPointNotFoundException or DllNotFoundException or BadImageFormatException or InvalidDataException)
        { return false; }
    }
}
