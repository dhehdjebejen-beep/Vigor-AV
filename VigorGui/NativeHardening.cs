using System.Runtime.InteropServices;

namespace VigorGui;

internal static class NativeHardening
{
    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetDefaultDllDirectories(uint flags);

    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetProcessMitigationPolicy(int policy, ref uint buffer, nuint length);

    private static class PolicyReader
    {
        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessMitigationPolicy(nint process, int policy, out uint buffer, nuint length);

        internal static uint? Read(int policy)
        {
            // The current-process pseudo handle is borrowed; it must never be closed.
            return GetProcessMitigationPolicy(new nint(-1), policy, out var flags, sizeof(uint)) ? flags : null;
        }
    }

    public static string Apply()
    {
        var policies = Apply(SetDefaultDllDirectories, (policy, flags) =>
            SetProcessMitigationPolicy(policy, ref flags, sizeof(uint)), PolicyReader.Read);
        // Protect against newly opened external termination/write handles.
        // WPF closes normally through its own current-process handle; this is
        // a best-effort user-mode boundary, not protection from administrators.
        var dacl = ProcessAccessGuard.Apply();
        return policies == "enabled" && dacl ? "enabled" : "partial";
    }

    internal static string Apply(Func<uint, bool> configureDlls, Func<int, uint, bool> configureMitigation,
        Func<int, uint?>? readMitigation = null)
    {
        ArgumentNullException.ThrowIfNull(configureDlls);
        ArgumentNullException.ThrowIfNull(configureMitigation);
        static bool Attempt(Func<bool> apply)
        {
            try { return apply(); }
            // Unsupported native loaders/APIs must not prevent the remaining
            // independent protections from being attempted at startup.
            catch (Exception error) when (error is EntryPointNotFoundException or DllNotFoundException or BadImageFormatException)
            { return false; }
        }
        uint? Read(int policy)
        {
            if (readMitigation is null) return 0u;
            uint? flags = null;
            Attempt(() => { flags = readMitigation(policy); return flags.HasValue; });
            return flags;
        }
        // Snapshot inherited policies before *any* configuration callback runs,
        // including the DLL policy. A host change during DLL configuration must
        // not discard a protection before we have recorded it. The reader's
        // native import already resolves exclusively from System32.
        var snapshots = new[] { (Policy: 3, Flags: 3u), (Policy: 6, Flags: 1u), (Policy: 10, Flags: 7u) }
            .Select(requirement => (requirement.Policy, requirement.Flags, Existing: Read(requirement.Policy))).ToArray();
        var complete = Attempt(() => configureDlls(0x800)); // SYSTEM32 only
        var requirements = new List<(int Policy, uint Flags)>(3);
        foreach (var (policy, flags, existing) in snapshots)
        {
            if (!existing.HasValue)
            {
                // Without a snapshot, setting a minimum could clear an
                // existing protection. Continue with the other policies.
                complete = false;
                continue;
            }
            // A host can enable another mitigation after the initial snapshot.
            // Observe current bits even for an already-enabled policy: final
            // readback must catch the loss of protections added during startup.
            // Merge them before any setter can replace the policy's bitmask.
            var current = Read(policy);
            if (!current.HasValue)
            {
                complete = false;
                continue;
            }
            var requested = flags | existing.Value | current.Value;
            requirements.Add((policy, requested));
            // Avoid reapplying permanent flags for initially enabled policies.
            // If an inherited bit disappeared, final readback reports partial.
            if ((existing.Value & flags) == flags || (current.Value & flags) == flags) continue;
            // Preserve protections installed by a parent process or host rather
            // than replacing them with this application's minimum policy.
            complete &= Attempt(() => configureMitigation(policy, requested));
        }
        if (readMitigation is not null)
        {
            // Verify the complete resulting state after every setter has run.
            // A later host change must not hide lost minimum or inherited bits
            // in a policy that was already enabled at the initial snapshot.
            foreach (var (policy, requested) in requirements)
            {
                var actual = Read(policy);
                complete &= actual.HasValue && (actual.Value & requested) == requested;
            }
        }
        return complete ? "enabled" : "partial";
    }
}
