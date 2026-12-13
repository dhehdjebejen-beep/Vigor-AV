using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace VigorGui;

public sealed record ServiceActivity(string Name, string DisplayName, string State, uint ProcessId);
internal sealed record ActivityOwners(IReadOnlyDictionary<uint, string> Processes,
    IReadOnlyList<ServiceActivity> Services, IReadOnlyList<string> Errors);

/// <summary>One bounded, read-only inventory per socket snapshot. Shared service
/// hosts list all matching services; that association is not attribution of a socket.</summary>
internal static class SystemActivity
{
    private const int Limit = 20_000;
    private const uint BufferLimit = 8 * 1024 * 1024;
    internal delegate int ReadServiceTable(nint buffer, uint capacity, out uint needed, out uint count);
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint Type, State, Controls, Win32Exit, ServiceExit, Checkpoint, WaitHint, ProcessId, Flags;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceRow { public nint Name, DisplayName; public ServiceStatus Status; }

    private sealed class ManagerHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private ManagerHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern ManagerHandle OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(nint handle);
    [DllImport("advapi32.dll", EntryPoint = "EnumServicesStatusExW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Enumerate(ManagerHandle manager, int level, uint type, uint state,
        nint buffer, uint capacity, out uint needed, out uint returned, ref uint resume, string? group);

    internal static ActivityOwners Capture(CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var names = new Dictionary<uint, string>();
        var errors = new List<string>();
        var processes = Process.GetProcesses();
        try
        {
            if (processes.Length > Limit) errors.Add("Process inventory reached its limit.");
            foreach (var process in processes.Take(Limit))
            {
                cancellation.ThrowIfCancellationRequested();
                try { names[(uint)process.Id] = process.ProcessName; }
                catch (Exception error) when (error is Win32Exception or InvalidOperationException) { }
            }
        }
        finally { foreach (var process in processes) process.Dispose(); }
        IReadOnlyList<ServiceActivity> services = [];
        try { services = ReadServices(cancellation); }
        catch (Exception error) when (error is Win32Exception or InvalidDataException)
        { errors.Add("Service inventory: " + error.Message); }
        return new(names, services, errors);
    }

    private static IReadOnlyList<ServiceActivity> ReadServices(CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        using var manager = OpenSCManager(null, null, 4); // SC_MANAGER_ENUMERATE_SERVICE
        if (manager.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        return ReadServices(Read, cancellation);

        int Read(nint buffer, uint capacity, out uint needed, out uint count)
        {
            uint resume = 0;
            // SERVICE_WIN32, SERVICE_ACTIVE. Restart after growth so a partial
            // page never becomes a complete snapshot.
            return Enumerate(manager, 0, 0x30, 1, buffer, capacity, out needed, out count, ref resume, null)
                ? 0 : Marshal.GetLastWin32Error();
        }
    }

    // Keep acquisition injectable alongside the real SCM tests. No manager
    // access, service configuration changes or host fixtures are needed here.
    internal static IReadOnlyList<ServiceActivity> ReadServices(ReadServiceTable read, CancellationToken cancellation = default)
    {
        uint capacity = 64 * 1024;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            cancellation.ThrowIfCancellationRequested();
            var buffer = Marshal.AllocHGlobal((int)capacity);
            try
            {
                var code = read(buffer, capacity, out var needed, out var count);
                // Even an empty final page can complete after cancellation.
                cancellation.ThrowIfCancellationRequested();
                if (code != 0)
                {
                    if (code != 234) throw new Win32Exception(code);
                    if (needed == 0 || needed > BufferLimit - capacity) throw new InvalidDataException("Service inventory exceeds its limit.");
                    capacity += needed;
                    continue;
                }
                var stride = Marshal.SizeOf<ServiceRow>();
                if (count > Limit || count > capacity / stride) throw new InvalidDataException("Invalid service row count.");
                var rows = new List<ServiceActivity>((int)count);
                for (var index = 0; index < count; index++)
                {
                    cancellation.ThrowIfCancellationRequested();
                    var row = Marshal.PtrToStructure<ServiceRow>(buffer + index * stride);
                    string Text(nint pointer)
                    {
                        var offset = pointer.ToInt64() - buffer.ToInt64();
                        // Strings must follow the returned structures and fit
                        // entirely inside the allocation supplied to Windows.
                        if (offset < (long)count * stride || offset >= capacity || offset % 2 != 0) throw new InvalidDataException("Invalid service string.");
                        var units = (int)Math.Min(4096, (capacity - offset) / 2);
                        var length = 0;
                        while (length < units && Marshal.ReadInt16(pointer, length * 2) != 0) length++;
                        if (length == units) throw new InvalidDataException("Unterminated service string.");
                        return Marshal.PtrToStringUni(pointer, length)!;
                    }
                    rows.Add(new(Text(row.Name), Text(row.DisplayName), row.Status.State switch
                    { 4 => "Running", 7 => "Paused", 2 => "StartPending", 3 => "StopPending", 5 => "ContinuePending", 6 => "PausePending", _ => "Unknown" }, row.Status.ProcessId));
                }
                return rows.OrderBy(row => row.Name, StringComparer.OrdinalIgnoreCase).ToArray();
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new InvalidDataException("Service inventory kept changing; retry the snapshot.");
    }
}
