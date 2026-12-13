using System.Buffers.Binary;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace VigorGui;

public sealed record NetworkConnection(string Protocol, string LocalAddress, int LocalPort,
    string? RemoteAddress, int? RemotePort, string State, uint ProcessId,
    string? ProcessName = null, IReadOnlyList<string>? ServiceNames = null);
public sealed record NetworkSnapshot(DateTimeOffset CapturedAt, IReadOnlyList<NetworkConnection> Connections,
    IReadOnlyList<string> Errors)
{
    public bool Complete => Errors.Count == 0;
    public IReadOnlyList<ServiceActivity> Services { get; init; } = [];
}

/// <summary>Read-only owner-PID socket inventory. No DNS, probes, process memory inspection
/// or reputation inference; UDP rows describe bound endpoints, not peers.</summary>
public static class NetworkConnections
{
    private const int BufferLimit = 8 * 1024 * 1024;
    internal const int RowLimit = 20_000;
    internal delegate uint ReadTable(nint buffer, ref uint size,
        [MarshalAs(UnmanagedType.Bool)] bool order, uint family, uint tableClass, uint reserved);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetExtendedTcpTable(nint buffer, ref uint size,
        [MarshalAs(UnmanagedType.Bool)] bool order, uint family, uint tableClass, uint reserved);
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetExtendedUdpTable(nint buffer, ref uint size,
        [MarshalAs(UnmanagedType.Bool)] bool order, uint family, uint tableClass, uint reserved);

    public static NetworkSnapshot Capture(CancellationToken cancellationToken = default)
    {
        var snapshot = Capture(GetExtendedTcpTable, GetExtendedUdpTable, cancellationToken);
        return WithOwners(snapshot, SystemActivity.Capture(cancellationToken));
    }

    internal static NetworkSnapshot WithOwners(NetworkSnapshot snapshot, ActivityOwners owners)
    {
        var services = owners.Services.Where(service => service.ProcessId != 0).GroupBy(service => service.ProcessId)
            .ToDictionary(group => group.Key, group => (IReadOnlyList<string>)group.Select(service => service.Name)
                .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToArray());
        return snapshot with
        {
            Connections = snapshot.Connections.Select(row => row with
            { ProcessName = owners.Processes.GetValueOrDefault(row.ProcessId), ServiceNames = services.GetValueOrDefault(row.ProcessId) ?? [] }).ToArray(),
            Services = owners.Services,
            Errors = snapshot.Errors.Concat(owners.Errors).ToArray()
        };
    }

    // Keep native table acquisition injectable so growth, failures and resource
    // limits can be verified deterministically alongside real socket tests.
    internal static NetworkSnapshot Capture(ReadTable readTcp, ReadTable readUdp,
        CancellationToken cancellationToken = default)
    {
        var captured = DateTimeOffset.UtcNow;
        var connections = new List<NetworkConnection>();
        var errors = new List<string>();
        foreach (var tcp in new[] { true, false })
        foreach (var ipv6 in new[] { false, true })
        {
            cancellationToken.ThrowIfCancellationRequested();
            try { connections.AddRange(Read(tcp ? readTcp : readUdp, tcp, ipv6, cancellationToken)); }
            catch (Exception error) when (error is Win32Exception or InvalidDataException)
            { errors.Add($"{(tcp ? "TCP" : "UDP")}{(ipv6 ? 6 : 4)}: {error.Message}"); }
        }
        return new(captured, connections.OrderBy(row => row.Protocol, StringComparer.Ordinal)
            .ThenBy(row => row.ProcessId).ThenBy(row => row.LocalAddress, StringComparer.Ordinal)
            .ThenBy(row => row.LocalPort).ThenBy(row => row.RemoteAddress, StringComparer.Ordinal)
            .ThenBy(row => row.RemotePort).ToArray(), errors);
    }

    private static IReadOnlyList<NetworkConnection> Read(ReadTable read, bool tcp, bool ipv6, CancellationToken cancellation)
    {
        uint size = 0;
        var family = ipv6 ? 23u : 2u;
        var tableClass = tcp ? 5u : 1u; // OWNER_PID_ALL / UDP_OWNER_PID
        var status = read(0, ref size, true, family, tableClass, 0);
        for (var attempt = 0; attempt < 4; attempt++)
        {
            cancellation.ThrowIfCancellationRequested();
            if (status != 122 && status != 0) throw new Win32Exception((int)status);
            if (size is < 4 or > BufferLimit) throw new InvalidDataException("Socket table exceeds the buffer limit.");
            var capacity = (int)size;
            var buffer = Marshal.AllocHGlobal(capacity);
            try
            {
                status = read(buffer, ref size, true, family, tableClass, 0);
                cancellation.ThrowIfCancellationRequested();
                if (status == 122) continue; // table grew between the two calls
                if (status != 0) throw new Win32Exception((int)status);
                if (size > capacity) throw new InvalidDataException("Invalid socket table length.");
                var bytes = new byte[size];
                Marshal.Copy(buffer, bytes, 0, bytes.Length);
                return Parse(bytes, tcp, ipv6);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new InvalidDataException("Socket table kept changing; retry the snapshot.");
    }

    internal static IReadOnlyList<NetworkConnection> Parse(ReadOnlySpan<byte> bytes, bool tcp, bool ipv6)
    {
        var rowSize = (tcp, ipv6) switch { (true, true) => 56, (true, false) => 24, (false, true) => 28, _ => 12 };
        if (bytes.Length < 4) throw new InvalidDataException("Truncated socket table.");
        var count = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        if (count > RowLimit || count > (bytes.Length - 4) / rowSize)
            throw new InvalidDataException("Invalid socket table row count.");
        var rows = new List<NetworkConnection>((int)count);
        for (var index = 0; index < count; index++)
        {
            var row = bytes.Slice(4 + index * rowSize, rowSize);
            var local = ipv6 ? new IPAddress(row[..16], BinaryPrimitives.ReadUInt32LittleEndian(row[16..]))
                : new IPAddress(row.Slice(tcp ? 4 : 0, 4));
            var portOffset = ipv6 ? 20 : tcp ? 8 : 4;
            var localPort = BinaryPrimitives.ReadUInt16BigEndian(row[portOffset..]);
            IPAddress? remote = tcp ? ipv6 ? new IPAddress(row.Slice(24, 16), BinaryPrimitives.ReadUInt32LittleEndian(row[40..]))
                : new IPAddress(row.Slice(12, 4)) : null;
            int? remotePort = tcp ? BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 44 : 16)..]) : null;
            var state = tcp ? BinaryPrimitives.ReadUInt32LittleEndian(row[(ipv6 ? 48 : 0)..]) : 0;
            var stateName = !tcp ? "Bound" : state is >= 1 and <= 12 ? ((TcpState)state).ToString() : "Unknown";
            rows.Add(new((tcp ? "TCP" : "UDP") + (ipv6 ? "6" : "4"), local.ToString(), localPort,
                remote?.ToString(), remotePort, stateName, BinaryPrimitives.ReadUInt32LittleEndian(row[(rowSize - 4)..])));
        }
        return rows;
    }
}
