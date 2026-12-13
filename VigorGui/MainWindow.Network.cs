using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace VigorGui;

internal sealed record NetworkSocket(bool Udp, IPEndPoint Local, IPEndPoint? Remote, TcpState? State, uint ProcessId);

internal sealed record NetworkConnectionRow(NetworkSocket Socket, string Process) : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    public string Protocol => Socket.Udp ? "UDP" : "TCP";
    internal static bool HasActivePeer(NetworkSocket socket) => !socket.Udp && socket.State == TcpState.Established
        && socket.Remote is { Port: > 0 } peer && !peer.Address.Equals(IPAddress.Any) && !peer.Address.Equals(IPAddress.IPv6Any)
        && !(peer.Address.IsIPv4MappedToIPv6 && peer.Address.MapToIPv4().Equals(IPAddress.Any));
    internal int DisplayPriority => HasActivePeer(Socket) ? 0 : 1;
    public int LocalPort => Socket.Local.Port;
    public string LocalEndpoint => Socket.Local.ToString();
    // Listening sockets have no peer. Windows fills their remote
    // fields with zeroes; presenting those fields suggests a real connection.
    public string RemoteEndpoint => Socket.State is TcpState.Listen
        ? "—" : Socket.Remote?.ToString() ?? "—";
    public uint ProcessId => Socket.ProcessId;
    public string ProcessName => Process.Length == 0 ? UiText.Current["NetworkProcessUnavailable"] : Process;
    public string State => Socket.State is { } state
        ? UiText.Current["TcpState" + (Enum.IsDefined(state) ? state : TcpState.Unknown)] : "—";

    // A refresh creates new rows. State and process-name availability can
    // change while the same socket remains open; endpoints include IPv6 scope.
    internal bool SameSocket(NetworkConnectionRow other) => Socket.Udp == other.Socket.Udp
        && ProcessId == other.ProcessId && Socket.Local.Equals(other.Socket.Local)
        && Equals(Socket.Remote, other.Socket.Remote);

    internal void RefreshLanguage()
    {
        PropertyChanged?.Invoke(this, new(nameof(ProcessName)));
        PropertyChanged?.Invoke(this, new(nameof(State)));
    }
}

/// <summary>Read-only Windows owner tables. Does not resolve peers or open connections.</summary>
internal static class NetworkSnapshotReader
{
    private const uint InsufficientBuffer = 122;
    private const int BufferLimit = 1024 * 1024;

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetExtendedTcpTable([Out] byte[]? table, ref uint size,
        [MarshalAs(UnmanagedType.Bool)] bool order, int family, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetExtendedUdpTable([Out] byte[]? table, ref uint size,
        [MarshalAs(UnmanagedType.Bool)] bool order, int family, int tableClass, uint reserved);

    internal static IEnumerable<NetworkSocket> Read(bool udp, CancellationToken token) =>
        ReadTable(2, udp, token).Concat(ReadTable(23, udp, token));

    internal static IEnumerable<NetworkSocket> ReadTable(int family, bool udp, CancellationToken token)
    {
        if (family is not (2 or 23)) throw new ArgumentOutOfRangeException(nameof(family));
        token.ThrowIfCancellationRequested();
        uint size = 0;
        uint Query(byte[]? buffer) => udp
            ? GetExtendedUdpTable(buffer, ref size, true, family, 1, 0) // UDP_TABLE_OWNER_PID
            : GetExtendedTcpTable(buffer, ref size, true, family, 5, 0); // TCP_TABLE_OWNER_PID_ALL
        var status = Query(null);
        // The table can grow between queries. Retry with a bounded buffer;
        // persistent churn is unavailable evidence, never a complete snapshot.
        for (var attempt = 0; attempt < 3; attempt++)
        {
            token.ThrowIfCancellationRequested();
            if (status != InsufficientBuffer && status != 0) throw new Win32Exception((int)status);
            if (size is < 4 or > BufferLimit) throw new InvalidDataException("Network table exceeds the snapshot limit.");
            var bytes = new byte[size];
            status = Query(bytes);
            if (status == InsufficientBuffer) continue;
            if (status != 0) throw new Win32Exception((int)status);
            if (size > bytes.Length || size < 4) throw new InvalidDataException("Invalid network table size.");
            var rowSize = udp ? family == 2 ? 12 : 28 : family == 2 ? 24 : 56;
            var count = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
            if (count > (size - 4) / rowSize) throw new InvalidDataException("Truncated network table.");
            // Decode lazily from the bounded native buffer. The presentation
            // formatter stops after 257 entries before resolving further PIDs;
            // raw callers can still locate a socket beyond that display limit.
            for (var index = 0; index < count; index++)
            {
                token.ThrowIfCancellationRequested();
                yield return Decode(bytes, 4 + index * rowSize, family, udp);
            }
            yield break;
        }
        throw new Win32Exception((int)status);
    }

    internal static NetworkSocket Decode(byte[] bytes, int offset, int family, bool udp)
    {
        var ipv6 = family == 23;
        if (!ipv6 && family != 2) throw new ArgumentOutOfRangeException(nameof(family));
        var rowSize = udp ? ipv6 ? 28 : 12 : ipv6 ? 56 : 24;
        if (offset < 0 || offset > bytes.Length - rowSize) throw new InvalidDataException("Truncated network row.");
        var row = bytes.AsSpan(offset, rowSize);
        var localAddress = ipv6 ? new IPAddress(row[..16], BinaryPrimitives.ReadUInt32LittleEndian(row[16..]))
            : new IPAddress(row.Slice(udp ? 0 : 4, 4));
        var localPort = BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 20 : udp ? 4 : 8)..]);
        IPEndPoint? remote = null;
        TcpState? state = null;
        if (!udp)
        {
            var remoteAddress = ipv6 ? new IPAddress(row.Slice(24, 16), BinaryPrimitives.ReadUInt32LittleEndian(row[40..]))
                : new IPAddress(row.Slice(12, 4));
            remote = new(remoteAddress, BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 44 : 16)..]));
            state = (TcpState)BinaryPrimitives.ReadUInt32LittleEndian(row[(ipv6 ? 48 : 0)..]);
        }
        return new(udp, new(localAddress, localPort), remote, state,
            BinaryPrimitives.ReadUInt32LittleEndian(row[(rowSize - 4)..]));
    }

    internal static string Format(NetworkSocket socket, IDictionary<uint, string> processes)
    {
        if (!processes.TryGetValue(socket.ProcessId, out var name))
        {
            name = "";
            try
            {
                if (socket.ProcessId != 0)
                {
                    using var process = Process.GetProcessById(checked((int)socket.ProcessId));
                    name = FileInspectorWindow.DisplayIdentity(process.ProcessName);
                }
            }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException or Win32Exception
                or OverflowException or System.Security.SecurityException) { }
            processes[socket.ProcessId] = name;
        }
        var endpoints = socket.Udp ? $"UDP  {socket.Local}" : $"TCP  {socket.Local}  →  {socket.Remote}  {socket.State}";
        return $"{endpoints}  | PID {socket.ProcessId}" + (name.Length == 0 ? "" : " · " + name);
    }
}
