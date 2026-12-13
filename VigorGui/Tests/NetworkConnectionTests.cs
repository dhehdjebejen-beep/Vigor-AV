using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Xunit;

namespace VigorGui.Tests;

public sealed class NetworkConnectionTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RealLoopbackTcpAndUdpEndpointsIncludeExactPortsAddressesAndOwner(bool ipv6)
    {
        var address = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        using var listener = new TcpListener(address, 0);
        listener.Start();
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        using var client = new TcpClient(address.AddressFamily);
        await client.ConnectAsync(address, endpoint.Port).WaitAsync(TimeSpan.FromSeconds(5));
        using var accepted = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(5));
        using var udp = new UdpClient(new IPEndPoint(address, 0));
        var udpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        var clientPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;
        var snapshot = NetworkConnections.Capture();
        Assert.True(snapshot.Complete, string.Join("; ", snapshot.Errors));
        var tcpProtocol = ipv6 ? "TCP6" : "TCP4";
        var row = Assert.Single(snapshot.Connections.Where(row => row.Protocol == tcpProtocol
            && row.LocalPort == clientPort && row.RemotePort == endpoint.Port && row.State == "Established"));
        Assert.Equal((uint)Environment.ProcessId, row.ProcessId);
        using var owner = System.Diagnostics.Process.GetCurrentProcess();
        Assert.Equal(owner.ProcessName, row.ProcessName);
        Assert.NotNull(row.ServiceNames);
        Assert.NotEmpty(snapshot.Services);
        Assert.Equal(address.ToString(), row.LocalAddress);
        Assert.Equal(address.ToString(), row.RemoteAddress);
        Assert.Contains(snapshot.Connections, row => row.Protocol == tcpProtocol && row.LocalPort == endpoint.Port
            && row.State == "Listen" && row.ProcessId == Environment.ProcessId);
        var bound = Assert.Single(snapshot.Connections.Where(row => row.Protocol == (ipv6 ? "UDP6" : "UDP4") && row.LocalPort == udpPort));
        Assert.Equal((uint)Environment.ProcessId, bound.ProcessId);
        Assert.Equal(address.ToString(), bound.LocalAddress);
        Assert.Null(bound.RemoteAddress); Assert.Null(bound.RemotePort); Assert.Equal("Bound", bound.State);
    }

    [Theory]
    [InlineData(true, true, 56)]
    [InlineData(true, false, 24)]
    [InlineData(false, true, 28)]
    [InlineData(false, false, 12)]
    public void TableDecoderChecksBoundsAndUsesNetworkByteOrderAndIpv6Scope(bool tcp, bool ipv6, int rowSize)
    {
        var bytes = new byte[rowSize + 4];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, 1);
        var row = bytes.AsSpan(4);
        var address = IPAddress.Parse(ipv6 ? "fe80::1234" : "192.0.2.42");
        address.GetAddressBytes().CopyTo(row[(ipv6 ? 0 : tcp ? 4 : 0)..]);
        if (ipv6) BinaryPrimitives.WriteUInt32LittleEndian(row[16..], 7);
        BinaryPrimitives.WriteUInt16BigEndian(row[(ipv6 ? 20 : tcp ? 8 : 4)..], 54321);
        BinaryPrimitives.WriteUInt32LittleEndian(row[(rowSize - 4)..], 1234);
        if (tcp)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(row[(ipv6 ? 48 : 0)..], 5);
            BinaryPrimitives.WriteUInt16BigEndian(row[(ipv6 ? 44 : 16)..], 443);
        }
        var decoded = Assert.Single(NetworkConnections.Parse(bytes, tcp, ipv6));
        Assert.Equal(ipv6 ? "fe80::1234%7" : "192.0.2.42", decoded.LocalAddress);
        Assert.Equal(54321, decoded.LocalPort); Assert.Equal(1234u, decoded.ProcessId);
        Assert.Equal(tcp ? 443 : null, decoded.RemotePort);
        Assert.Equal(tcp ? "Established" : "Bound", decoded.State);
        Assert.Throws<InvalidDataException>(() => NetworkConnections.Parse(bytes[..^1], tcp, ipv6));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, uint.MaxValue);
        Assert.Throws<InvalidDataException>(() => NetworkConnections.Parse(bytes, tcp, ipv6));
        Assert.Throws<InvalidDataException>(() => NetworkConnections.Parse([], tcp, ipv6));
        Assert.Empty(NetworkConnections.Parse(new byte[4], tcp, ipv6));
    }

    [Fact]
    public void CancelledCaptureDoesNotStartEnumeration() =>
        Assert.Throws<OperationCanceledException>(() => NetworkConnections.Capture(new CancellationToken(true)));

    [Fact]
    public void GrowingNativeTablesAreRetriedWithTheCorrectFamilyAndOwnerPidClass()
    {
        var calls = new Dictionary<(bool Tcp, uint Family), int>();
        var snapshot = NetworkConnections.Capture(Table(true), Table(false));
        Assert.True(snapshot.Complete);
        Assert.Empty(snapshot.Errors);
        Assert.Equal(new[] { "TCP4", "TCP6", "UDP4", "UDP6" }, snapshot.Connections.Select(row => row.Protocol));
        Assert.All(snapshot.Connections, row => Assert.Equal(42u, row.ProcessId));
        Assert.Equal(4, calls.Count);
        Assert.All(calls.Values, count => Assert.Equal(3, count));

        NetworkConnections.ReadTable Table(bool tcp) =>
            (nint buffer, ref uint size, bool order, uint family, uint tableClass, uint reserved) =>
            {
                Assert.True(order);
                Assert.Contains(family, new uint[] { 2, 23 });
                Assert.Equal(tcp ? 5u : 1u, tableClass);
                Assert.Equal(0u, reserved);
                var key = (tcp, family);
                calls.TryGetValue(key, out var previous);
                calls[key] = previous + 1;
                var rowSize = (tcp, family == 23) switch
                    { (true, true) => 56, (true, false) => 24, (false, true) => 28, _ => 12 };
                if (previous == 0)
                {
                    Assert.Equal(0, buffer);
                    Assert.Equal(0u, size);
                    size = 4;
                    return 122;
                }
                Assert.NotEqual(0, buffer);
                if (previous == 1)
                {
                    Assert.Equal(4u, size);
                    size = (uint)(4 + rowSize);
                    return 122; // A socket appeared between the size query and read.
                }
                Assert.Equal((uint)(4 + rowSize), size);
                var bytes = new byte[size];
                BinaryPrimitives.WriteUInt32LittleEndian(bytes, 1);
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(bytes.Length - 4), 42);
                Marshal.Copy(bytes, 0, buffer, bytes.Length);
                return 0;
            };
    }

    [Theory]
    [InlineData(0, 1)] // Native access failure before allocation.
    [InlineData(1, 1)] // Oversized size query.
    [InlineData(2, 5)] // Continually growing table exhausts the retry budget.
    [InlineData(3, 2)] // Success reports more bytes than the provided buffer.
    [InlineData(4, 2)] // Success reports a truncated header.
    [InlineData(5, 2)] // Success reports too many rows.
    public void NativeFailuresAndResourceLimitsRemainExplicitAndBounded(int scenario, int callsPerTable)
    {
        var calls = 0;
        var snapshot = NetworkConnections.Capture(Read, Read);
        Assert.False(snapshot.Complete);
        Assert.Empty(snapshot.Connections);
        Assert.Equal(4, snapshot.Errors.Count);
        foreach (var protocol in new[] { "TCP4", "TCP6", "UDP4", "UDP6" })
            Assert.Single(snapshot.Errors.Where(error => error.StartsWith(protocol + ": ", StringComparison.Ordinal)));
        Assert.Equal(4 * callsPerTable, calls);

        uint Read(nint buffer, ref uint size, bool order, uint family, uint tableClass, uint reserved)
        {
            calls++;
            if (scenario == 0) return 5;
            if (buffer == 0)
            {
                size = scenario == 1 ? 8 * 1024 * 1024 + 1u : 4u;
                return 122;
            }
            if (scenario == 2) return 122;
            if (scenario == 3) { size++; return 0; }
            if (scenario == 4) { size = 3; return 0; }
            Marshal.WriteInt32(buffer, NetworkConnections.RowLimit + 1);
            return 0;
        }
    }

    [Fact]
    public void FailedFamiliesPreserveSuccessfulRowsAndMarkTheSnapshotIncomplete()
    {
        var snapshot = NetworkConnections.Capture(Read, Read);
        var row = Assert.Single(snapshot.Connections);
        Assert.Equal("UDP6", row.Protocol);
        Assert.Equal(42u, row.ProcessId);
        Assert.False(snapshot.Complete);
        Assert.Equal(3, snapshot.Errors.Count);
        Assert.DoesNotContain(snapshot.Errors, error => error.StartsWith("UDP6:", StringComparison.Ordinal));

        static uint Read(nint buffer, ref uint size, bool order, uint family, uint tableClass, uint reserved)
        {
            if (family != 23 || tableClass != 1) return 5;
            if (buffer == 0) { size = 32; return 122; }
            var bytes = new byte[32];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, 1);
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(28), 42);
            Marshal.Copy(bytes, 0, buffer, bytes.Length);
            return 0;
        }
    }

    [Fact]
    public void CancellationDuringTheNativeSizeQueryStopsBeforeAllocationOrFurtherFamilies()
    {
        using var cancellation = new CancellationTokenSource();
        var calls = 0;
        Assert.Throws<OperationCanceledException>(() => NetworkConnections.Capture(Read, Read, cancellation.Token));
        Assert.Equal(1, calls);

        uint Read(nint buffer, ref uint size, bool order, uint family, uint tableClass, uint reserved)
        {
            calls++;
            Assert.Equal(0, buffer);
            size = 4;
            cancellation.Cancel();
            return 122;
        }
    }

    [Fact]
    public void CancellationDuringTheLastNativeReadPropagatesInsteadOfReturningACompleteSnapshot()
    {
        using var cancellation = new CancellationTokenSource();
        var calls = 0;
        Assert.Throws<OperationCanceledException>(() => NetworkConnections.Capture(Read, Read, cancellation.Token));
        Assert.Equal(8, calls);

        uint Read(nint buffer, ref uint size, bool order, uint family, uint tableClass, uint reserved)
        {
            calls++;
            if (buffer == 0) { size = 4; return 122; }
            Marshal.WriteInt32(buffer, 0);
            if (family == 23 && tableClass == 1) cancellation.Cancel();
            return 0;
        }
    }
}
