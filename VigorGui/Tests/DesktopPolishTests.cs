using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class DesktopPolishTests
{
    [Fact]
    public void NetworkSelectionTracksSocketEndpointsAndOwnerAcrossStateAndNameChanges()
    {
        var socket = new NetworkSocket(false, new(IPAddress.Loopback, 1234), new(IPAddress.Loopback, 443), TcpState.Established, 42);
        var selected = new NetworkConnectionRow(socket, "ordinary-process");
        Assert.True(selected.SameSocket(new(socket with { State = TcpState.CloseWait }, "")));
        foreach (var different in new[]
        {
            socket with { Udp = true }, socket with { ProcessId = 43 },
            socket with { Local = new(IPAddress.Loopback, 1235) },
            socket with { Local = new(IPAddress.Any, 1234) },
            socket with { Remote = new(IPAddress.Loopback, 444) },
            socket with { Remote = new(IPAddress.IPv6Loopback, 443) },
            socket with { Remote = null }
        }) Assert.False(selected.SameSocket(new(different, selected.Process)));

        var scoped = new NetworkSocket(true, new(IPAddress.Parse("fe80::1234%12"), 5353), null, null, 42);
        var datagram = new NetworkConnectionRow(scoped, "");
        Assert.True(datagram.SameSocket(new(scoped with { }, "ordinary-process")));
        Assert.False(datagram.SameSocket(new(scoped with { Local = new(IPAddress.Parse("fe80::1234%13"), 5353) }, "")));
    }

    [Fact]
    public void ExclusionSelectionPreservesOrderNormalizesPathsAndEnforcesTheLimitAtomically()
    {
        using var fixture = new FixtureDirectory();
        var directory = Path.Combine(fixture.Path, "папка");
        var file = Path.Combine(directory, "ordinary.txt");
        Assert.Equal(new[] { directory, file }, MainWindow.MergeExclusions([directory + "\\"],
            [directory.ToUpperInvariant(), @"\\?\" + directory, file]));
        var root = Path.GetPathRoot(directory)!;
        Assert.Equal(new[] { root }, MainWindow.MergeExclusions([root], [root]));
        var maximum = Enumerable.Range(0, 256).Select(index => Path.Combine(directory, index.ToString())).ToArray();
        Assert.Equal(maximum, MainWindow.MergeExclusions(maximum, maximum));
        Assert.Throws<ArgumentException>(() => MainWindow.MergeExclusions(maximum, [file]));
        Assert.Throws<ArgumentException>(() => MainWindow.MergeExclusions([directory], ["bad\0path"]));
        Assert.Equal(256, maximum.Length);
    }

    [Fact]
    public void NetworkTableRetainsTypedIpv6EndpointsOwnersAndBoundedRows()
    {
        var tcp = new NetworkSocket(false, new(IPAddress.IPv6Loopback, 1234), new(IPAddress.IPv6Loopback, 443), TcpState.Established, 42);
        var udp = new NetworkSocket(true, new(IPAddress.Parse("fe80::1234%12"), 5353), null, null, uint.MaxValue);
        var processes = new Dictionary<uint, string> { [42] = "inert-test", [uint.MaxValue] = "" };
        var snapshot = SystemDiagnostics.FormatConnections([tcp, udp], processes, CancellationToken.None);
        Assert.Equal("NetworkCaptured", snapshot.StateKey);
        Assert.Equal(2, snapshot.Connections.Count);
        var first = snapshot.Connections[0];
        Assert.Equal("TCP", first.Protocol);
        Assert.Equal("[::1]:1234", first.LocalEndpoint);
        Assert.Equal("[::1]:443", first.RemoteEndpoint);
        Assert.Equal(42u, first.ProcessId);
        Assert.Equal("inert-test", first.ProcessName);
        Assert.Equal(UiText.Current["TcpStateEstablished"], first.State);
        var second = snapshot.Connections[1];
        Assert.Equal("UDP", second.Protocol);
        Assert.Equal("[fe80::1234%12]:5353", second.LocalEndpoint);
        Assert.Equal("—", second.RemoteEndpoint);
        Assert.Equal("—", second.State);
        Assert.Equal(UiText.Current["NetworkProcessUnavailable"], second.ProcessName);
        var limited = SystemDiagnostics.FormatConnections(Enumerable.Repeat(tcp, 100_000), processes, CancellationToken.None);
        Assert.Equal("DiagnosticsLimited", limited.StateKey);
        Assert.InRange(limited.Connections.Count, 1, 256);
        Assert.Equal(limited.Evidence.Count(character => character == '\n'), limited.Connections.Count);
        Assert.True(limited.Evidence.Length <= SystemDiagnostics.OutputLimit);
        var empty = SystemDiagnostics.FormatConnections([], processes, CancellationToken.None);
        Assert.Equal("NetworkEmpty", empty.DetailKey);
        Assert.Empty(empty.Connections);
        using var cancellation = new CancellationTokenSource(); cancellation.Cancel();
        Assert.Throws<OperationCanceledException>(() => SystemDiagnostics.FormatConnections([tcp], processes, cancellation.Token));
    }

    [Fact]
    public void ListeningTcpRowsShowTheLocalInterfaceWithoutInventingAPeer()
    {
        foreach (var address in new[] { IPAddress.Any, IPAddress.IPv6Any })
        {
            var socket = new NetworkSocket(false, new(address, 8080), new(address, 0), TcpState.Listen, 42);
            var row = new NetworkConnectionRow(socket, "ordinary-listener");
            Assert.Equal(socket.Local.ToString(), row.LocalEndpoint);
            Assert.Equal("—", row.RemoteEndpoint);
            Assert.True(MainWindow.NetworkMatches(row, socket.Local.ToString()));
            Assert.True(MainWindow.NetworkMatches(row, "8080"));
            Assert.Equal(socket.Remote!.ToString(), (row with { Socket = socket with { State = TcpState.Established } }).RemoteEndpoint);
        }
    }
}
