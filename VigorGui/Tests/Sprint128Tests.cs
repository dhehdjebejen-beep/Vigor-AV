using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class Sprint128Tests
{
    [Fact]
    public void ActivePeersPrecedeListenersAndUdpWithoutInventingRemoteAddresses()
    {
        var listener = Row(TcpState.Listen, IPAddress.Any, 0);
        var udp = listener with { Socket = listener.Socket with { Udp = true, State = null, Remote = null } };
        var peer = Row(TcpState.Established, IPAddress.Parse("2001:db8::42"), 443);
        var rows = new[] { listener, udp, peer };
        Assert.Equal(new[] { peer, listener, udp }, rows.OrderBy(row => row.DisplayPriority));
        Assert.Equal("—", listener.RemoteEndpoint);
        Assert.Equal("—", udp.RemoteEndpoint);
        foreach (var invalid in new[] { IPAddress.Any, IPAddress.IPv6Any })
            Assert.Equal(1, Row(TcpState.Established, invalid, 443).DisplayPriority);
        Assert.Equal(1, Row(TcpState.Established, IPAddress.Loopback, 0).DisplayPriority);
        Assert.Equal(1, (peer with { Socket = peer.Socket with { State = TcpState.CloseWait } }).DisplayPriority);
        Assert.Equal(listener, rows[0]);
    }

    [Theory]
    [InlineData("NetworkCaptured", true)]
    [InlineData("DiagnosticsLimited", false)]
    [InlineData("DiagnosticsUnavailable", false)]
    public void IpLogPreservesCaptureScopeEndpointIdentityAndUntrustedNames(string status, bool complete)
    {
        var captured = DateTimeOffset.Parse("2026-12-09T10:11:12+03:00");
        var listener = Row(TcpState.Listen, IPAddress.Any, 0);
        var peer = Row(TcpState.Established, IPAddress.Parse("fe80::1234%12"), 443) with { Process = "имя\n\"<process>" };
        var snapshot = new DiagnosticResult(status, "", "") { Connections = [listener, peer] };
        using var json = JsonDocument.Parse(NetworkLog.Serialize(captured, snapshot));
        var root = json.RootElement;
        Assert.Equal(captured, root.GetProperty("captured_at").GetDateTimeOffset());
        Assert.Equal(complete, root.GetProperty("complete").GetBoolean());
        Assert.Equal(status, root.GetProperty("status").GetString());
        var rows = root.GetProperty("connections");
        Assert.Equal(2, rows.GetArrayLength());
        Assert.Equal("[fe80::1234%12]:443", rows[0].GetProperty("remote_endpoint").GetString());
        Assert.Equal(peer.Process, rows[0].GetProperty("process_name").GetString());
        Assert.Equal("Established", rows[0].GetProperty("state").GetString());
        Assert.Equal("—", rows[1].GetProperty("remote_endpoint").GetString());
        Assert.Same(listener, snapshot.Connections[0]);
    }

    [Fact]
    public async Task IpLogReplacesAReviewedFileAndCleansStagingAfterWriteFailure()
    {
        using var fixture = new FixtureDirectory();
        var path = fixture.Write("ip.json", "previous log");
        var snapshot = new DiagnosticResult("NetworkCaptured", "NetworkEmpty", "");
        await NetworkLog.WriteAsync(path, DateTimeOffset.UtcNow, snapshot);
        using var json = JsonDocument.Parse(File.ReadAllText(path));
        Assert.Empty(json.RootElement.GetProperty("connections").EnumerateArray());
        var directory = Path.Combine(fixture.Path, "existing-directory");
        Directory.CreateDirectory(directory);
        var failure = await Record.ExceptionAsync(() => NetworkLog.WriteAsync(directory, DateTimeOffset.UtcNow, snapshot));
        Assert.True(failure is IOException or UnauthorizedAccessException, failure?.ToString());
        Assert.Empty(Directory.GetFiles(fixture.Path, "*.tmp"));
    }

    [Fact]
    public void RussianVaultEvidenceLocalizesGeneratedCopyAndKeepsOriginalDataSearchable()
    {
        var file = new FileResult { Intelligence = new()
        {
            Sections = [new() { Name = ".text", Size = 32, Entropy = 1.25 }],
            Disassembly = [new() { Format = "PE", Architecture = "x64", InstructionCount = 3, BasicBlockCount = 2, ControlFlowEdges = 1 }],
            CertificateSha256 = [new string('a', 64)],
            Iocs = new() { Decoded = [new() { Transform = "base64", Depth = 1, Parent = 0, Text = "original evidence" }] }
        } };
        var before = JsonSerializer.Serialize(file, WireJson.Options);
        var ru = EvidenceText.Parsers(file, "Нет данных", language: "ru");
        Assert.Contains("32 байт", ru);
        Assert.Contains("1,250", ru);
        Assert.Contains("3 инструкций · 2 блоков · 1 рёбер", ru);
        Assert.Contains("SHA-256 сертификата", ru);
        foreach (var leak in new[] { "bytes", "instructions", "blocks", "edges", "Certificate" }) Assert.DoesNotContain(leak, ru);
        var iocs = EvidenceText.Iocs(file.Intelligence, "Нет данных", language: "ru");
        Assert.Contains("глубина 1 · родительский блок 0", iocs);
        Assert.Contains("original evidence", iocs);
        Assert.DoesNotContain("depth", iocs);
        Assert.DoesNotContain("parent", iocs);
        Assert.Contains("instructions", EvidenceText.Parsers(file, "None", language: "en"));
        var russianHtml = ReportExporter.Render(new() { Files = [file] }, "ru");
        Assert.Contains(System.Net.WebUtility.HtmlEncode("SHA-256 сертификата"), russianHtml);
        Assert.DoesNotContain("Certificate SHA-256", russianHtml);
        Assert.Contains("depth 1", EvidenceText.Iocs(file.Intelligence, "None", language: "en"));
        Assert.Contains(".text", EvidenceText.Parsers(file, "None", query: ".text", language: "ru"));
        Assert.Equal(before, JsonSerializer.Serialize(file, WireJson.Options));
        using var cancellation = new CancellationTokenSource(); cancellation.Cancel();
        Assert.Throws<OperationCanceledException>(() => EvidenceText.Parsers(file, "None", cancellation: cancellation.Token, language: "ru"));
    }

    private static NetworkConnectionRow Row(TcpState state, IPAddress address, int port) => new(
        new(false, new(IPAddress.Loopback, 1234), new(address, port), state, 42), "ordinary-process");
}
