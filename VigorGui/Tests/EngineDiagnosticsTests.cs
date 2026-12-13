using System.IO;
using System.Text;
using VigorGui.Core;
using Xunit;
using Xunit.Abstractions;

namespace VigorGui.Tests;

public sealed class EngineDiagnosticsTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(4096)]
    public async Task FragmentedCrLfDiagnosticsPreserveProgressWarningsAndFinalRecord(int chunkSize)
    {
        var values = new List<ScanProgress>();
        var warnings = new StringBuilder();
        using var reader = new FragmentedReader("ordinary warning\r\n{\"type\":\"progress\",\"scanned\":42}\n{bad json}\r{\"type\":\"progress\",\"scanned\":43}", chunkSize);
        await EngineDiagnostics.DrainAsync(reader, new Collector(values), warnings);
        Assert.Equal([42L, 43L], values.Select(value => value.Scanned));
        Assert.Equal("ordinary warning" + Environment.NewLine + "{bad json}" + Environment.NewLine, warnings.ToString());
    }

    [Fact]
    public async Task OversizedRecordsAreDiscardedAndLaterTelemetryStillArrivesAfterWarningBudgetFills()
    {
        var values = new List<ScanProgress>();
        var warnings = new StringBuilder();
        // This prefix would be valid telemetry if a truncated record were parsed.
        var oversized = "{\"type\":\"progress\",\"scanned\":999}" + new string(' ', EngineDiagnostics.LineLimit);
        using var reader = new FragmentedReader(oversized + "\n" + new string('w', EngineDiagnostics.LineLimit)
            + "\n{\"type\":\"progress\",\"scanned\":1}\n" + oversized, 4096);
        await EngineDiagnostics.DrainAsync(reader, new Collector(values), warnings);
        Assert.Equal(1, Assert.Single(values).Scanned);
        Assert.StartsWith("Scanner diagnostic line exceeded the display limit.", warnings.ToString());
        Assert.Equal(EngineDiagnostics.WarningLimit, warnings.Length);
    }

    [Fact]
    public async Task WarningBoundaryDoesNotSplitUnicodeAndAbsentProgressConsumerIsSupported()
    {
        var warnings = new StringBuilder(new string('w', EngineDiagnostics.WarningLimit - 1));
        using var reader = new FragmentedReader("\U0001f6e1\n{\"type\":\"progress\",\"scanned\":1}", 1);
        await EngineDiagnostics.DrainAsync(reader, null, warnings);
        Assert.Equal(new string('w', EngineDiagnostics.WarningLimit - 1), warnings.ToString());
    }

    [Fact]
    public async Task UnterminatedEightMiBLineUsesBoundedStorageAndIsFullyDrained()
    {
        using var reader = new RepeatingReader(8 * 1024 * 1024);
        var warnings = new StringBuilder();
        // Both readers complete synchronously so this measures one thread's
        // allocations, independently of engine, process and test-runner storage.
        using (var warmup = new StringReader("warmup")) await EngineDiagnostics.DrainAsync(warmup, null, new());
        var before = GC.GetAllocatedBytesForCurrentThread();
        await EngineDiagnostics.DrainAsync(reader, null, warnings);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(0, reader.Remaining);
        Assert.Equal("Scanner diagnostic line exceeded the display limit." + Environment.NewLine, warnings.ToString());
        Assert.True(allocated < 256 * 1024, $"Oversized diagnostic allocated {allocated:N0} bytes.");
        output.WriteLine($"8 MiB diagnostic without a newline: {allocated:N0} B managed allocation; fully drained.");
    }

    private sealed class Collector(List<ScanProgress> values) : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value) => values.Add(value);
    }

    private sealed class FragmentedReader(string text, int chunkSize) : TextReader
    {
        private int offset;
        public override ValueTask<int> ReadAsync(Memory<char> buffer, CancellationToken cancellationToken = default)
        {
            var count = Math.Min(Math.Min(buffer.Length, chunkSize), text.Length - offset);
            text.AsSpan(offset, count).CopyTo(buffer.Span);
            offset += count;
            return ValueTask.FromResult(count);
        }
    }

    private sealed class RepeatingReader(int length) : TextReader
    {
        public int Remaining { get; private set; } = length;
        public override ValueTask<int> ReadAsync(Memory<char> buffer, CancellationToken cancellationToken = default)
        {
            var count = Math.Min(buffer.Length, Remaining);
            buffer.Span[..count].Fill('x');
            Remaining -= count;
            return ValueTask.FromResult(count);
        }
    }
}
