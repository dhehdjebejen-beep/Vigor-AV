using System.Windows.Threading;
using VigorGui.Core;
using Xunit;

namespace VigorGui.Tests;

public sealed class DesktopProgressTests
{
    [Fact]
    public void BurstTelemetryRetainsOneCallbackYieldsToInputAndDropsLateUpdates()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            var dispatcher = Dispatcher.CurrentDispatcher;
            try
            {
                var delivered = new List<long>();
                var posted = 0;
                dispatcher.Hooks.OperationPosted += (_, _) => posted++;
                using var progress = new DesktopProgress(dispatcher, value => delivered.Add(value.Scanned));
                for (var i = 0; i < 100_000; i++) progress.Report(new ScanProgress { Scanned = i });
                Assert.Equal(1, posted);
                Assert.Empty(delivered);
                var inputBeforeTelemetry = false;
                dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(() => inputBeforeTelemetry = delivered.Count == 0));
                Pump(dispatcher);
                Assert.True(inputBeforeTelemetry);
                Assert.Equal([99_999L], delivered);
                progress.Report(new ScanProgress { Scanned = 100_000 });
                Pump(dispatcher);
                Assert.Equal([99_999L, 100_000L], delivered);
                progress.Report(new ScanProgress { Scanned = 100_001 });
                progress.Dispose();
                progress.Report(new ScanProgress { Scanned = 100_002 });
                Pump(dispatcher);
                Assert.Equal([99_999L, 100_000L], delivered);
            }
            catch (Exception error) { failure = error; }
            finally { dispatcher.InvokeShutdown(); }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(10)), "Telemetry dispatcher timed out.");
        Assert.Null(failure);
    }

    private static void Pump(Dispatcher dispatcher)
    {
        var frame = new DispatcherFrame();
        dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() => frame.Continue = false));
        Dispatcher.PushFrame(frame);
    }
}
