using System.Windows.Threading;
using VigorGui.Core;

namespace VigorGui;

/// <summary>Keeps one pending telemetry snapshot and one dispatcher operation,
/// even while the UI is busy. Disposal discards late updates from a finished scan.</summary>
internal sealed class DesktopProgress(Dispatcher dispatcher, Action<ScanProgress> update) : IProgress<ScanProgress>, IDisposable
{
    private readonly object gate = new();
    private ScanProgress? latest;
    private bool scheduled;
    private bool disposed;

    public void Report(ScanProgress value)
    {
        lock (gate)
        {
            if (disposed || dispatcher.HasShutdownStarted) return;
            latest = value;
            if (scheduled) return;
            scheduled = true;
            dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(Deliver));
        }
    }

    private void Deliver()
    {
        lock (gate)
        {
            scheduled = false;
            var snapshot = latest;
            latest = null;
            if (!disposed && snapshot is not null) update(snapshot);
        }
    }

    public void Dispose()
    {
        lock (gate) { disposed = true; latest = null; }
    }
}
