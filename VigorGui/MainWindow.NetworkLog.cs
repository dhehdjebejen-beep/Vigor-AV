using System.IO;
using System.Text.Json;
using System.Windows;
using VigorGui.Core;

namespace VigorGui;

public partial class MainWindow
{
    private bool exportingNetworkLog;

    private async void ExportNetworkLog(object sender, RoutedEventArgs e)
    {
        if (closed || exportingNetworkLog || diagnostics is not { Network: { } network } snapshot) return;
        try
        {
            var path = dialogs.ChooseNetworkLogPath(this);
            if (path is null) return;
            // Retain this exact captured snapshot even if an audit finishes
            // while the save picker or the asynchronous write is open.
            exportingNetworkLog = true;
            ExportNetworkLogButton.IsEnabled = false;
            await NetworkLog.WriteAsync(path, snapshot.CompletedAt, network);
            if (!closed) Notify(UiText.Current["NetworkLogSaved"]);
        }
        catch (Exception error) when (IsOperational(error) || error is System.ComponentModel.Win32Exception)
        { if (!closed) Notify(UiText.Current["NetworkLogFailed"]); }
        finally
        {
            exportingNetworkLog = false;
            if (!closed) RefreshNetworkView();
        }
    }
}

internal static class NetworkLog
{
    internal static string Serialize(DateTimeOffset capturedAt, DiagnosticResult snapshot) => JsonSerializer.Serialize(new
    {
        SchemaVersion = 1,
        CapturedAt = capturedAt,
        Complete = snapshot.StateKey == "NetworkCaptured",
        Status = snapshot.StateKey,
        // Export the complete retained snapshot, independent of UI filters.
        Connections = snapshot.Connections.OrderBy(row => row.DisplayPriority).Select(row => new
        {
            row.Protocol, row.LocalEndpoint, row.RemoteEndpoint, row.ProcessId,
            ProcessName = row.Process,
            State = row.Socket.State?.ToString()
        })
    }, WireJson.Options);

    internal static async Task WriteAsync(string path, DateTimeOffset capturedAt, DiagnosticResult snapshot)
    {
        var staging = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await using (var file = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                4096, FileOptions.Asynchronous))
            await using (var writer = new StreamWriter(file))
                await writer.WriteAsync(Serialize(capturedAt, snapshot));
            File.Move(staging, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(staging)) File.Delete(staging);
        }
    }
}
