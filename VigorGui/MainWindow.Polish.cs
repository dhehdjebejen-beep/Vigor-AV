using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Security.Principal;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;

namespace VigorGui;

public partial class MainWindow
{
    private void RefreshVaultInventory()
    {
        if (VaultGrid.ItemsSource is not System.Collections.IEnumerable entries) return;
        long count = 0, bytes = 0, unavailable = 0;
        foreach (var value in entries)
        {
            if (value is not VigorGui.Core.VaultEntry entry) continue;
            count++;
            if (entry.Error is not null) { unavailable++; continue; }
            // Metadata comes from an untrusted container; keep the UI total bounded.
            bytes += Math.Min(Math.Max(0, entry.Size), long.MaxValue - bytes);
        }
        VaultInventoryText.Text = unavailable == 0 ? UiText.Current.Format("VaultInventory", CompactCount(count), bytes)
            : UiText.Current.Format("VaultInventoryPartial", CompactCount(count), unavailable, bytes);
        VaultInventoryText.Foreground = (System.Windows.Media.Brush)FindResource(unavailable == 0 ? "Accent" : "Warning");
    }

    private IReadOnlyList<NetworkConnectionRow>? networkSource;
    private ICollectionView? networkView;
    private string networkQuery = "";
    private string networkLanguage = "";
    private bool networkActiveOnly;
    internal Func<bool> IsAdministrator { get; set; } = () =>
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    };
    internal Action<ProcessStartInfo> LaunchSystemTool { get; set; } = info =>
    {
        using var process = Process.Start(info);
        if (process is null) throw new InvalidOperationException("Process could not be started.");
    };

    private void RunAsAdministrator(object sender, RoutedEventArgs e)
    {
        if (Busy || closed || integrityFailed) return;
        try
        {
            if (IsAdministrator()) { Notify(UiText.Current["AlreadyElevated"]); return; }
            // Only our own executable is elevated. Targets and report contents
            // never become command text. Retain this window and its report.
            LaunchSystemTool(new(Environment.ProcessPath ?? throw new InvalidOperationException())
            {
                UseShellExecute = true, Verb = "runas", WorkingDirectory = engine.ApplicationDirectory
            });
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1223) { Notify(UiText.Current["ElevationCancelled"]); }
        catch (Exception error) when (IsOperational(error) || error is Win32Exception)
        { Notify(UiText.Current["ElevationFailed"]); }
    }

    internal static bool NetworkMatches(NetworkConnectionRow connection, string query)
    {
        query = query.Trim();
        return query.Length == 0
            || connection.ProcessName.Contains(query, StringComparison.OrdinalIgnoreCase)
            || connection.ProcessId.ToString(CultureInfo.InvariantCulture).Contains(query, StringComparison.OrdinalIgnoreCase)
            || connection.Protocol.Contains(query, StringComparison.OrdinalIgnoreCase)
            || connection.LocalEndpoint.Contains(query, StringComparison.OrdinalIgnoreCase)
            || connection.RemoteEndpoint.Contains(query, StringComparison.OrdinalIgnoreCase)
            || connection.State.Contains(query, StringComparison.OrdinalIgnoreCase);
    }

    private void NetworkSearchChanged(object sender, TextChangedEventArgs e) => RefreshNetworkView();
    private void NetworkActiveOnlyChanged(object sender, RoutedEventArgs e) => RefreshNetworkView();

    private void ResetNetworkFilters(object sender, RoutedEventArgs e)
    {
        NetworkActiveOnlyBox.IsChecked = false;
        NetworkSearchBox.Clear();
        NetworkSearchBox.Focus();
    }

    private void RefreshNetworkView()
    {
        if (NetworkGrid is null) return;
        var query = NetworkSearchBox.Text.Trim();
        var activeOnly = NetworkActiveOnlyBox?.IsChecked == true;
        var queryChanged = !string.Equals(networkQuery, query, StringComparison.OrdinalIgnoreCase)
            || networkActiveOnly != activeOnly;
        networkActiveOnly = activeOnly;
        networkQuery = query;
        var source = diagnostics?.Network?.Connections ?? [];
        if (!ReferenceEquals(networkSource, source))
        {
            var selected = NetworkGrid.SelectedItem as NetworkConnectionRow;
            // Release WPF's old row before selecting from the new snapshot.
            NetworkGrid.SelectedItem = null;
            networkSource = source;
            // Own the view so filtering never mutates the audit snapshot.
            networkView = DesktopTableView.Replace(NetworkGrid, source.OrderBy(row => row.DisplayPriority).ToList(),
                value => value is NetworkConnectionRow connection
                    && (!networkActiveOnly || NetworkConnectionRow.HasActivePeer(connection.Socket))
                    && NetworkMatches(connection, networkQuery));
            NetworkTopProcesses.ItemsSource = TopNetworkProcesses(source);
            NetworkOwnersLabel.Visibility = source.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            if (selected is not null)
                NetworkGrid.SelectedItem = networkView.Cast<NetworkConnectionRow>().FirstOrDefault(selected.SameSocket);
        }
        else if (queryChanged || networkLanguage != UiText.Current.Language && (networkQuery.Length != 0
            || networkView?.SortDescriptions.Any(sort => sort.PropertyName is nameof(NetworkConnectionRow.ProcessName)
                or nameof(NetworkConnectionRow.State)) == true))
        {
            var selected = NetworkGrid.SelectedItem;
            networkView?.Refresh();
            if (selected is not null && networkView?.Contains(selected) == true) NetworkGrid.SelectedItem = selected;
        }
        if (networkLanguage != UiText.Current.Language)
            NetworkTopProcesses.Items.Refresh();
        networkLanguage = UiText.Current.Language;
        var count = networkView?.Cast<object>().Count() ?? 0;
        var noMatches = count == 0 && source.Count > 0;
        ResetNetworkFiltersButton.Visibility = noMatches ? Visibility.Visible : Visibility.Collapsed;
        NetworkCountText.Text = noMatches ? UiText.Current["NetworkNoMatches"]
            : UiText.Current.Format("NetworkCount", count, source.Count);
        ExportNetworkLogButton.IsEnabled = diagnostics?.Network is not null && !exportingNetworkLog;
    }

    // Count owners in the retained, bounded snapshot only. No polling, DNS,
    // process reads or log writes take place while filtering the table.
    internal static IReadOnlyList<NetworkProcessCount> TopNetworkProcesses(IEnumerable<NetworkConnectionRow> rows) => rows
        .GroupBy(row => row.ProcessId)
        .Select(group => new NetworkProcessCount(group.Key, group.First().Process, group.Count()))
        .OrderByDescending(owner => owner.Count).ThenBy(owner => owner.ProcessId).Take(5).ToArray();
}

internal sealed record NetworkProcessCount(uint ProcessId, string Name, int Count)
{
    public string ProcessName => Name.Length == 0 ? UiText.Current["NetworkProcessUnavailable"] : Name;
    public string Label => $"{ProcessName} · PID {ProcessId}";
}
