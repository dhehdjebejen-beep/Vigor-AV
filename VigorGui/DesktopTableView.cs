using System.Collections;
using System.Windows.Controls;
using System.Windows.Data;

namespace VigorGui;

internal static class DesktopTableView
{
    /// <summary>Replace a bounded snapshot while retaining the user's column sorting.</summary>
    internal static ListCollectionView Replace(DataGrid grid, IList items, Predicate<object>? filter = null)
    {
        var sorting = grid.Items.SortDescriptions.ToArray();
        var headers = grid.Columns.Select(column => (Column: column, Direction: column.SortDirection)).ToArray();
        var view = new ListCollectionView(items);
        // A new ICollectionView starts on its first item. Keep refresh from
        // selecting that item and opening the quarantine inspector on its own.
        view.MoveCurrentToPosition(-1);
        // DataGrid clears its sorting when ItemsSource changes. Restore both
        // the view order and header arrows after assigning the new snapshot.
        grid.ItemsSource = view;
        using (view.DeferRefresh())
        {
            view.Filter = filter;
            foreach (var sort in sorting) view.SortDescriptions.Add(sort);
        }
        foreach (var (column, direction) in headers) column.SortDirection = direction;
        return view;
    }
}
