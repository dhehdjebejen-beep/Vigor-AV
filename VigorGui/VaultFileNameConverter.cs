using System.Globalization;
using System.IO;
using System.Windows.Data;

namespace VigorGui;

public sealed class VaultFileNameConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not string path) return "";
        try { return FileInspectorWindow.DisplayIdentity(Path.GetFileName(path)); }
        catch (ArgumentException) { return FileInspectorWindow.DisplayIdentity(path); }
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
