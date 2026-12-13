using System.IO;
using System.Text.Json;
using VigorGui.Core;

namespace VigorGui;

public partial class MainWindow
{
    private string virusTotalApiKey = "";

}

/// <summary>Optional local credential; excluded from engine requests and reports.</summary>
internal static class VirusTotalKeyStore
{
    internal static bool ValidKey(string key) => key.Length <= 128 && key.All(char.IsAsciiLetterOrDigit);

    internal static string Load(string directory)
    {
        var path = Path.Combine(directory, ".vigor", "virustotal.json");
        StorageGuard.RejectLinks(path);
        if (!File.Exists(path)) return "";
        if (new FileInfo(path).Length > 1024) throw new InvalidDataException("VirusTotal settings exceed the size limit.");
        using var json = JsonDocument.Parse(File.ReadAllText(path));
        var key = json.RootElement.GetProperty("api_key").GetString() ?? "";
        if (!ValidKey(key)) throw new InvalidDataException("Invalid VirusTotal key.");
        return key;
    }

    internal static void Save(string directory, string key)
    {
        if (!ValidKey(key)) throw new ArgumentException(UiText.Current["VirusTotalKeyInvalid"]);
        var storage = Path.Combine(directory, ".vigor");
        StorageGuard.EnsureDirectory(storage);
        var path = Path.Combine(storage, "virustotal.json");
        StorageGuard.RejectLinks(path);
        var temporary = Path.Combine(storage, "virustotal-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(stream, new { api_key = key });
                stream.Flush(true);
            }
            File.Move(temporary, path, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
