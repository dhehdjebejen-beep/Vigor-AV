using System.Text.Json;

namespace VigorGui.Core;

public sealed class ScannerSettings
{
    public static (string Ru, string En) ThreadsValidation =>
        ("Выберите один или два потока.", "Choose one or two worker threads.");
    public static (string Ru, string En) SizeValidation =>
        ("Максимальный размер должен быть от 1 до 512 МиБ.", "Maximum file size must be 1–512 MiB.");

    public int Threads { get; set; } = 2;
    public string Language { get; set; } = "ru";
    public bool EulaAccepted { get; set; }
    public int MaxFileSizeMiB { get; set; } = 100;
    public bool EnableForge { get; set; }
    public bool EnableAiRules { get; set; }
    public string AiRulesPath { get; set; } = "";
    public List<string> Exclusions { get; set; } = [];

    public void Validate()
    {
        if (Language is not ("ru" or "en")) throw new ArgumentException("Choose Russian or English.");
        var russian = Language == "ru";
        if (Threads is < 1 or > 2) throw new ArgumentException(russian ? ThreadsValidation.Ru : ThreadsValidation.En);
        if (MaxFileSizeMiB is < 1 or > 512) throw new ArgumentException(russian ? SizeValidation.Ru : SizeValidation.En);
        if (Exclusions is null || Exclusions.Count > 256 || Exclusions.Any(string.IsNullOrWhiteSpace))
            throw new ArgumentException(russian ? "Укажите не более 256 непустых путей исключений." : "Use at most 256 nonempty exclusion paths.");
        foreach (var path in Exclusions) _ = Path.GetFullPath(path);
        if (EnableAiRules && (string.IsNullOrWhiteSpace(AiRulesPath) || !File.Exists(AiRulesPath)))
            throw new ArgumentException(russian ? "Выберите существующий файл локальных ИИ-правил перед их включением." : "Select an existing local AI rule file before enabling it.");
    }
}

public sealed class SettingsStore(string directory)
{
    public ScannerSettings Load()
    {
        var path = Path.Combine(directory, "settings.json");
        if (!File.Exists(path)) return new();
        StorageGuard.RejectLinks(path);
        if (new FileInfo(path).Length > 128 * 1024) throw new InvalidDataException("Settings exceed the size limit.");
        var settings = JsonSerializer.Deserialize<ScannerSettings>(File.ReadAllText(path), WireJson.Options)
            ?? throw new InvalidDataException("Settings are empty.");
        settings.Validate();
        return settings;
    }

    public void Save(ScannerSettings settings)
    {
        settings.Validate();
        StorageGuard.EnsureDirectory(directory);
        var destination = Path.Combine(directory, "settings.json");
        StorageGuard.RejectLinks(destination);
        var temporary = Path.Combine(directory, $"settings-{Guid.NewGuid():N}.tmp");
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(output, settings, WireJson.Options);
                output.Flush(true);
            }
            File.Move(temporary, destination, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}

public static class StorageGuard
{
    public static void RejectLinks(string path)
    {
        for (var current = Path.GetFullPath(path); !string.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
        {
            try
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Links and junctions are not allowed for application storage or actions.");
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
        }
    }

    public static void EnsureDirectory(string path)
    {
        RejectLinks(path);
        Directory.CreateDirectory(path);
        RejectLinks(path);
    }
}
