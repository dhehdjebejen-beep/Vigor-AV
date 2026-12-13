using System.Text;
using System.Text.Json;

namespace VigorGui.Core;

/// <summary>Drain the engine pipe with fixed storage even for malformed output.
/// Oversized records are discarded whole, so partial JSON never becomes telemetry.</summary>
internal static class EngineDiagnostics
{
    internal const int LineLimit = 16 * 1024;
    internal const int WarningLimit = 8192;

    internal static async Task DrainAsync(TextReader reader, IProgress<ScanProgress>? progress, StringBuilder warnings)
    {
        var buffer = new char[4096];
        var line = new StringBuilder(1024);
        var oversized = false;
        int read;
        while ((read = await reader.ReadAsync(buffer.AsMemory()).ConfigureAwait(false)) != 0)
        {
            for (var offset = 0; offset < read; offset++)
            {
                var value = buffer[offset];
                if (value is '\r' or '\n')
                {
                    if (oversized) Warn("Scanner diagnostic line exceeded the display limit.");
                    else if (line.Length > 0) ProcessLine();
                    line.Clear();
                    oversized = false;
                }
                else if (!oversized)
                {
                    if (line.Length == LineLimit) { oversized = true; line.Clear(); }
                    else line.Append(value);
                }
            }
        }
        if (oversized) Warn("Scanner diagnostic line exceeded the display limit.");
        else if (line.Length > 0) ProcessLine();

        void ProcessLine()
        {
            var text = line.ToString();
            if (text[0] == '{')
            {
                try
                {
                    var value = JsonSerializer.Deserialize<ScanProgress>(text, WireJson.Options);
                    if (value?.Type == "progress") { progress?.Report(value); return; }
                }
                catch (JsonException) { }
            }
            Warn(text);
        }

        void Warn(string text)
        {
            var remaining = WarningLimit - warnings.Length;
            if (remaining <= 0) return;
            var count = Math.Min(remaining, text.Length);
            // Do not cut a UTF-16 surrogate pair at the display boundary.
            if (count > 0 && count < text.Length && char.IsHighSurrogate(text[count - 1]) && char.IsLowSurrogate(text[count])) count--;
            warnings.Append(text.AsSpan(0, count));
            if (WarningLimit - warnings.Length >= Environment.NewLine.Length) warnings.AppendLine();
        }
    }
}
