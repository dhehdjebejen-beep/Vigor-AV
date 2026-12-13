namespace VigorGui.Core;

public static class ThreatText
{
    public static string Summary(FileResult file, string language)
    {
        if (file.Status.Kind != "scanned" || file.Score <= 0 || string.IsNullOrEmpty(file.ThreatFamily)) return "";
        if (language == "ru" && !string.IsNullOrEmpty(file.SummaryRu)) return file.SummaryRu;
        var ru = language == "ru";
        var description = file.ThreatFamily switch
        {
            "Trojan" => ru ? "Признаки троянского поведения" : "Trojan behavior indicators",
            "Ransomware" => ru ? "Признаки шифрования файлов или уничтожения резервных копий" : "File encryption or backup destruction indicators",
            "Dropper" => ru ? "Признаки записи дополнительной нагрузки" : "Additional payload extraction or writing indicators",
            "Downloader" => ru ? "Признаки загрузки дополнительной нагрузки" : "Additional payload download indicators",
            "HackTool" => ru ? "Признаки инструмента администрирования или взлома" : "Administration or hacking tool indicators",
            "PUP" => ru ? "Признаки потенциально нежелательной программы" : "Potentially unwanted program indicators",
            "Suspicious.Filename" => ru ? "Имя файла может скрывать его настоящий тип" : "The filename may conceal the actual file type",
            _ => ru ? "Эвристические признаки, требующие проверки" : "Heuristic indicators requiring review"
        };
        return $"{description} ({file.ThreatFamily}). {file.Score}/100. " + (ru
            ? "Статический анализ; требуется проверка, выполнение не подтверждено."
            : "Static analysis; review required, execution is unconfirmed.");
    }
}
