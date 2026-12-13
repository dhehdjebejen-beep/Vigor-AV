using System.Text;

namespace VigorGui.Core;

public static class LiveProcessText
{
    public static string Summary(LiveProcessAudit? audit, string language) => audit is null ? "" : language == "ru"
        ? $"Процессы: {audit.ProcessesChecked}; для проверки: {audit.Observations.Count}; недоступно командных строк: {audit.CommandsUnavailable}."
        : $"Processes: {audit.ProcessesChecked}; review items: {audit.Observations.Count}; unavailable command lines: {audit.CommandsUnavailable}.";

    // The tooltip is a bounded preview; the report retains every observation.
    public static string Details(LiveProcessAudit? audit, string language)
    {
        if (audit is null) return "";
        const int budget = 8192;
        var text = new StringBuilder(Summary(audit, language));
        var items = audit.Observations.Select(item => $"{item.Location} · {item.RuleId}")
            .Concat(audit.Issues);
        var count = 0;
        foreach (var item in items)
        {
            if (++count > 32 || item.Length > budget - text.Length - 2)
            {
                text.Append(language == "ru" ? "\nПолные сведения — в HTML-отчёте." : "\nFull details are in the HTML report.");
                break;
            }
            text.AppendLine().Append(item);
        }
        return text.ToString();
    }
}
