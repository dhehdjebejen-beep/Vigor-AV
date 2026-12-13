namespace VigorGui.Core;

internal static class ReportText
{
    private static readonly IReadOnlyDictionary<string, string> Russian = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["Publisher / signature"] = "Издатель / подпись", ["Startup configuration"] = "Автозапуск",
        ["Clean"] = "Без признаков", ["Suspicious"] = "Подозрительный", ["Malicious"] = "Вредоносный", ["Critical"] = "Критический",
        ["No evidence found within the analysis performed."] = "Признаки не обнаружены в пределах анализа.",
        ["Scan report"] = "Отчёт сканирования", ["STATIC ANALYSIS"] = "СТАТИЧЕСКИЙ АНАЛИЗ", ["Scan findings"] = "Результаты сканирования",
        ["Quick"] = "Быстрое сканирование", ["Full"] = "Полное сканирование",
        ["Custom"] = "Выборочное сканирование", ["Deep"] = "Глубокий анализ",
        ["Read-only static analysis - Findings require review. A zero score is not a safety guarantee."] = "Только чтение · Нулевая оценка не гарантирует безопасность. Признаки требуют проверки.",
        ["Scanned"] = "Проверено", ["Scored files"] = "С оценкой", ["Skipped"] = "Пропущено", ["Errors"] = "Ошибок",
        ["Error"] = "Ошибка", ["Not scored"] = "Без оценки", ["Size unavailable"] = "Размер неизвестен",
        ["Excluded"] = "Исключено", ["TooLarge"] = "Превышен размер файла", ["Symlink"] = "Символическая ссылка",
        ["UnsupportedFileType"] = "Неподдерживаемый тип файла", ["DepthLimit"] = "Превышена глубина обхода",
        ["Cancelled"] = "Отменено", ["FileChanged"] = "Файл изменился во время проверки",
        ["Cancelled - partial report"] = "Отменено — частичный отчёт",
        ["Scan completed; review skips, errors and analysis limits."] = "Завершено; проверьте пропуски, ошибки и ограничения анализа.",
        ["bytes"] = "байт", ["Search files and evidence"] = "Поиск по файлам и данным", ["Filter"] = "Фильтр", ["All files"] = "Все файлы",
        ["Errors / skipped"] = "Ошибки / пропуски", ["Order"] = "Порядок", ["Highest score"] = "По оценке", ["Path"] = "По пути", ["Reset"] = "Сбросить",
        ["No files match these filters."] = "Нет файлов по выбранным условиям.", ["Analysis evidence"] = "Данные анализа",
        ["Some evidence reached analysis limits."] = "Часть данных ограничена бюджетом анализа.",
        ["Evidence display limited."] = "Отображение данных ограничено."
    };

    public static string Translate(string english, bool russian) => russian && Russian.TryGetValue(english, out var text) ? text : english;
}
