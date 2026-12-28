using System.Globalization;
using System.Text;

namespace VigorGui.Core;

/// <summary>Bounded, inert, selectable evidence shared by the drawer and HTML export.</summary>
public static class EvidenceText
{
    public const int MaxCharacters = 64 * 1024;
    public const int MaxItems = 256;
    public const int MaxFieldCharacters = 8192;
    public const string DefaultLimitNotice = "Evidence display limited.";

    // Keep rule identifiers and original evidence intact for machine exports.
    // The inspector, results, vault and report use the same review language.
    public static (string Title, string Explanation)? Describe(string ruleId, bool ru) => ruleId switch
    {
        "task.suspicious_action" => ru
            ? ("Подозрительное действие задания", "Задание запускает файл из временной папки или передаёт необычные параметры интерпретатору. Проверьте автора и действие задания.")
            : ("Unusual scheduled task", "The task targets a temporary file or passes unusual arguments to an interpreter. Check the task author and action."),
        "task.executable" => ru
            ? ("Задание планировщика", "Этот файл указан в действии задания. Проверьте расписание и владельца.")
            : ("Scheduled task", "A task names this file as its program. Check the schedule and owner."),
        "winlogon.shell" => ru
            ? ("Оболочка Winlogon", "Вместо обычной оболочки Windows при входе может запускаться другая программа. Проверьте настройки входа.")
            : ("Winlogon shell", "The sign-in shell differs from the Windows default. Check whether a custom desktop is expected."),
        "winlogon.userinit" => ru
            ? ("Инициализация Winlogon", "Команда подготовки сеанса отличается от стандартной. При входе могут запускаться дополнительные программы.")
            : ("Winlogon initialization", "The session setup command differs from the default. Additional programs may start at sign-in."),
        "exefile.open" => ru
            ? ("Открытие программ", "Команда открытия исполняемых файлов отличается от стандартной. Проверьте, какая программа получает управление.")
            : ("Executable file association", "The command for opening programs has changed. Check which program runs first."),
        "registry.appinit" => ru
            ? ("Библиотеки AppInit_DLLs", "В реестре перечислены библиотеки для загрузки в приложения. Проверьте их назначение и включена ли загрузка.")
            : ("AppInit_DLLs libraries", "Windows lists libraries for loading into applications. Check their purpose and whether loading is enabled."),
        "registry.debugger_override" => ru
            ? ("Отладчик IFEO", "При запуске программы Windows может вызвать назначенный отладчик. Уточните, кто его настроил.")
            : ("IFEO debugger override", "Windows may start a debugger when this program opens. Check who configured it."),
        "registry.exit_monitor" => ru
            ? ("Монитор завершения процесса", "После выхода из программы может запускаться другая команда. Проверьте настройки диагностики.")
            : ("Process exit monitor", "Another command may run when the program exits. Check the diagnostic settings."),
        "registry.exit_monitor_flag" => ru
            ? ("Флаг наблюдения IFEO", "Для программы включено отслеживание завершения. Проверьте, настроен ли запуск дополнительной команды.")
            : ("IFEO exit monitoring", "Exit monitoring is enabled for this program. Check whether it also starts another command."),
        "registry.active_setup" => ru
            ? ("Настройка профиля Active Setup", "Команда может выполняться при входе пользователя для настройки компонента. Проверьте издателя.")
            : ("Active Setup component", "A component can run this command at sign-in to configure a user profile. Check the publisher."),
        "registry.service_dll" => ru
            ? ("Библиотека службы ServiceDll", "Служба настроена на загрузку этой библиотеки. Сверьте путь и издателя с назначением службы.")
            : ("ServiceDll library", "A service is configured to load this library. Check whether its path and publisher fit the service."),
        "registry.defender_realtime" => ru
            ? ("Защита в реальном времени", "В настройках отключена постоянная проверка Защитника Windows. Проверьте действующую политику и наличие другого антивируса.")
            : ("Defender real-time protection", "A setting disables real-time scanning. Check the effective policy and whether another antivirus is active."),
        "registry.defender_tamper" => ru
            ? ("Защита от изменений", "Защита настроек антивируса от изменений может быть отключена. Проверьте её состояние в разделе безопасности Windows.")
            : ("Defender tamper protection", "Tamper protection may be off. Confirm its status in Windows Security."),
        "registry.defender_exclusion" => ru
            ? ("Исключение антивируса", "Исключение может оставлять программы или целые папки без проверки. Уточните, кто его добавил и зачем.")
            : ("Defender exclusion", "An exclusion may leave programs or entire folders unscanned. Check who added it and why."),
        "registry.firewall_disabled" => ru
            ? ("Отключён профиль брандмауэра", "Настройка отключает брандмауэр для одного из профилей сети. Сверьте активный профиль с политикой организации.")
            : ("Firewall profile disabled", "A setting turns off the firewall for a network profile. Check the active profile against your organization’s policy."),
        "registry.tool_policy" => ru
            ? ("Ограничение системных средств", "Политика ограничивает доступ к системному средству. Уточните у администратора, ожидаемо ли это.")
            : ("Restricted Windows tool", "A policy restricts a Windows tool. Check whether the administrator intended this."),
        "process.missing_image" => ru
            ? ("Файл процесса отсутствует", "При проверке не найден файл запущенной программы. Его могли удалить или заменить при обновлении. Повторите проверку.")
            : ("Missing process image", "The running program’s file was missing when checked. It may have been deleted or replaced during an update. Check again."),
        "process.staged_interpreter" => ru
            ? ("Интерпретатор во временной папке", "Интерпретатор запущен из необычного расположения. Проверьте путь и источник программы.")
            : ("Interpreter in a staging folder", "An interpreter runs from an unusual location. Check its path and origin."),
        "process.html_command" => ru
            ? ("Запуск HTML-приложения", "Команда открывает активное содержимое HTML. Проверьте источник приложения.")
            : ("HTML application command", "The command opens active HTML content. Check where the application came from."),
        "html.blob_delivery" => ru
            ? ("Сборка файла в браузере", "Сценарий декодирует данные и собирает файл прямо в браузере. Так могут скрывать загрузку вложения.")
            : ("HTML smuggling", "A script decodes data and constructs a file in the browser. This can conceal an attachment download."),
        "html.data_download" => ru
            ? ("Встроенная загрузка HTML", "Ссылка предлагает сохранить данные самой страницы в виде файла. Проверьте тип вложения.")
            : ("Inline HTML download", "A link offers to save data embedded in the page as a file. Check the attachment type."),
        "html.data_refresh" => ru
            ? ("Переход к встроенным данным", "Страница автоматически открывает содержимое, записанное прямо в адресе.")
            : ("Inline redirect", "The page redirects automatically to content stored within the destination address."),
        "html.web_refresh" => ru
            ? ("Автоматический переход", "Страница перенаправляет браузер на другой адрес. Проверьте адрес назначения.")
            : ("Automatic web redirect", "The page sends the browser to another address. Check the destination."),
        "html.svg_active" => ru
            ? ("Активное изображение SVG", "Изображение содержит сценарий или обработчик загрузки. В некоторых программах этот код может выполниться.")
            : ("Active SVG image", "The image contains a script or load handler. Some viewers may run this code."),
        "script.hta_shell" => ru
            ? ("Обращение к оболочке из HTA", "Сценарий обращается к командной оболочке Windows и может запускать программы.")
            : ("HTA shell access", "The script requests access to the Windows shell and may start programs."),
        "script.hta_execute" => ru
            ? ("Динамический сценарий HTA", "Приложение может выполнять команды, собранные из текста во время работы.")
            : ("Dynamic HTA script", "The application can run script instructions assembled from text at runtime."),
        "script.mshta" => ru
            ? ("Запуск приложения HTA", "Сценарий обращается к средству Windows для запуска HTML-приложений. Проверьте источник содержимого.")
            : ("HTA application launcher", "The script references the Windows HTML application launcher. Check the content source."),
        "script.staged_shell" => ru
            ? ("Скрытый запуск программы", "В декодированном сценарии обнаружены обращения к оболочке и запуску программ.")
            : ("Encoded shell launch", "Decoded script text references shell automation and a way to start programs."),
        "office.ole.limit" => ru
            ? ("Ограничение проверки OLE2", "Проверка составного файла достигла лимита. Часть вложенных данных осталась без проверки.")
            : ("OLE2 inspection limit", "The compound file reached an inspection limit. Some embedded data remains unchecked."),
        "office.ole.malformed" => ru
            ? ("Повреждённая структура OLE2", "Не все части составного файла удалось прочитать. Результат проверки неполный.")
            : ("Malformed OLE2 file", "Some parts of the compound file could not be read. The inspection is incomplete."),
        "office.ole_native" => ru
            ? ("Вложенный объект OLE2", "Документ хранит другой файл внутри объекта. Проверьте тип и происхождение вложения.")
            : ("Embedded OLE2 object", "The document stores another file inside an object. Check its type and origin."),
        "office.equation_native" => ru
            ? ("Встроенная формула", "В файле есть данные редактора формул. Проверьте, ожидаются ли такие объекты в документе.")
            : ("Embedded equation", "The file contains equation editor data. Check whether the document should include such objects."),
        "office.vba_macro" => ru
            ? ("Макрос VBA", "В документе найдены признаки макросов. Проверьте источник перед разрешением их запуска.")
            : ("VBA macro", "The document shows signs of macros. Verify the source before allowing them to run."),
        "office.vba_project" => ru
            ? ("Проект VBA", "Найдены сведения о проекте макросов. Они сами по себе не доказывают запуск кода.")
            : ("VBA project", "The file contains macro project information. This alone does not show that code ran."),
        "office.vba_directory" => ru
            ? ("Каталог проекта VBA", "Сканер прочитал список модулей проекта макросов. Проверьте содержимое модулей.")
            : ("VBA project directory", "The scanner read the macro project directory. Review the listed modules."),
        "office.vba_malformed" => ru
            ? ("Неполная проверка VBA", "Данные проекта макросов не удалось полностью разобрать. Часть кода могла остаться без проверки.")
            : ("Incomplete VBA inspection", "The macro project could not be fully decoded. Some code may remain unchecked."),
        "office.vba_autoexec" => ru
            ? ("Автоматический запуск макроса", "Макрос может запускаться при открытии или закрытии документа.")
            : ("Automatic VBA macro", "A macro may run when the document opens or closes."),
        "office.vba_shell" => ru
            ? ("Запуск программы из макроса", "В коде макроса есть обращение к командной оболочке. Проверьте, какую программу он может запустить.")
            : ("VBA shell access", "The macro source references the shell. Check which program it could start."),
        "office.msi_binary" => ru
            ? ("Двоичные данные MSI", "Установщик содержит встроенные данные, которые могут использоваться при установке.")
            : ("MSI binary data", "The installer contains embedded data that it may use during installation."),
        "office.msi_custom_action" => ru
            ? ("Дополнительное действие MSI", "В установщике есть таблица дополнительных действий. Проверьте, какие команды они могут выполнять.")
            : ("MSI custom actions", "The installer has a custom action table. Review which commands these actions may run."),
        "office.xml_entity" => ru
            ? ("Сущность XML", "Документ содержит определение сущности. Сканер ограничивает её обработку для безопасного чтения.")
            : ("XML entity", "The document defines an entity. The scanner restricts processing to keep parsing safe."),
        "office.xml_limit" => ru
            ? ("Ограничение проверки XML", "Сканер достиг лимита обработки разметки. Часть документа не проверена.")
            : ("XML inspection limit", "The scanner reached a markup processing limit. Part of the document remains unchecked."),
        "office.xml_nesting_limit" => ru
            ? ("Слишком глубокая вложенность XML", "Элементы вложены слишком глубоко для полной проверки документа.")
            : ("XML nesting limit", "Elements are nested too deeply for a complete inspection."),
        "office.xml_malformed" => ru
            ? ("Повреждённая разметка XML", "Из-за ошибки разметки часть документа не удалось проверить.")
            : ("Malformed XML", "A markup error prevented inspection of part of the document."),
        "dex.apk.manifest_incomplete" => ru
            ? ("Неполная проверка манифеста APK", "Сканеру не удалось прочитать весь манифест приложения. Некоторые настройки могут быть пропущены.")
            : ("Incomplete APK manifest", "The scanner could not read the full application manifest. Some settings may be missing."),
        "pdf.object_streams" => ru
            ? ("Потоки объектов PDF (/ObjStm)", "В одном потоке могут храниться несколько объектов. Само сжатие не указывает на угрозу.")
            : ("PDF object streams (/ObjStm)", "One stream can contain several objects. Compression alone does not indicate a threat."),
        "pdf.active_attachment" => ru
            ? ("Активное вложение PDF", "В документе есть признаки вложения и активных действий. Проверьте их связь.")
            : ("Active PDF attachment", "The document contains signs of an attachment and active actions. Check how they relate."),
        "db.certificate.sha256" => ru
            ? ("Сертификат из списка CSCB", "Отпечаток встроенного сертификата есть в локальном списке блокировки. Это может быть другой сертификат из цепочки.")
            : ("CSCB certificate match", "An embedded certificate matches the local blocklist. It may be a different certificate in the chain."),
        _ => null
    };

    public static (string Title, string Explanation)? Describe(Finding finding, string language) =>
        finding.Engine is "signature-rules" or "fast-indicators" ? null : Describe(finding.RuleId, language == "ru");

    private static string Explain(Finding finding, string language) => Describe(finding, language) is { } copy
        ? $"{copy.Title}\n{copy.Explanation}" : finding.Explanation;

    public static string DisplayIdentity(string value)
    {
        StringBuilder? visible = null;
        for (var index = 0; index < value.Length; index++)
        {
            var character = value[index];
            if (char.IsControl(character) || char.GetUnicodeCategory(character) == UnicodeCategory.Format)
            {
                visible ??= new StringBuilder(value.Length).Append(value, 0, index);
                visible.Append("\\u").Append(((int)character).ToString("X4", CultureInfo.InvariantCulture));
            }
            else visible?.Append(character);
        }
        return visible?.ToString() ?? value;
    }

    public static string Findings(IEnumerable<Finding> findings, string empty, string limited = DefaultLimitNotice, string query = "", CancellationToken cancellation = default, Func<Finding, string>? explanation = null)
        => FormatFindings(findings, new Display(), empty, limited, query, cancellation, explanation);

    // A table cell must stay small even when a file carries many findings.
    // The inspector and export retain their separate, larger evidence budgets.
    public static string Preview(IEnumerable<Finding> findings, string limited, string language = "en")
        => FormatFindings(findings, new Display(2048, 8, 512), "", limited, "", default, f => Explain(f, language));

    public static string Issues(IEnumerable<ScanIssue> issues, string limited, Func<string, string>? formatMessage = null)
    {
        var display = new Display(8192, 32, 1024);
        return display.Join(issues.Select(issue => $"{display.Field(issue.Path)}: {display.Field(formatMessage?.Invoke(issue.Message) ?? issue.Message)}"), "", limited);
    }

    private static string FormatFindings(IEnumerable<Finding> findings, Display display, string empty, string limited, string query, CancellationToken cancellation, Func<Finding, string>? explanation = null)
    {
        return display.Join(findings.Where(f => Matches(cancellation, query, f.Engine, f.RuleId, f.Explanation)).Select(f =>
            $"{display.Field(f.Engine)} / {display.Field(f.RuleId)}" + (f.Offset is { } offset ? $" @ 0x{offset:x}" : "")
            + $"\n{display.Field(explanation is null ? f.Explanation : explanation(f))}"), empty, limited);
    }

    public static string Parsers(FileResult file, string empty, string limited = DefaultLimitNotice, string query = "", CancellationToken cancellation = default, string language = "en", Func<Finding, string>? explanation = null)
    {
        var display = new Display();
        var intel = file.Intelligence;
        var ru = language == "ru";
        string Property(FormatProperty property) => property.Name == "pdf.object_streams" && Describe(property.Name, ru) is { } streams
            ? $"{streams.Title}: {display.Field(property.Value)}\n{streams.Explanation}"
            : $"{display.Field(property.Name)}: {display.Field(property.Value)}";
        string FindingDetail(Finding finding)
        {
            if (explanation is not null) return display.Field(explanation(finding));
            var original = display.Field(finding.Explanation);
            return Describe(finding, language) is { } copy ? $"{copy.Title}\n{copy.Explanation}\n{original}" : original;
        }
        return display.Join(intel.FormatSummary.Where(p => Matches(cancellation, query, p.Name, p.Value)).Select(Property)
            .Concat(file.Findings.Where(f => f.Engine != "signature-rules" && Matches(cancellation, query, f.Engine, f.RuleId, f.Explanation))
                .Select(f => $"{display.Field(f.Engine)} / {display.Field(f.RuleId)}" + (f.Offset is { } offset ? $" @ 0x{offset:x}" : "")
                    + $"\n{FindingDetail(f)}"))
            .Concat(intel.Sections.Where(s => Matches(cancellation, query, s.Name)).Select(s => $"{display.Field(s.Name)} @ 0x{s.Offset:x} · {s.Size} {(ru ? "байт" : "bytes")} · H={s.Entropy.ToString("F3", System.Globalization.CultureInfo.GetCultureInfo(ru ? "ru-RU" : "en-US"))}"))
            .Concat(intel.Disassembly.Where(c => Matches(cancellation, query, c.Format, c.Architecture)).Select(c => $"{display.Field(c.Format)} / {display.Field(c.Architecture)} @ 0x{c.FileOffset:x} · {c.InstructionCount} {(ru ? "инструкций" : "instructions")} · {c.BasicBlockCount} {(ru ? "блоков" : "blocks")} · {c.ControlFlowEdges} {(ru ? "рёбер" : "edges")} · CFG {c.CyclomaticComplexity}"))
            .Concat(intel.EntryInstructions.Where(i => Matches(cancellation, query, i.Address, i.Bytes, i.Kind, i.Target)).Select(i => $"{display.Field(i.Address)}  {display.Field(i.Bytes)}  {display.Field(i.Kind)} {display.Field(i.Target)}"))
            .Concat(intel.CertificateSha256.Where(c => Matches(cancellation, query, c)).Select(c => (ru ? "SHA-256 сертификата: " : "Certificate SHA-256: ") + display.Field(c))), empty, limited);
    }

    public static string Iocs(FileIntelligence intel, string empty, string limited = DefaultLimitNotice, string query = "", CancellationToken cancellation = default, string language = "en")
    {
        var display = new Display();
        return display.Join(intel.Iocs.Indicators.Where(i => Matches(cancellation, query, i.Kind, i.Source, i.Value)).Select(i =>
            $"{display.Field(i.Kind)} · {display.Field(i.Source)}" + (i.DecodedSource is { } decoded ? $" [{decoded}]" : "")
            + (i.Offset is { } offset ? $" @ 0x{offset:x}" : "") + $"\n{display.Field(i.Value)}")
            .Concat(intel.PhishingIocs.Where(i => Matches(cancellation, query, i.Format, i.Value) || i.Indicators.Any(s => Matches(cancellation, query, s)))
                .Select(i => $"{display.Field(i.Format)} · {display.Labels(i.Indicators)}\n{display.Field(i.Value)}"))
            .Concat(intel.Iocs.Decoded.Where(d => Matches(cancellation, query, d.Transform, d.Text)).Select(d => $"{display.Field(d.Transform)} · {(language == "ru" ? "глубина" : "depth")} {d.Depth} · {(language == "ru" ? "родительский блок" : "parent")} {d.Parent?.ToString() ?? "—"}\n{display.Field(d.Text)}")), empty, limited);
    }

    private static bool Matches(CancellationToken cancellation, string query, string? first,
        string? second = null, string? third = null, string? fourth = null)
    {
        cancellation.ThrowIfCancellationRequested();
        return query.Length == 0 || first?.Contains(query, StringComparison.OrdinalIgnoreCase) == true
            || second?.Contains(query, StringComparison.OrdinalIgnoreCase) == true
            || third?.Contains(query, StringComparison.OrdinalIgnoreCase) == true
            || fourth?.Contains(query, StringComparison.OrdinalIgnoreCase) == true;
    }

    private sealed class Display(int maxCharacters = MaxCharacters, int maxItems = MaxItems, int maxFieldCharacters = MaxFieldCharacters)
    {
        private bool truncated;
        public string Field(string? value)
        {
            value ??= "";
            if (value.Length <= maxFieldCharacters) return value;
            truncated = true;
            return value[..Boundary(value, maxFieldCharacters)] + "…";
        }

        public string Labels(IReadOnlyList<string> values)
        {
            var text = new StringBuilder();
            for (var i = 0; i < values.Count; i++)
            {
                if (i == maxItems || text.Length + 2 >= maxFieldCharacters) { truncated = true; break; }
                if (i > 0) text.Append(", ");
                var value = values[i];
                var remaining = maxFieldCharacters - text.Length;
                if (value.Length > remaining)
                {
                    text.Append(value.AsSpan(0, Boundary(value, remaining)));
                    truncated = true;
                    break;
                }
                text.Append(value);
            }
            return text.ToString();
        }

        public string Join(IEnumerable<string> values, string empty, string limited)
        {
            var text = new StringBuilder();
            var count = 0;
            using var rows = values.GetEnumerator();
            while (rows.MoveNext())
            {
                if (count == maxItems) { truncated = true; break; }
                var separatorLength = count > 0 ? Environment.NewLine.Length * 2 : 0;
                if (maxCharacters - text.Length <= separatorLength) { truncated = true; break; }
                if (count++ > 0) text.AppendLine().AppendLine();
                var remaining = maxCharacters - text.Length;
                var row = rows.Current;
                if (row.Length > remaining)
                {
                    text.Append(row.AsSpan(0, Boundary(row, Math.Max(0, remaining))));
                    truncated = true;
                    break;
                }
                text.Append(row);
            }
            if (truncated) text.AppendLine().Append(limited);
            return text.Length == 0 ? empty : text.ToString();
        }

        private static int Boundary(string value, int length) => length > 0 && length < value.Length
            && char.IsHighSurrogate(value[length - 1]) && char.IsLowSurrogate(value[length]) ? length - 1 : length;
    }
}
