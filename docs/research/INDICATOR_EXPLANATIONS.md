# Статические признаки: пояснения RU/EN / Static indicator reference

Iteration #110 · Research checked: 2026-12-06 · Scope: forensic indicator UX and Kaspersky-conscious synthetic testing.

**RU.** Vigor читает файлы, но не запускает их. Этот справочник объясняет, что именно обнаружено, почему это заслуживает внимания, какие есть безобидные объяснения и что проверить дальше. Он предлагает тексты для интерфейса и отчётов; новые детекторы или изменения интерфейса этим документом не добавляются.

**EN.** Vigor reads files without running them. This reference explains what was found, why it matters, benign alternatives and the next useful check. It proposes copy for interfaces and reports; this document does not add detectors or change the interface.

## 1. Как читать результат / How to read a result

**RU.** Удобный порядок, вдохновлённый отчётами ANY.RUN [S3]: краткий вывод → конкретные доказательства → ограничения → следующий шаг. ANY.RUN описывает также поведение в песочнице; Vigor выполняет статический анализ. Импорт функции, строка URL или декодированная инструкция не доказывают вызов функции, сетевое соединение или выполнение кода. Не называйте найденный адрес «сервером управления» без независимых подтверждений.

**EN.** A useful order, inspired by ANY.RUN reporting [S3], is conclusion → specific evidence → limits → next step. ANY.RUN also reports sandbox behavior; Vigor performs static analysis. An imported function, URL string or decoded instruction does not establish a function call, network connection or code execution. Do not label an extracted address a command server without independent corroboration.

| Поле / Field | RU | EN |
| --- | --- | --- |
| Наблюдение / Observation | «В секции `{section}` установлены разрешения записи и исполнения». Укажите фактические значения. | “Section `{section}` has write and execute permissions.” Show the actual values. |
| Значение / Meaning | «Такое сочетание может использоваться для изменения кода в памяти». Объясните возможность, а не утверждайте событие. | “This combination can support modifying code in memory.” Explain capability without claiming an event. |
| Контекст / Context | «Так бывает и у упаковщиков или средств защиты ПО». | “Packers and software protection tools can also use this layout.” |
| Проверка / Review | «Сопоставьте секцию с точкой входа, импортами и источником файла». | “Compare the section with the entry point, imports and file origin.” |
| Доказательство / Evidence | Сохраните `engine`, `rule_id`, SHA-256, размер и доступный `offset`. Для URL — источник и цепочку декодирования. | Preserve `engine`, `rule_id`, SHA-256, size and available `offset`. For URLs, retain source and decoding provenance. |
| Ограничение / Coverage | Покажите пропуск, ошибку, отмену и неполный анализ отдельно от оценки угрозы. | Show skipped, failed, cancelled and incomplete analysis separately from threat score. |

**RU.** Число 0–100 — оценка по правилам, а не вероятность заражения и не процент уверенности. Текущие границы: `0 Clean` («нулевая оценка угрозы»), `1–49 Suspicious` («подозрительные признаки»), `50–79 Malicious` («высокая оценка угрозы»), `80–100 Critical` («критическая оценка угрозы»). Нулевая оценка допускает информационные находки и не гарантирует безопасность. У пропущенного файла или файла с ошибкой тоже может стоять ноль: сначала проверьте `status`, затем ограничения анализа.

**EN.** The 0–100 score is a rule-based assessment, not an infection probability or confidence percentage. Current bands are `0 Clean` (“zero threat score”), `1–49 Suspicious` (“suspicious indicators”), `50–79 Malicious` (“high threat score”), and `80–100 Critical` (“critical threat score”). A zero score permits informational findings and does not guarantee safety. A skipped or failed file may also have a zero score: inspect `status` and coverage limits first.

**RU.** Находка может иметь вес 0, например оверлей. Одинаковые доказательства в нескольких движках не становятся независимыми подтверждениями. Не складывайте вручную веса всех строк: движок учитывает пересечение некоторых импортных комбинаций, а YARA использует максимум оценки.

**EN.** A finding can carry zero weight, such as an overlay. The same evidence reported by multiple engines does not become independent corroboration. Do not manually add every displayed weight: the engine accounts for some overlapping import combinations, and YARA uses a score maximum.

**RU.** Следующий шаг по умолчанию — изучение отчёта. Отдельный слабый признак не является основанием для автоматического карантина или удаления. Действия с файлом требуют проверки и отдельного подтверждения; системные файлы сохраняют защиту.

**EN.** The default next step is report review. An isolated weak signal does not justify automatic quarantine or deletion. File actions require review and separate confirmation; system-file protections remain in force.

### Формулировки RU/EN / RU/EN wording

**RU.** Переводите наблюдение и его ограничения вместе. Сохраняйте исходные `engine`, `rule_id`, имена полей и значение IOC для поиска в JSON; рядом можно показать понятное название. Не превращайте техническое имя правила в утверждение о произошедшем событии.

**EN.** Translate the observation and its limits together. Keep the original `engine`, `rule_id`, field names and IOC value searchable in JSON, alongside a readable label. A technical rule name must not become a claim that an event occurred.

| Наблюдение / Observation | RU: рекомендуемый текст | EN: recommended copy |
| --- | --- | --- |
| Static import combination | «Импорты допускают работу с памятью другого процесса». | “Imports support memory operations in another process.” |
| YARA match | «Условие правила выполнено; изучите совпавшие шаблоны». | “The rule condition matched; review the matching patterns.” |
| Extracted address | «В файле найден адрес; обращение к нему не установлено». | “An address was found in the file; contact with it is not established.” |
| Certificate table | «Таблица сертификатов присутствует; подпись не проверена». | “A certificate table is present; the signature has not been verified.” |
| Zero score with limited coverage | «Нулевая оценка при неполном анализе; проверьте причину ограничения». | “Zero score with incomplete analysis; review the coverage limit.” |

### Смещение и полнота / Offsets and completeness

- **RU:** `offset` у находки — позиция доказательства в файле, например поле заголовка или запись импорта; это не обязательно адрес подозрительной инструкции. RVA — адрес относительно базы загруженного образа, VA — адрес с базой, файловое смещение — позиция на диске [S1]. **EN:** A finding's `offset` locates evidence such as a header field or import entry, not necessarily a suspicious instruction. RVA is relative to the loaded image base, VA includes that base, and a file offset locates bytes on disk [S1].
- **RU:** `None`/`null` означает «точное смещение недоступно», а не байт 0. Для декодированного текста сохраняйте индекс источника и родителей; не подставляйте смещение строки в декодированном буфере как смещение исходного файла. **EN:** `None`/`null` means an exact offset is unavailable, not byte zero. Preserve decoded-source indexes and parents; never present a decoded-buffer position as an original-file offset.
- **RU:** Полный SHA-256 и неполный разбор формата совместимы: потоковое хеширование может завершиться, даже если парсер достиг лимита. `analysis.limit`, `rules.analysis.limit`, `complete=false` и `truncated=true` требуют явного пояснения. **EN:** A complete SHA-256 can coexist with incomplete format analysis: streaming hashing can finish while a parser reaches its limit. Explain `analysis.limit`, `rules.analysis.limit`, `complete=false` and `truncated=true` explicitly.

| Доказательство / Evidence | Где искать / Where to look | RU / EN: ограничение / limit |
| --- | --- | --- |
| `pe.section.rwx` | `Finding.offset`: поле `Characteristics` в таблице секций / section-table `Characteristics` field | RU: Флаги описывают разрешения секции образа, а не наблюдавшуюся запись в память. EN: Flags describe image-section permissions, not an observed memory write. |
| `pe.section.high_entropy` | `Finding.offset`: начало исходных данных секции / start of raw section data | RU: Это начало измеряемой области, не точное место скрытого содержимого. EN: This locates the measured region, not a hidden payload. |
| `yara.<rule>` | Самое раннее сохранённое совпадение строки; иногда `null` / earliest retained string match, sometimes `null` | RU: Условие может зависеть от нескольких строк или размера; одно смещение не объясняет всё условие. EN: A condition may depend on multiple strings or file size; one offset cannot explain the entire condition. |
| `IocReport.indicators` | `source`, `offset`, `decoded_source` и связанные записи `IocReport.decoded` / and linked `IocReport.decoded` records | RU: У декодированного кандидата сохраняйте цепочку преобразований; не придумывайте позицию в исходном файле. EN: Preserve a decoded candidate's transform chain; do not invent an original-file location. |

**RU.** Это правила представления существующих данных, не новые поля API. Базовый `Finding` содержит `engine`, `rule_id`, `offset` и `explanation`; отдельного веса, вероятности или уровня уверенности у него нет. Метаданные правила и подробные совпадения берите из результата API правил, когда он доступен, а не восстанавливайте из названия находки.

**EN.** These are presentation rules for existing data, not new API fields. A base `Finding` contains `engine`, `rule_id`, `offset` and `explanation`; it has no individual weight, probability or confidence field. Obtain rule metadata and detailed matches from the rules API result when available rather than reconstructing them from a finding name.

### Профиль проверки / Scan coverage by profile

**RU.** Отсутствие находки имеет смысл только с учётом выполненных проверок. Названия режимов интерфейса и профили движка — разные поля: выбор всего диска задаёт область поиска, но сам по себе не включает глубокий анализ каждого формата. Сохраняйте профиль, выбранные правила и ограничения рядом с результатом.

**EN.** An absent finding is meaningful only in the context of checks performed. UI scan modes and engine profiles are different fields: selecting a whole disk changes scope without necessarily enabling deep format analysis. Retain the profile, selected rules and limits alongside the result.

| Engine profile | RU | EN |
| --- | --- | --- |
| `quick` | Потоковые индикаторы, имя файла и подключённая база; глубокий разбор PE и дизассемблирование не выполняются. «Нет PE-находок» здесь не означает «PE проверен без замечаний». | Streaming indicators, filename checks and the attached database; no deep PE parsing or disassembly. “No PE findings” does not mean “PE checks passed.” |
| `smart` | Дополнительно — ограниченный анализ скриптов из того же чтения; полный разбор форматов остаётся за `deep`. | Adds bounded script analysis from the same read; complete format analysis remains a `deep` operation. |
| `deep` | Глубокие парсеры, рекурсивные архивы и статический разбор кода в пределах бюджетов; выбранные правила и отдельные лимиты всё равно проверяются. | Deep parsers, recursive archives and static code analysis within budgets; selected rules and individual limits still govern coverage. |

**RU.** Явно выбранные пакеты правил применяются во всех профилях. Быстрый режим не подразумевает загрузку всего YARA-Forge; отсутствие совпадений не распространяется на незагруженные правила. При отмене показывайте незавершённую проверку, а не итог «чисто» для оставшихся файлов.

**EN.** Explicitly selected rule packs apply in every profile. Fast scanning does not imply loading all of YARA-Forge; no matches says nothing about rules that were not loaded. On cancellation, show an unfinished scan rather than assigning a clean result to remaining files.

## 2. PE: структура и код / PE structure and code

Идентификаторы ниже взяты из текущего кода Vigor. Семантика полей PE: [S1]. / The identifiers below come from Vigor's current implementation. PE field semantics: [S1].

### Секции и упаковка / Sections and packing

| Signal | RU: текст для человека | EN: human-readable copy |
| --- | --- | --- |
| `pe.section.rwx` | **Секция доступна для записи и исполнения.** Это допускает изменение кода в памяти; похожие разрешения бывают у JIT-компиляторов, упаковщиков и средств защиты ПО. Проверьте назначение секции и другие находки. | **A section is writable and executable.** This permits code modification in memory; JIT compilers, packers and software protectors can use similar permissions. Review the section's purpose and other findings. |
| `pe.section.high_entropy` | **Значения байтов в исполняемой секции распределены почти равномерно.** Возможны сжатие или шифрование; это также бывает у легитимного ПО. Сопоставьте размер, энтропию и точку входа. | **An executable section has a nearly uniform byte distribution.** Compression or encryption is possible, including in legitimate software. Compare its size, entropy and entry point. |
| `pe.packer.section_layout` | **Название и структура секции похожи на упаковщик.** Имя подкреплено энтропией или расширением секции. Упаковка не устанавливает вредоносность; проверьте происхождение файла и независимые признаки. | **A section's name and layout resemble a packer.** Entropy or section expansion corroborates the name. Packing does not establish malware; review file provenance and independent evidence. |
| `pe.section.virtual_expansion` | **Исполняемая секция в памяти значительно больше данных на диске.** Это может быть место для распаковки, но возможно и нестандартное размещение данных. Проверьте размеры и точку входа; обычная неисполняемая BSS этим правилом не оценивается. | **An executable section is much larger in memory than on disk.** It may reserve unpacking space, but unusual data layouts can also explain it. Review sizes and entry point; ordinary non-executable BSS is not scored by this rule. |
| `pe.section.size_ratio` | **У исполняемой секции повышено отношение виртуального размера к исходному, и высокая энтропия.** Сочетание совместимо с упаковкой. Сравните с известной сборкой того же продукта. | **An executable section has both an elevated virtual/raw size ratio and high entropy.** The combination is consistent with packing. Compare it with a known build of the same product. |
| `pe.section.raw_excess` | **Данные секции выходят за её виртуальный размер и обычное выравнивание.** Возможны дополнительные данные или нестандартная компоновка. Проверьте диапазон; наличие лишних байтов не означает полезную нагрузку. | **Section data exceeds its virtual size plus normal alignment padding.** Extra data or unusual linking may explain it. Inspect the range; extra bytes do not establish a payload. |
| `pe.overlay.present` | **После секций есть дополнительные данные вне таблицы сертификатов.** Установщики и отладочная информация используют оверлеи законно. Это информационная находка с весом 0. | **Additional data follows the sections outside certificate data.** Installers and debug information legitimately use overlays. This is informational evidence with zero weight. |

**RU.** Энтропия измеряется в битах на байт (0–8), а не в процентах вредоносности. Текущее правило высокой энтропии требует исполняемую секцию, исходный размер не менее 512 байт и энтропию ≥7,2. Правило отношения размеров дополнительно требует виртуальный размер ≥8192 байт и отношение >4 и ≤8. Для сильного расширения применяется отдельное правило: виртуальный размер >`max(raw_size × 8, 4096)`. Имя секции само по себе не даёт находку упаковщика. Эти пороги описывают реализацию, а не универсальные границы безопасности.

**EN.** Entropy is measured in bits per byte (0–8), not a malware percentage. The current high-entropy rule requires an executable section, at least 512 raw bytes and entropy ≥7.2. The size-ratio rule also requires virtual size ≥8192 bytes and a ratio >4 and ≤8. Extreme expansion uses a separate rule: virtual size >`max(raw_size × 8, 4096)`. A section name alone does not produce a packer finding. These thresholds describe the implementation, not universal safety boundaries.

### Точка входа / Entry point

| Signal | RU | EN |
| --- | --- | --- |
| `pe.entry.outside_text` | **Точка входа находится в другой секции при наличии `.text`.** Нестандартные компоновщики тоже создают такой файл; вес низкий. Проверьте разрешения секции и реальные байты точки входа. | **The entry point is in another section while `.text` exists.** Custom linkers also produce this layout; its weight is low. Review section permissions and actual entry bytes. |
| `pe.entry.not_executable` | **Точка входа указывает в секцию без разрешения исполнения.** Это несогласованность структуры; возможны повреждение, нестандартная сборка или упаковка. Проверьте заголовок, не запускайте файл для проверки. | **The entry point targets a section without execute permission.** This is a structural inconsistency that may reflect corruption, custom tooling or packing. Inspect the header without executing the file. |
| `pe.entry.unmapped` | **RVA точки входа не попадает ни в одну секцию.** Возможны некорректный файл или необычная компоновка. Сопоставьте RVA с таблицей секций; выполнение не установлено. | **The entry RVA does not map to any section.** The file may be malformed or unusually linked. Compare the RVA with the section table; execution is not established. |
| `pe.entry.zero_fill` | **Точка входа попадает в виртуальную область без соответствующих байтов на диске.** Обычный просмотр исходных инструкций там невозможен. Проверьте виртуальный и исходный размеры секции. | **The entry point lies in virtual space without corresponding on-disk bytes.** Ordinary inspection cannot recover entry instructions there. Review the section's virtual and raw sizes. |
| `pe.entry.missing` | **У исполняемого образа не указана точка входа.** Это допустимо для некоторых файлов только с ресурсами; правило не применяется так же к DLL. Уточните назначение файла. | **An executable image has no entry point.** This can be valid for resource-only images; DLLs are treated differently. Check the intended file type. |

### Заголовки и диапазоны / Headers and ranges

| Signal | RU | EN |
| --- | --- | --- |
| `pe.headers.alignment`, `pe.section.misaligned` | **Выравнивание заголовков или секций несогласованно.** Возможны повреждение и нестандартные инструменты. Проверьте объявленные значения и фактические смещения. | **Header or section alignment is inconsistent.** Corruption and custom tooling are possible explanations. Compare declared values with actual offsets. |
| `pe.section.image_bounds` | **Секция выходит за объявленный образ или пересекает заголовки.** Проверьте её диапазон и `SizeOfImage`; не приравнивайте ошибку структуры к выполнению вредоносного кода. | **A section exceeds the declared image or overlaps headers.** Review its range and `SizeOfImage`; a structural anomaly is not evidence that malicious code ran. |
| `pe.section.raw_overlap`, `pe.section.virtual_overlap` | **Диапазоны двух секций пересекаются на диске или в памяти.** Это затрудняет однозначный разбор; возможны упаковка и некорректная сборка. Сохраните оба диапазона. | **Two section ranges overlap on disk or in memory.** This makes interpretation ambiguous; packing or malformed output may explain it. Preserve both ranges. |
| `pe.timestamp.future` | **Отметка COFF более чем на сутки в будущем.** Возможны неверные часы и особенности сборки; дата не доказывает подделку. Значения 0, `0xFFFFFFFF` и распознанная воспроизводимая сборка исключены из этого правила. | **The COFF timestamp is over one day in the future.** Clock errors and build tooling can explain it; the date does not establish tampering. Zero, `0xFFFFFFFF` and recognized reproducible builds are excluded by this rule. |
| `pe.rich_header.malformed`, `pe.rich_header.checksum` | **Структура или контрольная сумма Rich Header необычна.** Возможны изменение после сборки и нестандартная DOS-заглушка. Это слабый признак, не подтверждение заражения; проверьте происхождение файла. | **The Rich Header structure or checksum is unusual.** Post-build edits and custom DOS stubs can explain it. This is weak evidence, not proof of infection; review provenance. |

### Оверлей и границы сертификата / Overlay and certificate boundaries

| Evidence | RU | EN |
| --- | --- | --- |
| `pe.overlay.present` | **После данных секций остались байты вне таблицы сертификатов.** Вес находки — 0. Так хранятся и ресурсы установщиков; наличие оверлея не доказывает скрытый исполняемый файл. Сопоставьте диапазоны, размер и назначение данных. | **Bytes remain beyond section data, outside the certificate table.** This finding has weight 0. Installers also store resources there; an overlay does not establish a hidden executable. Compare ranges, size and purpose. |
| Certificate directory position | **Адрес таблицы сертификатов — файловое смещение, не RVA** [S1]. Не переводите его через виртуальные адреса секций и не считайте все байты после секций сертификатом. | **The certificate directory uses a file offset, not an RVA** [S1]. Do not map it through section virtual addresses or treat all bytes beyond sections as certificate data. |

**RU.** Vigor исключает размер таблицы сертификатов из оценки дополнительных байтов и не создаёт находку для одного лишь выравнивания перед конечной таблицей. Это описание текущего правила, а не проверка подписи. Для контроля используйте сертификат без дополнительных данных, затем добавьте нейтральный хвост; ожидайте информационную находку только во втором случае. Не открывайте хвост как программу.

**EN.** Vigor subtracts certificate-table size from extra bytes and suppresses a finding for alignment alone before a terminal certificate table. This describes the current rule, not signature verification. Use a certificate-only control, then add an inert tail; expect informational evidence only in the latter case. Never open the tail as a program.

### Импорты: возможности, а не события / Imports indicate capability

**RU.** Движок `pe-imports` сопоставляет реальные записи импорта с библиотекой и именем функции. Просто найденная в тексте API-строка не равна импорту. Даже подтверждённый импорт не устанавливает вызов, целевой процесс или аргументы. Инъекция описана как техника в MITRE ATT&CK [S4], но совпадение импортов не подтверждает её применение.

**EN.** The `pe-imports` engine matches actual import entries by library and function name. An API string in arbitrary text is not an import. Even a verified import does not establish a call, target process or arguments. MITRE ATT&CK describes injection as a technique [S4]; matching imports does not establish that the technique occurred.

| Signal | RU | EN |
| --- | --- | --- |
| `pe.imports.process_hollowing` | **Есть сочетание импортов для создания процесса, замены памяти и продолжения потока.** Оно совместимо с подменой образа процесса. Инструменты отладки тоже управляют процессами; изучите каждую запись и независимые находки. | **Imports combine process creation, memory replacement and thread continuation capabilities.** This is compatible with process hollowing. Debugging tools also manage processes; review each import and independent findings. |
| `pe.imports.remote_thread_injection` | **Импорты позволяют обращаться к процессу, выделять и записывать память, создавать поток.** Это возможность вмешательства в другой процесс, а не доказанная инъекция. Проверьте назначение программы. | **Imports support process access, memory allocation/writing and thread creation.** This is a remote-process capability, not observed injection. Review the program's purpose. |
| `pe.imports.apc_injection` | **Импорты сочетают доступ к процессу, работу с памятью и очередь APC.** APC используются и законно. Сопоставьте комбинацию с источником файла и другими признаками. | **Imports combine process access, memory operations and APC queueing.** APCs also have legitimate uses. Compare the combination with provenance and other evidence. |
| `pe.imports.section_injection` | **Импорты допускают работу с отображениями секций и потоками.** Локальные отображения и системные обёртки имеют сходные импорты; вес зависит от дополнительного доступа к процессу и записи памяти. | **Imports support section mapping and thread operations.** Local mappings and system wrappers can import similar APIs; weight depends on corroborating process access and memory writing. |
| `pe.imports.reflective_injection` | **Есть локальные возможности загрузки библиотек и динамического кода.** Историческое имя правила не означает инъекцию: JIT, графические движки и плагины используют тот же набор. Вес 5; распознанные CLR-точки входа исключают эту находку. | **Local library-loading and dynamic-code capabilities are present.** The historical rule name does not establish injection: JIT, graphics and plugin systems use this set. Weight is 5; recognized CLR entry points suppress this finding. |
| `pe.imports.anti_debug` | **Есть сочетание явных проверок отладчика и дополнительных возможностей.** Так работают и защищённые коммерческие приложения. Покажите конкретные импорты; не утверждайте, что файл обнаружил песочницу. | **Explicit debugger checks occur with additional capabilities.** Protected commercial applications can do this too. Show the actual imports without claiming that the file detected a sandbox. |
| `pe.imports.keylogging` | **Есть сочетание импортов для состояния клавиатуры, хуков или активного окна.** Горячие клавиши и специальные возможности тоже используют их. Это не доказательство записи или отправки нажатий. | **Imports combine keyboard-state, hook or foreground-window capabilities.** Hotkeys and accessibility tools also use these APIs. This does not establish recorded or transmitted keystrokes. |

**RU.** Пересекающиеся удалённые комбинации сохраняют все пояснения, но дают только самый сильный из своих весов. Неподтверждённые или только native-комбинации ограничены 10 баллами без подходящего Win32-импорта создания/доступа к процессу. Ни путь, ни имя издателя, ни наличие сертификата не отменяют подтверждённую комбинацию.

**EN.** Overlapping remote-process combinations retain every explanation but contribute only their strongest weight. Uncorroborated or native-only combinations are capped at 10 points without a matching Win32 process creation/access import. A path, publisher name or certificate presence does not suppress a corroborated combination.

### Сертификаты, хеши и дизассемблирование / Certificates, hashes and disassembly

| Evidence | RU | EN |
| --- | --- | --- |
| `pe.certificate_present` | **Есть таблица сертификатов PE.** Это поле сводки, не проверка подписи. Отсутствие таблицы также не означает вредоносность: возможна подпись через каталог. | **A PE certificate table is present.** This is summary metadata, not signature verification. Absence does not imply malware; catalog signing is also possible. |
| `db.certificate.sha256` | **В контейнере найден сертификат с отпечатком из локальной базы.** Хеш относится к полному DER-сертификату X.509, а не всему файлу или PKCS#7. Это не устанавливает, какой сертификат подписал файл, действительна ли подпись, доверена ли цепочка и проверен ли отзыв. | **An embedded certificate fingerprint matches the local database.** The hash covers the complete DER X.509 certificate, not the file or PKCS#7 wrapper. It does not establish which certificate signed the file, signature validity, chain trust or revocation status. |
| SHA-256 match | **Байты файла соответствуют записи локальной базы.** Проверьте источник, дату и метку записи: точное совпадение подтверждает идентичность байтов, а качество вердикта зависит от базы. | **The file bytes match a local database record.** Review record origin, date and label: an exact match establishes byte identity, while the verdict depends on database quality. |
| `pe.imphash` / imphash match | **Совпадает MD5-отпечаток нормализованных импортов в порядке таблицы.** Это полезно для поиска сходных сборок [S5], но разные файлы могут иметь одинаковые импорты; возможны и коллизии хеша. Сравните сами записи импорта. Это не идентичность файла или доказанное семейство. | **The MD5 fingerprint of normalized imports in table order matches.** This helps find related builds [S5], but different files can have identical imports, and hash collisions are possible. Compare the import entries themselves. It does not establish file identity or family attribution. |
| `FileHashes.fuzzy_hash` / fuzzy similarity | **Есть сходство по ограниченному отпечатку частей файла.** Это повод для сравнения, а не вероятность заражения. Потоковый отпечаток `FuzzyHash` версии `v1` отличается от TLSH; сравнивайте совместимые алгоритм и версию. | **A bounded piecewise fingerprint is similar.** This is a comparison lead, not an infection probability. The streaming `v1` `FuzzyHash` differs from TLSH; compare compatible algorithms and versions. |
| FNV-1a | **Быстрый некриптографический отпечаток.** Подходит для технического сравнения, но не заменяет SHA-256 при проверке целостности или идентичности. | **A fast non-cryptographic fingerprint.** Useful for technical comparison, but not a substitute for SHA-256 integrity or identity checks. |
| Entry instructions / CFG | **Байты статически декодированы как инструкции выбранной архитектуры.** Ветка, системный вызов или цикл не доказывают выполнение и цель; данные могут напоминать код. Укажите архитектуру, диапазон и усечение. | **Bytes were statically decoded as instructions for the selected architecture.** A branch, system call or loop does not establish execution or intent; data can resemble code. Show architecture, range and truncation. |

**RU.** Проверка Authenticode — отдельная операция с политикой доверия [S6]; Vigor её не заменяет. Bloom-фильтр локальной базы — предварительный фильтр; один его ответ не считается точным совпадением.

**EN.** Authenticode verification is a separate operation with a trust policy [S6]; Vigor does not replace it. The local database's Bloom filter is a prefilter; a Bloom hit alone is not an exact match.

**RU.** В библиотеке есть также отдельные необязательные API `TlshHash` и `authentihash`; они не являются полями текущего потокового `FileHashes` и сами не добавляют баллы. У TLSH расстояние меньше для более близких отпечатков; его нельзя показывать как процент уверенности или смешивать с оценкой сходства `FuzzyHash`. Authentihash исключает определённые поля PE и таблицу сертификатов: совпадение не доказывает тождество всех байтов или действительность подписи. Неподдерживаемая структура PE может дать ошибку вычисления; не заменяйте её пустым хешем или оценкой «чисто».

**EN.** The library also exposes separate optional `TlshHash` and `authentihash` APIs; these are not fields in the current streaming `FileHashes` and add no threat points themselves. Smaller TLSH distance means closer fingerprints; it is neither a confidence percentage nor interchangeable with `FuzzyHash` similarity. Authentihash excludes specific PE fields and certificate data: a match does not establish identity of all bytes or a valid signature. An unsupported PE layout can produce a computation error; do not replace it with an empty hash or a clean assessment.

### Пример карточки PE / Example PE finding card

Все значения учебные. / All values are illustrative.

| Field | RU | EN |
| --- | --- | --- |
| Title | Секция допускает запись и исполнение | Section permits writing and execution |
| Observation | `engine=pe`, `rule_id=pe.section.rwx`; в поле флагов секции `.demo` установлены биты записи и исполнения. | `engine=pe`, `rule_id=pe.section.rwx`; section `.demo` has the write and execute bits set. |
| Evidence | Файловое смещение `0x1AC` указывает на поле флагов в таблице секций, а не на инструкции. | File offset `0x1AC` identifies the flags field in the section table, not instructions. |
| Meaning | Разрешения совместимы с изменением кода в памяти; упаковщики и средства защиты ПО тоже используют их. | Permissions are compatible with modifying code in memory; packers and software protectors also use them. |
| Limit | Изменение памяти и выполнение кода не наблюдались. Одна находка не устанавливает заражение. | No memory modification or execution was observed. One finding does not establish infection. |
| Next step | Проверьте источник файла, назначение секции, точку входа и независимые находки. | Review file origin, section purpose, entry point and independent findings. |

**RU.** `SectionEntropy.millibits=7200` означает 7,2 бита/байт, а не 72% риска. Не называйте конкретный упаковщик только по энтропии. Если одновременно показаны RWX, энтропия и имя упаковщика, поясните, что они могут описывать одну и ту же секцию.

**EN.** `SectionEntropy.millibits=7200` means 7.2 bits/byte, not 72% risk. Entropy alone cannot name a packer. When RWX, entropy and a packer-like name appear together, explain that they may describe the same section.

## 3. YARA: совпадение условия / A YARA condition matched

| Evidence | RU | EN |
| --- | --- | --- |
| `signature-rules` / `yara.<rule>` | **Выполнено условие правила `{rule}`.** Покажите идентификатор правила, совпавшие строковые идентификаторы и доступное смещение. Имя правила — гипотеза автора, а не доказанная атрибуция. | **Rule `{rule}` evaluated true.** Show the rule ID, matched string identifiers and available offset. A rule name expresses its author's hypothesis, not proven attribution. |
| `$a`, `$b` and offsets | **Есть совпадения указанных шаблонов.** В сводке смещение может быть самым ранним среди совпавших строк; оно не является диапазоном всей находки. Условие без строк может совпасть без смещения. | **The listed patterns matched.** A summary offset can be the earliest matched string; it does not identify the entire finding's range. A string-free condition can match without an offset. |
| `nocase`, `ascii`, `wide`, hex wildcards | **Правило учитывает варианты регистра, кодировки или байтов.** Более широкий шаблон может совпасть с текстом документации или ресурсами. `wide` не означает поддержку любого Unicode. | **The rule allows case, encoding or byte variations.** A broader pattern may match documentation or resources. `wide` does not mean support for arbitrary Unicode. |
| Skipped external rule / `rules.analysis.limit` | **Часть правил или данных не проверена.** Покажите причину и количество пропусков. Отсутствие совпадений при неполном покрытии не является отрицательным результатом для всего пакета. | **Some rules or data were not evaluated.** Show the reason and skipped count. No matches with incomplete coverage is not a negative result for the whole pack. |

**RU.** В YARA `meta` — метаданные автора, а истинность задаётся `condition` [S2]. Vigor отдельно использует `meta.severity` для оценки: `critical` → 85; `malicious`/`high` → 60; `suspicious`/`medium` → 25; `clean`/`informational`/`info`/`low` → 0; неизвестное значение → 50; отсутствующее поле → 60. Итог становится максимумом текущей оценки и оценки правила, а не суммой всех совпадений. Информационное совпадение остаётся доказательством даже при нулевом весе.

**EN.** YARA `meta` contains author metadata; `condition` determines a match [S2]. Vigor separately maps `meta.severity` to score: `critical` → 85; `malicious`/`high` → 60; `suspicious`/`medium` → 25; `clean`/`informational`/`info`/`low` → 0; unknown values → 50; missing severity → 60. The result is the maximum of the existing score and the rule score, not the sum of all matches. An informational match remains evidence with zero weight.

**RU.** Реализован ограниченный YARA-совместимый синтаксис. Документация YARA описывает исходный продукт, а не обещание полной совместимости Vigor. Внешний загрузчик пропускает неподдерживаемые условия, модули, regex и `fullword`, не упрощая их до более широких правил; `include` не выполняется, private-правила пропускаются. Неподдерживаемое global-условие отклоняет CLI-пакет, чтобы не ослабить остальные правила. Проверяйте диагностику загрузки и [локальное описание поддержки](../../README.md#external-yara-packs-and-large-hash-feeds).

**EN.** Vigor implements a limited YARA-compatible syntax. Upstream documentation describes YARA, not a promise of full Vigor compatibility. The external loader skips unsupported conditions, modules, regex and `fullword` without simplifying them into broader rules; includes are not followed and private rules are skipped. Unsupported global guards reject the CLI pack to avoid weakening other rules. Review loader diagnostics and the [local support description](../../README.md#external-yara-packs-and-large-hash-feeds).

### Нет совпадения или нет проверки? / No match or no evaluation?

**RU.** В интерфейсе различайте следующие состояния. Названия строк — рекомендуемый текст, а не новые значения API. Диагностика загрузчика относится к пакету, а `rules.analysis.limit` — к конкретному файлу; не переносите отказ одного файла на остальные.

**EN.** Distinguish the following states in the interface. Row labels are proposed copy, not new API values. Loader diagnostics describe the pack; `rules.analysis.limit` describes a file. One file's limit does not imply failure for every file.

| State / evidence | RU | EN |
| --- | --- | --- |
| Loaded and evaluated; no match | **Условия загруженных правил не выполнены на проверенных данных.** Сохраните профиль и состав пакета; вывод не относится к другим правилам или непрочитанным данным. | **Loaded rule conditions did not match the evaluated data.** Retain the profile and pack selection; this says nothing about other rules or unexamined bytes. |
| `ExternalRulePack.skipped` | **Правило не проверялось: синтаксис не поддерживается.** Покажите `name`, `position` и `reason`. Это не отрицательный результат правила. | **Rule not evaluated: unsupported syntax.** Show `name`, `position` and `reason`. This is not a negative rule result. |
| Compile error / rejected global guard | **Пакет не применён из-за ошибки загрузки.** Покажите ошибку; не подменяйте отказ пустым успешным набором. | **Pack not applied because loading failed.** Show the error; do not substitute an empty successful rule set. |
| `rules.analysis.limit` | **Для файла больше 64 MiB пропущено сопоставление правил.** Полное хеширование не отменяет этот пропуск. | **Rule matching skipped because this file exceeds 64 MiB.** Complete hashing does not remove this coverage gap. |
| Informational match / zero score | **Правило совпало с информационным уровнем.** Покажите доказательство и нулевой вес, а не «совпадений нет». | **A rule matched at informational severity.** Show the evidence and zero weight, rather than “no matches.” |

**RU.** В исходной YARA глобальные условия ограничивают другие правила в пространстве имён, а private-правила не выводятся самостоятельно [S2]. Это не разрешение удалить такие условия при импорте: Vigor консервативно отклоняет global-семантику. Ошибка совместимости не подтверждает ни вредоносность, ни безопасность файла.

**EN.** Upstream YARA global conditions gate other rules in their namespace, while private rules are not reported independently [S2]. This does not permit removing those conditions on import: Vigor conservatively rejects global semantics. A compatibility error establishes neither malware nor safety.

### Пример карточки YARA / Example YARA finding card

**RU.** Используется только нейтральное правило `vigor_demo` из раздела 5. Смещения ниже относятся к ASCII-входу из примера, а не к UTF-16-варианту.

**EN.** This uses only the neutral `vigor_demo` rule in section 5. Offsets below refer to its ASCII input, not the UTF-16 variant.

| Field | RU | EN |
| --- | --- | --- |
| Title | Совпало учебное правило `vigor_demo` | Demonstration rule `vigor_demo` matched |
| Observation | Условие `all of them` выполнено: найдены маркеры `$a` и `$b`. | Condition `all of them` is true: markers `$a` and `$b` matched. |
| Evidence | `engine=signature-rules`, `rule_id=yara.vigor_demo`; `$a` начинается с байта 0, `$b` — с байта 15; смещение сводной находки — 0. | `engine=signature-rules`, `rule_id=yara.vigor_demo`; `$a` starts at byte 0 and `$b` at byte 15; the summary finding's offset is 0. |
| Meaning | Правило подтверждает наличие обоих маркеров. `meta.severity=informational` даёт вес 0 и сохраняет находку. | The rule establishes that both markers are present. `meta.severity=informational` contributes zero weight and retains the finding. |
| Limit | Это проверка семантики правила; вредоносность, семейство и выполнение не устанавливаются. | This tests rule semantics; it establishes neither malware, family attribution nor execution. |
| Next step | Для рабочего правила проверьте источник пакета, условие целиком, версию и диагностику загрузки. | For a production rule, review pack origin, the complete condition, version and loader diagnostics. |

## 4. IOC: найденные кандидаты / Extracted IOC candidates

**RU.** Кандидат IOC — строка подходящего вида, не установленный факт компрометации. Извлечение `Url`, `Domain`, `Ip` и `Wallet` в `src/ioc.rs` само по себе не меняет оценку. Отдельная находка парсера фишинга или точное совпадение базы могут её менять. Найденный URL не означает, что файл открывал его; отчёт не должен автоматически переходить по адресам, выполнять DNS-запросы или загружать содержимое.

**EN.** An IOC candidate is a syntactically plausible value, not established compromise. Extracting `Url`, `Domain`, `Ip` and `Wallet` in `src/ioc.rs` does not itself change the score. Separate phishing-parser findings or exact database matches can affect it. A recovered URL does not establish that the file contacted it; reports should not automatically open addresses, resolve DNS or fetch content.

| Candidate | RU | EN |
| --- | --- | --- |
| URL / domain | **В содержимом есть адрес.** Это может быть ссылка справки, обновления, телеметрии или документации. Сохраните полный адрес как инертный текст, источник и смещение; отдельно оцените контекст. | **The content contains an address.** Help links, updates, telemetry and documentation are benign possibilities. Preserve the full address as inert text with source and offset; assess context separately. |
| IP | **Есть строка, похожая на IP-адрес.** Она может относиться к примеру, локальной сети или конфигурации. Числа версии в PE-манифесте могут выглядеть так же; извлекатель учитывает распознанный контекст версии, но контекст не всегда доступен. | **A string resembles an IP address.** It may be an example, private-network value or configuration. PE manifest version numbers can look identical; recognized version context is handled, but context is not always available. |
| Wallet | **Есть строка подходящего формата адреса кошелька.** Это синтаксический кандидат: контрольная сумма, владелец, операция перевода и подмена буфера обмена не установлены. | **A string has a wallet-address-like format.** This is a syntactic candidate: checksum validity, ownership, a transfer or clipboard replacement is not established. |
| Decoded URL / text | **Адрес восстановлен преобразованием данных.** Покажите `transform`, `depth`, `parent` и `decoded_source`; кодирование бывает и в обычных ресурсах. Декодирование данных не означает выполнение команды. | **A transform recovered the address.** Show `transform`, `depth`, `parent` and `decoded_source`; ordinary resources also encode content. Decoding data does not establish command execution. |
| Lookalike / punycode / IP-literal host | **Адрес имеет необычное написание или числовой узел.** Возможна маскировка, но международные домены и числовые адреса законны. Сравните отображаемый узел с ожидаемым источником; не объявляйте бренд по сходству букв. | **The address uses unusual spelling or a numeric host.** It may disguise a destination, but internationalized domains and numeric addresses are legitimate. Compare the displayed host with the expected origin; letter similarity does not establish a brand. |
| Shortener / redirect-looking parameter | **Адрес может скрывать конечное назначение.** Без сетевого обращения конечная точка неизвестна. Не называйте параметр доказанной цепочкой перенаправлений. | **The address may hide a destination.** Without a network request, the final endpoint is unknown. A parameter alone is not an observed redirect chain. |
| Document phishing context | **Парсер обнаружил признаки приманки или необычную ссылку.** У PDF находка может относиться к конкретному URL; у Office/EML контекст может относиться ко всему документу. Не переносите автоматически подозрение на каждый адрес. | **The parser found lure indicators or an unusual link.** PDF findings may be URL-specific; Office/EML context may describe the whole document. Do not automatically attribute suspicion to every address. |

**RU.** Сохраняйте границы доказательства: `source` может быть `original`, `decoded` или `document`. Точное исходное смещение доступно не всегда, особенно после UTF-16, декодирования и разбора контейнера. `complete=false` означает ограниченное покрытие, а не повреждение каждого найденного значения. Текущие лимиты извлекателя: вход 4 MiB, 256 кандидатов, значение до 2048 байт, до 128 источников декодирования, до 8192 байт текста на источник и общий бюджет декодированного текста 256 KiB; более ранний лимит парсера также может сократить результат.

**EN.** Preserve evidence boundaries: `source` can be `original`, `decoded` or `document`. Exact original offsets are not always available, particularly after UTF-16 normalization, decoding or container parsing. `complete=false` means limited coverage, not that every retained value is invalid. Current extractor ceilings are 4 MiB input, 256 candidates, 2048 bytes per value, 128 decoded sources, 8192 bytes of text per source and a 256 KiB total decoded-text budget; an earlier parser limit can further reduce coverage.

### Число кандидатов и повторения / Candidate counts and repetitions

**RU.** Один URL может дать две записи: сам URL и извлечённый из него домен или IP. Например, `https://training.invalid/review` и `training.invalid` описывают один адрес назначения, а не два независимых подтверждения. Извлекатель устраняет повторения по типу, значению и индексу источника декодирования; для повторной записи сохраняется первое доказательство. Число строк — число сохранённых кандидатов, не число всех вхождений, соединений или заражений. Один адрес в разных источниках декодирования может остаться несколькими строками.

**EN.** One URL can yield two records: the URL and its extracted domain or IP. For example, `https://training.invalid/review` and `training.invalid` describe one destination, not two independent confirmations. The extractor deduplicates by kind, value and decoded-source index, retaining the first evidence for a repeated record. Row count means retained candidates, not all occurrences, connections or infections. One address in different decoded sources can remain as several rows.

**RU.** Если для чтения интерфейс сокращает или обезвреживает адрес, сохраняйте исходное извлечённое значение отдельно. Не меняйте регистр пути или параметры URL ради объединения строк: разные значения могут обозначать разные ресурсы. Не связывайте домен с владельцем или репутацией без отдельного источника и даты проверки.

**EN.** If the interface shortens or defangs an address for display, retain the original extracted value separately. Do not change URL path case or query parameters to merge rows: different values can identify different resources. Ownership and reputation require a separate source and review date.

### Какой узел указан в URL? / Which part of a URL is the host?

**RU.** Адресная часть URI [S10] может включать `userinfo@host:port`; путь, запрос и фрагмент отделены. Показывайте узел рядом с инертным URL. Примеры учебные.

**EN.** URI authority [S10] permits `userinfo@host:port`; path, query and fragment are separate. Show the host beside the inert URL. Examples are illustrative, without new detectors.

| Inert example | RU | EN |
| --- | --- | --- |
| `https://label.invalid@training.invalid/review` | Узел — `training.invalid`, не userinfo `label.invalid`. | Host: `training.invalid`; `label.invalid` is userinfo. |
| `https://training.invalid/review#label.invalid` | `label.invalid` — фрагмент, не узел. | `label.invalid` is a fragment, not the host. |
| `https://training.invalid/label.invalid` | Узел — `training.invalid`; остальное — путь. | Host: `training.invalid`; the other name is path text. |
| `https://[2001:db8::1]:8443/review` | Узел — учебный IPv6; `8443` — порт. | Host: documentation IPv6; port: `8443`. |

**RU.** Извлечение не заменяет проверку URL, IDNA или репутации. Разделяйте компоненты до декодирования: преобразование зарезервированных символов может изменить смысл [S10]. Сохраняйте оригинал и происхождение преобразований.

**EN.** Extraction does not replace URL, IDNA or reputation validation. Split components before decoding: transforming reserved characters can change meaning [S10]. Keep the original and transformation provenance.

### Пример карточки / Example finding card

Все значения ниже учебные; сетевых обращений нет. / All values below are illustrative; no network access occurs.

| Field | RU | EN |
| --- | --- | --- |
| Title | Адрес найден после декодирования | Address recovered after decoding |
| Observation | `https://training.invalid/review`, источник `decoded`, преобразование `base64`, глубина 1 | `https://training.invalid/review`, source `decoded`, transform `base64`, depth 1 |
| Meaning | Файл содержит закодированную ссылку. Это кандидат IOC без самостоятельного веса. | The file contains an encoded link. This is an IOC candidate with no independent score. |
| Limit | Соединение с адресом не наблюдалось; точное смещение исходного URL недоступно. | No connection to the address was observed; an exact original URL offset is unavailable. |
| Next step | Сопоставьте родительский источник, назначение документа и другие находки. | Compare parent-source evidence, document purpose and other findings. |

## 5. Безопасные синтетические проверки / Safe synthetic testing

### Правила подготовки / Fixture rules

**RU.** «Kaspersky-safe» здесь означает уменьшение риска ложного срабатывания на собственные сборки. Это не обещание результата проверки конкретной версией антивируса. XOR — обратимое представление данных, не шифрование с гарантией секретности и не доказательство безвредности. Не отключайте защиту и не добавляйте исключения для прохождения тестов.

**EN.** “Kaspersky-safe” here means reducing false-positive exposure in our own builds, not guaranteeing a particular antivirus version's classification. XOR is a reversible data representation, not secrecy or evidence of harmlessness. Do not disable protection or add exclusions to make tests pass.

1. **RU:** Используйте только созданные программно данные: минимальные заголовки, нейтральные маркеры, детерминированные массивы байтов и учебные адреса. Не загружайте образцы, не копируйте реальные вредоносные файлы и не используйте сырой EICAR. **EN:** Use generated data only: minimal headers, neutral markers, deterministic bytes and documentation addresses. Do not download samples, copy live malware or use raw EICAR.
2. **RU:** Строки детекторов и сигнатурные байты, включая активные структуры документов, храните числовыми XOR-массивами или в кодированных внешних ресурсах. В Rust используйте `masked!`/`masked_bytes!`, которые декодируют при выполнении; обычная константная XOR-операция может быть свёрнута компилятором обратно в строку. Не добавляйте plaintext через `include_str!`, `concat!`, сообщения `assert!` или ожидаемые значения тестов. **EN:** Store detector strings and signature bytes, including active-document structures, as numeric XOR arrays or masked external resources. Use Rust's runtime `masked!`/`masked_bytes!` helpers; ordinary constant XOR can be folded back into plaintext. Do not reintroduce plaintext through `include_str!`, `concat!`, assertion messages or test expectations.
3. **RU:** Декодируйте чувствительные фикстуры только в памяти и передавайте парсеру или `scan_bytes`. Для файловых тестов создавайте только необходимые инертные структуры в `target/test-fixtures`; используйте существующие вспомогательные функции очистки. Не сохраняйте готовые команды, документы с активными действиями или исполняемый код. **EN:** Decode sensitive fixtures only in memory and pass them to a parser or `scan_bytes`. For disk tests, create only necessary inert structures under `target/test-fixtures` and use existing cleanup helpers. Do not persist complete commands, active-action documents or executable code.
4. **RU:** Никогда не запускайте сканируемые данные и не открывайте их в приложении по ассоциации. Запуск тестового раннера или самого сканера допустим; запуск цели сканирования — нет. Все записи, временные файлы и отчёты должны оставаться внутри проекта. **EN:** Never execute scanned data or open it with an associated application. Running the test runner or scanner is allowed; running scan targets is not. Keep writes, temporary files and reports within the project.
5. **RU:** Для адресов используйте `.invalid` (например, `training.invalid`) [S7], IPv4 из TEST-NET: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` [S8] и IPv6 из `2001:db8::/32` [S9]. В URL адрес IPv6 заключается в скобки: `https://[2001:db8::1]/review`. Не выполняйте DNS или HTTP даже для учебных адресов. **EN:** Use `.invalid` addresses such as `training.invalid` [S7], TEST-NET IPv4 ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` [S8] and IPv6 from `2001:db8::/32` [S9]. Bracket IPv6 literals in URLs: `https://[2001:db8::1]/review`. Do not perform DNS or HTTP requests even for example addresses.
6. **RU:** Для каждой положительной проверки добавляйте безобидный контроль, вариант с отсутствующим обязательным признаком и граничный случай. Проверяйте `rule_id`, происхождение, доступные смещения, полноту и неизменность входа, а не только ненулевую оценку. **EN:** Pair every positive case with a benign control, a missing-required-signal case and a boundary case. Assert rule ID, provenance, available offsets, coverage and unchanged input, not just a nonzero score.

**RU.** Успех синтетического набора подтверждает проверенные условия и ограничения на этих данных. Ноль ложных срабатываний в таком наборе не оценивает их частоту на реальных файлах; обнаружение учебных признаков не измеряет защиту от реальных угроз. В отчёте о проверке указывайте состав набора, профиль и версии правил.

**EN.** A passing synthetic corpus validates the exercised conditions and limits on those fixtures. Zero false positives in that corpus does not estimate the rate on real files; detecting demonstration signals does not measure protection against real threats. Record corpus composition, profile and rule versions with validation results.

### Матрица проверок / Fixture matrix

| Signal | Положительный синтетический случай / Positive case | Контроль и проверяемый результат / Control and assertion |
| --- | --- | --- |
| Writable + executable PE section | RU: Измените только флаги секции минимального PE в памяти. EN: Change only section flags in an in-memory minimal PE. | RU: Верните только чтение/исполнение; `pe.section.rwx` должен исчезнуть. Проверьте смещение поля флагов. EN: Restore read/execute only; `pe.section.rwx` must disappear. Check the flags-field offset. |
| Entropy + packer layout | RU: Заполните исполняемую секцию ≥512 байт детерминированными равномерными данными; имя упаковщика — только из XOR-ресурса. EN: Fill an executable section ≥512 bytes with deterministic evenly distributed data; obtain a packer-like name only from an XOR resource. | RU: Проверьте 511/512 байт, низкую энтропию, неисполняемую секцию и одно имя без структуры. Последнее не даёт находку упаковщика. EN: Check 511/512 bytes, low entropy, a non-executable section and a name without corroborating layout. The name alone must not trigger the packer finding. |
| Entry point / layout | RU: Меняйте RVA, размеры и диапазоны минимального PE отдельно. EN: Mutate RVA, sizes and ranges independently in a minimal PE. | RU: Корректная точка входа, допустимые выравнивание и BSS не дают соответствующих аномалий; проверяйте RVA отдельно от файлового смещения. EN: A valid entry point, permitted alignment and ordinary BSS must avoid the corresponding anomalies; distinguish RVA from file offset. |
| Imports | RU: Создайте таблицу импортов из существующих кодированных ресурсов без исполняемого тела. EN: Construct import tables from existing encoded resources without an executable body. | RU: Удалите обязательную роль, поменяйте DLL, повторите импорт. Не должно быть ложной комбинации или роста веса от повторов. EN: Remove a required role, change the DLL and duplicate imports. Avoid invented combinations or duplicate score inflation. |
| Certificates / hashes | RU: Хешируйте инертные данные, добавьте именно их в локальную тестовую базу; для сертификатов используйте синтетический контейнер. EN: Hash inert bytes and enroll those bytes in a local test DB; use a synthetic certificate container. | RU: Изменение байта устраняет точное совпадение. Совпадение сертификата не становится «проверенной подписью». EN: A byte mutation removes an exact match. A certificate match must not become a “verified signature.” |
| YARA semantics | RU: Используйте нейтральные маркеры `VIGOR-DEMO-A` и `VIGOR-DEMO-B` с `all of them`; проверьте ASCII/wide/nocase и ограниченные hex-пропуски. EN: Use neutral `VIGOR-DEMO-A` and `VIGOR-DEMO-B` markers with `all of them`; check ASCII/wide/nocase and bounded hex jumps. | RU: По отдельности маркеры не совпадают; проверьте длину пропуска с обеих сторон границы. `informational` сохраняет находку при нулевой оценке. EN: Either marker alone must not match; test both sides of jump bounds. `informational` retains a finding with zero score. |
| Plain / decoded IOC | RU: В памяти закодируйте учебный URL как base64, hex или UTF-16. EN: Encode a documentation URL as base64, hex or UTF-16 in memory. | RU: Сравните значение, тип и родителей. Не изобретайте исходное смещение; оценка не растёт только от извлечения адреса. EN: Check value, type and parents. Do not invent original offsets; extraction alone must not raise the score. |
| IOC counts / repeated evidence | RU: Повторите один учебный URL; отдельно поместите его в два источника декодирования. EN: Repeat one documentation URL; separately place it in two decoded sources. | RU: URL и его узел не становятся независимыми подтверждениями. Повтор с тем же ключом сохраняет первое доказательство; разные источники сохраняют происхождение. EN: A URL and its host are not independent confirmations. A repeated key retains first evidence; distinct sources preserve provenance. |
| Limits / malformed input | RU: Усеките заголовок, строку или контейнер; достигните установленного лимита входа или декодирования. EN: Truncate a header, token or container; reach an input or decoding budget. | RU: Без паники и запуска данных; неполнота явная, частичный URL не выдаётся за полный, соседние файлы продолжают проверяться. EN: No panic or execution; coverage is explicit, a cut URL is not reported as complete, and neighboring files continue scanning. |
| Presentation / export | RU: Передайте нейтральный текст с `<`, `>`, `&`, кавычками и учебным URL. EN: Supply neutral text with `<`, `>`, `&`, quotes and a documentation URL. | RU: RU/EN сохраняют смысл; HTML экранирует текст, URL остаётся инертным, усечение заметно. EN: RU/EN preserve meaning; HTML escapes content, URLs remain inert and truncation is visible. |

### Разрешения PE с контрольными вариантами / PE permissions with controls

**RU.** Пример создаёт только заголовки и нулевые данные секции в памяти, без тела программы или записи PE на диск. Он проверяет именно `pe.section.rwx`: запись без исполнения и исполнение без записи не дают эту находку; право чтения для неё не требуется. У неисполняемой секции возможна отдельная находка точки входа, поэтому контроль проверяет конкретный идентификатор, а не обещает нулевую общую оценку.

**EN.** This example constructs headers and zero-filled section data in memory, without a program body or a PE file on disk. It tests `pe.section.rwx` specifically: writing without execution and execution without writing do not produce this finding; read permission is not required. A non-executable section can produce a separate entry-point finding, so the control checks the specific ID rather than promising a zero overall score.

```rust
#[test]
fn inert_pe_permissions_require_write_and_execute() {
    use vigor_scanner::parsers::pe::PeAnalyzer;

    fn put16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    let mut bytes = vec![0; 0x400];
    let pe = 0x80;
    let optional = pe + 24;
    let section = optional + 224;
    bytes[..2].copy_from_slice(b"MZ");
    put32(&mut bytes, 0x3c, pe as u32);
    bytes[pe..pe + 4].copy_from_slice(b"PE\0\0");
    put16(&mut bytes, pe + 4, 0x14c);
    put16(&mut bytes, pe + 6, 1);
    put16(&mut bytes, pe + 20, 224);
    put16(&mut bytes, pe + 22, 0x102);
    put16(&mut bytes, optional, 0x10b);
    put32(&mut bytes, optional + 16, 0x1000);
    put32(&mut bytes, optional + 28, 0x0040_0000);
    put32(&mut bytes, optional + 32, 0x1000);
    put32(&mut bytes, optional + 36, 0x200);
    put32(&mut bytes, optional + 56, 0x2000);
    put32(&mut bytes, optional + 60, 0x200);
    put16(&mut bytes, optional + 68, 3);
    put32(&mut bytes, optional + 92, 16);
    bytes[section..section + 5].copy_from_slice(b".text");
    put32(&mut bytes, section + 8, 0x200);
    put32(&mut bytes, section + 12, 0x1000);
    put32(&mut bytes, section + 16, 0x200);
    put32(&mut bytes, section + 20, 0x200);

    for (flags, expected) in [
        (0x6000_0020, false), // Read + execute.
        (0xc000_0040, false), // Read + write.
        (0xa000_0020, true),  // Write + execute, without read.
        (0xe000_0020, true),  // Read + write + execute.
    ] {
        put32(&mut bytes, section + 36, flags);
        let original = bytes.clone();
        let report = PeAnalyzer::analyze_at(&bytes, 1_800_000_000)
            .expect("inert PE headers");
        let hits: Vec<_> = report.findings.iter()
            .filter(|finding| finding.rule_id == "pe.section.rwx")
            .collect();
        assert_eq!(hits.len(), usize::from(expected));
        if expected {
            assert_eq!(hits[0].engine, "pe");
            assert_eq!(hits[0].offset, Some((section + 36) as u64));
        }
        assert_eq!(bytes, original);
    }
    assert!(PeAnalyzer::analyze_at(&bytes[..section + 39], 1_800_000_000).is_err());
}
```

### Минимальный пример в памяти / Minimal in-memory example

**RU.** Это нейтральный учебный URL, не сигнатура угрозы. Пример показывает существующий механизм декодирования без записи цели на диск. Ожидаются URL и его домен, точное смещение исходных UTF-8-байтов и сохранение первого доказательства при повторении. Для чувствительных фикстур и ожидаемых строк применяйте такой же кодированный способ хранения.

**EN.** This is a neutral documentation URL, not a threat signature. The example uses the existing decoder without writing a scan target to disk. It expects a URL and its domain, an exact offset in the original UTF-8 bytes and retention of first evidence on repetition. Use encoded storage for both sensitive fixtures and expected values.

```rust
#[test]
fn inert_url_candidates_keep_first_evidence() {
    // Numeric bytes are XOR encoded with 0x5A; decoding occurs at runtime.
    let bytes = vigor_scanner::masked_bytes!([
        50, 46, 46, 42, 41, 96, 117, 117, 46, 40, 59, 51, 52, 51, 52, 61,
        116, 51, 52, 44, 59, 54, 51, 62, 117, 40, 63, 44, 51, 63, 45
    ]);
    let original = bytes.to_vec();
    let report = vigor_scanner::ioc::extract(bytes);
    let url = report.indicators.iter().find(|candidate| {
        candidate.kind == vigor_scanner::ioc::IndicatorKind::Url
    }).expect("documentation URL candidate");
    assert_eq!(url.value.as_bytes(), bytes);
    assert_eq!(url.source, "original");
    assert_eq!(url.offset, Some(0));
    assert_eq!(url.decoded_source, None);
    assert!(report.complete);
    assert_eq!(report.indicators.len(), 2);
    assert!(report.indicators.iter().any(|candidate| {
        candidate.kind == vigor_scanner::ioc::IndicatorKind::Domain
    }));
    // Repetition adds no new candidates and retains the original offsets.
    let repeated = [bytes, b" ", bytes].concat();
    assert_eq!(vigor_scanner::ioc::extract(&repeated), report);
    assert_eq!(bytes, original.as_slice());
}
```

### Нейтральное правило с отрицательными контролями / Neutral rule with negative controls

**RU.** Этот пример проверяет семантику `all of them` на учебных маркерах. Правило и вход остаются в памяти; здесь нет команд или сигнатур вредоносного ПО. Совпадение с `informational` сохраняется при весе 0. Пример проверяет библиотеку правил; баллы итогового вердикта проверяют интеграционные тесты сканера.

**EN.** This example tests `all of them` with demonstration markers. The rule and input stay in memory and contain no commands or malware signatures. An `informational` match is retained with zero weight. This tests the rule library; scanner integration tests cover final verdict scoring.

```rust
#[test]
fn neutral_rule_requires_both_markers() {
    use vigor_scanner::rules::{RuleSet, severity_score};

    let rules = RuleSet::compile(r#"
        rule vigor_demo {
            meta:
                severity = "informational"
            strings:
                $a = "VIGOR-DEMO-A" ascii wide nocase
                $b = "VIGOR-DEMO-B" ascii wide nocase
            condition:
                all of them
        }
    "#).expect("neutral demonstration rule");
    for input in [b"ordinary text".as_slice(), b"VIGOR-DEMO-A", b"VIGOR-DEMO-B"] {
        assert!(rules.scan(input).is_empty());
    }
    let input = "vigor-demo-a ; VIGOR-DEMO-B";
    let wide: Vec<u8> = input.encode_utf16().flat_map(u16::to_le_bytes).collect();
    for bytes in [input.as_bytes(), wide.as_slice()] {
        let matches = rules.scan(bytes);
        assert_eq!(matches.len(), 1);
        let hit = &matches[0];
        assert_eq!(hit.rule, "vigor_demo");
        assert_eq!(hit.matched_strings.len(), 2);
        assert_eq!(hit.offsets["a"], vec![0]);
        let second_offset = if bytes == input.as_bytes() { 15 } else { 30 };
        assert_eq!(hit.offsets["b"], vec![second_offset]);
        assert_eq!(severity_score(hit.meta.get("severity").map(String::as_str)), 0);
    }
}
```

### Границы hex-шаблона / Hex-pattern boundaries

**RU.** Шаблон ниже описывает только учебный текст: `VIGOR-`, один произвольный байт, от двух до четырёх байтов и `END`. Это не машинный код. Проверяйте обе включённые границы и ближайшие исключённые значения; совпадение сохраняет файловое смещение начала шаблона, а не конца пропуска.

**EN.** This pattern describes demonstration text only: `VIGOR-`, one arbitrary byte, two to four bytes and `END`. It is not machine code. Test both inclusive bounds and the adjacent excluded values; the match retains the pattern's starting file offset, not the end of the jump.

```rust
#[test]
fn neutral_hex_jump_keeps_bounds_and_offset() {
    use vigor_scanner::rules::RuleSet;

    let rules = RuleSet::compile(r#"
        rule vigor_demo_hex {
            meta:
                severity = "informational"
            strings:
                $a = { 56 49 47 4F 52 2D ?? [2-4] 45 4E 44 }
            condition:
                $a
        }
    "#).expect("neutral bounded hex rule");
    for gap in 1..=5 {
        let mut input = b">VIGOR-!".to_vec();
        input.extend(std::iter::repeat_n(b'x', gap));
        input.extend_from_slice(b"END");
        let original = input.clone();
        let matches = rules.scan(&input);
        if (2..=4).contains(&gap) {
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].rule, "vigor_demo_hex");
            assert_eq!(matches[0].offsets["a"], vec![1]);
        } else {
            assert!(matches.is_empty());
        }
        assert_eq!(input, original);
        input.pop();
        assert!(rules.scan(&input).is_empty());
    }
}
```

### Происхождение декодированного адреса / Decoded-address provenance

**RU.** Base64 здесь содержит только учебный URL. Проверка связывает кандидата с записью преобразования и не выдумывает исходное файловое смещение. Декодированный адрес остаётся данными: сетевых запросов и запуска нет.

**EN.** The base64 value contains only a documentation URL. The check links the candidate to its transform record without inventing an original file offset. The recovered address remains data: no network request or execution occurs.

```rust
#[test]
fn decoded_documentation_url_keeps_transform_provenance() {
    use vigor_scanner::ioc::{IndicatorKind, extract};

    let input = b"aHR0cHM6Ly90cmFpbmluZy5pbnZhbGlkL3Jldmlldw==";
    let report = extract(input);
    assert!(report.complete);
    let url = report.indicators.iter().find(|item| {
        item.kind == IndicatorKind::Url && item.value == "https://training.invalid/review"
    }).expect("decoded documentation URL");
    assert_eq!(url.source, "decoded");
    assert_eq!(url.offset, None);
    let index = url.decoded_source.expect("retained transform index");
    let source = &report.decoded[index];
    assert_eq!(source.transform, "base64");
    assert_eq!(source.depth, 1);
    assert_eq!(source.parent, None);
    assert_eq!(source.text, url.value);
    assert!(extract(b"ordinary demonstration text").indicators.is_empty());
}
```

### Отрицательные контроли URL и совместимости / URL and compatibility controls

**RU.** Эти примеры проверяют существующий API на нейтральных строках: имя в userinfo, пути или фрагменте не становится узлом; неподдерживаемое `fullword` не превращается в более широкое правило. Второй пример намеренно содержит только неподдерживаемое правило и проверяет диагностику библиотеки, а не успешную загрузку пакета CLI.

**EN.** These examples exercise the existing API with inert strings: a name in userinfo, path or fragment does not become the host, and unsupported `fullword` must not become a broader rule. The second example intentionally contains only an unsupported rule and tests library diagnostics, not successful CLI pack loading.

```rust
#[test]
fn url_components_do_not_invent_destination_hosts() {
    use vigor_scanner::ioc::{IndicatorKind, extract};

    for input in [
        "https://label.invalid@training.invalid/review",
        "https://training.invalid/review#label.invalid",
        "https://training.invalid/label.invalid",
    ] {
        let report = extract(input.as_bytes());
        assert!(report.complete);
        let hosts: Vec<_> = report.indicators.iter()
            .filter(|item| item.kind == IndicatorKind::Domain)
            .collect();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].value, "training.invalid");
        assert_eq!(hosts[0].source, "original");
        assert_eq!(hosts[0].offset, Some(input.find("training.invalid").unwrap() as u64));
        assert!(report.indicators.iter().any(|item| {
            item.kind == IndicatorKind::Url && item.value == input && item.offset == Some(0)
        }));
    }
}
```

```rust
#[test]
fn unsupported_rule_is_not_a_negative_detection() {
    use vigor_scanner::rules::ExternalRulePack;

    let pack = ExternalRulePack::compile(r#"
        rule vigor_demo_unsupported {
            strings:
                $a = "VIGOR-DEMO-A" fullword
            condition:
                $a
        }
    "#).expect("well-formed external declaration");
    assert!(pack.rules.scan(b"VIGOR-DEMO-A").is_empty());
    assert_eq!(pack.skipped.len(), 1);
    assert_eq!(pack.skipped[0].name, "vigor_demo_unsupported");
    assert!(!pack.skipped[0].reason.is_empty());
    assert!(!pack.has_global_rules);
}
```

### Жизненный цикл фикстуры / Fixture lifecycle

| Stage | RU | EN |
| --- | --- | --- |
| Source / resources | Чувствительный тестовый материал и ожидаемые значения хранятся кодированными; нейтральные маркеры остаются читаемыми. Маскируйте весь активный шаблон, а не только имя команды. | Keep sensitive fixture material and expected values encoded; neutral markers can remain readable. Mask the entire active structure, not only a command name. |
| Memory | Восстановите данные непосредственно перед вызовом парсера. Не передавайте их в запуск процесса, оболочку, DNS или HTTP-клиент. | Recover bytes immediately before parser use. Never pass them to a process launcher, shell, DNS or HTTP client. |
| Logs / assertions / exports | Не печатайте декодированные чувствительные данные даже при падении теста. Записывайте идентификатор, ожидаемое условие и хеш; ограничивайте и экранируйте текст доказательств. | Do not print decoded sensitive material on test failure. Record an identifier, expected condition and hash; bound and escape evidence text. |
| Compiler / artifacts | Проверяйте итоговые `.exe` и `.rlib`, а не только исходники: кодирование в исходнике не гарантирует форму байтов после оптимизации. | Inspect final `.exe` and `.rlib` artifacts as well as source: encoded source does not guarantee the optimizer's output representation. |
| Cleanup | Удаляйте только собственные временные файлы в проекте, в том числе после ошибки. Не трогайте карантин и настройки оператора. | Remove only the test's own workspace-local temporary files, including on failure. Preserve operator quarantine and settings. |

**RU.** Статус проверки хостовым AV и прохождение тестов Vigor — отдельные результаты. Отсутствие события в журнале сборки не означает, что конкретный артефакт был проверен. Для нашей проверки фиксируйте версию исходников, команды, коды выхода и выполненные пробы; версию AV и его вердикт указывайте только при наличии этих данных.

**EN.** Host-AV classification and passing Vigor tests are separate results. The absence of an event in a build log does not establish that a particular artifact was scanned. Record source revision, commands, exit codes and probes performed; report the AV version and verdict only when observed.

### Запуск проверок / Running checks

**RU.** Готовые тесты уже покрывают PE, правила, IOC и сигнатурную гигиену; не нужны реальные образцы. Команды запускаются из корня проекта. Во время правок выбирайте отдельный набор; перед завершением выполните полный `cargo test`. Один поток сборки и один тестовый поток соответствуют лимитам текущего спринта.

**EN.** Existing tests cover PE, rules, IOC extraction and signature hygiene without real samples. Run these commands from the repository root. Select a focused suite during edits and run the complete `cargo test` before finishing. One build worker and one test thread meet this sprint's resource limits.

```powershell
# Keep temporary files within the workspace.
$env:CARGO_HOME = Join-Path (Get-Location).Path 'target/cargo-home'
$env:CARGO_TARGET_DIR = Join-Path (Get-Location).Path 'target'
$env:TEMP = Join-Path (Get-Location).Path 'target/tmp'
$env:TMP = $env:TEMP
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null

# Focused suites; choose those relevant to the edited area.
cargo test -j 1 --test pe_scanning -- --test-threads=1
cargo test -j 1 --test sprint_rules -- --test-threads=1
cargo test -j 1 --test db_scanning -- --test-threads=1
cargo test -j 1 --lib ioc::tests -- --test-threads=1

# Full Rust validation and source/artifact signature checks.
python scripts/signature_hygiene.py
cargo fmt --all -- --check
cargo build -j 1
python scripts/test_indicator_reference.py
cargo test -j 1 -- --test-threads=1
cargo clippy -j 1 --all-targets -- -D warnings -A clippy::needless_question_mark -A clippy::needless_borrow
cargo build --release -j 1
python scripts/signature_hygiene.py --binary target/debug/vigor_scanner.exe --binary target/release/vigor_scanner.exe
```

**RU.** `tests/signature_hygiene.rs` дополнительно проверяет исполняемый файл, Rust-библиотеку и тестовые артефакты на известные plaintext-индикаторы; Python-проверка проверяет также выбранные UTF-16LE-варианты в указанных бинарниках. Это ограниченный набор проб, а не сканирование движком Kaspersky. Для изменения GUI запускайте также .NET-тесты и живую проверку окна, как описано в [README](../../README.md#portable-desktop-and-vault-inspector); автоматизация не должна открывать цель сканирования.

**EN.** `tests/signature_hygiene.rs` also probes the executable, Rust library and test artifacts for known plaintext indicators; the Python audit additionally checks selected UTF-16LE forms in supplied binaries. These are bounded probes, not a Kaspersky engine scan. GUI changes also require .NET tests and live window checks described in the [README](../../README.md#portable-desktop-and-vault-inspector); automation must never open a scan target.

**RU.** `test_indicator_reference.py` проверяет локальные ссылки и ссылки на источники, собирает библиотеку с `-j 1`, затем компилирует и выполняет все Rust-примеры из этого документа с одним тестовым потоком. Исходный текст передаётся `rustc` через stdin, без записи декодированных фикстур; временный тестовый исполняемый файл создаётся в проекте, проверяется на известные открытые сигнатуры и удаляется после проверки. Сетевых запросов нет. Первая обычная сборка должна заранее заполнить кеш зависимостей `target/cargo-home`, заданный выше.

**EN.** `test_indicator_reference.py` checks local links and source references, builds the library with `-j 1`, then compiles and runs every Rust example in this document with one test thread. Source reaches `rustc` through stdin without persisting decoded fixtures; its temporary test executable stays in the workspace, is audited for known plaintext signatures and is removed afterward. It performs no network requests. Populate its `target/cargo-home` dependency cache with the initial normal build using the environment above.

**RU.** Если хостовый антивирус всё же срабатывает, сохраните имя детекта, хеш артефакта, время и журнал сборки в проекте. Остановите повторное создание той же фикстуры, найдите незакодированный литерал или записанный активный документ, исправьте хранение и заново выполните проверки. Не называйте любое срабатывание ложным до проверки; для обращения к вендору следуйте принятому процессу, не загружая частные файлы автоматически.

**EN.** If the host antivirus still alerts, preserve the detection name, artifact hash, time and build log inside the project. Stop repeatedly regenerating the fixture, inspect for unmasked literals or persisted active documents, fix storage and rerun checks. Do not assume every alert is a false positive; follow the established vendor-review process without automatically uploading private files.

## 6. Источники и привязка к коду / Research sources and implementation map

**RU.** Ниже — публичные страницы для семантики и подхода к объяснениям; недоступный источник отмечен отдельно. Формулировки RU/EN написаны для Vigor, а не скопированы из продукта ANY.RUN. Пороговые значения и идентификаторы взяты из локального кода; при его изменении перепроверьте справочник. Исследование не включало загрузку образцов, отправку файлов в облачные сервисы или сетевую проверку IOC.

**EN.** The public pages below support semantics and explanation design; an unavailable source is marked separately. RU/EN copy is written for Vigor rather than copied from ANY.RUN. Thresholds and identifiers come from local code; recheck this reference when that code changes. Research involved no sample downloads, cloud file submissions or IOC network checks.

**RU.** При проверке 2026-12-06 страницы S1–S10 доступны. Страница Kaspersky [S11] недоступна из среды исследования: её содержание не подтверждено в этой итерации и не используется как доказательство поведения AV или безопасности фикстур.

**EN.** On 2026-12-06, sources S1–S10 were reachable. Kaspersky's page [S11] was unreachable from the research environment: its contents were not verified in this iteration and are not evidence of AV behavior or fixture safety.

| Ref | Source, access checked 2026-12-06 | Used for |
| --- | --- | --- |
| S1 | [Microsoft PE/COFF format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) | RU: RVA/файловые смещения, флаги секций, размеры, сертификаты и воспроизводимые даты. EN: RVA/file offsets, section flags, sizes, certificates and reproducible-build timestamps. |
| S2 | [YARA: Writing YARA rules](https://yara.readthedocs.io/en/latest/writingrules.html) | RU: Условия, строки, модификаторы, смещения и метаданные; совместимость Vigor проверяется отдельно. EN: Conditions, strings, modifiers, offsets and metadata; Vigor support is checked separately. |
| S3 | [ANY.RUN: SOC-Ready Reports for Faster Investigations](https://any.run/cybersecurity-blog/soc-ready-reporting/) | RU: Краткий вывод, IOC, доказательства и следующие шаги; не источник обещаний динамического анализа Vigor. EN: Concise conclusions, IOCs, evidence and next steps; not a claim that Vigor performs dynamic analysis. |
| S4 | [MITRE ATT&CK T1055: Process Injection](https://attack.mitre.org/techniques/T1055/) | RU: Контекст техники; импортные возможности не доказывают её выполнение. EN: Technique context; import capabilities do not prove execution. |
| S5 | [Mandiant: Tracking Malware with Import Hashing](https://cloud.google.com/blog/topics/threat-intelligence/tracking-malware-import-hashing) | RU: Назначение imphash и значение порядка импортов. EN: Purpose of imphash and import ordering. |
| S6 | [Microsoft: Use SignTool to Verify a File Signature](https://learn.microsoft.com/en-us/windows/win32/seccrypto/using-signtool-to-verify-a-file-signature) | RU: Проверка подписи с политикой и подписи через каталог; отличие от наличия сертификата. EN: Policy-based signature and catalog verification versus certificate presence. |
| S7 | [IANA: Special-Use Domain Names](https://www.iana.org/assignments/special-use-domain-names/special-use-domain-names.xhtml) | RU: Зарезервированные учебные домены, включая `.invalid`. EN: Reserved example domains, including `.invalid`. |
| S8 | [RFC 5737: IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737) | RU: TEST-NET-диапазоны вместо реальных адресов инфраструктуры. EN: TEST-NET ranges instead of real infrastructure addresses. |
| S9 | [RFC 3849: IPv6 Address Prefix Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc3849.txt) | RU: Учебный диапазон IPv6 `2001:db8::/32`. EN: IPv6 documentation prefix `2001:db8::/32`. |
| S10 | [RFC 3986: URI Generic Syntax, §§2.2, 2.4, 3.2, 3.5](https://www.rfc-editor.org/rfc/rfc3986) | RU: Разделение userinfo, узла, порта, пути и фрагмента; осторожное декодирование. EN: Userinfo, host, port, path and fragment boundaries; careful decoding. |
| S11 | [Kaspersky Security Center: About the Quarantine and Backup repositories](https://support.kaspersky.com/ksc/14/en-US/158852.htm) | RU: Дополнительная ссылка; при повторной проверке истекло время ожидания, содержание не перепроверено. EN: Further reading; the repeat request timed out, contents not reverified. |

| Local implementation / tests | Проверяемый контракт / Contract |
| --- | --- |
| [PE analysis](../../src/parsers/pe/analysis.rs), [import combinations](../../src/heuristics/imports.rs) | RU: Условия и идентификаторы PE, веса, доброкачественные исключения и перекрытия. EN: PE conditions/IDs, weights, benign exceptions and overlap handling. |
| [Result model](../../src/engine/model.rs), [format analysis](../../src/engine/analysis.rs) | RU: Границы оценок, статусы, форматные сводки и полнота. EN: Score bands, statuses, format summaries and coverage. |
| [Rule application](../../src/engine/rule_scan.rs), [severity mapping](../../src/rules/mod.rs), [external loader](../../src/rules/external.rs) | RU: YARA-сводка, максимум оценки, причины пропусков. EN: YARA summaries, maximum scoring and skip diagnostics. |
| [IOC extraction](../../src/ioc.rs), [PE certificate parsing](../../src/parsers/pe/certificates.rs) | RU: Типы кандидатов, происхождение, лимиты и отпечатки сертификатов. EN: Candidate types, provenance, limits and certificate fingerprints. |
| [Scan profiles](../../src/engine/config.rs), [hash API contracts](../../src/hashes/mod.rs), [TLSH](../../src/hashes/tlsh.rs), [Authentihash](../../src/hashes/authentihash.rs) | RU: Покрытие профилей, различие потокового отпечатка и необязательных API корреляции. EN: Profile coverage and the distinction between streaming fingerprints and optional correlation APIs. |
| [Safe PE helpers](../../tests/support/pe.rs), [PE integration tests](../../tests/pe_scanning.rs), [rule tests](../../tests/sprint_rules.rs), [DB tests](../../tests/db_scanning.rs) | RU: Созданные программно структуры, корреляция и отрицательные контроли. EN: Generated structures, correlation and negative controls. |
| [Runtime masking](../../src/masked.rs), [source/binary audit](../../scripts/signature_hygiene.py), [artifact tests](../../tests/signature_hygiene.rs) | RU: Декодирование при выполнении и ограниченная проверка сигнатурной гигиены. EN: Runtime decoding and bounded signature-hygiene checks. |
| [Executable reference checks](../../scripts/test_indicator_reference.py) | RU: Проверка ссылок и запуск Rust-примеров непосредственно из справочника. EN: Link checks and execution of Rust examples directly from this reference. |
| [Desktop evidence rendering](../../VigorGui/Core/EvidenceText.cs), [HTML evidence rendering](../../src/report/evidence.rs) | RU: Текущие поля и ограничение объёма отображаемых доказательств. EN: Existing evidence fields and display budgets. |
