namespace VigorGui.Core;

/// <summary>Display the verification policy and startup scope alongside their
/// outcomes. Neither a signature nor startup registration changes the score.</summary>
public static class ScanContextText
{
    public static string Signature(FileSignature signature, string language)
    {
        var ru = language == "ru";
        var status = signature.Status switch
        {
            "valid" => ru ? "Действительная доверенная подпись" : "Valid trusted signature",
            "unsigned" => ru ? "Без подписи" : "Unsigned",
            "not_applicable" => ru ? "Подпись неприменима" : "Signature not applicable",
            "file_changed" => ru ? "Файл изменился после сканирования" : "File changed since scanning",
            "not_checked" => ru ? "Подпись не проверена" : "Signature not checked",
            "untrusted" => ru ? "Доверие к цепочке сертификатов не подтверждено" : "Certificate chain trust not established",
            "digest_mismatch" or "invalid" => ru ? "Подпись недействительна или файл изменён" : "Invalid or tampered signature",
            "cscb_blocked" => ru ? "Сертификат в списке блокировки CSCB" : "Certificate blocked by CSCB",
            "distrusted" => ru ? "Windows не доверяет сертификату" : "Certificate blocked by Windows",
            "revoked" => ru ? "Сертификат отозван" : "Certificate revoked",
            "expired" => ru ? "Срок действия сертификата истёк" : "Certificate expired",
            "unsupported" => ru ? "Проверка подписи этого формата не поддерживается" : "Signature format unsupported",
            _ => ru ? "Не удалось проверить подпись" : "Signature verification unavailable"
        };
        var publisher = signature.Status == "valid" && !string.IsNullOrEmpty(signature.Publisher)
            ? $" ({EvidenceText.DisplayIdentity(Clip(signature.Publisher))})" : "";
        var kind = (signature.SignatureKind, ru) switch
        {
            (null or "none", _) => "",
            ("embedded", true) => "встроенная",
            ("catalog", true) => "из каталога",
            (var value, _) => Clip(value)
        };
        return status + publisher + (kind.Length > 0 ? $" · {kind}" : "")
            + (signature.Policy is { } policy ? "\n" + (ru && policy == "embedded/catalog signature; offline cached trust; revocation not checked"
                ? "Встроенная/каталожная подпись; автономная проверка доверия; отзыв не проверялся" : Clip(policy)) : "")
            + (signature.Reason is { } reason ? "\n" + ((reason, ru) switch
            {
                ("Offline signature verification budget reached.", true) => "Достигнут лимит автономной проверки подписи.",
                ("Signature verification busy.", true) => "Проверка подписи занята.",
                ("Signature verification timed out.", true) => "Истекло время проверки подписи.",
                ("Signature verification did not match the scanned file identity.", true) => "Путь или хеш файла отличается от проверенного при сканировании.",
                _ => Clip(reason)
            }) : "");
    }

    public static string StartupSource(string source, string language, bool details)
    {
        var separator = source.IndexOf('/');
        if (separator < 0) return Clip(source);
        var rule = source[..separator] switch
        {
            "Scheduled task" => "task.executable",
            "Active Setup" => "registry.active_setup",
            "Service DLL" => "registry.service_dll",
            _ => ""
        };
        if (EvidenceText.Describe(rule, language == "ru") is not { } copy) return Clip(source);
        var name = EvidenceText.DisplayIdentity(Clip(source[(separator + 1)..]));
        return $"{copy.Title} · {name}" + (details ? "\n" + copy.Explanation : "");
    }

    public static string Autorun(AutorunEvidence autorun, string language)
    {
        var ru = language == "ru";
        var status = autorun.Status switch
        {
            "observed" => ru ? "Обнаружен в автозапуске" : "Observed in startup configuration",
            "not_observed" => ru ? "Не обнаружен в проверенных источниках" : "Not observed in checked startup sources",
            "incomplete" => ru ? "Проверка автозапуска неполная" : "Startup inspection incomplete",
            _ => ru ? "Автозапуск не проверен" : "Startup not checked"
        };
        return status + (autorun.Scope.Length == 0 ? "" : "\n" + (ru
                ? "Источники: Run/RunOnce текущего пользователя и компьютера (32/64 бит), Active Setup, образы/DLL служб, файлы папок автозагрузки, исполняемые файлы планировщика"
                : "Sources: " + Clip(autorun.Scope)))
            + string.Concat(autorun.Sources.Take(32).Select(source => "\n" + StartupSource(source, language, details: true)))
            + string.Concat(autorun.Issues.Take(8).Select(issue => "\n" + Clip(issue)));
    }

    private static string Clip(string value) => value.Length <= 2048 ? value : value[..2048] + "…";
}
