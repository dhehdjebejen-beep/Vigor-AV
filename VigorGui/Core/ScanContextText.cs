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
            "valid" => ru ? "Подпись проверена" : "Signature verified",
            "unsigned" => ru ? "Без подписи" : "Unsigned",
            "not_applicable" => ru ? "Подпись неприменима" : "Signature not applicable",
            "file_changed" => ru ? "Файл изменился после сканирования" : "File changed since scanning",
            "not_checked" => ru ? "Подпись не проверена" : "Signature not checked",
            "untrusted" => ru ? "Доверие к цепочке сертификатов не подтверждено" : "Certificate chain trust not established",
            "digest_mismatch" => ru ? "Подпись не соответствует содержимому файла" : "Signature does not match file content",
            "revoked" => ru ? "Сертификат отозван" : "Certificate revoked",
            "expired" => ru ? "Срок действия сертификата истёк" : "Certificate expired",
            "unsupported" => ru ? "Проверка подписи этого формата не поддерживается" : "Signature format unsupported",
            _ => ru ? "Не удалось проверить подпись" : "Signature verification unavailable"
        };
        var publisher = signature.Status == "valid" && !string.IsNullOrEmpty(signature.Publisher)
            ? $" · {Clip(signature.Publisher)}" : "";
        return status + publisher + (signature.SignatureKind is { } kind ? $" · {Clip(kind)}" : "")
            + (signature.Policy is { } policy ? "\n" + (ru && policy == "embedded/catalog signature; offline cached trust; revocation not checked"
                ? "Встроенная/каталожная подпись; автономная проверка доверия; отзыв не проверялся" : Clip(policy)) : "")
            + (signature.Reason is { } reason ? "\n" + (ru && reason == "Offline signature verification budget reached."
                ? "Достигнут лимит автономной проверки подписи." : Clip(reason)) : "");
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
                ? "Источники: Run/RunOnce текущего пользователя и компьютера (32/64 бит), образы/DLL служб, файлы папок автозагрузки, исполняемые файлы планировщика"
                : "Sources: " + Clip(autorun.Scope)))
            + string.Concat(autorun.Sources.Take(32).Select(source => "\n" + Clip(source)))
            + string.Concat(autorun.Issues.Take(8).Select(issue => "\n" + Clip(issue)));
    }

    private static string Clip(string value) => value.Length <= 2048 ? value : value[..2048] + "…";
}
