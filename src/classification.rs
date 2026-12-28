//! Explainable categories, independent of score and of vendor family names.
use crate::{FileStatus, FileVerdict, Finding};

/// Ordered by precedence when several behaviors match the same file.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ThreatFamily {
    SuspiciousFilename,
    Heuristic,
    Pup,
    HackTool,
    Downloader,
    Dropper,
    Trojan,
    Ransomware,
}

impl ThreatFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Heuristic => "Heuristic",
            Self::Trojan => "Trojan",
            Self::Ransomware => "Ransomware",
            Self::Dropper => "Dropper",
            Self::Downloader => "Downloader",
            Self::HackTool => "HackTool",
            Self::Pup => "PUP",
            Self::SuspiciousFilename => "Suspicious.Filename",
        }
    }

    pub fn description_ru(self) -> &'static str {
        match self {
            Self::Heuristic => "Обнаружены эвристические признаки, требующие проверки",
            Self::Trojan => "Обнаружены признаки троянского поведения",
            Self::Ransomware => {
                "Обнаружены признаки шифрования файлов или уничтожения резервных копий"
            }
            Self::Dropper => "Обнаружены признаки извлечения или записи дополнительной нагрузки",
            Self::Downloader => "Обнаружены признаки загрузки дополнительной нагрузки из сети",
            Self::HackTool => "Обнаружены признаки инструмента администрирования или взлома",
            Self::Pup => "Обнаружены признаки потенциально нежелательной программы",
            Self::SuspiciousFilename => "Имя файла может скрывать его настоящий тип",
        }
    }

    /// Exact metadata categories/tags only; free-form descriptions are not evidence.
    pub fn from_label(label: &str) -> Option<Self> {
        match label.trim().to_ascii_lowercase().as_str() {
            "heuristic" => Some(Self::Heuristic),
            "trojan"
            | "stealer"
            | "infostealers"
            | "rat"
            | "rats_c2"
            | "credentials"
            | "credential_access"
            | "injection_techniques" => Some(Self::Trojan),
            "ransomware" | "ransomware_indicators" => Some(Self::Ransomware),
            "dropper" | "script_droppers" => Some(Self::Dropper),
            "downloader" => Some(Self::Downloader),
            "hacktool" | "hack_tool" => Some(Self::HackTool),
            "pup" | "pua" | "adware" => Some(Self::Pup),
            "suspicious.filename" => Some(Self::SuspiciousFilename),
            _ => None,
        }
    }

    /// Rule packs commonly separate category tags with spaces, commas or
    /// semicolons. Only complete labels count; prose and substrings do not.
    pub(crate) fn from_labels(labels: &str) -> Option<Self> {
        labels
            .split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ';' | '|'))
            .filter_map(Self::from_label)
            .max()
    }
}

fn finding_family(finding: &Finding) -> Option<ThreatFamily> {
    // YARA can deliberately emit informational matches with a zero score.
    // Their names must not upgrade an unrelated filename-only verdict.
    if finding.engine == "signature-rules" {
        return None;
    }
    // Local loaders and uncorroborated section mapping are weak capabilities
    // shared by ordinary runtimes. Keep their category conservative.
    if matches!(
        finding.rule_id.as_str(),
        "pe.imports.reflective_injection" | "pe.imports.section_injection"
    ) {
        return Some(ThreatFamily::Heuristic);
    }
    rule_family(&finding.rule_id)
}

pub(crate) fn rule_family(rule_id: &str) -> Option<ThreatFamily> {
    let id = rule_id.to_ascii_lowercase();
    if id.starts_with("filename.") {
        return Some(ThreatFamily::SuspiciousFilename);
    }
    id.split(|c: char| !c.is_ascii_alphanumeric())
        .filter_map(|token| match token {
            "ransom" | "ransomware" | "shadowcopy" => Some(ThreatFamily::Ransomware),
            "trojan" | "stealer" | "rat" | "hollowing" | "injection" | "keylogging" => {
                Some(ThreatFamily::Trojan)
            }
            "dropper" | "droppers" => Some(ThreatFamily::Dropper),
            "downloader" | "download" => Some(ThreatFamily::Downloader),
            "hacktool" => Some(ThreatFamily::HackTool),
            "pup" | "pua" | "adware" => Some(ThreatFamily::Pup),
            _ => None,
        })
        .max()
}

impl FileVerdict {
    /// Recompute from current evidence so post-scan rule application stays correct.
    pub fn classification(&self) -> Option<ThreatFamily> {
        if self.score == 0 || self.status != FileStatus::Scanned {
            return None;
        }
        let found = self.findings.iter().filter_map(finding_family).max();
        self.threat_family
            .max(found)
            .or(Some(ThreatFamily::Heuristic))
    }

    pub fn summary_ru(&self) -> String {
        match &self.status {
            FileStatus::Skipped(_) => "Файл пропущен; анализ не завершён.".into(),
            FileStatus::Error(_) => "Не удалось проверить файл; результат недоступен.".into(),
            FileStatus::Scanned => match self.classification() {
                Some(family) => format!("{} ({}). Оценка: {}/100. Статический анализ; требуется проверка, выполнение не подтверждено.", family.description_ru(), family.as_str(), self.score),
                None => "Признаки угроз в выполненных проверках не обнаружены. Нулевая оценка не гарантирует безопасность.".into(),
            },
        }
    }
}
