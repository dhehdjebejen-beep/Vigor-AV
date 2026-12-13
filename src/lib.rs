//! A read-only static scanning pipeline with bounded parallel work and streaming hashes.
//!
//! PE, ELF, Mach-O and ZIP inputs receive bounded structural analysis; known
//! script/document extensions receive read-only deobfuscation and IOC analysis.
//! A completed scan is not a malware-free guarantee.
//!
//! ```no_run
//! use vigor_scanner::{ScanConfig, Scanner};
//!
//! let scanner = Scanner::new(ScanConfig::default())?;
//! let report = scanner.scan(".")?;
//! println!("{} files scanned", report.summary.scanned);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

// Shared inert parser fixtures use the same runtime decoder when compiled
// inside library tests and when included by integration tests.
#[cfg(test)]
extern crate self as vigor_scanner;

pub mod classification;
pub use classification::ThreatFamily;
pub mod db;
pub mod disasm;
pub mod engine;
pub mod hardening;
pub mod hashes;
pub mod heuristics;
pub mod ioc;
pub mod masked;
pub mod parsers;
pub mod report;
pub mod rules;
pub mod system_health;
pub mod triage;
pub mod web;

pub use engine::{
    CancellationToken, ConfigError, DisassemblySummary, EntryInstruction, FileIntelligence,
    FileStatus, FileVerdict, Finding, PhishingIoc, ScanConfig, ScanIssue, ScanProfile, ScanReport,
    ScanSummary, Scanner, SectionEntropy, Severity, SkipReason,
};

pub use rules::{
    AhoCorasickMatcher, BuiltinRulePack, Condition, HexToken, MultiPatternMatcher, PatternHit,
    PatternKind, PatternSelector, Rule, RuleCompiler, RuleEngine, RuleError, RuleMatch, RuleParser,
    RuleSet, SizeOperator, StringPattern, builtin_rule_source, builtin_rules,
};

pub use parsers::script::{
    IocKind, ScriptAnalysis, ScriptAnalyzer, ScriptIoc, ScriptLanguage, analyze_script,
};

pub use parsers::dex::{DexAnalysis, DexAnalyzer, DexFormat, DexMethod};
pub use parsers::java::{JavaAnalysis, JavaAnalyzer, JavaJarAnalysis, JavaMethod};
pub use parsers::office::{OfficeAnalysis, OfficeAnalyzer, OfficeAttachment, OfficeFormat};
pub use parsers::pdf::{PdfAnalysis, PdfAnalyzer, PdfIssue, PdfObject, PdfUrl};
