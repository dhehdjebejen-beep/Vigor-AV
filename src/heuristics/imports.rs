//! Library-qualified import capabilities, conservatively weighted for common runtimes.
//! Imports do not establish calls, remote process handles or argument values.

use super::scorer::{CapabilityEvidence, with_capability_evidence};
use crate::{
    engine::Finding,
    parsers::pe::{ImportModule, ImportName},
};
mod signatures;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportIndicators {
    pub score: u8,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
#[repr(usize)]
enum Library {
    Kernel,
    Advapi,
    Native,
    User,
}

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(usize)]
enum Capability {
    CreateProcess,
    AllocateRemote,
    WriteRemote,
    SetContext,
    Resume,
    UnmapSection,
    AllocateLocal,
    ProtectLocal,
    LoadLibrary,
    ResolveSymbol,
    DebugLocal,
    DebugRemote,
    QueryProcess,
    SetThread,
    OpenProcess,
    RemoteThread,
    QueueApc,
    CreateSection,
    MapSection,
    KeyboardHook,
    KeyboardPoll,
    KeyboardSnapshot,
    ForegroundWindow,
    WindowText,
}

const CAPABILITIES: usize = Capability::WindowText as usize + 1;

struct Api {
    name: &'static str,
    family: Library,
    capability: Capability,
}

/// Strip only the optional DLL suffix; paths and lookalike names stay distinct.
fn library_stem(name: &str) -> &str {
    if name.len() >= 4
        && name
            .get(name.len() - 4..)
            .is_some_and(|s| s.eq_ignore_ascii_case(".dll"))
    {
        &name[..name.len() - 4]
    } else {
        name
    }
}

/// DLL names ignore case; imported export names are case sensitive on Windows.
/// Forwarding API-set contracts need export resolution before they can establish
/// scored roles. Their names alone do not prove the implementing DLL/API pair.
fn library(stem: &str) -> Option<Library> {
    [
        ("kernel32", Library::Kernel),
        ("kernelbase", Library::Kernel),
        ("advapi32", Library::Advapi),
        ("ntdll", Library::Native),
        ("user32", Library::User),
    ]
    .into_iter()
    .find_map(|(expected, family)| stem.eq_ignore_ascii_case(expected).then_some(family))
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Evidence<'a> {
    module: &'a str,
    name: &'a str,
    offset: u64,
}

impl<'a> Evidence<'a> {
    fn retain_earliest(slot: &mut Option<Self>, candidate: Self) {
        if slot.is_none_or(|old| {
            (candidate.offset, candidate.module, candidate.name)
                < (old.offset, old.module, old.name)
        }) {
            *slot = Some(candidate);
        }
    }
}

struct Capabilities<'a> {
    roles: [Option<Evidence<'a>>; CAPABILITIES],
    // Native exports can implement local API wrappers. Keep Win32 creation and
    // opening evidence separately: one cannot corroborate the other's graph,
    // and an earlier native alias must not hide the scored Win32 evidence.
    process_boundaries: [Option<Evidence<'a>>; 2],
}

impl Capabilities<'_> {
    fn has(&self, capability: Capability) -> bool {
        self.roles[capability as usize].is_some()
    }
    fn all(&self, roles: &[Capability]) -> bool {
        roles.iter().all(|&role| self.has(role))
    }
    fn boundary(&self, capability: Capability) -> Option<Evidence<'_>> {
        match capability {
            Capability::CreateProcess => self.process_boundaries[0],
            Capability::OpenProcess => self.process_boundaries[1],
            _ => None,
        }
    }
    fn finding(
        &self,
        id: &str,
        explanation: &str,
        roles: &[Capability],
        boundary: Option<Evidence<'_>>,
    ) -> Finding {
        // Render borrowed evidence directly. A large IAT still needs only one
        // explanation buffer, without a vector and a String for every API.
        let mut detail = String::from(explanation);
        detail.push_str("; imports: ");
        let mut offset: Option<u64> = None;
        let mut append = |item: Evidence<'_>| {
            if offset.is_some() {
                detail.push_str(", ");
            }
            offset = Some(offset.map_or(item.offset, |old| old.min(item.offset)));
            detail.push_str(item.module);
            detail.push('!');
            detail.push_str(item.name);
        };
        for evidence in roles.iter().filter_map(|&role| self.roles[role as usize]) {
            append(evidence);
        }
        if let Some(boundary) = boundary.filter(|item| {
            !roles
                .iter()
                .any(|&role| self.roles[role as usize] == Some(*item))
        }) {
            append(boundary);
        }
        detail.push_str(
            ". Static capability only; execution and argument values are not established.",
        );
        Finding {
            engine: "pe-imports".into(),
            rule_id: id.into(),
            offset,
            explanation: detail,
        }
    }
}

/// Evaluate deduplicated roles from actual IAT entries with constant working
/// storage. Unknown DLLs and ordinal imports contribute nothing. Import-only
/// scores are informational (at most 15 points); higher scores require
/// independently established file evidence supplied explicitly.
pub fn analyze_imports(imports: &[ImportModule]) -> ImportIndicators {
    analyze_imports_with_evidence(imports, CapabilityEvidence::default())
}

/// Analyze imports while retaining independently established file context.
///
/// Higher scores require a signature anomaly together with packed layout, high
/// executable entropy, an IOC database match, or an independent rule. Imported
/// API names do not establish any of those facts by themselves.
pub fn analyze_imports_with_evidence(
    imports: &[ImportModule],
    evidence: CapabilityEvidence,
) -> ImportIndicators {
    use Capability::*;
    let mut capabilities = Capabilities {
        roles: [None; CAPABILITIES],
        process_boundaries: [None; 2],
    };
    let mut clr_entrypoint = false;
    let mut role_count = 0;
    for module in imports {
        let stem = library_stem(&module.name);
        // Detect managed entrypoints in the same pass as other capabilities.
        // A CLR marker can suppress only the weak local-loader observation;
        // it cannot supply a process role or hide an independent remote graph.
        if stem.eq_ignore_ascii_case("mscoree") {
            clr_entrypoint = clr_entrypoint
                || module.symbols.iter().any(|symbol| {
                    matches!(&symbol.name, ImportName::Name(name) if matches!(name.as_str(), "_CorExeMain" | "_CorDllMain"))
                });
            continue;
        }
        let Some(library) = library(stem) else {
            continue;
        };
        // Search only this provider's exports. Qualification precedes lookup,
        // so same-named exports in other libraries can never supply a role.
        let signatures = signatures::for_library(library);
        for symbol in &module.symbols {
            let ImportName::Name(name) = &symbol.name else {
                continue;
            };
            let Ok(index) = signatures.binary_search_by_key(&name.as_str(), |api| api.name) else {
                continue;
            };
            let api = &signatures[index];
            let candidate = Evidence {
                module: &module.name,
                name,
                offset: symbol.thunk_offset,
            };
            // Aliases/duplicate descriptors cannot multiply roles. Keep the
            // earliest evidence deterministically, independent of input order.
            let role = &mut capabilities.roles[api.capability as usize];
            role_count += usize::from(role.is_none());
            Evidence::retain_earliest(role, candidate);
            if matches!(api.family, Library::Kernel | Library::Advapi) {
                let boundary = match api.capability {
                    CreateProcess => Some(0),
                    OpenProcess => Some(1),
                    _ => None,
                };
                if let Some(boundary) = boundary {
                    Evidence::retain_earliest(
                        &mut capabilities.process_boundaries[boundary],
                        candidate,
                    );
                }
            }
        }
    }
    let mut result = ImportIndicators {
        score: 0,
        findings: Vec::new(),
    };
    // A lone capability, including any number of aliases or repeated IAT
    // entries, cannot establish an import graph. Enforce this before evaluating
    // combinations so future rules cannot accidentally score a single role.
    // This also avoids graph evaluation for the common empty/single-role case.
    if role_count < 2 {
        return result;
    }
    let mut remote_score = 0;
    let mut add = |id,
                   weight: u8,
                   explanation,
                   roles: &[Capability],
                   process: Option<Capability>| {
        // System API providers import entire native process-management sets to
        // implement ordinary wrappers. Imports alone cannot tell a local
        // pseudo-handle from a remote one. High weights additionally require a
        // Win32 process-opening/creation role; retain native-only evidence at
        // the existing weak section-mapping weight, without any path allowlist.
        let remote = process.is_some();
        let boundary = process.and_then(|role| capabilities.boundary(role));
        let weight = if remote && boundary.is_none() {
            weight.min(10)
        } else {
            weight
        };
        if remote {
            // These combinations share allocation/writing/mapping evidence.
            // Preserve every explanation; score the strongest combination once.
            remote_score = remote_score.max(weight);
        } else {
            // Other API combinations are still the same kind of static
            // evidence. Debugger/UI/loader capabilities cannot multiply the
            // confidence of a remote-process graph, even with file context.
            result.score = result.score.max(weight);
        }
        let mut finding = capabilities.finding(id, explanation, roles, boundary);
        if remote && boundary.is_none() {
            finding.explanation.push_str(
                " Native-only or uncorroborated process capabilities are limited to 10 points; Windows API wrappers also import these combinations. A matching Win32 process creation/access import is required for higher weight.",
            );
        }
        result.findings.push(finding);
    };
    let hollowing = [
        CreateProcess,
        UnmapSection,
        AllocateRemote,
        WriteRemote,
        SetContext,
        Resume,
    ];
    if capabilities.all(&hollowing) {
        add(
            "pe.imports.process_hollowing",
            70,
            "Process hollowing API combination",
            &hollowing,
            Some(CreateProcess),
        );
    }
    let local_loader = [LoadLibrary, ResolveSymbol, AllocateLocal, ProtectLocal];
    // Managed CLR images routinely import this local dynamic-code set for JIT
    // compilation. It does not establish remote injection, so avoid labeling a
    // CLR entrypoint as reflective injection. Strong process-specific
    // combinations below are evaluated unchanged.
    if !clr_entrypoint && capabilities.all(&local_loader) {
        add(
            "pe.imports.reflective_injection",
            5,
            "Local dynamic-code/loading capability (5 points); JIT runtimes, graphics engines and plugin loaders commonly use this combination",
            &local_loader,
            None,
        );
    }
    let remote_thread = [OpenProcess, AllocateRemote, WriteRemote, RemoteThread];
    if capabilities.all(&remote_thread) {
        add(
            "pe.imports.remote_thread_injection",
            55,
            "Remote process allocation, writing and thread creation API combination; overlapping remote-process combinations share their strongest weight",
            &remote_thread,
            Some(OpenProcess),
        );
    }
    let apc = [OpenProcess, AllocateRemote, WriteRemote, QueueApc];
    if capabilities.all(&apc) {
        add(
            "pe.imports.apc_injection",
            55,
            "Remote process allocation, memory writing and APC queueing API combination; overlapping remote-process combinations share their strongest weight",
            &apc,
            Some(OpenProcess),
        );
    }
    let section = [CreateSection, MapSection, UnmapSection, RemoteThread];
    if capabilities.all(&section) {
        if capabilities.all(&[OpenProcess, WriteRemote]) {
            add(
                "pe.imports.section_injection",
                50,
                "Process access and memory writing corroborate native section mapping/thread capabilities; overlapping remote-process combinations share their strongest weight",
                &[
                    OpenProcess,
                    WriteRemote,
                    CreateSection,
                    MapSection,
                    UnmapSection,
                    RemoteThread,
                ],
                Some(OpenProcess),
            );
        } else {
            add(
                "pe.imports.section_injection",
                10,
                "Native section mapping and thread capability (10 points); local mappings and Windows API wrappers also use these imports",
                &section,
                Some(OpenProcess),
            );
        }
    }
    let debug = [DebugLocal, DebugRemote, QueryProcess, SetThread];
    let explicit_debug = capabilities.has(DebugLocal) || capabilities.has(DebugRemote);
    let remote_context = (capabilities.boundary(CreateProcess).is_some()
        && capabilities.all(&hollowing))
        || (capabilities.boundary(OpenProcess).is_some()
            && (capabilities.all(&remote_thread)
                || capabilities.all(&apc)
                || (capabilities.all(&section) && capabilities.all(&[OpenProcess, WriteRemote]))));
    if capabilities.all(&[DebugLocal, DebugRemote])
        || (explicit_debug && capabilities.has(SetThread))
        || (explicit_debug && capabilities.has(QueryProcess) && remote_context)
    {
        add(
            "pe.imports.anti_debug",
            15,
            "Explicit debugger checks with evasion or corroborated remote-process capabilities; one debugger check with general process information alone is unscored",
            &debug,
            None,
        );
    }
    // Synchronous key-state snapshots are routine message-loop/UI imports.
    // Only correlate them with keyboard tracking when a strong remote-process
    // combination is independently present. Asynchronous polling retains its
    // existing, conservative standalone combination weights.
    let keyboard = if capabilities.has(KeyboardPoll) {
        Some(KeyboardPoll)
    } else if remote_context && capabilities.has(KeyboardSnapshot) {
        Some(KeyboardSnapshot)
    } else {
        None
    };
    if let Some(keyboard) = keyboard {
        if capabilities.has(KeyboardHook) {
            add(
                "pe.imports.keylogging",
                15,
                "Keyboard state and hook capability (15 points); hotkeys, accessibility tools and desktop software also use these APIs",
                &[keyboard, KeyboardHook, ForegroundWindow, WindowText],
                None,
            );
        } else if capabilities.all(&[ForegroundWindow, WindowText]) {
            add(
                "pe.imports.keylogging",
                10,
                "Keyboard state and foreground-window capability (10 points); ordinary desktop UI handling can use the same imports",
                &[keyboard, ForegroundWindow, WindowText],
                None,
            );
        }
    }
    let capability_score = result.score.max(remote_score);
    result.score = with_capability_evidence(0, capability_score, evidence);
    // Import graphs describe available capabilities, not observed actions.
    // Even an injection-shaped graph remains informational without independent
    // signature and file-content evidence.
    if capability_score != 0 && !evidence.corroborates() {
        for finding in &mut result.findings {
            finding.explanation.push_str(
                " Import-only scores are capped at 15 points; a signature anomaly plus independent packing, executable entropy, IOC, or rule evidence is required for a higher score.",
            );
        }
    }
    result
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "imports/scanner_tests.rs"]
mod scanner_tests;

#[cfg(test)]
#[path = "imports/sprint83_tests.rs"]
mod sprint83_tests;

#[cfg(test)]
#[path = "imports/sprint91_tests.rs"]
mod sprint91_tests;
