//! Runtime-decoded, library-qualified import vocabulary.
use super::{Api, Capability, Library};
use std::{ops::Range, sync::OnceLock};

struct Vocabulary {
    entries: Vec<Api>,
    libraries: [Range<usize>; Library::User as usize + 1],
}

/// Each library owns one sorted slice, built once from the masked vocabulary.
/// No symbol lookup allocates, normalizes exports or scans other providers.
pub(super) fn for_library(library: Library) -> &'static [Api] {
    let vocabulary = vocabulary();
    &vocabulary.entries[vocabulary.libraries[library as usize].clone()]
}

#[cfg(test)]
pub(super) fn definitions() -> &'static [Api] {
    &vocabulary().entries
}

fn vocabulary() -> &'static Vocabulary {
    static APIS: OnceLock<Vocabulary> = OnceLock::new();
    APIS.get_or_init(|| {
        let mut apis = vec![
            Api {
                name: crate::masked!([
                    25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 27, 41, 15, 41, 63, 40, 27
                ]),
                family: Library::Advapi,
                capability: Capability::CreateProcess,
            },
            Api {
                name: crate::masked!([
                    25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 27, 41, 15, 41, 63, 40, 13
                ]),
                family: Library::Advapi,
                capability: Capability::CreateProcess,
            },
            Api {
                name: crate::masked!([
                    25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 13, 51, 46, 50, 22, 53, 61,
                    53, 52, 13
                ]),
                family: Library::Advapi,
                capability: Capability::CreateProcess,
            },
            Api {
                name: crate::masked!([
                    25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 13, 51, 46, 50, 14, 53, 49,
                    63, 52, 13
                ]),
                family: Library::Advapi,
                capability: Capability::CreateProcess,
            },
            Api {
                name: crate::masked!([29, 63, 46, 17, 63, 35, 9, 46, 59, 46, 63]),
                family: Library::User,
                capability: Capability::KeyboardSnapshot,
            },
            Api {
                name: crate::masked!([
                    29, 63, 46, 17, 63, 35, 56, 53, 59, 40, 62, 9, 46, 59, 46, 63
                ]),
                family: Library::User,
                capability: Capability::KeyboardSnapshot,
            },
            Api {
                name: crate::masked!([20, 46, 21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41]),
                family: Library::Native,
                capability: Capability::OpenProcess,
            },
            Api {
                name: crate::masked!([0, 45, 21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41]),
                family: Library::Native,
                capability: Capability::OpenProcess,
            },
            Api {
                name: crate::masked!([
                    20, 46, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55,
                    53, 40, 35
                ]),
                family: Library::Native,
                capability: Capability::AllocateRemote,
            },
            Api {
                name: crate::masked!([
                    0, 45, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55,
                    53, 40, 35
                ]),
                family: Library::Native,
                capability: Capability::AllocateRemote,
            },
            Api {
                name: crate::masked!([
                    20, 46, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55,
                    53, 40, 35, 31, 34
                ]),
                family: Library::Native,
                capability: Capability::AllocateRemote,
            },
            Api {
                name: crate::masked!([
                    0, 45, 27, 54, 54, 53, 57, 59, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55,
                    53, 40, 35, 31, 34
                ]),
                family: Library::Native,
                capability: Capability::AllocateRemote,
            },
            Api {
                name: crate::masked!([
                    20, 46, 25, 40, 63, 59, 46, 63, 15, 41, 63, 40, 10, 40, 53, 57, 63, 41, 41
                ]),
                family: Library::Native,
                capability: Capability::CreateProcess,
            },
            Api {
                name: crate::masked!([
                    0, 45, 25, 40, 63, 59, 46, 63, 15, 41, 63, 40, 10, 40, 53, 57, 63, 41, 41
                ]),
                family: Library::Native,
                capability: Capability::CreateProcess,
            },
            Api {
                name: crate::masked!([
                    13, 53, 45, 108, 110, 9, 63, 46, 14, 50, 40, 63, 59, 62, 25, 53, 52, 46, 63,
                    34, 46
                ]),
                family: Library::Kernel,
                capability: Capability::SetContext,
            },
            Api {
                name: crate::masked!([
                    8, 46, 54, 25, 40, 63, 59, 46, 63, 15, 41, 63, 40, 14, 50, 40, 63, 59, 62
                ]),
                family: Library::Native,
                capability: Capability::RemoteThread,
            },
            Api {
                name: crate::masked!([
                    20, 46, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52,
                    31, 34
                ]),
                family: Library::Native,
                capability: Capability::UnmapSection,
            },
            Api {
                name: crate::masked!([
                    0, 45, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52,
                    31, 34
                ]),
                family: Library::Native,
                capability: Capability::UnmapSection,
            },
            Api {
                name: crate::masked!([25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 27]),
                family: Library::Kernel,
                capability: Capability::CreateProcess,
            },
            Api {
                name: crate::masked!([25, 40, 63, 59, 46, 63, 10, 40, 53, 57, 63, 41, 41, 13]),
                family: Library::Kernel,
                capability: Capability::CreateProcess,
            },
            Api {
                name: crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34]),
                family: Library::Kernel,
                capability: Capability::AllocateRemote,
            },
            Api {
                name: crate::masked!([
                    12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57, 31, 34, 20, 47, 55, 59
                ]),
                family: Library::Kernel,
                capability: Capability::AllocateRemote,
            },
            Api {
                name: crate::masked!([
                    13, 40, 51, 46, 63, 10, 40, 53, 57, 63, 41, 41, 23, 63, 55, 53, 40, 35
                ]),
                family: Library::Kernel,
                capability: Capability::WriteRemote,
            },
            Api {
                name: crate::masked!([
                    20, 46, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40, 35
                ]),
                family: Library::Native,
                capability: Capability::WriteRemote,
            },
            Api {
                name: crate::masked!([
                    0, 45, 13, 40, 51, 46, 63, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53, 40, 35
                ]),
                family: Library::Native,
                capability: Capability::WriteRemote,
            },
            Api {
                name: crate::masked!([
                    9, 63, 46, 14, 50, 40, 63, 59, 62, 25, 53, 52, 46, 63, 34, 46
                ]),
                family: Library::Kernel,
                capability: Capability::SetContext,
            },
            Api {
                name: crate::masked!([
                    20, 46, 9, 63, 46, 25, 53, 52, 46, 63, 34, 46, 14, 50, 40, 63, 59, 62
                ]),
                family: Library::Native,
                capability: Capability::SetContext,
            },
            Api {
                name: crate::masked!([
                    0, 45, 9, 63, 46, 25, 53, 52, 46, 63, 34, 46, 14, 50, 40, 63, 59, 62
                ]),
                family: Library::Native,
                capability: Capability::SetContext,
            },
            Api {
                name: crate::masked!([8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
                family: Library::Kernel,
                capability: Capability::Resume,
            },
            Api {
                name: crate::masked!([20, 46, 8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
                family: Library::Native,
                capability: Capability::Resume,
            },
            Api {
                name: crate::masked!([0, 45, 8, 63, 41, 47, 55, 63, 14, 50, 40, 63, 59, 62]),
                family: Library::Native,
                capability: Capability::Resume,
            },
            Api {
                name: crate::masked!([
                    20, 46, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
                ]),
                family: Library::Native,
                capability: Capability::UnmapSection,
            },
            Api {
                name: crate::masked!([
                    0, 45, 15, 52, 55, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
                ]),
                family: Library::Native,
                capability: Capability::UnmapSection,
            },
            Api {
                name: crate::masked!([12, 51, 40, 46, 47, 59, 54, 27, 54, 54, 53, 57]),
                family: Library::Kernel,
                capability: Capability::AllocateLocal,
            },
            Api {
                name: crate::masked!([12, 51, 40, 46, 47, 59, 54, 10, 40, 53, 46, 63, 57, 46]),
                family: Library::Kernel,
                capability: Capability::ProtectLocal,
            },
            Api {
                name: crate::masked!([
                    20, 46, 10, 40, 53, 46, 63, 57, 46, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53,
                    40, 35
                ]),
                family: Library::Native,
                capability: Capability::ProtectLocal,
            },
            Api {
                name: crate::masked!([
                    0, 45, 10, 40, 53, 46, 63, 57, 46, 12, 51, 40, 46, 47, 59, 54, 23, 63, 55, 53,
                    40, 35
                ]),
                family: Library::Native,
                capability: Capability::ProtectLocal,
            },
            Api {
                name: crate::masked!([22, 53, 59, 62, 22, 51, 56, 40, 59, 40, 35, 27]),
                family: Library::Kernel,
                capability: Capability::LoadLibrary,
            },
            Api {
                name: crate::masked!([22, 53, 59, 62, 22, 51, 56, 40, 59, 40, 35, 13]),
                family: Library::Kernel,
                capability: Capability::LoadLibrary,
            },
            Api {
                name: crate::masked!([22, 53, 59, 62, 22, 51, 56, 40, 59, 40, 35, 31, 34, 27]),
                family: Library::Kernel,
                capability: Capability::LoadLibrary,
            },
            Api {
                name: crate::masked!([22, 53, 59, 62, 22, 51, 56, 40, 59, 40, 35, 31, 34, 13]),
                family: Library::Kernel,
                capability: Capability::LoadLibrary,
            },
            Api {
                name: crate::masked!([29, 63, 46, 10, 40, 53, 57, 27, 62, 62, 40, 63, 41, 41]),
                family: Library::Kernel,
                capability: Capability::ResolveSymbol,
            },
            Api {
                name: crate::masked!([
                    19, 41, 30, 63, 56, 47, 61, 61, 63, 40, 10, 40, 63, 41, 63, 52, 46
                ]),
                family: Library::Kernel,
                capability: Capability::DebugLocal,
            },
            Api {
                name: crate::masked!([
                    25, 50, 63, 57, 49, 8, 63, 55, 53, 46, 63, 30, 63, 56, 47, 61, 61, 63, 40, 10,
                    40, 63, 41, 63, 52, 46
                ]),
                family: Library::Kernel,
                capability: Capability::DebugRemote,
            },
            Api {
                name: crate::masked!([
                    20, 46, 11, 47, 63, 40, 35, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 10, 40,
                    53, 57, 63, 41, 41
                ]),
                family: Library::Native,
                capability: Capability::QueryProcess,
            },
            Api {
                name: crate::masked!([
                    0, 45, 11, 47, 63, 40, 35, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 10, 40,
                    53, 57, 63, 41, 41
                ]),
                family: Library::Native,
                capability: Capability::QueryProcess,
            },
            Api {
                name: crate::masked!([
                    20, 46, 9, 63, 46, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 14, 50, 40, 63,
                    59, 62
                ]),
                family: Library::Native,
                capability: Capability::SetThread,
            },
            Api {
                name: crate::masked!([
                    0, 45, 9, 63, 46, 19, 52, 60, 53, 40, 55, 59, 46, 51, 53, 52, 14, 50, 40, 63,
                    59, 62
                ]),
                family: Library::Native,
                capability: Capability::SetThread,
            },
            Api {
                name: crate::masked!([21, 42, 63, 52, 10, 40, 53, 57, 63, 41, 41]),
                family: Library::Kernel,
                capability: Capability::OpenProcess,
            },
            Api {
                name: crate::masked!([
                    25, 40, 63, 59, 46, 63, 8, 63, 55, 53, 46, 63, 14, 50, 40, 63, 59, 62
                ]),
                family: Library::Kernel,
                capability: Capability::RemoteThread,
            },
            Api {
                name: crate::masked!([
                    25, 40, 63, 59, 46, 63, 8, 63, 55, 53, 46, 63, 14, 50, 40, 63, 59, 62, 31, 34
                ]),
                family: Library::Kernel,
                capability: Capability::RemoteThread,
            },
            Api {
                name: crate::masked!([
                    20, 46, 25, 40, 63, 59, 46, 63, 14, 50, 40, 63, 59, 62, 31, 34
                ]),
                family: Library::Native,
                capability: Capability::RemoteThread,
            },
            Api {
                name: crate::masked!([
                    0, 45, 25, 40, 63, 59, 46, 63, 14, 50, 40, 63, 59, 62, 31, 34
                ]),
                family: Library::Native,
                capability: Capability::RemoteThread,
            },
            Api {
                name: crate::masked!([11, 47, 63, 47, 63, 15, 41, 63, 40, 27, 10, 25]),
                family: Library::Kernel,
                capability: Capability::QueueApc,
            },
            Api {
                name: crate::masked!([
                    20, 46, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62
                ]),
                family: Library::Native,
                capability: Capability::QueueApc,
            },
            Api {
                name: crate::masked!([
                    0, 45, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62
                ]),
                family: Library::Native,
                capability: Capability::QueueApc,
            },
            Api {
                name: crate::masked!([
                    20, 46, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62, 31, 34
                ]),
                family: Library::Native,
                capability: Capability::QueueApc,
            },
            Api {
                name: crate::masked!([
                    0, 45, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62, 31, 34
                ]),
                family: Library::Native,
                capability: Capability::QueueApc,
            },
            Api {
                name: crate::masked!([
                    20, 46, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62, 31, 34, 104
                ]),
                family: Library::Native,
                capability: Capability::QueueApc,
            },
            Api {
                name: crate::masked!([
                    0, 45, 11, 47, 63, 47, 63, 27, 42, 57, 14, 50, 40, 63, 59, 62, 31, 34, 104
                ]),
                family: Library::Native,
                capability: Capability::QueueApc,
            },
            Api {
                name: crate::masked!([20, 46, 25, 40, 63, 59, 46, 63, 9, 63, 57, 46, 51, 53, 52]),
                family: Library::Native,
                capability: Capability::CreateSection,
            },
            Api {
                name: crate::masked!([0, 45, 25, 40, 63, 59, 46, 63, 9, 63, 57, 46, 51, 53, 52]),
                family: Library::Native,
                capability: Capability::CreateSection,
            },
            Api {
                name: crate::masked!([
                    20, 46, 23, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
                ]),
                family: Library::Native,
                capability: Capability::MapSection,
            },
            Api {
                name: crate::masked!([
                    0, 45, 23, 59, 42, 12, 51, 63, 45, 21, 60, 9, 63, 57, 46, 51, 53, 52
                ]),
                family: Library::Native,
                capability: Capability::MapSection,
            },
            Api {
                name: crate::masked!([
                    9, 63, 46, 13, 51, 52, 62, 53, 45, 41, 18, 53, 53, 49, 31, 34, 27
                ]),
                family: Library::User,
                capability: Capability::KeyboardHook,
            },
            Api {
                name: crate::masked!([
                    9, 63, 46, 13, 51, 52, 62, 53, 45, 41, 18, 53, 53, 49, 31, 34, 13
                ]),
                family: Library::User,
                capability: Capability::KeyboardHook,
            },
            Api {
                name: crate::masked!([
                    29, 63, 46, 27, 41, 35, 52, 57, 17, 63, 35, 9, 46, 59, 46, 63
                ]),
                family: Library::User,
                capability: Capability::KeyboardPoll,
            },
            Api {
                name: crate::masked!([
                    29, 63, 46, 28, 53, 40, 63, 61, 40, 53, 47, 52, 62, 13, 51, 52, 62, 53, 45
                ]),
                family: Library::User,
                capability: Capability::ForegroundWindow,
            },
            Api {
                name: crate::masked!([29, 63, 46, 13, 51, 52, 62, 53, 45, 14, 63, 34, 46, 27]),
                family: Library::User,
                capability: Capability::WindowText,
            },
            Api {
                name: crate::masked!([29, 63, 46, 13, 51, 52, 62, 53, 45, 14, 63, 34, 46, 13]),
                family: Library::User,
                capability: Capability::WindowText,
            },
        ];
        apis.sort_unstable_by_key(|api| (api.family, api.name));
        let libraries = std::array::from_fn(|family| {
            let start = apis.partition_point(|api| (api.family as usize) < family);
            let end = apis.partition_point(|api| (api.family as usize) <= family);
            start..end
        });
        Vocabulary {
            entries: apis,
            libraries,
        }
    })
}
