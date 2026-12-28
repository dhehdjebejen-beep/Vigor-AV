//! Static Dalvik DEX and Android APK analysis.
//!
//! DEX strings and tables are read with checked offsets. APK members stay in
//! memory under strict limits; no Android code is loaded or executed.

use std::{
    collections::HashSet,
    io::{Read, Seek, SeekFrom},
};

use crate::engine::{Finding, Severity};

use super::{AnalysisError, AnalysisErrorKind, deflate};

mod intelligence;

#[cfg(test)]
mod iteration57_tests;

const MAX_INPUT: usize = 64 * 1024 * 1024;
const MAX_STRINGS: u32 = 200_000;
const MAX_STRING_BYTES: usize = 256 * 1024;
const MAX_APK_ENTRIES: usize = 4096;
const MAX_APK_MEMBER: usize = 32 * 1024 * 1024;
const MAX_APK_TEXT_BYTES: usize = 16 * 1024 * 1024;
const MAX_DEX_CODE_UNITS: usize = 4 * 1024 * 1024;
const ANDROID_MANIFEST_NAMESPACE: &str = "http://schemas.android.com/apk/res/android";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DexFormat {
    Dex,
    Apk,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DexAnalysis {
    pub format: DexFormat,
    pub complete: bool,
    pub version: u16,
    pub file_size: u32,
    pub string_count: u32,
    pub type_count: u32,
    pub method_count: u32,
    pub class_count: u32,
    pub methods: Vec<DexMethod>,
    pub strings: Vec<String>,
    pub dangerous_apis: Vec<String>,
    pub permissions: Vec<String>,
    pub score: u8,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DexMethod {
    pub class_index: u16,
    pub proto_index: u16,
    pub name_index: u32,
    pub name: Option<String>,
    /// Owner resolved through type_ids and string_ids, never substring matching.
    pub class_name: Option<String>,
}

impl DexAnalysis {
    pub fn severity(&self) -> Severity {
        Severity::from_score(self.score)
    }
}

pub struct DexAnalyzer;

impl DexAnalyzer {
    pub fn analyze(bytes: &[u8]) -> Result<DexAnalysis, AnalysisError> {
        Self::analyze_with(bytes, &|| false)
    }

    fn analyze_with(
        bytes: &[u8],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<DexAnalysis, AnalysisError> {
        check_cancelled(cancelled)?;
        if bytes.len() > MAX_INPUT {
            return Err(AnalysisError::limit(
                0,
                "DEX/APK input exceeds 64 MiB analysis limit",
            ));
        }
        if is_dex(bytes) {
            return parse_dex(bytes, DexFormat::Dex, cancelled);
        }
        if is_zip(bytes) {
            // A regular ZIP is handled by the archive inspector. APK local
            // records expose one of these names before member decoding.
            if !looks_like_apk(bytes) {
                return Err(not_dex());
            }
            return parse_apk(bytes, cancelled);
        }
        Err(not_dex())
    }

    pub fn analyze_reader(
        reader: &mut (impl Read + Seek),
        length: u64,
    ) -> Result<DexAnalysis, AnalysisError> {
        Self::analyze_reader_with(reader, length, &|| false)
    }

    pub(crate) fn analyze_reader_with(
        reader: &mut (impl Read + Seek),
        length: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<DexAnalysis, AnalysisError> {
        check_cancelled(cancelled)?;
        if length > MAX_INPUT as u64 {
            return Err(AnalysisError::limit(
                0,
                "DEX/APK input exceeds 64 MiB analysis limit",
            ));
        }
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| AnalysisError::new(0, AnalysisErrorKind::Io(e.kind()), e.to_string()))?;
        let mut bytes = Vec::with_capacity(length as usize);
        let mut buffer = [0u8; 16 * 1024];
        while bytes.len() < length as usize {
            if cancelled() {
                return Err(AnalysisError::new(
                    0,
                    AnalysisErrorKind::Cancelled,
                    "DEX analysis cancelled",
                ));
            }
            let want = (length as usize - bytes.len()).min(buffer.len());
            match reader.read(&mut buffer[..want]) {
                Ok(0) => {
                    return Err(AnalysisError::new(
                        bytes.len() as u64,
                        AnalysisErrorKind::Io(std::io::ErrorKind::UnexpectedEof),
                        "short DEX/APK input",
                    ));
                }
                Ok(n) => bytes.extend_from_slice(&buffer[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(AnalysisError::new(
                        bytes.len() as u64,
                        AnalysisErrorKind::Io(e.kind()),
                        e.to_string(),
                    ));
                }
            }
        }
        Self::analyze_with(&bytes, cancelled)
    }
}

fn check_cancelled(cancelled: &dyn Fn() -> bool) -> Result<(), AnalysisError> {
    if cancelled() {
        Err(AnalysisError::new(
            0,
            AnalysisErrorKind::Cancelled,
            "DEX/APK analysis cancelled",
        ))
    } else {
        Ok(())
    }
}

fn not_dex() -> AnalysisError {
    AnalysisError::new(0, AnalysisErrorKind::NotFormat, "not DEX or APK")
}

fn is_dex(bytes: &[u8]) -> bool {
    bytes.len() >= 8
        && &bytes[..4] == b"dex\n"
        && bytes[7] == 0
        && bytes[4..7].iter().all(u8::is_ascii_digit)
}

fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x01\x02")
}

fn looks_like_apk(bytes: &[u8]) -> bool {
    bytes
        .windows(19)
        .any(|w| w.eq_ignore_ascii_case(b"androidmanifest.xml"))
        || bytes
            .windows(11)
            .any(|w| w.eq_ignore_ascii_case(b"classes.dex"))
}

fn new_result(format: DexFormat) -> DexAnalysis {
    DexAnalysis {
        format,
        complete: true,
        version: 0,
        file_size: 0,
        string_count: 0,
        type_count: 0,
        method_count: 0,
        class_count: 0,
        methods: Vec::new(),
        strings: Vec::new(),
        dangerous_apis: Vec::new(),
        permissions: Vec::new(),
        score: 0,
        findings: Vec::new(),
    }
}

fn add_finding(
    result: &mut DexAnalysis,
    rule: &str,
    score: u8,
    offset: Option<u64>,
    text: impl Into<String>,
) {
    if result.findings.iter().any(|f| f.rule_id == rule) || result.findings.len() >= 512 {
        return;
    }
    result.score = result.score.saturating_add(score).min(100);
    result.findings.push(Finding {
        engine: "dex".into(),
        rule_id: rule.into(),
        offset,
        explanation: text.into(),
    });
}

fn parse_dex(
    bytes: &[u8],
    format: DexFormat,
    cancelled: &dyn Fn() -> bool,
) -> Result<DexAnalysis, AnalysisError> {
    check_cancelled(cancelled)?;
    let mut result = new_result(format);
    if bytes.len() < 112 {
        result.complete = false;
        add_finding(
            &mut result,
            "dex.malformed",
            0,
            Some(bytes.len() as u64),
            "DEX header is truncated",
        );
        return Ok(result);
    }
    let version = std::str::from_utf8(&bytes[4..7])
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if !(35..=42).contains(&version) {
        return Err(AnalysisError::unsupported(4, "unsupported DEX version"));
    }
    result.version = version;
    result.file_size = u32le(bytes, 32);
    let header_size = u32le(bytes, 36);
    let endian = u32le(bytes, 40);
    if header_size != 112 {
        result.complete = false;
        add_finding(
            &mut result,
            "dex.malformed",
            0,
            Some(36),
            "DEX header size is invalid",
        );
    }
    if endian != 0x1234_5678 {
        result.complete = false;
        add_finding(
            &mut result,
            "dex.unsupported_endian",
            0,
            Some(40),
            "DEX uses a non standard byte order",
        );
        return Ok(result);
    }
    if result.file_size != 0 && result.file_size as usize > bytes.len() {
        result.complete = false;
        add_finding(
            &mut result,
            "dex.truncated",
            0,
            Some(32),
            "DEX file size exceeds available input",
        );
    }
    result.string_count = u32le(bytes, 56);
    result.type_count = u32le(bytes, 64);
    result.method_count = u32le(bytes, 88);
    result.class_count = u32le(bytes, 96);
    if result.string_count > MAX_STRINGS {
        return Err(AnalysisError::limit(
            56,
            "DEX string table exceeds analysis limit",
        ));
    }
    let string_off = u32le(bytes, 60) as usize;
    let string_bytes = (result.string_count as usize)
        .checked_mul(4)
        .ok_or_else(|| AnalysisError::limit(60, "DEX string table overflow"))?;
    if !range_ok(bytes, string_off, string_bytes) {
        result.complete = false;
        add_finding(
            &mut result,
            "dex.malformed",
            0,
            Some(string_off as u64),
            "DEX string table is outside the file",
        );
        return Ok(result);
    }
    let mut strings = Vec::with_capacity(result.string_count as usize);
    let mut string_budget = 0usize;
    for index in 0..result.string_count {
        check_cancelled(cancelled)?;
        let pointer = u32le(bytes, string_off + index as usize * 4) as usize;
        let value = dex_string(bytes, pointer)
            .ok_or_else(|| AnalysisError::malformed(pointer as u64, "invalid DEX string data"))?;
        string_budget += value.len();
        if string_budget > 8 * 1024 * 1024 {
            return Err(AnalysisError::limit(
                pointer as u64,
                "DEX decoded string budget exceeded",
            ));
        }
        if result.strings.len() < 8192 {
            result.strings.push(value.clone());
        }
        strings.push(value);
    }
    let type_off = u32le(bytes, 68) as usize;
    let field_count = u32le(bytes, 80);
    let field_off = u32le(bytes, 84) as usize;
    let proto_count = u32le(bytes, 72);
    let proto_off = u32le(bytes, 76) as usize;
    let class_off = u32le(bytes, 100) as usize;
    let data_size = u32le(bytes, 104) as usize;
    let data_off = u32le(bytes, 108) as usize;
    let data_end = data_off
        .checked_add(data_size)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| AnalysisError::malformed(104, "DEX data section exceeds the file"))?;
    if result.type_count > 65_535
        || field_count > 65_535
        || proto_count > 65_535
        || result.class_count > 65_535
    {
        return Err(AnalysisError::limit(
            64,
            "DEX type, prototype or class table limit exceeded",
        ));
    }
    for (offset, count, stride) in [
        (type_off, result.type_count, 4),
        (field_off, field_count, 8),
        (proto_off, proto_count, 12),
        (class_off, result.class_count, 32),
    ] {
        if !range_ok(bytes, offset, count as usize * stride) {
            return Err(AnalysisError::malformed(
                offset as u64,
                "DEX table outside file",
            ));
        }
    }
    let mut types = Vec::with_capacity(result.type_count as usize);
    for i in 0..result.type_count as usize {
        let name_index = u32le(bytes, type_off + i * 4) as usize;
        let name = strings.get(name_index).ok_or_else(|| {
            AnalysisError::malformed(
                (type_off + i * 4) as u64,
                "DEX type string index outside table",
            )
        })?;
        types.push(name.as_str());
    }
    let method_off = u32le(bytes, 92) as usize;
    if result.method_count > 65_535 {
        return Err(AnalysisError::limit(
            method_off as u64,
            "DEX method table limit exceeded",
        ));
    }
    if !range_ok(bytes, method_off, result.method_count as usize * 8) {
        return Err(AnalysisError::malformed(
            method_off as u64,
            "DEX method table outside file",
        ));
    }
    let mut method_text_bytes = 0usize;
    for index in 0..result.method_count as usize {
        check_cancelled(cancelled)?;
        let p = method_off + index * 8;
        let name_index = u32le(bytes, p + 4);
        let class_index = u16le(bytes, p);
        let proto_index = u16le(bytes, p + 2);
        let (Some(name), Some(owner)) = (
            strings.get(name_index as usize),
            types.get(class_index as usize),
        ) else {
            return Err(AnalysisError::malformed(
                p as u64,
                "DEX method owner or name index outside table",
            ));
        };
        if u32::from(proto_index) >= proto_count {
            return Err(AnalysisError::malformed(
                p as u64,
                "DEX method prototype index outside table",
            ));
        }
        method_text_bytes = method_text_bytes
            .saturating_add(name.len())
            .saturating_add(owner.len());
        if method_text_bytes > 8 * 1024 * 1024 {
            return Err(AnalysisError::limit(
                p as u64,
                "DEX resolved method text budget exceeded",
            ));
        }
        result.methods.push(DexMethod {
            class_index,
            proto_index,
            name_index,
            name: Some(name.clone()),
            class_name: Some((*owner).to_owned()),
        });
    }
    let invoked_methods = collect_invoked_methods(
        bytes,
        class_off,
        result.class_count as usize,
        field_count as usize,
        CodeItemContext {
            method_count: result.method_count,
            data_start: data_off,
            data_end,
            version,
        },
        cancelled,
    )?;
    intelligence::inspect_methods(&mut result, method_off as u64);
    for (id, weight, offset, explanation) in
        intelligence::invocation_findings(&result.methods, &invoked_methods, method_off as u64)
    {
        add_finding(&mut result, id, weight, Some(offset), explanation);
    }
    inspect_native_delivery(&mut result, method_off as u64);
    inspect_encrypted_loading(&mut result, method_off as u64);
    inspect_hidden_api_loading(&mut result, method_off as u64);
    Ok(result)
}

/// Resolve method references that occur in validated DEX code items. Constant
/// pool declarations remain useful capability evidence, while these offsets
/// support higher-confidence behavior signals for actual invoke instructions.
#[derive(Clone, Copy)]
struct CodeItemContext {
    method_count: u32,
    data_start: usize,
    data_end: usize,
    version: u16,
}

fn collect_invoked_methods(
    bytes: &[u8],
    class_off: usize,
    class_count: usize,
    field_count: usize,
    context: CodeItemContext,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u32>, AnalysisError> {
    let CodeItemContext {
        method_count,
        data_start,
        data_end,
        ..
    } = context;
    let mut invoked = std::collections::BTreeSet::new();
    let mut class_data_offsets = HashSet::new();
    let mut code_items = HashSet::new();
    let mut total_code_units = 0usize;
    let mut remaining_fields = field_count;
    let mut remaining_methods = method_count as usize;
    for class_index in 0..class_count {
        check_cancelled(cancelled)?;
        let definition = class_off + class_index * 32;
        let class_data = u32le(bytes, definition + 24) as usize;
        if class_data == 0 {
            continue;
        }
        if class_data < data_start || class_data >= data_end {
            return Err(AnalysisError::malformed(
                class_data as u64,
                "DEX class-data offset is outside the data section",
            ));
        }
        if !class_data_offsets.insert(class_data) {
            return Err(AnalysisError::malformed(
                class_data as u64,
                "DEX classes share a class-data record",
            ));
        }
        let mut cursor = class_data;
        let static_fields = read_uleb(bytes, &mut cursor, data_end)? as usize;
        let instance_fields = read_uleb(bytes, &mut cursor, data_end)? as usize;
        let direct_methods = read_uleb(bytes, &mut cursor, data_end)? as usize;
        let virtual_methods = read_uleb(bytes, &mut cursor, data_end)? as usize;
        if static_fields.saturating_add(instance_fields) > field_count
            || direct_methods.saturating_add(virtual_methods) > method_count as usize
        {
            return Err(AnalysisError::malformed(
                class_data as u64,
                "DEX class-data member counts exceed their tables",
            ));
        }
        // Serialized class definitions must not amplify table-sized traversals
        // into class_count * member_count work, even with distinct records.
        remaining_fields = remaining_fields
            .checked_sub(static_fields + instance_fields)
            .ok_or_else(|| {
                AnalysisError::malformed(
                    class_data as u64,
                    "DEX aggregate field count exceeds table",
                )
            })?;
        remaining_methods = remaining_methods
            .checked_sub(direct_methods + virtual_methods)
            .ok_or_else(|| {
                AnalysisError::malformed(
                    class_data as u64,
                    "DEX aggregate method count exceeds table",
                )
            })?;
        for field_total in [static_fields, instance_fields] {
            let mut index = 0u32;
            for ordinal in 0..field_total {
                check_cancelled(cancelled)?;
                let difference = read_uleb(bytes, &mut cursor, data_end)?;
                index = index.checked_add(difference).ok_or_else(|| {
                    AnalysisError::malformed(cursor as u64, "DEX field index overflow")
                })?;
                if index as usize >= field_count || ordinal > 0 && difference == 0 {
                    return Err(AnalysisError::malformed(
                        cursor as u64,
                        "DEX class-data field index is invalid",
                    ));
                }
                let _access_flags = read_uleb(bytes, &mut cursor, data_end)?;
            }
        }
        for method_total in [direct_methods, virtual_methods] {
            let mut index = 0u32;
            for ordinal in 0..method_total {
                check_cancelled(cancelled)?;
                let difference = read_uleb(bytes, &mut cursor, data_end)?;
                index = index.checked_add(difference).ok_or_else(|| {
                    AnalysisError::malformed(cursor as u64, "DEX method index overflow")
                })?;
                if index >= method_count || ordinal > 0 && difference == 0 {
                    return Err(AnalysisError::malformed(
                        cursor as u64,
                        "DEX class-data method index is invalid",
                    ));
                }
                let _access_flags = read_uleb(bytes, &mut cursor, data_end)?;
                let code_off = read_uleb(bytes, &mut cursor, data_end)? as usize;
                if code_off != 0 && code_items.insert(code_off) {
                    collect_code_item_invocations(
                        bytes,
                        code_off,
                        context,
                        &mut total_code_units,
                        &mut invoked,
                        cancelled,
                    )?;
                }
            }
        }
    }
    Ok(invoked.into_iter().collect())
}

fn read_uleb(bytes: &[u8], cursor: &mut usize, limit: usize) -> Result<u32, AnalysisError> {
    let (value, end) = uleb(bytes, *cursor).ok_or_else(|| {
        AnalysisError::malformed(*cursor as u64, "invalid DEX class-data ULEB128")
    })?;
    if end > limit {
        return Err(AnalysisError::malformed(
            *cursor as u64,
            "DEX class-data ULEB128 exceeds the data section",
        ));
    }
    *cursor = end;
    Ok(value)
}

fn collect_code_item_invocations(
    bytes: &[u8],
    code_off: usize,
    context: CodeItemContext,
    total_code_units: &mut usize,
    invoked: &mut std::collections::BTreeSet<u32>,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), AnalysisError> {
    check_cancelled(cancelled)?;
    let CodeItemContext {
        method_count,
        data_start,
        data_end,
        version,
    } = context;
    if code_off < data_start
        || code_off >= data_end
        || !code_off.is_multiple_of(4)
        || !range_ok(bytes, code_off, 16)
        || code_off + 16 > data_end
    {
        return Err(AnalysisError::malformed(
            code_off as u64,
            "DEX code item is misaligned or truncated",
        ));
    }
    let registers = usize::from(u16le(bytes, code_off));
    let input_registers = usize::from(u16le(bytes, code_off + 2));
    if input_registers > registers {
        return Err(AnalysisError::malformed(
            code_off as u64,
            "DEX code item input registers exceed its register file",
        ));
    }
    let insns_size = u32le(bytes, code_off + 12) as usize;
    *total_code_units = total_code_units
        .checked_add(insns_size)
        .ok_or_else(|| AnalysisError::limit(code_off as u64, "DEX code-unit count overflow"))?;
    if *total_code_units > MAX_DEX_CODE_UNITS {
        return Err(AnalysisError::limit(
            code_off as u64,
            "DEX code-item analysis budget exceeded",
        ));
    }
    let instruction_start = code_off + 16;
    let byte_length = insns_size.checked_mul(2).ok_or_else(|| {
        AnalysisError::limit(code_off as u64, "DEX instruction byte length overflow")
    })?;
    if !range_ok(bytes, instruction_start, byte_length)
        || instruction_start.saturating_add(byte_length) > data_end
    {
        return Err(AnalysisError::malformed(
            code_off as u64,
            "DEX code instructions exceed the file",
        ));
    }
    let mut pc = 0usize;
    while pc < insns_size {
        check_cancelled(cancelled)?;
        let unit = u16le(bytes, instruction_start + pc * 2);
        let opcode = unit as u8;
        if opcode == 0 && unit != 0 {
            if !pc.is_multiple_of(2) {
                return Err(AnalysisError::malformed(
                    (instruction_start + pc * 2) as u64,
                    "DEX payload is not four-byte aligned",
                ));
            }
            let payload_size = match unit >> 8 {
                1 if pc + 2 <= insns_size => 4usize
                    .checked_add(
                        usize::from(u16le(bytes, instruction_start + (pc + 1) * 2))
                            .checked_mul(2)
                            .ok_or_else(|| {
                                AnalysisError::limit(
                                    code_off as u64,
                                    "DEX switch payload size overflow",
                                )
                            })?,
                    )
                    .ok_or_else(|| {
                        AnalysisError::limit(code_off as u64, "DEX switch payload size overflow")
                    })?,
                2 if pc + 2 <= insns_size => 2usize
                    .checked_add(
                        usize::from(u16le(bytes, instruction_start + (pc + 1) * 2))
                            .checked_mul(4)
                            .ok_or_else(|| {
                                AnalysisError::limit(
                                    code_off as u64,
                                    "DEX switch payload size overflow",
                                )
                            })?,
                    )
                    .ok_or_else(|| {
                        AnalysisError::limit(code_off as u64, "DEX switch payload size overflow")
                    })?,
                3 if pc + 4 <= insns_size => {
                    let width = usize::from(u16le(bytes, instruction_start + (pc + 1) * 2));
                    let count = u32le(bytes, instruction_start + (pc + 2) * 2) as usize;
                    4usize
                        .checked_add(
                            width
                                .checked_mul(count)
                                .ok_or_else(|| {
                                    AnalysisError::limit(
                                        code_off as u64,
                                        "DEX array payload size overflow",
                                    )
                                })?
                                .div_ceil(2),
                        )
                        .ok_or_else(|| {
                            AnalysisError::limit(code_off as u64, "DEX array payload size overflow")
                        })?
                }
                _ => {
                    return Err(AnalysisError::malformed(
                        (instruction_start + pc * 2) as u64,
                        "invalid DEX instruction payload",
                    ));
                }
            };
            if payload_size > insns_size - pc {
                return Err(AnalysisError::malformed(
                    (instruction_start + pc * 2) as u64,
                    "DEX instruction payload exceeds its code item",
                ));
            }
            pc += payload_size;
            continue;
        }
        let width = dex_instruction_width(opcode, unit, pc, version)?;
        if width > insns_size - pc {
            return Err(AnalysisError::malformed(
                (instruction_start + pc * 2) as u64,
                "truncated DEX instruction",
            ));
        }
        if matches!(opcode, 0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb) {
            let index = u32::from(u16le(bytes, instruction_start + (pc + 1) * 2));
            if index >= method_count {
                return Err(AnalysisError::malformed(
                    (instruction_start + pc * 2) as u64,
                    "DEX invoke references a method outside method_ids",
                ));
            }
            invoked.insert(index);
        }
        pc += width;
    }
    Ok(())
}

fn dex_instruction_width(
    opcode: u8,
    unit: u16,
    pc: usize,
    version: u16,
) -> Result<usize, AnalysisError> {
    let width = match opcode {
        0x00
        | 0x01
        | 0x04
        | 0x07
        | 0x0a..=0x12
        | 0x1d..=0x1e
        | 0x21
        | 0x27
        | 0x28
        | 0x7b..=0x8f
        | 0xb0..=0xcf => 1,
        0x02
        | 0x05
        | 0x08
        | 0x13
        | 0x15..=0x16
        | 0x19..=0x1a
        | 0x1c..=0x20
        | 0x22..=0x23
        | 0x29
        | 0x2d..=0x3d
        | 0x44..=0x6d
        | 0x90..=0xaf
        | 0xd0..=0xe2
        | 0xfe..=0xff => 2,
        0x03
        | 0x06
        | 0x09
        | 0x14
        | 0x17
        | 0x1b
        | 0x24..=0x26
        | 0x2a..=0x2c
        | 0x6e..=0x72
        | 0x74..=0x78
        | 0xfc..=0xfd => 3,
        0x18 => 5,
        0xfa..=0xfb => 4,
        _ => {
            return Err(AnalysisError::malformed(
                pc as u64,
                "invalid or reserved DEX opcode",
            ));
        }
    };
    if opcode == 0x00 && unit != 0 {
        return Err(AnalysisError::malformed(
            pc as u64,
            "invalid DEX nop encoding",
        ));
    }
    if opcode >= 0xfa && version < 38 {
        return Err(AnalysisError::malformed(
            pc as u64,
            "DEX opcode is not valid for its declared version",
        ));
    }
    Ok(width)
}

fn inspect_native_delivery(result: &mut DexAnalysis, table_offset: u64) {
    let find = |owner: &str, names: &[&str]| {
        result.methods.iter().position(|method| {
            method.class_name.as_deref() == Some(owner)
                && method
                    .name
                    .as_deref()
                    .is_some_and(|name| names.contains(&name))
        })
    };
    let url = crate::masked!([22, 48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22, 97]);
    let native = crate::masked!([
        22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 9, 35, 41, 46, 63, 55, 97
    ]);
    let output = crate::masked!([
        22, 48, 59, 44, 59, 117, 51, 53, 117, 28, 51, 54, 63, 21, 47, 46, 42, 47, 46, 9, 46, 40,
        63, 59, 55, 97
    ]);
    let source = find(url, &["openStream"]);
    let load = find(native, &["load"]);
    let write = find(output, &["write"]);
    if let (Some(index), Some(_), Some(_)) = (source, load, write) {
        add_finding(
            result,
            "dex.api.remote_native_loading",
            35,
            Some(table_offset + index as u64 * 8),
            "Remote stream access, file-output writes and absolute-path native-library loading references coexist; this is a capability correlation, not proof of data flow or execution",
        );
    }
}

fn inspect_encrypted_loading(result: &mut DexAnalysis, table_offset: u64) {
    let cipher = crate::masked!([
        22, 48, 59, 44, 59, 34, 117, 57, 40, 35, 42, 46, 53, 117, 25, 51, 42, 50, 63, 40, 97
    ]);
    let loader = crate::masked!([
        22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 19, 52, 23, 63, 55, 53, 40,
        35, 30, 63, 34, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40, 97
    ]);
    let class_loader = crate::masked!([
        22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40,
        97
    ]);
    let dex_file = crate::masked!([
        22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 28, 51, 54, 63,
        97
    ]);
    let mut roles = [None; 5];
    for (index, method) in result.methods.iter().enumerate() {
        match (method.class_name.as_deref(), method.name.as_deref()) {
            (Some(owner), Some("doFinal")) if owner == cipher => roles[0] = Some(index),
            (Some(owner), Some("<init>")) if owner == loader => roles[1] = Some(index),
            (Some(owner), Some("loadClass")) if owner == class_loader || owner == loader => {
                roles[2] = Some(index)
            }
            (Some(owner), Some("loadDex")) if owner == dex_file => roles[3] = Some(index),
            (Some(owner), Some("loadClass" | "loadClassBinaryName")) if owner == dex_file => {
                roles[4] = Some(index)
            }
            _ => {}
        }
    }
    if let [Some(index), Some(_), Some(_), _, _] = roles {
        add_finding(
            result,
            "dex.api.encrypted_memory_loader",
            35,
            Some(table_offset + index as u64 * 8),
            "Cipher finalization, in-memory code-loader construction and class resolution references coexist in one DEX; this is a static capability correlation, not proof of decryption or execution",
        );
    }
    if let [Some(_), _, _, Some(index), Some(_)] = roles {
        add_finding(
            result,
            "dex.api.encrypted_dexfile_loader",
            35,
            Some(table_offset + index as u64 * 8),
            "Cipher finalization, DEX file loading and class resolution references coexist in one DEX; this is a static capability correlation, not proof of decryption, data flow or execution",
        );
    }
}

fn inspect_hidden_api_loading(result: &mut DexAnalysis, table_offset: u64) {
    let runtime = crate::masked!([
        22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 12, 23, 8, 47, 52, 46, 51,
        55, 63, 97
    ]);
    let loader = crate::masked!([
        22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 19, 52, 23, 63, 55, 53, 40,
        35, 30, 63, 34, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40, 97
    ]);
    let mut roles = [None; 3];
    for (index, method) in result.methods.iter().enumerate() {
        match (method.class_name.as_deref(), method.name.as_deref()) {
            (Some(owner), Some(name))
                if owner == runtime
                    && name == crate::masked!([61, 63, 46, 8, 47, 52, 46, 51, 55, 63]) =>
            {
                roles[0] = Some(index)
            }
            (Some(owner), Some(name))
                if owner == runtime
                    && name
                        == crate::masked!([
                            41, 63, 46, 18, 51, 62, 62, 63, 52, 27, 42, 51, 31, 34, 63, 55, 42, 46,
                            51, 53, 52, 41
                        ]) =>
            {
                roles[1] = Some(index)
            }
            (Some(owner), Some("<init>")) if owner == loader => roles[2] = Some(index),
            _ => {}
        }
    }
    if let [Some(_), Some(index), Some(_)] = roles {
        add_finding(
            result,
            "dex.api.hidden_api_memory_loader",
            35,
            Some(table_offset + index as u64 * 8),
            "Runtime access and hidden-API exemption references coexist with an in-memory code-loader constructor in one DEX; these are static capabilities, not proof of a bypass or execution",
        );
        for index in roles.into_iter().flatten() {
            let method = &result.methods[index];
            if let (Some(owner), Some(name)) = (&method.class_name, &method.name) {
                let api = format!("{owner}->{name}");
                if !result.dangerous_apis.contains(&api) {
                    result.dangerous_apis.push(api)
                }
            }
        }
    }
}

fn parse_apk(bytes: &[u8], cancelled: &dyn Fn() -> bool) -> Result<DexAnalysis, AnalysisError> {
    let members = apk_members(bytes, cancelled)?;
    let manifest_count = members
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("androidmanifest.xml"))
        .count();
    let dex_members: Vec<_> = members
        .iter()
        .filter(|(name, _)| {
            name.to_ascii_lowercase().starts_with("classes")
                && name.to_ascii_lowercase().ends_with(".dex")
        })
        .collect();
    let mut dex_names = HashSet::new();
    let duplicate_dex_member = dex_members
        .iter()
        .any(|(name, _)| !dex_names.insert(name.as_str()));
    let has_manifest = manifest_count > 0;
    if !has_manifest && dex_members.is_empty() {
        return Err(not_dex());
    }
    let mut result = new_result(DexFormat::Apk);
    if !has_manifest {
        result.complete = false;
        add_finding(
            &mut result,
            "dex.apk.missing_manifest",
            10,
            None,
            "APK does not contain AndroidManifest.xml",
        );
    }
    if manifest_count > 1 {
        result.complete = false;
        add_finding(
            &mut result,
            "dex.apk.ambiguous_manifest",
            0,
            None,
            "APK contains duplicate AndroidManifest.xml entries; permission evidence is ambiguous",
        );
    }
    if dex_members.is_empty() {
        result.complete = false;
        add_finding(
            &mut result,
            "dex.apk.missing_dex",
            10,
            None,
            "APK does not contain a classes.dex file",
        );
    }
    if manifest_count == 1 {
        for (_, manifest) in members
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("androidmanifest.xml"))
        {
            if manifest.len() > 2 * 1024 * 1024
                || std::str::from_utf8(manifest).is_ok_and(|xml| {
                    xml.trim_start_matches('\u{feff}')
                        .trim_start()
                        .starts_with('<')
                        && super::markup::validate_xml(xml, 64).is_err()
                })
            {
                result.complete = false;
                add_finding(
                    &mut result,
                    "dex.apk.manifest_incomplete",
                    0,
                    None,
                    "Malformed or over-budget APK manifest",
                );
                continue;
            }
            for permission in manifest_permissions(manifest) {
                if result.permissions.len() < 128 && !result.permissions.contains(&permission) {
                    result.permissions.push(permission);
                }
            }
        }
    }
    if duplicate_dex_member {
        result.complete = false;
        add_finding(
            &mut result,
            "dex.apk.duplicate_dex_member",
            0,
            None,
            "APK contains duplicate DEX member names; code-member selection is ambiguous",
        );
    }
    let mut retained_text_bytes = 0usize;
    for (name, data) in dex_members {
        let parsed = parse_dex(data, DexFormat::Apk, cancelled)?;
        result.version = result.version.max(parsed.version);
        result.file_size = result.file_size.saturating_add(parsed.file_size);
        result.string_count = result.string_count.saturating_add(parsed.string_count);
        result.type_count = result.type_count.saturating_add(parsed.type_count);
        result.method_count = result.method_count.saturating_add(parsed.method_count);
        result.class_count = result.class_count.saturating_add(parsed.class_count);
        for method in parsed
            .methods
            .into_iter()
            .take(16_384usize.saturating_sub(result.methods.len()))
        {
            charge_apk_text(
                &mut retained_text_bytes,
                method.name.as_ref().map_or(0, String::len)
                    + method.class_name.as_ref().map_or(0, String::len),
            )?;
            result.methods.push(method);
        }
        result.complete &= parsed.complete;
        for text in parsed
            .strings
            .into_iter()
            .take(8192usize.saturating_sub(result.strings.len()))
        {
            charge_apk_text(&mut retained_text_bytes, text.len())?;
            result.strings.push(text);
        }
        for api in parsed.dangerous_apis {
            if result.dangerous_apis.len() >= 128 {
                break;
            }
            if !result.dangerous_apis.contains(&api) {
                result.dangerous_apis.push(api);
            }
        }
        for f in parsed.findings {
            add_finding(
                &mut result,
                &format!("apk.{}", f.rule_id),
                f_score(&f),
                None,
                format!("APK member {name}: {}", f.explanation),
            );
        }
    }
    intelligence::inspect_permissions(&mut result);
    check_cancelled(cancelled)?;
    Ok(result)
}

/// Per-DEX bounds alone do not bound an APK's retained metadata: many table
/// entries can alias one long string in each of thousands of small members.
fn charge_apk_text(used: &mut usize, length: usize) -> Result<(), AnalysisError> {
    *used = used
        .checked_add(length)
        .filter(|total| *total <= MAX_APK_TEXT_BYTES)
        .ok_or_else(|| AnalysisError::limit(0, "APK retained text budget exceeded"))?;
    Ok(())
}

fn f_score(finding: &Finding) -> u8 {
    match finding.rule_id.as_str() {
        "dex.api.runtime_exec" | "dex.api.dynamic_loader" | "dex.api.accessibility_control" => 30,
        "dex.api.sms_network" => 25,
        "dex.api.device_admin_control" => 15,
        "dex.api.webview_bridge"
        | "dex.api.webview_tls_bridge"
        | "dex.api.webview_tls_post"
        | "dex.api.encoded_memory_loader"
        | "dex.api.encoded_dexfile_loader"
        | "dex.api.remote_native_loading"
        | "dex.api.hidden_api_memory_loader"
        | "dex.api.encrypted_dexfile_loader"
        | "dex.api.encrypted_memory_loader" => 35,
        _ => 0,
    }
}

fn apk_members(
    bytes: &[u8],
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<(String, Vec<u8>)>, AnalysisError> {
    let mut result = Vec::new();
    let mut expanded_total = 0usize;
    let mut p = 0usize;
    check_cancelled(cancelled)?;
    while p + 4 <= bytes.len() && &bytes[p..p + 4] == b"PK\x03\x04" {
        check_cancelled(cancelled)?;
        if result.len() >= MAX_APK_ENTRIES || p + 30 > bytes.len() {
            return Err(AnalysisError::limit(p as u64, "APK member limit"));
        }
        let flags = u16le(bytes, p + 6);
        let method = u16le(bytes, p + 8);
        let expected_crc = u32le(bytes, p + 14);
        let compressed = u32le(bytes, p + 18) as usize;
        let expanded = u32le(bytes, p + 22) as usize;
        let name_len = u16le(bytes, p + 26) as usize;
        let extra_len = u16le(bytes, p + 28) as usize;
        if flags & 1 != 0
            || flags & 8 != 0
            || compressed > MAX_APK_MEMBER
            || expanded > MAX_APK_MEMBER
        {
            return Err(AnalysisError::unsupported(
                p as u64,
                "encrypted or descriptor-mode APK member",
            ));
        }
        let data = p
            .checked_add(30 + name_len + extra_len)
            .ok_or_else(|| AnalysisError::malformed(p as u64, "APK member offset overflow"))?;
        let end = data
            .checked_add(compressed)
            .ok_or_else(|| AnalysisError::malformed(data as u64, "APK member length overflow"))?;
        if end > bytes.len() || p + 30 + name_len + extra_len > bytes.len() {
            return Err(AnalysisError::malformed(p as u64, "truncated APK member"));
        }
        let name = String::from_utf8_lossy(&bytes[p + 30..p + 30 + name_len]).into_owned();
        if expanded > compressed.saturating_mul(100)
            || expanded > (32 * 1024 * 1024usize).saturating_sub(expanded_total)
        {
            return Err(AnalysisError::limit(
                p as u64,
                "package expansion ratio or aggregate output limit",
            ));
        }
        expanded_total += expanded;
        if method == 0 && compressed != expanded {
            return Err(AnalysisError::malformed(
                p as u64,
                "stored package member sizes disagree",
            ));
        }
        let content = match method {
            0 => bytes[data..end].to_vec(),
            8 => deflate::inflate(&bytes[data..end], expanded, cancelled)?,
            _ => {
                return Err(AnalysisError::unsupported(
                    p as u64,
                    "unsupported APK compression",
                ));
            }
        };
        if content.len() != expanded || deflate::crc32_with(&content, cancelled)? != expected_crc {
            return Err(AnalysisError::malformed(
                p as u64 + 14,
                "APK member size or CRC mismatch",
            ));
        }
        result.push((name, content));
        p = end;
    }
    Ok(result)
}

fn dex_string(bytes: &[u8], offset: usize) -> Option<String> {
    if offset >= bytes.len() {
        return None;
    }
    let (utf16_length, mut p) = uleb(bytes, offset)?;
    let start = p;
    while p < bytes.len() && p - start < MAX_STRING_BYTES {
        if bytes[p] == 0 {
            let text = super::java::decode_modified_utf8(&bytes[start..p], start as u64).ok()?;
            return (text.encode_utf16().count() == utf16_length as usize).then_some(text);
        }
        p += 1;
    }
    None
}

fn uleb(bytes: &[u8], mut p: usize) -> Option<(u32, usize)> {
    let mut value = 0u32;
    for shift in (0..35).step_by(7) {
        let byte = *bytes.get(p)?;
        p += 1;
        if shift == 28 && byte & 0xf0 != 0 {
            return None;
        }
        value |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((value, p));
        }
    }
    None
}

fn range_ok(bytes: &[u8], offset: usize, size: usize) -> bool {
    offset <= bytes.len() && size <= bytes.len().saturating_sub(offset)
}

/// Extract only declared Android permissions from the manifest root. Text
/// manifests use the same bounded XML reader as the other document parsers;
/// compiled manifests are read from their binary XML string pool and element
/// attributes instead of searching every string for permission-like words.
fn manifest_permissions(bytes: &[u8]) -> Vec<String> {
    if bytes.len() > 2 * 1024 * 1024 {
        return Vec::new();
    }
    if let Ok(xml) = std::str::from_utf8(bytes) {
        let trimmed = xml.trim_start_matches('\u{feff}').trim_start();
        if trimmed.starts_with('<') {
            return text_manifest_permissions(trimmed);
        }
    }
    binary_manifest_permissions(bytes).unwrap_or_default()
}

fn text_manifest_permissions(xml: &str) -> Vec<String> {
    let mut stack = Vec::new();
    let mut permissions = Vec::new();
    let mut root_seen = false;
    let mut closed = false;
    for tag in super::markup::events(xml) {
        if tag.closing {
            if stack.pop() != Some(tag.name) {
                return Vec::new();
            }
            closed = stack.is_empty();
            continue;
        }
        if !root_seen {
            if tag.name != "manifest"
                || tag.attributes.get("xmlns:android").map(String::as_str)
                    != Some(ANDROID_MANIFEST_NAMESPACE)
            {
                return Vec::new();
            }
            root_seen = true;
        } else if closed {
            return Vec::new();
        }

        if stack.len() == 1
            && matches!(tag.name, "uses-permission" | "uses-permission-sdk-23")
            && let Some(name) = tag.attributes.get("android:name")
            && let Some(permission) = normalize_permission(name)
        {
            permissions.push(permission.to_owned());
        }
        if !tag.empty {
            stack.push(tag.name);
        } else if stack.is_empty() {
            closed = true;
        }
    }
    if root_seen && closed && stack.is_empty() {
        permissions.sort();
        permissions.dedup();
        permissions
    } else {
        Vec::new()
    }
}

fn binary_manifest_permissions(bytes: &[u8]) -> Option<Vec<String>> {
    const XML_TYPE: u16 = 0x0003;
    const STRING_POOL_TYPE: u16 = 0x0001;
    const START_ELEMENT_TYPE: u16 = 0x0102;
    const END_ELEMENT_TYPE: u16 = 0x0103;
    const UTF8_FLAG: u32 = 0x0000_0100;
    const MAX_POOL_STRINGS: usize = 200_000;
    const MAX_POOL_BYTES: usize = 8 * 1024 * 1024;

    if bytes.len() < 8 || u16le(bytes, 0) != XML_TYPE {
        return None;
    }
    let header_size = usize::from(u16le(bytes, 2));
    let document_size = usize::try_from(u32le(bytes, 4)).ok()?;
    if header_size < 8 || document_size < header_size || document_size > bytes.len() {
        return None;
    }
    let mut pool: Option<Vec<String>> = None;
    let mut stack: Vec<String> = Vec::new();
    let mut permissions = Vec::new();
    let mut root_seen = false;
    let mut closed = false;
    let mut cursor = header_size;
    while cursor < document_size {
        let header_end = cursor.checked_add(8)?;
        if header_end > document_size {
            return None;
        }
        let kind = u16le(bytes, cursor);
        let chunk_header = usize::from(u16le(bytes, cursor + 2));
        let chunk_size = usize::try_from(u32le(bytes, cursor + 4)).ok()?;
        let chunk_end = cursor.checked_add(chunk_size)?;
        if chunk_header < 8 || chunk_size < chunk_header || chunk_end > document_size {
            return None;
        }
        match kind {
            STRING_POOL_TYPE => {
                if pool.is_some() || chunk_header < 28 {
                    return None;
                }
                let string_count = usize::try_from(u32le(bytes, cursor + 8)).ok()?;
                let style_count = usize::try_from(u32le(bytes, cursor + 12)).ok()?;
                let flags = u32le(bytes, cursor + 16);
                let strings_start = usize::try_from(u32le(bytes, cursor + 20)).ok()?;
                if string_count > MAX_POOL_STRINGS {
                    return None;
                }
                let offsets_start = cursor.checked_add(chunk_header)?;
                let offsets_size = string_count.checked_mul(4)?;
                let styles_size = style_count.checked_mul(4)?;
                let offsets_end = offsets_start.checked_add(offsets_size)?;
                let styles_end = offsets_end.checked_add(styles_size)?;
                let strings_base = cursor.checked_add(strings_start)?;
                if offsets_end > chunk_end
                    || styles_end > chunk_end
                    || strings_start < chunk_header
                    || strings_base < styles_end
                    || strings_base > chunk_end
                {
                    return None;
                }
                let utf8 = flags & UTF8_FLAG != 0;
                let mut decoded = Vec::with_capacity(string_count);
                let mut budget = 0usize;
                for index in 0..string_count {
                    let relative = usize::try_from(u32le(bytes, offsets_start + index * 4)).ok()?;
                    let start = strings_base.checked_add(relative)?;
                    let value = if utf8 {
                        let (_, after_utf16) = axml_length8(bytes, start, chunk_end)?;
                        let (byte_length, data_start) =
                            axml_length8(bytes, after_utf16, chunk_end)?;
                        let length = usize::try_from(byte_length).ok()?;
                        let end = data_start.checked_add(length)?;
                        if end >= chunk_end || bytes.get(end) != Some(&0) {
                            return None;
                        }
                        std::str::from_utf8(&bytes[data_start..end])
                            .ok()?
                            .to_owned()
                    } else {
                        let (unit_length, data_start) = axml_length16(bytes, start, chunk_end)?;
                        let length = usize::try_from(unit_length).ok()?.checked_mul(2)?;
                        let end = data_start.checked_add(length)?;
                        if end.checked_add(2)? > chunk_end
                            || bytes.get(end..end + 2) != Some(&[0, 0])
                        {
                            return None;
                        }
                        let units = bytes[data_start..end]
                            .chunks_exact(2)
                            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
                            .collect::<Vec<_>>();
                        String::from_utf16(&units).ok()?
                    };
                    budget = budget.checked_add(value.len())?;
                    if budget > MAX_POOL_BYTES {
                        return None;
                    }
                    decoded.push(value);
                }
                pool = Some(decoded);
            }
            START_ELEMENT_TYPE => {
                let strings = pool.as_ref()?;
                if chunk_header < 16 || chunk_size < 36 {
                    return None;
                }
                let name_index = usize::try_from(u32le(bytes, cursor + 20)).ok()?;
                let name = strings.get(name_index)?;
                if !root_seen {
                    if name != "manifest" {
                        return None;
                    }
                    root_seen = true;
                } else if closed {
                    return None;
                }
                let attribute_start = usize::from(u16le(bytes, cursor + 24));
                let attribute_size = usize::from(u16le(bytes, cursor + 26));
                let attribute_count = usize::from(u16le(bytes, cursor + 28));
                if attribute_size < 20 || attribute_count > 1024 {
                    return None;
                }
                let base = cursor.checked_add(16)?.checked_add(attribute_start)?;
                let attribute_bytes = attribute_count.checked_mul(attribute_size)?;
                if base.checked_add(attribute_bytes)? > chunk_end {
                    return None;
                }
                if stack.len() == 1
                    && matches!(name.as_str(), "uses-permission" | "uses-permission-sdk-23")
                {
                    for index in 0..attribute_count {
                        let at = base.checked_add(index.checked_mul(attribute_size)?)?;
                        let namespace_index = u32le(bytes, at);
                        let attribute_name = usize::try_from(u32le(bytes, at + 4)).ok()?;
                        if strings.get(attribute_name).map(String::as_str) != Some("name")
                            || usize::try_from(namespace_index)
                                .ok()
                                .and_then(|index| strings.get(index))
                                .map(String::as_str)
                                != Some(ANDROID_MANIFEST_NAMESPACE)
                        {
                            continue;
                        }
                        let raw_value = u32le(bytes, at + 8);
                        let typed_size = usize::from(u16le(bytes, at + 12));
                        let value_type = bytes[at + 15];
                        let value_index = if raw_value != u32::MAX {
                            usize::try_from(raw_value).ok()?
                        } else if typed_size >= 8 && value_type == 0x03 {
                            usize::try_from(u32le(bytes, at + 16)).ok()?
                        } else {
                            continue;
                        };
                        if let Some(value) = strings.get(value_index)
                            && let Some(permission) = normalize_permission(value)
                        {
                            permissions.push(permission.to_owned());
                        }
                    }
                }
                stack.push(name.clone());
            }
            END_ELEMENT_TYPE => {
                let strings = pool.as_ref()?;
                if chunk_header < 16 || chunk_size < 24 {
                    return None;
                }
                let name_index = usize::try_from(u32le(bytes, cursor + 20)).ok()?;
                let name = strings.get(name_index)?;
                if stack.pop().as_deref() != Some(name.as_str()) {
                    return None;
                }
                closed = stack.is_empty();
            }
            _ => {}
        }
        cursor = chunk_end;
    }
    if cursor != document_size || !root_seen || !closed || !stack.is_empty() {
        return None;
    }
    permissions.sort();
    permissions.dedup();
    Some(permissions)
}

fn normalize_permission(value: &str) -> Option<&'static str> {
    let value = value.trim();
    [
        ("android.permission.READ_SMS", "read_sms"),
        ("android.permission.SEND_SMS", "send_sms"),
        (
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "bind_accessibility_service",
        ),
        (
            "android.permission.BIND_DEVICE_ADMIN",
            crate::masked!([
                56, 51, 52, 62, 5, 62, 63, 44, 51, 57, 63, 5, 59, 62, 55, 51, 52
            ]),
        ),
        (
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "receive_boot_completed",
        ),
        (
            "android.permission.SYSTEM_ALERT_WINDOW",
            "system_alert_window",
        ),
        (
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "request_install_packages",
        ),
    ]
    .into_iter()
    .find_map(|(full, normalized)| value.eq_ignore_ascii_case(full).then_some(normalized))
}

fn axml_length8(bytes: &[u8], at: usize, limit: usize) -> Option<(u32, usize)> {
    let first = *bytes.get(at).filter(|_| at < limit)?;
    if first & 0x80 == 0 {
        Some((u32::from(first), at + 1))
    } else {
        let second = *bytes.get(at + 1).filter(|_| at + 1 < limit)?;
        Some((u32::from(first & 0x7f) << 8 | u32::from(second), at + 2))
    }
}

fn axml_length16(bytes: &[u8], at: usize, limit: usize) -> Option<(u32, usize)> {
    if at.checked_add(2)? > limit {
        return None;
    }
    let first = u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]);
    if first & 0x8000 == 0 {
        Some((u32::from(first), at + 2))
    } else {
        if at + 4 > limit {
            return None;
        }
        let second = u16::from_le_bytes([bytes[at + 2], bytes[at + 3]]);
        Some((u32::from(first & 0x7fff) << 16 | u32::from(second), at + 4))
    }
}
fn u16le(bytes: &[u8], p: usize) -> u16 {
    u16::from_le_bytes([bytes[p], bytes[p + 1]])
}
fn u32le(bytes: &[u8], p: usize) -> u32 {
    u32::from_le_bytes([bytes[p], bytes[p + 1], bytes[p + 2], bytes[p + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(bytes: &mut Vec<u8>, value: u16) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn axml_string_pool(strings: &[&str]) -> Vec<u8> {
        let header_size = 28usize;
        let strings_start = header_size + strings.len() * 4;
        let mut offsets = Vec::new();
        let mut data = Vec::new();
        for value in strings {
            offsets.push(data.len() as u32);
            data.push(value.encode_utf16().count() as u8);
            data.push(value.len() as u8);
            data.extend_from_slice(value.as_bytes());
            data.push(0);
        }
        let mut chunk = Vec::new();
        put_u16(&mut chunk, 1);
        put_u16(&mut chunk, header_size as u16);
        put_u32(&mut chunk, (strings_start + data.len()) as u32);
        put_u32(&mut chunk, strings.len() as u32);
        put_u32(&mut chunk, 0);
        put_u32(&mut chunk, 0x100);
        put_u32(&mut chunk, strings_start as u32);
        put_u32(&mut chunk, 0);
        for offset in offsets {
            put_u32(&mut chunk, offset);
        }
        chunk.extend_from_slice(&data);
        chunk
    }

    fn axml_element(kind: u16, name: u32, attribute: Option<(u32, u32, u32)>) -> Vec<u8> {
        if kind == 0x0103 {
            let mut chunk = Vec::new();
            put_u16(&mut chunk, kind);
            put_u16(&mut chunk, 16);
            put_u32(&mut chunk, 24);
            put_u32(&mut chunk, 1);
            put_u32(&mut chunk, u32::MAX);
            put_u32(&mut chunk, u32::MAX);
            put_u32(&mut chunk, name);
            return chunk;
        }
        let count = usize::from(attribute.is_some());
        let mut chunk = Vec::new();
        put_u16(&mut chunk, kind);
        put_u16(&mut chunk, 16);
        put_u32(&mut chunk, (36 + count * 20) as u32);
        put_u32(&mut chunk, 1);
        put_u32(&mut chunk, u32::MAX);
        put_u32(&mut chunk, u32::MAX);
        put_u32(&mut chunk, name);
        put_u16(&mut chunk, 20);
        put_u16(&mut chunk, 20);
        put_u16(&mut chunk, count as u16);
        put_u16(&mut chunk, 0);
        put_u16(&mut chunk, 0);
        put_u16(&mut chunk, 0);
        if let Some((namespace, key, value)) = attribute {
            put_u32(&mut chunk, namespace);
            put_u32(&mut chunk, key);
            put_u32(&mut chunk, value);
            put_u16(&mut chunk, 8);
            chunk.push(0);
            chunk.push(3);
            put_u32(&mut chunk, value);
        }
        chunk
    }

    fn binary_manifest_with_permission() -> Vec<u8> {
        let permission = crate::masked!([
            59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 8, 31,
            27, 30, 5, 9, 23, 9
        ]);
        let strings = [
            "manifest",
            "uses-permission",
            ANDROID_MANIFEST_NAMESPACE,
            "name",
            permission,
        ];
        let pool = axml_string_pool(&strings);
        let mut document = Vec::new();
        put_u16(&mut document, 3);
        put_u16(&mut document, 8);
        put_u32(&mut document, 0);
        document.extend_from_slice(&pool);
        document.extend_from_slice(&axml_element(0x0102, 0, None));
        document.extend_from_slice(&axml_element(0x0102, 1, Some((2, 3, 4))));
        document.extend_from_slice(&axml_element(0x0103, 1, None));
        document.extend_from_slice(&axml_element(0x0103, 0, None));
        let length = document.len() as u32;
        document[4..8].copy_from_slice(&length.to_le_bytes());
        document
    }

    fn local_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            let mut header = [0u8; 30];
            header[..4].copy_from_slice(b"PK\x03\x04");
            header[4..6].copy_from_slice(&20u16.to_le_bytes());
            header[6..8].copy_from_slice(&0x800u16.to_le_bytes());
            header[14..18]
                .copy_from_slice(&crate::parsers::test_support::crc32(data).to_le_bytes());
            header[18..22].copy_from_slice(&(data.len() as u32).to_le_bytes());
            header[22..26].copy_from_slice(&(data.len() as u32).to_le_bytes());
            header[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&header);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn parses_strings_and_dangerous_api_markers() {
        let methods = intelligence_tests::loading_methods();
        let runtime = crate::parsers::test_support::deep::xor(&[
            22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63, 97,
        ]);
        let exec = crate::parsers::test_support::deep::xor(&[63, 34, 63, 57]);
        let mut references: Vec<_> = methods
            .iter()
            .map(|(o, n)| (o.as_str(), n.as_str()))
            .collect();
        references.push((&runtime, &exec));
        let bytes = crate::parsers::test_support::deep::dex(&references, &[]);
        let result = DexAnalyzer::analyze(&bytes).unwrap();
        assert_eq!(result.format, DexFormat::Dex);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "dex.api.dynamic_loader")
        );
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "dex.api.runtime_exec")
        );
    }

    #[test]
    fn parses_apk_manifest_permissions_and_nested_dex() {
        let methods = intelligence_tests::loading_methods();
        let references: Vec<_> = methods
            .iter()
            .map(|(o, n)| (o.as_str(), n.as_str()))
            .collect();
        let dex = crate::parsers::test_support::deep::dex(&references, &[]);
        let sms = crate::masked!([
            59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 8, 31,
            27, 30, 5, 9, 23, 9
        ]);
        let accessibility = crate::masked!([
            59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 24, 19,
            20, 30, 5, 27, 25, 25, 31, 9, 9, 19, 24, 19, 22, 19, 14, 3, 5, 9, 31, 8, 12, 19, 25,
            31
        ]);
        let manifest = format!(
            "<manifest xmlns:android='http://schemas.android.com/apk/res/android'><uses-permission android:name='{sms}'/><uses-permission-sdk-23 android:name='{accessibility}'/></manifest>"
        );
        let apk = local_zip(&[
            ("AndroidManifest.xml", manifest.as_bytes()),
            ("classes.dex", &dex),
        ]);
        let result = DexAnalyzer::analyze(&apk).unwrap();
        assert_eq!(result.format, DexFormat::Apk);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "dex.permission.sms")
        );
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "dex.permission.accessibility")
        );
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "apk.dex.api.dynamic_loader")
        );
    }

    #[test]
    fn manifest_permission_extraction_ignores_prose_nested_tags_and_lookalikes() {
        let sms = crate::masked!([
            59, 52, 62, 40, 53, 51, 62, 116, 42, 63, 40, 55, 51, 41, 41, 51, 53, 52, 116, 8, 31,
            27, 30, 5, 9, 23, 9
        ]);
        let xml = format!(
            "<manifest xmlns:android='http://schemas.android.com/apk/res/android'><application android:label='{sms}'><uses-permission android:name='{sms}'/></application><uses-permission android:name='{sms}_EXTRA'/><!-- <uses-permission android:name='{sms}'/> --><uses-permission android:name='{sms}'/></manifest>"
        );
        assert_eq!(manifest_permissions(xml.as_bytes()), ["read_sms"]);

        let prose = format!("description: {sms}; manifest notes mention privileges");
        assert!(manifest_permissions(prose.as_bytes()).is_empty());

        let truncated = format!(
            "<manifest xmlns:android='http://schemas.android.com/apk/res/android'><uses-permission android:name='{sms}'/>"
        );
        assert!(manifest_permissions(truncated.as_bytes()).is_empty());
    }

    #[test]
    fn binary_manifest_permissions_are_resolved_from_declared_android_attributes() {
        let mut binary = binary_manifest_with_permission();
        assert_eq!(manifest_permissions(&binary), ["read_sms"]);

        // The attribute name still matches, but its namespace no longer does.
        let chunk = usize::from(u16le(&binary, 2));
        let pool_size = usize::try_from(u32le(&binary, chunk + 4)).unwrap();
        let permission_element = chunk + pool_size + 36;
        binary[permission_element + 36..permission_element + 40]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(manifest_permissions(&binary).is_empty());
    }

    #[test]
    fn binary_manifest_length_readers_never_cross_the_current_chunk_boundary() {
        let adjacent_bytes = [0x34, 0x12, 0x78, 0x56];
        assert_eq!(axml_length16(&adjacent_bytes, 0, 2), Some((0x1234, 2)));
        assert_eq!(axml_length16(&adjacent_bytes, 0, 1), None);
        assert_eq!(axml_length16(&adjacent_bytes, 2, 2), None);
        assert_eq!(axml_length8(&adjacent_bytes, 0, 1), Some((0x34, 1)));
        assert_eq!(axml_length8(&adjacent_bytes, 0, 0), None);
        assert_eq!(axml_length8(&[0x80, 0x07], 0, 1), None);
        assert!(
            axml_length16(&[0, 0x80, 1, 2], 0, 2).is_none(),
            "a continuation word cannot borrow a byte from the next chunk"
        );
    }
}

#[cfg(test)]
mod intelligence_tests;

#[cfg(test)]
mod iteration55_tests;
