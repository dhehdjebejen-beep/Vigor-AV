//! Bounded, read-only parsing and triage of JVM class files and JAR archives.
//!
//! Class metadata is parsed without loading or executing bytecode. JAR members
//! are delegated to the ZIP inspector, which validates CRCs and enforces shared
//! expansion and nesting limits before a class member reaches this parser.

use std::io::{Cursor, Read, Seek};

use crate::engine::{Finding, Severity};

mod intelligence;

use super::{
    AnalysisError, AnalysisErrorKind,
    archive::{ArchiveAnalysis, ArchiveInspector},
    binary::add,
};

const MAX_CLASS_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONSTANT_POOL_BYTES: usize = 8 * 1024 * 1024;
const MAX_RESOLVED_TEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_METHODS: usize = 16_384;
const MAX_ATTRIBUTES: usize = 65_535;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JavaMethod {
    pub name: String,
    pub descriptor: String,
    pub access_flags: u16,
    pub attribute_count: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JavaAnalysis {
    pub minor_version: u16,
    pub major_version: u16,
    pub class_name: String,
    pub super_name: Option<String>,
    pub methods: Vec<JavaMethod>,
    pub field_count: u16,
    pub class_attribute_count: u16,
    pub score: u8,
    pub findings: Vec<Finding>,
}

impl JavaAnalysis {
    pub fn severity(&self) -> Severity {
        Severity::from_score(self.score)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JavaJarAnalysis {
    pub class_count: usize,
    pub complete: bool,
    pub score: u8,
    pub findings: Vec<Finding>,
}

impl JavaJarAnalysis {
    pub fn severity(&self) -> Severity {
        Severity::from_score(self.score)
    }
}

pub struct JavaAnalyzer;

pub(crate) fn looks_like_class(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        && (bytes.len() < 8 || (45..=100).contains(&u16::from_be_bytes([bytes[6], bytes[7]])))
}

impl JavaAnalyzer {
    pub fn analyze(bytes: &[u8]) -> Result<JavaAnalysis, AnalysisError> {
        Self::analyze_reader(&mut Cursor::new(bytes), bytes.len() as u64)
    }

    pub fn analyze_reader(
        reader: &mut (impl Read + Seek),
        length: u64,
    ) -> Result<JavaAnalysis, AnalysisError> {
        Self::analyze_reader_with(reader, length, &|| false)
    }

    pub(crate) fn analyze_reader_with(
        reader: &mut (impl Read + Seek),
        length: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<JavaAnalysis, AnalysisError> {
        if cancelled() {
            return Err(cancelled_error());
        }
        if length < 4 {
            return Err(not_class());
        }
        let mut prefix = [0; 4];
        reader
            .seek(std::io::SeekFrom::Start(0))
            .map_err(|e| io_error(0, e.kind(), e.to_string()))?;
        read_exact_bounded(reader, &mut prefix, 0, cancelled)?;
        if prefix != [0xca, 0xfe, 0xba, 0xbe] {
            return Err(not_class());
        }
        if length >= 8 {
            let mut version = [0; 4];
            reader
                .seek(std::io::SeekFrom::Start(4))
                .map_err(|e| io_error(4, e.kind(), e.to_string()))?;
            read_exact_bounded(reader, &mut version, 4, cancelled)?;
            let major = u16::from_be_bytes([version[2], version[3]]);
            // Universal Mach-O shares the same leading four bytes. A plausible
            // JVM version prevents its image count from being read as a class.
            if !(45..=100).contains(&major) {
                return Err(not_class());
            }
        }
        if length > MAX_CLASS_BYTES as u64 {
            return Err(AnalysisError::limit(
                0,
                "class file exceeds 16 MiB analysis limit",
            ));
        }
        let mut bytes = vec![0; length as usize];
        bytes[..4].copy_from_slice(&prefix);
        reader
            .seek(std::io::SeekFrom::Start(4))
            .map_err(|e| io_error(4, e.kind(), e.to_string()))?;
        read_exact_bounded(reader, &mut bytes[4..], 4, cancelled)?;
        parse_class(&bytes, cancelled)
    }

    /// Inspect a JAR through the bounded ZIP analyzer and return only Java
    /// findings. Nested ZIPs and their class members use the same shared limits.
    pub fn analyze_jar(bytes: &[u8]) -> Result<JavaJarAnalysis, AnalysisError> {
        let archive = ArchiveInspector::analyze(bytes)?;
        Ok(java_jar_summary(archive))
    }
}

pub(crate) fn java_jar_summary(archive: ArchiveAnalysis) -> JavaJarAnalysis {
    let findings: Vec<_> = archive
        .findings
        .into_iter()
        .filter(|finding| finding.engine == "java")
        .collect();
    JavaJarAnalysis {
        class_count: archive.java_classes,
        complete: archive.complete,
        score: archive.java_score,
        findings,
    }
}

fn read_exact_bounded(
    reader: &mut (impl Read + Seek),
    bytes: &mut [u8],
    offset: u64,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), AnalysisError> {
    let mut filled = 0;
    while filled < bytes.len() {
        if cancelled() {
            return Err(cancelled_error());
        }
        let end = bytes.len().min(filled + 16 * 1024);
        match reader.read(&mut bytes[filled..end]) {
            Ok(0) => {
                return Err(io_error(
                    offset + filled as u64,
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected end of class file",
                ));
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(io_error(
                    offset + filled as u64,
                    error.kind(),
                    error.to_string(),
                ));
            }
        }
    }
    if cancelled() {
        Err(cancelled_error())
    } else {
        Ok(())
    }
}

fn cancelled_error() -> AnalysisError {
    AnalysisError::new(0, AnalysisErrorKind::Cancelled, "Java analysis cancelled")
}

fn io_error(offset: u64, kind: std::io::ErrorKind, message: impl Into<String>) -> AnalysisError {
    AnalysisError::new(offset, AnalysisErrorKind::Io(kind), message)
}

fn not_class() -> AnalysisError {
    AnalysisError::new(0, AnalysisErrorKind::NotFormat, "not a JVM class file")
}

#[derive(Clone, Debug)]
enum CpEntry {
    Utf8(String),
    Integer,
    Float,
    Long,
    Double,
    Class(u16),
    String(u16),
    FieldRef(u16, u16),
    MethodRef(u16, u16),
    InterfaceMethodRef(u16, u16),
    NameAndType(u16, u16),
    MethodHandle(u8, u16),
    MethodType(u16),
    Dynamic(u16),
    InvokeDynamic(u16),
    Module(u16),
    Package(u16),
}

#[derive(Clone, Debug)]
struct MethodReference {
    owner: String,
    name: String,
    offset: u64,
    constant_index: u16,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self { bytes, pos }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], AnalysisError> {
        let end = self
            .pos
            .checked_add(count)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| {
                AnalysisError::malformed(self.pos as u64, "truncated class structure")
            })?;
        let result = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(result)
    }

    fn u8(&mut self) -> Result<u8, AnalysisError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, AnalysisError> {
        let value = self.take(2)?;
        Ok(u16::from_be_bytes([value[0], value[1]]))
    }

    fn u32(&mut self) -> Result<u32, AnalysisError> {
        let value = self.take(4)?;
        Ok(u32::from_be_bytes([value[0], value[1], value[2], value[3]]))
    }
}

fn parse_class(bytes: &[u8], cancelled: &dyn Fn() -> bool) -> Result<JavaAnalysis, AnalysisError> {
    let mut reader = Reader::new(bytes, 0);
    if reader.take(4)? != [0xca, 0xfe, 0xba, 0xbe] {
        return Err(not_class());
    }
    let minor_version = reader.u16()?;
    let major_version = reader.u16()?;
    if !(45..=100).contains(&major_version) {
        return Err(AnalysisError::unsupported(
            6,
            "unsupported JVM class version",
        ));
    }
    let cp_count = usize::from(reader.u16()?);
    if cp_count == 0 {
        return Err(AnalysisError::malformed(8, "constant pool count is zero"));
    }
    let mut pool: Vec<Option<CpEntry>> = vec![None; cp_count];
    let mut cp_bytes = 0usize;
    let mut method_refs = Vec::new();
    let mut string_constants = Vec::new();
    let mut index = 1usize;
    while index < cp_count {
        if cancelled() {
            return Err(cancelled_error());
        }
        let entry_offset = reader.pos;
        let tag = reader.u8()?;
        let entry = match tag {
            1 => {
                let length = usize::from(reader.u16()?);
                cp_bytes = cp_bytes.saturating_add(length);
                if cp_bytes > MAX_CONSTANT_POOL_BYTES {
                    return Err(AnalysisError::limit(
                        entry_offset as u64,
                        "constant pool text budget exceeded",
                    ));
                }
                CpEntry::Utf8(decode_modified_utf8(
                    reader.take(length)?,
                    entry_offset as u64,
                )?)
            }
            3 => {
                reader.take(4)?;
                CpEntry::Integer
            }
            4 => {
                reader.take(4)?;
                CpEntry::Float
            }
            5 => {
                reader.take(8)?;
                CpEntry::Long
            }
            6 => {
                reader.take(8)?;
                CpEntry::Double
            }
            7 => CpEntry::Class(reader.u16()?),
            8 => CpEntry::String(reader.u16()?),
            9 => CpEntry::FieldRef(reader.u16()?, reader.u16()?),
            10 => CpEntry::MethodRef(reader.u16()?, reader.u16()?),
            11 => CpEntry::InterfaceMethodRef(reader.u16()?, reader.u16()?),
            12 => CpEntry::NameAndType(reader.u16()?, reader.u16()?),
            15 => CpEntry::MethodHandle(reader.u8()?, reader.u16()?),
            16 => CpEntry::MethodType(reader.u16()?),
            17 => {
                reader.u16()?; // bootstrap method attribute index
                CpEntry::Dynamic(reader.u16()?)
            }
            18 => {
                reader.u16()?; // bootstrap method attribute index
                CpEntry::InvokeDynamic(reader.u16()?)
            }
            19 => CpEntry::Module(reader.u16()?),
            20 => CpEntry::Package(reader.u16()?),
            _ => {
                return Err(AnalysisError::malformed(
                    entry_offset as u64,
                    "unknown constant pool tag",
                ));
            }
        };
        let wide = matches!(entry, CpEntry::Long | CpEntry::Double);
        match &entry {
            CpEntry::String(_) => string_constants.push((index, entry_offset as u64)),
            CpEntry::MethodRef(class_index, name_type_index)
            | CpEntry::InterfaceMethodRef(class_index, name_type_index) => {
                method_refs.push((
                    index as u16,
                    *class_index,
                    *name_type_index,
                    entry_offset as u64,
                ));
            }
            _ => {}
        }
        pool[index] = Some(entry);
        index += 1;
        if wide {
            if index >= cp_count {
                return Err(AnalysisError::malformed(
                    entry_offset as u64,
                    "wide constant occupies missing pool slot",
                ));
            }
            index += 1;
        }
    }
    validate_pool(&pool)?;
    // Pool entries can alias the same long UTF-8 constant thousands of times.
    // Bound the owned output independently of the serialized constant pool.
    let mut resolved_text_bytes = 0usize;
    let mut validated_refs = Vec::with_capacity(method_refs.len());
    for (constant_index, class_index, name_type_index, offset) in method_refs {
        let owner = class_name(&pool, class_index, offset)?;
        let (name_index, _) = name_and_type(&pool, name_type_index, offset)?;
        let name = utf8(&pool, name_index, offset)?;
        charge_resolved_text(&mut resolved_text_bytes, &[owner, name], offset)?;
        validated_refs.push(MethodReference {
            owner: owner.to_owned(),
            name: name.to_owned(),
            offset,
            constant_index,
        });
    }

    let _access_flags = reader.u16()?;
    let this_class = reader.u16()?;
    let super_class = reader.u16()?;
    let parsed_class_name = class_name(&pool, this_class, reader.pos as u64)?.to_owned();
    let super_name = if super_class == 0 {
        None
    } else {
        Some(class_name(&pool, super_class, reader.pos as u64)?.to_owned())
    };
    charge_resolved_text(
        &mut resolved_text_bytes,
        &[
            &parsed_class_name,
            super_name.as_deref().unwrap_or_default(),
        ],
        reader.pos as u64,
    )?;
    let interface_count = usize::from(reader.u16()?);
    if interface_count > 16_384 {
        return Err(AnalysisError::limit(
            reader.pos as u64,
            "interface count limit",
        ));
    }
    for _ in 0..interface_count {
        let at = reader.pos;
        let interface = reader.u16()?;
        class_name(&pool, interface, at as u64)?;
    }

    let field_count = reader.u16()?;
    // Invocations often repeat within a method. Keep unique references in a
    // balanced set instead of linearly scanning this collection per opcode.
    let mut invoked_references = std::collections::BTreeSet::new();
    parse_members(
        &mut reader,
        &pool,
        usize::from(field_count),
        false,
        cancelled,
        &mut invoked_references,
    )?;
    let method_count = usize::from(reader.u16()?);
    if method_count > MAX_METHODS {
        return Err(AnalysisError::limit(
            reader.pos as u64,
            "method count limit",
        ));
    }
    let mut methods = Vec::with_capacity(method_count);
    for _ in 0..method_count {
        if cancelled() {
            return Err(cancelled_error());
        }
        let access_flags = reader.u16()?;
        let name_index = reader.u16()?;
        let descriptor_index = reader.u16()?;
        let name = utf8(&pool, name_index, reader.pos as u64)?;
        let descriptor = utf8(&pool, descriptor_index, reader.pos as u64)?;
        charge_resolved_text(
            &mut resolved_text_bytes,
            &[name, descriptor],
            reader.pos as u64,
        )?;
        let attribute_count = reader.u16()?;
        parse_attributes(
            &mut reader,
            &pool,
            usize::from(attribute_count),
            cancelled,
            &mut invoked_references,
        )?;
        methods.push(JavaMethod {
            name: name.to_owned(),
            descriptor: descriptor.to_owned(),
            access_flags,
            attribute_count,
        });
    }
    let class_attribute_count = reader.u16()?;
    parse_attributes(
        &mut reader,
        &pool,
        usize::from(class_attribute_count),
        cancelled,
        &mut invoked_references,
    )?;
    if reader.pos != bytes.len() {
        return Err(AnalysisError::malformed(
            reader.pos as u64,
            "trailing bytes after class attributes",
        ));
    }

    let mut result = JavaAnalysis {
        minor_version,
        major_version,
        class_name: parsed_class_name,
        super_name,
        methods,
        field_count,
        class_attribute_count,
        score: 0,
        findings: Vec::new(),
    };
    let invoked_references: Vec<_> = invoked_references.into_iter().collect();
    analyze_references(&validated_refs, &pool, &string_constants, &mut result);
    intelligence::analyze(&validated_refs, &mut result);
    intelligence::analyze_invocations(&validated_refs, &invoked_references, &mut result);
    inspect_encrypted_class_loading(&validated_refs, &mut result);
    inspect_hidden_class_loading(&validated_refs, &mut result);
    Ok(result)
}

fn inspect_encrypted_class_loading(references: &[MethodReference], result: &mut JavaAnalysis) {
    let cipher = crate::masked!([
        48, 59, 44, 59, 34, 117, 57, 40, 35, 42, 46, 53, 117, 25, 51, 42, 50, 63, 40
    ]);
    let loader = crate::masked!([
        48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40
    ]);
    let class = crate::masked!([48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41]);
    let mut roles = [None; 3];
    for reference in references {
        match (reference.owner.as_str(), reference.name.as_str()) {
            (owner, "doFinal") if owner == cipher => roles[0] = Some(reference.offset),
            (owner, name)
                if owner == loader
                    && name == crate::masked!([62, 63, 60, 51, 52, 63, 25, 54, 59, 41, 41]) =>
            {
                roles[1] = Some(reference.offset)
            }
            (owner, "getDeclaredMethod") if owner == class => roles[2] = Some(reference.offset),
            _ => {}
        }
    }
    if let [Some(offset), Some(_), Some(_)] = roles {
        detected(
            result,
            "encrypted_class_loading",
            35,
            offset,
            "Cipher finalization, runtime class definition and declared-method lookup references coexist in one class; this is a capability correlation, not proof of decryption or execution",
        );
    }
}

fn inspect_hidden_class_loading(references: &[MethodReference], result: &mut JavaAnalysis) {
    let cipher = crate::masked!([
        48, 59, 44, 59, 34, 117, 57, 40, 35, 42, 46, 53, 117, 25, 51, 42, 50, 63, 40
    ]);
    let lookup = crate::masked!([
        48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 51, 52, 44, 53, 49, 63, 117, 23, 63, 46, 50, 53,
        62, 18, 59, 52, 62, 54, 63, 41, 126, 22, 53, 53, 49, 47, 42
    ]);
    let mut roles = [None; 3];
    for reference in references {
        match (reference.owner.as_str(), reference.name.as_str()) {
            (owner, "doFinal") if owner == cipher => roles[0] = Some(reference.offset),
            (owner, name)
                if owner == lookup
                    && (name
                        == crate::masked!([
                            62, 63, 60, 51, 52, 63, 18, 51, 62, 62, 63, 52, 25, 54, 59, 41, 41
                        ])
                        || name
                            == crate::masked!([
                                62, 63, 60, 51, 52, 63, 18, 51, 62, 62, 63, 52, 25, 54, 59, 41, 41,
                                13, 51, 46, 50, 25, 54, 59, 41, 41, 30, 59, 46, 59
                            ])) =>
            {
                roles[1] = Some(reference.offset)
            }
            (owner, "findStatic" | "findVirtual") if owner == lookup => {
                roles[2] = Some(reference.offset)
            }
            _ => {}
        }
    }
    if let [Some(_), Some(offset), Some(_)] = roles {
        detected(
            result,
            "encrypted_hidden_class",
            35,
            offset,
            "Cipher finalization, hidden-class definition and method-handle lookup references coexist in one class; this is a capability correlation, not proof of decryption, data flow or execution",
        );
    }
}

fn validate_pool(pool: &[Option<CpEntry>]) -> Result<(), AnalysisError> {
    for (index, entry) in pool.iter().enumerate().skip(1) {
        let Some(entry) = entry else { continue };
        let offset = index as u64;
        match *entry {
            CpEntry::Class(name)
            | CpEntry::String(name)
            | CpEntry::Module(name)
            | CpEntry::Package(name) => {
                utf8(pool, name, offset)?;
            }
            CpEntry::FieldRef(class, nat)
            | CpEntry::MethodRef(class, nat)
            | CpEntry::InterfaceMethodRef(class, nat) => {
                class_name(pool, class, offset)?;
                let (name, descriptor) = name_and_type(pool, nat, offset)?;
                utf8(pool, name, offset)?;
                utf8(pool, descriptor, offset)?;
            }
            CpEntry::NameAndType(name, descriptor) => {
                utf8(pool, name, offset)?;
                utf8(pool, descriptor, offset)?;
            }
            CpEntry::MethodType(descriptor) => {
                utf8(pool, descriptor, offset)?;
            }
            CpEntry::MethodHandle(kind, reference) => {
                if !(1..=9).contains(&kind)
                    || entry_at(pool, reference, offset)?.is_none_or(|entry| {
                        !matches!(
                            entry,
                            CpEntry::FieldRef(..)
                                | CpEntry::MethodRef(..)
                                | CpEntry::InterfaceMethodRef(..)
                        )
                    })
                {
                    return Err(AnalysisError::malformed(
                        offset,
                        "invalid method handle reference",
                    ));
                }
            }
            CpEntry::Dynamic(nat) | CpEntry::InvokeDynamic(nat) => {
                let (name, descriptor) = name_and_type(pool, nat, offset)?;
                utf8(pool, name, offset)?;
                utf8(pool, descriptor, offset)?;
            }
            CpEntry::Utf8(_)
            | CpEntry::Integer
            | CpEntry::Float
            | CpEntry::Long
            | CpEntry::Double => {}
        }
    }
    Ok(())
}

fn entry_at(
    pool: &[Option<CpEntry>],
    index: u16,
    offset: u64,
) -> Result<Option<&CpEntry>, AnalysisError> {
    if index == 0 {
        return Err(AnalysisError::malformed(offset, "constant pool index zero"));
    }
    pool.get(usize::from(index))
        .map(Option::as_ref)
        .ok_or_else(|| AnalysisError::malformed(offset, "constant pool index out of range"))
}

fn utf8(pool: &[Option<CpEntry>], index: u16, offset: u64) -> Result<&str, AnalysisError> {
    match entry_at(pool, index, offset)? {
        Some(CpEntry::Utf8(text)) => Ok(text),
        _ => Err(AnalysisError::malformed(
            offset,
            "constant pool entry is not UTF-8",
        )),
    }
}

fn charge_resolved_text(
    used: &mut usize,
    values: &[&str],
    offset: u64,
) -> Result<(), AnalysisError> {
    for value in values {
        *used = used
            .checked_add(value.len())
            .filter(|total| *total <= MAX_RESOLVED_TEXT_BYTES)
            .ok_or_else(|| AnalysisError::limit(offset, "JVM resolved text budget exceeded"))?;
    }
    Ok(())
}

fn class_name(pool: &[Option<CpEntry>], index: u16, offset: u64) -> Result<&str, AnalysisError> {
    match entry_at(pool, index, offset)? {
        Some(CpEntry::Class(name)) => utf8(pool, *name, offset),
        _ => Err(AnalysisError::malformed(
            offset,
            "class reference has wrong constant type",
        )),
    }
}

fn name_and_type(
    pool: &[Option<CpEntry>],
    index: u16,
    offset: u64,
) -> Result<(u16, u16), AnalysisError> {
    match entry_at(pool, index, offset)? {
        Some(CpEntry::NameAndType(name, descriptor)) => Ok((*name, *descriptor)),
        _ => Err(AnalysisError::malformed(
            offset,
            "name-and-type reference has wrong constant type",
        )),
    }
}

fn parse_members(
    reader: &mut Reader<'_>,
    pool: &[Option<CpEntry>],
    count: usize,
    methods: bool,
    cancelled: &dyn Fn() -> bool,
    invoked_references: &mut std::collections::BTreeSet<u16>,
) -> Result<(), AnalysisError> {
    if count > MAX_METHODS {
        return Err(AnalysisError::limit(
            reader.pos as u64,
            "member count limit",
        ));
    }
    for _ in 0..count {
        if cancelled() {
            return Err(cancelled_error());
        }
        reader.take(2)?; // access flags
        let name_index = reader.u16()?;
        let descriptor_index = reader.u16()?;
        utf8(pool, name_index, reader.pos as u64)?;
        utf8(pool, descriptor_index, reader.pos as u64)?;
        let attributes = usize::from(reader.u16()?);
        if methods {
            parse_attributes(reader, pool, attributes, cancelled, invoked_references)?;
        } else {
            skip_attributes(reader, pool, attributes)?;
        }
    }
    Ok(())
}

fn parse_attributes(
    reader: &mut Reader<'_>,
    pool: &[Option<CpEntry>],
    count: usize,
    cancelled: &dyn Fn() -> bool,
    invoked_references: &mut std::collections::BTreeSet<u16>,
) -> Result<(), AnalysisError> {
    if count > MAX_ATTRIBUTES {
        return Err(AnalysisError::limit(
            reader.pos as u64,
            "attribute count limit",
        ));
    }
    for _ in 0..count {
        if cancelled() {
            return Err(cancelled_error());
        }
        let name_index = reader.u16()?;
        let length = usize::try_from(reader.u32()?)
            .map_err(|_| AnalysisError::limit(reader.pos as u64, "attribute length overflow"))?;
        let name = utf8(pool, name_index, reader.pos as u64)?;
        let data = reader.take(length)?;
        if name == "Code" {
            validate_code_attribute(data, pool, cancelled, invoked_references)?;
        }
    }
    Ok(())
}

fn skip_attributes(
    reader: &mut Reader<'_>,
    pool: &[Option<CpEntry>],
    count: usize,
) -> Result<(), AnalysisError> {
    if count > MAX_ATTRIBUTES {
        return Err(AnalysisError::limit(
            reader.pos as u64,
            "attribute count limit",
        ));
    }
    for _ in 0..count {
        let name_index = reader.u16()?;
        let length = usize::try_from(reader.u32()?)
            .map_err(|_| AnalysisError::limit(reader.pos as u64, "attribute length overflow"))?;
        utf8(pool, name_index, reader.pos as u64)?;
        reader.take(length)?;
    }
    Ok(())
}

fn validate_code_attribute(
    bytes: &[u8],
    pool: &[Option<CpEntry>],
    cancelled: &dyn Fn() -> bool,
    invoked_references: &mut std::collections::BTreeSet<u16>,
) -> Result<(), AnalysisError> {
    let mut code = Reader::new(bytes, 0);
    code.take(4)?; // max stack and max locals
    let code_length = usize::try_from(code.u32()?)
        .map_err(|_| AnalysisError::limit(0, "bytecode length overflow"))?;
    if code_length == 0 || code_length > 65_535 {
        return Err(AnalysisError::malformed(0, "invalid bytecode length"));
    }
    let bytecode = code.take(code_length)?;
    validate_bytecode_with_pool(bytecode, pool, cancelled, invoked_references)?;
    let exception_count = usize::from(code.u16()?);
    if exception_count > 65_535 {
        return Err(AnalysisError::limit(
            code.pos as u64,
            "exception table limit",
        ));
    }
    for _ in 0..exception_count {
        let start_pc = code.u16()?;
        let end_pc = code.u16()?;
        let handler_pc = code.u16()?;
        let catch_type = code.u16()?;
        if start_pc >= end_pc
            || usize::from(end_pc) > code_length
            || usize::from(handler_pc) >= code_length
        {
            return Err(AnalysisError::malformed(
                code.pos as u64,
                "invalid bytecode exception range",
            ));
        }
        if catch_type != 0 {
            class_name(pool, catch_type, code.pos as u64)?;
        }
    }
    let nested_count = usize::from(code.u16()?);
    skip_attributes(&mut code, pool, nested_count)?;
    if code.pos != bytes.len() {
        return Err(AnalysisError::malformed(
            code.pos as u64,
            "trailing bytes in Code attribute",
        ));
    }
    Ok(())
}

#[cfg(test)]
fn validate_bytecode(bytes: &[u8], cancelled: &dyn Fn() -> bool) -> Result<(), AnalysisError> {
    validate_bytecode_inner(
        bytes,
        None,
        cancelled,
        &mut std::collections::BTreeSet::new(),
    )
}

fn validate_bytecode_with_pool(
    bytes: &[u8],
    pool: &[Option<CpEntry>],
    cancelled: &dyn Fn() -> bool,
    invoked_references: &mut std::collections::BTreeSet<u16>,
) -> Result<(), AnalysisError> {
    validate_bytecode_inner(bytes, Some(pool), cancelled, invoked_references)
}

fn validate_bytecode_inner(
    bytes: &[u8],
    pool: Option<&[Option<CpEntry>]>,
    cancelled: &dyn Fn() -> bool,
    invoked_references: &mut std::collections::BTreeSet<u16>,
) -> Result<(), AnalysisError> {
    let mut pc = 0usize;
    let mut boundaries = vec![false; bytes.len()];
    let mut branch_targets = Vec::new();
    while pc < bytes.len() {
        if cancelled() {
            return Err(cancelled_error());
        }
        boundaries[pc] = true;
        let opcode = bytes[pc];
        let length = match opcode {
            0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => 2,
            0x11
            | 0x13
            | 0x14
            | 0x84
            | 0x99..=0xa8
            | 0xb2..=0xb8
            | 0xbb
            | 0xbd
            | 0xc0
            | 0xc1
            | 0xc6
            | 0xc7 => 3,
            0xb9 | 0xba | 0xc8 | 0xc9 => 5,
            0xc5 => 4,
            0xaa => {
                let aligned = (pc + 4) & !3;
                if aligned > bytes.len() || bytes.len() - aligned < 12 {
                    return Err(AnalysisError::malformed(pc as u64, "truncated tableswitch"));
                }
                if bytes[pc + 1..aligned].iter().any(|byte| *byte != 0) {
                    return Err(AnalysisError::malformed(
                        pc as u64,
                        "nonzero tableswitch padding",
                    ));
                }
                let default = i32::from_be_bytes(bytes[aligned..aligned + 4].try_into().unwrap());
                let low = i32::from_be_bytes(bytes[aligned + 4..aligned + 8].try_into().unwrap());
                let high = i32::from_be_bytes(bytes[aligned + 8..aligned + 12].try_into().unwrap());
                if high < low {
                    return Err(AnalysisError::malformed(
                        pc as u64,
                        "invalid tableswitch range",
                    ));
                }
                let entries = usize::try_from(i64::from(high) - i64::from(low) + 1)
                    .map_err(|_| AnalysisError::limit(pc as u64, "tableswitch size overflow"))?;
                let end = aligned
                    .checked_add(12)
                    .and_then(|start| start.checked_add(entries.checked_mul(4)?))
                    .filter(|&end| end <= bytes.len())
                    .ok_or_else(|| {
                        AnalysisError::malformed(pc as u64, "truncated tableswitch entries")
                    })?;
                branch_targets.push((pc, i64::from(default)));
                for entry in (aligned + 12..end).step_by(4) {
                    let displacement =
                        i32::from_be_bytes(bytes[entry..entry + 4].try_into().unwrap());
                    branch_targets.push((pc, i64::from(displacement)));
                }
                end - pc
            }
            0xab => {
                let aligned = (pc + 4) & !3;
                if aligned > bytes.len() || bytes.len() - aligned < 8 {
                    return Err(AnalysisError::malformed(
                        pc as u64,
                        "truncated lookupswitch",
                    ));
                }
                if bytes[pc + 1..aligned].iter().any(|byte| *byte != 0) {
                    return Err(AnalysisError::malformed(
                        pc as u64,
                        "nonzero lookupswitch padding",
                    ));
                }
                let default = i32::from_be_bytes(bytes[aligned..aligned + 4].try_into().unwrap());
                let pairs = i32::from_be_bytes(bytes[aligned + 4..aligned + 8].try_into().unwrap());
                if pairs < 0 {
                    return Err(AnalysisError::malformed(
                        pc as u64,
                        "negative lookupswitch pair count",
                    ));
                }
                let end = aligned
                    .checked_add(8)
                    .and_then(|start| {
                        start.checked_add(usize::try_from(pairs).ok()?.checked_mul(8)?)
                    })
                    .filter(|&end| end <= bytes.len())
                    .ok_or_else(|| {
                        AnalysisError::malformed(pc as u64, "truncated lookupswitch pairs")
                    })?;
                branch_targets.push((pc, i64::from(default)));
                let mut previous_key = None;
                for pair in (aligned + 8..end).step_by(8) {
                    let key = i32::from_be_bytes(bytes[pair..pair + 4].try_into().unwrap());
                    if previous_key.is_some_and(|previous| key <= previous) {
                        return Err(AnalysisError::malformed(
                            pc as u64,
                            "lookupswitch keys are not strictly increasing",
                        ));
                    }
                    previous_key = Some(key);
                    let displacement =
                        i32::from_be_bytes(bytes[pair + 4..pair + 8].try_into().unwrap());
                    branch_targets.push((pc, i64::from(displacement)));
                }
                end - pc
            }
            0xc4 => {
                let wide_opcode = *bytes.get(pc + 1).ok_or_else(|| {
                    AnalysisError::malformed(pc as u64, "truncated wide instruction")
                })?;
                if wide_opcode == 0x84 {
                    6
                } else if matches!(wide_opcode, 0x15..=0x19 | 0x36..=0x3a | 0xa9) {
                    4
                } else {
                    return Err(AnalysisError::malformed(
                        pc as u64,
                        "invalid wide instruction",
                    ));
                }
            }
            0x00..=0x0f
            | 0x1a..=0x35
            | 0x3b..=0x83
            | 0x85..=0x98
            | 0xac..=0xb1
            | 0xbe
            | 0xbf
            | 0xc2
            | 0xc3 => 1,
            _ => {
                return Err(AnalysisError::malformed(
                    pc as u64,
                    "invalid or reserved bytecode opcode",
                ));
            }
        };
        if bytes.len() - pc < length {
            return Err(AnalysisError::malformed(
                pc as u64,
                "truncated bytecode instruction",
            ));
        }
        if pool.is_some()
            && matches!(
                opcode,
                0xb2..=0xb9 | 0xba | 0xbb | 0xbd | 0xc0 | 0xc1 | 0xc5
            )
        {
            let index = u16::from_be_bytes([bytes[pc + 1], bytes[pc + 2]]);
            let entry = pool
                .unwrap_or_default()
                .get(usize::from(index))
                .and_then(Option::as_ref)
                .ok_or_else(|| {
                    AnalysisError::malformed(pc as u64, "bytecode constant-pool index is invalid")
                })?;
            let correct_kind = match opcode {
                0xb2..=0xb5 => matches!(entry, CpEntry::FieldRef(_, _)),
                0xb6 => matches!(entry, CpEntry::MethodRef(_, _)),
                0xb7 | 0xb8 => matches!(
                    entry,
                    CpEntry::MethodRef(_, _) | CpEntry::InterfaceMethodRef(_, _)
                ),
                0xb9 => matches!(entry, CpEntry::InterfaceMethodRef(_, _)),
                0xba => matches!(entry, CpEntry::InvokeDynamic(_)),
                _ => matches!(entry, CpEntry::Class(_)),
            };
            if !correct_kind {
                return Err(AnalysisError::malformed(
                    pc as u64,
                    "bytecode constant-pool entry has the wrong type",
                ));
            }
            if matches!(opcode, 0xb6..=0xb9) {
                invoked_references.insert(index);
            }
        }
        if matches!(opcode, 0x99..=0xa8 | 0xc6 | 0xc7) {
            let displacement = i16::from_be_bytes([bytes[pc + 1], bytes[pc + 2]]);
            branch_targets.push((pc, i64::from(displacement)));
        } else if matches!(opcode, 0xc8 | 0xc9) {
            let displacement = i32::from_be_bytes(bytes[pc + 1..pc + 5].try_into().unwrap());
            branch_targets.push((pc, i64::from(displacement)));
        }
        if opcode == 0xb9 && (bytes[pc + 3] == 0 || bytes[pc + 4] != 0) {
            return Err(AnalysisError::malformed(
                pc as u64,
                "invalid interface invocation operands",
            ));
        }
        if opcode == 0xba && bytes[pc + 3..pc + 5] != [0, 0] {
            return Err(AnalysisError::malformed(
                pc as u64,
                "invalid dynamic invocation operands",
            ));
        }
        pc += length;
    }
    for (source, displacement) in branch_targets {
        let target = source as i64 + displacement;
        if target < 0 || target >= bytes.len() as i64 || !boundaries[target as usize] {
            return Err(AnalysisError::malformed(
                source as u64,
                "branch target is outside the code or enters an operand",
            ));
        }
    }
    Ok(())
}

fn analyze_references(
    references: &[MethodReference],
    pool: &[Option<CpEntry>],
    strings: &[(usize, u64)],
    result: &mut JavaAnalysis,
) {
    let mut triggered = [false; 8];
    for reference in references {
        let owner = reference.owner.as_str();
        let name = reference.name.as_str();
        if owner
            == xor(&[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63,
            ])
            && name == xor(&[63, 34, 63, 57])
            && !triggered[0]
        {
            detected(
                result,
                "runtime_exec",
                25,
                reference.offset,
                "References a process-execution API",
            );
            triggered[0] = true;
        }
        if owner
            == xor(&[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 10, 40, 53, 57, 63, 41, 41, 24, 47, 51,
                54, 62, 63, 40,
            ])
            && (name == xor(&[102, 51, 52, 51, 46, 100]) || name == xor(&[41, 46, 59, 40, 46]))
            && !triggered[1]
        {
            detected(
                result,
                "process_builder",
                20,
                reference.offset,
                "References a process-builder launch API",
            );
            triggered[1] = true;
        }
        if owner
            == xor(&[
                48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22, 25, 54, 59, 41, 41, 22, 53, 59,
                62, 63, 40,
            ])
            && name == xor(&[102, 51, 52, 51, 46, 100])
            && !triggered[2]
        {
            detected(
                result,
                "dynamic_class_loader",
                20,
                reference.offset,
                "References a URL-based class loader",
            );
            triggered[2] = true;
        }
        if owner
            == xor(&[
                48, 59, 44, 59, 34, 117, 41, 57, 40, 51, 42, 46, 117, 9, 57, 40, 51, 42, 46, 31,
                52, 61, 51, 52, 63, 23, 59, 52, 59, 61, 63, 40,
            ])
            && (name == xor(&[102, 51, 52, 51, 46, 100])
                || name == xor(&[61, 63, 46, 31, 52, 61, 51, 52, 63, 24, 35, 20, 59, 55, 63]))
            && !triggered[3]
        {
            detected(
                result,
                "script_engine",
                15,
                reference.offset,
                "References dynamic script-engine access",
            );
            triggered[3] = true;
        }
        if owner == xor(&[48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41])
            && name == xor(&[60, 53, 40, 20, 59, 55, 63])
            && !triggered[4]
        {
            detected(
                result,
                "reflection_class_lookup",
                10,
                reference.offset,
                "References reflective class lookup",
            );
            triggered[4] = true;
        }
        if owner
            == xor(&[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23, 63,
                46, 50, 53, 62,
            ])
            && name == xor(&[51, 52, 44, 53, 49, 63])
            && !triggered[5]
        {
            detected(
                result,
                "reflection_invoke",
                15,
                reference.offset,
                "References reflective method invocation",
            );
            triggered[5] = true;
        }
        if owner
            == xor(&[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63,
                40,
            ])
            && name == xor(&[62, 63, 60, 51, 52, 63, 25, 54, 59, 41, 41])
            && !triggered[6]
        {
            detected(
                result,
                "reflection_define_class",
                20,
                reference.offset,
                "References runtime class definition",
            );
            triggered[6] = true;
        }
        if owner
            == xor(&[
                48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9,
                46, 40, 63, 59, 55,
            ])
            && name == xor(&[40, 63, 59, 62, 21, 56, 48, 63, 57, 46])
            && !triggered[7]
        {
            detected(
                result,
                "object_deserialization",
                25,
                reference.offset,
                "References object deserialization",
            );
            triggered[7] = true;
        }
    }
    for (index, offset) in strings {
        let Some(CpEntry::String(utf_index)) = pool.get(*index).and_then(Option::as_ref) else {
            continue;
        };
        let Ok(value) = utf8(pool, *utf_index, *offset) else {
            continue;
        };
        if contains_xor(value, &[54, 62, 59, 42, 96, 117, 117])
            || contains_xor(value, &[40, 55, 51, 96, 117, 117])
            || contains_xor(value, &[51, 51, 53, 42, 96, 117, 117])
        {
            detected(
                result,
                "remote_naming_endpoint",
                25,
                *offset,
                "Contains a remote naming-service endpoint",
            );
            break;
        }
    }
    // Both naming lookups and a remote endpoint form a stronger combined signal.
    let has_lookup = references.iter().any(|reference| {
        let lookup = xor(&[54, 53, 53, 49, 47, 42]);
        reference.name == lookup
            && (reference.owner
                == xor(&[
                    48, 59, 44, 59, 34, 117, 52, 59, 55, 51, 52, 61, 117, 19, 52, 51, 46, 51, 59,
                    54, 25, 53, 52, 46, 63, 34, 46,
                ])
                || reference.owner
                    == xor(&[
                        48, 59, 44, 59, 34, 117, 52, 59, 55, 51, 52, 61, 117, 25, 53, 52, 46, 63,
                        34, 46,
                    ]))
    });
    if has_lookup {
        let has_endpoint = result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "java.remote_naming_endpoint");
        detected(
            result,
            "naming_lookup",
            if has_endpoint { 25 } else { 15 },
            references
                .iter()
                .find(|reference| reference.name == xor(&[54, 53, 53, 49, 47, 42]))
                .map_or(0, |reference| reference.offset),
            "References a naming-service lookup API",
        );
    }
}

fn detected(result: &mut JavaAnalysis, id: &str, weight: u8, offset: u64, explanation: &str) {
    if result
        .findings
        .iter()
        .any(|finding| finding.rule_id == format!("java.{id}"))
    {
        return;
    }
    add(
        &mut result.findings,
        &mut result.score,
        "java",
        id,
        weight,
        offset,
        explanation,
    );
}

fn xor(encoded: &[u8]) -> String {
    crate::masked::decode(encoded)
        .into_iter()
        .map(char::from)
        .collect()
}

fn contains_xor(haystack: &str, encoded: &[u8]) -> bool {
    haystack.as_bytes().windows(encoded.len()).any(|window| {
        window
            .iter()
            .zip(encoded)
            .all(|(actual, expected)| actual.eq_ignore_ascii_case(&(expected ^ 0x5a)))
    })
}

pub(super) fn decode_modified_utf8(bytes: &[u8], offset: u64) -> Result<String, AnalysisError> {
    let mut units = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let first = bytes[index];
        if (1..=0x7f).contains(&first) {
            units.push(u16::from(first));
            index += 1;
        } else if first & 0xe0 == 0xc0 {
            let second = *bytes
                .get(index + 1)
                .ok_or_else(|| AnalysisError::malformed(offset, "truncated modified UTF-8"))?;
            if second & 0xc0 != 0x80 {
                return Err(AnalysisError::malformed(
                    offset,
                    "invalid modified UTF-8 continuation",
                ));
            }
            let value = (u16::from(first & 0x1f) << 6) | u16::from(second & 0x3f);
            if value != 0 && value < 0x80 {
                return Err(AnalysisError::malformed(
                    offset,
                    "overlong modified UTF-8 sequence",
                ));
            }
            units.push(value);
            index += 2;
        } else if first & 0xf0 == 0xe0 {
            let second = *bytes
                .get(index + 1)
                .ok_or_else(|| AnalysisError::malformed(offset, "truncated modified UTF-8"))?;
            let third = *bytes
                .get(index + 2)
                .ok_or_else(|| AnalysisError::malformed(offset, "truncated modified UTF-8"))?;
            if second & 0xc0 != 0x80 || third & 0xc0 != 0x80 {
                return Err(AnalysisError::malformed(
                    offset,
                    "invalid modified UTF-8 continuation",
                ));
            }
            let value = (u16::from(first & 0x0f) << 12)
                | (u16::from(second & 0x3f) << 6)
                | u16::from(third & 0x3f);
            if value < 0x800 {
                return Err(AnalysisError::malformed(
                    offset,
                    "overlong modified UTF-8 sequence",
                ));
            }
            units.push(value);
            index += 3;
        } else {
            return Err(AnalysisError::malformed(
                offset,
                "invalid modified UTF-8 leading byte",
            ));
        }
    }
    Ok(String::from_utf16_lossy(&units))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod iteration55_tests;

#[cfg(test)]
mod iteration57_tests;
