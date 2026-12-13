//! Bounded metadata context for candidate extraction, never a trust decision.
use std::ops::Range;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

struct PeImage<'a> {
    bytes: &'a [u8],
    header: &'a [u8],
    directory: usize,
    sections: &'a [u8],
}

impl<'a> PeImage<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let pe = usize::try_from(u32_at(bytes, 60)?).ok()?;
        if !bytes.starts_with(b"MZ") || bytes.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        let optional = pe.checked_add(24)?;
        let optional_size = usize::from(u16_at(bytes, pe + 20)?);
        let header = bytes.get(optional..optional.checked_add(optional_size)?)?;
        let directory = match u16_at(header, 0)? {
            0x10b => 96,
            0x20b => 112,
            _ => return None,
        };
        if u32_at(header, directory - 4)? as usize > header.len().checked_sub(directory)? / 8 {
            return None;
        }
        let count = usize::from(u16_at(bytes, pe + 6)?);
        if !(1..=96).contains(&count) {
            return None;
        }
        let table = optional.checked_add(optional_size)?;
        let sections = bytes.get(table..table.checked_add(count * 40)?)?;
        Some(Self {
            bytes,
            header,
            directory,
            sections,
        })
    }

    fn directory(&self, index: usize) -> Option<Range<usize>> {
        if u32_at(self.header, self.directory - 4)? as usize <= index {
            return None;
        }
        let at = self.directory + index * 8;
        self.map(u32_at(self.header, at)?, u32_at(self.header, at + 4)?)
    }

    fn map(&self, rva: u32, size: u32) -> Option<Range<usize>> {
        if size == 0 {
            return None;
        }
        let mut found = None;
        for section in self.sections.chunks_exact(40) {
            let address = u32_at(section, 12)?;
            let Some(delta) = rva.checked_sub(address) else {
                continue;
            };
            if delta.checked_add(size)? > u32_at(section, 16)? {
                continue;
            }
            let start = usize::try_from(u32_at(section, 20)?.checked_add(delta)?).ok()?;
            let end = start.checked_add(usize::try_from(size).ok()?)?;
            self.bytes.get(start..end)?;
            if found.is_some() {
                return None;
            }
            found = Some(start..end);
        }
        found
    }
}

/// Structural explanations for PE strings, never publisher or path allowlists.
#[derive(Default)]
pub(crate) struct StringContext {
    pub identifiers: Option<Range<usize>>,
    /// Only validated RT_VERSION FileVersion/ProductVersion IPv4-shaped values.
    pub versions: Vec<Range<usize>>,
}

impl StringContext {
    pub fn new(bytes: &[u8]) -> Self {
        let Some(image) = PeImage::parse(bytes) else {
            return Self::default();
        };
        Self {
            identifiers: clr_identifiers(&image),
            versions: version_values(&image).unwrap_or_default(),
        }
    }
}

/// CLR #Strings holds identifiers, not user string literals (#US). Explicit
/// URLs/IPs remain candidates; malformed or ambiguous maps provide no context.
fn clr_identifiers(image: &PeImage<'_>) -> Option<Range<usize>> {
    let bytes = image.bytes;
    let clr = image.directory(14)?;
    if clr.len() < 72 {
        return None;
    }
    if u32_at(bytes, clr.start)? < 72 {
        return None;
    }
    let metadata = image.map(
        u32_at(bytes, clr.start + 8)?,
        u32_at(bytes, clr.start + 12)?,
    )?;
    let metadata_start = metadata.start;
    let root = bytes.get(metadata)?;
    if !root.starts_with(b"BSJB") {
        return None;
    }
    let version = usize::try_from(u32_at(root, 12)?).ok()?;
    if version == 0 || version > 4096 || !root.get(16..16 + version)?.contains(&0) {
        return None;
    }
    let flags = (16 + version).checked_add(3)? & !3;
    let count = usize::from(u16_at(root, flags + 2)?);
    if !(1..=64).contains(&count) {
        return None;
    }
    let mut cursor = flags + 4;
    let mut streams: [Range<usize>; 64] = std::array::from_fn(|_| 0..0);
    let mut identifiers = None;
    for stream in &mut streams[..count] {
        let offset = usize::try_from(u32_at(root, cursor)?).ok()?;
        let size = usize::try_from(u32_at(root, cursor + 4)?).ok()?;
        let start = cursor + 8;
        let length = root
            .get(start..)?
            .iter()
            .take(32)
            .position(|&byte| byte == 0)?;
        if length == 0 {
            return None;
        }
        let name = &root[start..start + length];
        *stream = offset..offset.checked_add(size)?;
        root.get(stream.clone())?;
        if name == b"#Strings" {
            if identifiers.is_some() || size == 0 || root[offset] != 0 {
                return None;
            }
            identifiers = Some(stream.clone());
        }
        cursor = (start + length + 1).checked_add(3)? & !3;
    }
    for (index, stream) in streams[..count].iter().enumerate() {
        if stream.start < cursor
            || streams[..index].iter().any(|old| {
                old.start < stream.end
                    && stream.start < old.end
                    && !old.is_empty()
                    && !stream.is_empty()
            })
        {
            return None;
        }
    }
    let heap = identifiers?;
    Some(metadata_start + heap.start..metadata_start + heap.end)
}

/// Follow only RT_VERSION -> name -> language -> data, with a shared entry
/// budget. Offsets are resource-relative; image RVAs must map uniquely to disk.
/// A malformed version tree yields no exclusions, including earlier siblings.
fn version_values(image: &PeImage<'_>) -> Option<Vec<Range<usize>>> {
    let resource = image.directory(2)?;
    let tree = image.bytes.get(resource)?;
    let mut budget = 256usize;
    let mut values = Vec::new();
    for entry in resource_entries(tree, 0, &mut budget)? {
        if u32_at(entry, 0)? != 16 {
            continue;
        }
        let names = u32_at(entry, 4)?;
        if names & 0x8000_0000 == 0 {
            return None;
        }
        for name in resource_entries(tree, (names & 0x7fff_ffff) as usize, &mut budget)? {
            let languages = u32_at(name, 4)?;
            if languages & 0x8000_0000 == 0 {
                return None;
            }
            for language in resource_entries(tree, (languages & 0x7fff_ffff) as usize, &mut budget)?
            {
                let at = u32_at(language, 4)? as usize;
                if at & 0x8000_0000 != 0
                    || !at.is_multiple_of(4)
                    || u32_at(tree, at.checked_add(12)?)? != 0
                {
                    return None;
                }
                let data = image.map(u32_at(tree, at)?, u32_at(tree, at.checked_add(4)?)?)?;
                if data.len() > 64 * 1024 {
                    return None;
                }
                parse_version(image.bytes.get(data.clone())?, data.start, &mut values)?;
            }
        }
    }
    Some(values)
}

fn resource_entries<'a>(
    tree: &'a [u8],
    at: usize,
    budget: &mut usize,
) -> Option<std::slice::ChunksExact<'a, u8>> {
    if !at.is_multiple_of(4) {
        return None;
    }
    let count = usize::from(u16_at(tree, at.checked_add(12)?)?)
        + usize::from(u16_at(tree, at.checked_add(14)?)?);
    *budget = budget.checked_sub(count)?;
    let start = at.checked_add(16)?;
    Some(
        tree.get(start..start.checked_add(count * 8)?)?
            .chunks_exact(8),
    )
}

struct VersionBlock<'a> {
    key: &'a [u8],
    value: &'a [u8],
    children: &'a [u8],
    kind: u16,
}

impl<'a> VersionBlock<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let length = usize::from(u16_at(bytes, 0)?);
        let bytes = bytes.get(..length)?;
        let kind = u16_at(bytes, 4)?;
        if kind > 1 {
            return None;
        }
        let key_end = bytes
            .get(6..)?
            .chunks_exact(2)
            .position(|pair| pair == [0, 0])?
            * 2
            + 6;
        let start = (key_end + 2 + 3) & !3;
        let length = usize::from(u16_at(bytes, 2)?) * if kind == 1 { 2 } else { 1 };
        let end = start.checked_add(length)?;
        Some(Self {
            key: &bytes[6..key_end],
            value: bytes.get(start..end)?,
            // The final child's alignment padding may lie outside wLength.
            children: bytes.get(((end + 3) & !3).min(bytes.len())..)?,
            kind,
        })
    }
}

fn wide_eq(bytes: &[u8], text: &[u8]) -> bool {
    bytes.len() == text.len() * 2
        && bytes
            .chunks_exact(2)
            .zip(text)
            .all(|(pair, &byte)| pair == [byte, 0])
}

fn version_children(
    mut bytes: &[u8],
    mut visit: impl FnMut(VersionBlock<'_>) -> Option<()>,
) -> Option<()> {
    while !bytes.is_empty() {
        let length = usize::from(u16_at(bytes, 0)?);
        if length == 0 {
            return None;
        }
        visit(VersionBlock::parse(bytes)?)?;
        bytes = bytes.get(((length + 3) & !3).min(bytes.len())..)?;
    }
    Some(())
}

fn parse_version(bytes: &[u8], base: usize, values: &mut Vec<Range<usize>>) -> Option<()> {
    let root = VersionBlock::parse(bytes)?;
    if root.kind != 0
        || !wide_eq(root.key, b"VS_VERSION_INFO")
        || root.value.len() != 52
        || u32_at(root.value, 0)? != 0xfeef_04bd
    {
        return None;
    }
    version_children(root.children, |info| {
        if !wide_eq(info.key, b"StringFileInfo") {
            return Some(());
        }
        if info.kind != 1 || !info.value.is_empty() {
            return None;
        }
        version_children(info.children, |table| {
            if table.kind != 1
                || !table.value.is_empty()
                || table.key.len() != 16
                || !table
                    .key
                    .chunks_exact(2)
                    .all(|pair| pair[0].is_ascii_hexdigit() && pair[1] == 0)
            {
                return None;
            }
            version_children(table.children, |string| {
                if !wide_eq(string.key, b"FileVersion") && !wide_eq(string.key, b"ProductVersion") {
                    return Some(());
                }
                if string.kind != 1 || !string.children.is_empty() {
                    return None;
                }
                // No general version/IP allowlist: the entire terminated value
                // must be exactly one dotted decimal quad (optionally padded).
                let mut ascii = [0; 64];
                if string.value.len() < 2
                    || string.value.len() / 2 > ascii.len()
                    || !string.value.ends_with(&[0, 0])
                {
                    return Some(());
                }
                let mut length = 0;
                for pair in string.value[..string.value.len() - 2].chunks_exact(2) {
                    if pair[1] != 0 || !pair[0].is_ascii() {
                        return Some(());
                    }
                    ascii[length] = pair[0];
                    length += 1;
                }
                let text = std::str::from_utf8(&ascii[..length]).ok()?.trim();
                if text.parse::<std::net::Ipv4Addr>().is_ok() {
                    if values.len() >= 128 {
                        return None;
                    }
                    let start = base + (string.value.as_ptr() as usize - bytes.as_ptr() as usize);
                    values.push(start..start + string.value.len());
                }
                Some(())
            })
        })
    })
}
