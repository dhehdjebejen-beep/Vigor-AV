use super::*;

pub(super) fn reproducible_build<R: Read + Seek>(
    source: &mut Source<'_, R>,
    image: &Image<'_>,
    optional: &OptionalHeader,
) -> Result<bool, PeError> {
    let Some(directory) = optional.directory(6) else {
        return Ok(false);
    };
    if !directory.size.is_multiple_of(28) {
        return Err(PeError::malformed(
            u64::from(directory.address),
            "truncated debug directory",
        ));
    }
    if directory.size / 28 > MAX_MODULES as u32 {
        return Err(PeError::limit(
            u64::from(directory.address),
            "debug entry count exceeded",
        ));
    }
    let offset = image.map(directory.address, u64::from(directory.size))?;
    let mut found = false;
    for index in 0..directory.size / 28 {
        let bytes = source.read::<28>(offset + u64::from(index) * 28)?;
        found |= u32_at(&bytes, 12) == 16;
    }
    Ok(found)
}

pub(super) fn parse_imports<R: Read + Seek>(
    source: &mut Source<'_, R>,
    image: &Image<'_>,
    optional: &OptionalHeader,
) -> Result<Vec<ImportModule>, PeError> {
    let Some(directory) = optional.directory(1) else {
        return Ok(Vec::new());
    };
    if directory.size < 20 {
        return Err(PeError::malformed(
            u64::from(directory.address),
            "truncated import directory",
        ));
    }
    let offset = image.map(directory.address, u64::from(directory.size))?;
    let mut modules = Vec::new();
    let mut symbol_count = 0;
    for index in 0..directory.size / 20 {
        let descriptor_offset = offset + u64::from(index) * 20;
        let descriptor = source.read::<20>(descriptor_offset)?;
        if descriptor.iter().all(|&byte| byte == 0) {
            return Ok(modules);
        }
        if modules.len() == MAX_MODULES {
            return Err(PeError::limit(
                descriptor_offset,
                "import module count exceeded",
            ));
        }
        let lookup = u32_at(&descriptor, 0);
        let name_rva = u32_at(&descriptor, 12);
        let first_thunk = u32_at(&descriptor, 16);
        if name_rva == 0 || first_thunk == 0 {
            return Err(PeError::malformed(
                descriptor_offset,
                "import descriptor lacks name or IAT",
            ));
        }
        let name = image.name(source, name_rva)?;
        let thunk = if lookup == 0 { first_thunk } else { lookup };
        let width = if optional.kind == PeKind::Pe32 { 4 } else { 8 };
        let (thunk_offset, available) = image.span(thunk)?;
        let (_, iat_available) = image.span(first_thunk)?;
        let mut symbols = Vec::new();
        let mut terminated = false;
        for index in 0..(available / width).min((MAX_SYMBOLS + 1) as u64) {
            let at = thunk_offset + index * width;
            let value = if width == 4 {
                u64::from(u32::from_le_bytes(source.read::<4>(at)?))
            } else {
                u64::from_le_bytes(source.read::<8>(at)?)
            };
            if (index + 1) * width > iat_available {
                return Err(PeError::malformed(at, "import address table is truncated"));
            }
            if value == 0 {
                terminated = true;
                break;
            }
            if symbol_count == MAX_SYMBOLS {
                return Err(PeError::limit(at, "total import symbol count exceeded"));
            }
            let ordinal_flag = if width == 4 { 1u64 << 31 } else { 1u64 << 63 };
            let (name, hint) = if value & ordinal_flag != 0 {
                if value & !(ordinal_flag | 0xffff) != 0 {
                    return Err(PeError::malformed(at, "reserved ordinal bits are nonzero"));
                }
                (ImportName::Ordinal(value as u16), None)
            } else {
                let rva = u32::try_from(value)
                    .map_err(|_| PeError::malformed(at, "import name RVA exceeds 32 bits"))?;
                let name_offset = image.map(rva, 3)?;
                let hint = u16::from_le_bytes(source.read::<2>(name_offset)?);
                let name_rva = rva
                    .checked_add(2)
                    .ok_or_else(|| PeError::malformed(at, "import name RVA overflow"))?;
                (ImportName::Name(image.name(source, name_rva)?), Some(hint))
            };
            let thunk_rva = u64::from(thunk) + index * width;
            symbols.push(ImportSymbol {
                name,
                hint,
                thunk_rva: u32::try_from(thunk_rva)
                    .map_err(|_| PeError::malformed(at, "thunk RVA overflow"))?,
                thunk_offset: at,
            });
            symbol_count += 1;
        }
        if !terminated {
            return Err(PeError::malformed(
                thunk_offset,
                "unterminated import lookup table",
            ));
        }
        modules.push(ImportModule { name, symbols });
    }
    Err(PeError::malformed(
        offset,
        "unterminated import descriptor table",
    ))
}

pub(super) fn parse_exports<R: Read + Seek>(
    source: &mut Source<'_, R>,
    image: &Image<'_>,
    optional: &OptionalHeader,
) -> Result<Option<ExportTable>, PeError> {
    let Some(directory) = optional.directory(0) else {
        return Ok(None);
    };
    if directory.size < 40 {
        return Err(PeError::malformed(
            u64::from(directory.address),
            "truncated export directory",
        ));
    }
    let directory_offset = image.map(directory.address, u64::from(directory.size))?;
    let bytes = source.read::<40>(directory_offset)?;
    let functions = u32_at(&bytes, 20) as usize;
    let names = u32_at(&bytes, 24) as usize;
    if functions > MAX_SYMBOLS || names > MAX_SYMBOLS {
        return Err(PeError::limit(
            directory_offset + 20,
            "export symbol count exceeded",
        ));
    }
    if names != 0 && functions == 0 {
        return Err(PeError::malformed(
            directory_offset + 24,
            "export names without functions",
        ));
    }
    let ordinal_base = u32_at(&bytes, 16);
    if functions != 0 && ordinal_base.checked_add(functions as u32 - 1).is_none() {
        return Err(PeError::malformed(
            directory_offset + 16,
            "export ordinal overflow",
        ));
    }
    let dll_name = image.name(source, u32_at(&bytes, 12))?;
    let mut slots = Vec::with_capacity(functions);
    if functions != 0 {
        let address_table = image.map(u32_at(&bytes, 28), functions as u64 * 4)?;
        for index in 0..functions {
            let rva = u32::from_le_bytes(source.read::<4>(address_table + index as u64 * 4)?);
            if rva == 0 {
                slots.push(None);
                continue;
            }
            let forwarder = if u64::from(rva) >= u64::from(directory.address)
                && u64::from(rva) < u64::from(directory.address) + u64::from(directory.size)
            {
                let (offset, available) = image.span(rva)?;
                let remaining =
                    u64::from(directory.address) + u64::from(directory.size) - u64::from(rva);
                Some(source.name(offset, available.min(remaining))?)
            } else {
                // Exported data may legitimately live in virtual zero-fill.
                if rva >= optional.image_size
                    || (rva >= optional.headers_size
                        && !image.sections.iter().any(|s| s.contains_rva(rva)))
                {
                    return Err(PeError::malformed(
                        address_table + index as u64 * 4,
                        "unmapped export address",
                    ));
                }
                None
            };
            slots.push(Some(ExportSymbol {
                ordinal: ordinal_base + index as u32,
                names: Vec::new(),
                rva,
                forwarder,
            }));
        }
    }
    if names != 0 {
        let name_table = image.map(u32_at(&bytes, 32), names as u64 * 4)?;
        let ordinal_table = image.map(u32_at(&bytes, 36), names as u64 * 2)?;
        for index in 0..names {
            let name_rva = u32::from_le_bytes(source.read::<4>(name_table + index as u64 * 4)?);
            let ordinal_offset = ordinal_table + index as u64 * 2;
            let slot = usize::from(u16::from_le_bytes(source.read::<2>(ordinal_offset)?));
            let symbol = slots
                .get_mut(slot)
                .and_then(Option::as_mut)
                .ok_or_else(|| {
                    PeError::malformed(ordinal_offset, "export name references absent ordinal")
                })?;
            symbol.names.push(image.name(source, name_rva)?);
        }
    }
    Ok(Some(ExportTable {
        dll_name,
        timestamp: u32_at(&bytes, 4),
        ordinal_base,
        symbols: slots.into_iter().flatten().collect(),
    }))
}
