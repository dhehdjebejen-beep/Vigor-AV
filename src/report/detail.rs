use std::io::{self, Write};

use super::{write_json_string, write_optional_u64};
use crate::engine::FileIntelligence;

pub(super) fn json<W: Write + ?Sized>(out: &mut W, intel: &FileIntelligence) -> io::Result<()> {
    out.write_all(b", \"format_summary\": [")?;
    for (index, (name, value)) in intel.format_summary.iter().enumerate() {
        if index != 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"{\"name\":")?;
        write_json_string(out, name)?;
        out.write_all(b",\"value\":")?;
        write_json_string(out, value)?;
        out.write_all(b"}")?;
    }
    out.write_all(b"]")?;
    write!(
        out,
        ", \"sections_truncated\": {}, \"sections\": [",
        intel.sections_truncated
    )?;
    for (n, section) in intel.sections.iter().enumerate() {
        if n != 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"{\"name\": ")?;
        write_json_string(out, &section.name)?;
        write!(
            out,
            ", \"offset\": {}, \"size\": {}, \"entropy\": {} }}",
            section.offset,
            section.size,
            f64::from(section.millibits) / 1000.0
        )?;
    }
    write!(
        out,
        "], \"entry_instructions_truncated\": {}, \"entry_instructions\": [",
        intel.entry_instructions_truncated
    )?;
    for (n, instruction) in intel.entry_instructions.iter().enumerate() {
        if n != 0 {
            out.write_all(b",")?;
        }
        write!(
            out,
            "{{\"offset\": {}, \"address\": \"0x{:x}\", \"bytes\": ",
            instruction.offset, instruction.address
        )?;
        write_json_string(out, &instruction.bytes)?;
        out.write_all(b", \"kind\": ")?;
        write_json_string(out, &instruction.kind)?;
        out.write_all(b", \"target\": ")?;
        if let Some(target) = instruction.target {
            write_json_string(out, &format!("0x{target:x}"))?;
        } else {
            out.write_all(b"null")?;
        }
        out.write_all(b"}")?;
    }
    out.write_all(b"], \"certificate_sha256\": [")?;
    for (n, cert) in intel.certificate_sha256.iter().enumerate() {
        if n != 0 {
            out.write_all(b",")?;
        }
        write_json_string(out, cert)?;
    }
    write!(
        out,
        "], \"iocs\": {{\"complete\": {}, \"indicators\": [",
        intel.iocs.complete
    )?;
    for (n, ioc) in intel.iocs.indicators.iter().enumerate() {
        if n != 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"{\"kind\": ")?;
        write_json_string(out, super::summary::indicator_kind(&ioc.kind))?;
        out.write_all(b", \"value\": ")?;
        write_json_string(out, &ioc.value)?;
        out.write_all(b", \"source\": ")?;
        write_json_string(out, ioc.source)?;
        out.write_all(b", \"decoded_source\": ")?;
        write_optional_u64(out, ioc.decoded_source.map(|index| index as u64))?;
        out.write_all(b", \"offset\": ")?;
        write_optional_u64(out, ioc.offset)?;
        out.write_all(b" }")?;
    }
    out.write_all(b"], \"decoded\": [")?;
    for (n, source) in intel.iocs.decoded.iter().enumerate() {
        if n != 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"{\"transform\": ")?;
        write_json_string(out, &source.transform)?;
        write!(out, ", \"depth\": {}, \"parent\": ", source.depth)?;
        write_optional_u64(out, source.parent.map(|index| index as u64))?;
        out.write_all(b", \"text\": ")?;
        write_json_string(out, &source.text)?;
        out.write_all(b"}")?;
    }
    out.write_all(b"]}")
}
