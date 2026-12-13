//! Report-only executable detail. No file contents or decoded code are run.
use std::io::{Read, Seek, SeekFrom};

use crate::disasm::{self, Architecture, InstructionKind};

use super::{EntryInstruction, FileIntelligence, analysis::AnalysisFailure};

/// Decode from the actual entry byte, independently of section sweep alignment.
pub(super) fn entry_listing(
    reader: &mut (impl Read + Seek),
    offset: u64,
    available: u64,
    address: u64,
    architecture: Architecture,
    cancelled: &dyn Fn() -> bool,
    intelligence: &mut FileIntelligence,
) -> Result<(), AnalysisFailure> {
    if cancelled() {
        return Err(AnalysisFailure::Cancelled);
    }
    let mut bytes = vec![0; available.min(1024) as usize];
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(AnalysisFailure::Io)?;
    reader.read_exact(&mut bytes).map_err(AnalysisFailure::Io)?;
    let analysis = disasm::analyze(&bytes, architecture, offset, address);
    intelligence.entry_instructions_truncated =
        available > bytes.len() as u64 || analysis.truncated || analysis.instructions.len() > 64;
    for instruction in analysis.instructions.iter().take(64) {
        let start = instruction.offset as usize;
        let Some(raw) = bytes.get(start..start + usize::from(instruction.length)) else {
            intelligence.entry_instructions_truncated = true;
            break;
        };
        let kind = match instruction.kind {
            InstructionKind::Other => "other",
            InstructionKind::Nop => "nop",
            InstructionKind::Call => "call",
            InstructionKind::Jump => "jmp",
            InstructionKind::ConditionalJump => "jcc",
            InstructionKind::Return => "ret",
            InstructionKind::SystemCall => "syscall",
            InstructionKind::Interrupt(_) => "int",
            InstructionKind::Add => "add",
            InstructionKind::Xor => "xor",
            InstructionKind::RotateLeft => "rol",
            InstructionKind::RotateRight => "ror",
        };
        intelligence.entry_instructions.push(EntryInstruction {
            offset: offset + instruction.offset,
            address: instruction.address,
            bytes: raw
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
            kind: kind.into(),
            target: instruction.branch_target,
        });
    }
    Ok(())
}
