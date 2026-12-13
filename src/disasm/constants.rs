//! Small local constant proofs, never emulation of arbitrary scanned code.
use super::{
    Architecture, CodeAnalysis, FlowKind, Instruction, InstructionKind, MAX_FEATURE_LOCATIONS,
    file_at,
};

const MAX_STEPS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Operation {
    Add,
    Subtract,
    And,
    Or,
    Xor,
    RotateLeft,
    RotateRight,
    ShiftLeft,
    ShiftRight,
    ShiftArithmeticRight,
    ByteSwap,
    Not,
    Negate,
}

type RegisterValue = (u8, u64, u8);

/// Recover only internally aligned near-register transfers. Candidate targets
/// are collected before accepting any proof: even a rejected candidate acts as
/// an alternate entry, so two local proofs cannot validate each other unsafely.
/// No scanned memory is dereferenced and unknown instructions kill the state.
pub(super) fn resolve_indirect(instructions: &mut [Instruction], architecture: Architecture) {
    let mut candidates = Vec::new();
    let mut state: Option<RegisterValue> = None;
    let mut producer = 0;
    let mut steps = 0;
    for (index, instruction) in instructions.iter().enumerate() {
        if steps == MAX_STEPS {
            state = None;
        }
        if let (Some(register), Some((known, target, width))) =
            (instruction.indirect_register, state)
            && register == known
            && (width == 4 || architecture == Architecture::X64 && width == 8)
            && let Ok(target_index) = instructions.binary_search_by_key(&target, |i| i.address)
            && instructions[0]
                .address
                .checked_add(instructions[target_index].offset)
                == Some(target)
            && instructions[0].address.checked_add(instruction.offset) == Some(instruction.address)
        {
            candidates.push((index, producer, target));
        }
        if instruction.writes_register.is_some() {
            producer = index;
            steps = 0;
        } else {
            steps += 1;
        }
        state = advance(state, instruction);
    }
    if candidates.is_empty() {
        return;
    }
    let mut entries: Vec<_> = instructions
        .iter()
        .filter_map(|i| i.branch_target)
        .collect();
    entries.extend(candidates.iter().map(|&(_, _, target)| target));
    entries.sort_unstable();
    entries.dedup();
    for (branch, producer, target) in candidates {
        let first = entries.partition_point(|&address| address <= instructions[producer].address);
        if entries
            .get(first)
            .is_none_or(|&address| address > instructions[branch].address)
        {
            instructions[branch].branch_target = Some(target);
        }
    }
}

/// Keep one exact-width register value across at most eight known operations.
/// Unknown instructions and alternate entries discard the entire proof. This
/// avoids needing a speculative register-clobber model for undecoded opcodes.
pub(super) fn propagate(instructions: &mut [Instruction]) {
    let mut entries: Vec<_> = instructions
        .iter()
        .filter_map(|i| i.branch_target)
        .collect();
    entries.sort_unstable();
    entries.dedup();
    let mut state = None;
    let mut steps = 0;
    for instruction in instructions {
        if entries.binary_search(&instruction.address).is_ok() || steps == MAX_STEPS {
            state = None;
        }
        if instruction.writes_register.is_some() {
            steps = 0;
        } else {
            steps += 1;
        }
        state = advance(state, instruction);
        if instruction.copies_register.is_some() || instruction.updates_register.is_some() {
            instruction.writes_register = state;
        }
    }
}

fn advance(state: Option<RegisterValue>, instruction: &Instruction) -> Option<RegisterValue> {
    if instruction.flow.is_some() {
        return None;
    }
    if let Some(write) = instruction.writes_register {
        return Some(write);
    }
    if instruction.kind == InstructionKind::Nop {
        return state;
    }
    let (known_register, value, known_width) = state?;
    if let Some((destination, source, width)) = instruction.copies_register {
        return (known_register == source && known_width == width).then_some((
            destination,
            value,
            width,
        ));
    }
    let (register, operation, operand, width) = instruction.updates_register?;
    if register != known_register || width != known_width {
        return None;
    }
    let bits = u32::from(width) * 8;
    let mask = u64::MAX >> (64 - bits);
    let value = value & mask;
    let shift = operand as u32 & if width == 8 { 63 } else { 31 };
    let count = shift % bits;
    let value = match operation {
        Operation::Add => value.wrapping_add(operand),
        Operation::Subtract => value.wrapping_sub(operand),
        Operation::And => value & operand,
        Operation::Or => value | operand,
        Operation::Xor => value ^ operand,
        Operation::RotateLeft if count != 0 => (value << count) | (value >> (bits - count)),
        Operation::RotateRight if count != 0 => (value >> count) | (value << (bits - count)),
        Operation::ShiftLeft => value << shift,
        Operation::ShiftRight => value >> shift,
        Operation::ShiftArithmeticRight => {
            let signed = ((value << (64 - bits)) as i64) >> (64 - bits);
            (signed >> shift) as u64
        }
        Operation::ByteSwap if width == 4 => u64::from((value as u32).swap_bytes()),
        Operation::ByteSwap if width == 8 => value.swap_bytes(),
        Operation::Not => !value,
        Operation::Negate => value.wrapping_neg(),
        _ => value,
    } & mask;
    Some((register, value, width))
}

/// CALL/POP position discovery alone is common in legitimate position-independent
/// code. Correlate it with a nearby decoded transform loop before adding a score.
pub(super) fn collect_getpc(code: &[u8], analysis: &mut CodeAnalysis) {
    let mut count = 0;
    for call in &analysis.instructions {
        if call.flow != Some(FlowKind::Call) {
            continue;
        }
        let Some(target) = call
            .branch_target
            .and_then(|a| a.checked_sub(analysis.virtual_address))
        else {
            continue;
        };
        if target.abs_diff(call.offset) > 128 {
            continue;
        }
        let Ok(index) = analysis
            .instructions
            .binary_search_by_key(&target, |i| i.offset)
        else {
            continue;
        };
        let pop = &analysis.instructions[index];
        let Some(bytes) = code.get(target as usize..target as usize + usize::from(pop.length))
        else {
            continue;
        };
        let opcode = match bytes {
            [opcode] => *opcode,
            [rex, opcode]
                if analysis.architecture == Architecture::X64 && (0x40..=0x4f).contains(rex) =>
            {
                *opcode
            }
            _ => continue,
        };
        if !(0x58..=0x5f).contains(&opcode) {
            continue;
        }
        if !analysis
            .decrypt_loop_offsets
            .iter()
            .filter_map(|offset| offset.checked_sub(analysis.file_offset))
            .filter(|&offset| offset > target && offset - target <= 128)
            .any(|offset| {
                let Ok(begin) = analysis
                    .instructions
                    .binary_search_by_key(&offset, |i| i.offset)
                else {
                    return false;
                };
                analysis.instructions[index + 1..begin]
                    .iter()
                    .all(|i| i.flow.is_none())
            })
        {
            continue;
        }
        analysis.score = analysis.score.saturating_add(15).min(100);
        analysis.findings.push(crate::engine::Finding {
            engine: "disasm".into(), rule_id: "disasm.getpc_transform".into(),
            offset: Some(file_at(analysis.file_offset, call.offset)),
            explanation: "A direct call targets a return-address pop near a backward XOR/rotate loop; these are static position-discovery and decoder capabilities".into(),
        });
        count += 1;
        if count == MAX_FEATURE_LOCATIONS {
            break;
        }
    }
}
