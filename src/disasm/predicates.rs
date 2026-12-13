//! Local flag proofs. Never propagate constants across another decoded entry.
use super::{
    CodeAnalysis, FlowKind, Instruction, InstructionKind, MAX_FEATURE_LOCATIONS, OpaquePredicate,
};

const MAX_PADDING_INSTRUCTIONS: usize = 8;

#[derive(Clone, Copy)]
struct Flags {
    carry: bool,
    zero: bool,
    sign: bool,
    overflow: bool,
    parity: bool,
}

pub(super) fn collect(analysis: &mut CodeAnalysis) {
    // Bulk-build a compact index instead of allocating a tree node for each
    // branch target in adversarially dense code.
    let mut entries: Vec<_> = analysis
        .instructions
        .iter()
        .filter_map(|i| i.branch_target)
        .collect();
    entries.sort_unstable();
    entries.dedup();
    let is_entry = |address: u64| entries.binary_search(&address).is_ok();
    for (index, branch) in analysis.instructions.iter().enumerate().skip(1) {
        if branch.flow != Some(FlowKind::ConditionalJump) || is_entry(branch.address) {
            continue;
        }
        let Some(target) = branch.branch_target else {
            continue;
        };
        let Some(compare_index) = before_padding(&analysis.instructions, index, &is_entry) else {
            continue;
        };
        let compare = &analysis.instructions[compare_index];
        if let Some((width, decrement)) = branch.counter_branch {
            if !is_entry(compare.address)
                && let Some((1, value, written_width)) = compare.writes_register
                && (written_width == width
                    || analysis.architecture == super::Architecture::X64
                        && written_width == 4
                        && width == 8)
            {
                let mask = u64::MAX >> (64 - u32::from(width) * 8);
                let counter = if decrement {
                    value.wrapping_sub(1)
                } else {
                    value
                } & mask;
                analysis.opaque_predicates.push(OpaquePredicate {
                    branch_address: branch.address,
                    target,
                    taken: if decrement {
                        counter != 0
                    } else {
                        counter == 0
                    },
                });
                if analysis.opaque_predicates.len() == MAX_FEATURE_LOCATIONS {
                    break;
                }
            }
            continue;
        }
        let Some(condition) = branch.branch_condition else {
            continue;
        };
        let flags = if compare.self_compare {
            Some(Flags {
                carry: false,
                zero: true,
                sign: false,
                overflow: false,
                parity: true,
            })
        } else if !is_entry(compare.address) {
            before_padding(&analysis.instructions, compare_index, &is_entry)
                .and_then(|write| constant_flags(&analysis.instructions[write], compare))
        } else {
            None
        };
        let Some(flags) = flags else { continue };
        analysis.opaque_predicates.push(OpaquePredicate {
            branch_address: branch.address,
            target,
            taken: flags.condition(condition),
        });
        if analysis.opaque_predicates.len() == MAX_FEATURE_LOCATIONS {
            break;
        }
    }
}

fn before_padding(
    instructions: &[Instruction],
    before: usize,
    is_entry: &impl Fn(u64) -> bool,
) -> Option<usize> {
    let mut cursor = before.checked_sub(1)?;
    for _ in 0..=MAX_PADDING_INSTRUCTIONS {
        let instruction = &instructions[cursor];
        if instruction.kind != InstructionKind::Nop {
            return Some(cursor);
        }
        // A transfer to padding bypasses the flag producer or constant move.
        if is_entry(instruction.address) {
            return None;
        }
        cursor = cursor.checked_sub(1)?;
    }
    None
}

fn constant_flags(write: &Instruction, compare: &Instruction) -> Option<Flags> {
    let (register, value, width) = write.writes_register?;
    if compare.compared_register? != register || compare.compared_width? != width {
        return None;
    }
    let bits = u32::from(width) * 8;
    let mask = u64::MAX >> (64 - bits);
    let sign_bit = 1u64 << (bits - 1);
    let left = value & mask;
    let right = compare.compared_value.unwrap_or(left) & mask;
    if !compare.compared_is_test && compare.compared_value.is_none() {
        return None;
    }
    let result = if compare.compared_is_test {
        left & right
    } else {
        left.wrapping_sub(right) & mask
    };
    Some(Flags {
        carry: !compare.compared_is_test && left < right,
        zero: result == 0,
        sign: result & sign_bit != 0,
        overflow: !compare.compared_is_test && (left ^ right) & (left ^ result) & sign_bit != 0,
        parity: (result as u8).count_ones().is_multiple_of(2),
    })
}

impl Flags {
    fn condition(self, condition: u8) -> bool {
        let positive = match condition >> 1 {
            0 => self.overflow,
            1 => self.carry,
            2 => self.zero,
            3 => self.carry || self.zero,
            4 => self.sign,
            5 => self.parity,
            6 => self.sign != self.overflow,
            7 => self.zero || self.sign != self.overflow,
            _ => return false,
        };
        positive ^ (condition & 1 != 0)
    }
}
