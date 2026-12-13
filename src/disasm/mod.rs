//! Bounded, read-only x86/x64 instruction decoding and control-flow heuristics.
//!
//! This is a static feature extractor, not a complete CPU emulator or a proof
//! that arbitrary byte sequences are valid instructions. Unknown encodings
//! advance one byte so the bounded sweep can still find code in mixed sections.

use crate::engine::Finding;

mod cfg;
mod constants;
mod predicates;

#[cfg(test)]
mod iteration56_tests;

#[cfg(test)]
mod iteration57_tests;

#[cfg(test)]
mod iteration60_tests;

pub const MAX_CODE_BYTES: usize = 1024 * 1024;
const MAX_INSTRUCTIONS: usize = 131_072;
const MAX_FEATURE_LOCATIONS: usize = 128;
const MAX_DECRYPT_LOOP_INSTRUCTIONS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Architecture {
    X86,
    X64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowKind {
    Call,
    Jump,
    ConditionalJump,
    Fallthrough,
    Return,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstructionKind {
    Other,
    Nop,
    Call,
    Jump,
    ConditionalJump,
    Return,
    SystemCall,
    Interrupt(u8),
    Add,
    Xor,
    RotateLeft,
    RotateRight,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Instruction {
    /// Byte offset relative to the beginning of the supplied section.
    pub offset: u64,
    /// Virtual address, when the caller supplied a section address.
    pub address: u64,
    pub length: u8,
    pub kind: InstructionKind,
    pub flow: Option<FlowKind>,
    /// A decoded relative target or a bounded, exact local register proof for
    /// an internal near-indirect transfer. Unresolved operands remain None.
    pub branch_target: Option<u64>,
    pub immediate: Option<u64>,
    /// Segment override and effective displacement for memory operands.
    pub memory_segment: Option<u8>,
    pub memory_displacement: Option<u64>,
    /// x86 condition-code nibble for short and near conditional branches.
    pub branch_condition: Option<u8>,
    /// True when this instruction fixes the status flags to the result of a
    /// zero-valued comparison (CMP/SUB/XOR of one register with itself).
    pub self_compare: bool,
    /// Register/value metadata used by the bounded opaque-predicate pass.
    /// These are intentionally small summaries rather than a full operand IR.
    pub(crate) compared_register: Option<u8>,
    pub(crate) compared_value: Option<u64>,
    pub(crate) compared_width: Option<u8>,
    pub(crate) compared_is_test: bool,
    pub(crate) writes_register: Option<(u8, u64, u8)>,
    pub(crate) updates_register: Option<(u8, constants::Operation, u64, u8)>,
    pub(crate) copies_register: Option<(u8, u8, u8)>,
    /// Destination register and operand width for arithmetic correlation.
    pub(crate) arithmetic_register: Option<(u8, u8)>,
    /// Counter width and decrement-before-test for LOOP and JCXZ-family branches.
    pub(crate) counter_branch: Option<(u8, bool)>,
    /// Register operand of a near indirect CALL/JMP (never a memory operand).
    pub(crate) indirect_register: Option<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CfgEdge {
    pub source: u64,
    pub target: u64,
    pub kind: FlowKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub instruction_count: usize,
    pub outgoing_edges: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodeAnalysis {
    pub architecture: Architecture,
    pub file_offset: u64,
    pub virtual_address: u64,
    pub analyzed_bytes: usize,
    pub truncated: bool,
    pub instructions: Vec<Instruction>,
    pub cfg_edges: Vec<CfgEdge>,
    pub basic_blocks: Vec<BasicBlock>,
    pub cyclomatic_complexity: usize,
    /// File offsets of common x86/x64 stack-frame entry sequences.
    pub function_prologues: Vec<u64>,
    pub syscall_offsets: Vec<u64>,
    /// File offsets of segment-relative PEB/TEB access patterns.
    pub peb_teb_offsets: Vec<u64>,
    pub decrypt_loop_offsets: Vec<u64>,
    pub api_hash_offsets: Vec<u64>,
    pub nop_sled_offsets: Vec<u64>,
    /// Entry locations of chains of at least four direct jump-only blocks.
    pub jump_chain_offsets: Vec<u64>,
    /// Conditional branches proven by a local flag producer or counter write.
    /// Alternate direct entries invalidate the proof. The value says whether the branch is always taken.
    pub opaque_predicates: Vec<OpaquePredicate>,
    /// A simplified edge view with provably infeasible opaque-predicate edges
    /// removed and bounded direct-jump chains threaded. `cfg_edges` retains the
    /// original decoded control flow.
    pub deobfuscated_cfg_edges: Vec<CfgEdge>,
    pub score: u8,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpaquePredicate {
    pub branch_address: u64,
    pub target: u64,
    pub taken: bool,
}

/// Decode at most one MiB and derive instruction, control-flow, and heuristic
/// features. `virtual_address` is the address corresponding to `bytes[0]`.
pub fn analyze(
    bytes: &[u8],
    architecture: Architecture,
    file_offset: u64,
    virtual_address: u64,
) -> CodeAnalysis {
    let mut length = bytes.len().min(MAX_CODE_BYTES);
    // Malformed section ranges must not collapse multiple instructions onto
    // the same saturated address or invent unrepresentable file offsets.
    for start in [file_offset, virtual_address] {
        let remaining = u64::MAX - start;
        if remaining < length as u64 {
            length = remaining as usize + 1;
        }
    }
    let code = &bytes[..length];
    let mut instructions = Vec::with_capacity(length.min(64 * 1024));
    let mut position = 0usize;
    while position < code.len() && instructions.len() < MAX_INSTRUCTIONS {
        let decoded = decode_one(code, position, architecture, virtual_address);
        let length = decoded.length.clamp(1, 15) as usize;
        let instruction = Instruction {
            offset: position as u64,
            address: virtual_address + position as u64,
            length: length as u8,
            kind: decoded.kind,
            flow: decoded.flow,
            branch_target: decoded.branch_target,
            immediate: decoded.immediate,
            memory_segment: decoded.memory_segment,
            memory_displacement: decoded.memory_displacement,
            branch_condition: decoded.branch_condition,
            self_compare: decoded.self_compare,
            compared_register: decoded.compared_register,
            compared_value: decoded.compared_value,
            compared_width: decoded.compared_width,
            compared_is_test: decoded.compared_is_test,
            writes_register: decoded.writes_register,
            updates_register: decoded.updates_register,
            copies_register: decoded.copies_register,
            arithmetic_register: decoded.arithmetic_register,
            counter_branch: decoded.counter_branch,
            indirect_register: decoded.indirect_register,
        };
        instructions.push(instruction);
        position = position.saturating_add(length);
    }

    constants::resolve_indirect(&mut instructions, architecture);
    constants::propagate(&mut instructions);
    let mut analysis = CodeAnalysis {
        architecture,
        file_offset,
        virtual_address,
        analyzed_bytes: position,
        truncated: bytes.len() > position,
        instructions,
        cfg_edges: Vec::new(),
        basic_blocks: Vec::new(),
        cyclomatic_complexity: 0,
        function_prologues: Vec::new(),
        syscall_offsets: Vec::new(),
        peb_teb_offsets: Vec::new(),
        decrypt_loop_offsets: Vec::new(),
        api_hash_offsets: Vec::new(),
        nop_sled_offsets: Vec::new(),
        jump_chain_offsets: Vec::new(),
        opaque_predicates: Vec::new(),
        deobfuscated_cfg_edges: Vec::new(),
        score: 0,
        findings: Vec::new(),
    };
    collect_prologues(code, &mut analysis);
    collect_instruction_features(&mut analysis);
    collect_decrypt_loops(&mut analysis);
    collect_api_hashes(&mut analysis);
    collect_nop_sleds(&mut analysis);
    predicates::collect(&mut analysis);
    cfg::build(&mut analysis);
    cfg::deobfuscate(&mut analysis);
    cfg::collect_jump_chains(&mut analysis);
    add_findings(&mut analysis);
    constants::collect_getpc(code, &mut analysis);
    analysis
}

#[derive(Clone, Copy)]
struct Decoded {
    length: u8,
    kind: InstructionKind,
    flow: Option<FlowKind>,
    branch_target: Option<u64>,
    immediate: Option<u64>,
    memory_segment: Option<u8>,
    memory_displacement: Option<u64>,
    branch_condition: Option<u8>,
    self_compare: bool,
    compared_register: Option<u8>,
    compared_value: Option<u64>,
    compared_width: Option<u8>,
    compared_is_test: bool,
    writes_register: Option<(u8, u64, u8)>,
    updates_register: Option<(u8, constants::Operation, u64, u8)>,
    copies_register: Option<(u8, u8, u8)>,
    arithmetic_register: Option<(u8, u8)>,
    counter_branch: Option<(u8, bool)>,
    indirect_register: Option<u8>,
}

impl Decoded {
    fn other(length: usize) -> Self {
        Self {
            length: length as u8,
            kind: InstructionKind::Other,
            flow: None,
            branch_target: None,
            immediate: None,
            memory_segment: None,
            memory_displacement: None,
            branch_condition: None,
            self_compare: false,
            compared_register: None,
            compared_value: None,
            compared_width: None,
            compared_is_test: false,
            writes_register: None,
            updates_register: None,
            copies_register: None,
            arithmetic_register: None,
            counter_branch: None,
            indirect_register: None,
        }
    }
    fn simple(length: usize, kind: InstructionKind) -> Self {
        Self {
            kind,
            ..Self::other(length)
        }
    }
}

fn decode_one(code: &[u8], start: usize, architecture: Architecture, base: u64) -> Decoded {
    let Some(_) = code.get(start) else {
        return Decoded::other(1);
    };
    // An instruction cannot consume more than fifteen bytes, even if the
    // remaining section contains a complete-looking operand beyond that limit.
    let code = &code[..code.len().min(start.saturating_add(15))];
    let mut p = start;
    let mut operand16 = false;
    let mut address_override = false;
    let mut segment = None;
    let mut rex_w = false;
    let mut rex_r = false;
    let mut rex_b = false;
    let mut rex_present = false;
    let mut lock_prefix = false;
    let mut mandatory_prefix = None;
    while p < code.len() && p - start < 14 {
        // A REX prefix is effective only immediately before the opcode (or
        // another REX). A following legacy prefix cancels its operand bits.
        if matches!(
            code[p],
            0x66 | 0x67 | 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0xf0 | 0xf2 | 0xf3
        ) {
            rex_w = false;
            rex_r = false;
            rex_b = false;
            rex_present = false;
        }
        match code[p] {
            0x66 => {
                operand16 = true;
                mandatory_prefix = Some(0x66);
            }
            0x67 => address_override = true,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 => segment = Some(code[p]),
            0xf0 => lock_prefix = true,
            0xf2 | 0xf3 => mandatory_prefix = Some(code[p]),
            value if architecture == Architecture::X64 && (0x40..=0x4f).contains(&value) => {
                rex_present = true;
                rex_w = value & 8 != 0;
                rex_r = value & 4 != 0;
                rex_b = value & 1 != 0;
            }
            _ => break,
        }
        p += 1;
    }
    if p >= code.len() || p - start >= 15 {
        return Decoded::other(1);
    }
    let opcode = code[p];
    p += 1;
    let address_bytes = match (architecture, address_override) {
        (Architecture::X64, false) => 8,
        (Architecture::X64, true) => 4,
        (Architecture::X86, false) => 4,
        (Architecture::X86, true) => 2,
    };

    let mut decoded = match opcode {
        0xc4 | 0xc5
            if architecture == Architecture::X64
                || code.get(p).is_some_and(|b| b & 0xc0 == 0xc0) =>
        {
            let prefix_bytes = if opcode == 0xc5 { 1 } else { 2 };
            if !available(code, p, prefix_bytes + 1) {
                return Decoded::other(1);
            }
            let map = if opcode == 0xc5 { 1 } else { code[p] & 0x1f };
            if !(1..=3).contains(&map) {
                return Decoded::other(1);
            }
            p += prefix_bytes;
            let vector_opcode = code[p];
            p += 1;
            if map == 1 && vector_opcode == 0x77 {
                Decoded::other(p - start)
            } else {
                let Some((end, _, _, _)) = parse_modrm(code, p, architecture, address_override)
                else {
                    return Decoded::other(1);
                };
                p = end;
                if map == 3 || map == 1 && matches!(vector_opcode, 0x70..=0x73 | 0xc2 | 0xc4..=0xc6)
                {
                    if !available(code, p, 1) {
                        return Decoded::other(1);
                    }
                    p += 1;
                }
                Decoded::other(p - start)
            }
        }
        0x62 if is_evex_prefix(code, p) => {
            if !available(code, p, 4) {
                return Decoded::other(1);
            }
            let map = code[p] & 0x07;
            p += 3; // EVEX P0/P1/P2; the opcode follows the prefix.
            let vector_opcode = code[p];
            p += 1;
            let Some((end, _, _, displacement)) =
                parse_modrm(code, p, architecture, address_override)
            else {
                return Decoded::other(1);
            };
            p = end;
            // EVEX map 3 is the immediate-bearing 0F3A map. Map 1 has a
            // small group of immediate forms shared with VEX encodings.
            if map == 3 || map == 1 && matches!(vector_opcode, 0x70..=0x73 | 0xc2 | 0xc4..=0xc6) {
                if !available(code, p, 1) {
                    return Decoded::other(1);
                }
                p += 1;
            }
            Decoded {
                memory_segment: segment,
                memory_displacement: displacement,
                ..Decoded::other(p - start)
            }
        }
        0x8f if code.get(p).is_some_and(|byte| byte & 0x1f >= 8) => {
            if !available(code, p, 4) {
                return Decoded::other(1);
            }
            let map = code[p] & 0x1f;
            if !(8..=10).contains(&map) {
                return Decoded::other(1);
            }
            p += 2; // XOP P0/P1.
            let vector_opcode = code[p];
            p += 1;
            let Some((end, _, _, displacement)) =
                parse_modrm(code, p, architecture, address_override)
            else {
                return Decoded::other(1);
            };
            p = end;
            // AMD XOP map 8 comparisons, immediate rotates and four-operand
            // moves/permutations carry an extra byte (AMD manual 43479).
            let immediate_width = if map == 10 && matches!(vector_opcode, 0x10 | 0x12) {
                // TBM BEXTR and LWPINS/LWPVAL use imm32, not imm8.
                4
            } else if map == 8
                && matches!(vector_opcode, 0xa2 | 0xa3 | 0xc0..=0xc3 | 0xcc..=0xcf | 0xec..=0xef)
                || map == 10 && matches!(vector_opcode, 0xcc..=0xcf)
            {
                1
            } else {
                0
            };
            if !available(code, p, immediate_width) {
                return Decoded::other(1);
            }
            p += immediate_width;
            Decoded {
                memory_segment: segment,
                memory_displacement: displacement,
                ..Decoded::other(p - start)
            }
        }
        0xe8 | 0xe9 => {
            let width = if operand16 && architecture == Architecture::X86 {
                2
            } else {
                4
            };
            let Some(raw) = read_signed(code, p, width) else {
                return Decoded::other(1);
            };
            p += width;
            let kind = if opcode == 0xe8 {
                InstructionKind::Call
            } else {
                InstructionKind::Jump
            };
            Decoded {
                length: (p - start) as u8,
                kind,
                flow: Some(if opcode == 0xe8 {
                    FlowKind::Call
                } else {
                    FlowKind::Jump
                }),
                branch_target: Some(relative_target(base, p, raw)),
                ..Decoded::other(p - start)
            }
        }
        // XBEGIN rel16/rel32 transfers to its fallback path when the transaction
        // cannot commit. It has conditional control flow despite using C7 /7.
        0xc7 if code.get(p) == Some(&0xf8) => {
            p += 1;
            let width = if operand16 { 2 } else { 4 };
            let Some(raw) = read_signed(code, p, width) else {
                return Decoded::other(1);
            };
            p += width;
            Decoded {
                kind: InstructionKind::ConditionalJump,
                flow: Some(FlowKind::ConditionalJump),
                branch_target: Some(relative_target(base, p, raw)),
                ..Decoded::other(p - start)
            }
        }
        0x9a | 0xea if architecture == Architecture::X86 => {
            let offset_width = if operand16 { 2 } else { 4 };
            let width = offset_width + 2;
            if !available(code, p, width) {
                return Decoded::other(1);
            }
            p += width;
            let (kind, flow) = if opcode == 0x9a {
                (InstructionKind::Call, FlowKind::Call)
            } else {
                (InstructionKind::Jump, FlowKind::Jump)
            };
            Decoded {
                flow: Some(flow),
                ..Decoded::simple(p - start, kind)
            }
        }
        0xeb | 0x70..=0x7f | 0xe0..=0xe3 => {
            let Some(raw) = read_signed(code, p, 1) else {
                return Decoded::other(1);
            };
            p += 1;
            let conditional = opcode != 0xeb;
            Decoded {
                length: (p - start) as u8,
                kind: if conditional {
                    InstructionKind::ConditionalJump
                } else {
                    InstructionKind::Jump
                },
                flow: Some(if conditional {
                    FlowKind::ConditionalJump
                } else {
                    FlowKind::Jump
                }),
                branch_target: Some(relative_target(base, p, raw)),
                branch_condition: (0x70..=0x7f).contains(&opcode).then_some(opcode & 0x0f),
                counter_branch: matches!(opcode, 0xe2 | 0xe3)
                    .then_some((address_bytes as u8, opcode == 0xe2)),
                ..Decoded::other(p - start)
            }
        }
        0xc3 | 0xcb | 0xcf => Decoded {
            flow: Some(FlowKind::Return),
            ..Decoded::simple(p - start, InstructionKind::Return)
        },
        0xc2 | 0xca => {
            if !available(code, p, 2) {
                return Decoded::other(1);
            }
            Decoded {
                flow: Some(FlowKind::Return),
                ..Decoded::simple(p + 2 - start, InstructionKind::Return)
            }
        }
        // REX.B + 90 exchanges the accumulator with an extended register.
        // It cannot be skipped as padding by the local proof pass.
        0x90 if !rex_b => Decoded::simple(p - start, InstructionKind::Nop),
        0x90 => Decoded::other(p - start),
        // IN/OUT through DX have no encoded operand. Preserve any consumed
        // operand-size override instead of splitting it from the opcode.
        0xec..=0xef => Decoded::other(p - start),
        0xcd => {
            let Some(&vector) = code.get(p) else {
                return Decoded::other(1);
            };
            p += 1;
            Decoded::simple(p - start, InstructionKind::Interrupt(vector))
        }
        0xcc => Decoded::simple(p - start, InstructionKind::Interrupt(3)),
        0xce if architecture == Architecture::X86 => {
            Decoded::simple(p - start, InstructionKind::Interrupt(4))
        }
        0xf1 => Decoded::simple(p - start, InstructionKind::Interrupt(1)),
        0xc8 => {
            if !available(code, p, 3) {
                return Decoded::other(1);
            }
            Decoded::other(p + 3 - start)
        }
        0xd4 | 0xd5 | 0xe4..=0xe7 => {
            if !available(code, p, 1) {
                return Decoded::other(1);
            }
            p += 1;
            Decoded::other(p - start)
        }
        0x04
        | 0x05
        | 0x0c
        | 0x0d
        | 0x14
        | 0x15
        | 0x1c
        | 0x1d
        | 0x24
        | 0x25
        | 0x2c
        | 0x2d
        | 0x34
        | 0x35
        | 0x3c
        | 0x3d
        | 0xa8
        | 0xa9
        | 0xb0..=0xb7 => {
            let width = if opcode & 1 == 0 || (0xb0..=0xb7).contains(&opcode) {
                1
            } else if operand16 && !rex_w {
                2
            } else {
                4
            };
            if !available(code, p, width) {
                return Decoded::other(1);
            }
            let immediate = read_unsigned(code, p, width);
            p += width;
            Decoded {
                kind: match opcode {
                    0x04 | 0x05 => InstructionKind::Add,
                    0x34 | 0x35 => InstructionKind::Xor,
                    _ => InstructionKind::Other,
                },
                immediate: Some(immediate),
                arithmetic_register: matches!(opcode, 0x04 | 0x05 | 0x34 | 0x35).then_some((
                    0,
                    if opcode & 1 == 0 {
                        1
                    } else if rex_w {
                        8
                    } else {
                        width as u8
                    },
                )),
                updates_register: matches!(
                    opcode,
                    0x04 | 0x05 | 0x0c | 0x0d | 0x24 | 0x25 | 0x2c | 0x2d | 0x34 | 0x35
                )
                .then_some((
                    0,
                    match opcode & 0xfe {
                        0x0c => constants::Operation::Or,
                        0x24 => constants::Operation::And,
                        0x2c => constants::Operation::Subtract,
                        0x34 => constants::Operation::Xor,
                        _ => constants::Operation::Add,
                    },
                    if rex_w && width == 4 {
                        immediate as u32 as i32 as i64 as u64
                    } else {
                        immediate
                    },
                    if opcode & 1 == 0 {
                        1
                    } else if rex_w {
                        8
                    } else {
                        width as u8
                    },
                )),
                writes_register: (0xb0..=0xb7).contains(&opcode).then(|| {
                    (
                        byte_register(opcode - 0xb0, rex_b, rex_present),
                        immediate,
                        1,
                    )
                }),
                compared_register: matches!(opcode, 0x3c | 0x3d | 0xa8 | 0xa9).then_some(0),
                compared_value: matches!(opcode, 0x3c | 0x3d | 0xa8 | 0xa9).then_some(
                    if rex_w && width == 4 {
                        immediate as u32 as i32 as i64 as u64
                    } else {
                        immediate
                    },
                ),
                compared_is_test: matches!(opcode, 0xa8 | 0xa9),
                compared_width: matches!(opcode, 0x3c | 0x3d | 0xa8 | 0xa9).then_some(
                    if matches!(opcode, 0x3c | 0xa8) {
                        1
                    } else if rex_w {
                        8
                    } else if operand16 {
                        2
                    } else {
                        4
                    },
                ),
                ..Decoded::other(p - start)
            }
        }
        0x50..=0x5f | 0x40..=0x4f | 0x91..=0x9f | 0xc9 | 0xf4 | 0xa4..=0xa7 | 0xaa..=0xaf => {
            Decoded::other(p - start)
        }
        0x6c..=0x6f | 0xd7 | 0xf5 | 0xf8..=0xfd => Decoded::other(p - start),
        0x06 | 0x07 | 0x0e | 0x16 | 0x17 | 0x1e | 0x1f | 0x27 | 0x2f | 0x37 | 0x3f | 0x60
        | 0x61
            if architecture == Architecture::X86 =>
        {
            Decoded::other(p - start)
        }
        0x68 => {
            let width = if operand16 { 2 } else { 4 };
            if !available(code, p, width) {
                return Decoded::other(1);
            }
            let imm = read_unsigned(code, p, width);
            p += width;
            Decoded {
                immediate: Some(imm),
                ..Decoded::other(p - start)
            }
        }
        0x6a => {
            if !available(code, p, 1) {
                return Decoded::other(1);
            }
            let imm = code[p] as i8 as i64 as u64;
            p += 1;
            Decoded {
                immediate: Some(imm),
                ..Decoded::other(p - start)
            }
        }
        0xb8..=0xbf => {
            let register = (opcode - 0xb8) | (u8::from(rex_b) << 3);
            let width = if rex_w {
                8
            } else if operand16 {
                2
            } else {
                4
            };
            if !available(code, p, width) {
                return Decoded::other(1);
            }
            let imm = read_unsigned(code, p, width);
            p += width;
            Decoded {
                immediate: Some(imm),
                writes_register: Some((register, imm, width as u8)),
                ..Decoded::other(p - start)
            }
        }
        0xa0..=0xa3 => {
            if !available(code, p, address_bytes) {
                return Decoded::other(1);
            }
            let displacement = read_unsigned(code, p, address_bytes);
            p += address_bytes;
            Decoded {
                memory_segment: segment,
                memory_displacement: Some(displacement),
                ..Decoded::other(p - start)
            }
        }
        0x0f => {
            let Some(&second) = code.get(p) else {
                return Decoded::other(1);
            };
            p += 1;
            match second {
                0x05 => Decoded::simple(p - start, InstructionKind::SystemCall),
                0x34 => Decoded::simple(p - start, InstructionKind::SystemCall),
                0x80..=0x8f => {
                    let width = if operand16 && architecture == Architecture::X86 {
                        2
                    } else {
                        4
                    };
                    let Some(raw) = read_signed(code, p, width) else {
                        return Decoded::other(1);
                    };
                    p += width;
                    Decoded {
                        length: (p - start) as u8,
                        kind: InstructionKind::ConditionalJump,
                        flow: Some(FlowKind::ConditionalJump),
                        branch_target: Some(relative_target(base, p, raw)),
                        branch_condition: Some(second & 0x0f),
                        ..Decoded::other(p - start)
                    }
                }
                0x0f => {
                    let Some((end, _, _, displacement)) =
                        parse_modrm(code, p, architecture, address_override)
                    else {
                        return Decoded::other(1);
                    };
                    p = end;
                    if !available(code, p, 1) {
                        return Decoded::other(1);
                    }
                    p += 1;
                    Decoded {
                        memory_segment: segment,
                        memory_displacement: displacement,
                        ..Decoded::other(p - start)
                    }
                }
                0xc8..=0xcf => Decoded {
                    // BSWAP is defined for 32/64-bit registers. The undefined
                    // 16-bit form and an invalid LOCK prefix cannot prove a
                    // value. REX.B selects r8-r15; REX.R has no operand here.
                    updates_register: (!lock_prefix && (!operand16 || rex_w)).then_some((
                        (second - 0xc8) | (u8::from(rex_b) << 3),
                        constants::Operation::ByteSwap,
                        0,
                        if rex_w { 8 } else { 4 },
                    )),
                    ..Decoded::other(p - start)
                },
                0x06..=0x09
                | 0x0b
                | 0x0e
                | 0x30..=0x33
                | 0x35
                | 0x37
                | 0x77
                | 0xa0..=0xa2
                | 0xa8..=0xaa => Decoded::other(p - start),
                _ => {
                    let third_map = matches!(second, 0x38 | 0x3a);
                    if third_map {
                        if !available(code, p, 1) {
                            return Decoded::other(1);
                        }
                        p += 1;
                    }
                    let Some((end, reg, _rm, displacement)) =
                        parse_modrm(code, p, architecture, address_override)
                    else {
                        return Decoded::other(1);
                    };
                    p = end;
                    let kind = if second == 0x1f && reg == 0 {
                        InstructionKind::Nop
                    } else {
                        InstructionKind::Other
                    };
                    let mut immediate = None;
                    // SSE4a EXTRQ/INSERTQ immediate forms carry two bytes;
                    // treating them as instructions creates spurious flow.
                    if second == 0x78 && matches!(mandatory_prefix, Some(0x66 | 0xf2)) {
                        if !available(code, p, 2) {
                            return Decoded::other(1);
                        }
                        p += 2;
                    }
                    if second == 0x3a
                        || (!third_map
                            && matches!(second,
                        0x0f | 0x70..=0x73 | 0xa4 | 0xac | 0xba | 0xc2 | 0xc4..=0xc6))
                    {
                        if !available(code, p, 1) {
                            return Decoded::other(1);
                        }
                        immediate = Some(u64::from(code[p]));
                        p += 1;
                    }
                    let _ = reg;
                    Decoded {
                        kind,
                        memory_segment: segment,
                        memory_displacement: displacement,
                        immediate,
                        ..Decoded::other(p - start)
                    }
                }
            }
        }
        0x30..=0x33 => {
            let direct_register = code.get(p).is_some_and(|byte| byte >> 6 == 3);
            let Some((end, reg, rm, displacement)) =
                parse_modrm(code, p, architecture, address_override)
            else {
                return Decoded::other(1);
            };
            p = end;
            Decoded {
                kind: InstructionKind::Xor,
                arithmetic_register: direct_register.then(|| {
                    let width = if opcode & 1 == 0 {
                        1
                    } else if rex_w {
                        8
                    } else if operand16 {
                        2
                    } else {
                        4
                    };
                    let (register, extended) = if opcode & 2 == 0 {
                        (rm, rex_b)
                    } else {
                        (reg, rex_r)
                    };
                    (
                        if width == 1 {
                            byte_register(register, extended, rex_present)
                        } else {
                            register | (u8::from(extended) << 3)
                        },
                        width,
                    )
                }),
                memory_segment: segment,
                memory_displacement: displacement,
                self_compare: direct_register && reg == rm && rex_r == rex_b,
                writes_register: (direct_register && reg == rm && rex_r == rex_b).then(|| {
                    let width = if opcode & 1 == 0 {
                        1
                    } else if rex_w {
                        8
                    } else if operand16 {
                        2
                    } else {
                        4
                    };
                    let register = if width == 1 {
                        byte_register(rm, rex_b, rex_present)
                    } else {
                        rm | (u8::from(rex_b) << 3)
                    };
                    (register, 0, width)
                }),
                ..Decoded::other(p - start)
            }
        }
        0x80
        | 0x81
        | 0x82
        | 0x83
        | 0xc0
        | 0xc1
        | 0xc6
        | 0xc7
        | 0xf6
        | 0xf7
        | 0xfe
        | 0xff
        | 0x00..=0x03
        | 0x08..=0x0b
        | 0x10..=0x13
        | 0x18..=0x1b
        | 0x20..=0x23
        | 0x28..=0x2b
        | 0x38..=0x3b
        | 0x62
        | 0x63
        | 0xc4
        | 0xc5
        | 0xd8..=0xdf
        | 0x69
        | 0x6b
        | 0x84
        | 0x85
        | 0x86
        | 0x87
        | 0x88..=0x8f
        | 0xd0..=0xd3 => {
            let modrm_at = p;
            let direct_register = code.get(modrm_at).is_some_and(|byte| byte >> 6 == 3);
            let Some((end, reg, rm, displacement)) =
                parse_modrm(code, p, architecture, address_override)
            else {
                return Decoded::other(1);
            };
            p = end;
            let immediate_width = match opcode {
                0x80 | 0x82 | 0x83 | 0xc0 | 0xc1 | 0xc6 | 0x6b => 1,
                0x81 | 0xc7 | 0x69 => {
                    if operand16 && !rex_w {
                        2
                    } else {
                        4
                    }
                }
                0xf6 if reg <= 1 => 1,
                0xf7 if reg <= 1 => {
                    if operand16 && !rex_w {
                        2
                    } else {
                        4
                    }
                }
                _ => 0,
            };
            let immediate = if immediate_width != 0 {
                if !available(code, p, immediate_width) {
                    return Decoded::other(1);
                }
                let value = read_unsigned(code, p, immediate_width);
                p += immediate_width;
                Some(value)
            } else {
                None
            };
            let kind = if matches!(opcode, 0x30..=0x33) || matches!(opcode, 0x80..=0x83) && reg == 6
            {
                InstructionKind::Xor
            } else if matches!(opcode, 0x00..=0x03) || matches!(opcode, 0x80..=0x83) && reg == 0 {
                InstructionKind::Add
            } else if opcode == 0xff && matches!(reg, 2 | 3) {
                InstructionKind::Call
            } else if opcode == 0xff && matches!(reg, 4 | 5) {
                InstructionKind::Jump
            } else if matches!(opcode, 0xc0 | 0xc1 | 0xd0..=0xd3) && reg == 0 {
                InstructionKind::RotateLeft
            } else if matches!(opcode, 0xc0 | 0xc1 | 0xd0..=0xd3) && reg == 1 {
                InstructionKind::RotateRight
            } else {
                InstructionKind::Other
            };
            let rotate_imm = match opcode {
                0xc0 | 0xc1 => immediate,
                0xd0 | 0xd1 => Some(1),
                _ => None,
            };
            let compared_width = match opcode {
                0x80 | 0x82 | 0x84 | 0xf6 | 0xc6 => Some(1),
                0x81 | 0x83 | 0x85 | 0xf7 | 0xc7 => Some(if rex_w {
                    8
                } else if operand16 {
                    2
                } else {
                    4
                }),
                _ => None,
            };
            let test_register =
                matches!(opcode, 0x84 | 0x85) && direct_register && reg == rm && rex_r == rex_b;
            let compare_immediate = matches!(opcode, 0x80..=0x83) && reg == 7;
            let test_immediate = matches!(opcode, 0xf6 | 0xf7) && reg == 0;
            let signed_immediate = immediate.map(|value| {
                if opcode == 0x83 {
                    value as u8 as i8 as i64 as u64
                } else if rex_w && immediate_width == 4 {
                    value as u32 as i32 as i64 as u64
                } else {
                    value
                }
            });
            // LEA computes an address; it never reads scanned memory. Only
            // RIP-relative operands have a fully known base here. In x64 an
            // address override makes this EIP-relative with 32-bit wrapping.
            let lea_value = if opcode == 0x8d
                && architecture == Architecture::X64
                && !lock_prefix
                && code[modrm_at] >> 6 == 0
                && rm == 5
            {
                base.checked_add(p as u64)
                    .zip(displacement)
                    .map(|(next, displacement)| {
                        let address = next.wrapping_add(displacement);
                        let width = if rex_w {
                            8
                        } else if operand16 {
                            2
                        } else {
                            4
                        };
                        let address = if address_override {
                            address & 0xffff_ffff
                        } else {
                            address
                        };
                        let mask = u64::MAX >> (64 - u32::from(width) * 8);
                        (reg | (u8::from(rex_r) << 3), address & mask, width)
                    })
            } else {
                None
            };
            Decoded {
                kind,
                indirect_register: (opcode == 0xff
                    && matches!(reg, 2 | 4)
                    && direct_register
                    && !operand16)
                    .then_some(rm | (u8::from(rex_b) << 3)),
                copies_register: (direct_register && matches!(opcode, 0x88..=0x8b)).then(|| {
                    let width = if opcode & 1 == 0 {
                        1
                    } else if rex_w {
                        8
                    } else if operand16 {
                        2
                    } else {
                        4
                    };
                    let register = |value, extended| {
                        if width == 1 {
                            byte_register(value, extended, rex_present)
                        } else {
                            value | (u8::from(extended) << 3)
                        }
                    };
                    let (destination, source) = if opcode & 2 == 0 {
                        (register(rm, rex_b), register(reg, rex_r))
                    } else {
                        (register(reg, rex_r), register(rm, rex_b))
                    };
                    (destination, source, width)
                }),
                arithmetic_register: (direct_register
                    && matches!(
                        kind,
                        InstructionKind::Add
                            | InstructionKind::Xor
                            | InstructionKind::RotateLeft
                            | InstructionKind::RotateRight
                    ))
                .then(|| {
                    let width = if matches!(opcode, 0x00 | 0x02 | 0x80 | 0x82 | 0xc0 | 0xd0 | 0xd2)
                    {
                        1
                    } else if rex_w {
                        8
                    } else if operand16 {
                        2
                    } else {
                        4
                    };
                    let (register, extended) = if matches!(opcode, 0x02 | 0x03) {
                        (reg, rex_r)
                    } else {
                        (rm, rex_b)
                    };
                    (
                        if width == 1 {
                            byte_register(register, extended, rex_present)
                        } else {
                            register | (u8::from(extended) << 3)
                        },
                        width,
                    )
                }),
                flow: match kind {
                    InstructionKind::Call => Some(FlowKind::Call),
                    InstructionKind::Jump => Some(FlowKind::Jump),
                    _ => None,
                },
                memory_segment: if opcode == 0x8d { None } else { segment },
                memory_displacement: displacement,
                immediate: rotate_imm.or(immediate),
                compared_register: ((compare_immediate || test_immediate || test_register)
                    && direct_register)
                    .then_some(if compared_width == Some(1) {
                        byte_register(rm, rex_b, rex_present)
                    } else {
                        rm | (u8::from(rex_b) << 3)
                    }),
                compared_value: if compare_immediate || test_immediate {
                    signed_immediate
                } else {
                    None
                },
                compared_width,
                compared_is_test: test_immediate || test_register,
                updates_register: if direct_register
                    && !lock_prefix
                    && (matches!(opcode, 0x80 | 0x81 | 0x83) && matches!(reg, 0 | 1 | 4 | 5 | 6)
                        || matches!(opcode, 0xc0 | 0xc1 | 0xd0 | 0xd1)
                            && matches!(reg, 0 | 1 | 4 | 5 | 7))
                {
                    let width = if matches!(opcode, 0x80 | 0xc0 | 0xd0) {
                        1
                    } else if rex_w {
                        8
                    } else if operand16 {
                        2
                    } else {
                        4
                    };
                    let register = if width == 1 {
                        byte_register(rm, rex_b, rex_present)
                    } else {
                        rm | (u8::from(rex_b) << 3)
                    };
                    let operation = match kind {
                        InstructionKind::Xor => constants::Operation::Xor,
                        InstructionKind::RotateLeft => constants::Operation::RotateLeft,
                        InstructionKind::RotateRight => constants::Operation::RotateRight,
                        _ if matches!(opcode, 0xc0 | 0xc1 | 0xd0 | 0xd1) => match reg {
                            4 => constants::Operation::ShiftLeft,
                            5 => constants::Operation::ShiftRight,
                            _ => constants::Operation::ShiftArithmeticRight,
                        },
                        _ => match reg {
                            1 => constants::Operation::Or,
                            4 => constants::Operation::And,
                            5 => constants::Operation::Subtract,
                            _ => constants::Operation::Add,
                        },
                    };
                    let operand = if matches!(opcode, 0xd0 | 0xd1) {
                        Some(1)
                    } else {
                        signed_immediate
                    };
                    operand.map(|value| (register, operation, value, width))
                } else if direct_register
                    && !lock_prefix
                    && matches!(opcode, 0xf6 | 0xf7)
                    && matches!(reg, 2 | 3)
                {
                    let width = if opcode == 0xf6 {
                        1
                    } else if rex_w {
                        8
                    } else if operand16 {
                        2
                    } else {
                        4
                    };
                    let register = if width == 1 {
                        byte_register(rm, rex_b, rex_present)
                    } else {
                        rm | (u8::from(rex_b) << 3)
                    };
                    Some((
                        register,
                        if reg == 2 {
                            constants::Operation::Not
                        } else {
                            constants::Operation::Negate
                        },
                        0,
                        width,
                    ))
                } else {
                    None
                },
                writes_register: if lea_value.is_some() {
                    lea_value
                } else if matches!(opcode, 0xc6 | 0xc7) && reg == 0 && direct_register {
                    signed_immediate.zip(compared_width).map(|(value, width)| {
                        let register = if width == 1 {
                            byte_register(rm, rex_b, rex_present)
                        } else {
                            rm | (u8::from(rex_b) << 3)
                        };
                        (register, value, width)
                    })
                } else if matches!(opcode, 0x28..=0x2b)
                    && direct_register
                    && reg == rm
                    && rex_r == rex_b
                {
                    let width = if opcode & 1 == 0 {
                        1
                    } else if rex_w {
                        8
                    } else if operand16 {
                        2
                    } else {
                        4
                    };
                    let register = if width == 1 {
                        byte_register(rm, rex_b, rex_present)
                    } else {
                        rm | (u8::from(rex_b) << 3)
                    };
                    Some((register, 0, width))
                } else {
                    None
                },
                self_compare: matches!(opcode, 0x28..=0x2b | 0x39 | 0x3b)
                    && direct_register
                    && reg == rm
                    && rex_r == rex_b,
                ..Decoded::other(p - start)
            }
        }
        _ => return Decoded::other(1),
    };

    // Segment-relative absolute references are represented by the effective
    // displacement parsed from ModRM/SIB or the moffs address.
    if opcode != 0x8d && decoded.memory_segment.is_none() {
        decoded.memory_segment = segment;
    }
    decoded
}

fn is_evex_prefix(code: &[u8], p: usize) -> bool {
    if !available(code, p, 4) {
        return false;
    }
    let p0 = code[p];
    let p1 = code[p + 1];
    let map = p0 & 0x07;
    // EVEX reserves P0 bits 3:2 and requires P1 bit 2. A nonzero map byte
    // avoids consuming invalid encodings as a four-byte prefix.
    p0 & 0x0c == 0 && p1 & 0x04 != 0 && map != 0
}

// Keep AH/CH/DH/BH separate from SPL/BPL/SIL/DIL and the low-byte extended
// registers. IDs 16..19 are local proof metadata, not architectural GPR IDs.
fn byte_register(register: u8, extended: bool, rex_present: bool) -> u8 {
    if !rex_present && register >= 4 {
        register + 12
    } else {
        register | (u8::from(extended) << 3)
    }
}

fn parse_modrm(
    bytes: &[u8],
    at: usize,
    architecture: Architecture,
    address_override: bool,
) -> Option<(usize, u8, u8, Option<u64>)> {
    let modrm = *bytes.get(at)?;
    let mode = modrm >> 6;
    let reg = (modrm >> 3) & 7;
    let rm = modrm & 7;
    let addr16 = architecture == Architecture::X86 && address_override;
    let mut cursor = at + 1;
    let mut displacement = None;
    let displacement_width = if addr16 {
        match (mode, rm) {
            (0, 6) => 2,
            (1, _) => 1,
            (2, _) => 2,
            _ => 0,
        }
    } else if mode == 0 && rm == 5 {
        4
    } else if mode == 1 {
        1
    } else if mode == 2 {
        4
    } else {
        0
    };
    if !addr16 && mode != 3 && rm == 4 {
        let sib = *bytes.get(cursor)?;
        cursor += 1;
        if mode == 0 && sib & 7 == 5 {
            if !available(bytes, cursor, 4) {
                return None;
            }
            displacement = Some(read_unsigned(bytes, cursor, 4));
            cursor += 4;
            return Some((cursor, reg, rm, displacement));
        }
    }
    if displacement_width != 0 {
        if !available(bytes, cursor, displacement_width) {
            return None;
        }
        let raw = read_unsigned(bytes, cursor, displacement_width);
        let signed = match displacement_width {
            1 => (raw as u8 as i8) as i64 as u64,
            2 => (raw as u16 as i16) as i64 as u64,
            _ => (raw as u32 as i32) as i64 as u64,
        };
        displacement = Some(signed);
        cursor += displacement_width;
    }
    Some((cursor, reg, rm, displacement))
}

fn read_signed(bytes: &[u8], at: usize, width: usize) -> Option<i64> {
    if !available(bytes, at, width) {
        return None;
    }
    Some(match width {
        1 => i64::from(bytes[at] as i8),
        2 => i64::from(i16::from_le_bytes([bytes[at], bytes[at + 1]])),
        4 => i64::from(i32::from_le_bytes(bytes[at..at + 4].try_into().ok()?)),
        _ => return None,
    })
}

fn read_unsigned(bytes: &[u8], at: usize, width: usize) -> u64 {
    bytes[at..at + width]
        .iter()
        .enumerate()
        .fold(0u64, |value, (shift, byte)| {
            value | (u64::from(*byte) << (shift * 8))
        })
}

fn available(bytes: &[u8], at: usize, width: usize) -> bool {
    at.checked_add(width).is_some_and(|end| end <= bytes.len())
}

fn relative_target(base: u64, next: usize, displacement: i64) -> u64 {
    base.wrapping_add(next as u64)
        .wrapping_add(displacement as u64)
}

fn file_at(file_offset: u64, offset: u64) -> u64 {
    file_offset.saturating_add(offset)
}

fn collect_prologues(code: &[u8], analysis: &mut CodeAnalysis) {
    let file_offset = analysis.file_offset;
    let patterns: &[&[u8]] = match analysis.architecture {
        Architecture::X86 => &[&[0x55, 0x8b, 0xec], &[0x55, 0x89, 0xe5]],
        Architecture::X64 => &[&[0x55, 0x48, 0x89, 0xe5], &[0x55, 0x48, 0x8b, 0xec]],
    };
    for pattern in patterns {
        for (offset, _) in code
            .windows(pattern.len())
            .enumerate()
            .filter(|(_, w)| *w == *pattern)
        {
            push_location(
                &mut analysis.function_prologues,
                file_at(file_offset, offset as u64),
            );
        }
    }
}

fn collect_instruction_features(analysis: &mut CodeAnalysis) {
    let file_offset = analysis.file_offset;
    for instruction in &analysis.instructions {
        match instruction.kind {
            InstructionKind::SystemCall => push_location(
                &mut analysis.syscall_offsets,
                file_at(file_offset, instruction.offset),
            ),
            InstructionKind::Interrupt(0x80 | 0x2e) => push_location(
                &mut analysis.syscall_offsets,
                file_at(file_offset, instruction.offset),
            ),
            _ => {}
        }
        let displacement = instruction.memory_displacement.map(|value| value as u32);
        let peb_teb = matches!(
            (
                analysis.architecture,
                instruction.memory_segment,
                displacement,
            ),
            (Architecture::X86, Some(0x64), Some(0x30))
                | (Architecture::X64, Some(0x65), Some(0x60))
        );
        if peb_teb {
            push_location(
                &mut analysis.peb_teb_offsets,
                file_at(file_offset, instruction.offset),
            );
        }
    }
}

fn collect_decrypt_loops(analysis: &mut CodeAnalysis) {
    let file_offset = analysis.file_offset;
    // One compact allocation for all three counts. MAX_INSTRUCTIONS bounds
    // each counter well below u32::MAX, including adversarial dense code.
    let mut prefixes = Vec::with_capacity(analysis.instructions.len() + 1);
    prefixes.push([0u32; 3]);
    for instruction in &analysis.instructions {
        let [xor, rotate, transfer] = prefixes.last().copied().unwrap_or_default();
        prefixes.push([
            xor + u32::from(instruction.kind == InstructionKind::Xor),
            rotate
                + u32::from(matches!(
                    instruction.kind,
                    InstructionKind::RotateLeft | InstructionKind::RotateRight
                )),
            transfer + u32::from(instruction.flow.is_some()),
        ]);
    }
    for branch in analysis
        .instructions
        .iter()
        .filter(|i| matches!(i.flow, Some(FlowKind::Jump | FlowKind::ConditionalJump)))
    {
        let Some(target) = branch.branch_target else {
            continue;
        };
        if target >= branch.address || target < analysis.virtual_address {
            continue;
        }
        let begin = target - analysis.virtual_address;
        let Ok(begin_index) = analysis
            .instructions
            .binary_search_by_key(&begin, |item| item.offset)
        else {
            continue;
        };
        let Ok(branch_index) = analysis
            .instructions
            .binary_search_by_key(&branch.offset, |item| item.offset)
        else {
            continue;
        };
        if branch_index.saturating_sub(begin_index) > MAX_DECRYPT_LOOP_INSTRUCTIONS {
            continue;
        }
        // Do not join disconnected functions or skip an intervening transfer.
        if prefixes[branch_index][2] != prefixes[begin_index][2] {
            continue;
        }
        let has_xor = prefixes[branch_index + 1][0] > prefixes[begin_index][0];
        let has_rotate = prefixes[branch_index + 1][1] > prefixes[begin_index][1];
        if has_xor && has_rotate {
            push_location(
                &mut analysis.decrypt_loop_offsets,
                file_at(file_offset, begin),
            );
        }
    }
}

fn collect_api_hashes(analysis: &mut CodeAnalysis) {
    let file_offset = analysis.file_offset;
    let mut entries: Vec<_> = analysis
        .instructions
        .iter()
        .filter_map(|i| i.branch_target)
        .collect();
    entries.sort_unstable();
    entries.dedup();
    for (index, instruction) in analysis.instructions.iter().enumerate() {
        let constant = instruction
            .immediate
            .or(instruction.writes_register.map(|(_, v, _)| v));
        let folded = instruction.writes_register.map(|(_, v, _)| v);
        let hash_constant = [constant, folded]
            .into_iter()
            .flatten()
            .any(|v| matches!(v, 5381 | 0xedb8_8320));
        let rotate_add = instruction
            .arithmetic_register
            .zip(instruction.immediate)
            .is_some_and(|((_, width), count)| {
                if !matches!(width, 4 | 8) {
                    return false;
                }
                let bits = u64::from(width) * 8;
                let count = count & (bits - 1);
                match instruction.kind {
                    InstructionKind::RotateRight => count == 13,
                    InstructionKind::RotateLeft => count == bits - 13,
                    _ => false,
                }
            })
            && analysis.instructions[index + 1..]
                .iter()
                .take(8)
                .take_while(|i| i.flow.is_none() && entries.binary_search(&i.address).is_err())
                // Unknown instructions may overwrite the rotated value. Only
                // padding can be crossed without a complete clobber model.
                .find(|i| i.kind != InstructionKind::Nop)
                .is_some_and(|i| {
                    i.kind == InstructionKind::Add
                        && instruction.arithmetic_register.is_some()
                        && i.arithmetic_register == instruction.arithmetic_register
                });
        let variable_rotate_hash = instruction.immediate.is_none()
            && matches!(
                instruction.kind,
                InstructionKind::RotateLeft | InstructionKind::RotateRight
            )
            && instruction
                .arithmetic_register
                .is_some_and(|(_, width)| matches!(width, 4 | 8))
            && analysis.instructions[index + 1..]
                .iter()
                .enumerate()
                .take(8)
                .take_while(|(_, next)| {
                    next.flow.is_none() && entries.binary_search(&next.address).is_err()
                })
                .find(|(_, next)| next.kind != InstructionKind::Nop)
                .filter(|(_, next)| {
                    matches!(next.kind, InstructionKind::Add | InstructionKind::Xor)
                        && next.arithmetic_register == instruction.arithmetic_register
                })
                .is_some_and(|(distance, _)| {
                    backward_loop_contains(analysis, index, index + distance + 1)
                });
        if hash_constant || rotate_add || variable_rotate_hash {
            push_location(
                &mut analysis.api_hash_offsets,
                file_at(file_offset, instruction.offset),
            );
            if analysis.api_hash_offsets.len() == MAX_FEATURE_LOCATIONS {
                break;
            }
        }
    }
}

fn backward_loop_contains(analysis: &CodeAnalysis, first: usize, last: usize) -> bool {
    analysis
        .instructions
        .iter()
        .enumerate()
        .skip(last + 1)
        .take(MAX_DECRYPT_LOOP_INSTRUCTIONS)
        .find(|(_, instruction)| instruction.flow.is_some())
        .is_some_and(|(branch_index, branch)| {
            branch.flow == Some(FlowKind::ConditionalJump)
                && branch.branch_target.is_some_and(|target| {
                    target
                        .checked_sub(analysis.virtual_address)
                        .and_then(|offset| {
                            analysis
                                .instructions
                                .binary_search_by_key(&offset, |item| item.offset)
                                .ok()
                        })
                        .is_some_and(|target_index| {
                            target_index <= first
                                && target_index < branch_index
                                && branch_index - target_index <= MAX_DECRYPT_LOOP_INSTRUCTIONS
                        })
                })
        })
}

fn collect_nop_sleds(analysis: &mut CodeAnalysis) {
    let file_offset = analysis.file_offset;
    let mut run_start = None;
    let mut run_len = 0usize;
    for instruction in &analysis.instructions {
        if instruction.kind == InstructionKind::Nop {
            if run_start.is_none() {
                run_start = Some(instruction.offset);
            }
            run_len += 1;
        } else {
            if run_len >= 8 {
                push_location(
                    &mut analysis.nop_sled_offsets,
                    file_at(file_offset, run_start.unwrap_or_default()),
                );
            }
            run_start = None;
            run_len = 0;
        }
    }
    if run_len >= 8 {
        push_location(
            &mut analysis.nop_sled_offsets,
            file_at(file_offset, run_start.unwrap_or_default()),
        );
    }
}

fn add_findings(analysis: &mut CodeAnalysis) {
    let shellcode_offset = corroborated_shellcode_offset(analysis);
    let mut add = |id: &str, weight: u8, offset: u64, explanation: &str| {
        analysis.score = analysis.score.saturating_add(weight).min(100);
        analysis.findings.push(Finding {
            engine: "disasm".into(),
            rule_id: format!("disasm.{id}"),
            offset: Some(offset),
            explanation: explanation.into(),
        });
    };
    for offset in &analysis.syscall_offsets {
        add(
            "direct_syscall",
            5,
            *offset,
            "Direct system-call or legacy system interrupt instruction found in code",
        );
    }
    for offset in &analysis.peb_teb_offsets {
        add(
            "peb_teb_access",
            if shellcode_offset.is_some() { 12 } else { 0 },
            *offset,
            "Code reads a process-environment structure through a segment-relative reference; ordinary runtime code also does this, so scoring requires a correlated loader pattern",
        );
    }
    for offset in &analysis.decrypt_loop_offsets {
        add(
            "decrypt_loop",
            if shellcode_offset.is_some() { 15 } else { 0 },
            *offset,
            "Backward control flow encloses XOR and rotate operations; ordinary hashing/encoding loops also do this, so scoring requires a correlated loader pattern",
        );
    }
    for offset in &analysis.api_hash_offsets {
        add(
            "api_hashing",
            10,
            *offset,
            "Code contains constants or rotate operations associated with API-name hashing",
        );
    }
    if let Some(offset) = shellcode_offset {
        add(
            "shellcode_loader",
            20,
            offset,
            "A local code region combines process-environment access, API-name hashing and a backward transform loop",
        );
    }
    for offset in &analysis.nop_sled_offsets {
        add(
            "nop_sled",
            15,
            *offset,
            "A run of eight or more NOP instructions was found",
        );
    }
    if !analysis.peb_teb_offsets.is_empty() || !analysis.decrypt_loop_offsets.is_empty() {
        for offset in &analysis.jump_chain_offsets {
            add(
                "obfuscated_flow",
                15,
                *offset,
                "A chain of direct jump-only blocks accompanies process-environment access or a decryption loop",
            );
        }
    }
    // A routine constant-count loop is not obfuscation evidence by itself.
    let flag_proofs = analysis
        .opaque_predicates
        .iter()
        .filter(|proof| {
            analysis
                .instructions
                .binary_search_by_key(&proof.branch_address, |i| i.address)
                .is_ok_and(|index| analysis.instructions[index].branch_condition.is_some())
        })
        .count();
    if flag_proofs >= 2
        || !analysis.opaque_predicates.is_empty()
            && (!analysis.peb_teb_offsets.is_empty() || !analysis.decrypt_loop_offsets.is_empty())
    {
        let offset = analysis.opaque_predicates[0]
            .branch_address
            .checked_sub(analysis.virtual_address)
            .map(|relative| file_at(analysis.file_offset, relative))
            .unwrap_or(analysis.file_offset);
        add(
            "opaque_predicate",
            12,
            offset,
            "Repeated flag proofs or corroborated local flag/counter proofs make conditional branches statically predictable",
        );
    }
}

/// Correlate three independent code capabilities only when they occur in one
/// small region. Isolated API hashes, environment reads and transform loops
/// are all present in legitimate software and remain separate lower-confidence
/// findings.
fn corroborated_shellcode_offset(analysis: &CodeAnalysis) -> Option<u64> {
    const MAX_REGION_BYTES: u64 = 256;
    for &transform in &analysis.decrypt_loop_offsets {
        for &environment in &analysis.peb_teb_offsets {
            if transform.abs_diff(environment) > MAX_REGION_BYTES {
                continue;
            }
            if let Some(&hash) = analysis.api_hash_offsets.iter().find(|&&hash| {
                transform.abs_diff(hash) <= MAX_REGION_BYTES
                    && environment.abs_diff(hash) <= MAX_REGION_BYTES
                    && same_code_region(
                        analysis,
                        transform.min(environment).min(hash),
                        transform.max(environment).max(hash),
                    )
            }) {
                return Some(transform.min(environment).min(hash));
            }
        }
    }
    None
}

fn same_code_region(analysis: &CodeAnalysis, start: u64, end: u64) -> bool {
    let Some(first) = start.checked_sub(analysis.file_offset) else {
        return false;
    };
    let Some(last) = end.checked_sub(analysis.file_offset) else {
        return false;
    };
    let begin = analysis.instructions.partition_point(|i| i.offset < first);
    let end = analysis.instructions.partition_point(|i| i.offset < last);
    // Returns and calls separate local capabilities into different functions.
    // The transform loop's own backward branch remains valid evidence.
    analysis.instructions[begin..end]
        .iter()
        .all(|i| !matches!(i.flow, Some(FlowKind::Return | FlowKind::Call)))
}

fn push_location(locations: &mut Vec<u64>, offset: u64) {
    if locations.len() < MAX_FEATURE_LOCATIONS && !locations.contains(&offset) {
        locations.push(offset);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has(analysis: &CodeAnalysis, suffix: &str) -> bool {
        analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id.ends_with(suffix))
    }

    #[test]
    fn extracts_prologues_direct_flow_and_basic_block_complexity() {
        let code = decode_fixture(&[15, 18, 211, 191, 178, 91, 90, 90, 90, 202, 153, 202, 153]);
        let result = analyze(&code, Architecture::X64, 100, 0x1000);
        assert_eq!(result.function_prologues, [100]);
        assert!(
            result
                .cfg_edges
                .iter()
                .any(|edge| edge.kind == FlowKind::Call && edge.target == 0x100a)
        );
        assert!(!result.basic_blocks.is_empty());
        assert!(result.cyclomatic_complexity >= 1);
    }

    #[test]
    fn isolated_runtime_structure_reads_remain_visible_without_a_threat_score() {
        for (architecture, encoded) in [
            (
                Architecture::X64,
                &[63, 18, 209, 94, 127, 58, 90, 90, 90, 153][..],
            ),
            (Architecture::X86, &[62, 209, 95, 106, 90, 90, 90, 153][..]),
        ] {
            let code = decode_fixture(encoded);
            let analysis = analyze(&code, architecture, 0, 0x1000);
            assert_eq!(analysis.peb_teb_offsets, [0]);
            assert!(has(&analysis, "peb_teb_access"));
            assert_eq!(analysis.score, 0);
            assert!(!has(&analysis, "shellcode_loader"));
        }
    }

    #[test]
    fn repeated_uncorroborated_transform_loops_are_observations_not_cumulative_alerts() {
        // Synthetic register-only transform loops, masked at rest. Their
        // presence or repetition does not establish loader behavior.
        let encoded = [107, 146, 155, 154, 91, 47, 163, 153];
        let code = decode_fixture(&encoded).repeat(16);
        for architecture in [Architecture::X86, Architecture::X64] {
            let analysis = analyze(&code, architecture, 0x200, 0x1000);
            assert_eq!(analysis.decrypt_loop_offsets.len(), 16);
            assert!(has(&analysis, "decrypt_loop"));
            assert!(!has(&analysis, "shellcode_loader"));
            assert_eq!(analysis.score, 0);
        }
    }

    #[test]
    fn detects_syscalls_teb_access_hashing_decrypt_loop_and_sled() {
        let code = decode_fixture(&[
            63, 18, 209, 94, 127, 58, 90, 90, 90, 85, 95, 155, 146, 87, 217, 154, 91, 107, 154,
            177, 172, 202, 202, 202, 202, 202, 202, 202, 202,
        ]);
        let result = analyze(&code, Architecture::X64, 0x200, 0x4000);
        assert!(has(&result, "direct_syscall"));
        assert!(has(&result, "peb_teb_access"));
        assert!(has(&result, "api_hashing"));
        assert!(has(&result, "decrypt_loop"));
        assert!(has(&result, "nop_sled"));
        assert!(has(&result, "shellcode_loader"));
        assert!(result.score > 0);
    }

    #[test]
    fn analyzes_only_a_bounded_prefix_and_handles_truncated_encodings() {
        let mut bytes = vec![0; MAX_CODE_BYTES + 32];
        bytes[MAX_CODE_BYTES - 1] = 0x0f;
        let result = analyze(&bytes, Architecture::X86, 0, 0);
        assert!(result.analyzed_bytes < MAX_CODE_BYTES);
        assert!(result.analyzed_bytes > 0);
        assert!(result.truncated);
        assert!(result.instructions.len() <= MAX_INSTRUCTIONS);
    }

    #[test]
    fn x86_segment_reference_and_legacy_syscall_interrupt_are_classified() {
        let code = decode_fixture(&[62, 209, 95, 106, 90, 90, 90, 151, 218, 151, 116]);
        let result = analyze(&code, Architecture::X86, 20, 0x1000);
        assert_eq!(result.peb_teb_offsets, [20]);
        assert_eq!(result.syscall_offsets, [27, 29]);
    }

    #[test]
    fn api_hash_signals_need_a_constant_or_rotate_and_add_combination() {
        let rotate_only = decode_fixture(&[155, 146, 87]);
        assert!(!has(
            &analyze(&rotate_only, Architecture::X64, 0, 0),
            "api_hashing"
        ));

        let djb2_seed = decode_fixture(&[226, 95, 79, 90, 90]);
        assert!(has(
            &analyze(&djb2_seed, Architecture::X64, 0, 0),
            "api_hashing"
        ));
        assert!(!has(
            &analyze(&djb2_seed, Architecture::X64, 0, 0),
            "shellcode_loader"
        ));
    }

    #[test]
    fn decoder_loop_correlation_does_not_join_distant_basic_regions() {
        let mut code = decode_fixture(&[107, 146, 155, 154, 91]);
        code.extend(std::iter::repeat_n(
            0xca,
            MAX_DECRYPT_LOOP_INSTRUCTIONS + 24,
        ));
        let branch_start = code.len();
        code.push(0xb3); // masked near-jump opcode
        let displacement = -((branch_start + 5) as i32);
        code.extend(
            displacement
                .to_le_bytes()
                .into_iter()
                .map(|byte| byte ^ 0x5a),
        );

        let analysis = analyze(&code, Architecture::X64, 0, 0x1000);
        assert!(analysis.decrypt_loop_offsets.is_empty());
        assert!(!has(&analysis, "decrypt_loop"));
    }

    fn decode_fixture(encoded: &[u8]) -> Vec<u8> {
        encoded.iter().map(|byte| byte ^ 0x5a).collect()
    }
}

#[cfg(test)]
mod intelligence_tests;

#[cfg(test)]
mod iteration55_tests;
