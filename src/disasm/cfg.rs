use super::{BasicBlock, CfgEdge, CodeAnalysis, FlowKind, InstructionKind, file_at, push_location};
use std::collections::BTreeMap;

const MAX_JUMP_THREADING: usize = 32;

pub(super) fn build(analysis: &mut CodeAnalysis) {
    let instructions = &analysis.instructions;
    if instructions.is_empty() {
        return;
    }
    let base = analysis.virtual_address;
    let internal = |address: u64| {
        address.checked_sub(base).and_then(|offset| {
            instructions
                .binary_search_by_key(&offset, |i| i.offset)
                .ok()
        })
    };
    let mut boundaries = vec![0usize];
    for (index, instruction) in instructions.iter().enumerate() {
        if instruction.flow.is_some() {
            if let Some(target) = instruction.branch_target.and_then(internal) {
                boundaries.push(target);
            }
            // Returns and unresolved indirect transfers also terminate blocks.
            if index + 1 < instructions.len() {
                boundaries.push(index + 1);
            }
        }
    }
    boundaries.sort_unstable();
    boundaries.dedup();
    let mut blocks = Vec::with_capacity(boundaries.len());
    let mut instruction_blocks = vec![0; instructions.len()];
    for (block_index, &first) in boundaries.iter().enumerate() {
        let end = boundaries
            .get(block_index + 1)
            .copied()
            .unwrap_or(instructions.len());
        instruction_blocks[first..end].fill(block_index);
        let last = &instructions[end - 1];
        blocks.push(BasicBlock {
            start: instructions[first].offset,
            end: last.offset + u64::from(last.length),
            instruction_count: end - first,
            outgoing_edges: 0,
        });
        if let (Some(kind), Some(target)) = (last.flow, last.branch_target) {
            analysis.cfg_edges.push(CfgEdge {
                source: last.address,
                target,
                kind,
            });
        }
        if !matches!(last.flow, Some(FlowKind::Jump | FlowKind::Return)) && end < instructions.len()
        {
            analysis.cfg_edges.push(CfgEdge {
                source: last.address,
                target: instructions[end].address,
                kind: FlowKind::Fallthrough,
            });
        }
    }
    // E - N + 2P for the internal graph, including disconnected functions.
    // Off-section calls and branches into operands remain visible as evidence,
    // but never create invented blocks or contribute internal graph edges.
    let mut parents: Vec<usize> = (0..blocks.len()).collect();
    let mut components = blocks.len();
    let mut edges = 0usize;
    for edge in &analysis.cfg_edges {
        let (Some(source), Some(target)) = (internal(edge.source), internal(edge.target)) else {
            continue;
        };
        let source = instruction_blocks[source];
        let target = instruction_blocks[target];
        blocks[source].outgoing_edges += 1;
        edges += 1;
        let left = root(&mut parents, source);
        let right = root(&mut parents, target);
        if left != right {
            parents[left] = right;
            components -= 1;
        }
    }
    analysis.cyclomatic_complexity = (edges + 2 * components).saturating_sub(blocks.len());
    analysis.basic_blocks = blocks;
}

pub(super) fn deobfuscate(analysis: &mut CodeAnalysis) {
    let fixed_predicates: BTreeMap<_, _> = analysis
        .opaque_predicates
        .iter()
        .map(|predicate| (predicate.branch_address, predicate.taken))
        .collect();
    let mut direct_jumps: BTreeMap<_, _> = analysis
        .cfg_edges
        .iter()
        .filter(|edge| edge.kind == FlowKind::Jump)
        .map(|edge| (edge.source, edge.target))
        .collect();
    // Thread short, side-effect-free padded thunks as well as bare jumps.
    // Stop at block boundaries so branches into other instructions retain
    // their actual entry semantics. The original CFG is kept as evidence.
    for block in &analysis.basic_blocks {
        let Ok(first) = analysis
            .instructions
            .binary_search_by_key(&block.start, |i| i.offset)
        else {
            continue;
        };
        let end = first + block.instruction_count;
        let last = &analysis.instructions[end - 1];
        if block.instruction_count > 9
            || last.kind != InstructionKind::Jump
            || !analysis.instructions[first..end - 1]
                .iter()
                .all(|i| i.kind == InstructionKind::Nop)
        {
            continue;
        }
        if let Some(target) = last.branch_target {
            for instruction in &analysis.instructions[first..end - 1] {
                direct_jumps.insert(instruction.address, target);
            }
        }
    }
    analysis.deobfuscated_cfg_edges = analysis
        .cfg_edges
        .iter()
        .filter(|edge| {
            let Some(taken) = fixed_predicates.get(&edge.source) else {
                return true;
            };
            !matches!(
                (*taken, edge.kind),
                (false, FlowKind::ConditionalJump) | (true, FlowKind::Fallthrough)
            )
        })
        .cloned()
        .map(|mut edge| {
            edge.target = thread_jumps(edge.target, &direct_jumps);
            edge
        })
        .collect();
}

fn thread_jumps(target: u64, jumps: &BTreeMap<u64, u64>) -> u64 {
    let mut cursor = target;
    let mut visited = [0u64; MAX_JUMP_THREADING];
    for depth in 0..MAX_JUMP_THREADING {
        if visited[..depth].contains(&cursor) {
            // Cycles are not simplified because no unique final destination exists.
            return target;
        }
        let Some(next) = jumps.get(&cursor).copied() else {
            return cursor;
        };
        visited[depth] = cursor;
        cursor = next;
    }
    // Keep the original edge if the configured work cap is reached.
    target
}

fn root(parents: &mut [usize], mut index: usize) -> usize {
    while parents[index] != index {
        parents[index] = parents[parents[index]];
        index = parents[index];
    }
    index
}

pub(super) fn collect_jump_chains(analysis: &mut CodeAnalysis) {
    // Compute chain lengths once with iterative graph traversal. Every decoded
    // instruction is visited at most once, including cycles and huge thunk runs.
    let instructions = &analysis.instructions;
    let mut states = vec![0u8; instructions.len()];
    let mut lengths = vec![0usize; instructions.len()];
    let next: Vec<_> = instructions
        .iter()
        .map(|instruction| {
            if instruction.kind != InstructionKind::Jump {
                return None;
            }
            let offset = instruction
                .branch_target?
                .checked_sub(analysis.virtual_address)?;
            let target = instructions
                .binary_search_by_key(&offset, |i| i.offset)
                .ok()?;
            (instructions[target].kind == InstructionKind::Jump).then_some(target)
        })
        .collect();
    for start in 0..instructions.len() {
        if states[start] != 0 || next[start].is_none() {
            continue;
        }
        let mut path = Vec::new();
        let mut cursor = start;
        while states[cursor] == 0 {
            states[cursor] = 1;
            path.push(cursor);
            let Some(target) = next[cursor] else {
                break;
            };
            cursor = target;
        }
        let mut length = if states[cursor] == 2 {
            lengths[cursor]
        } else {
            0
        };
        for index in path.into_iter().rev() {
            length += 1;
            lengths[index] = length;
            states[index] = 2;
        }
        if lengths[start] >= 4 {
            push_location(
                &mut analysis.jump_chain_offsets,
                file_at(analysis.file_offset, instructions[start].offset),
            );
        }
    }
}
