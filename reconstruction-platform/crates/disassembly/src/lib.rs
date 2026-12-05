//! Bounded, read-only disassembly of x86 and x86-64 executable code.
//!
//! Function boundaries are taken from object symbols when available. Stripped
//! binaries fall back to the executable entry point; this is deliberately not
//! presented as complete function recovery.

use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter, OpKind};
use object::{
    Object, ObjectSection, ObjectSymbol, RelocationTarget, SectionKind, SymbolKind,
};
use serde::Serialize;
use std::{fs, io::Read, path::Path};
use thiserror::Error;

pub const MAX_BINARY_SIZE: u64 = 512 * 1024 * 1024;
pub const MAX_CODE_SECTION_SIZE: usize = 128 * 1024 * 1024;
pub const MAX_FUNCTIONS: usize = 4096;
const MAX_FUNCTION_SYMBOLS: usize = 32_768;
pub const MAX_FUNCTION_BYTES: usize = 1024 * 1024;
pub const MAX_INSTRUCTIONS: usize = 1_000_000;
pub const MAX_JUMP_TABLE_ENTRIES: usize = 256;
const MAX_UNWIND_SECTION_SIZE: usize = 64 * 1024 * 1024;
const MAX_FUNCTION_STARTS_DATA_SIZE: usize = 16 * 1024 * 1024;
const MAX_MACHO_LOAD_COMMANDS: usize = 4096;

#[derive(Debug, Error)]
pub enum DisassemblyError {
    #[error("cannot read executable: {0}")]
    Io(#[from] std::io::Error),
    #[error("executable exceeds the inspection limit ({limit} bytes; got {actual})")]
    TooLarge { limit: u64, actual: u64 },
    #[error("malformed or unsupported executable: {0}")]
    Parse(String),
    #[error("architecture is not supported by this disassembler: {0}")]
    UnsupportedArchitecture(String),
    #[error("executable contains no readable code sections")]
    NoCodeSections,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DisassembledInstruction {
    pub address: u64,
    pub size: u8,
    pub bytes: String,
    pub mnemonic: String,
    pub operands: String,
    pub flow: String,
    pub branch_target: Option<u64>,
    /// Absolute address of a RIP-relative memory operand, when present.
    /// This is the address of the memory slot, not the value stored there.
    pub memory_reference_address: Option<u64>,
    /// Effective addressing registers for indexed memory operands (x86/x64).
    pub memory_base_register: Option<String>,
    pub memory_index_register: Option<String>,
    pub memory_index_scale: Option<u32>,
    pub memory_displacement: Option<u64>,
    /// Destination register for LEA, used to recover a table base from prior setup.
    pub written_register: Option<String>,
    pub valid: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CodeReference {
    pub source_instruction: u64,
    pub target_address: u64,
    pub kind: String,
    pub target_function: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct IndirectControlFlowSite {
    pub instruction_address: u64,
    pub function: String,
    /// "indirect_call" or "indirect_branch".
    pub kind: String,
    pub mnemonic: String,
    pub operands: String,
    /// For RIP-relative x86/x64 operands, this identifies the memory slot only.
    /// It is not treated as the resolved call/jump destination.
    pub memory_reference_address: Option<u64>,
    /// Statically resolved register-indirect destination, when uniquely established.
    pub resolved_target_address: Option<u64>,
    /// Relocation metadata is attached only when exactly one relocation matches the slot.
    pub relocation_kind: Option<String>,
    pub relocation_target_symbol: Option<String>,
    /// Set only for a defined symbol with a known virtual address.
    pub relocation_target_address: Option<u64>,
    pub relocation_source: Option<String>,
    pub relocation_matches: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ControlFlowEdge {
    pub kind: String,
    pub target_address: Option<u64>,
    pub target_block: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BasicBlock {
    pub address: u64,
    pub end_address: u64,
    pub instruction_addresses: Vec<u64>,
    pub successors: Vec<ControlFlowEdge>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DisassembledFunction {
    pub name: String,
    pub section: String,
    pub address: u64,
    pub range_end: u64,
    pub declared_size: Option<u64>,
    pub recovered_from: String,
    pub instructions: Vec<DisassembledInstruction>,
    pub basic_blocks: Vec<BasicBlock>,
    pub references: Vec<CodeReference>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct JumpTableEntry {
    pub index: usize,
    pub entry_address: u64,
    pub raw_value: u64,
    pub target_address: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct JumpTableCandidate {
    pub instruction_address: u64,
    pub function: String,
    pub table_address: Option<u64>,
    pub index_register: String,
    pub base_register: Option<String>,
    pub entry_size: u32,
    pub entries: Vec<JumpTableEntry>,
    pub resolution: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SourceLineMapping {
    pub address: u64,
    pub file: String,
    pub line: u64,
    pub column: u64,
    pub discriminator: u64,
    pub is_statement: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DisassemblyReport {
    pub path: String,
    pub format: String,
    pub architecture: String,
    pub bitness: u32,
    pub entry_point: u64,
    pub functions: Vec<DisassembledFunction>,
    pub indirect_control_flow_sites: Vec<IndirectControlFlowSite>,
    pub jump_tables: Vec<JumpTableCandidate>,
    pub source_lines: Vec<SourceLineMapping>,
    pub decoded_instructions: usize,
    pub limitations: Vec<String>,
    /// Per-architecture reports when the input is a Mach-O universal binary.
    #[serde(default)]
    pub macho_slices: Vec<MachOSliceReport>,
}

/// A separately analyzed architecture slice from a Mach-O universal binary.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MachOSliceReport {
    pub cpu_type: i32,
    pub cpu_subtype: i32,
    pub file_offset: u64,
    pub file_size: u64,
    pub architecture: String,
    pub bitness: u32,
    pub report: Option<Box<DisassemblyReport>>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MachOFatSlice {
    cpu_type: i32,
    cpu_subtype: i32,
    offset: usize,
    size: usize,
}

#[derive(Debug, Clone)]
struct RelocationEvidence {
    address: u64,
    kind: String,
    target_symbol: Option<String>,
    target_address: Option<u64>,
    source: String,
}

#[derive(Debug, Clone)]
struct FunctionCandidate {
    name: String,
    address: u64,
    declared_size: Option<u64>,
    recovered_from: String,
}

fn collect_function_symbols<'data, S, I>(
    symbols: I,
    output: &mut Vec<FunctionCandidate>,
)
where
    S: ObjectSymbol<'data>,
    I: Iterator<Item = S>,
{
    for symbol in symbols {
        if output.len() >= MAX_FUNCTION_SYMBOLS {
            break;
        }
        if symbol.kind() != SymbolKind::Text || symbol.is_undefined() {
            continue;
        }
        output.push(FunctionCandidate {
            name: symbol.name().unwrap_or("<unnamed-function>").to_owned(),
            address: symbol.address(),
            declared_size: (symbol.size() > 0).then_some(symbol.size()),
            recovered_from: "symbol_table".to_owned(),
        });
    }
}

fn build_control_flow(instructions: &[DisassembledInstruction]) -> Vec<BasicBlock> {
    build_control_flow_with_jump_targets(instructions, &std::collections::HashMap::new())
}

fn build_control_flow_with_jump_targets(
    instructions: &[DisassembledInstruction],
    jump_targets: &std::collections::HashMap<u64, Vec<u64>>,
) -> Vec<BasicBlock> {
    use std::collections::{BTreeSet, HashMap};

    if instructions.is_empty() {
        return Vec::new();
    }

    let instruction_indices = instructions
        .iter()
        .enumerate()
        .map(|(index, instruction)| (instruction.address, index))
        .collect::<HashMap<_, _>>();
    let mut leaders = BTreeSet::from([0usize]);

    for (index, instruction) in instructions.iter().enumerate() {
        if let Some(target) = instruction.branch_target {
            if let Some(target_index) = instruction_indices.get(&target) {
                leaders.insert(*target_index);
            }
        }
        if let Some(targets) = jump_targets.get(&instruction.address) {
            for target in targets {
                if let Some(target_index) = instruction_indices.get(target) {
                    leaders.insert(*target_index);
                }
            }
        }
        if index + 1 < instructions.len() {
            let next = &instructions[index + 1];
            let contiguous = instruction.address.saturating_add(u64::from(instruction.size))
                == next.address;
            if !contiguous
                || matches!(
                    instruction.flow.as_str(),
                    "ConditionalBranch" | "UnconditionalBranch" | "IndirectBranch" | "Return"
                )
            {
                leaders.insert(index + 1);
            }
        }
    }

    let leader_indices = leaders.into_iter().collect::<Vec<_>>();
    let mut blocks = Vec::with_capacity(leader_indices.len());
    let mut block_by_address = HashMap::new();

    for (block_index, start_index) in leader_indices.iter().copied().enumerate() {
        let end_index = leader_indices
            .get(block_index + 1)
            .copied()
            .unwrap_or(instructions.len());
        let block_instructions = &instructions[start_index..end_index];
        let first = &block_instructions[0];
        let last = block_instructions.last().expect("non-empty basic block");
        let end_address = last.address.saturating_add(u64::from(last.size));
        block_by_address.insert(first.address, block_index);
        blocks.push(BasicBlock {
            address: first.address,
            end_address,
            instruction_addresses: block_instructions
                .iter()
                .map(|instruction| instruction.address)
                .collect(),
            successors: Vec::new(),
        });
    }

    for block_index in 0..blocks.len() {
        let last_address = *blocks[block_index]
            .instruction_addresses
            .last()
            .expect("non-empty basic block");
        let last_index = instruction_indices[&last_address];
        let instruction = &instructions[last_index];
        let fallthrough = blocks.get(block_index + 1).and_then(|next| {
            (blocks[block_index].end_address == next.address).then_some(next.address)
        });
        let mut edges = Vec::new();

        let mut add_edge = |kind: &str, target: Option<u64>| {
            let target_block = target.and_then(|address| {
                block_by_address.get(&address).map(|_| address)
            });
            edges.push(ControlFlowEdge {
                kind: kind.to_owned(),
                target_address: target,
                target_block,
            });
        };

        match instruction.flow.as_str() {
            "ConditionalBranch" => {
                if let Some(target) = instruction.branch_target {
                    add_edge("conditional", Some(target));
                } else {
                    add_edge("conditional_indirect", None);
                }
                if let Some(target) = fallthrough {
                    add_edge("fallthrough", Some(target));
                }
            }
            "UnconditionalBranch" => {
                add_edge("unconditional", instruction.branch_target);
            }
            "IndirectBranch" => {
                if let Some(target) = instruction.branch_target {
                    add_edge("indirect_resolved", Some(target));
                } else if let Some(targets) = jump_targets.get(&instruction.address) {
                    for target in targets {
                        add_edge("jump_table", Some(*target));
                    }
                } else {
                    add_edge("indirect", None);
                }
            }
            "Return" => {}
            _ => {
                if let Some(target) = fallthrough {
                    add_edge("fallthrough", Some(target));
                }
            }
        }

        edges.sort_by(|left, right| {
            (left.kind.as_str(), left.target_address)
                .cmp(&(right.kind.as_str(), right.target_address))
        });
        edges.dedup_by(|left, right| {
            left.kind == right.kind && left.target_address == right.target_address
        });
        blocks[block_index].successors = edges;
    }

    blocks
}

fn attach_references(functions: &mut [DisassembledFunction]) {
    let mut entries = functions
        .iter()
        .map(|function| (function.address, function.name.clone()))
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry.0);

    for function in functions {
        for instruction in &function.instructions {
            let Some(target_address) = instruction.branch_target else {
                continue;
            };
            let target_function = entries
                .binary_search_by_key(&target_address, |(address, _)| *address)
                .ok()
                .and_then(|index| entries.get(index))
                .map(|(_, name)| name.clone());
            function.references.push(CodeReference {
                source_instruction: instruction.address,
                target_address,
                kind: instruction.flow.clone(),
                target_function,
            });
        }
        function.references.sort_by_key(|reference| {
            (reference.source_instruction, reference.target_address)
        });
        function.references.dedup_by(|left, right| {
            left.source_instruction == right.source_instruction
                && left.target_address == right.target_address
                && left.kind == right.kind
        });
    }
}

fn decode_x86_recursive(
    bitness: u32,
    code: &[u8],
    address: u64,
    instruction_budget: usize,
) -> (Vec<DisassembledInstruction>, bool, Vec<u64>) {
    decode_x86_recursive_with_entries(bitness, code, address, &[], &[address], instruction_budget)
}

fn decode_x86_recursive_with_entries(
    bitness: u32,
    code: &[u8],
    address: u64,
    predecoded: &[DisassembledInstruction],
    additional_entries: &[u64],
    instruction_budget: usize,
) -> (Vec<DisassembledInstruction>, bool, Vec<u64>) {
    use std::collections::{BTreeMap, BTreeSet};

    let code_end = address.saturating_add(code.len() as u64);
    let mut pending = additional_entries
        .iter()
        .copied()
        .filter(|entry| *entry >= address && *entry < code_end)
        .collect::<BTreeSet<_>>();
    if predecoded.is_empty() && pending.is_empty() {
        pending.insert(address);
    }
    let mut decoded = predecoded
        .iter()
        .cloned()
        .map(|instruction| (instruction.address, instruction))
        .collect::<BTreeMap<_, _>>();
    let initial_instruction_count = decoded.len();
    let mut call_targets = BTreeSet::new();
    let mut formatter = IntelFormatter::new();

    while let Some(current_address) = pending.pop_first() {
        if decoded.contains_key(&current_address) {
            continue;
        }
        if decoded.len().saturating_sub(initial_instruction_count) >= instruction_budget
            || current_address < address
            || current_address >= code_end
        {
            pending.insert(current_address);
            break;
        }

        let offset = (current_address - address) as usize;
        let mut decoder = Decoder::with_ip(
            bitness,
            &code[offset..],
            current_address,
            DecoderOptions::NONE,
        );
        if !decoder.can_decode() {
            continue;
        }

        let instruction = decoder.decode();
        let size = instruction.len();
        if size == 0 {
            continue;
        }
        let next_address = current_address.saturating_add(size as u64);
        if next_address > code_end {
            continue;
        }

        let mut formatted = String::new();
        formatter.format(&instruction, &mut formatted);
        let mut parts = formatted.splitn(2, char::is_whitespace);
        let mnemonic = parts.next().unwrap_or_default().to_owned();
        let operands = parts.next().unwrap_or_default().trim().to_owned();
        let branch_target = match instruction.op0_kind() {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                Some(instruction.near_branch_target())
            }
            _ => None,
        };
        let flow = format!("{:?}", instruction.flow_control());
        let raw = &code[offset..offset + size];
        let memory_operand_index = (0..instruction.op_count())
            .find(|operand| instruction.op_kind(*operand) == OpKind::Memory);
        let memory_reference_address = memory_operand_index
            .filter(|_| instruction.is_ip_rel_memory_operand())
            .map(|_| instruction.ip_rel_memory_address());
        let memory_base_register = memory_operand_index
            .map(|_| format!("{:?}", instruction.memory_base()))
            .filter(|register| register != "None");
        let memory_index_register = memory_operand_index
            .map(|_| format!("{:?}", instruction.memory_index()))
            .filter(|register| register != "None");
        let memory_index_scale = memory_operand_index
            .filter(|_| instruction.memory_index() != iced_x86::Register::None)
            .map(|_| instruction.memory_index_scale());
        let memory_displacement = memory_operand_index.map(|_| instruction.memory_displacement64());
        let written_register = (instruction.mnemonic() == iced_x86::Mnemonic::Lea
            && instruction.op0_kind() == OpKind::Register)
            .then(|| format!("{:?}", instruction.op0_register()));

        decoded.insert(
            current_address,
            DisassembledInstruction {
                address: current_address,
                size: size as u8,
                bytes: raw.iter().map(|byte| format!("{byte:02X}")).collect(),
                mnemonic,
                operands,
                flow: flow.clone(),
                branch_target,
                memory_reference_address,
                memory_base_register,
                memory_index_register,
                memory_index_scale,
                memory_displacement,
                written_register,
                valid: !instruction.is_invalid(),
            },
        );

        match flow.as_str() {
            "Call" => {
                if let Some(target) = branch_target {
                    call_targets.insert(target);
                }
                if next_address < code_end {
                    pending.insert(next_address);
                }
            }
            "ConditionalBranch" => {
                if let Some(target) = branch_target.filter(|target| *target >= address && *target < code_end) {
                    pending.insert(target);
                }
                if next_address < code_end {
                    pending.insert(next_address);
                }
            }
            "UnconditionalBranch" => {
                if let Some(target) = branch_target.filter(|target| *target >= address && *target < code_end) {
                    pending.insert(target);
                }
            }
            "IndirectBranch" | "Return" | "Exception" => {}
            _ => {
                if next_address < code_end {
                    pending.insert(next_address);
                }
            }
        }
    }

    let truncated = !pending.is_empty();
    (
        decoded.into_values().collect(),
        truncated,
        call_targets.into_iter().collect(),
    )
}

/// Bounded ARMv7/Thumb recursive control-flow decoding.
///
/// Direct branches are followed in the current or explicitly exchanged ISA state.
/// Register-indirect branches are recorded as terminal edges; their targets are not guessed.

fn classify_armv7_indirect_transfer(mnemonic: &str, operands: &str) -> (bool, bool) {
    let mnemonic = mnemonic.to_ascii_lowercase();
    let operands = operands.to_ascii_lowercase();
    let first_operand = operands.split(',').next().unwrap_or_default().trim();
    let writes_pc = first_operand == "pc"
        && matches!(
            mnemonic.as_str(),
            "mov" | "movs" | "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh"
                | "add" | "adds" | "sub" | "subs" | "rsb" | "rsbs"
                | "orr" | "orrs" | "eor" | "eors" | "bic" | "bics"
        );
    let register_list_transfer = matches!(mnemonic.as_str(), "pop")
        || mnemonic.starts_with("ldm");
    let list_contains_pc = register_list_transfer
        && operands.split(|character: char| !character.is_ascii_alphanumeric())
            .any(|token| token == "pc");
    let table_branch = mnemonic == "tbb" || mnemonic == "tbh";
    let bx = mnemonic == "bx" || mnemonic == "bxj";
    let is_return = (bx && matches!(first_operand, "lr" | "r14"))
        || (writes_pc && operands.split(',').skip(1).any(|operand| {
            matches!(operand.trim(), "lr" | "r14")
        }))
        || (list_contains_pc
            && (mnemonic == "pop"
                || (mnemonic.starts_with("ldm")
                    && first_operand.trim_start_matches('{').starts_with("sp"))));
    (bx || writes_pc || list_contains_pc || table_branch, is_return)
}

fn parse_arm_register(operand: &str) -> Option<u8> {
    let token = operand.trim().trim_end_matches('!').to_ascii_lowercase();
    match token.as_str() {
        "sp" => Some(13),
        "lr" => Some(14),
        "pc" => Some(15),
        _ => token.strip_prefix('r')?.parse::<u8>().ok().filter(|register| *register <= 15),
    }
}

fn split_arm_operands(operands: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0u32;
    let mut start = 0usize;
    for (index, character) in operands.char_indices() {
        match character {
            '[' | '{' | '(' => depth = depth.saturating_add(1),
            ']' | '}' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(operands[start..index].trim().to_owned());
                start = index + character.len_utf8();
            }
            _ => {}
        }
    }
    if start <= operands.len() {
        let last = operands[start..].trim();
        if !last.is_empty() {
            parts.push(last.to_owned());
        }
    }
    parts
}

fn parse_arm_immediate(operand: &str) -> Option<i64> {
    let token = operand.trim().trim_start_matches('#').replace('_', "");
    if let Some(hex) = token.strip_prefix("-0x").or_else(|| token.strip_prefix("-0X")) {
        return i64::from_str_radix(hex, 16).ok()?.checked_neg();
    }
    let token = token.strip_prefix('+').unwrap_or(&token);
    if let Some(hex) = token.strip_prefix("0x").or_else(|| token.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        token.parse::<i64>().ok()
    }
}

fn read_arm_literal_word(literal_sections: &[(u64, &[u8])], address: u64) -> Option<u64> {
    for (section_address, data) in literal_sections {
        let Some(relative_offset) = address.checked_sub(*section_address) else { continue };
        let Ok(offset) = usize::try_from(relative_offset) else { continue };
        let Some(end) = offset.checked_add(4) else { continue };
        let Some(bytes) = data.get(offset..end) else { continue };
        return Some(u64::from(u32::from_le_bytes(bytes.try_into().ok()?)));
    }
    None
}

fn resolve_arm_memory_word(
    instruction: &DisassembledInstruction,
    operand: &str,
    literal_sections: &[(u64, &[u8])],
    instructions: &std::collections::BTreeMap<u64, DisassembledInstruction>,
    thumb: bool,
    depth: u8,
) -> Option<u64> {
    let inner = operand.trim().strip_prefix('[')?.split(']').next()?;
    let parts = split_arm_operands(inner);
    let base_register = parse_arm_register(parts.first()?);
    let base_value = match base_register? {
        15 => {
            let pc = instruction.address.checked_add(if thumb { 4 } else { 8 })?;
            if thumb { pc & !3 } else { pc }
        }
        register => resolve_arm_register_value(
            instructions,
            instruction.address,
            &format!("r{register}"),
            literal_sections,
            thumb,
            depth.saturating_add(1),
        )?,
    };
    let displacement = parts.get(1).and_then(|part| parse_arm_immediate(part)).unwrap_or(0);
    let address = base_value.checked_add_signed(displacement)?;
    read_arm_literal_word(literal_sections, address)
}

fn resolve_arm_operand_value(
    instruction: &DisassembledInstruction,
    operand: &str,
    literal_sections: &[(u64, &[u8])],
    instructions: &std::collections::BTreeMap<u64, DisassembledInstruction>,
    thumb: bool,
    depth: u8,
) -> Option<u64> {
    if depth > 8 {
        return None;
    }
    if let Some(immediate) = parse_arm_immediate(operand) {
        return u64::try_from(immediate).ok();
    }
    if let Some(register) = parse_arm_register(operand) {
        return resolve_arm_register_value(
            instructions,
            instruction.address,
            &format!("r{register}"),
            literal_sections,
            thumb,
            depth.saturating_add(1),
        );
    }
    if operand.trim_start().starts_with('[') {
        return resolve_arm_memory_word(
            instruction,
            operand,
            literal_sections,
            instructions,
            thumb,
            depth.saturating_add(1),
        );
    }
    None
}

fn resolve_arm_register_value(
    instructions: &std::collections::BTreeMap<u64, DisassembledInstruction>,
    before_address: u64,
    register: &str,
    literal_sections: &[(u64, &[u8])],
    thumb: bool,
    depth: u8,
) -> Option<u64> {
    if depth > 8 {
        return None;
    }
    let wanted = parse_arm_register(register)?;
    let mut expected_address = before_address;
    for (_, previous) in instructions.range(..before_address).rev().take(16) {
        if previous.address.checked_add(u64::from(previous.size))? != expected_address
            || previous.flow != "Next"
            || !previous.valid
        {
            break;
        }
        expected_address = previous.address;
        let operands = split_arm_operands(&previous.operands);
        let Some(destination) = operands.first().and_then(|part| parse_arm_register(part)) else {
            continue;
        };
        if destination != wanted {
            continue;
        }
        let mnemonic = previous.mnemonic.to_ascii_lowercase();
        return match mnemonic.as_str() {
            "mov" | "movs" | "movw" => {
                let source = operands.get(1)?;
                if mnemonic == "movw" {
                    let value = parse_arm_immediate(source)?;
                    Some((value as u64) & 0xffff)
                } else {
                    resolve_arm_operand_value(
                        previous, source, literal_sections, instructions, thumb, depth + 1,
                    )
                }
            }
            "movt" => {
                let upper = u64::try_from(parse_arm_immediate(operands.get(1)?)?).ok()? & 0xffff;
                let lower = resolve_arm_register_value(
                    instructions, previous.address, register, literal_sections, thumb, depth + 1,
                )? & 0xffff;
                Some((upper << 16) | lower)
            }
            "adr" => {
                let source = operands.get(1)?;
                parse_arm_immediate(source).and_then(|value| u64::try_from(value).ok())
            }
            "add" | "adds" | "sub" | "subs" => {
                let base = resolve_arm_operand_value(
                    previous, operands.get(1)?, literal_sections, instructions, thumb, depth + 1,
                )?;
                let offset = parse_arm_immediate(operands.get(2)?)?;
                if mnemonic.starts_with("sub") {
                    base.checked_sub(u64::try_from(offset).ok()?)
                } else {
                    base.checked_add(u64::try_from(offset).ok()?)
                }
            }
            "ldr" => resolve_arm_memory_word(
                previous, operands.get(1)?, literal_sections, instructions, thumb, depth + 1,
            ),
            "cmp" | "cmn" | "tst" | "teq" | "str" | "strb" | "strh" => continue,
            _ => None,
        };
    }
    None
}

fn resolve_arm_register_value_across_blocks(
    instructions: &std::collections::BTreeMap<u64, DisassembledInstruction>,
    before_address: u64,
    register: &str,
    literal_sections: &[(u64, &[u8])],
    thumb: bool,
    depth: u8,
    visited: &mut std::collections::HashSet<u64>,
) -> Option<u64> {
    if depth >= 8 || !visited.insert(before_address) {
        return None;
    }
    if let Some(value) = resolve_arm_register_value(
        instructions, before_address, register, literal_sections, thumb, depth,
    ) {
        visited.remove(&before_address);
        return Some(value);
    }

    let wanted = parse_arm_register(register)?;
    let mut block_start = before_address;
    let mut expected_address = before_address;
    let mut found_definition = false;
    for (_, previous) in instructions.range(..before_address).rev().take(16) {
        if previous.address.checked_add(u64::from(previous.size))? != expected_address
            || previous.flow != "Next"
            || !previous.valid
        {
            break;
        }
        expected_address = previous.address;
        block_start = previous.address;
        if split_arm_operands(&previous.operands)
            .first()
            .and_then(|part| parse_arm_register(part)) == Some(wanted)
        {
            found_definition = true;
            break;
        }
    }
    // An unsupported write in this block is a hard barrier: never carry an
    // older value through a definition we cannot model.
    if found_definition {
        visited.remove(&before_address);
        return None;
    }

    let mut predecessors = Vec::new();
    for candidate in instructions.values() {
        let end = candidate.address.checked_add(u64::from(candidate.size));
        let fallthrough = end == Some(block_start)
            && candidate.flow == "ConditionalBranch";
        let taken = candidate.branch_target == Some(block_start)
            && matches!(
                candidate.flow.as_str(),
                "UnconditionalBranch" | "ConditionalBranch" | "IndirectBranch"
            );
        if (fallthrough || taken) && candidate.valid {
            predecessors.push(candidate.address);
            if predecessors.len() > 16 {
                visited.remove(&before_address);
                return None;
            }
        }
    }
    if predecessors.is_empty() {
        visited.remove(&before_address);
        return None;
    }

    let mut agreed = None;
    for predecessor in predecessors {
        let value = resolve_arm_register_value_across_blocks(
            instructions,
            predecessor,
            register,
            literal_sections,
            thumb,
            depth + 1,
            visited,
        );
        let Some(value) = value else {
            visited.remove(&before_address);
            return None;
        };
        if agreed.is_some_and(|existing| existing != value) {
            visited.remove(&before_address);
            return None;
        }
        agreed = Some(value);
    }
    visited.remove(&before_address);
    agreed
}

fn resolve_arm_indirect_target(
    instruction: &DisassembledInstruction,
    literal_sections: &[(u64, &[u8])],
    instructions: &std::collections::BTreeMap<u64, DisassembledInstruction>,
    thumb: bool,
) -> Option<u64> {
    let operands = split_arm_operands(&instruction.operands);
    let mnemonic = instruction.mnemonic.to_ascii_lowercase();
    match mnemonic.as_str() {
        "bx" | "bxj" | "blx" => resolve_arm_operand_value(
            instruction, operands.first()?, literal_sections, instructions, thumb, 0,
        ),
        "mov" | "movs" => resolve_arm_operand_value(
            instruction, operands.get(1)?, literal_sections, instructions, thumb, 0,
        ),
        "add" | "adds" | "sub" | "subs" => {
            let base = resolve_arm_operand_value(
                instruction, operands.get(1)?, literal_sections, instructions, thumb, 0,
            )?;
            let offset = u64::try_from(parse_arm_immediate(operands.get(2)?)?).ok()?;
            if mnemonic.starts_with("sub") { base.checked_sub(offset) } else { base.checked_add(offset) }
        }
        "ldr" => resolve_arm_memory_word(
            instruction, operands.get(1)?, literal_sections, instructions, thumb, 0,
        ),
        _ => None,
    }
}

#[cfg(test)]
fn decode_armv7_recursive(
    code: &[u8],
    address: u64,
    thumb: bool,
    instruction_budget: usize,
) -> (Vec<DisassembledInstruction>, bool, Vec<u64>) {
    let literal_sections = [(address, code)];
    decode_armv7_recursive_with_literals(code, address, &literal_sections, thumb, instruction_budget)
}

fn collect_arm_literal_sections<'data>(
    file: &object::File<'data>,
    code_sections: &[(String, u64, &'data [u8])],
    limitations: &mut Vec<String>,
) -> Vec<(u64, &'data [u8])> {
    const MAX_LITERAL_SECTION_SIZE: usize = 128 * 1024 * 1024;
    const MAX_LITERAL_TOTAL_SIZE: usize = 256 * 1024 * 1024;
    const MAX_LITERAL_SECTIONS: usize = 256;

    let mut literal_sections = code_sections
        .iter()
        .map(|(_, address, data)| (*address, *data))
        .collect::<Vec<_>>();
    let mut total_size = 0usize;
    let mut additional_sections = 0usize;
    let mut reported_unreadable = false;
    let mut reported_budget = false;
    for section in file.sections() {
        if !matches!(section.kind(), SectionKind::Data | SectionKind::ReadOnlyData) {
            continue;
        }
        let Ok(data) = section.data() else {
            if !reported_unreadable {
                limitations.push("skipped unreadable ARM literal-data sections".to_owned());
                reported_unreadable = true;
            }
            continue;
        };
        if data.is_empty() {
            continue;
        }
        let next_total = total_size.saturating_add(data.len());
        if data.len() > MAX_LITERAL_SECTION_SIZE
            || next_total > MAX_LITERAL_TOTAL_SIZE
            || additional_sections >= MAX_LITERAL_SECTIONS
        {
            if !reported_budget {
                limitations.push("skipped additional ARM literal-data sections after reaching the bounded section budget".to_owned());
                reported_budget = true;
            }
            continue;
        }
        total_size = next_total;
        additional_sections += 1;
        literal_sections.push((section.address(), data));
    }
    literal_sections.sort_by_key(|(address, _)| *address);
    literal_sections
}

fn decode_armv7_recursive_with_literals(
    code: &[u8],
    address: u64,
    literal_sections: &[(u64, &[u8])],
    thumb: bool,
    instruction_budget: usize,
) -> (Vec<DisassembledInstruction>, bool, Vec<u64>) {
    use std::collections::{BTreeMap, BTreeSet};
    use yaxpeax_arch::{Decoder as YaxDecoder, U8Reader};
    use yaxpeax_arm::armv7::{InstDecoder, Opcode, Operand};

    let code_end = address.saturating_add(code.len() as u64);
    let mut pending = BTreeSet::from([(address, thumb)]);
    let mut decoded = BTreeMap::<u64, DisassembledInstruction>::new();
    let mut call_targets = BTreeSet::new();
    let mut budget_exhausted = false;

    while let Some((current_address, current_thumb)) = pending.pop_first() {
        if decoded.contains_key(&current_address)
            || current_address < address
            || current_address >= code_end
        {
            continue;
        }
        if decoded.len() >= instruction_budget {
            budget_exhausted = true;
            break;
        }

        let offset = (current_address - address) as usize;
        let remaining = &code[offset..];
        let decoder = if current_thumb {
            InstDecoder::default_thumb()
        } else {
            InstDecoder::default()
        };
        let mut reader = U8Reader::new(remaining);
        let instruction = match decoder.decode(&mut reader) {
            Ok(instruction) => instruction,
            Err(_) => {
                let size = if current_thumb {
                    let halfword = remaining.get(..2)
                        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]));
                    if halfword.is_some_and(|word| word >> 11 >= 0b11101) { 4 } else { 2 }
                } else {
                    4
                };
                let Some(raw) = remaining.get(..size.min(remaining.len())) else { continue };
                let value = raw.iter().enumerate().fold(0u32, |acc, (index, byte)| {
                    acc | (u32::from(*byte) << (index * 8))
                });
                let next_address = current_address.saturating_add(raw.len() as u64);
                decoded.insert(current_address, DisassembledInstruction {
                    address: current_address,
                    size: raw.len() as u8,
                    bytes: raw.iter().map(|byte| format!("{byte:02X}")).collect(),
                    mnemonic: if current_thumb { ".hword" } else { ".word" }.to_owned(),
                    operands: format!("0x{value:0width$X}", width = raw.len() * 2),
                    flow: "Next".to_owned(),
                    branch_target: None,
                    memory_reference_address: None,
                    memory_base_register: None,
                    memory_index_register: None,
                    memory_index_scale: None,
                    memory_displacement: None,
                    written_register: None,
                    valid: false,
                });
                if next_address < code_end {
                    pending.insert((next_address, current_thumb));
                }
                continue;
            }
        };
        let size = if current_thumb {
            if instruction.wide { 4usize } else { 2usize }
        } else {
            4usize
        };
        let Some(raw) = remaining.get(..size) else { continue };
        let next_address = current_address.saturating_add(size as u64);
        let branch_operand = instruction.operands.iter().find_map(|operand| match operand {
            Operand::BranchOffset(value) => Some((true, *value)),
            Operand::BranchThumbOffset(value) => Some((false, *value)),
            _ => None,
        });
        let is_direct_blx = instruction.opcode == Opcode::BLX && branch_operand.is_some();
        let direct_displacement = branch_operand.map(|(arm_scaled, value)| {
            if arm_scaled {
                i64::from(value) * 4
            } else if current_thumb {
                // Thumb BLX immediate uses Align(PC, 4), unlike B/BL which use PC + 4.
                // At a halfword address ending in 2, the aligned PC is current + 2.
                let pc_bias = if current_address & 2 == 0 { 4 } else { 2 };
                pc_bias + i64::from(value) * 2
            } else {
                // A32 BLX immediate is already shifted by one in the decoder and uses PC + 8.
                8 + i64::from(value)
            }
        });
        let is_register_blx = instruction.opcode == Opcode::BLX && direct_displacement.is_none();
        let text = instruction.to_string();
        let mut parts = text.splitn(2, char::is_whitespace);
        let mnemonic = parts.next().unwrap_or_default().to_owned();
        let operands = parts.next().unwrap_or_default().trim().to_owned();
        let is_call = instruction.opcode == Opcode::BL
            || is_direct_blx
            || is_register_blx
            || mnemonic.eq_ignore_ascii_case("bl")
            || mnemonic.eq_ignore_ascii_case("blx");
        let direct_target_thumb = if is_direct_blx { !current_thumb } else { current_thumb };
        let mut branch_target = direct_displacement
            .and_then(|displacement| current_address.checked_add_signed(displacement))
            .map(|target| if direct_target_thumb { target & !1 } else { target & !3 });
        let is_conditional = instruction.opcode == Opcode::CBZ
            || instruction.opcode == Opcode::CBNZ
            || (instruction.opcode == Opcode::B
                && instruction.condition != yaxpeax_arm::armv7::ConditionCode::AL);
        let is_branch = instruction.opcode == Opcode::B && !is_call;
        let (classified_indirect_transfer, text_return) =
            classify_armv7_indirect_transfer(&mnemonic, &operands);
        let is_indirect_transfer = classified_indirect_transfer || is_register_blx;
        let bx_register = instruction.operands.iter().find_map(|operand| {
            if let Operand::Reg(register) = operand { Some(register.number()) } else { None }
        });
        let is_return = text_return
            || ((instruction.opcode == Opcode::BX || instruction.opcode == Opcode::BXJ)
                && bx_register == Some(14));
        let mut branch_target_thumb = direct_target_thumb;
        if branch_target.is_none() && is_indirect_transfer && !is_return {
            let current = DisassembledInstruction {
                address: current_address,
                size: size as u8,
                bytes: raw.iter().map(|byte| format!("{byte:02X}")).collect(),
                mnemonic: mnemonic.clone(),
                operands: operands.clone(),
                flow: "Next".to_owned(),
                branch_target: None,
                memory_reference_address: None,
                memory_base_register: None,
                memory_index_register: None,
                memory_index_scale: None,
                memory_displacement: None,
                written_register: None,
                valid: true,
            };
            if let Some(raw_target) = resolve_arm_indirect_target(
                &current, literal_sections, &decoded, current_thumb,
            ) {
                branch_target_thumb = raw_target & 1 != 0;
                branch_target = Some(if branch_target_thumb {
                    raw_target & !1
                } else {
                    raw_target & !3
                });
            }
        }
        let is_indirect_branch = is_indirect_transfer && !is_return && !is_call;

        let flow = if is_return {
            "Return"
        } else if is_call {
            "Call"
        } else if is_indirect_branch {
            "IndirectBranch"
        } else if is_conditional {
            "ConditionalBranch"
        } else if is_branch {
            "UnconditionalBranch"
        } else {
            "Next"
        };

        decoded.insert(current_address, DisassembledInstruction {
            address: current_address,
            size: size as u8,
            bytes: raw.iter().map(|byte| format!("{byte:02X}")).collect(),
            mnemonic,
            operands,
            flow: flow.to_owned(),
            branch_target,
            memory_reference_address: None,
            memory_base_register: None,
            memory_index_register: None,
            memory_index_scale: None,
            memory_displacement: None,
            written_register: None,
            valid: true,
        });

        if is_call {
            if let Some(target) = branch_target {
                let target = if branch_target_thumb { target | 1 } else { target & !1 };
                call_targets.insert(target);
            }
            if next_address < code_end {
                pending.insert((next_address, current_thumb));
            }
        } else if is_return {
            // Returns through LR/stack are terminal unless a concrete value is proven.
        } else if is_indirect_branch {
            if let Some(target) = branch_target.filter(|target| *target >= address && *target < code_end) {
                pending.insert((target, branch_target_thumb));
            }
        } else if is_branch || is_conditional {
            if let Some(target) = branch_target.filter(|target| *target >= address && *target < code_end) {
                pending.insert((target, current_thumb));
            }
            if is_conditional && next_address < code_end {
                pending.insert((next_address, current_thumb));
            }
        } else if next_address < code_end {
            pending.insert((next_address, current_thumb));
        }
    }

    // The initial recursive walk may reach an indirect branch before all of
    // its predecessor blocks have been decoded. Retry unresolved BX/BLX
    // register targets once the bounded instruction map is complete.
    let unresolved: Vec<_> = decoded
        .values()
        .filter(|instruction| {
            instruction.branch_target.is_none()
                && matches!(instruction.flow.as_str(), "IndirectBranch" | "Call")
                && matches!(
                    instruction.mnemonic.to_ascii_lowercase().as_str(),
                    "bx" | "bxj" | "blx"
                )
        })
        .cloned()
        .collect();
    for instruction in unresolved {
        let Some(register) = split_arm_operands(&instruction.operands)
            .first()
            .and_then(|operand| parse_arm_register(operand))
        else {
            continue;
        };
        let Some(raw_target) = resolve_arm_register_value_across_blocks(
            &decoded,
            instruction.address,
            &format!("r{register}"),
            literal_sections,
            thumb,
            0,
            &mut std::collections::HashSet::new(),
        ) else {
            continue;
        };
        let target_thumb = raw_target & 1 != 0;
        let target = if target_thumb {
            raw_target & !1
        } else {
            raw_target & !3
        };
        if let Some(resolved) = decoded.get_mut(&instruction.address) {
            resolved.branch_target = Some(target);
        }
        if instruction.flow == "Call" {
            call_targets.insert(if target_thumb { target | 1 } else { target & !1 });
        }
    }

    let truncated = budget_exhausted || !pending.is_empty();
    (decoded.into_values().collect(), truncated, call_targets.into_iter().collect())
}

fn decode_aarch64_recursive(
    code: &[u8],
    address: u64,
    instruction_budget: usize,
) -> (Vec<DisassembledInstruction>, bool, Vec<u64>) {
    use std::collections::{BTreeMap, BTreeSet};
    use yaxpeax_arch::{Decoder as YaxDecoder, U8Reader};
    use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand};

    let mut pending = BTreeSet::from([address]);
    let mut decoded = BTreeMap::<u64, DisassembledInstruction>::new();
    let mut call_targets = BTreeSet::new();
    let decoder = InstDecoder::default();
    let code_end = address.saturating_add(code.len() as u64);

    while let Some(current_address) = pending.pop_first() {
        if decoded.contains_key(&current_address) {
            continue;
        }
        if decoded.len() >= instruction_budget
            || current_address < address
            || current_address >= code_end
            || current_address % 4 != 0
        {
            pending.insert(current_address);
            break;
        }

        let offset = (current_address - address) as usize;
        let Some(word_bytes) = code.get(offset..offset.saturating_add(4)) else {
            continue;
        };
        let mut reader = U8Reader::new(word_bytes);
        let next_address = current_address.saturating_add(4);
        let instruction = match decoder.decode(&mut reader) {
            Ok(instruction) => instruction,
            Err(_) => {
                let raw_word = u32::from_le_bytes(word_bytes.try_into().expect("four-byte AArch64 instruction"));
                decoded.insert(
                    current_address,
                    DisassembledInstruction {
                        address: current_address,
                        size: 4,
                        bytes: word_bytes.iter().map(|byte| format!("{byte:02X}")).collect(),
                        mnemonic: ".word".to_owned(),
                        operands: format!("0x{raw_word:08X}"),
                        flow: "Next".to_owned(),
                        branch_target: None,
                        memory_reference_address: None,
                        memory_base_register: None,
                        memory_index_register: None,
                        memory_index_scale: None,
                        memory_displacement: None,
                        written_register: None,
                        valid: false,
                    },
                );
                if next_address < code_end {
                    pending.insert(next_address);
                }
                continue;
            }
        };

        let text = instruction.to_string();
        let mut parts = text.splitn(2, char::is_whitespace);
        let mnemonic = parts.next().unwrap_or_default().to_owned();
        let operands = parts.next().unwrap_or_default().trim().to_owned();
        let flow = match instruction.opcode {
            Opcode::BL | Opcode::BLR | Opcode::BLRAA | Opcode::BLRAAZ | Opcode::BLRAB | Opcode::BLRABZ => "Call",
            Opcode::B => "UnconditionalBranch",
            Opcode::Bcc(_) | Opcode::BCcc(_) | Opcode::CBZ | Opcode::CBNZ | Opcode::TBZ | Opcode::TBNZ => "ConditionalBranch",
            Opcode::BR | Opcode::BRAA | Opcode::BRAAZ | Opcode::BRAB | Opcode::BRABZ => "IndirectBranch",
            Opcode::RET | Opcode::RETAA | Opcode::RETAB | Opcode::ERET | Opcode::ERETAA | Opcode::ERETAB | Opcode::DRPS => "Return",
            _ => "Next",
        };
        let branch_target = if matches!(
            instruction.opcode,
            Opcode::BL | Opcode::B | Opcode::Bcc(_) | Opcode::BCcc(_) | Opcode::CBZ | Opcode::CBNZ | Opcode::TBZ | Opcode::TBNZ
        ) {
            instruction.operands.iter().find_map(|operand| match operand {
                Operand::PCOffset(displacement) => current_address.checked_add_signed(*displacement),
                _ => None,
            })
        } else {
            None
        };

        decoded.insert(
            current_address,
            DisassembledInstruction {
                address: current_address,
                size: 4,
                bytes: word_bytes.iter().map(|byte| format!("{byte:02X}")).collect(),
                mnemonic,
                operands,
                flow: flow.to_owned(),
                branch_target,
                memory_reference_address: None,
                memory_base_register: None,
                memory_index_register: None,
                memory_index_scale: None,
                memory_displacement: None,
                written_register: None,
                valid: true,
            },
        );

        match flow {
            "Call" => {
                if let Some(target) = branch_target {
                    call_targets.insert(target);
                }
                if next_address < code_end {
                    pending.insert(next_address);
                }
            }
            "ConditionalBranch" => {
                if let Some(target) = branch_target.filter(|target| *target >= address && *target < code_end) {
                    pending.insert(target);
                }
                if next_address < code_end {
                    pending.insert(next_address);
                }
            }
            "UnconditionalBranch" => {
                if let Some(target) = branch_target.filter(|target| *target >= address && *target < code_end) {
                    pending.insert(target);
                }
            }
            "IndirectBranch" | "Return" => {}
            _ => {
                if next_address < code_end {
                    pending.insert(next_address);
                }
            }
        }
    }

    (
        decoded.into_values().collect(),
        !pending.is_empty(),
        call_targets.into_iter().collect(),
    )
}

#[cfg(test)]
fn decode_x86(
    bitness: u32,
    code: &[u8],
    address: u64,
    instruction_budget: usize,
) -> (Vec<DisassembledInstruction>, bool) {
    let mut decoder = Decoder::with_ip(bitness, code, address, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut instructions = Vec::new();
    let mut formatted = String::new();

    while decoder.can_decode() && instructions.len() < instruction_budget {
        let instruction = decoder.decode();
        let size = instruction.len();
        if size == 0 {
            break;
        }

        formatted.clear();
        formatter.format(&instruction, &mut formatted);
        let start = instruction.ip();
        let offset = start.saturating_sub(address) as usize;
        let end = offset.saturating_add(size).min(code.len());
        let raw = code.get(offset..end).unwrap_or_default();
        let branch_target = match instruction.op0_kind() {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                Some(instruction.near_branch_target())
            }
            _ => None,
        };
        let mut parts = formatted.splitn(2, char::is_whitespace);
        let mnemonic = parts.next().unwrap_or_default().to_owned();
        let operands = parts.next().unwrap_or_default().trim().to_owned();
        let memory_operand_index = (0..instruction.op_count())
            .find(|operand| instruction.op_kind(*operand) == OpKind::Memory);
        let memory_reference_address = memory_operand_index
            .filter(|_| instruction.is_ip_rel_memory_operand())
            .map(|_| instruction.ip_rel_memory_address());
        let memory_base_register = memory_operand_index
            .map(|_| format!("{:?}", instruction.memory_base()))
            .filter(|register| register != "None");
        let memory_index_register = memory_operand_index
            .map(|_| format!("{:?}", instruction.memory_index()))
            .filter(|register| register != "None");
        let memory_index_scale = memory_operand_index
            .filter(|_| instruction.memory_index() != iced_x86::Register::None)
            .map(|_| instruction.memory_index_scale());
        let memory_displacement = memory_operand_index.map(|_| instruction.memory_displacement64());
        let written_register = (instruction.mnemonic() == iced_x86::Mnemonic::Lea
            && instruction.op0_kind() == OpKind::Register)
            .then(|| format!("{:?}", instruction.op0_register()));

        instructions.push(DisassembledInstruction {
            address: start,
            size: size as u8,
            bytes: raw.iter().map(|byte| format!("{byte:02X}")).collect(),
            mnemonic,
            operands,
            flow: format!("{:?}", instruction.flow_control()),
            branch_target,
            memory_reference_address,
            memory_base_register,
            memory_index_register,
            memory_index_scale,
            memory_displacement,
            written_register,
            valid: !instruction.is_invalid(),
        });
    }

    let truncated = decoder.can_decode();
    (instructions, truncated)
}

/// Disassemble an executable from disk without loading or executing it.
fn collect_indirect_control_flow_sites(
    functions: &[DisassembledFunction],
) -> Vec<IndirectControlFlowSite> {
    let mut sites = functions
        .iter()
        .flat_map(|function| {
            function.instructions.iter().filter_map(move |instruction| {
                let first_operand = split_arm_operands(&instruction.operands)
                    .first().cloned().unwrap_or_default();
                let register_blx = instruction.mnemonic.eq_ignore_ascii_case("blx")
                    && parse_arm_register(&first_operand).is_some();
                let kind = match instruction.flow.as_str() {
                    "IndirectCall" => "indirect_call",
                    "Call" if instruction.branch_target.is_none() || register_blx => "indirect_call",
                    "IndirectBranch" => "indirect_branch",
                    _ => return None,
                };
                Some(IndirectControlFlowSite {
                    instruction_address: instruction.address,
                    function: function.name.clone(),
                    kind: kind.to_owned(),
                    mnemonic: instruction.mnemonic.clone(),
                    operands: instruction.operands.clone(),
                    memory_reference_address: instruction.memory_reference_address,
                    resolved_target_address: instruction.branch_target,
                    relocation_kind: None,
                    relocation_target_symbol: None,
                    relocation_target_address: None,
                    relocation_source: None,
                    relocation_matches: 0,
                })
            })
        })
        .collect::<Vec<_>>();
    sites.sort_by_key(|site| (site.instruction_address, site.kind.clone()));
    sites
}



#[derive(Debug, Clone, Copy)]
struct PeSectionRange {
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
}

fn read_pe_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(offset..offset.checked_add(2)?)?.try_into().ok()?))
}

fn read_pe_u32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(offset..offset.checked_add(4)?)?.try_into().ok()?))
}

fn read_pe_u64(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(offset..offset.checked_add(8)?)?.try_into().ok()?))
}

fn pe_rva_to_file_offset(
    rva: u32,
    headers_size: u32,
    sections: &[PeSectionRange],
) -> Option<usize> {
    if rva < headers_size {
        return usize::try_from(rva).ok();
    }
    sections.iter().find_map(|section| {
        let delta = rva.checked_sub(section.virtual_address)?;
        if delta >= section.raw_size {
            return None;
        }
        usize::try_from(section.raw_offset.checked_add(delta)?).ok()
    })
}

fn read_pe_c_string(data: &[u8], offset: usize, max_len: usize) -> Option<String> {
    let tail = data.get(offset..offset.checked_add(max_len)?.min(data.len()))?;
    let end = tail.iter().position(|byte| *byte == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

fn collect_pe_iat_evidence(data: &[u8], image_base: u64) -> Vec<RelocationEvidence> {
    const MAX_SECTIONS: usize = 96;
    const MAX_IMPORT_DESCRIPTORS: usize = 1024;
    const MAX_IMPORTS: usize = 8192;

    let Some(pe_offset) = read_pe_u32(data, 0x3c).and_then(|value| usize::try_from(value).ok()) else {
        return Vec::new();
    };
    if data.get(pe_offset..pe_offset.saturating_add(4)) != Some(b"PE\0\0") {
        return Vec::new();
    }
    let coff_offset = pe_offset.saturating_add(4);
    let Some(section_count) = read_pe_u16(data, coff_offset.saturating_add(2)) else {
        return Vec::new();
    };
    let section_count = usize::from(section_count).min(MAX_SECTIONS);
    let Some(optional_size) = read_pe_u16(data, coff_offset.saturating_add(16)) else {
        return Vec::new();
    };
    let optional_offset = coff_offset.saturating_add(20);
    let Some(magic) = read_pe_u16(data, optional_offset) else {
        return Vec::new();
    };
    let (directory_offset, directory_count_offset) = match magic {
        0x20b => (112usize, 108usize), // PE32+
        0x10b => (96usize, 92usize),  // PE32
        _ => return Vec::new(),
    };
    let Some(directory_count) = read_pe_u32(data, optional_offset.saturating_add(directory_count_offset)) else {
        return Vec::new();
    };
    if directory_count <= 1 {
        return Vec::new();
    }
    let Some(import_rva) = read_pe_u32(data, optional_offset.saturating_add(directory_offset + 8)) else {
        return Vec::new();
    };
    let Some(import_size) = read_pe_u32(data, optional_offset.saturating_add(directory_offset + 12)) else {
        return Vec::new();
    };
    if import_rva == 0 || import_size < 20 {
        return Vec::new();
    }
    let Some(headers_size) = read_pe_u32(data, optional_offset.saturating_add(60)) else {
        return Vec::new();
    };

    let section_table = optional_offset.saturating_add(usize::from(optional_size));
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let offset = section_table.saturating_add(index.saturating_mul(40));
        let (Some(virtual_address), Some(raw_size), Some(raw_offset)) = (
            read_pe_u32(data, offset.saturating_add(12)),
            read_pe_u32(data, offset.saturating_add(16)),
            read_pe_u32(data, offset.saturating_add(20)),
        ) else {
            return Vec::new();
        };
        sections.push(PeSectionRange {
            virtual_address,
            raw_size,
            raw_offset,
        });
    }

    let Some(import_offset) = pe_rva_to_file_offset(import_rva, headers_size, &sections) else {
        return Vec::new();
    };
    let descriptor_count = (usize::try_from(import_size).unwrap_or(usize::MAX) / 20)
        .min(MAX_IMPORT_DESCRIPTORS);
    let is_pe64 = magic == 0x20b;
    let thunk_size = if is_pe64 { 8usize } else { 4usize };
    let ordinal_flag = if is_pe64 { 1u64 << 63 } else { 1u64 << 31 };
    let ordinal_mask = 0xffffu64;
    let mut evidence = Vec::new();
    let mut import_count = 0usize;

    for descriptor_index in 0..descriptor_count {
        let descriptor = import_offset.saturating_add(descriptor_index.saturating_mul(20));
        let (Some(original_thunk), Some(name_rva), Some(first_thunk)) = (
            read_pe_u32(data, descriptor),
            read_pe_u32(data, descriptor.saturating_add(12)),
            read_pe_u32(data, descriptor.saturating_add(16)),
        ) else {
            break;
        };
        if original_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        if name_rva == 0 || first_thunk == 0 {
            continue;
        }
        let Some(name_offset) = pe_rva_to_file_offset(name_rva, headers_size, &sections) else {
            continue;
        };
        let Some(library) = read_pe_c_string(data, name_offset, 512) else {
            continue;
        };
        let lookup_rva = if original_thunk != 0 { original_thunk } else { first_thunk };

        for index in 0..MAX_IMPORTS.saturating_sub(import_count) {
            let Some(index_bytes) = index.checked_mul(thunk_size) else {
                break;
            };
            let Some(lookup_entry_rva) = lookup_rva.checked_add(index_bytes as u32) else {
                break;
            };
            let Some(lookup_offset) = pe_rva_to_file_offset(lookup_entry_rva, headers_size, &sections) else {
                break;
            };
            let thunk = if is_pe64 {
                let Some(value) = read_pe_u64(data, lookup_offset) else { break };
                value
            } else {
                let Some(value) = read_pe_u32(data, lookup_offset) else { break };
                u64::from(value)
            };
            if thunk == 0 {
                break;
            }
            let symbol = if thunk & ordinal_flag != 0 {
                format!("#{ordinal}", ordinal = thunk & ordinal_mask)
            } else {
                let Ok(hint_name_rva) = u32::try_from(thunk & !ordinal_flag) else {
                    break;
                };
                let Some(hint_name_offset) = pe_rva_to_file_offset(hint_name_rva, headers_size, &sections) else {
                    // A bound IAT without an original lookup table contains resolved VAs,
                    // not RVAs. Do not reinterpret those values as import names.
                    break;
                };
                let Some(symbol_name) = read_pe_c_string(data, hint_name_offset.saturating_add(2), 1024) else {
                    break;
                };
                symbol_name
            };
            let Some(slot_rva) = first_thunk.checked_add(index_bytes as u32) else {
                break;
            };
            let Some(slot_address) = image_base.checked_add(u64::from(slot_rva)) else {
                break;
            };
            evidence.push(RelocationEvidence {
                address: slot_address,
                kind: "ImportAddressTable".to_owned(),
                target_symbol: Some(format!("{library}!{symbol}")),
                target_address: None,
                source: "pe_import_address_table".to_owned(),
            });
            import_count += 1;
        }
        if import_count >= MAX_IMPORTS {
            break;
        }
    }

    // Delay-load descriptors use a distinct directory and may encode fields
    // either as RVAs (attribute bit 0) or as legacy VAs.
    if directory_count > 13 {
        if let (Some(delay_rva), Some(delay_size)) = (
            read_pe_u32(data, optional_offset.saturating_add(directory_offset + 13 * 8)),
            read_pe_u32(data, optional_offset.saturating_add(directory_offset + 13 * 8 + 4)),
        ) {
            if delay_rva != 0 && delay_size >= 32 {
                if let Some(delay_offset) =
                    pe_rva_to_file_offset(delay_rva, headers_size, &sections)
                {
                    let delay_count = (usize::try_from(delay_size).unwrap_or(usize::MAX) / 32)
                        .min(MAX_IMPORT_DESCRIPTORS);
                    for descriptor_index in 0..delay_count {
                        if import_count >= MAX_IMPORTS {
                            break;
                        }
                        let descriptor = delay_offset.saturating_add(descriptor_index.saturating_mul(32));
                        let (Some(attributes), Some(name_field), Some(iat_field), Some(int_field)) = (
                            read_pe_u32(data, descriptor),
                            read_pe_u32(data, descriptor.saturating_add(4)),
                            read_pe_u32(data, descriptor.saturating_add(12)),
                            read_pe_u32(data, descriptor.saturating_add(16)),
                        ) else {
                            break;
                        };
                        if attributes == 0 && name_field == 0 && iat_field == 0 && int_field == 0 {
                            break;
                        }
                        let rva_based = attributes & 1 != 0;
                        let field_to_rva = |value: u32| -> Option<u32> {
                            if value == 0 {
                                return Some(0);
                            }
                            if rva_based {
                                Some(value)
                            } else {
                                u32::try_from(u64::from(value).checked_sub(image_base)?).ok()
                            }
                        };
                        let (Some(name_rva), Some(iat_rva), Some(int_rva)) = (
                            field_to_rva(name_field),
                            field_to_rva(iat_field),
                            field_to_rva(int_field),
                        ) else {
                            continue;
                        };
                        if name_rva == 0 || iat_rva == 0 {
                            continue;
                        }
                        let Some(name_offset) = pe_rva_to_file_offset(name_rva, headers_size, &sections) else {
                            continue;
                        };
                        let Some(library) = read_pe_c_string(data, name_offset, 512) else {
                            continue;
                        };
                        let lookup_rva = if int_rva != 0 { int_rva } else { iat_rva };
                        for index in 0..MAX_IMPORTS.saturating_sub(import_count) {
                            let Some(index_bytes) = index.checked_mul(thunk_size) else { break };
                            let Some(lookup_entry_rva) = lookup_rva.checked_add(index_bytes as u32) else { break };
                            let Some(lookup_offset) = pe_rva_to_file_offset(lookup_entry_rva, headers_size, &sections) else { break };
                            let thunk = if is_pe64 {
                                let Some(value) = read_pe_u64(data, lookup_offset) else { break };
                                value
                            } else {
                                let Some(value) = read_pe_u32(data, lookup_offset) else { break };
                                u64::from(value)
                            };
                            if thunk == 0 {
                                break;
                            }
                            let symbol = if thunk & ordinal_flag != 0 {
                                format!("#{ordinal}", ordinal = thunk & ordinal_mask)
                            } else {
                                let Ok(hint_name_rva) = u32::try_from(thunk & !ordinal_flag) else { break };
                                let Some(hint_name_offset) = pe_rva_to_file_offset(hint_name_rva, headers_size, &sections) else {
                                    // Bound delay-IAT entries are VAs, not import-name RVAs.
                                    break;
                                };
                                let Some(symbol_name) = read_pe_c_string(data, hint_name_offset.saturating_add(2), 1024) else { break };
                                symbol_name
                            };
                            let Some(slot_rva) = iat_rva.checked_add(index_bytes as u32) else { break };
                            let Some(slot_address) = image_base.checked_add(u64::from(slot_rva)) else { break };
                            evidence.push(RelocationEvidence {
                                address: slot_address,
                                kind: "DelayImportAddressTable".to_owned(),
                                target_symbol: Some(format!("{library}!{symbol}")),
                                target_address: None,
                                source: "pe_delay_import_address_table".to_owned(),
                            });
                            import_count += 1;
                        }
                    }
                }
            }
        }
    }

    evidence
}


fn is_executable_address(address: u64, code_sections: &[(String, u64, &[u8])]) -> bool {
    code_sections.iter().any(|(_, start, data)| {
        let end = start.saturating_add(data.len() as u64);
        address >= *start && address < end
    })
}

fn resolve_jump_table_entries(
    table_address: u64,
    entry_size: u32,
    data: &[u8],
    file_offset: usize,
    code_sections: &[(String, u64, &[u8])],
) -> Vec<JumpTableEntry> {
    let mut entries = Vec::new();
    for index in 0..MAX_JUMP_TABLE_ENTRIES {
        let Some(byte_offset) = index.checked_mul(entry_size as usize) else { break };
        let Some(offset) = file_offset.checked_add(byte_offset) else { break };
        let raw = match entry_size {
            8 => {
                let Some(bytes) = data.get(offset..offset.saturating_add(8)) else { break };
                u64::from_le_bytes(bytes.try_into().expect("eight-byte jump table entry"))
            }
            4 => {
                let Some(bytes) = data.get(offset..offset.saturating_add(4)) else { break };
                u64::from(u32::from_le_bytes(bytes.try_into().expect("four-byte jump table entry")))
            }
            _ => break,
        };
        let possible_targets = if entry_size == 8 {
            vec![raw]
        } else {
            let relative = (raw as u32 as i32) as i64;
            table_address
                .checked_add_signed(relative)
                .into_iter()
                .chain(std::iter::once(raw))
                .collect::<Vec<_>>()
        };
        let valid_targets = possible_targets
            .into_iter()
            .filter(|target| is_executable_address(*target, code_sections))
            .collect::<std::collections::BTreeSet<_>>();
        if valid_targets.len() != 1 { break; }
        let target_address = *valid_targets.first().expect("one validated target");
        let Some(entry_address) = table_address.checked_add(byte_offset as u64) else { break };
        entries.push(JumpTableEntry { index, entry_address, raw_value: raw, target_address });
    }
    entries
}

fn thumb_pc_relative_table_base(instruction_address: u64) -> Option<u64> {
    // TBB/TBH use the architectural Thumb PC value (instruction address + 4).
    instruction_address.checked_add(4)
}

fn thumb_table_branch_operands(
    instruction: &DisassembledInstruction,
) -> Option<(String, String)> {
    let is_tbb = instruction.mnemonic.eq_ignore_ascii_case("tbb");
    let is_tbh = instruction.mnemonic.eq_ignore_ascii_case("tbh");
    if instruction.flow != "IndirectBranch" || !(is_tbb || is_tbh) {
        return None;
    }
    let memory = instruction.operands.trim()
        .strip_prefix('[')?.strip_suffix(']')?;
    let parts = split_arm_operands(memory);
    if parts.len() != 2 && parts.len() != 3 {
        return None;
    }
    let base = parse_arm_register(&parts[0])?;
    let index = parse_arm_register(&parts[1])?;
    if parts.len() == 3 {
        let mut shift = parts[2].split_whitespace();
        if !is_tbh
            || !shift.next()?.eq_ignore_ascii_case("lsl")
            || parse_arm_immediate(shift.next()?)? != 1
            || shift.next().is_some()
        {
            return None;
        }
    }
    let base_name = if base == 15 { "PC".to_owned() } else { format!("r{base}") };
    Some((base_name, format!("r{index}")))
}

fn resolve_thumb_table_branch(
    literal_sections: &[(u64, &[u8])],
    code_sections: &[(String, u64, &[u8])],
    table_address: u64,
    branch_base: u64,
    entry_size: u32,
    count: usize,
) -> Vec<JumpTableEntry> {
    let mut entries = Vec::new();
    if !matches!(entry_size, 1 | 2) || count == 0 || count > MAX_JUMP_TABLE_ENTRIES {
        return entries;
    }
    let Some((section_address, section_data)) = literal_sections.iter().find(|(base, data)| {
        table_address >= *base && table_address < base.saturating_add(data.len() as u64)
    }) else {
        return entries;
    };
    let Some(table_offset) = usize::try_from(table_address - *section_address).ok() else {
        return entries;
    };
    for index in 0..count {
        let Some(offset) = index.checked_mul(entry_size as usize)
            .and_then(|delta| table_offset.checked_add(delta)) else { break };
        let raw = if entry_size == 1 {
            section_data.get(offset).copied().map(u64::from)
        } else {
            section_data.get(offset..offset.saturating_add(2))
                .map(|bytes| u64::from(u16::from_le_bytes([bytes[0], bytes[1]])))
        };
        let Some(raw_value) = raw else { break };
        let Some(target_address) = raw_value.checked_mul(2)
            .and_then(|displacement| branch_base.checked_add(displacement)) else { break };
        if !is_executable_address(target_address, code_sections) {
            break;
        }
        let Some(entry_address) = table_address.checked_add(offset as u64) else { break };
        entries.push(JumpTableEntry { index, entry_address, raw_value, target_address });
    }
    entries
}

fn a32_indexed_word_table(
    instruction: &DisassembledInstruction,
) -> Option<(String, String)> {
    if instruction.flow != "IndirectBranch"
        || !instruction.mnemonic.eq_ignore_ascii_case("ldr")
    {
        return None;
    }
    let operands = split_arm_operands(&instruction.operands);
    if parse_arm_register(operands.first()?) != Some(15) {
        return None;
    }
    let memory = operands.get(1)?.trim().strip_prefix('[')?.strip_suffix(']')?;
    let parts = split_arm_operands(memory);
    if parts.len() != 3 {
        return None;
    }
    let base_register = parse_arm_register(&parts[0])?;
    if base_register == 15 {
        return None;
    }
    let index_register = parse_arm_register(&parts[1])?;
    let mut shift = parts[2].split_whitespace();
    if !shift.next()?.eq_ignore_ascii_case("lsl")
        || parse_arm_immediate(shift.next()?)? != 2
        || shift.next().is_some()
    {
        return None;
    }
    Some((format!("r{base_register}"), format!("r{index_register}")))
}

fn a32_pc_relative_word_table(
    instruction: &DisassembledInstruction,
) -> Option<(String, u64)> {
    if instruction.flow != "IndirectBranch"
        || !instruction.mnemonic.eq_ignore_ascii_case("ldr")
    {
        return None;
    }
    let operands = split_arm_operands(&instruction.operands);
    if parse_arm_register(operands.first()?) != Some(15) {
        return None;
    }
    let memory = operands.get(1)?.trim().strip_prefix('[')?.strip_suffix(']')?;
    let memory_parts = split_arm_operands(memory);
    if memory_parts.len() != 3 || parse_arm_register(&memory_parts[0]) != Some(15) {
        return None;
    }
    let index_register = parse_arm_register(&memory_parts[1])?;
    let mut shift = memory_parts[2].split_whitespace();
    if !shift.next()?.eq_ignore_ascii_case("lsl")
        || parse_arm_immediate(shift.next()?)? != 2
        || shift.next().is_some()
    {
        return None;
    }
    let table_address = instruction.address.checked_add(8)? & !3;
    Some((format!("r{index_register}"), table_address))
}

fn a32_pc_relative_branch_table(
    instruction: &DisassembledInstruction,
) -> Option<(String, u64)> {
    if instruction.flow != "IndirectBranch"
        || !matches!(instruction.mnemonic.to_ascii_lowercase().as_str(), "add" | "adds")
    {
        return None;
    }
    let operands = split_arm_operands(&instruction.operands);
    if parse_arm_register(operands.first()?) != Some(15)
        || parse_arm_register(operands.get(1)?) != Some(15)
    {
        return None;
    }
    let index_register = parse_arm_register(operands.get(2)?)?;
    let mut shift = operands.get(3)?.split_whitespace();
    if !shift.next()?.eq_ignore_ascii_case("lsl")
        || parse_arm_immediate(shift.next()?)? != 2
        || shift.next().is_some()
    {
        return None;
    }
    Some((
        format!("r{index_register}"),
        instruction.address.checked_add(8)?,
    ))
}

fn resolve_a32_pc_relative_branch_table(
    code_sections: &[(String, u64, &[u8])],
    table_address: u64,
    count: usize,
) -> Vec<JumpTableEntry> {
    let Some((_, section_address, section_data)) = code_sections.iter().find(|(_, base, data)| {
        table_address >= *base && table_address < base.saturating_add(data.len() as u64)
    }) else {
        return Vec::new();
    };
    let Some(table_offset) = usize::try_from(table_address - *section_address).ok() else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for index in 0..count.min(MAX_JUMP_TABLE_ENTRIES) {
        let Some(byte_offset) = index.checked_mul(4) else { break };
        let Some(offset) = table_offset.checked_add(byte_offset) else { break };
        let Some(bytes) = section_data.get(offset..offset.saturating_add(4)) else { break };
        let raw_word = u32::from_le_bytes(bytes.try_into().expect("four-byte A32 branch entry"));
        // Accept only unconditional A32 B instructions, not BL, BLX or data.
        if raw_word >> 28 != 0xE
            || raw_word & 0x0e00_0000 != 0x0a00_0000
            || raw_word & 0x0100_0000 != 0
        {
            break;
        }
        let encoded_displacement = (raw_word & 0x00ff_ffff) << 2;
        let displacement = ((encoded_displacement as i32) << 6) >> 6;
        let Some(entry_address) = table_address.checked_add(byte_offset as u64) else { break };
        let Some(target_address) = entry_address
            .checked_add(8)
            .and_then(|pc| pc.checked_add_signed(i64::from(displacement)))
        else {
            break;
        };
        if !is_executable_address(target_address, code_sections) {
            break;
        }
        entries.push(JumpTableEntry {
            index,
            entry_address,
            raw_value: u64::from(raw_word),
            target_address,
        });
    }
    entries
}

fn resolve_a32_absolute_word_table(
    literal_sections: &[(u64, &[u8])],
    code_sections: &[(String, u64, &[u8])],
    table_address: u64,
    count: usize,
) -> Vec<JumpTableEntry> {
    let Some((section_address, section_data)) = literal_sections.iter().find(|(base, data)| {
        table_address >= *base && table_address < base.saturating_add(data.len() as u64)
    }) else {
        return Vec::new();
    };
    let Some(table_offset) = usize::try_from(table_address - *section_address).ok() else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for index in 0..count.min(MAX_JUMP_TABLE_ENTRIES) {
        let Some(byte_offset) = index.checked_mul(4) else { break };
        let Some(offset) = table_offset.checked_add(byte_offset) else { break };
        let Some(bytes) = section_data.get(offset..offset.saturating_add(4)) else { break };
        let raw_value = u64::from(u32::from_le_bytes(bytes.try_into().expect("four-byte A32 table entry")));
        // Bit zero carries the ARM/Thumb interworking state, not part of the address.
        let target_address = raw_value & !1;
        if !is_executable_address(target_address, code_sections) {
            break;
        }
        let Some(entry_address) = table_address.checked_add(byte_offset as u64) else { break };
        entries.push(JumpTableEntry { index, entry_address, raw_value, target_address });
    }
    entries
}

fn parse_thumb_compare_immediate(operands: &str, index_register: &str) -> Option<usize> {
    let (register, immediate) = operands.split_once(',')?;
    if !register.trim().eq_ignore_ascii_case(index_register) {
        return None;
    }
    let immediate = immediate.trim().strip_prefix('#')?.trim();
    let immediate = immediate.trim_end_matches(|character: char| {
        !character.is_ascii_hexdigit() && character != 'x'
    });
    if let Some(hex) = immediate.strip_prefix("0x") {
        usize::from_str_radix(hex, 16).ok()
    } else {
        immediate.parse::<usize>().ok()
    }
}

/// Accept only a nearby unsigned upper-bound guard before TBB/TBH.
/// BHI after CMP #N admits indices 0..=N; BHS/BCS admits 0..N.
fn arm_table_index_bound(
    instructions: &[DisassembledInstruction],
    table_instruction_index: usize,
    index_register: &str,
) -> Option<usize> {
    let window_start = table_instruction_index.saturating_sub(4);
    for compare_index in (window_start..table_instruction_index).rev() {
        let compare = &instructions[compare_index];
        if !compare.mnemonic.eq_ignore_ascii_case("cmp") {
            continue;
        }
        let immediate = parse_thumb_compare_immediate(&compare.operands, index_register)?;
        if immediate >= MAX_JUMP_TABLE_ENTRIES {
            return None;
        }
        let guard = instructions[compare_index + 1..table_instruction_index]
            .iter()
            .find(|candidate| candidate.flow == "ConditionalBranch")?;
        let count = if guard.mnemonic.eq_ignore_ascii_case("bhi") {
            immediate.checked_add(1)?
        } else if guard.mnemonic.eq_ignore_ascii_case("bhs")
            || guard.mnemonic.eq_ignore_ascii_case("bcs")
        {
            immediate
        } else {
            return None;
        };
        return (count > 0 && count <= MAX_JUMP_TABLE_ENTRIES).then_some(count);
    }
    None
}

fn collect_jump_table_candidates(
    file: &object::File<'_>,
    functions: &[DisassembledFunction],
    code_sections: &[(String, u64, &[u8])],
    literal_sections: &[(u64, &[u8])],
) -> Vec<JumpTableCandidate> {
    let mut candidates = Vec::new();
    for function in functions {
        // Thumb TBB/TBH use a PC-relative byte/halfword table. Resolve only
        // when the index register has an explicit nearby CMP bound; otherwise
        // scanning adjacent bytes would risk treating unrelated data as entries.
        for (instruction_index, instruction) in function.instructions.iter().enumerate() {
            let is_tbb = instruction.mnemonic.eq_ignore_ascii_case("tbb");
            let is_tbh = instruction.mnemonic.eq_ignore_ascii_case("tbh");
            if let Some((base_register, index_register)) = a32_indexed_word_table(instruction) {
                let bound = arm_table_index_bound(
                    &function.instructions,
                    instruction_index,
                    &index_register,
                );
                let instruction_map = function.instructions
                    .iter()
                    .cloned()
                    .map(|instruction| (instruction.address, instruction))
                    .collect::<std::collections::BTreeMap<_, _>>();
                let table_address = resolve_arm_register_value_across_blocks(
                    &instruction_map,
                    instruction.address,
                    &base_register,
                    literal_sections,
                    false,
                    0,
                    &mut std::collections::HashSet::new(),
                );
                let entries = match (table_address, bound) {
                    (Some(address), Some(count)) => resolve_a32_absolute_word_table(
                        literal_sections, code_sections, address, count,
                    ),
                    _ => Vec::new(),
                };
                let resolution = if entries.len() >= 2 {
                    "resolved_entries"
                } else if bound.is_none() {
                    "missing_index_bound"
                } else if table_address.is_none() {
                    "runtime_base_register_unresolved"
                } else {
                    "table_address_found_but_entries_unresolved"
                };
                candidates.push(JumpTableCandidate {
                    instruction_address: instruction.address,
                    function: function.name.clone(),
                    table_address,
                    index_register,
                    base_register: Some(base_register),
                    entry_size: 4,
                    entries,
                    resolution: resolution.to_owned(),
                });
                continue;
            }
            if let Some((index_register, table_address)) = a32_pc_relative_branch_table(instruction) {
                let bound = arm_table_index_bound(
                    &function.instructions,
                    instruction_index,
                    &index_register,
                );
                let entries = bound
                    .map(|count| resolve_a32_pc_relative_branch_table(code_sections, table_address, count))
                    .unwrap_or_default();
                let resolution = if entries.len() >= 2 {
                    "resolved_entries"
                } else if bound.is_some() {
                    "table_address_found_but_entries_unresolved"
                } else {
                    "missing_index_bound"
                };
                candidates.push(JumpTableCandidate {
                    instruction_address: instruction.address,
                    function: function.name.clone(),
                    table_address: Some(table_address),
                    index_register,
                    base_register: Some("PC".to_owned()),
                    entry_size: 4,
                    entries,
                    resolution: resolution.to_owned(),
                });
                continue;
            }
            if let Some((index_register, table_address)) = a32_pc_relative_word_table(instruction) {
                let bound = arm_table_index_bound(
                    &function.instructions,
                    instruction_index,
                    &index_register,
                );
                let entries = bound
                    .map(|count| resolve_a32_absolute_word_table(literal_sections, code_sections, table_address, count))
                    .unwrap_or_default();
                let resolution = if entries.len() >= 2 {
                    "resolved_entries"
                } else if bound.is_some() {
                    "table_address_found_but_entries_unresolved"
                } else {
                    "missing_index_bound"
                };
                candidates.push(JumpTableCandidate {
                    instruction_address: instruction.address,
                    function: function.name.clone(),
                    table_address: Some(table_address),
                    index_register,
                    base_register: Some("PC".to_owned()),
                    entry_size: 4,
                    entries,
                    resolution: resolution.to_owned(),
                });
                continue;
            }
            if is_tbb || is_tbh {
                let Some((base_register, index_register)) =
                    thumb_table_branch_operands(instruction) else {
                        continue;
                    };
                let branch_base = thumb_pc_relative_table_base(instruction.address);
                let bound = arm_table_index_bound(
                    &function.instructions,
                    instruction_index,
                    &index_register,
                );
                let entry_size = if is_tbb { 1u32 } else { 2u32 };
                let instruction_map = function.instructions
                    .iter()
                    .cloned()
                    .map(|instruction| (instruction.address, instruction))
                    .collect::<std::collections::BTreeMap<_, _>>();
                let table_address = if base_register == "PC" {
                    branch_base
                } else {
                    resolve_arm_register_value_across_blocks(
                        &instruction_map,
                        instruction.address,
                        &base_register,
                        literal_sections,
                        true,
                        0,
                        &mut std::collections::HashSet::new(),
                    )
                };
                let entries = match (table_address, branch_base, bound) {
                    (Some(table_address), Some(branch_base), Some(count)) =>
                        resolve_thumb_table_branch(
                            literal_sections, code_sections, table_address, branch_base, entry_size, count,
                        ),
                    _ => Vec::new(),
                };
                let resolution = if entries.len() >= 2 {
                    "resolved_entries"
                } else if bound.is_none() {
                    "missing_index_bound"
                } else if table_address.is_none() {
                    "runtime_base_register_unresolved"
                } else {
                    "table_address_found_but_entries_unresolved"
                };
                candidates.push(JumpTableCandidate {
                    instruction_address: instruction.address,
                    function: function.name.clone(),
                    table_address,
                    index_register,
                    base_register: Some(base_register),
                    entry_size,
                    entries,
                    resolution: resolution.to_owned(),
                });
                continue;
            }
            if instruction.flow != "IndirectBranch"
                || instruction.memory_index_register.is_none()
                || !matches!(instruction.memory_index_scale, Some(4 | 8))
            {
                continue;
            }
            let entry_size = instruction.memory_index_scale.unwrap_or_default();
            let base_register = instruction.memory_base_register.clone();
            let table_address = if matches!(base_register.as_deref(), Some("RIP" | "EIP")) {
                instruction.memory_reference_address
            } else if base_register.is_none() {
                instruction.memory_displacement
            } else {
                function.instructions.iter()
                    .filter(|previous| previous.address < instruction.address)
                    .filter(|previous| previous.written_register.as_deref() == base_register.as_deref())
                    .filter(|previous| previous.mnemonic.eq_ignore_ascii_case("lea"))
                    .filter_map(|previous| previous.memory_reference_address)
                    .max()
            };
            let mut entries = Vec::new();
            if let Some(address) = table_address {
                for section in file.sections() {
                    if !matches!(section.kind(), SectionKind::Data | SectionKind::ReadOnlyData) {
                        continue;
                    }
                    let section_address = section.address();
                    let Ok(data) = section.data() else { continue };
                    let section_end = section_address.saturating_add(data.len() as u64);
                    if address < section_address || address >= section_end { continue; }
                    let offset = (address - section_address) as usize;
                    entries = resolve_jump_table_entries(address, entry_size, data, offset, code_sections);
                    break;
                }
            }
            let resolution = if entries.len() >= 2 {
                "resolved_entries"
            } else if table_address.is_some() {
                "table_address_found_but_entries_unresolved"
            } else {
                "runtime_base_register_unresolved"
            };
            candidates.push(JumpTableCandidate {
                instruction_address: instruction.address,
                function: function.name.clone(),
                table_address,
                index_register: instruction.memory_index_register.clone().unwrap_or_default(),
                base_register,
                entry_size,
                entries,
                resolution: resolution.to_owned(),
            });
        }
    }
    candidates.sort_by_key(|candidate| candidate.instruction_address);
    candidates
}

fn collect_relocation_evidence(
    file: &object::File<'_>,
    binary_data: &[u8],
) -> Vec<RelocationEvidence> {
    use std::collections::HashMap;

    let mut evidence = Vec::new();
    for section in file.sections() {
        let source = section.name().unwrap_or("<unnamed-section>").to_owned();
        for (offset, relocation) in section.relocations() {
            let Some(address) = section.address().checked_add(offset) else {
                continue;
            };
            let (target_symbol, target_address) = match relocation.target() {
                RelocationTarget::Symbol(index) => file
                    .symbol_by_index(index)
                    .ok()
                    .map(|symbol| {
                        (
                            symbol.name().ok().map(str::to_owned),
                            (symbol.is_definition() && symbol.address() != 0)
                                .then_some(symbol.address()),
                        )
                    })
                    .unwrap_or((None, None)),
                _ => (None, None),
            };
            evidence.push(RelocationEvidence {
                address,
                kind: format!("{:?}", relocation.kind()),
                target_symbol,
                target_address,
                source: source.clone(),
            });
        }
    }

    // ELF dynamic relocation symbol indices belong to the dynamic symbol table,
    // not the regular symbol table. Keep the two namespaces separate.
    let dynamic_symbols = file
        .dynamic_symbols()
        .map(|symbol| {
            (
                symbol.index(),
                (
                    symbol.name().ok().map(str::to_owned),
                    (symbol.is_definition() && symbol.address() != 0)
                        .then_some(symbol.address()),
                ),
            )
        })
        .collect::<HashMap<_, _>>();
    if let Some(relocations) = file.dynamic_relocations() {
        for (address, relocation) in relocations {
            let (target_symbol, target_address) = match relocation.target() {
                RelocationTarget::Symbol(index) => dynamic_symbols
                    .get(&index)
                    .cloned()
                    .unwrap_or((None, None)),
                _ => (None, None),
            };
            evidence.push(RelocationEvidence {
                address,
                kind: format!("{:?}", relocation.kind()),
                target_symbol,
                target_address,
                source: "dynamic_relocation".to_owned(),
            });
        }
    }

    if file.format() == object::BinaryFormat::Pe {
        evidence.extend(collect_pe_iat_evidence(binary_data, file.relative_address_base()));
    }

    evidence.sort_by(|left, right| {
        (left.address, left.kind.as_str(), left.target_symbol.as_deref())
            .cmp(&(right.address, right.kind.as_str(), right.target_symbol.as_deref()))
    });
    evidence.dedup_by(|left, right| {
        left.address == right.address
            && left.kind == right.kind
            && left.target_symbol == right.target_symbol
    });
    evidence
}

fn attach_relocation_evidence(
    sites: &mut [IndirectControlFlowSite],
    evidence: &[RelocationEvidence],
) {
    for site in sites {
        let Some(address) = site.memory_reference_address else {
            continue;
        };
        let first = evidence.partition_point(|entry| entry.address < address);
        let end = evidence.partition_point(|entry| entry.address <= address);
        site.relocation_matches = end.saturating_sub(first);
        if site.relocation_matches != 1 {
            continue;
        }
        let relocation = &evidence[first];
        site.relocation_kind = Some(relocation.kind.clone());
        site.relocation_target_symbol = relocation.target_symbol.clone();
        site.relocation_target_address = relocation.target_address;
        site.relocation_source = Some(relocation.source.clone());
    }
}

fn parse_pe_runtime_function_table(
    data: &[u8],
    image_base: u64,
) -> Vec<FunctionCandidate> {
    data.chunks_exact(12)
        .take(MAX_FUNCTION_SYMBOLS)
        .filter_map(|entry| {
            let begin = u32::from_le_bytes(entry[0..4].try_into().ok()?) as u64;
            let end = u32::from_le_bytes(entry[4..8].try_into().ok()?) as u64;
            if begin == 0 || end <= begin {
                return None;
            }
            Some(FunctionCandidate {
                name: format!("<pdata-function-0x{begin:X}>"),
                address: image_base.checked_add(begin)?,
                declared_size: Some(end - begin),
                recovered_from: "pe_runtime_function_table".to_owned(),
            })
        })
        .collect()
}

fn collect_pe_runtime_functions(
    file: &object::File<'_>,
    output: &mut Vec<FunctionCandidate>,
    limitations: &mut Vec<String>,
) {
    // The 12-byte RUNTIME_FUNCTION layout is specific to PE/COFF x64.
    // ARM64 uses packed/unpacked unwind records with a different encoding.
    if file.architecture() != object::Architecture::X86_64 {
        return;
    }
    let image_base = file.relative_address_base();
    if image_base == 0 {
        return;
    }
    let remaining = MAX_FUNCTION_SYMBOLS.saturating_sub(output.len());
    if remaining == 0 {
        limitations.push(format!(
            "PE .pdata function candidates skipped because the {MAX_FUNCTION_SYMBOLS}-entry function-symbol budget is exhausted"
        ));
        return;
    }
    let Some(section) = file.section_by_name(".pdata") else {
        return;
    };
    match section.data() {
        Ok(data) => output.extend(
            parse_pe_runtime_function_table(data, image_base)
                .into_iter()
                .take(remaining),
        ),
        Err(error) => limitations.push(format!("could not read PE .pdata function table: {error}")),
    }
}


fn read_uleb128(data: &[u8], offset: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *data.get(*offset)?;
        *offset = offset.checked_add(1)?;
        let payload = u64::from(byte & 0x7f);
        if payload > (u64::MAX >> shift) {
            return None;
        }
        value |= payload << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
    }
    None
}

fn parse_macho_function_starts(data: &[u8]) -> Vec<FunctionCandidate> {
    const LC_SEGMENT: u32 = 0x1;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_FUNCTION_STARTS: u32 = 0x26;

    let Some(magic) = read_pe_u32(data, 0) else {
        return Vec::new();
    };
    let (header_size, is_64) = match magic {
        0xfeed_face => (28usize, false),
        0xfeed_facf => (32usize, true),
        _ => return Vec::new(),
    };
    let (Some(command_count), Some(command_bytes)) = (
        read_pe_u32(data, 16).and_then(|value| usize::try_from(value).ok()),
        read_pe_u32(data, 20).and_then(|value| usize::try_from(value).ok()),
    ) else {
        return Vec::new();
    };
    if command_count > MAX_MACHO_LOAD_COMMANDS {
        return Vec::new();
    }
    let Some(commands_end) = header_size.checked_add(command_bytes) else {
        return Vec::new();
    };
    if commands_end > data.len() {
        return Vec::new();
    }

    let mut text_address = None;
    let mut function_data = None;
    let mut cursor = header_size;
    for _ in 0..command_count {
        let (Some(command), Some(command_size)) = (
            read_pe_u32(data, cursor),
            read_pe_u32(data, cursor.saturating_add(4))
                .and_then(|value| usize::try_from(value).ok()),
        ) else {
            return Vec::new();
        };
        if command_size < 8 {
            return Vec::new();
        }
        let Some(command_end) = cursor.checked_add(command_size) else {
            return Vec::new();
        };
        if command_end > commands_end {
            return Vec::new();
        }

        match command {
            LC_SEGMENT_64 if is_64 && command_size >= 72 => {
                if data.get(cursor + 8..cursor + 24).is_some_and(|name| name.starts_with(b"__TEXT")) {
                    text_address = read_pe_u64(data, cursor + 24);
                }
            }
            LC_SEGMENT if !is_64 && command_size >= 56 => {
                if data.get(cursor + 8..cursor + 24).is_some_and(|name| name.starts_with(b"__TEXT")) {
                    text_address = read_pe_u32(data, cursor + 24).map(u64::from);
                }
            }
            LC_FUNCTION_STARTS if command_size >= 16 => {
                let (Some(file_offset), Some(size)) = (
                    read_pe_u32(data, cursor + 8).and_then(|value| usize::try_from(value).ok()),
                    read_pe_u32(data, cursor + 12).and_then(|value| usize::try_from(value).ok()),
                ) else {
                    return Vec::new();
                };
                if size > MAX_FUNCTION_STARTS_DATA_SIZE {
                    return Vec::new();
                }
                let Some(end) = file_offset.checked_add(size) else {
                    return Vec::new();
                };
                let Some(bytes) = data.get(file_offset..end) else {
                    return Vec::new();
                };
                function_data = Some(bytes);
            }
            _ => {}
        }
        cursor = command_end;
    }

    let (Some(mut address), Some(encoded_starts)) = (text_address, function_data) else {
        return Vec::new();
    };
    let mut output = Vec::new();
    let mut offset = 0usize;
    while output.len() < MAX_FUNCTION_SYMBOLS {
        let Some(delta) = read_uleb128(encoded_starts, &mut offset) else {
            break;
        };
        if delta == 0 {
            break;
        }
        let Some(next_address) = address.checked_add(delta) else {
            break;
        };
        address = next_address;
        output.push(FunctionCandidate {
            name: format!("<macho-function-0x{address:X}>"),
            address,
            declared_size: None,
            recovered_from: "macho_lc_function_starts".to_owned(),
        });
    }
    output
}

fn read_macho_u32(data: &[u8], offset: usize, little_endian: bool) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if little_endian { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
}

fn read_macho_u64(data: &[u8], offset: usize, little_endian: bool) -> Option<u64> {
    let bytes: [u8; 8] = data.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if little_endian { u64::from_le_bytes(bytes) } else { u64::from_be_bytes(bytes) })
}

/// Parses FAT_MAGIC/FAT_CIGAM and their 64-bit variants without trusting offsets.
fn parse_macho_fat_slices(data: &[u8]) -> Result<Option<Vec<MachOFatSlice>>, String> {
    let Some(magic) = data.get(..4) else {
        return Ok(None);
    };
    let (little_endian, fat64) = match magic {
        [0xca, 0xfe, 0xba, 0xbe] => (false, false),
        [0xbe, 0xba, 0xfe, 0xca] => (true, false),
        [0xca, 0xfe, 0xba, 0xbf] => (false, true),
        [0xbf, 0xba, 0xfe, 0xca] => (true, true),
        _ => return Ok(None),
    };
    let count = read_macho_u32(data, 4, little_endian)
        .ok_or_else(|| "truncated Mach-O universal header".to_owned())? as usize;
    if count == 0 || count > 64 {
        return Err(format!("invalid Mach-O universal architecture count: {count}"));
    }
    let entry_size = if fat64 { 32usize } else { 20usize };
    let table_size = count.checked_mul(entry_size)
        .and_then(|size| 8usize.checked_add(size))
        .ok_or_else(|| "Mach-O universal architecture table size overflow".to_owned())?;
    if table_size > data.len() {
        return Err("Mach-O universal architecture table exceeds the file".to_owned());
    }

    let mut slices = Vec::with_capacity(count);
    for index in 0..count {
        let entry = 8usize + index * entry_size;
        let cpu_type = read_macho_u32(data, entry, little_endian)
            .ok_or_else(|| "truncated Mach-O universal architecture entry".to_owned())? as i32;
        let cpu_subtype = read_macho_u32(data, entry + 4, little_endian)
            .ok_or_else(|| "truncated Mach-O universal architecture entry".to_owned())? as i32;
        let (offset, size, alignment) = if fat64 {
            (
                read_macho_u64(data, entry + 8, little_endian)
                    .and_then(|value| usize::try_from(value).ok()),
                read_macho_u64(data, entry + 16, little_endian)
                    .and_then(|value| usize::try_from(value).ok()),
                read_macho_u32(data, entry + 24, little_endian),
            )
        } else {
            (
                read_macho_u32(data, entry + 8, little_endian).map(|value| value as usize),
                read_macho_u32(data, entry + 12, little_endian).map(|value| value as usize),
                read_macho_u32(data, entry + 16, little_endian),
            )
        };
        let offset = offset.ok_or_else(|| "Mach-O universal slice offset is out of range".to_owned())?;
        let size = size.ok_or_else(|| "Mach-O universal slice size is out of range".to_owned())?;
        let alignment = alignment.ok_or_else(|| "truncated Mach-O universal alignment".to_owned())?;
        let max_alignment = if fat64 { 63 } else { 31 };
        if alignment > max_alignment {
            return Err(format!("invalid Mach-O universal slice alignment exponent: {alignment}"));
        }
        let alignment_mask = (1u64 << alignment) - 1;
        if (offset as u64) & alignment_mask != 0 {
            return Err(format!("Mach-O universal slice {index} is not correctly aligned"));
        }
        let end = offset.checked_add(size)
            .ok_or_else(|| format!("Mach-O universal slice {index} range overflow"))?;
        if size == 0 || offset < table_size || end > data.len() {
            return Err(format!("Mach-O universal slice {index} has an invalid file range"));
        }
        slices.push(MachOFatSlice { cpu_type, cpu_subtype, offset, size });
    }
    let mut ordered = slices.clone();
    ordered.sort_by_key(|slice| slice.offset);
    for pair in ordered.windows(2) {
        let previous_end = pair[0].offset.checked_add(pair[0].size)
            .ok_or_else(|| "Mach-O universal slice range overflow".to_owned())?;
        if previous_end > pair[1].offset {
            return Err("Mach-O universal slices overlap".to_owned());
        }
    }
    Ok(Some(slices))
}

fn macho_file_offset_to_vm_address(data: &[u8], file_offset: u64) -> Option<u64> {
    const LC_SEGMENT: u32 = 0x1;
    const LC_SEGMENT_64: u32 = 0x19;
    let magic = read_pe_u32(data, 0)?;
    let (header_size, is_64) = match magic {
        0xfeed_face => (28usize, false),
        0xfeed_facf => (32usize, true),
        _ => return None,
    };
    let command_count = read_pe_u32(data, 16)? as usize;
    let command_bytes = read_pe_u32(data, 20)? as usize;
    let commands_end = header_size.checked_add(command_bytes)?;
    if command_count > MAX_MACHO_LOAD_COMMANDS || commands_end > data.len() {
        return None;
    }
    let mut cursor = header_size;
    for _ in 0..command_count {
        let command = read_pe_u32(data, cursor)?;
        let command_size = read_pe_u32(data, cursor.checked_add(4)?)? as usize;
        let command_end = cursor.checked_add(command_size)?;
        if command_size < 8 || command_end > commands_end {
            return None;
        }
        let (vm_address, file_start, file_size) = match command {
            LC_SEGMENT_64 if is_64 && command_size >= 72 => (
                read_pe_u64(data, cursor + 24)?,
                read_pe_u64(data, cursor + 40)?,
                read_pe_u64(data, cursor + 48)?,
            ),
            LC_SEGMENT if !is_64 && command_size >= 56 => (
                u64::from(read_pe_u32(data, cursor + 24)?),
                u64::from(read_pe_u32(data, cursor + 32)?),
                u64::from(read_pe_u32(data, cursor + 36)?),
            ),
            _ => {
                cursor = command_end;
                continue;
            }
        };
        let file_end = file_start.checked_add(file_size)?;
        if file_offset >= file_start && file_offset < file_end {
            return vm_address.checked_add(file_offset - file_start);
        }
        cursor = command_end;
    }
    None
}

fn parse_macho_text_segment_address(data: &[u8]) -> Option<u64> {
    const LC_SEGMENT: u32 = 0x1;
    const LC_SEGMENT_64: u32 = 0x19;
    let magic = read_pe_u32(data, 0)?;
    let (header_size, is_64) = match magic {
        0xfeed_face => (28usize, false),
        0xfeed_facf => (32usize, true),
        _ => return None,
    };
    let command_count = read_pe_u32(data, 16)? as usize;
    let command_bytes = read_pe_u32(data, 20)? as usize;
    if command_count > MAX_MACHO_LOAD_COMMANDS
        || header_size.checked_add(command_bytes)? > data.len()
    {
        return None;
    }
    let mut cursor = header_size;
    for _ in 0..command_count {
        let command = read_pe_u32(data, cursor)?;
        let command_size = read_pe_u32(data, cursor.checked_add(4)?)? as usize;
        let command_end = cursor.checked_add(command_size)?;
        if command_size < 8 || command_end > header_size + command_bytes {
            return None;
        }
        match command {
            LC_SEGMENT_64 if is_64 && command_size >= 72 => {
                if data.get(cursor + 8..cursor + 24)?.starts_with(b"__TEXT") {
                    return read_pe_u64(data, cursor + 24);
                }
            }
            LC_SEGMENT if !is_64 && command_size >= 56 => {
                if data.get(cursor + 8..cursor + 24)?.starts_with(b"__TEXT") {
                    return read_pe_u32(data, cursor + 24).map(u64::from);
                }
            }
            _ => {}
        }
        cursor = command_end;
    }
    None
}

fn parse_macho_compact_unwind(
    data: &[u8],
    text_address: u64,
    limitations: &mut Vec<String>,
) -> Vec<FunctionCandidate> {
    const HEADER_SIZE: usize = 28;
    const INDEX_ENTRY_SIZE: usize = 12;
    const REGULAR_PAGE_KIND: u32 = 2;
    const COMPRESSED_PAGE_KIND: u32 = 3;

    if data.len() > MAX_UNWIND_SECTION_SIZE {
        limitations.push(format!("skipped __unwind_info larger than {MAX_UNWIND_SECTION_SIZE} bytes"));
        return Vec::new();
    }
    if data.len() < HEADER_SIZE {
        limitations.push("skipped truncated Mach-O __unwind_info header".to_owned());
        return Vec::new();
    }
    let Some(version) = read_pe_u32(data, 0) else { return Vec::new() };
    let (Some(common_offset), Some(common_count), Some(index_offset), Some(index_count)) = (
        read_pe_u32(data, 4).map(|value| value as usize),
        read_pe_u32(data, 8).map(|value| value as usize),
        read_pe_u32(data, 20).map(|value| value as usize),
        read_pe_u32(data, 24).map(|value| value as usize),
    ) else { return Vec::new() };
    if version != 1 || index_count < 2 || index_count > MAX_FUNCTION_SYMBOLS + 1
        || common_count > MAX_FUNCTION_SYMBOLS
    {
        limitations.push("skipped unsupported or invalid Mach-O compact-unwind header".to_owned());
        return Vec::new();
    }
    let Some(common_bytes) = common_count.checked_mul(4) else { return Vec::new() };
    if common_offset.checked_add(common_bytes).is_none_or(|end| end > data.len()) {
        limitations.push("Mach-O compact-unwind common encoding array is out of bounds".to_owned());
        return Vec::new();
    }
    let Some(index_bytes) = index_count.checked_mul(INDEX_ENTRY_SIZE) else { return Vec::new() };
    if index_offset.checked_add(index_bytes).is_none_or(|end| end > data.len()) {
        limitations.push("Mach-O compact-unwind index array is out of bounds".to_owned());
        return Vec::new();
    }

    let mut output = Vec::new();
    let mut previous_function_offset = None;
    for index in 0..index_count.saturating_sub(1) {
        if output.len() >= MAX_FUNCTION_SYMBOLS { break; }
        let entry = index_offset + index * INDEX_ENTRY_SIZE;
        let (Some(function_offset), Some(page_offset)) = (
            read_pe_u32(data, entry),
            read_pe_u32(data, entry + 4).map(|value| value as usize),
        ) else { break };
        if previous_function_offset.is_some_and(|previous| function_offset < previous) {
            limitations.push("Mach-O compact-unwind index is not sorted".to_owned());
            break;
        }
        previous_function_offset = Some(function_offset);
        if page_offset == 0 { continue; }
        let Some(kind) = read_pe_u32(data, page_offset) else {
            limitations.push("Mach-O compact-unwind page header is out of bounds".to_owned());
            break;
        };
        let (Some(entry_page_offset), Some(entry_count)) = (
            read_pe_u16(data, page_offset + 4).map(usize::from),
            read_pe_u16(data, page_offset + 6).map(usize::from),
        ) else { break };
        if entry_count > MAX_FUNCTION_SYMBOLS {
            limitations.push("Mach-O compact-unwind page entry count exceeds its limit".to_owned());
            break;
        }
        let next_function_offset = read_pe_u32(data, index_offset + (index + 1) * INDEX_ENTRY_SIZE)
            .unwrap_or(u32::MAX);
        let mut page_entries = Vec::with_capacity(entry_count);
        match kind {
            REGULAR_PAGE_KIND => {
                if entry_page_offset < 8 {
                    limitations.push("Mach-O regular compact-unwind page has an invalid entry offset".to_owned());
                    break;
                }
                let Some(entries_start) = page_offset.checked_add(entry_page_offset) else { break };
                let Some(entries_size) = entry_count.checked_mul(8) else { break };
                if entries_start.checked_add(entries_size).is_none_or(|end| end > data.len()) {
                    limitations.push("Mach-O regular compact-unwind page entries are out of bounds".to_owned());
                    break;
                }
                for entry_index in 0..entry_count {
                    let current = entries_start + entry_index * 8;
                    let Some(offset) = read_pe_u32(data, current) else { break };
                    if offset < function_offset || offset >= next_function_offset {
                        limitations.push("Mach-O regular compact-unwind entry falls outside its index range".to_owned());
                        continue;
                    }
                    page_entries.push(offset);
                }
            }
            COMPRESSED_PAGE_KIND => {
                let (Some(encodings_page_offset), Some(encodings_count)) = (
                    read_pe_u16(data, page_offset + 8).map(usize::from),
                    read_pe_u16(data, page_offset + 10).map(usize::from),
                ) else { break };
                if entry_page_offset < 12 || (encodings_count > 0 && encodings_page_offset < 12) {
                    limitations.push("Mach-O compressed compact-unwind page has invalid data offsets".to_owned());
                    break;
                }
                let Some(entries_start) = page_offset.checked_add(entry_page_offset) else { break };
                let Some(entries_size) = entry_count.checked_mul(4) else { break };
                let Some(encodings_start) = page_offset.checked_add(encodings_page_offset) else { break };
                let Some(encodings_size) = encodings_count.checked_mul(4) else { break };
                if entries_start.checked_add(entries_size).is_none_or(|end| end > data.len())
                    || encodings_start.checked_add(encodings_size).is_none_or(|end| end > data.len())
                {
                    limitations.push("Mach-O compressed compact-unwind page data is out of bounds".to_owned());
                    break;
                }
                for entry_index in 0..entry_count {
                    let current = entries_start + entry_index * 4;
                    let Some(packed) = read_pe_u32(data, current) else { break };
                    let encoding_index = (packed >> 24) as usize;
                    let function_offset = packed & 0x00ff_ffff;
                    if encoding_index >= common_count + encodings_count {
                        limitations.push("Mach-O compressed compact-unwind entry references a missing encoding".to_owned());
                        continue;
                    }
                    if function_offset < read_pe_u32(data, entry).unwrap_or(0)
                        || function_offset >= next_function_offset
                    {
                        limitations.push("Mach-O compressed compact-unwind entry falls outside its index range".to_owned());
                        continue;
                    }
                    page_entries.push(function_offset);
                }
            }
            _ => {
                limitations.push(format!("unsupported Mach-O compact-unwind page kind {kind}"));
                continue;
            }
        }
        for function_offset in page_entries {
            let Some(address) = text_address.checked_add(u64::from(function_offset)) else { continue };
            output.push(FunctionCandidate {
                name: format!("<macho-unwind-function-0x{address:X}>"),
                address,
                declared_size: None,
                recovered_from: "macho_compact_unwind".to_owned(),
            });
            if output.len() >= MAX_FUNCTION_SYMBOLS { break; }
        }
    }
    output.sort_by_key(|candidate| candidate.address);
    output.dedup_by_key(|candidate| candidate.address);
    output
}

fn parse_eh_frame_function_ranges(
    data: &[u8],
    endian: gimli::RunTimeEndian,
    address_size: u8,
    eh_frame_address: u64,
    text_address: Option<u64>,
    got_address: Option<u64>,
    limitations: &mut Vec<String>,
) -> Vec<FunctionCandidate> {
    use gimli::UnwindSection;

    if data.len() > MAX_UNWIND_SECTION_SIZE {
        limitations.push(format!(
            "skipped .eh_frame larger than {MAX_UNWIND_SECTION_SIZE} bytes"
        ));
        return Vec::new();
    }

    let mut eh_frame = gimli::EhFrame::new(data, endian);
    eh_frame.set_address_size(address_size);
    let mut bases = gimli::BaseAddresses::default().set_eh_frame(eh_frame_address);
    if let Some(address) = text_address {
        bases = bases.set_text(address);
    }
    if let Some(address) = got_address {
        bases = bases.set_got(address);
    }

    let mut entries = eh_frame.entries(&bases);
    let mut output = Vec::new();
    let mut entry_count = 0usize;
    loop {
        let entry = match entries.next() {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            Err(error) => {
                limitations.push(format!("stopped .eh_frame parsing after malformed CFI data: {error}"));
                break;
            }
        };
        if entry_count >= MAX_FUNCTION_SYMBOLS {
            limitations.push(format!(
                ".eh_frame entry parsing capped at {MAX_FUNCTION_SYMBOLS} records"
            ));
            break;
        }
        entry_count += 1;
        match entry {
            gimli::CieOrFde::Cie(_) => {}
            gimli::CieOrFde::Fde(partial) => {
                let fde = match partial.parse(|_, bases, offset| {
                    eh_frame.cie_from_offset(bases, offset)
                }) {
                    Ok(fde) => fde,
                    Err(error) => {
                        limitations.push(format!("could not fully parse an .eh_frame FDE: {error}"));
                        continue;
                    }
                };
                let start = fde.initial_address();
                let size = fde.len();
                let Some(end) = start.checked_add(size) else {
                    continue;
                };
                if size == 0 || end <= start {
                    continue;
                }
                output.push(FunctionCandidate {
                    name: format!("<eh-frame-function-0x{start:X}>"),
                    address: start,
                    declared_size: Some(size),
                    recovered_from: "eh_frame_fde".to_owned(),
                });
            }
        }
    }
    output
}

fn collect_eh_frame_functions(
    file: &object::File<'_>,
    output: &mut Vec<FunctionCandidate>,
    limitations: &mut Vec<String>,
) {
    if !matches!(file.format(), object::BinaryFormat::Elf | object::BinaryFormat::MachO) {
        return;
    }
    let Some(section) = file
        .section_by_name(".eh_frame")
        .or_else(|| file.section_by_name("__eh_frame"))
    else {
        return;
    };
    let text_address = file
        .sections()
        .find(|candidate| candidate.kind() == SectionKind::Text)
        .map(|candidate| candidate.address());
    let got_address = file.section_by_name(".got").map(|candidate| candidate.address());
    let endian = if file.is_little_endian() {
        gimli::RunTimeEndian::Little
    } else {
        gimli::RunTimeEndian::Big
    };
    let address_size = if file.is_64() { 8 } else { 4 };
    match section.data() {
        Ok(data) => {
            let remaining = MAX_FUNCTION_SYMBOLS.saturating_sub(output.len());
            if remaining == 0 {
                limitations.push("skipped .eh_frame because the function candidate budget is exhausted".to_owned());
                return;
            }
            output.extend(
                parse_eh_frame_function_ranges(
                    data,
                    endian,
                    address_size,
                    section.address(),
                    text_address,
                    got_address,
                    limitations,
                )
                .into_iter()
                .take(remaining),
            );
        }
        Err(error) => limitations.push(format!("could not read .eh_frame: {error}")),
    }
}


fn dwarf_value_string<R: gimli::Reader>(
    dwarf: &gimli::Dwarf<R>,
    unit: &gimli::Unit<R>,
    value: gimli::AttributeValue<R>,
) -> Option<String> {
    let value = dwarf.attr_string(unit, value).ok()?;
    value.to_string_lossy().ok().map(|name| name.into_owned())
}

fn join_dwarf_source_path(directory: Option<&str>, file_name: &str) -> String {
    let is_absolute = file_name.starts_with('/')
        || file_name.starts_with('\\')
        || file_name.as_bytes().get(1) == Some(&b':');
    let Some(directory) = directory.filter(|directory| !directory.is_empty()) else {
        return file_name.to_owned();
    };
    if is_absolute {
        return file_name.to_owned();
    }
    let directory = directory.trim_end_matches(['/', '\\']);
    if directory.is_empty() {
        file_name.to_owned()
    } else {
        format!("{directory}/{file_name}")
    }
}

fn dwarf_entry_name_at_offset<R: gimli::Reader>(
    dwarf: &gimli::Dwarf<R>,
    offset: gimli::DebugInfoOffset<R::Offset>,
    depth: u8,
) -> Option<String> {
    let mut units = dwarf.units();
    loop {
        let header = units.next().ok()??;
        let Some(unit_offset) = offset.to_unit_offset(&header) else {
            continue;
        };
        let unit = dwarf.unit(header).ok()?;
        let entry = unit.entry(unit_offset).ok()?;
        return dwarf_entry_name(dwarf, &unit, &entry, depth);
    }
}

fn dwarf_entry_name<R: gimli::Reader>(
    dwarf: &gimli::Dwarf<R>,
    unit: &gimli::Unit<R>,
    entry: &gimli::DebuggingInformationEntry<R>,
    depth: u8,
) -> Option<String> {
    for attribute in [gimli::DW_AT_linkage_name, gimli::DW_AT_name] {
        let Some(value) = entry.attr_value(attribute).ok().flatten() else {
            continue;
        };
        if let Some(name) = dwarf_value_string(dwarf, unit, value) {
            if !name.is_empty() {
                return Some(name);
            }
        }
    }

    if depth >= 4 {
        return None;
    }
    for attribute in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        let Some(value) = entry.attr_value(attribute).ok().flatten() else {
            continue;
        };
        let name = match value {
            gimli::AttributeValue::UnitRef(offset) => {
                let origin = unit.entry(offset).ok()?;
                dwarf_entry_name(dwarf, unit, &origin, depth + 1)
            }
            gimli::AttributeValue::DebugInfoRef(offset) => {
                dwarf_entry_name_at_offset(dwarf, offset, depth + 1)
            }
            gimli::AttributeValue::DebugInfoRefSup(offset) => dwarf
                .sup()
                .and_then(|supplementary| {
                    dwarf_entry_name_at_offset(supplementary, offset, depth + 1)
                }),
            _ => None,
        };
        if let Some(name) = name {
            return Some(name);
        }
    }
    None
}

fn decompress_dwarf_section(
    compressed: object::read::CompressedData<'_>,
    max_size: usize,
) -> Result<Vec<u8>, String> {
    use object::read::CompressionFormat;
    use std::io::Read;

    let declared_size = usize::try_from(compressed.uncompressed_size)
        .map_err(|_| "declared decompressed size does not fit memory limits".to_owned())?;
    if declared_size > max_size {
        return Err(format!(
            "declared decompressed size {declared_size} exceeds the limit {max_size}"
        ));
    }

    let mut bytes = Vec::with_capacity(declared_size);
    let output_limit = u64::try_from(declared_size)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    match compressed.format {
        CompressionFormat::None => bytes.extend_from_slice(compressed.data),
        CompressionFormat::Zlib => {
            let decoder = flate2::read::ZlibDecoder::new(compressed.data);
            decoder
                .take(output_limit)
                .read_to_end(&mut bytes)
                .map_err(|error| format!("invalid zlib stream: {error}"))?;
        }
        CompressionFormat::Zstandard => {
            let decoder = zstd::stream::read::Decoder::new(compressed.data)
                .map_err(|error| format!("invalid zstandard stream: {error}"))?;
            decoder
                .take(output_limit)
                .read_to_end(&mut bytes)
                .map_err(|error| format!("invalid zstandard stream: {error}"))?;
        }
        CompressionFormat::Unknown => {
            return Err("unsupported DWARF compression format".to_owned());
        }
        _ => return Err("unsupported DWARF compression format".to_owned()),
    }

    if bytes.len() != declared_size {
        return Err(format!(
            "decompressed size mismatch: expected {declared_size} bytes, got {}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn canonical_dwarf_section_name(name: &str) -> Option<String> {
    let suffix = name
        .strip_prefix(".zdebug_")
        .or_else(|| name.strip_prefix("__zdebug_"))
        .or_else(|| name.strip_prefix("__debug_"))
        .or_else(|| name.strip_prefix(".debug_"))?;
    (!suffix.is_empty()).then(|| format!(".debug_{suffix}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DwarfSupInfo {
    version: u16,
    is_supplementary: bool,
    filename: Vec<u8>,
    checksum: Vec<u8>,
}

fn read_dwarf_sup_section(file: &object::File<'_>) -> Result<Option<Vec<u8>>, String> {
    let mut result = None;
    for section in file.sections() {
        let Ok(name) = section.name() else { continue };
        if canonical_dwarf_section_name(name).as_deref() != Some(".debug_sup") {
            continue;
        }
        if result.is_some() {
            return Err("ambiguous duplicate .debug_sup sections".to_owned());
        }
        let data = section.data()
            .map_err(|error| format!("could not read .debug_sup: {error}"))?;
        if data.len() > 64 * 1024 {
            return Err(".debug_sup exceeds the 64 KiB metadata limit".to_owned());
        }
        result = Some(data.to_owned());
    }
    Ok(result)
}

fn read_dwarf_uleb128(data: &[u8], cursor: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *data.get(*cursor)?;
        *cursor = cursor.checked_add(1)?;
        let payload = u64::from(byte & 0x7f);
        if payload > (u64::MAX >> shift) {
            return None;
        }
        value |= payload << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift = shift.checked_add(7)?;
    }
    None
}

fn parse_dwarf_sup(data: &[u8], endian: gimli::RunTimeEndian) -> Result<DwarfSupInfo, String> {
    if data.len() < 4 {
        return Err("truncated .debug_sup header".to_owned());
    }
    let version = match endian {
        gimli::RunTimeEndian::Little => u16::from_le_bytes([data[0], data[1]]),
        gimli::RunTimeEndian::Big => u16::from_be_bytes([data[0], data[1]]),
    };
    if version != 5 {
        return Err(format!("unsupported .debug_sup version {version}"));
    }
    let is_supplementary = match data[2] {
        0 => false,
        1 => true,
        value => return Err(format!("invalid .debug_sup is_supplementary value {value}")),
    };
    let filename_start = 3usize;
    let filename_end = data[filename_start..]
        .iter()
        .position(|byte| *byte == 0)
        .and_then(|offset| filename_start.checked_add(offset))
        .ok_or_else(|| ".debug_sup filename is not NUL-terminated".to_owned())?;
    let filename = data[filename_start..filename_end].to_vec();
    let mut cursor = filename_end + 1;
    let checksum_len = usize::try_from(read_dwarf_uleb128(data, &mut cursor)
        .ok_or_else(|| "invalid .debug_sup checksum length".to_owned())?)
        .map_err(|_| ".debug_sup checksum length exceeds addressable memory".to_owned())?;
    let checksum_end = cursor.checked_add(checksum_len)
        .ok_or_else(|| ".debug_sup checksum range overflow".to_owned())?;
    if checksum_end != data.len() {
        return Err(".debug_sup checksum is truncated or followed by unexpected bytes".to_owned());
    }
    Ok(DwarfSupInfo {
        version,
        is_supplementary,
        filename,
        checksum: data[cursor..checksum_end].to_vec(),
    })
}

fn validate_dwarf_supplementary_link(
    main_file: &object::File<'_>,
    supplementary_file: &object::File<'_>,
    endian: gimli::RunTimeEndian,
) -> Result<(), String> {
    if main_file.format() != supplementary_file.format() {
        return Err("supplementary DWARF object has a different object format".to_owned());
    }
    if main_file.is_little_endian() != supplementary_file.is_little_endian() {
        return Err("supplementary DWARF object has a different byte order".to_owned());
    }
    if main_file.is_64() != supplementary_file.is_64() {
        return Err("supplementary DWARF object has a different address size".to_owned());
    }

    let mut linked = false;
    if let Some(main_data) = read_dwarf_sup_section(main_file)? {
        linked = true;
        let main = parse_dwarf_sup(&main_data, endian)?;
        if main.is_supplementary || main.filename.is_empty() || main.checksum.is_empty() {
            return Err("main .debug_sup metadata does not identify a supplementary object and checksum".to_owned());
        }
        let supplementary_data = read_dwarf_sup_section(supplementary_file)?
            .ok_or_else(|| "supplementary object is missing its .debug_sup identity section".to_owned())?;
        let supplementary = parse_dwarf_sup(&supplementary_data, endian)?;
        if !supplementary.is_supplementary || !supplementary.filename.is_empty() {
            return Err("supplementary object's .debug_sup marker or filename is invalid".to_owned());
        }
        if main.checksum != supplementary.checksum {
            return Err("supplementary .debug_sup checksum does not match the main object".to_owned());
        }
    }

    if let Some((_, expected_build_id)) = main_file.gnu_debugaltlink()
        .map_err(|error| format!("could not read .gnu_debugaltlink: {error}"))?
    {
        linked = true;
        if expected_build_id.is_empty() {
            return Err(".gnu_debugaltlink does not contain a build ID".to_owned());
        }
        let actual_build_id = supplementary_file.build_id()
            .map_err(|error| format!("could not read supplementary build ID: {error}"))?
            .ok_or_else(|| "supplementary object has no GNU build ID".to_owned())?;
        if actual_build_id != expected_build_id {
            return Err(".gnu_debugaltlink build ID does not match the supplied supplementary object".to_owned());
        }
    }

    if !linked {
        return Err("main object has neither .debug_sup nor .gnu_debugaltlink metadata".to_owned());
    }
    Ok(())
}

fn load_supplementary_dwarf_sections(
    main_file: &object::File<'_>,
    bytes: &[u8],
    endian: gimli::RunTimeEndian,
) -> Result<gimli::DwarfSections<Vec<u8>>, String> {
    use gimli::DwarfSections;
    const MAX_SUPPLEMENTARY_SIZE: usize = 512 * 1024 * 1024;
    const MAX_SECTION_SIZE: usize = 64 * 1024 * 1024;
    const MAX_TOTAL_SIZE: usize = 192 * 1024 * 1024;
    const MAX_SECTIONS: usize = 32;

    if bytes.len() > MAX_SUPPLEMENTARY_SIZE {
        return Err(format!("supplementary object exceeds the {MAX_SUPPLEMENTARY_SIZE}-byte limit"));
    }
    let file = object::File::parse(bytes)
        .map_err(|error| format!("could not parse supplementary DWARF object: {error}"))?;
    validate_dwarf_supplementary_link(main_file, &file, endian)?;

    let mut sections = std::collections::HashMap::<String, Vec<u8>>::new();
    let mut total_size = 0usize;
    let mut section_count = 0usize;
    for section in file.sections() {
        let Ok(raw_name) = section.name() else { continue };
        let Some(name) = canonical_dwarf_section_name(raw_name) else { continue };
        if name == ".debug_sup" {
            continue;
        }
        if section_count >= MAX_SECTIONS {
            return Err(format!("supplementary DWARF section count exceeds {MAX_SECTIONS}"));
        }
        section_count += 1;
        if sections.contains_key(&name) {
            return Err(format!("ambiguous duplicate supplementary DWARF section {name}"));
        }
        let compressed = section.compressed_data()
            .map_err(|error| format!("could not inspect supplementary section {raw_name}: {error}"))?;
        let declared_size = usize::try_from(compressed.uncompressed_size)
            .map_err(|_| format!("supplementary section {raw_name} size is not addressable"))?;
        let next_total = total_size.saturating_add(declared_size);
        if declared_size > MAX_SECTION_SIZE || next_total > MAX_TOTAL_SIZE {
            return Err(format!("supplementary section {raw_name} exceeds the DWARF parsing budget"));
        }
        let data = decompress_dwarf_section(compressed, MAX_SECTION_SIZE)
            .map_err(|error| format!("could not decompress supplementary section {raw_name}: {error}"))?;
        total_size = next_total;
        sections.insert(name, data);
    }
    if !sections.contains_key(".debug_info") || !sections.contains_key(".debug_abbrev") {
        return Err("supplementary object is missing .debug_info or .debug_abbrev".to_owned());
    }
    DwarfSections::load(|id| {
        Ok::<Vec<u8>, gimli::Error>(sections.get(id.name()).cloned().unwrap_or_default())
    }).map_err(|error| format!("could not initialize supplementary DWARF sections: {error}"))
}

#[cfg(test)]
fn collect_dwarf_function_candidates(
    file: &object::File<'_>,
    output: &mut Vec<FunctionCandidate>,
    source_lines: &mut Vec<SourceLineMapping>,
    limitations: &mut Vec<String>,
    dwarf_companion: Option<&[u8]>,
) {
    collect_dwarf_function_candidates_with_sup(
        file, output, source_lines, limitations, dwarf_companion, None,
    );
}

fn collect_dwarf_function_candidates_with_sup(
    file: &object::File<'_>,
    output: &mut Vec<FunctionCandidate>,
    source_lines: &mut Vec<SourceLineMapping>,
    limitations: &mut Vec<String>,
    dwarf_companion: Option<&[u8]>,
    dwarf_supplementary: Option<&[u8]>,
) {
    use gimli::{ColumnType, DwarfSections, EndianSlice};

    if !matches!(file.format(), object::BinaryFormat::Elf | object::BinaryFormat::MachO) {
        return;
    }

    const MAX_DWARF_SECTION_SIZE: usize = 64 * 1024 * 1024;
    const MAX_DWARF_TOTAL_SIZE: usize = 192 * 1024 * 1024;
    const MAX_DWARF_SECTIONS: usize = 32;
    const MAX_DWARF_UNITS: usize = 65_536;
    const MAX_DWARF_ENTRIES: usize = 1_000_000;
    const MAX_DWARF_LINE_ROWS: usize = 1_000_000;

    let endian = if file.is_little_endian() {
        gimli::RunTimeEndian::Little
    } else {
        gimli::RunTimeEndian::Big
    };

    // Own the section buffers before creating gimli readers. This is required
    // for safely retaining decompressed bytes while the DWARF parser runs.
    let mut section_data = std::collections::HashMap::<String, Vec<u8>>::new();
    let mut duplicate_sections = std::collections::HashSet::<String>::new();
    let mut total_size = 0usize;
    let mut section_count = 0usize;

    for section in file.sections() {
        let Ok(raw_name) = section.name() else {
            continue;
        };
        let Some(canonical_name) = canonical_dwarf_section_name(raw_name) else {
            continue;
        };
        if duplicate_sections.contains(&canonical_name) {
            continue;
        }
        if section_data.contains_key(&canonical_name) {
            section_data.remove(&canonical_name);
            duplicate_sections.insert(canonical_name.clone());
            limitations.push(format!(
                "skipped ambiguous duplicate DWARF section {canonical_name}"
            ));
            continue;
        }
        if section_count >= MAX_DWARF_SECTIONS {
            limitations.push(format!(
                "DWARF section count capped at {MAX_DWARF_SECTIONS}"
            ));
            break;
        }
        section_count += 1;

        let compressed = match section.compressed_data() {
            Ok(data) => data,
            Err(error) => {
                limitations.push(format!(
                    "could not inspect DWARF section {raw_name}: {error}"
                ));
                continue;
            }
        };
        let declared_size = match usize::try_from(compressed.uncompressed_size) {
            Ok(size) => size,
            Err(_) => {
                limitations.push(format!(
                    "skipped DWARF section {raw_name}: declared size does not fit memory limits"
                ));
                continue;
            }
        };
        let next_total = total_size.saturating_add(declared_size);
        if declared_size > MAX_DWARF_SECTION_SIZE || next_total > MAX_DWARF_TOTAL_SIZE {
            limitations.push(format!(
                "skipped DWARF section {raw_name}: decompressed size exceeds the bounded parsing budget"
            ));
            continue;
        }
        let bytes = match decompress_dwarf_section(compressed, MAX_DWARF_SECTION_SIZE) {
            Ok(bytes) => bytes,
            Err(error) => {
                limitations.push(format!(
                    "could not decompress/read DWARF section {raw_name}: {error}"
                ));
                continue;
            }
        };
        total_size = next_total;
        section_data.insert(canonical_name, bytes);
    }

    if !section_data.contains_key(".debug_info") {
        if section_data.keys().any(|name| name.ends_with(".debug_info.dwo")) {
            limitations.push(
                "split DWARF sections were found, but no matching skeleton .debug_info section is available"
                    .to_owned(),
            );
        }
        return;
    }

    let owned_dwarf = match DwarfSections::load(|id| {
        Ok::<Vec<u8>, gimli::Error>(
            section_data.get(id.name()).cloned().unwrap_or_default(),
        )
    }) {
        Ok(dwarf) => dwarf,
        Err(error) => {
            limitations.push(format!("could not initialize DWARF sections: {error}"));
            return;
        }
    };
    let mut dwarf = owned_dwarf.borrow(|section| EndianSlice::new(section, endian));
    let owned_sup_dwarf = dwarf_supplementary.and_then(|bytes| {
        match load_supplementary_dwarf_sections(file, bytes, endian) {
            Ok(sections) => Some(sections),
            Err(error) => {
                limitations.push(format!("ignored supplementary DWARF object: {error}"));
                None
            }
        }
    });
    if let Some(sections) = owned_sup_dwarf.as_ref() {
        let supplementary = sections.borrow(|section| EndianSlice::new(section, endian));
        dwarf.set_sup(supplementary);
    }

    let mut units = dwarf.units();
    let mut unit_count = 0usize;
    let mut entry_count = 0usize;
    let mut line_row_budget_exhausted = false;
    loop {
        let header = match units.next() {
            Ok(Some(header)) => header,
            Ok(None) => break,
            Err(error) => {
                limitations.push(format!("stopped DWARF unit parsing after malformed data: {error}"));
                break;
            }
        };
        if unit_count >= MAX_DWARF_UNITS {
            limitations.push(format!("DWARF unit parsing capped at {MAX_DWARF_UNITS} units"));
            break;
        }
        unit_count += 1;

        let unit = match dwarf.unit(header) {
            Ok(unit) => unit,
            Err(error) => {
                limitations.push(format!("skipped malformed DWARF compilation unit: {error}"));
                continue;
            }
        };
        if !line_row_budget_exhausted {
            if let Some(program) = unit.line_program.clone() {
                let mut rows = program.rows();
            loop {
                let (header, row) = match rows.next_row() {
                    Ok(Some(row)) => row,
                    Ok(None) => break,
                    Err(error) => {
                        limitations.push(format!("stopped DWARF line-table parsing after malformed data: {error}"));
                        break;
                    }
                };
                if row.end_sequence() {
                    continue;
                }
                let Some(line) = row.line() else {
                    continue;
                };
                let Some(file_entry) = row.file(header) else {
                    continue;
                };
                let Some(file_name) = dwarf_value_string(&dwarf, &unit, file_entry.path_name()) else {
                    continue;
                };
                let directory_value = file_entry.directory(header)
                    .or_else(|| unit.comp_dir.clone().map(gimli::AttributeValue::String));
                let directory = directory_value
                    .and_then(|value| dwarf_value_string(&dwarf, &unit, value));
                let file = join_dwarf_source_path(directory.as_deref(), &file_name);
                let column = match row.column() {
                    ColumnType::Column(column) => column.get(),
                    ColumnType::LeftEdge => 0,
                };
                source_lines.push(SourceLineMapping {
                    address: row.address(),
                    file,
                    line: line.get(),
                    column,
                    discriminator: row.discriminator(),
                    is_statement: row.is_stmt(),
                });
                if source_lines.len() >= MAX_DWARF_LINE_ROWS {
                    limitations.push(format!(
                        "DWARF line-row parsing capped at {MAX_DWARF_LINE_ROWS} records"
                    ));
                    line_row_budget_exhausted = true;
                    break;
                }
            }
            }
        }

        // Source mappings are independent of recovered function-name capacity.
        if output.len() >= MAX_FUNCTION_SYMBOLS {
            continue;
        }

        let mut entries = unit.entries();
        loop {
            if output.len() >= MAX_FUNCTION_SYMBOLS {
                break;
            }
            let entry = match entries.next_dfs() {
                Ok(Some((_, entry))) => entry,
                Ok(None) => break,
                Err(error) => {
                    limitations.push(format!("stopped DWARF DIE parsing after malformed data: {error}"));
                    break;
                }
            };
            entry_count += 1;
            if entry_count > MAX_DWARF_ENTRIES {
                limitations.push(format!("DWARF DIE parsing capped at {MAX_DWARF_ENTRIES} entries"));
                return;
            }

            let recovered_from = match entry.tag() {
                gimli::DW_TAG_subprogram => "dwarf_subprogram",
                gimli::DW_TAG_inlined_subroutine => "dwarf_inlined_subroutine",
                _ => continue,
            };
            let Some(name) = dwarf_entry_name(&dwarf, &unit, entry, 0) else {
                continue;
            };
            let mut ranges = match dwarf.die_ranges(&unit, entry) {
                Ok(ranges) => ranges,
                Err(error) => {
                    limitations.push(format!("could not read address ranges for DWARF function {name}: {error}"));
                    continue;
                }
            };
            loop {
                let range = match ranges.next() {
                    Ok(Some(range)) => range,
                    Ok(None) => break,
                    Err(error) => {
                        limitations.push(format!("stopped reading DWARF ranges for {name}: {error}"));
                        break;
                    }
                };
                if range.end <= range.begin {
                    continue;
                }
                output.push(FunctionCandidate {
                    name: name.clone(),
                    address: range.begin,
                    declared_size: Some(range.end - range.begin),
                    recovered_from: recovered_from.to_owned(),
                });
                if output.len() >= MAX_FUNCTION_SYMBOLS {
                    limitations.push(format!(
                        "DWARF function candidate parsing capped at {MAX_FUNCTION_SYMBOLS} records"
                    ));
                    break;
                }
            }
        }
    }
    if let Some(companion) = dwarf_companion {
        collect_dwarf_companion_candidates(
            &owned_dwarf,
            companion,
            endian,
            output,
            source_lines,
            limitations,
        );
    }
}

fn collect_split_dwarf_unit<R: gimli::Reader>(
    dwarf: &gimli::Dwarf<R>,
    skeleton: &gimli::Unit<R>,
    mut split_unit: gimli::Unit<R>,
    output: &mut Vec<FunctionCandidate>,
    source_lines: &mut Vec<SourceLineMapping>,
    limitations: &mut Vec<String>,
    entries_seen: &mut usize,
    line_rows_seen: &mut usize,
) {
    const MAX_SPLIT_DWARF_ENTRIES: usize = 1_000_000;
    const MAX_SPLIT_DWARF_LINE_ROWS: usize = 1_000_000;
    if skeleton.dwo_id.is_none() || split_unit.dwo_id != skeleton.dwo_id {
        limitations.push("ignored split DWARF unit with a missing or mismatched DWO ID".to_owned());
        return;
    }
    split_unit.copy_relocated_attributes(skeleton);

    // Split line tables live in the companion rather than the skeleton object.
    // Keep the same global row budget across every matched DWO/DWP contribution.
    if let Some(program) = split_unit.line_program.clone() {
        let mut rows = program.rows();
        loop {
            let (header, row) = match rows.next_row() {
                Ok(Some(row)) => row,
                Ok(None) => break,
                Err(error) => {
                    limitations.push(format!("stopped split DWARF line-table parsing: {error}"));
                    break;
                }
            };
            if row.end_sequence() {
                continue;
            }
            let (Some(line), Some(file_entry)) = (row.line(), row.file(header)) else {
                continue;
            };
            let Some(file_name) = dwarf_value_string(dwarf, &split_unit, file_entry.path_name()) else {
                continue;
            };
            let directory_value = file_entry.directory(header)
                .or_else(|| split_unit.comp_dir.clone().map(gimli::AttributeValue::String));
            let directory = directory_value
                .and_then(|value| dwarf_value_string(dwarf, &split_unit, value));
            source_lines.push(SourceLineMapping {
                address: row.address(),
                file: join_dwarf_source_path(directory.as_deref(), &file_name),
                line: line.get(),
                column: match row.column() {
                    gimli::ColumnType::Column(column) => column.get(),
                    gimli::ColumnType::LeftEdge => 0,
                },
                discriminator: row.discriminator(),
                is_statement: row.is_stmt(),
            });
            *line_rows_seen = line_rows_seen.saturating_add(1);
            if *line_rows_seen >= MAX_SPLIT_DWARF_LINE_ROWS {
                limitations.push(format!(
                    "split DWARF line-row parsing capped at {MAX_SPLIT_DWARF_LINE_ROWS} records"
                ));
                break;
            }
        }
    }

    let mut entries = split_unit.entries();
    loop {
        let entry = match entries.next_dfs() {
            Ok(Some((_, entry))) => entry,
            Ok(None) => break,
            Err(error) => {
                limitations.push(format!("stopped split DWARF DIE parsing: {error}"));
                break;
            }
        };
        *entries_seen = (*entries_seen).saturating_add(1);
        if *entries_seen > MAX_SPLIT_DWARF_ENTRIES {
            limitations.push(format!(
                "split DWARF DIE parsing capped at {MAX_SPLIT_DWARF_ENTRIES} entries"
            ));
            return;
        }
        if output.len() >= MAX_FUNCTION_SYMBOLS {
            limitations.push("split DWARF function candidate budget exhausted".to_owned());
            return;
        }
        let recovered_from = match entry.tag() {
            gimli::DW_TAG_subprogram => "split_dwarf_subprogram",
            gimli::DW_TAG_inlined_subroutine => "split_dwarf_inlined_subroutine",
            _ => continue,
        };
        let Some(name) = dwarf_entry_name(dwarf, &split_unit, entry, 0) else {
            continue;
        };
        let mut ranges = match dwarf.die_ranges(&split_unit, entry) {
            Ok(ranges) => ranges,
            Err(error) => {
                limitations.push(format!("could not read split DWARF ranges for {name}: {error}"));
                continue;
            }
        };
        loop {
            let range = match ranges.next() {
                Ok(Some(range)) => range,
                Ok(None) => break,
                Err(error) => {
                    limitations.push(format!("stopped split DWARF ranges for {name}: {error}"));
                    break;
                }
            };
            if range.end <= range.begin {
                continue;
            }
            output.push(FunctionCandidate {
                name: name.clone(),
                address: range.begin,
                declared_size: Some(range.end - range.begin),
                recovered_from: recovered_from.to_owned(),
            });
            if output.len() >= MAX_FUNCTION_SYMBOLS {
                limitations.push("split DWARF function candidate budget exhausted".to_owned());
                return;
            }
        }
    }
}

fn collect_dwarf_companion_candidates(
    parent_sections: &gimli::DwarfSections<Vec<u8>>,
    bytes: &[u8],
    endian: gimli::RunTimeEndian,
    output: &mut Vec<FunctionCandidate>,
    source_lines: &mut Vec<SourceLineMapping>,
    limitations: &mut Vec<String>,
) {
    use gimli::{DwarfPackageSections, DwarfSections, EndianSlice};
    const MAX_COMPANION_SIZE: usize = 512 * 1024 * 1024;
    const MAX_SECTION_SIZE: usize = 64 * 1024 * 1024;
    const MAX_TOTAL_SIZE: usize = 192 * 1024 * 1024;
    const MAX_SECTIONS: usize = 32;

    if bytes.len() > MAX_COMPANION_SIZE {
        limitations.push(format!(
            "ignored DWARF companion: {} bytes exceeds the {MAX_COMPANION_SIZE}-byte limit",
            bytes.len()
        ));
        return;
    }
    let file = match object::File::parse(bytes) {
        Ok(file) => file,
        Err(error) => {
            limitations.push(format!("could not parse DWARF companion: {error}"));
            return;
        }
    };
    if !matches!(file.format(), object::BinaryFormat::Elf | object::BinaryFormat::MachO) {
        limitations.push("ignored DWARF companion with unsupported object format".to_owned());
        return;
    }
    if file.is_little_endian() != matches!(endian, gimli::RunTimeEndian::Little) {
        limitations.push("ignored DWARF companion with a different byte order".to_owned());
        return;
    }

    let mut sections = std::collections::HashMap::<String, Vec<u8>>::new();
    let mut ambiguous = std::collections::HashSet::<String>::new();
    let mut total_size = 0usize;
    let mut section_count = 0usize;
    for section in file.sections() {
        let Ok(raw_name) = section.name() else { continue };
        let Some(name) = canonical_dwarf_section_name(raw_name) else { continue };
        if section_count >= MAX_SECTIONS {
            limitations.push(format!("DWARF companion section count capped at {MAX_SECTIONS}"));
            break;
        }
        section_count += 1;
        if ambiguous.contains(&name) {
            continue;
        }
        if sections.contains_key(&name) {
            sections.remove(&name);
            ambiguous.insert(name.clone());
            limitations.push(format!("ignored ambiguous duplicate DWARF companion section {name}"));
            continue;
        }
        let compressed = match section.compressed_data() {
            Ok(data) => data,
            Err(error) => {
                limitations.push(format!("could not inspect companion section {name}: {error}"));
                continue;
            }
        };
        let declared = match usize::try_from(compressed.uncompressed_size) {
            Ok(size) => size,
            Err(_) => {
                limitations.push(format!("ignored companion section {name}: invalid declared size"));
                continue;
            }
        };
        if declared > MAX_SECTION_SIZE || total_size.saturating_add(declared) > MAX_TOTAL_SIZE {
            limitations.push(format!("ignored companion section {name}: DWARF memory budget exceeded"));
            continue;
        }
        match decompress_dwarf_section(compressed, MAX_SECTION_SIZE) {
            Ok(data) => {
                total_size = total_size.saturating_add(data.len());
                sections.insert(name.clone(), data);
            }
            Err(error) => limitations.push(format!("could not decompress companion section {name}: {error}")),
        }
    }

    let mut entries_seen = 0usize;
    let mut line_rows_seen = 0usize;
    if sections.contains_key(".debug_cu_index") {
        let owned = match DwarfPackageSections::load(|id| {
            let name = id.dwo_name().unwrap_or_else(|| id.name());
            Ok::<Vec<u8>, gimli::Error>(sections.get(name).cloned().unwrap_or_default())
        }) {
            Ok(owned) => owned,
            Err(error) => {
                limitations.push(format!("could not load DWP package sections: {error}"));
                return;
            }
        };
        let empty = EndianSlice::new(&[] as &[u8], endian);
        let package = match owned.borrow(|section| EndianSlice::new(section, endian), empty) {
            Ok(package) => package,
            Err(error) => {
                limitations.push(format!("could not parse DWP package index: {error}"));
                return;
            }
        };
        let parent = parent_sections.borrow(|section| EndianSlice::new(section, endian));
        let mut units = parent.units();
        let mut matched = 0usize;
        loop {
            let header = match units.next() {
                Ok(Some(header)) => header,
                Ok(None) => break,
                Err(error) => {
                    limitations.push(format!("could not enumerate skeleton units for DWP: {error}"));
                    break;
                }
            };
            let skeleton = match parent.unit(header) {
                Ok(unit) => unit,
                Err(error) => {
                    limitations.push(format!("could not parse skeleton unit for DWP: {error}"));
                    continue;
                }
            };
            let Some(id) = skeleton.dwo_id else { continue };
            match package.find_cu(id, &parent) {
                Ok(Some(split)) => {
                    let mut split_units = split.units();
                    loop {
                        let split_header = match split_units.next() {
                            Ok(Some(header)) => header,
                            Ok(None) => break,
                            Err(error) => {
                                limitations.push(format!("could not enumerate DWP contribution {:#x}: {error}", id.0));
                                break;
                            }
                        };
                        match split.unit(split_header) {
                            Ok(unit) if unit.dwo_id == Some(id) => {
                                collect_split_dwarf_unit(
                                    &split, &skeleton, unit, output, source_lines, limitations,
                                    &mut entries_seen, &mut line_rows_seen,
                                );
                                matched += 1;
                            }
                            Ok(_) => limitations.push(format!("ignored DWP unit with mismatched DWO ID {:#x}", id.0)),
                            Err(error) => limitations.push(format!("could not parse DWP split unit: {error}")),
                        }
                    }
                }
                Ok(None) => {}
                Err(error) => limitations.push(format!("could not resolve DWP contribution {:#x}: {error}", id.0)),
            }
        }
        if matched == 0 {
            limitations.push("DWP package contains no contribution matching a skeleton DWO ID".to_owned());
        }
    } else {
        let owned = match DwarfSections::load(|id| {
            let name = id.dwo_name().unwrap_or_else(|| id.name());
            Ok::<Vec<u8>, gimli::Error>(sections.get(name).cloned().unwrap_or_default())
        }) {
            Ok(owned) => owned,
            Err(error) => {
                limitations.push(format!("could not load DWO companion sections: {error}"));
                return;
            }
        };
        let parent = parent_sections.borrow(|section| EndianSlice::new(section, endian));
        let mut split = owned.borrow(|section| EndianSlice::new(section, endian));
        split.make_dwo(&parent);
        let mut units = split.units();
        let mut matched = 0usize;
        loop {
            let header = match units.next() {
                Ok(Some(header)) => header,
                Ok(None) => break,
                Err(error) => {
                    limitations.push(format!("could not enumerate DWO compilation units: {error}"));
                    break;
                }
            };
            let unit = match split.unit(header) {
                Ok(unit) => unit,
                Err(error) => {
                    limitations.push(format!("could not parse DWO compilation unit: {error}"));
                    continue;
                }
            };
            let Some(id) = unit.dwo_id else {
                limitations.push("ignored DWO unit without a DWO ID".to_owned());
                continue;
            };
            let mut skeleton_units = parent.units();
            let mut skeleton = None;
            loop {
                let skeleton_header = match skeleton_units.next() {
                    Ok(Some(header)) => header,
                    Ok(None) => break,
                    Err(error) => {
                        limitations.push(format!("could not scan parent DWARF skeleton units: {error}"));
                        break;
                    }
                };
                match parent.unit(skeleton_header) {
                    Ok(candidate) if candidate.dwo_id == Some(id) => {
                        skeleton = Some(candidate);
                        break;
                    }
                    Ok(_) => {}
                    Err(error) => limitations.push(format!("could not parse parent skeleton unit: {error}")),
                }
            }
            if let Some(skeleton) = skeleton {
                collect_split_dwarf_unit(
                    &split, &skeleton, unit, output, source_lines, limitations,
                    &mut entries_seen, &mut line_rows_seen,
                );
                matched += 1;
            } else {
                limitations.push(format!("ignored DWO unit with unmatched DWO ID {:#x}", id.0));
            }
        }
        if matched == 0 {
            limitations.push("DWO companion contains no unit matching a parent skeleton DWO ID".to_owned());
        }
    }
}

pub fn disassemble_binary(
    path: impl AsRef<Path>,
    max_instructions: usize,
) -> Result<DisassemblyReport, DisassemblyError> {
    disassemble_binary_with_dwarf_companion(path, None, max_instructions)
}

/// Disassemble a binary with an optional external DWARF companion (.dwo or .dwp).
/// Both inputs are read with the same 512 MiB cap and are never executed.
pub fn disassemble_binary_with_dwarf_companion(
    path: impl AsRef<Path>,
    dwarf_companion: Option<&Path>,
    max_instructions: usize,
) -> Result<DisassemblyReport, DisassemblyError> {
    disassemble_binary_with_dwarf_files(path, dwarf_companion, None, max_instructions)
}

/// Disassemble a binary with optional split-DWARF and supplementary-object files.
pub fn disassemble_binary_with_dwarf_files(
    path: impl AsRef<Path>,
    dwarf_companion: Option<&Path>,
    dwarf_supplementary: Option<&Path>,
    max_instructions: usize,
) -> Result<DisassemblyReport, DisassemblyError> {
    let path = path.as_ref();
    let read_bounded = |input: &Path| -> Result<Vec<u8>, DisassemblyError> {
        let metadata = fs::metadata(input)?;
        if metadata.len() > MAX_BINARY_SIZE {
            return Err(DisassemblyError::TooLarge {
                limit: MAX_BINARY_SIZE,
                actual: metadata.len(),
            });
        }
        let file = fs::File::open(input)?;
        let mut bytes = Vec::new();
        file.take(MAX_BINARY_SIZE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BINARY_SIZE {
            return Err(DisassemblyError::TooLarge {
                limit: MAX_BINARY_SIZE,
                actual: bytes.len() as u64,
            });
        }
        Ok(bytes)
    };
    let bytes = read_bounded(path)?;
    let companion_bytes = dwarf_companion.map(read_bounded).transpose()?;
    let supplementary_bytes = dwarf_supplementary.map(read_bounded).transpose()?;
    disassemble_binary_bytes_with_dwarf_files(
        path.display().to_string(),
        &bytes,
        companion_bytes.as_deref(),
        supplementary_bytes.as_deref(),
        max_instructions,
    )
}

/// Disassemble x86/x86-64 code from a PE, ELF or Mach-O executable in memory.
pub fn disassemble_binary_bytes(
    display_path: impl Into<String>,
    bytes: &[u8],
    max_instructions: usize,
) -> Result<DisassemblyReport, DisassemblyError> {
    disassemble_binary_bytes_with_dwarf_companion(display_path, bytes, None, max_instructions)
}

/// Disassemble a binary and optionally enrich function recovery from a matching
/// DWO or DWP companion. The companion is never executed.
pub fn disassemble_binary_bytes_with_dwarf_companion(
    display_path: impl Into<String>,
    bytes: &[u8],
    dwarf_companion: Option<&[u8]>,
    max_instructions: usize,
) -> Result<DisassemblyReport, DisassemblyError> {
    disassemble_binary_bytes_with_dwarf_files(
        display_path, bytes, dwarf_companion, None, max_instructions,
    )
}

/// Disassemble a binary with optional split-DWARF and supplementary DWARF data.
pub fn disassemble_binary_bytes_with_dwarf_files(
    display_path: impl Into<String>,
    bytes: &[u8],
    dwarf_companion: Option<&[u8]>,
    dwarf_supplementary: Option<&[u8]>,
    max_instructions: usize,
) -> Result<DisassemblyReport, DisassemblyError> {
    if bytes.len() as u64 > MAX_BINARY_SIZE {
        return Err(DisassemblyError::TooLarge {
            limit: MAX_BINARY_SIZE,
            actual: bytes.len() as u64,
        });
    }
    let display_path = display_path.into();
    if let Some(slices) = parse_macho_fat_slices(bytes)
        .map_err(DisassemblyError::Parse)?
    {
        let total_budget = max_instructions.clamp(1, MAX_INSTRUCTIONS);
        let base_budget = total_budget / slices.len();
        let remainder = total_budget % slices.len();
        let mut slice_reports = Vec::with_capacity(slices.len());
        let mut limitations = Vec::new();

        for (index, slice) in slices.iter().enumerate() {
            let slice_bytes = &bytes[slice.offset..slice.offset + slice.size];
            let slice_budget = base_budget + usize::from(index < remainder);
            let slice_path = format!(
                "{display_path} [Mach-O CPU {:#x}/{:#x}]",
                slice.cpu_type, slice.cpu_subtype
            );
            if slice_budget == 0 {
                let error = "global instruction budget leaves no capacity for this architecture slice".to_owned();
                limitations.push(format!("slice {index}: {error}"));
                slice_reports.push(MachOSliceReport {
                    cpu_type: slice.cpu_type,
                    cpu_subtype: slice.cpu_subtype,
                    file_offset: slice.offset as u64,
                    file_size: slice.size as u64,
                    architecture: "not_analyzed".to_owned(),
                    bitness: 0,
                    report: None,
                    error: Some(error),
                });
                continue;
            }

            match disassemble_binary_bytes_with_dwarf_files(
                slice_path,
                slice_bytes,
                dwarf_companion,
                dwarf_supplementary,
                slice_budget,
            ) {
                Ok(report) => {
                    let architecture = report.architecture.clone();
                    let bitness = report.bitness;
                    slice_reports.push(MachOSliceReport {
                        cpu_type: slice.cpu_type,
                        cpu_subtype: slice.cpu_subtype,
                        file_offset: slice.offset as u64,
                        file_size: slice.size as u64,
                        architecture,
                        bitness,
                        report: Some(Box::new(report)),
                        error: None,
                    });
                }
                Err(error) => {
                    let message = error.to_string();
                    limitations.push(format!("slice {index}: {message}"));
                    slice_reports.push(MachOSliceReport {
                        cpu_type: slice.cpu_type,
                        cpu_subtype: slice.cpu_subtype,
                        file_offset: slice.offset as u64,
                        file_size: slice.size as u64,
                        architecture: "unsupported_or_invalid".to_owned(),
                        bitness: 0,
                        report: None,
                        error: Some(message),
                    });
                }
            }
        }

        return Ok(DisassemblyReport {
            path: display_path,
            format: "MachOUniversal".to_owned(),
            architecture: "Universal".to_owned(),
            bitness: 0,
            entry_point: 0,
            functions: Vec::new(),
            indirect_control_flow_sites: Vec::new(),
            jump_tables: Vec::new(),
            source_lines: Vec::new(),
            decoded_instructions: slice_reports
                .iter()
                .filter_map(|slice| slice.report.as_ref())
                .map(|report| report.decoded_instructions)
                .sum(),
            limitations,
            macho_slices: slice_reports,
        });
    }

    let file = object::File::parse(bytes)
        .map_err(|error| DisassemblyError::Parse(error.to_string()))?;
    let architecture = format!("{:?}", file.architecture());
    let bitness = match file.architecture() {
        object::Architecture::I386 | object::Architecture::Arm => 32,
        object::Architecture::X86_64 | object::Architecture::Aarch64 => 64,
        other => {
            return Err(DisassemblyError::UnsupportedArchitecture(format!("{other:?}")));
        }
    };
    if !file.is_little_endian() {
        return Err(DisassemblyError::UnsupportedArchitecture(format!(
            "{architecture} big-endian"
        )));
    }

    let instruction_limit = max_instructions.clamp(1, MAX_INSTRUCTIONS);
    let mut entry_point = file.entry();
    if file.format() == object::BinaryFormat::MachO && entry_point != 0 {
        // LC_MAIN stores a file offset, whereas disassembly operates on VM addresses.
        if let Some(virtual_address) = macho_file_offset_to_vm_address(bytes, entry_point) {
            entry_point = virtual_address;
        }
    }
    let mut code_sections = Vec::new();
    let mut oversized_code_sections = Vec::new();
    for section in file.sections() {
        if section.kind() != SectionKind::Text {
            continue;
        }
        let data = section
            .data()
            .map_err(|error| DisassemblyError::Parse(error.to_string()))?;
        if data.is_empty() {
            continue;
        }
        if data.len() > MAX_CODE_SECTION_SIZE {
            oversized_code_sections.push(section.name().unwrap_or("<unnamed>").to_owned());
            continue;
        }
        code_sections.push((
            section.name().unwrap_or("<unnamed>").to_owned(),
            section.address(),
            data,
        ));
    }
    if code_sections.is_empty() {
        return Err(DisassemblyError::NoCodeSections);
    }

    let mut functions: Vec<DisassembledFunction> = Vec::new();
    let mut limitations = Vec::new();
    let arm_literal_sections = if architecture == "Arm" {
        collect_arm_literal_sections(&file, &code_sections, &mut limitations)
    } else {
        Vec::new()
    };
    let mut function_symbols = Vec::new();
    collect_function_symbols(
        file.symbols().take(MAX_FUNCTION_SYMBOLS),
        &mut function_symbols,
    );
    if function_symbols.len() < MAX_FUNCTION_SYMBOLS {
        let remaining = MAX_FUNCTION_SYMBOLS - function_symbols.len();
        collect_function_symbols(file.dynamic_symbols().take(remaining), &mut function_symbols);
    }
    collect_pe_runtime_functions(&file, &mut function_symbols, &mut limitations);
    collect_eh_frame_functions(&file, &mut function_symbols, &mut limitations);
    let mut source_lines = Vec::new();
    collect_dwarf_function_candidates_with_sup(
        &file,
        &mut function_symbols,
        &mut source_lines,
        &mut limitations,
        dwarf_companion,
        dwarf_supplementary,
    );
    source_lines.sort_by(|left, right| {
        (left.address, left.file.as_str(), left.line, left.column, left.discriminator)
            .cmp(&(right.address, right.file.as_str(), right.line, right.column, right.discriminator))
    });
    source_lines.dedup();
    if file.format() == object::BinaryFormat::MachO {
        let remaining = MAX_FUNCTION_SYMBOLS.saturating_sub(function_symbols.len());
        if remaining > 0 {
            function_symbols.extend(
                parse_macho_function_starts(bytes)
                    .into_iter()
                    .take(remaining),
            );
        } else {
            limitations.push("skipped Mach-O LC_FUNCTION_STARTS because the function candidate budget is exhausted".to_owned());
        }

        if let Some(text_address) = parse_macho_text_segment_address(bytes) {
            if let Some(unwind_section) = file.section_by_name("__unwind_info") {
                match unwind_section.data() {
                    Ok(data) => {
                        let remaining = MAX_FUNCTION_SYMBOLS.saturating_sub(function_symbols.len());
                        function_symbols.extend(
                            parse_macho_compact_unwind(data, text_address, &mut limitations)
                                .into_iter()
                                .take(remaining),
                        );
                    }
                    Err(error) => limitations.push(format!("could not read Mach-O __unwind_info: {error}")),
                }
            }
        } else if file.section_by_name("__unwind_info").is_some() {
            limitations.push("could not locate the Mach-O __TEXT segment for compact-unwind addresses".to_owned());
        }
    }
    function_symbols.sort_by_key(|candidate| candidate.address);
    function_symbols.dedup_by(|left, right| {
        if left.address == right.address {
            // Symbol names are more authoritative than synthesized .pdata labels.
            if left.recovered_from != "symbol_table"
                && right.recovered_from == "symbol_table"
            {
                *left = right.clone();
            }
            left.declared_size = left.declared_size.or(right.declared_size);
            true
        } else {
            false
        }
    });
    if function_symbols.len() == MAX_FUNCTION_SYMBOLS {
        limitations.push(format!(
            "function symbol input capped at {MAX_FUNCTION_SYMBOLS} entries"
        ));
    }
    if !oversized_code_sections.is_empty() {
        limitations.push(format!(
            "skipped code sections larger than {MAX_CODE_SECTION_SIZE} bytes: {}",
            oversized_code_sections.join(", ")
        ));
    }
    let mut remaining_instructions = instruction_limit;

    for (section_name, section_address, section_data) in &code_sections {
        if remaining_instructions == 0 || functions.len() >= MAX_FUNCTIONS {
            break;
        }
        let section_end = section_address.saturating_add(section_data.len() as u64);
        let start_index = function_symbols
            .partition_point(|candidate| candidate.address < *section_address);
        let end_index = function_symbols
            .partition_point(|candidate| candidate.address < section_end);
        let mut candidates = function_symbols[start_index..end_index].to_vec();

        if entry_point >= *section_address
            && entry_point < section_end
            && !candidates.iter().any(|candidate| candidate.address == entry_point)
        {
            candidates.push(FunctionCandidate {
                name: "<entry-point>".to_owned(),
                address: entry_point,
                declared_size: None,
                recovered_from: "executable_entry_point".to_owned(),
            });
            candidates.sort_by_key(|candidate| candidate.address);
        }

        if candidates.is_empty() {
            limitations.push(format!(
                "section {section_name} has no function symbols or entry point; it was not linearly decoded"
            ));
            continue;
        }

        let mut candidate_index = 0usize;
        let mut known_addresses = candidates
            .iter()
            .map(|candidate| candidate.address)
            .collect::<std::collections::HashSet<_>>();

        while candidate_index < candidates.len() {
            if remaining_instructions == 0 || functions.len() >= MAX_FUNCTIONS {
                break;
            }
            let mut candidate = candidates[candidate_index].clone();
            candidate_index += 1;
            let thumb_mode = architecture == "Arm" && candidate.address & 1 != 0;
            if architecture == "Arm" {
                candidate.address &= !1;
            }
            if functions.iter().any(|function| function.address == candidate.address) {
                continue;
            }

            let next_symbol = candidates
                .iter()
                .filter(|next| next.address > candidate.address)
                .map(|next| next.address)
                .min();
            let inferred_end = next_symbol.unwrap_or(section_end);
            let end_address = candidate
                .declared_size
                .and_then(|size| candidate.address.checked_add(size))
                .unwrap_or(inferred_end)
                .min(inferred_end)
                .min(section_end);
            if end_address <= candidate.address {
                continue;
            }

            let start_offset = (candidate.address - section_address) as usize;
            let available = (end_address - candidate.address) as usize;
            let function_size = available.min(MAX_FUNCTION_BYTES);
            let code = &section_data[start_offset..start_offset + function_size];
            let (instructions, decoder_truncated, call_targets) = match architecture.as_str() {
                "Aarch64" => decode_aarch64_recursive(code, candidate.address, remaining_instructions),
                "Arm" => decode_armv7_recursive_with_literals(
                    code,
                    candidate.address,
                    &arm_literal_sections,
                    thumb_mode,
                    remaining_instructions,
                ),
                _ => decode_x86_recursive(bitness, code, candidate.address, remaining_instructions),
            };
            remaining_instructions = remaining_instructions.saturating_sub(instructions.len());
            if instructions.is_empty() {
                continue;
            }
            let decoded_end = instructions
                .iter()
                .map(|instruction| instruction.address.saturating_add(u64::from(instruction.size)))
                .max()
                .unwrap_or(candidate.address);
            let truncated = decoder_truncated || function_size < available;
            functions.push(DisassembledFunction {
                name: candidate.name.clone(),
                section: section_name.clone(),
                address: candidate.address,
                range_end: decoded_end,
                declared_size: candidate.declared_size,
                recovered_from: candidate.recovered_from.clone(),
                basic_blocks: build_control_flow(&instructions),
                instructions,
                references: Vec::new(),
                truncated,
            });

            for target in call_targets {
                if target < *section_address || target >= section_end || !known_addresses.insert(target) {
                    continue;
                }
                if candidates.len() >= MAX_FUNCTIONS {
                    limitations.push(format!("recursive function discovery capped at {MAX_FUNCTIONS} functions"));
                    break;
                }
                candidates.push(FunctionCandidate {
                    name: format!("<call-target-0x{target:X}>"),
                    address: target,
                    declared_size: None,
                    recovered_from: "direct_call_target".to_owned(),
                });
            }
        }
    }

    if functions.is_empty() {
        limitations.push("no function could be decoded from available symbols or the entry point".to_owned());
    }
    if remaining_instructions == 0 {
        limitations.push(format!(
            "instruction output capped at {instruction_limit} instructions"
        ));
    }
    if functions.len() == MAX_FUNCTIONS {
        limitations.push(format!("function output capped at {MAX_FUNCTIONS} functions"));
    }
    if function_symbols.is_empty() {
        limitations.push("no function symbols found; function discovery starts at the executable entry point and follows reachable direct calls".to_owned());
    }
    limitations.push("symbol-derived function boundaries are best-effort; optimized, stripped, obfuscated and hand-written code may not expose complete function boundaries".to_owned());
    if architecture == "Aarch64" {
        limitations.push("AArch64 decoding uses the yaxpeax-arm backend; SVE/SVE2 and some evolving architectural extensions may be reported as undecodable".to_owned());
        limitations.push("AArch64 direct branches and direct calls are followed recursively; indirect register branches and jump tables are recorded as unresolved control flow".to_owned());
    } else {
        limitations.push("only little-endian x86/x86-64, AArch64 and initial ARMv7/Thumb linear decoding are supported; MIPS and other architectures are not yet supported".to_owned());
    }
    limitations.push("recursive traversal follows reachable direct branches and calls; indirect branch targets, jump tables and complete function boundaries remain best-effort".to_owned());

    attach_references(&mut functions);
    let mut indirect_control_flow_sites = collect_indirect_control_flow_sites(&functions);
    let relocation_evidence = collect_relocation_evidence(&file, bytes);
    attach_relocation_evidence(&mut indirect_control_flow_sites, &relocation_evidence);
    let jump_tables = collect_jump_table_candidates(&file, &functions, &code_sections, &arm_literal_sections);
    let mut jump_targets_by_function = std::collections::HashMap::<String, std::collections::HashMap<u64, Vec<u64>>>::new();
    for table in &jump_tables {
        let targets = jump_targets_by_function.entry(table.function.clone()).or_default();
        let instruction_targets = targets.entry(table.instruction_address).or_default();
        for entry in &table.entries {
            if !instruction_targets.contains(&entry.target_address) {
                instruction_targets.push(entry.target_address);
            }
        }
        instruction_targets.sort_unstable();
    }

    let next_function_by_name = functions
        .iter()
        .map(|function| {
            let next = functions
                .iter()
                .filter(|other| other.section == function.section && other.address > function.address)
                .map(|other| other.address)
                .min();
            (function.name.clone(), next)
        })
        .collect::<std::collections::HashMap<_, _>>();

    if architecture != "Aarch64" {
        for function in &mut functions {
            let Some(jump_targets) = jump_targets_by_function.get(&function.name) else {
                continue;
            };
            let Some((_, section_address, section_data)) = code_sections
                .iter()
                .find(|(name, _, _)| name == &function.section)
            else {
                continue;
            };
            let section_end = section_address.saturating_add(section_data.len() as u64);
            let next_function = next_function_by_name
                .get(&function.name)
                .copied()
                .flatten()
                .unwrap_or(section_end);
            let inferred_end = function
                .declared_size
                .and_then(|size| function.address.checked_add(size))
                .unwrap_or(next_function)
                .min(next_function)
                .min(section_end);
            if inferred_end <= function.address {
                continue;
            }
            let start_offset = (function.address - section_address) as usize;
            let available = (inferred_end - function.address) as usize;
            let code_size = available.min(MAX_FUNCTION_BYTES);
            let code = &section_data[start_offset..start_offset + code_size];
            let entries = jump_targets
                .values()
                .flatten()
                .copied()
                .filter(|target| *target >= function.address && *target < function.address.saturating_add(code_size as u64))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            if entries.is_empty() {
                continue;
            }
            let previous_count = function.instructions.len();
            let (instructions, decoder_truncated, _) = decode_x86_recursive_with_entries(
                bitness,
                code,
                function.address,
                &function.instructions,
                &entries,
                remaining_instructions,
            );
            let additional_count = instructions.len().saturating_sub(previous_count);
            remaining_instructions = remaining_instructions.saturating_sub(additional_count);
            function.instructions = instructions;
            function.range_end = function.instructions
                .iter()
                .map(|instruction| instruction.address.saturating_add(u64::from(instruction.size)))
                .max()
                .unwrap_or(function.address);
            function.truncated |= decoder_truncated;
            function.basic_blocks = build_control_flow_with_jump_targets(&function.instructions, jump_targets);
            if additional_count > 0 {
                limitations.push(format!(
                    "decoded {additional_count} additional instructions from jump-table destinations in {}",
                    function.name
                ));
            }
        }
    }
    for function in &mut functions {
        if let Some(jump_targets) = jump_targets_by_function.get(&function.name) {
            function.basic_blocks = build_control_flow_with_jump_targets(&function.instructions, jump_targets);
        }
    }
    if jump_tables.iter().any(|table| table.entries.len() >= 2) {
        limitations.push("indexed indirect branches yielded bounded jump-table entries; table bounds are heuristic and only entries pointing into executable sections are retained".to_owned());
    }
    let decoded_instructions = functions.iter().map(|function| function.instructions.len()).sum();
    Ok(DisassemblyReport {
        path: display_path,
        format: format!("{:?}", file.format()),
        architecture,
        bitness,
        entry_point,
        functions,
        indirect_control_flow_sites,
        jump_tables,
        source_lines,
        decoded_instructions,
        limitations,
        macho_slices: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_instruction(address: u64, mnemonic: &str, operands: &str, flow: &str) -> DisassembledInstruction {
        DisassembledInstruction {
            address,
            size: 2,
            bytes: String::new(),
            mnemonic: mnemonic.to_owned(),
            operands: operands.to_owned(),
            flow: flow.to_owned(),
            branch_target: None,
            memory_reference_address: None,
            memory_base_register: None,
            memory_index_register: None,
            memory_index_scale: None,
            memory_displacement: None,
            written_register: None,
            valid: true,
        }
    }

    #[test]
    fn recognizes_bounded_a32_pc_relative_branch_table() {
        let instruction = test_instruction(
            0x1000,
            "add",
            "pc, pc, r2, lsl #2",
            "IndirectBranch",
        );
        assert_eq!(
            a32_pc_relative_branch_table(&instruction),
            Some(("r2".to_owned(), 0x1008)),
        );

        let wrong_scale = test_instruction(
            0x1000,
            "add",
            "pc, pc, r2, lsl #1",
            "IndirectBranch",
        );
        assert_eq!(a32_pc_relative_branch_table(&wrong_scale), None);

        let non_pc_base = test_instruction(
            0x1000,
            "add",
            "pc, r1, r2, lsl #2",
            "IndirectBranch",
        );
        assert_eq!(a32_pc_relative_branch_table(&non_pc_base), None);
    }

    #[test]
    fn resolves_a32_pc_relative_branch_instruction_table() {
        let mut section = vec![0u8; 0x40];
        section[0x08..0x0c].copy_from_slice(&0xea00_0004u32.to_le_bytes()); // B 0x1020
        section[0x0c..0x10].copy_from_slice(&0xea00_0007u32.to_le_bytes()); // B 0x1030
        let sections = vec![(".text".to_owned(), 0x1000, section.as_slice())];
        let entries = resolve_a32_pc_relative_branch_table(&sections, 0x1008, 2);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].entry_address, 0x1008);
        assert_eq!(entries[0].target_address, 0x1020);
        assert_eq!(entries[1].entry_address, 0x100c);
        assert_eq!(entries[1].target_address, 0x1030);
    }

    #[test]
    fn rejects_a32_branch_table_bl_entries() {
        let mut section = vec![0u8; 0x40];
        section[0x08..0x0c].copy_from_slice(&0xeb00_0004u32.to_le_bytes()); // BL is not a switch entry
        let sections = vec![(".text".to_owned(), 0x1000, section.as_slice())];
        let entries = resolve_a32_pc_relative_branch_table(&sections, 0x1008, 1);
        assert!(entries.is_empty());
    }

    #[test]
    fn stops_a32_branch_table_at_non_executable_targets() {
        let mut section = vec![0u8; 0x40];
        section[0x08..0x0c].copy_from_slice(&0xea00_0004u32.to_le_bytes()); // B 0x1020
        section[0x0c..0x10].copy_from_slice(&0xea00_1ffau32.to_le_bytes()); // B outside .text
        let sections = vec![(".text".to_owned(), 0x1000, section.as_slice())];
        let entries = resolve_a32_pc_relative_branch_table(&sections, 0x1008, 2);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].target_address, 0x1020);
    }

    #[test]
    fn recognizes_a32_indexed_word_table_with_resolved_base_register() {
        let instruction = test_instruction(
            0x1004,
            "ldr",
            "pc, [r1, r0, lsl #2]",
            "IndirectBranch",
        );
        assert_eq!(
            a32_indexed_word_table(&instruction),
            Some(("r1".to_owned(), "r0".to_owned())),
        );

        let pc_base = test_instruction(
            0x1004,
            "ldr",
            "pc, [pc, r0, lsl #2]",
            "IndirectBranch",
        );
        assert_eq!(a32_indexed_word_table(&pc_base), None);
    }

    #[test]
    fn collects_non_pc_relative_a32_word_table_from_static_adr_base() {
        let mut text = vec![0u8; 0x40];
        text[0x10..0x14].copy_from_slice(&0x1010u32.to_le_bytes());
        text[0x14..0x18].copy_from_slice(&0x1020u32.to_le_bytes());
        let rodata = [
            0x10, 0x10, 0x00, 0x00, // target 0x1010
            0x20, 0x10, 0x00, 0x00, // target 0x1020
        ];
        let bytes = build_elf64_with_sections(
            vec![
                (".text", 1, 6, 0x1000, text, 4),
                (".rodata", 1, 2, 0x2000, rodata.to_vec(), 4),
            ],
            0x1000,
        );
        let file = object::File::parse(bytes.as_slice()).expect("ELF fixture");
        let code_sections = file.sections()
            .filter(|section| section.kind() == SectionKind::Text)
            .map(|section| (
                section.name().unwrap_or("<unnamed>").to_owned(),
                section.address(),
                section.data().expect("text data"),
            ))
            .collect::<Vec<_>>();
        let mut limitations = Vec::new();
        let literal_sections =
            collect_arm_literal_sections(&file, &code_sections, &mut limitations);

        let mut instructions = vec![
            test_instruction(0x1000, "cmp", "r0, #1", "Next"),
            test_instruction(0x1004, "bhi", "0x1030", "ConditionalBranch"),
            test_instruction(0x1008, "adr", "r1, #0x2000", "Next"),
            test_instruction(0x100c, "ldr", "pc, [r1, r0, lsl #2]", "IndirectBranch"),
        ];
        for instruction in &mut instructions {
            instruction.size = 4;
        }
        let function = DisassembledFunction {
            name: "indexed_switch".to_owned(),
            section: ".text".to_owned(),
            address: 0x1000,
            range_end: 0x1040,
            declared_size: Some(0x40),
            recovered_from: "test_fixture".to_owned(),
            instructions,
            basic_blocks: Vec::new(),
            references: Vec::new(),
            truncated: false,
        };
        let candidates = collect_jump_table_candidates(
            &file,
            &[function],
            &code_sections,
            &literal_sections,
        );
        let candidate = candidates.iter()
            .find(|candidate| candidate.instruction_address == 0x100c)
            .expect("non-PC-relative A32 table candidate");
        assert_eq!(candidate.table_address, Some(0x2000));
        assert_eq!(candidate.index_register, "r0");
        assert_eq!(candidate.base_register.as_deref(), Some("r1"));
        assert_eq!(candidate.entries.len(), 2);
        assert_eq!(candidate.entries[0].target_address, 0x1010);
        assert_eq!(candidate.entries[1].target_address, 0x1020);
        assert_eq!(candidate.resolution, "resolved_entries");
        assert!(limitations.is_empty());
    }

    #[test]
    fn collects_a32_pc_relative_branch_table_from_function_instructions() {
        let mut text = vec![0u8; 0x80];
        text[0x40..0x44].copy_from_slice(&0xeaff_fff2u32.to_le_bytes()); // B 0x1010
        text[0x44..0x48].copy_from_slice(&0xeaff_fff5u32.to_le_bytes()); // B 0x1020
        let bytes = build_elf64_with_sections(
            vec![(".text", 1, 6, 0x1000, text, 4)],
            0x1000,
        );
        let file = object::File::parse(bytes.as_slice()).expect("ELF fixture");
        let code_sections = file.sections()
            .filter(|section| section.kind() == SectionKind::Text)
            .map(|section| (
                section.name().unwrap_or("<unnamed>").to_owned(),
                section.address(),
                section.data().expect("text data"),
            ))
            .collect::<Vec<_>>();
        let literal_sections = code_sections
            .iter()
            .map(|(_, address, data)| (*address, *data))
            .collect::<Vec<_>>();
        let mut instructions = vec![
            test_instruction(0x1030, "cmp", "r0, #1", "Next"),
            test_instruction(0x1034, "bhi", "0x1070", "ConditionalBranch"),
            test_instruction(0x1038, "add", "pc, pc, r0, lsl #2", "IndirectBranch"),
        ];
        for instruction in &mut instructions {
            instruction.size = 4;
        }
        let function = DisassembledFunction {
            name: "relative_switch".to_owned(),
            section: ".text".to_owned(),
            address: 0x1030,
            range_end: 0x1050,
            declared_size: Some(0x20),
            recovered_from: "test_fixture".to_owned(),
            instructions,
            basic_blocks: Vec::new(),
            references: Vec::new(),
            truncated: false,
        };
        let candidates = collect_jump_table_candidates(
            &file,
            &[function],
            &code_sections,
            &literal_sections,
        );
        let candidate = candidates.iter()
            .find(|candidate| candidate.instruction_address == 0x1038)
            .expect("A32 branch-instruction table candidate");
        assert_eq!(candidate.table_address, Some(0x1040));
        assert_eq!(candidate.index_register, "r0");
        assert_eq!(candidate.entries.len(), 2);
        assert_eq!(candidate.entries[0].target_address, 0x1010);
        assert_eq!(candidate.entries[1].target_address, 0x1020);
        assert_eq!(candidate.resolution, "resolved_entries");
    }

    #[test]
    fn resolves_a32_indexed_word_table_from_an_adr_base_in_readonly_data() {
        let mut instructions = std::collections::BTreeMap::new();
        let mut adr = test_instruction(0x1000, "adr", "r1, #0x2000", "Next");
        adr.size = 4;
        instructions.insert(adr.address, adr);
        let table_address = resolve_arm_register_value(
            &instructions,
            0x1004,
            "r1",
            &[(0x2000, &[0x10, 0x10, 0x00, 0x00, 0x20, 0x10, 0x00, 0x00])],
            false,
            0,
        );
        assert_eq!(table_address, Some(0x2000));

        let rodata = [
            0x10, 0x10, 0x00, 0x00, // target 0x1010
            0x20, 0x10, 0x00, 0x00, // target 0x1020
        ];
        let code = [0u8; 0x40];
        let code_sections = vec![(".text".to_owned(), 0x1000, code.as_slice())];
        let entries = resolve_a32_absolute_word_table(
            &[(0x2000, rodata.as_slice())],
            &code_sections,
            table_address.unwrap(),
            2,
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].target_address, 0x1010);
        assert_eq!(entries[1].target_address, 0x1020);
    }

    #[test]
    fn recognizes_bounded_a32_pc_relative_word_table() {
        let instruction = test_instruction(
            0x1000,
            "ldr",
            "pc, [pc, r0, lsl #2]",
            "IndirectBranch",
        );
        assert_eq!(
            a32_pc_relative_word_table(&instruction),
            Some(("r0".to_owned(), 0x1008)),
        );

        let wrong_scale = test_instruction(
            0x1000,
            "ldr",
            "pc, [pc, r0, lsl #1]",
            "IndirectBranch",
        );
        assert_eq!(a32_pc_relative_word_table(&wrong_scale), None);

        let non_pc_base = test_instruction(
            0x1000,
            "ldr",
            "pc, [r1, r0, lsl #2]",
            "IndirectBranch",
        );
        assert_eq!(a32_pc_relative_word_table(&non_pc_base), None);
    }

    #[test]
    fn resolves_bounded_a32_word_table_and_preserves_thumb_state_bit() {
        let mut section = vec![0u8; 0x40];
        section[0x08..0x0c].copy_from_slice(&0x1010u32.to_le_bytes());
        section[0x0c..0x10].copy_from_slice(&0x1021u32.to_le_bytes());
        let sections = vec![(".text".to_owned(), 0x1000, section.as_slice())];
        let entries = resolve_a32_absolute_word_table(&[(0x1000, section.as_slice())], &sections, 0x1008, 2);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].entry_address, 0x1008);
        assert_eq!(entries[0].raw_value, 0x1010);
        assert_eq!(entries[0].target_address, 0x1010);
        assert_eq!(entries[1].raw_value, 0x1021);
        assert_eq!(entries[1].target_address, 0x1020);
    }

    #[test]
    fn refuses_a32_word_table_entries_outside_executable_sections() {
        let mut section = vec![0u8; 0x40];
        section[0x08..0x0c].copy_from_slice(&0x1010u32.to_le_bytes());
        section[0x0c..0x10].copy_from_slice(&0x9000u32.to_le_bytes());
        let sections = vec![(".text".to_owned(), 0x1000, section.as_slice())];
        let entries = resolve_a32_absolute_word_table(&[(0x1000, section.as_slice())], &sections, 0x1008, 2);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].target_address, 0x1010);
    }

    #[test]
    fn a32_table_bounds_require_matching_nearby_unsigned_guard() {
        let instructions = vec![
            test_instruction(0x1000, "cmp", "r0, #3", "Next"),
            test_instruction(0x1004, "bhi", "0x1020", "ConditionalBranch"),
            test_instruction(0x1008, "ldr", "pc, [pc, r0, lsl #2]", "IndirectBranch"),
        ];
        assert_eq!(arm_table_index_bound(&instructions, 2, "r0"), Some(4));
        assert_eq!(arm_table_index_bound(&instructions, 2, "r1"), None);
    }

    #[test]
    fn thumb_table_branch_pc_base_is_not_word_aligned() {
        assert_eq!(thumb_pc_relative_table_base(0x5000), Some(0x5004));
        assert_eq!(thumb_pc_relative_table_base(0x5002), Some(0x5006));
        assert_eq!(thumb_pc_relative_table_base(u64::MAX - 2), None);
    }

    #[test]
    fn decompresses_bounded_zlib_dwarf_section_payload() {
        let compressed_bytes = [
            0x78, 0x9c, 0x73, 0x09, 0x77, 0x0c, 0x72, 0x53, 0x48, 0xce, 0xcf, 0x2d,
            0x28, 0x4a, 0x2d, 0x2e, 0x4e, 0x4d, 0x51, 0x48, 0xcb, 0xac, 0x28, 0x29,
            0x2d, 0x4a, 0x05, 0x00, 0x68, 0x5e, 0x08, 0xf1,
        ];
        let compressed = object::read::CompressedData {
            format: object::read::CompressionFormat::Zlib,
            data: &compressed_bytes,
            uncompressed_size: 24,
        };
        let decoded = decompress_dwarf_section(compressed, 64).expect("valid zlib section");
        assert_eq!(decoded.as_slice(), b"DWARF compressed fixture");

        let wrong_size = object::read::CompressedData {
            uncompressed_size: 23,
            ..compressed
        };
        assert!(decompress_dwarf_section(wrong_size, 64).is_err());
        assert!(decompress_dwarf_section(compressed, 8).is_err());
    }

    #[test]
    fn decompresses_bounded_zstandard_dwarf_section_payload() {
        let source = b"DWARF zstandard fixture";
        let compressed_bytes = zstd::stream::encode_all(source.as_slice(), 1)
            .expect("encode zstandard fixture");
        let compressed = object::read::CompressedData {
            format: object::read::CompressionFormat::Zstandard,
            data: &compressed_bytes,
            uncompressed_size: source.len() as u64,
        };
        let decoded = decompress_dwarf_section(compressed, 64)
            .expect("valid zstandard section");
        assert_eq!(decoded.as_slice(), source);

        assert!(decompress_dwarf_section(compressed, 8).is_err());
    }

    #[test]
    fn canonicalizes_elf_gnu_and_macho_dwarf_section_names() {
        assert_eq!(canonical_dwarf_section_name(".debug_info"), Some(".debug_info".to_owned()));
        assert_eq!(canonical_dwarf_section_name(".zdebug_line"), Some(".debug_line".to_owned()));
        assert_eq!(canonical_dwarf_section_name("__debug_abbrev"), Some(".debug_abbrev".to_owned()));
        assert_eq!(canonical_dwarf_section_name("__zdebug_str"), Some(".debug_str".to_owned()));
        assert_eq!(canonical_dwarf_section_name(".text"), None);
    }

    #[test]
    fn thumb_jump_table_bounds_require_nearby_unsigned_guard() {
        let instructions = vec![
            test_instruction(0x1000, "cmp", "r0, #3", "Next"),
            test_instruction(0x1002, "bhi", "0x1010", "ConditionalBranch"),
            test_instruction(0x1004, "tbb", "[pc, r0]", "IndirectBranch"),
        ];
        assert_eq!(arm_table_index_bound(&instructions, 2, "r0"), Some(4));

        let exclusive_bound = vec![
            test_instruction(0x1100, "cmp", "r1, #4", "Next"),
            test_instruction(0x1102, "bhs", "0x1110", "ConditionalBranch"),
            test_instruction(0x1104, "tbh", "[pc, r1]", "IndirectBranch"),
        ];
        assert_eq!(arm_table_index_bound(&exclusive_bound, 2, "r1"), Some(4));

        let wrong_register = vec![
            test_instruction(0x1200, "cmp", "r2, #3", "Next"),
            test_instruction(0x1202, "bhi", "0x1210", "ConditionalBranch"),
            test_instruction(0x1204, "tbb", "[pc, r0]", "IndirectBranch"),
        ];
        assert_eq!(arm_table_index_bound(&wrong_register, 2, "r0"), None);

        let signed_guard = vec![
            test_instruction(0x1300, "cmp", "r0, #3", "Next"),
            test_instruction(0x1302, "bgt", "0x1310", "ConditionalBranch"),
            test_instruction(0x1304, "tbb", "[pc, r0]", "IndirectBranch"),
        ];
        assert_eq!(arm_table_index_bound(&signed_guard, 2, "r0"), None);

        let unguarded = vec![
            test_instruction(0x1400, "cmp", "r0, #3", "Next"),
            test_instruction(0x1402, "nop", "", "Next"),
            test_instruction(0x1404, "tbb", "[pc, r0]", "IndirectBranch"),
        ];
        assert_eq!(arm_table_index_bound(&unguarded, 2, "r0"), None);
    }

    // 0 = uncompressed, 1 = GNU .zdebug_line, 2 = ELF SHF_COMPRESSED/ZLIB, 3 = ELF SHF_COMPRESSED/ZSTD.
    fn build_elf_with_dwarf_line_table(compression: u8) -> Vec<u8> {
        fn put_u16(data: &mut [u8], offset: usize, value: u16) {
            data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u32(data: &mut [u8], offset: usize, value: u32) {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u64(data: &mut [u8], offset: usize, value: u64) {
            data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        fn align(data: &mut Vec<u8>, alignment: usize) {
            let padding = (alignment - data.len() % alignment) % alignment;
            data.resize(data.len() + padding, 0);
        }

        let mut debug_info = Vec::new();
        debug_info.extend_from_slice(&[0; 4]);
        debug_info.extend_from_slice(&4u16.to_le_bytes());
        debug_info.extend_from_slice(&0u32.to_le_bytes());
        debug_info.push(8);
        debug_info.push(1); // compilation-unit abbreviation
        debug_info.extend_from_slice(&0u32.to_le_bytes()); // DW_AT_stmt_list
        debug_info.extend_from_slice(&0u32.to_le_bytes()); // DW_AT_comp_dir -> .debug_str[0]
        debug_info.extend_from_slice(&11u32.to_le_bytes()); // DW_AT_name -> .debug_str[11]
        let info_length = (debug_info.len() - 4) as u32;
        put_u32(&mut debug_info, 0, info_length);

        let debug_abbrev = [
            1, 0x11, 0, // code 1, DW_TAG_compile_unit, no children
            0x10, 0x17, // DW_AT_stmt_list, DW_FORM_sec_offset
            0x1b, 0x0e, // DW_AT_comp_dir, DW_FORM_strp
            0x03, 0x0e, // DW_AT_name, DW_FORM_strp
            0, 0, // attribute terminator
            0, // abbreviation table terminator
        ];

        let mut debug_line = Vec::new();
        debug_line.extend_from_slice(&[0; 4]);
        debug_line.extend_from_slice(&4u16.to_le_bytes());
        debug_line.extend_from_slice(&[0; 4]); // header_length, patched below
        let header_start = debug_line.len();
        debug_line.extend_from_slice(&[
            1,    // minimum_instruction_length
            1,    // maximum_operations_per_instruction (DWARF v4)
            1,    // default_is_stmt
            0xfb, // line_base = -5
            14,   // line_range
            13,   // opcode_base
            0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, // standard opcode lengths
            0, // empty include_directories list
        ]);
        debug_line.extend_from_slice(b"main.c\0");
        debug_line.extend_from_slice(&[0, 0, 0]); // directory index, mtime, file size
        debug_line.push(0); // end of file table
        let header_length = (debug_line.len() - header_start) as u32;
        put_u32(&mut debug_line, 6, header_length);

        // DW_LNE_set_address(0x401000), copy => line 1.
        debug_line.extend_from_slice(&[0, 9, 2]);
        debug_line.extend_from_slice(&0x401000u64.to_le_bytes());
        debug_line.push(1);
        // Advance to address 0x401004 and line 4, then emit another row.
        debug_line.extend_from_slice(&[3, 3, 2, 4, 1]);
        // DW_LNE_end_sequence.
        debug_line.extend_from_slice(&[0, 1, 1]);
        let line_length = (debug_line.len() - 4) as u32;
        put_u32(&mut debug_line, 0, line_length);

        let debug_str = b"/workspace\0main.c\0".to_vec();
        let text = vec![0x90; 16];
        let (debug_line_name, debug_line_data, debug_line_flags) = match compression {
            0 => (".debug_line", debug_line, 0),
            1 => {
                use std::io::Write;
                let mut encoder = flate2::write::ZlibEncoder::new(
                    Vec::new(),
                    flate2::Compression::default(),
                );
                encoder.write_all(&debug_line).expect("write GNU zlib fixture");
                let compressed = encoder.finish().expect("finish GNU zlib fixture");
                let mut gnu_data = b"ZLIB".to_vec();
                gnu_data.extend_from_slice(&(debug_line.len() as u64).to_be_bytes());
                gnu_data.extend_from_slice(&compressed);
                (".zdebug_line", gnu_data, 0)
            }
            2 | 3 => {
                use std::io::Write;
                let compressed = if compression == 2 {
                    let mut encoder = flate2::write::ZlibEncoder::new(
                        Vec::new(),
                        flate2::Compression::default(),
                    );
                    encoder.write_all(&debug_line).expect("write ELF zlib fixture");
                    encoder.finish().expect("finish ELF zlib fixture")
                } else {
                    zstd::stream::encode_all(debug_line.as_slice(), 1)
                        .expect("finish ELF zstandard fixture")
                };
                // Elf64_Chdr: ch_type, ch_reserved, ch_size, ch_addralign.
                let mut elf_data = Vec::with_capacity(24 + compressed.len());
                elf_data.extend_from_slice(&(if compression == 2 { 1u32 } else { 2u32 }).to_le_bytes());
                elf_data.extend_from_slice(&0u32.to_le_bytes());
                elf_data.extend_from_slice(&(debug_line.len() as u64).to_le_bytes());
                elf_data.extend_from_slice(&1u64.to_le_bytes());
                elf_data.extend_from_slice(&compressed);
                (".debug_line", elf_data, 0x800)
            }
            _ => panic!("unknown DWARF fixture compression mode"),
        };
        let mut shstrtab = vec![0];
        let names = [".text", ".debug_info", ".debug_abbrev", debug_line_name, ".debug_str", ".shstrtab"];
        let mut name_offsets = Vec::new();
        for name in names {
            name_offsets.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(name.as_bytes());
            shstrtab.push(0);
        }

        let sections: Vec<(&str, u32, u64, u64, Vec<u8>, u64)> = vec![
            (".text", 1, 6, 0x401000, text, 16),
            (".debug_info", 1, 0, 0, debug_info, 1),
            (".debug_abbrev", 1, 0, 0, debug_abbrev.to_vec(), 1),
            (debug_line_name, 1, debug_line_flags, 0, debug_line_data, 1),
            (".debug_str", 1, 0, 0, debug_str, 1),
            (".shstrtab", 3, 0, 0, shstrtab, 1),
        ];

        let mut elf = vec![0u8; 0x100];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        put_u16(&mut elf, 16, 2); // ET_EXEC
        put_u16(&mut elf, 18, 62); // EM_X86_64
        put_u32(&mut elf, 20, 1);
        put_u64(&mut elf, 24, 0x401000);
        put_u16(&mut elf, 52, 64);
        put_u16(&mut elf, 58, 64);
        put_u16(&mut elf, 60, 7);
        put_u16(&mut elf, 62, 6);

        let mut section_headers = vec![0u8; 64]; // SHT_NULL
        for (index, (_, section_type, flags, address, data, alignment)) in sections.iter().enumerate() {
            align(&mut elf, usize::try_from(*alignment).unwrap());
            let offset = elf.len();
            elf.extend_from_slice(data);
            let mut header = vec![0u8; 64];
            put_u32(&mut header, 0, name_offsets[index]);
            put_u32(&mut header, 4, *section_type);
            put_u64(&mut header, 8, *flags);
            put_u64(&mut header, 16, *address);
            put_u64(&mut header, 24, offset as u64);
            put_u64(&mut header, 32, data.len() as u64);
            put_u64(&mut header, 48, *alignment);
            section_headers.extend_from_slice(&header);
        }
        align(&mut elf, 8);
        let section_header_offset = elf.len();
        elf.extend_from_slice(&section_headers);
        put_u64(&mut elf, 40, section_header_offset as u64);
        elf
    }

    fn build_supplementary_dwarf_fixture(
        main_checksum: [u8; 4],
        supplementary_checksum: [u8; 4],
    ) -> (Vec<u8>, Vec<u8>) {
        fn dwarf5_unit(body: &[u8]) -> Vec<u8> {
            let mut info = vec![0; 4];
            info.extend_from_slice(&5u16.to_le_bytes());
            info.push(1); // DW_UT_compile
            info.push(8); // address size
            info.extend_from_slice(&0u32.to_le_bytes()); // abbrev offset
            info.extend_from_slice(body);
            let length = (info.len() - 4) as u32;
            info[0..4].copy_from_slice(&length.to_le_bytes());
            info
        }
        fn debug_sup(is_supplementary: bool, filename: &[u8], checksum: [u8; 4]) -> Vec<u8> {
            let mut data = Vec::new();
            data.extend_from_slice(&5u16.to_le_bytes());
            data.push(u8::from(is_supplementary));
            data.extend_from_slice(filename);
            data.push(0);
            data.push(checksum.len() as u8); // ULEB128 checksum length
            data.extend_from_slice(&checksum);
            data
        }

        let mut main_body = vec![1, 2];
        main_body.extend_from_slice(&13u32.to_le_bytes()); // supplementary DIE offset
        main_body.extend_from_slice(&0x401000u64.to_le_bytes());
        main_body.extend_from_slice(&16u32.to_le_bytes());
        main_body.push(0);
        let main_info = dwarf5_unit(&main_body);
        let main_abbrev = vec![
            1, 0x11, 1, 0, 0,
            2, 0x2e, 0, 0x47, 0x1c, 0x11, 0x01, 0x12, 0x06, 0, 0,
            0,
        ];

        let mut supplementary_body = vec![1, 3];
        supplementary_body.extend_from_slice(b"supplementary_cross_unit_target\0");
        supplementary_body.push(0);
        let supplementary_info = dwarf5_unit(&supplementary_body);
        let supplementary_abbrev = vec![
            1, 0x11, 1, 0, 0,
            3, 0x2e, 0, 0x03, 0x08, 0, 0,
            0,
        ];

        let main = build_elf64_with_sections(
            vec![
                (".text", 1, 6, 0x401000, vec![0x90; 16], 16),
                (".debug_info", 1, 0, 0, main_info, 1),
                (".debug_abbrev", 1, 0, 0, main_abbrev, 1),
                (".debug_sup", 1, 0, 0, debug_sup(false, b"supplementary.o", main_checksum), 1),
            ],
            0x401000,
        );
        let supplementary = build_elf64_with_sections(
            vec![
                (".debug_info", 1, 0, 0, supplementary_info, 1),
                (".debug_abbrev", 1, 0, 0, supplementary_abbrev, 1),
                (".debug_sup", 1, 0, 0, debug_sup(true, b"", supplementary_checksum), 1),
            ],
            0,
        );
        (main, supplementary)
    }

    fn build_gnu_build_id_note(build_id: [u8; 4]) -> Vec<u8> {
        let mut note = Vec::new();
        note.extend_from_slice(&4u32.to_le_bytes()); // name size
        note.extend_from_slice(&4u32.to_le_bytes()); // descriptor size
        note.extend_from_slice(&3u32.to_le_bytes()); // NT_GNU_BUILD_ID
        note.extend_from_slice(b"GNU\0");
        note.extend_from_slice(&build_id);
        note
    }

    #[test]
    fn validates_gnu_debugaltlink_against_supplementary_build_id() {
        let build_id = *b"ALT1";
        let mut link = b"supplementary.debug\0".to_vec();
        link.extend_from_slice(&build_id);
        let main = build_elf64_with_sections(
            vec![(".gnu_debugaltlink", 1, 0, 0, link, 1)],
            0,
        );
        let supplementary = build_elf64_with_sections(
            vec![(".note.gnu.build-id", 7, 0, 0, build_gnu_build_id_note(build_id), 4)],
            0,
        );
        let main_file = object::File::parse(main.as_slice()).expect("main ELF");
        let supplementary_file =
            object::File::parse(supplementary.as_slice()).expect("supplementary ELF");
        assert!(
            validate_dwarf_supplementary_link(
                &main_file,
                &supplementary_file,
                gimli::RunTimeEndian::Little,
            ).is_ok()
        );
    }

    #[test]
    fn rejects_gnu_debugaltlink_with_a_different_supplementary_build_id() {
        let mut link = b"supplementary.debug\0".to_vec();
        link.extend_from_slice(b"GOOD");
        let main = build_elf64_with_sections(
            vec![(".gnu_debugaltlink", 1, 0, 0, link, 1)],
            0,
        );
        let supplementary = build_elf64_with_sections(
            vec![(".note.gnu.build-id", 7, 0, 0, build_gnu_build_id_note(*b"BAD!"), 4)],
            0,
        );
        let main_file = object::File::parse(main.as_slice()).expect("main ELF");
        let supplementary_file =
            object::File::parse(supplementary.as_slice()).expect("supplementary ELF");
        let error = validate_dwarf_supplementary_link(
            &main_file,
            &supplementary_file,
            gimli::RunTimeEndian::Little,
        ).expect_err("mismatched build ID must be rejected");
        assert!(error.contains("build ID does not match"));
    }

    #[test]
    fn rejects_overflowing_dwarf_sup_uleb128_checksum_lengths() {
        let mut data = vec![5, 0, 0, 0]; // version, main marker, empty filename
        data.extend_from_slice(&[0xff; 10]);
        assert!(parse_dwarf_sup(&data, gimli::RunTimeEndian::Little).is_err());
    }

    #[test]
    fn resolves_dwarf5_supplementary_reference_with_matching_debug_sup_identity() {
        let checksum = *b"SUP1";
        let (main, supplementary) = build_supplementary_dwarf_fixture(checksum, checksum);
        let report = disassemble_binary_bytes_with_dwarf_files(
            "supplementary.elf",
            &main,
            None,
            Some(&supplementary),
            64,
        ).expect("supplementary DWARF fixture");
        assert!(
            report.functions.iter().any(|function| {
                function.name == "supplementary_cross_unit_target"
                    && function.address == 0x401000
                    && function.declared_size == Some(16)
            }),
            "supplementary function name was not resolved: {:?}; limitations: {:?}",
            report.functions,
            report.limitations,
        );
    }

    #[test]
    fn rejects_supplementary_dwarf_with_mismatched_debug_sup_checksum() {
        let (main, supplementary) = build_supplementary_dwarf_fixture(*b"MAIN", *b"DIFF");
        let report = disassemble_binary_bytes_with_dwarf_files(
            "supplementary-mismatch.elf",
            &main,
            None,
            Some(&supplementary),
            64,
        ).expect("main executable remains analyzable");
        assert!(report.limitations.iter().any(|message| {
            message.contains("supplementary .debug_sup checksum does not match")
        }));
        assert!(!report.functions.iter().any(|function| {
            function.name == "supplementary_cross_unit_target"
        }));
    }

    #[test]
    fn resolves_dwarf_specification_reference_into_another_compilation_unit() {
        fn info_unit(body: &[u8]) -> Vec<u8> {
            let mut info = vec![0; 4];
            info.extend_from_slice(&4u16.to_le_bytes());
            info.extend_from_slice(&0u32.to_le_bytes());
            info.push(8);
            info.extend_from_slice(body);
            let length = (info.len() - 4) as u32;
            info[0..4].copy_from_slice(&length.to_le_bytes());
            info
        }

        // The first CU's subprogram has no name and points with DW_FORM_ref_addr
        // to a named declaration in the second CU.
        let mut first_body = vec![1, 2];
        first_body.extend_from_slice(&0u32.to_le_bytes()); // patched DWARF32 cross-CU DIE offset
        first_body.extend_from_slice(&0x401000u64.to_le_bytes()); // DW_AT_low_pc
        first_body.extend_from_slice(&16u32.to_le_bytes()); // DW_AT_high_pc (constant size)
        first_body.push(0); // end of compile-unit children
        let mut info = info_unit(&first_body);
        let second_unit_offset = info.len();
        let second_die_offset = second_unit_offset + 11 + 1;
        info[13..17].copy_from_slice(&(second_die_offset as u32).to_le_bytes());

        let mut second_body = vec![1, 3];
        second_body.extend_from_slice(b"cross_unit_target\0");
        second_body.push(0); // end of compile-unit children
        info.extend_from_slice(&info_unit(&second_body));

        let abbrev = vec![
            1, 0x11, 1, 0, 0, // compile_unit with children
            2, 0x2e, 0, // subprogram without children
            0x47, 0x10, // DW_AT_specification, DW_FORM_ref_addr
            0x11, 0x01, // DW_AT_low_pc, DW_FORM_addr
            0x12, 0x06, // DW_AT_high_pc, DW_FORM_data4
            0, 0,
            3, 0x2e, 0, // named subprogram declaration
            0x03, 0x08, // DW_AT_name, DW_FORM_string
            0, 0,
            0,
        ];
        let bytes = build_elf64_with_sections(
            vec![
                (".text", 1, 6, 0x401000, vec![0x90; 16], 16),
                (".debug_info", 1, 0, 0, info, 1),
                (".debug_abbrev", 1, 0, 0, abbrev, 1),
            ],
            0x401000,
        );
        let report = disassemble_binary_bytes("cross-unit.elf", &bytes, 64)
            .expect("cross-unit DWARF fixture");
        assert!(
            report.functions.iter().any(|function| {
                function.name == "cross_unit_target"
                    && function.address == 0x401000
                    && function.declared_size == Some(16)
            }),
            "cross-unit function name was not resolved: {:?}; limitations: {:?}",
            report.functions,
            report.limitations,
        );
    }

    #[test]
    fn extracts_source_line_mappings_from_gnu_zlib_compressed_elf_dwarf() {
        let bytes = build_elf_with_dwarf_line_table(1);
        let file = object::File::parse(bytes.as_slice()).expect("synthetic compressed ELF executable");
        assert!(file.section_by_name(".zdebug_line").is_some());

        let mut functions = Vec::new();
        let mut source_lines = Vec::new();
        let mut limitations = Vec::new();
        collect_dwarf_function_candidates(
            &file,
            &mut functions,
            &mut source_lines,
            &mut limitations,
            None,
        );

        assert_eq!(source_lines.len(), 2, "limitations: {limitations:?}");
        assert_eq!(source_lines[0].address, 0x401000);
        assert_eq!(source_lines[0].file, "/workspace/main.c");
        assert_eq!(source_lines[1].address, 0x401004);
        assert_eq!(source_lines[1].line, 4);
    }

    #[test]
    fn extracts_source_line_mappings_from_elf_shf_compressed_zlib_dwarf() {
        let bytes = build_elf_with_dwarf_line_table(2);
        let file = object::File::parse(bytes.as_slice()).expect("synthetic SHF_COMPRESSED ELF executable");
        let section = file.section_by_name(".debug_line").expect("compressed debug_line section");
        assert!(matches!(section.flags(), object::SectionFlags::Elf { sh_flags: 0x800 }));

        let mut functions = Vec::new();
        let mut source_lines = Vec::new();
        let mut limitations = Vec::new();
        collect_dwarf_function_candidates(
            &file,
            &mut functions,
            &mut source_lines,
            &mut limitations,
            None,
        );

        assert_eq!(source_lines.len(), 2, "limitations: {limitations:?}");
        assert_eq!(source_lines[0].address, 0x401000);
        assert_eq!(source_lines[0].file, "/workspace/main.c");
        assert_eq!(source_lines[1].address, 0x401004);
        assert_eq!(source_lines[1].line, 4);
    }

    #[test]
    fn extracts_source_line_mappings_from_elf_shf_compressed_zstandard_dwarf() {
        let bytes = build_elf_with_dwarf_line_table(3);
        let file = object::File::parse(bytes.as_slice()).expect("synthetic SHF_COMPRESSED ELF executable");
        let section = file.section_by_name(".debug_line").expect("compressed debug_line section");
        assert_eq!(section.flags(), object::SectionFlags::Elf { sh_flags: 0x800 });

        let mut functions = Vec::new();
        let mut source_lines = Vec::new();
        let mut limitations = Vec::new();
        collect_dwarf_function_candidates(
            &file,
            &mut functions,
            &mut source_lines,
            &mut limitations,
            None,
        );

        assert_eq!(source_lines.len(), 2, "limitations: {limitations:?}");
        assert_eq!(source_lines[0].address, 0x401000);
        assert_eq!(source_lines[0].file, "/workspace/main.c");
        assert_eq!(source_lines[1].address, 0x401004);
        assert_eq!(source_lines[1].line, 4);
    }

    #[test]
    fn extracts_source_line_mappings_from_a_real_elf_dwarf_line_table() {
        let bytes = build_elf_with_dwarf_line_table(0);
        let file = object::File::parse(bytes.as_slice()).expect("synthetic ELF executable");
        assert_eq!(file.format(), object::BinaryFormat::Elf);
        assert!(file.section_by_name(".debug_info").is_some());
        assert!(file.section_by_name(".debug_line").is_some());

        let mut functions = Vec::new();
        let mut source_lines = Vec::new();
        let mut limitations = Vec::new();
        collect_dwarf_function_candidates(
            &file,
            &mut functions,
            &mut source_lines,
            &mut limitations,
            None,
        );

        assert_eq!(source_lines.len(), 2, "limitations: {limitations:?}");
        assert_eq!(source_lines[0].address, 0x401000);
        assert_eq!(source_lines[0].file, "/workspace/main.c");
        assert_eq!(source_lines[0].line, 1);
        assert_eq!(source_lines[0].column, 0);
        assert!(source_lines[0].is_statement);
        assert_eq!(source_lines[1].address, 0x401004);
        assert_eq!(source_lines[1].line, 4);
        assert!(source_lines[1].is_statement);
    }

    #[test]
    fn extracts_dwarf_line_rows_even_when_function_candidate_budget_is_full() {
        let bytes = build_elf_with_dwarf_line_table(0);
        let file = object::File::parse(bytes.as_slice()).expect("synthetic ELF executable");
        let mut functions = (0..MAX_FUNCTION_SYMBOLS)
            .map(|index| FunctionCandidate {
                name: format!("<budget-{index}>"),
                address: index as u64,
                declared_size: Some(1),
                recovered_from: "test".to_owned(),
            })
            .collect::<Vec<_>>();
        let mut source_lines = Vec::new();
        let mut limitations = Vec::new();

        collect_dwarf_function_candidates(
            &file,
            &mut functions,
            &mut source_lines,
            &mut limitations,
            None,
        );

        assert_eq!(functions.len(), MAX_FUNCTION_SYMBOLS);
        assert_eq!(source_lines.len(), 2, "limitations: {limitations:?}");
        assert_eq!(source_lines[0].address, 0x401000);
        assert_eq!(source_lines[1].address, 0x401004);
    }

    fn build_elf64_with_sections(
        sections: Vec<(&str, u32, u64, u64, Vec<u8>, u64)>,
        entry_point: u64,
    ) -> Vec<u8> {
        fn put_u16(data: &mut [u8], offset: usize, value: u16) {
            data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u32(data: &mut [u8], offset: usize, value: u32) {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u64(data: &mut [u8], offset: usize, value: u64) {
            data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        fn align(data: &mut Vec<u8>, alignment: usize) {
            let padding = (alignment - data.len() % alignment) % alignment;
            data.resize(data.len() + padding, 0);
        }

        let mut shstrtab = vec![0];
        let mut name_offsets = Vec::with_capacity(sections.len() + 1);
        for (name, ..) in &sections {
            name_offsets.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(name.as_bytes());
            shstrtab.push(0);
        }
        name_offsets.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(b".shstrtab\0");

        let mut all_sections = sections;
        all_sections.push((".shstrtab", 3, 0, 0, shstrtab, 1));
        let mut elf = vec![0u8; 0x100];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        put_u16(&mut elf, 16, 2);
        put_u16(&mut elf, 18, 62);
        put_u32(&mut elf, 20, 1);
        put_u64(&mut elf, 24, entry_point);
        put_u16(&mut elf, 52, 64);
        put_u16(&mut elf, 58, 64);
        put_u16(&mut elf, 60, (all_sections.len() + 1) as u16);
        put_u16(&mut elf, 62, all_sections.len() as u16);

        let mut section_headers = vec![0u8; 64];
        for (index, (_, section_type, flags, address, data, alignment)) in all_sections.iter().enumerate() {
            align(&mut elf, usize::try_from(*alignment).expect("fixture alignment"));
            let offset = elf.len();
            elf.extend_from_slice(data);
            let mut header = vec![0u8; 64];
            put_u32(&mut header, 0, name_offsets[index]);
            put_u32(&mut header, 4, *section_type);
            put_u64(&mut header, 8, *flags);
            put_u64(&mut header, 16, *address);
            put_u64(&mut header, 24, offset as u64);
            put_u64(&mut header, 32, data.len() as u64);
            put_u64(&mut header, 48, *alignment);
            section_headers.extend_from_slice(&header);
        }
        align(&mut elf, 8);
        let section_header_offset = elf.len();
        elf.extend_from_slice(&section_headers);
        put_u64(&mut elf, 40, section_header_offset as u64);
        elf
    }

    fn build_split_dwarf_fixture(dwo_id: u64) -> (Vec<u8>, Vec<u8>) {
        fn info_unit(body: &[u8]) -> Vec<u8> {
            let mut info = vec![0; 4];
            info.extend_from_slice(&4u16.to_le_bytes());
            info.extend_from_slice(&0u32.to_le_bytes());
            info.push(8);
            info.extend_from_slice(body);
            let length = (info.len() - 4) as u32;
            info[0..4].copy_from_slice(&length.to_le_bytes());
            info
        }

        // DWARF 4 GNU split-DWARF extension: the skeleton and DWO root DIEs
        // carry the same DW_AT_GNU_dwo_id (0x2131).
        let mut skeleton_die = vec![1];
        skeleton_die.extend_from_slice(&dwo_id.to_le_bytes());
        let parent_info = info_unit(&skeleton_die);
        let parent_abbrev = vec![1, 0x11, 0, 0xb1, 0x42, 0x07, 0, 0, 0];

        let mut split_die = vec![1];
        split_die.extend_from_slice(&dwo_id.to_le_bytes());
        split_die.extend_from_slice(&0u32.to_le_bytes()); // DW_AT_stmt_list in .debug_line.dwo
        split_die.extend_from_slice(&0u32.to_le_bytes()); // CU name in .debug_str.dwo
        split_die.push(2);
        split_die.extend_from_slice(&7u32.to_le_bytes()); // function name
        split_die.extend_from_slice(&0x401004u64.to_le_bytes()); // DW_AT_low_pc
        split_die.extend_from_slice(&4u32.to_le_bytes()); // DW_AT_high_pc (constant size)
        split_die.push(0); // end of children
        let split_info = info_unit(&split_die);
        let split_abbrev = vec![
            1, 0x11, 1, 0xb1, 0x42, 0x07, 0x10, 0x17, 0x03, 0x0e, 0, 0,
            2, 0x2e, 0, 0x03, 0x0e, 0x11, 0x01, 0x12, 0x06, 0, 0,
            0,
        ];
        let split_str = b"unit.c\0split_function\0".to_vec();

        // DWARF 4 line table belonging to the split unit, not its skeleton.
        let mut split_line = Vec::new();
        split_line.extend_from_slice(&[0; 4]);
        split_line.extend_from_slice(&4u16.to_le_bytes());
        split_line.extend_from_slice(&[0; 4]); // header_length, patched below
        let header_start = split_line.len();
        split_line.extend_from_slice(&[
            1, 1, 1, 0xfb, 14, 13,
            0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1,
            0, // empty include_directories list
        ]);
        split_line.extend_from_slice(b"split.c\0");
        split_line.extend_from_slice(&[0, 0, 0]); // directory index, mtime, file size
        split_line.push(0); // end of file table
        let header_length = (split_line.len() - header_start) as u32;
        split_line[6..10].copy_from_slice(&header_length.to_le_bytes());
        // Emit rows at 0x401004 / line 1 and 0x401008 / line 7.
        split_line.extend_from_slice(&[0, 9, 2]);
        split_line.extend_from_slice(&0x401004u64.to_le_bytes());
        split_line.push(1);
        split_line.extend_from_slice(&[2, 4, 3, 6, 1]);
        split_line.extend_from_slice(&[0, 1, 1]);
        let line_length = (split_line.len() - 4) as u32;
        split_line[0..4].copy_from_slice(&line_length.to_le_bytes());

        let parent = build_elf64_with_sections(
            vec![
                (".text", 1, 6, 0x401000, vec![0x90; 16], 16),
                (".debug_info", 1, 0, 0, parent_info, 1),
                (".debug_abbrev", 1, 0, 0, parent_abbrev, 1),
            ],
            0x401000,
        );
        let companion = build_elf64_with_sections(
            vec![
                (".debug_info.dwo", 1, 0, 0, split_info, 1),
                (".debug_abbrev.dwo", 1, 0, 0, split_abbrev, 1),
                (".debug_str.dwo", 1, 0, 0, split_str, 1),
                (".debug_line.dwo", 1, 0, 0, split_line, 1),
            ],
            0,
        );
        (parent, companion)
    }

    fn build_split_dwarf_package_fixture(dwo_id: u64) -> (Vec<u8>, Vec<u8>) {
        let (parent, dwo) = build_split_dwarf_fixture(dwo_id);
        let dwo_file = object::File::parse(dwo.as_slice()).expect("synthetic DWO object");
        let info = dwo_file.section_by_name(".debug_info.dwo").expect("DWO info").data().unwrap().to_vec();
        let abbrev = dwo_file.section_by_name(".debug_abbrev.dwo").expect("DWO abbrev").data().unwrap().to_vec();
        let strings = dwo_file.section_by_name(".debug_str.dwo").expect("DWO strings").data().unwrap().to_vec();
        let line = dwo_file.section_by_name(".debug_line.dwo").expect("DWO line table").data().unwrap().to_vec();

        // DWARF 4/GNU package index v2: one CU, three contributions (INFO, ABBREV, LINE).
        // The open-addressed hash table stores the DWO ID in its initial slot.
        let slot_count = 2u32;
        let slot = (dwo_id as u32) & (slot_count - 1);
        let mut cu_index = Vec::new();
        cu_index.extend_from_slice(&2u32.to_le_bytes()); // version
        cu_index.extend_from_slice(&3u32.to_le_bytes()); // section_count
        cu_index.extend_from_slice(&1u32.to_le_bytes()); // unit_count
        cu_index.extend_from_slice(&slot_count.to_le_bytes());
        for index in 0..slot_count {
            cu_index.extend_from_slice(&(if index == slot { dwo_id } else { 0 }).to_le_bytes());
        }
        for index in 0..slot_count {
            cu_index.extend_from_slice(&(if index == slot { 1u32 } else { 0 }).to_le_bytes());
        }
        cu_index.extend_from_slice(&1u32.to_le_bytes()); // DW_SECT_INFO
        cu_index.extend_from_slice(&3u32.to_le_bytes()); // DW_SECT_ABBREV
        cu_index.extend_from_slice(&4u32.to_le_bytes()); // DW_SECT_LINE
        cu_index.extend_from_slice(&0u32.to_le_bytes()); // INFO contribution offset
        cu_index.extend_from_slice(&0u32.to_le_bytes()); // ABBREV contribution offset
        cu_index.extend_from_slice(&0u32.to_le_bytes()); // LINE contribution offset
        cu_index.extend_from_slice(&(info.len() as u32).to_le_bytes());
        cu_index.extend_from_slice(&(abbrev.len() as u32).to_le_bytes());
        cu_index.extend_from_slice(&(line.len() as u32).to_le_bytes());

        let package = build_elf64_with_sections(
            vec![
                (".debug_cu_index", 1, 0, 0, cu_index, 1),
                (".debug_info.dwo", 1, 0, 0, info, 1),
                (".debug_abbrev.dwo", 1, 0, 0, abbrev, 1),
                (".debug_str.dwo", 1, 0, 0, strings, 1),
                (".debug_line.dwo", 1, 0, 0, line, 1),
            ],
            0,
        );
        (parent, package)
    }

    #[test]
    fn matching_dwp_package_recovers_split_function_name_and_range() {
        let (parent, package) = build_split_dwarf_package_fixture(0x1122_3344_5566_7788);
        let package_file = object::File::parse(package.as_slice()).expect("synthetic DWP package");
        assert!(package_file.section_by_name(".debug_cu_index").is_some());
        let file = object::File::parse(parent.as_slice()).expect("synthetic skeleton ELF");
        let mut functions = Vec::new();
        let mut source_lines = Vec::new();
        let mut limitations = Vec::new();

        collect_dwarf_function_candidates(
            &file,
            &mut functions,
            &mut source_lines,
            &mut limitations,
            Some(&package),
        );

        assert!(
            functions.iter().any(|candidate| {
                candidate.name == "split_function"
                    && candidate.address == 0x401004
                    && candidate.declared_size == Some(4)
                    && candidate.recovered_from == "split_dwarf_subprogram"
            }),
            "DWP split function not recovered; candidates: {functions:?}; limitations: {limitations:?}"
        );
        assert_eq!(source_lines.len(), 2, "DWP split line rows missing; limitations: {limitations:?}");
        assert_eq!(source_lines[0].address, 0x401004);
        assert_eq!(source_lines[0].file, "split.c");
        assert_eq!(source_lines[0].line, 1);
        assert_eq!(source_lines[1].address, 0x401008);
        assert_eq!(source_lines[1].line, 7);
    }

    #[test]
    fn matching_dwo_companion_merges_split_source_line_mappings() {
        let (parent, companion) = build_split_dwarf_fixture(0x1122_3344_5566_7788);
        let file = object::File::parse(parent.as_slice()).expect("synthetic skeleton ELF");
        let mut functions = Vec::new();
        let mut source_lines = Vec::new();
        let mut limitations = Vec::new();

        collect_dwarf_function_candidates(
            &file,
            &mut functions,
            &mut source_lines,
            &mut limitations,
            Some(&companion),
        );

        assert_eq!(source_lines.len(), 2, "split line rows missing; limitations: {limitations:?}");
        assert_eq!(source_lines[0].address, 0x401004);
        assert_eq!(source_lines[0].file, "split.c");
        assert_eq!(source_lines[0].line, 1);
        assert_eq!(source_lines[1].address, 0x401008);
        assert_eq!(source_lines[1].file, "split.c");
        assert_eq!(source_lines[1].line, 7);
    }

    #[test]
    fn matching_dwo_companion_recovers_split_function_name_and_range() {
        let (parent, companion) = build_split_dwarf_fixture(0x1122_3344_5566_7788);
        let file = object::File::parse(parent.as_slice()).expect("synthetic skeleton ELF");
        let mut functions = Vec::new();
        let mut source_lines = Vec::new();
        let mut limitations = Vec::new();

        collect_dwarf_function_candidates(
            &file,
            &mut functions,
            &mut source_lines,
            &mut limitations,
            Some(&companion),
        );

        assert!(
            functions.iter().any(|candidate| {
                candidate.name == "split_function"
                    && candidate.address == 0x401004
                    && candidate.declared_size == Some(4)
                    && candidate.recovered_from == "split_dwarf_subprogram"
            }),
            "split function not recovered; candidates: {functions:?}; limitations: {limitations:?}"
        );
    }

    #[test]
    fn malformed_dwarf_companion_is_reported_without_aborting_main_dwarf_analysis() {
        let bytes = build_elf_with_dwarf_line_table(0);
        let file = object::File::parse(bytes.as_slice()).expect("synthetic ELF executable");
        let mut functions = Vec::new();
        let mut source_lines = Vec::new();
        let mut limitations = Vec::new();

        collect_dwarf_function_candidates(
            &file,
            &mut functions,
            &mut source_lines,
            &mut limitations,
            Some(b"not an object file"),
        );

        assert_eq!(source_lines.len(), 2);
        assert!(limitations.iter().any(|message| message.contains("could not parse DWARF companion")));
    }

    #[test]
    fn joins_dwarf_source_paths_without_corrupting_absolute_paths() {
        assert_eq!(
            join_dwarf_source_path(Some("/workspace/project"), "src/main.rs"),
            "/workspace/project/src/main.rs"
        );
        assert_eq!(
            join_dwarf_source_path(Some("C:\\project"), "src\\main.rs"),
            "C:\\project/src\\main.rs"
        );
        assert_eq!(
            join_dwarf_source_path(Some("/ignored"), "/generated/file.rs"),
            "/generated/file.rs"
        );
        assert_eq!(join_dwarf_source_path(None, "main.rs"), "main.rs");
    }


    #[test]
    fn classifies_armv7_register_indirect_transfers_and_returns() {
        let cases = [
            ("bx", "r3", true, false),
            ("bx", "lr", true, true),
            ("blx", "r4", false, false),
            ("ldr", "pc, [r0]", true, false),
            ("mov", "pc, lr", true, true),
            ("pop", "{r4, pc}", true, true),
            ("ldmia", "sp!, {r4, pc}", true, true),
            ("ldmia", "r0!, {r4, pc}", true, false),
            ("tbb", "[r0, r1]", true, false),
            ("tbh", "[r0, r1, lsl #1]", true, false),
            ("ldr", "r0, [r1]", false, false),
        ];
        for (mnemonic, operands, expected_indirect, expected_return) in cases {
            assert_eq!(
                classify_armv7_indirect_transfer(mnemonic, operands),
                (expected_indirect, expected_return),
                "{mnemonic} {operands}"
            );
        }
    }

    #[test]
    fn decodes_x86_64_instructions_and_direct_branch_targets() {
        // push rbp; mov rbp,rsp; call next; pop rbp; ret
        let code = [0x55, 0x48, 0x89, 0xE5, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x5D, 0xC3];
        let (instructions, truncated) = decode_x86(64, &code, 0x1400, 100);
        assert!(!truncated);
        assert_eq!(instructions.len(), 5);
        assert_eq!(instructions[0].mnemonic, "push");
        assert_eq!(instructions[1].mnemonic, "mov");
        assert_eq!(instructions[2].mnemonic, "call");
        assert_eq!(instructions[2].branch_target, Some(0x1409));
        assert_eq!(instructions[4].mnemonic, "ret");
        assert!(instructions.iter().all(|instruction| instruction.valid));
    }

    #[test]
    fn recursive_decoder_follows_reachable_blocks_and_recovers_direct_callees() {
        // call 0x1010; ret; unreachable padding; mov eax, 1; ret
        let code = [
            0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
            0xCC, 0xCC, 0xCC, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3,
        ];

        let (caller, truncated, callees) = decode_x86_recursive(64, &code, 0x1000, 100);
        assert!(!truncated);
        assert_eq!(
            caller.iter().map(|instruction| instruction.address).collect::<Vec<_>>(),
            vec![0x1000, 0x1005]
        );
        assert_eq!(callees, vec![0x1010]);

        let (callee, callee_truncated, nested) =
            decode_x86_recursive(64, &code[0x10..], 0x1010, 100);
        assert!(!callee_truncated);
        assert_eq!(callee.len(), 2);
        assert!(nested.is_empty());
        assert_eq!(callee[0].mnemonic, "mov");
        assert_eq!(callee[1].mnemonic, "ret");
    }

    #[test]
    fn recursive_decoder_follows_both_conditional_branch_paths() {
        // jne 0x2004; ret; unreachable int3; ret
        let code = [0x75, 0x02, 0xC3, 0xCC, 0xC3];
        let (instructions, truncated, _) = decode_x86_recursive(64, &code, 0x2000, 100);
        assert!(!truncated);
        assert_eq!(
            instructions.iter().map(|instruction| instruction.address).collect::<Vec<_>>(),
            vec![0x2000, 0x2002, 0x2004]
        );
        let blocks = build_control_flow(&instructions);
        assert_eq!(blocks.len(), 3);
        assert!(blocks[0].successors.iter().any(|edge| {
            edge.kind == "conditional" && edge.target_block == Some(0x2004)
        }));
        assert!(blocks[0].successors.iter().any(|edge| {
            edge.kind == "fallthrough" && edge.target_block == Some(0x2002)
        }));
    }

    #[test]
    fn aarch64_recursive_decoder_follows_direct_calls_and_returns() {
        // bl +0x10; ret; two unreachable NOPs; movz x0, #1; ret
        let code = [
            0x04, 0x00, 0x00, 0x94,
            0xC0, 0x03, 0x5F, 0xD6,
            0x1F, 0x20, 0x03, 0xD5,
            0x1F, 0x20, 0x03, 0xD5,
            0x20, 0x00, 0x80, 0xD2,
            0xC0, 0x03, 0x5F, 0xD6,
        ];

        let (caller, truncated, callees) = decode_aarch64_recursive(&code, 0x1000, 100);
        assert!(!truncated);
        assert_eq!(
            caller.iter().map(|instruction| instruction.address).collect::<Vec<_>>(),
            vec![0x1000, 0x1004]
        );
        assert_eq!(caller[0].mnemonic, "bl");
        assert_eq!(caller[0].branch_target, Some(0x1010));
        assert_eq!(callees, vec![0x1010]);

        let (callee, callee_truncated, nested) =
            decode_aarch64_recursive(&code[0x10..], 0x1010, 100);
        assert!(!callee_truncated);
        assert!(nested.is_empty());
        assert_eq!(callee.len(), 2);
        assert_eq!(callee[0].mnemonic, "mov");
        assert_eq!(callee[1].flow, "Return");
    }

    #[test]
    fn aarch64_decoder_preserves_unknown_words_and_continues() {
        let code = [
            0xFF, 0xFF, 0xFF, 0xFF,
            0xC0, 0x03, 0x5F, 0xD6,
        ];
        let (instructions, truncated, _) =
            decode_aarch64_recursive(&code, 0x3000, 100);
        assert!(!truncated);
        assert_eq!(instructions.len(), 2);
        assert_eq!(instructions[0].mnemonic, ".word");
        assert!(!instructions[0].valid);
        assert_eq!(instructions[1].flow, "Return");
    }

    #[test]
    fn aarch64_recursive_decoder_follows_conditional_branch_paths() {
        // b.eq +8; ret; ret
        let code = [
            0x40, 0x00, 0x00, 0x54,
            0xC0, 0x03, 0x5F, 0xD6,
            0xC0, 0x03, 0x5F, 0xD6,
        ];
        let (instructions, truncated, _) =
            decode_aarch64_recursive(&code, 0x2000, 100);
        assert!(!truncated);
        assert_eq!(
            instructions.iter().map(|instruction| instruction.address).collect::<Vec<_>>(),
            vec![0x2000, 0x2004, 0x2008]
        );
        assert_eq!(instructions[0].flow, "ConditionalBranch");
        assert_eq!(instructions[0].branch_target, Some(0x2008));
        let blocks = build_control_flow(&instructions);
        assert_eq!(blocks.len(), 3);
        assert!(blocks[0].successors.iter().any(|edge| {
            edge.kind == "conditional" && edge.target_block == Some(0x2008)
        }));
        assert!(blocks[0].successors.iter().any(|edge| {
            edge.kind == "fallthrough" && edge.target_block == Some(0x2004)
        }));
    }

    #[test]
    fn decodes_32_bit_x86_and_respects_instruction_budget() {
        let code = [0x90, 0x90, 0xC3];
        let (instructions, truncated) = decode_x86(32, &code, 0x1000, 2);
        assert_eq!(instructions.len(), 2);
        assert!(truncated);
        assert_eq!(instructions[0].mnemonic, "nop");
    }

    #[test]
    fn direct_references_resolve_to_recovered_function_ranges() {
        let instruction = DisassembledInstruction {
            address: 0x1004,
            size: 5,
            bytes: "E8 00 00 00 00".to_owned(),
            mnemonic: "call".to_owned(),
            operands: "2000h".to_owned(),
            flow: "Call".to_owned(),
            branch_target: Some(0x2000),
            memory_reference_address: None,
            memory_base_register: None,
            memory_index_register: None,
            memory_index_scale: None,
            memory_displacement: None,
            written_register: None,
            valid: true,
        };
        let mut functions = vec![
            DisassembledFunction {
                name: "caller".to_owned(),
                section: ".text".to_owned(),
                address: 0x1000,
                range_end: 0x1100,
                declared_size: Some(0x100),
                recovered_from: "symbol_table".to_owned(),
                instructions: vec![instruction],
                basic_blocks: Vec::new(),
                references: Vec::new(),
                truncated: false,
            },
            DisassembledFunction {
                name: "callee".to_owned(),
                section: ".text".to_owned(),
                address: 0x2000,
                range_end: 0x2100,
                declared_size: Some(0x100),
                recovered_from: "symbol_table".to_owned(),
                instructions: Vec::new(),
                basic_blocks: Vec::new(),
                references: Vec::new(),
                truncated: false,
            },
        ];

        attach_references(&mut functions);
        assert_eq!(functions[0].references.len(), 1);
        assert_eq!(functions[0].references[0].target_address, 0x2000);
        assert_eq!(
            functions[0].references[0].target_function.as_deref(),
            Some("callee")
        );
        assert_eq!(functions[0].references[0].kind, "Call");
    }

    #[test]
    fn builds_conditional_and_unconditional_control_flow_edges() {
        let make = |address, flow: &str, target| DisassembledInstruction {
            address,
            size: 1,
            bytes: "90".to_owned(),
            mnemonic: "test".to_owned(),
            operands: String::new(),
            flow: flow.to_owned(),
            branch_target: target,
            memory_reference_address: None,
            memory_base_register: None,
            memory_index_register: None,
            memory_index_scale: None,
            memory_displacement: None,
            written_register: None,
            valid: true,
        };
        let instructions = vec![
            make(0x1000, "ConditionalBranch", Some(0x1003)),
            make(0x1001, "Next", None),
            make(0x1002, "UnconditionalBranch", Some(0x1004)),
            make(0x1003, "Next", None),
            make(0x1004, "Return", None),
        ];

        let blocks = build_control_flow(&instructions);
        assert_eq!(blocks.len(), 4);
        assert_eq!(blocks[0].address, 0x1000);
        assert!(blocks[0].successors.iter().any(|edge| {
            edge.kind == "conditional" && edge.target_block == Some(0x1003)
        }));
        assert!(blocks[0].successors.iter().any(|edge| {
            edge.kind == "fallthrough" && edge.target_block == Some(0x1001)
        }));
        assert!(blocks[1].successors.iter().any(|edge| {
            edge.kind == "unconditional" && edge.target_block == Some(0x1004)
        }));
        assert!(blocks[3].successors.is_empty());
    }


    #[test]
    fn records_rip_relative_indirect_call_slot_without_fabricating_target() {
        // call qword ptr [rip + 2]; ret
        let code = [0xFF, 0x15, 0x02, 0x00, 0x00, 0x00, 0xC3];
        let (instructions, truncated, callees) =
            decode_x86_recursive(64, &code, 0x4000, 100);
        assert!(!truncated);
        assert!(callees.is_empty());
        assert_eq!(instructions.len(), 2);
        assert_eq!(instructions[0].flow, "IndirectCall");
        assert_eq!(instructions[0].branch_target, None);
        assert_eq!(instructions[0].memory_reference_address, Some(0x4008));

        let function = DisassembledFunction {
            name: "caller".to_owned(),
            section: ".text".to_owned(),
            address: 0x4000,
            range_end: 0x4007,
            declared_size: None,
            recovered_from: "test".to_owned(),
            basic_blocks: build_control_flow(&instructions),
            instructions,
            references: Vec::new(),
            truncated: false,
        };
        let sites = collect_indirect_control_flow_sites(&[function]);
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].kind, "indirect_call");
        assert_eq!(sites[0].instruction_address, 0x4000);
        assert_eq!(sites[0].memory_reference_address, Some(0x4008));
    }

    #[test]
    fn records_register_indirect_jump_without_a_target_or_fallthrough() {
        // jmp rax; unreachable ret
        let code = [0xFF, 0xE0, 0xC3];
        let (instructions, truncated, callees) =
            decode_x86_recursive(64, &code, 0x5000, 100);
        assert!(!truncated);
        assert!(callees.is_empty());
        assert_eq!(instructions.len(), 1);
        assert_eq!(instructions[0].flow, "IndirectBranch");
        assert_eq!(instructions[0].branch_target, None);
        assert_eq!(instructions[0].memory_reference_address, None);

        let function = DisassembledFunction {
            name: "jump_table_dispatch".to_owned(),
            section: ".text".to_owned(),
            address: 0x5000,
            range_end: 0x5002,
            declared_size: None,
            recovered_from: "test".to_owned(),
            basic_blocks: build_control_flow(&instructions),
            instructions,
            references: Vec::new(),
            truncated: false,
        };
        let sites = collect_indirect_control_flow_sites(&[function]);
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].kind, "indirect_branch");
        assert_eq!(sites[0].memory_reference_address, None);
    }


    #[test]
    fn relocation_evidence_resolves_only_unique_matching_memory_slots() {
        let mut sites = vec![IndirectControlFlowSite {
            instruction_address: 0x1000,
            function: "caller".to_owned(),
            kind: "indirect_call".to_owned(),
            mnemonic: "call".to_owned(),
            operands: "qword ptr [rip + 2]".to_owned(),
            memory_reference_address: Some(0x1008),
            resolved_target_address: None,
            relocation_kind: None,
            relocation_target_symbol: None,
            relocation_target_address: None,
            relocation_source: None,
            relocation_matches: 0,
        }, IndirectControlFlowSite {
            instruction_address: 0x2000,
            function: "dispatcher".to_owned(),
            kind: "indirect_branch".to_owned(),
            mnemonic: "jmp".to_owned(),
            operands: "rax".to_owned(),
            memory_reference_address: None,
            resolved_target_address: None,
            relocation_kind: None,
            relocation_target_symbol: None,
            relocation_target_address: None,
            relocation_source: None,
            relocation_matches: 0,
        }];
        let evidence = vec![RelocationEvidence {
            address: 0x1008,
            kind: "Absolute".to_owned(),
            target_symbol: Some("ImportedFunction".to_owned()),
            target_address: None,
            source: "dynamic_relocation".to_owned(),
        }];
        attach_relocation_evidence(&mut sites, &evidence);
        assert_eq!(sites[0].relocation_matches, 1);
        assert_eq!(sites[0].relocation_target_symbol.as_deref(), Some("ImportedFunction"));
        assert_eq!(sites[0].relocation_target_address, None);
        assert_eq!(sites[1].relocation_matches, 0);
        assert_eq!(sites[1].relocation_target_symbol, None);
    }

    #[test]
    fn ambiguous_relocations_are_not_resolved_to_a_single_symbol() {
        let mut sites = vec![IndirectControlFlowSite {
            instruction_address: 0x1000,
            function: "caller".to_owned(),
            kind: "indirect_call".to_owned(),
            mnemonic: "call".to_owned(),
            operands: "qword ptr [rip + 2]".to_owned(),
            memory_reference_address: Some(0x1008),
            resolved_target_address: None,
            relocation_kind: None,
            relocation_target_symbol: None,
            relocation_target_address: None,
            relocation_source: None,
            relocation_matches: 0,
        }];
        let evidence = vec![
            RelocationEvidence { address: 0x1008, kind: "Absolute".to_owned(), target_symbol: Some("A".to_owned()), target_address: None, source: "a".to_owned() },
            RelocationEvidence { address: 0x1008, kind: "Relative".to_owned(), target_symbol: Some("B".to_owned()), target_address: None, source: "b".to_owned() },
        ];
        attach_relocation_evidence(&mut sites, &evidence);
        assert_eq!(sites[0].relocation_matches, 2);
        assert_eq!(sites[0].relocation_target_symbol, None);
    }

    #[test]
    fn parses_bounded_pe_runtime_function_entries() {
        let mut data = Vec::new();
        data.extend_from_slice(&0x1000u32.to_le_bytes());
        data.extend_from_slice(&0x1040u32.to_le_bytes());
        data.extend_from_slice(&0x2000u32.to_le_bytes());
        data.extend_from_slice(&0x2000u32.to_le_bytes()); // invalid empty range
        data.extend_from_slice(&0x1FF0u32.to_le_bytes());
        data.extend_from_slice(&0x3000u32.to_le_bytes());
        data.extend_from_slice(&0x3000u32.to_le_bytes());
        data.extend_from_slice(&0x3010u32.to_le_bytes());
        data.extend_from_slice(&0x2100u32.to_le_bytes());
        let functions = parse_pe_runtime_function_table(&data, 0x1400_0000);
        assert_eq!(functions.len(), 2);
        assert_eq!(functions[0].address, 0x1400_1000);
        assert_eq!(functions[0].declared_size, Some(0x40));
        assert_eq!(functions[0].recovered_from, "pe_runtime_function_table");
        assert_eq!(functions[1].address, 0x1400_3000);
        assert_eq!(functions[1].declared_size, Some(0x10));
    }


    #[test]
    fn parses_pe32_plus_imports_and_maps_iat_slots_to_symbols() {
        let mut data = vec![0u8; 0x600];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        data[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        data[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes());
        let optional = coff + 20;
        data[optional..optional + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        data[optional + 60..optional + 64].copy_from_slice(&0x400u32.to_le_bytes());
        data[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        data[optional + 112 + 8..optional + 112 + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        data[optional + 112 + 12..optional + 112 + 16].copy_from_slice(&40u32.to_le_bytes());

        let section = optional + 0xF0;
        data[section..section + 8].copy_from_slice(b".idata\0\0");
        data[section + 8..section + 12].copy_from_slice(&0x100u32.to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x400u32.to_le_bytes());

        // IMAGE_IMPORT_DESCRIPTOR: lookup table 0x2040, DLL name 0x2060, IAT 0x2050.
        data[0x400..0x404].copy_from_slice(&0x2040u32.to_le_bytes());
        data[0x40C..0x410].copy_from_slice(&0x2060u32.to_le_bytes());
        data[0x410..0x414].copy_from_slice(&0x2050u32.to_le_bytes());
        data[0x440..0x448].copy_from_slice(&0x2070u64.to_le_bytes());
        data[0x460..0x46D].copy_from_slice(b"KERNEL32.dll\0");
        data[0x470..0x472].copy_from_slice(&0u16.to_le_bytes());
        data[0x472..0x47E].copy_from_slice(b"ExitProcess\0");

        let evidence = collect_pe_iat_evidence(&data, 0x1400_0000);
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].address, 0x1400_2050);
        assert_eq!(evidence[0].target_symbol.as_deref(), Some("KERNEL32.dll!ExitProcess"));
        assert_eq!(evidence[0].target_address, None);
        assert_eq!(evidence[0].source, "pe_import_address_table");
    }


    #[test]
    fn parses_pe32_imports_and_maps_iat_slots_to_symbols() {
        let mut data = vec![0u8; 0x600];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        data[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        data[coff + 16..coff + 18].copy_from_slice(&0xE0u16.to_le_bytes());
        let optional = coff + 20;
        data[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
        data[optional + 60..optional + 64].copy_from_slice(&0x400u32.to_le_bytes());
        data[optional + 92..optional + 96].copy_from_slice(&16u32.to_le_bytes());
        data[optional + 96 + 8..optional + 96 + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        data[optional + 96 + 12..optional + 96 + 16].copy_from_slice(&40u32.to_le_bytes());

        let section = optional + 0xE0;
        data[section..section + 8].copy_from_slice(b".idata\0\0");
        data[section + 8..section + 12].copy_from_slice(&0x100u32.to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x400u32.to_le_bytes());

        data[0x400..0x404].copy_from_slice(&0x2040u32.to_le_bytes());
        data[0x40C..0x410].copy_from_slice(&0x2060u32.to_le_bytes());
        data[0x410..0x414].copy_from_slice(&0x2050u32.to_le_bytes());
        data[0x440..0x444].copy_from_slice(&0x2070u32.to_le_bytes());
        data[0x460..0x46D].copy_from_slice(b"KERNEL32.dll\0");
        data[0x470..0x472].copy_from_slice(&0u16.to_le_bytes());
        data[0x472..0x47E].copy_from_slice(b"ExitProcess\0");

        let evidence = collect_pe_iat_evidence(&data, 0x4000_0000);
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].address, 0x4000_2050);
        assert_eq!(evidence[0].target_symbol.as_deref(), Some("KERNEL32.dll!ExitProcess"));
        assert_eq!(evidence[0].target_address, None);
        assert_eq!(evidence[0].source, "pe_import_address_table");
    }

    #[test]
    fn parses_pe32_plus_delay_imports_and_maps_delay_iat_slots() {
        let mut data = vec![0u8; 0x600];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        data[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        data[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes());
        let optional = coff + 20;
        data[optional..optional + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        data[optional + 60..optional + 64].copy_from_slice(&0x400u32.to_le_bytes());
        data[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        // Keep a valid, empty standard import directory; the delay directory follows it.
        data[optional + 112 + 8..optional + 112 + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        data[optional + 112 + 12..optional + 112 + 16].copy_from_slice(&20u32.to_le_bytes());
        data[optional + 112 + 13 * 8..optional + 112 + 13 * 8 + 4]
            .copy_from_slice(&0x2080u32.to_le_bytes());
        data[optional + 112 + 13 * 8 + 4..optional + 112 + 13 * 8 + 8]
            .copy_from_slice(&64u32.to_le_bytes());

        let section = optional + 0xF0;
        data[section..section + 8].copy_from_slice(b".idata\0\0");
        data[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x400u32.to_le_bytes());

        // ImgDelayDescr: RVA-based fields, DLL name, IAT and INT.
        data[0x480..0x484].copy_from_slice(&1u32.to_le_bytes());
        data[0x484..0x488].copy_from_slice(&0x20C0u32.to_le_bytes());
        data[0x48C..0x490].copy_from_slice(&0x20D0u32.to_le_bytes());
        data[0x490..0x494].copy_from_slice(&0x20E0u32.to_le_bytes());
        data[0x4C0..0x4CA].copy_from_slice(b"DELAY.dll\0");
        data[0x4E0..0x4E8].copy_from_slice(&0x20F0u64.to_le_bytes());
        data[0x4F0..0x4F2].copy_from_slice(&0u16.to_le_bytes());
        data[0x4F2..0x4FA].copy_from_slice(b"Delayed\0");

        let evidence = collect_pe_iat_evidence(&data, 0x1400_0000);
        let delay = evidence.iter().find(|entry| entry.source == "pe_delay_import_address_table")
            .expect("delay import evidence");
        assert_eq!(delay.address, 0x1400_20D0);
        assert_eq!(delay.target_symbol.as_deref(), Some("DELAY.dll!Delayed"));
        assert_eq!(delay.target_address, None);
    }

    #[test]
    fn pe_iat_parser_rejects_truncated_or_non_pe_inputs() {
        assert!(collect_pe_iat_evidence(b"not a PE file", 0x1400_0000).is_empty());
        let mut truncated = vec![0u8; 0x100];
        truncated[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        truncated[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert!(collect_pe_iat_evidence(&truncated, 0x1400_0000).is_empty());
    }


    #[test]
    fn resolves_bounded_absolute_and_relative_jump_table_entries() {
        let code = [0x90u8; 0x100];
        let code_sections = vec![(".text".to_owned(), 0x1000, code.as_slice())];
        let mut absolute = vec![0u8; 24];
        absolute[0..8].copy_from_slice(&0x1010u64.to_le_bytes());
        absolute[8..16].copy_from_slice(&0x1020u64.to_le_bytes());
        absolute[16..24].copy_from_slice(&0x9000u64.to_le_bytes());
        let entries = resolve_jump_table_entries(0x2000, 8, &absolute, 0, &code_sections);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].target_address, 0x1010);
        assert_eq!(entries[1].target_address, 0x1020);

        let mut relative = vec![0u8; 12];
        relative[0..4].copy_from_slice(&(0x1010i32 - 0x3000i32).to_le_bytes());
        relative[4..8].copy_from_slice(&(0x1020i32 - 0x3000i32).to_le_bytes());
        relative[8..12].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        let entries = resolve_jump_table_entries(0x3000, 4, &relative, 0, &code_sections);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].target_address, 0x1010);
        assert_eq!(entries[1].target_address, 0x1020);
    }

    #[test]
    fn indexed_indirect_branch_metadata_is_preserved_by_x86_decoder() {
        // jmp qword ptr [rax*8 + 0x10] (SIB without a base register)
        let code = [0xFF, 0x24, 0xC5, 0x10, 0x00, 0x00, 0x00];
        let (instructions, truncated, _) = decode_x86_recursive(64, &code, 0x1000, 10);
        assert!(!truncated);
        assert_eq!(instructions.len(), 1);
        assert_eq!(instructions[0].flow, "IndirectBranch");
        assert_eq!(instructions[0].memory_index_register.as_deref(), Some("RAX"));
        assert_eq!(instructions[0].memory_index_scale, Some(8));
        assert_eq!(instructions[0].memory_base_register, None);
        assert_eq!(instructions[0].memory_reference_address, None);
        assert_eq!(instructions[0].memory_displacement, Some(0x10));
    }


    #[test]
    fn recovers_jump_table_base_from_rip_relative_lea_setup() {
        // lea rdx, [rip + 0x100]; jmp qword ptr [rdx + rax*8]
        let code = [
            0x48, 0x8D, 0x15, 0x00, 0x01, 0x00, 0x00,
            0xFF, 0x24, 0xC2,
        ];
        let (instructions, truncated, _) = decode_x86_recursive(64, &code, 0x1000, 10);
        assert!(!truncated);
        assert_eq!(instructions.len(), 2);
        assert_eq!(instructions[0].mnemonic, "lea");
        assert_eq!(instructions[0].written_register.as_deref(), Some("RDX"));
        assert_eq!(instructions[0].memory_reference_address, Some(0x1107));
        assert_eq!(instructions[1].flow, "IndirectBranch");
        assert_eq!(instructions[1].memory_base_register.as_deref(), Some("RDX"));
        assert_eq!(instructions[1].memory_index_register.as_deref(), Some("RAX"));
        assert_eq!(instructions[1].memory_index_scale, Some(8));
    }


    #[test]
    fn recursive_decoder_follows_additional_jump_table_entries() {
        // jmp rax; unreachable nop; ret. The table resolver supplies 0x5002.
        let code = [0xFF, 0xE0, 0x90, 0xC3];
        let (initial, truncated, _) = decode_x86_recursive(64, &code, 0x5000, 10);
        assert!(!truncated);
        assert_eq!(initial.len(), 1);
        let (expanded, truncated, _) = decode_x86_recursive_with_entries(
            64, &code, 0x5000, &initial, &[0x5002], 10,
        );
        assert!(!truncated);
        assert_eq!(expanded.iter().map(|instruction| instruction.address).collect::<Vec<_>>(), vec![0x5000, 0x5002, 0x5003]);
        assert_eq!(expanded[1].mnemonic, "nop");
        assert_eq!(expanded[2].flow, "Return");
    }

    #[test]
    fn jump_table_destinations_become_cfg_successor_edges() {
        let make = |address, flow: &str, size| DisassembledInstruction {
            address, size, bytes: "90".to_owned(), mnemonic: "test".to_owned(),
            operands: String::new(), flow: flow.to_owned(), branch_target: None,
            memory_reference_address: None, memory_base_register: None,
            memory_index_register: None, memory_index_scale: None,
            memory_displacement: None, written_register: None, valid: true,
        };
        let instructions = vec![
            make(0x6000, "IndirectBranch", 2),
            make(0x6002, "Next", 1),
            make(0x6003, "Return", 1),
        ];
        let targets = std::collections::HashMap::from([(0x6000, vec![0x6002, 0x6003])]);
        let blocks = build_control_flow_with_jump_targets(&instructions, &targets);
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0].successors.iter().filter(|edge| edge.kind == "jump_table").count(), 2);
        assert!(blocks[0].successors.iter().any(|edge| edge.target_block == Some(0x6002)));
        assert!(blocks[0].successors.iter().any(|edge| edge.target_block == Some(0x6003)));
    }

    #[test]
    fn collects_readonly_data_sections_for_arm_literal_resolution() {
        let bytes = build_elf64_with_sections(
            vec![
                (".text", 1, 6, 0x1000, vec![0x90; 8], 4),
                (".rodata", 1, 2, 0x2000, vec![1, 2, 3, 4], 4),
            ],
            0x1000,
        );
        let file = object::File::parse(bytes.as_slice()).expect("ELF fixture");
        let code_sections = file.sections()
            .filter(|section| section.kind() == SectionKind::Text)
            .map(|section| (
                section.name().unwrap_or("<unnamed>").to_owned(),
                section.address(),
                section.data().expect("text data"),
            ))
            .collect::<Vec<_>>();
        let mut limitations = Vec::new();
        let literal_sections =
            collect_arm_literal_sections(&file, &code_sections, &mut limitations);
        assert!(literal_sections.iter().any(|(address, data)| {
            *address == 0x2000 && *data == [1, 2, 3, 4]
        }));
        assert!(limitations.is_empty());
    }

    #[test]
    fn resolves_a32_literal_pool_in_external_readonly_data_section() {
        let code = [
            0xf8, 0x0f, 0x9f, 0xe5, // ldr r0, [pc, #0xff8] -> 0x2000
            0x10, 0xff, 0x2f, 0xe1, // bx r0
        ];
        let rodata = 0x3001u32.to_le_bytes();
        let literal_sections = [(0x1000, code.as_slice()), (0x2000, rodata.as_slice())];
        let (instructions, truncated, calls) = decode_armv7_recursive_with_literals(
            &code, 0x1000, &literal_sections, false, 16,
        );
        assert!(!truncated);
        assert!(calls.is_empty());
        let bx = instructions.iter().find(|instruction| instruction.address == 0x1004)
            .expect("A32 BX R0 instruction");
        assert_eq!(bx.branch_target, Some(0x3000));
    }

    #[test]
    fn resolves_thumb_literal_pool_in_external_readonly_data_section() {
        let code = [
            0xff, 0x48, // ldr r0, [pc, #0x3fc] -> 0x1400
            0x00, 0x47, // bx r0
        ];
        let rodata = 0x3001u32.to_le_bytes();
        let literal_sections = [(0x1000, code.as_slice()), (0x1400, rodata.as_slice())];
        let (instructions, truncated, calls) = decode_armv7_recursive_with_literals(
            &code, 0x1000, &literal_sections, true, 16,
        );
        assert!(!truncated);
        assert!(calls.is_empty());
        let bx = instructions.iter().find(|instruction| instruction.address == 0x1002)
            .expect("Thumb BX R0 instruction");
        assert_eq!(bx.branch_target, Some(0x3000));
    }

    #[test]
    fn resolves_a32_literal_pool_outside_function_boundary() {
        // The function ends after BX. Its PC-relative literal remains in the
        // containing executable section but lies outside the function slice.
        let section = [
            0x00, 0x00, 0x9f, 0xe5, // 0x1000: ldr r0, [pc]
            0x10, 0xff, 0x2f, 0xe1, // 0x1004: bx r0
            0x01, 0x20, 0x00, 0x00, // 0x1008: literal 0x2001
        ];
        let function = &section[..8];
        let (instructions, truncated, calls) = decode_armv7_recursive_with_literals(
            function, 0x1000, &[(0x1000, section.as_slice())], false, 16,
        );
        assert!(!truncated);
        assert!(calls.is_empty());
        let bx = instructions.iter().find(|instruction| instruction.address == 0x1004)
            .expect("BX R0 instruction");
        assert_eq!(bx.branch_target, Some(0x2000));
    }

    #[test]
    fn resolves_thumb_literal_pool_outside_function_boundary() {
        // Thumb LDR literal and BX are inside the function; the pool follows it.
        let section = [
            0x00, 0x48, // 0x1000: ldr r0, [pc, #0]
            0x00, 0x47, // 0x1002: bx r0
            0x01, 0x20, 0x00, 0x00, // 0x1004: literal 0x2001
        ];
        let function = &section[..4];
        let (instructions, truncated, calls) = decode_armv7_recursive_with_literals(
            function, 0x1000, &[(0x1000, section.as_slice())], true, 16,
        );
        assert!(!truncated);
        assert!(calls.is_empty());
        let bx = instructions.iter().find(|instruction| instruction.address == 0x1002)
            .expect("Thumb BX R0 instruction");
        assert_eq!(bx.branch_target, Some(0x2000));
    }

    #[test]
    fn resolves_a32_bx_literal_target_and_interworks_to_thumb() {
        // ldr r0, [pc]; bx r0; literal 0x100d; Thumb NOP at 0x100c.
        let code = [
            0x00, 0x00, 0x9f, 0xe5,
            0x10, 0xff, 0x2f, 0xe1,
            0x0d, 0x10, 0x00, 0x00,
            0x00, 0xbf, 0x00, 0xbf,
        ];
        let (instructions, truncated, calls) = decode_armv7_recursive(&code, 0x1000, false, 32);
        assert!(!truncated);
        assert!(calls.is_empty());
        let bx = instructions.iter().find(|instruction| instruction.address == 0x1004)
            .expect("BX R0 instruction");
        assert_eq!(bx.flow, "IndirectBranch");
        assert_eq!(bx.branch_target, Some(0x100c));
        assert!(instructions.iter().any(|instruction| instruction.address == 0x100c && instruction.size == 2),
            "resolved Thumb target was not decoded: {instructions:?}");
    }

    #[test]
    fn resolves_a32_bx_register_target_across_basic_blocks() {
        // ldr r0, [pc, #4]; b to BX block; literal 0x1021; BX r0.
        // The register definition is in a predecessor block separated by B.
        let code = [
            0x04, 0x00, 0x9f, 0xe5, // 0x1000: ldr r0, [pc, #4]
            0x01, 0x00, 0x00, 0xea, // 0x1004: b 0x1010
            0x00, 0x00, 0xa0, 0xe1, // 0x1008: unreachable
            0x21, 0x10, 0x00, 0x00, // 0x100c: literal 0x1021
            0x10, 0xff, 0x2f, 0xe1, // 0x1010: bx r0
            0x00, 0x00, 0xa0, 0xe1, // 0x1014: fallthrough
            0x00, 0xbf, 0x00, 0xbf, // 0x1018: padding
            0x00, 0xbf, 0x00, 0xbf, // 0x1020: Thumb NOPs
        ];
        let (instructions, truncated, calls) = decode_armv7_recursive(&code, 0x1000, false, 32);
        assert!(!truncated);
        assert!(calls.is_empty());
        let bx = instructions.iter().find(|instruction| instruction.address == 0x1010)
            .expect("BX R0 instruction");
        assert_eq!(bx.flow, "IndirectBranch");
        assert_eq!(bx.branch_target, Some(0x1020));
    }

    #[test]
    fn does_not_resolve_arm_register_target_when_predecessors_disagree() {
        let instructions = std::collections::BTreeMap::from([
            (0x1000, DisassembledInstruction {
                address: 0x1000, size: 4, bytes: String::new(), mnemonic: "mov".into(),
                operands: "r0, #0x2001".into(), flow: "Next".into(),
                branch_target: None, memory_reference_address: None,
                memory_base_register: None, memory_index_register: None,
                memory_index_scale: None, memory_displacement: None,
                written_register: None, valid: true,
            }),
            (0x1004, DisassembledInstruction {
                address: 0x1004, size: 4, bytes: String::new(), mnemonic: "b".into(),
                operands: "0x1010".into(), flow: "UnconditionalBranch".into(),
                branch_target: Some(0x1010), memory_reference_address: None,
                memory_base_register: None, memory_index_register: None,
                memory_index_scale: None, memory_displacement: None,
                written_register: None, valid: true,
            }),
            (0x1008, DisassembledInstruction {
                address: 0x1008, size: 4, bytes: String::new(), mnemonic: "mov".into(),
                operands: "r0, #0x3001".into(), flow: "Next".into(),
                branch_target: None, memory_reference_address: None,
                memory_base_register: None, memory_index_register: None,
                memory_index_scale: None, memory_displacement: None,
                written_register: None, valid: true,
            }),
            (0x100c, DisassembledInstruction {
                address: 0x100c, size: 4, bytes: String::new(), mnemonic: "b".into(),
                operands: "0x1010".into(), flow: "UnconditionalBranch".into(),
                branch_target: Some(0x1010), memory_reference_address: None,
                memory_base_register: None, memory_index_register: None,
                memory_index_scale: None, memory_displacement: None,
                written_register: None, valid: true,
            }),
        ]);
        let resolved = resolve_arm_register_value_across_blocks(
            &instructions, 0x1010, "r0", &[], false, 0,
            &mut std::collections::HashSet::new(),
        );
        assert_eq!(resolved, None);
    }

    #[test]
    fn resolves_thumb_bx_literal_target_using_aligned_pc() {
        // ldr r0, [pc, #0]; bx r0; literal 0x2009; Thumb NOP at 0x2008.
        let code = [
            0x00, 0x48,
            0x00, 0x47,
            0x09, 0x20, 0x00, 0x00,
            0x00, 0xbf, 0x00, 0xbf,
        ];
        let (instructions, truncated, calls) = decode_armv7_recursive(&code, 0x2000, true, 32);
        assert!(!truncated);
        assert!(calls.is_empty());
        let bx = instructions.iter().find(|instruction| instruction.address == 0x2002)
            .expect("Thumb BX R0 instruction");
        assert_eq!(bx.flow, "IndirectBranch");
        assert_eq!(bx.branch_target, Some(0x2008));
        assert!(instructions.iter().any(|instruction| instruction.address == 0x2008 && instruction.size == 2),
            "resolved Thumb target was not decoded: {instructions:?}");
    }

    #[test]
    fn resolves_a32_blx_register_call_target_from_literal() {
        // ldr r0, [pc]; blx r0; literal 0x100d.
        let code = [
            0x00, 0x00, 0x9f, 0xe5,
            0x30, 0xff, 0x2f, 0xe1,
            0x0d, 0x10, 0x00, 0x00,
            0x00, 0xbf, 0x00, 0xbf,
        ];
        let (instructions, truncated, calls) = decode_armv7_recursive(&code, 0x1000, false, 32);
        assert!(!truncated);
        assert!(calls.contains(&0x100d), "resolved call targets: {calls:?}");
        let blx = instructions.iter().find(|instruction| instruction.address == 0x1004)
            .expect("BLX R0 instruction");
        assert_eq!(blx.flow, "Call");
        assert_eq!(blx.branch_target, Some(0x100c));
    }

    #[test]
    fn recursively_follows_armv7_unconditional_branch() {
        // b +8; unreachable mov r0,r0; target mov r1,r1
        let bytes = [
            0x00, 0x00, 0x00, 0xEA,
            0x00, 0x10, 0xA0, 0xE1,
            0x01, 0x10, 0xA0, 0xE1,
        ];
        let (instructions, truncated, calls) = decode_armv7_recursive(&bytes, 0x1000, false, 8);
        assert!(!truncated);
        assert!(calls.is_empty());
        assert_eq!(instructions.iter().map(|instruction| instruction.address).collect::<Vec<_>>(), vec![0x1000, 0x1008]);
        assert_eq!(instructions[0].flow, "UnconditionalBranch");
        assert_eq!(instructions[0].branch_target, Some(0x1008));
    }

    #[test]
    fn recursively_follows_both_armv7_conditional_branch_paths() {
        // bne +8; fallthrough mov r0,r0; branch target mov r1,r1
        let bytes = [
            0x00, 0x00, 0x00, 0x1A,
            0x00, 0x00, 0xA0, 0xE1,
            0x01, 0x10, 0xA0, 0xE1,
        ];
        let (instructions, truncated, _) = decode_armv7_recursive(&bytes, 0x1100, false, 8);
        assert!(!truncated);
        assert_eq!(instructions.iter().map(|instruction| instruction.address).collect::<Vec<_>>(), vec![0x1100, 0x1104, 0x1108]);
        assert_eq!(instructions[0].flow, "ConditionalBranch");
        assert_eq!(instructions[0].branch_target, Some(0x1108));
    }

    #[test]
    fn follows_armv7_direct_call_and_reports_callee() {
        // bl +8; fallthrough mov r0,r0; callee mov r1,r1
        let bytes = [
            0x00, 0x00, 0x00, 0xEB,
            0x1E, 0xFF, 0x2F, 0xE1, // bx lr
            0x01, 0x10, 0xA0, 0xE1,
        ];
        let (instructions, truncated, calls) = decode_armv7_recursive(&bytes, 0x1200, false, 8);
        assert!(!truncated);
        assert_eq!(instructions.iter().map(|instruction| instruction.address).collect::<Vec<_>>(), vec![0x1200, 0x1204]);
        assert_eq!(instructions[0].flow, "Call");
        assert_eq!(instructions[0].branch_target, Some(0x1208));
        assert_eq!(calls, vec![0x1208]);
    }


    #[test]
    fn follows_armv7_blx_immediate_and_marks_thumb_interworking() {
        // A32 BLX immediate with zero encoded displacement: PC + 8, then Thumb state.
        let bytes = [0x00, 0x00, 0x00, 0xFA, 0x01, 0x20, 0x70, 0x47];
        let (instructions, truncated, calls) = decode_armv7_recursive(&bytes, 0x1300, false, 8);
        assert!(!truncated);
        assert_eq!(instructions[0].flow, "Call");
        assert_eq!(instructions[0].branch_target, Some(0x1308));
        assert_eq!(calls, vec![0x1309]);
    }

    #[test]
    fn follows_thumb_blx_immediate_to_aligned_arm_target() {
        // Thumb BLX immediate at 0x2002 uses Align(PC, 4) = 0x2004.
        let bytes = [0x00, 0xF0, 0x00, 0xE8];
        let (instructions, truncated, calls) = decode_armv7_recursive(&bytes, 0x2002, true, 8);
        assert!(!truncated);
        assert_eq!(instructions.len(), 1);
        assert_eq!(instructions[0].flow, "Call");
        assert_eq!(instructions[0].branch_target, Some(0x2004));
        assert_eq!(calls, vec![0x2004]);
    }

    #[test]
    fn recursively_follows_thumb_branch_target() {
        // b +4; unreachable movs r0,#1; target movs r0,#2
        let bytes = [0x00, 0xE0, 0x01, 0x20, 0x02, 0x20];
        let (instructions, truncated, calls) = decode_armv7_recursive(&bytes, 0x2000, true, 8);
        assert!(!truncated);
        assert!(calls.is_empty());
        assert_eq!(instructions.iter().map(|instruction| instruction.address).collect::<Vec<_>>(), vec![0x2000, 0x2004]);
        assert_eq!(instructions[0].flow, "UnconditionalBranch");
        assert_eq!(instructions[0].branch_target, Some(0x2004));
    }

    #[test]
    fn preserves_truncated_thumb_instruction_without_panicking() {
        let bytes = [0x01, 0x20, 0xFF];
        let (instructions, truncated, _) = decode_armv7_recursive(&bytes, 0x3000, true, 8);
        assert!(!truncated);
        assert_eq!(instructions.len(), 2);
        assert!(instructions[0].valid);
        assert_eq!(instructions[0].size, 2);
        assert!(!instructions[1].valid);
        assert_eq!(instructions[1].size, 1);
        assert_eq!(instructions[1].address, 0x3002);
    }

    #[test]
    fn invalid_opcodes_are_reported_without_panicking() {
        let code = [0x0F, 0x0B, 0xC3]; // ud2; ret
        let (instructions, _) = decode_x86(64, &code, 0x2000, 10);
        assert_eq!(instructions.len(), 2);
        assert_eq!(instructions[0].mnemonic, "ud2");
    }
    #[test]
    fn parses_thumb_tbb_and_tbh_register_bases_and_index_registers() {
        let tbb = test_instruction(0x1000, "tbb", "[r2, r0]", "IndirectBranch");
        assert_eq!(
            thumb_table_branch_operands(&tbb),
            Some(("r2".to_owned(), "r0".to_owned())),
        );
        let tbh = test_instruction(0x1000, "tbh", "[r3, r1, lsl #1]", "IndirectBranch");
        assert_eq!(
            thumb_table_branch_operands(&tbh),
            Some(("r3".to_owned(), "r1".to_owned())),
        );
        let invalid_shift = test_instruction(0x1000, "tbh", "[r3, r1, lsl #2]", "IndirectBranch");
        assert_eq!(thumb_table_branch_operands(&invalid_shift), None);
        let invalid_tbb_shift = test_instruction(0x1000, "tbb", "[r3, r1, lsl #1]", "IndirectBranch");
        assert_eq!(thumb_table_branch_operands(&invalid_tbb_shift), None);
    }

    #[test]
    fn resolves_thumb_tbb_and_tbh_tables_in_separate_readonly_data() {
        let code = [0u8; 0x40];
        let code_sections = vec![(".text".to_owned(), 0x1000, code.as_slice())];
        let tbb_data = [1u8, 2u8];
        let tbb = resolve_thumb_table_branch(
            &[(0x2000, tbb_data.as_slice())],
            &code_sections,
            0x2000,
            0x100c,
            1,
            2,
        );
        assert_eq!(tbb.len(), 2);
        assert_eq!(tbb[0].entry_address, 0x2000);
        assert_eq!(tbb[0].target_address, 0x100e);
        assert_eq!(tbb[1].target_address, 0x1010);

        let tbh_data = [2u8, 0u8, 3u8, 0u8];
        let tbh = resolve_thumb_table_branch(
            &[(0x3000, tbh_data.as_slice())],
            &code_sections,
            0x3000,
            0x1000,
            2,
            2,
        );
        assert_eq!(tbh.len(), 2);
        assert_eq!(tbh[0].raw_value, 2);
        assert_eq!(tbh[0].target_address, 0x1004);
        assert_eq!(tbh[1].target_address, 0x1006);
    }

    #[test]
    fn collects_thumb_tbb_table_with_non_pc_register_base() {
        let text = vec![0u8; 0x40];
        let rodata = vec![1u8, 2u8];
        let bytes = build_elf64_with_sections(
            vec![
                (".text", 1, 6, 0x1000, text, 4),
                (".rodata", 1, 2, 0x2000, rodata, 1),
            ],
            0x1000,
        );
        let file = object::File::parse(bytes.as_slice()).expect("ELF fixture");
        let code_sections = file.sections()
            .filter(|section| section.kind() == SectionKind::Text)
            .map(|section| (
                section.name().unwrap_or("<unnamed>").to_owned(),
                section.address(),
                section.data().expect("text data"),
            ))
            .collect::<Vec<_>>();
        let mut limitations = Vec::new();
        let literal_sections =
            collect_arm_literal_sections(&file, &code_sections, &mut limitations);
        let mut instructions = vec![
            test_instruction(0x1000, "cmp", "r0, #1", "Next"),
            test_instruction(0x1002, "bhi", "0x1030", "ConditionalBranch"),
            test_instruction(0x1004, "adr", "r1, #0x2000", "Next"),
            test_instruction(0x1006, "tbb", "[r1, r0]", "IndirectBranch"),
        ];
        for instruction in &mut instructions {
            instruction.size = 2;
        }
        let function = DisassembledFunction {
            name: "thumb_switch".to_owned(),
            section: ".text".to_owned(),
            address: 0x1000,
            range_end: 0x1020,
            declared_size: Some(0x20),
            recovered_from: "test_fixture".to_owned(),
            instructions,
            basic_blocks: Vec::new(),
            references: Vec::new(),
            truncated: false,
        };
        let candidates = collect_jump_table_candidates(
            &file,
            &[function],
            &code_sections,
            &literal_sections,
        );
        let candidate = candidates.iter()
            .find(|candidate| candidate.instruction_address == 0x1006)
            .expect("register-based Thumb TBB candidate");
        assert_eq!(candidate.table_address, Some(0x2000));
        assert_eq!(candidate.base_register.as_deref(), Some("r1"));
        assert_eq!(candidate.index_register, "r0");
        assert_eq!(candidate.entry_size, 1);
        assert_eq!(candidate.entries.len(), 2);
        assert_eq!(candidate.entries[0].target_address, 0x100c);
        assert_eq!(candidate.entries[1].target_address, 0x100e);
        assert_eq!(candidate.resolution, "resolved_entries");
        assert!(limitations.is_empty());
    }

    #[test]
    fn resolves_thumb_tbb_table_with_register_base_recovered_from_adr() {
        let code = [0u8; 0x40];
        let mut instructions = std::collections::BTreeMap::new();
        let mut adr = test_instruction(0x1000, "adr", "r2, #0x2000", "Next");
        adr.size = 2;
        instructions.insert(adr.address, adr);
        let table_address = resolve_arm_register_value(
            &instructions,
            0x1002,
            "r2",
            &[(0x2000, &[1u8, 2u8])],
            true,
            0,
        );
        assert_eq!(table_address, Some(0x2000));
        let code_sections = vec![(".text".to_owned(), 0x1000, code.as_slice())];
        let entries = resolve_thumb_table_branch(
            &[(0x2000, &[1u8, 2u8])],
            &code_sections,
            table_address.unwrap(),
            0x100c,
            1,
            2,
        );
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].target_address, 0x100e);
        assert_eq!(entries[1].target_address, 0x1010);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn disassembles_the_running_test_executable_as_a_real_elf_binary() {
        // This is a real compiler-produced ELF executable, not a synthetic fixture.
        // The analyzer reads it as data and never executes the inspected file.
        let executable = std::env::current_exe().expect("current test executable path");
        let report = disassemble_binary(&executable, 512)
            .expect("static disassembly of the test executable");
        assert!(report.format.to_ascii_lowercase().contains("elf"));
        assert!(!report.architecture.is_empty());
        assert!(report.decoded_instructions > 0);
        assert!(!report.functions.is_empty());
    }

    #[test]
    fn parses_macho_lc_function_starts_delta_stream() {
        fn put_u32(data: &mut [u8], offset: usize, value: u32) {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u64(data: &mut [u8], offset: usize, value: u64) {
            data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }

        let mut bytes = vec![0u8; 0x90];
        put_u32(&mut bytes, 0, 0xfeed_facf);
        put_u32(&mut bytes, 16, 2);
        put_u32(&mut bytes, 20, 88);

        let segment = 32;
        put_u32(&mut bytes, segment, 0x19);
        put_u32(&mut bytes, segment + 4, 72);
        bytes[segment + 8..segment + 14].copy_from_slice(b"__TEXT");
        put_u64(&mut bytes, segment + 24, 0x1_0000_0000);

        let starts = segment + 72;
        put_u32(&mut bytes, starts, 0x26);
        put_u32(&mut bytes, starts + 4, 16);
        put_u32(&mut bytes, starts + 8, 0x80);
        put_u32(&mut bytes, starts + 12, 3);
        bytes[0x80..0x83].copy_from_slice(&[0x10, 0x20, 0x00]);

        let functions = parse_macho_function_starts(&bytes);
        assert_eq!(functions.len(), 2);
        assert_eq!(functions[0].address, 0x1_0000_0010);
        assert_eq!(functions[1].address, 0x1_0000_0030);
        assert_eq!(functions[0].recovered_from, "macho_lc_function_starts");
    }

    #[test]
    fn parses_macho_compact_unwind_regular_second_level_page() {
        fn put_u16(data: &mut [u8], offset: usize, value: u16) {
            data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u32(data: &mut [u8], offset: usize, value: u32) {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }

        let mut data = vec![0u8; 76];
        put_u32(&mut data, 0, 1); // version
        put_u32(&mut data, 4, 28); // common encodings
        put_u32(&mut data, 8, 0);
        put_u32(&mut data, 20, 28); // index array
        put_u32(&mut data, 24, 2); // one page plus sentinel
        put_u32(&mut data, 28, 0);
        put_u32(&mut data, 32, 52);
        put_u32(&mut data, 40, 0x100);
        put_u32(&mut data, 44, 0);
        put_u32(&mut data, 52, 2); // regular page
        put_u16(&mut data, 56, 8);
        put_u16(&mut data, 58, 2);
        put_u32(&mut data, 60, 0x10);
        put_u32(&mut data, 64, 0x0100_0000);
        put_u32(&mut data, 68, 0x20);
        put_u32(&mut data, 72, 0x0200_0000);

        let mut limitations = Vec::new();
        let functions = parse_macho_compact_unwind(&data, 0x1_0000_0000, &mut limitations);
        assert_eq!(functions.len(), 2, "limitations: {limitations:?}");
        assert_eq!(functions[0].address, 0x1_0000_0010);
        assert_eq!(functions[1].address, 0x1_0000_0020);
        assert_eq!(functions[0].recovered_from, "macho_compact_unwind");
    }

    #[test]
    fn parses_macho_compact_unwind_compressed_second_level_page() {
        fn put_u16(data: &mut [u8], offset: usize, value: u16) {
            data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u32(data: &mut [u8], offset: usize, value: u32) {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }

        let mut data = vec![0u8; 76];
        put_u32(&mut data, 0, 1);
        put_u32(&mut data, 20, 28);
        put_u32(&mut data, 24, 2);
        put_u32(&mut data, 28, 0);
        put_u32(&mut data, 32, 52);
        put_u32(&mut data, 40, 0x100);
        put_u32(&mut data, 44, 0);
        put_u32(&mut data, 52, 3); // compressed page
        put_u16(&mut data, 56, 12);
        put_u16(&mut data, 58, 2);
        put_u16(&mut data, 60, 20);
        put_u16(&mut data, 62, 1);
        put_u32(&mut data, 64, 0x0000_0030);
        put_u32(&mut data, 68, 0x0000_0040);
        put_u32(&mut data, 72, 0x0000_0000); // page-local encoding index zero

        let mut limitations = Vec::new();
        let functions = parse_macho_compact_unwind(&data, 0x5000, &mut limitations);
        assert_eq!(functions.len(), 2, "limitations: {limitations:?}");
        assert_eq!(functions[0].address, 0x5030);
        assert_eq!(functions[1].address, 0x5040);
    }

    #[test]
    fn parses_macho_fat_and_fat64_architecture_slices() {
        fn put_be_u32(data: &mut [u8], offset: usize, value: u32) {
            data[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        }
        fn put_be_u64(data: &mut [u8], offset: usize, value: u64) {
            data[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
        }

        let mut fat = vec![0u8; 0x140];
        fat[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        put_be_u32(&mut fat, 4, 2);
        put_be_u32(&mut fat, 8, 0x0100_0007); // x86_64
        put_be_u32(&mut fat, 12, 3);
        put_be_u32(&mut fat, 16, 0x100);
        put_be_u32(&mut fat, 20, 0x20);
        put_be_u32(&mut fat, 24, 4);
        put_be_u32(&mut fat, 28, 0x0100_000c); // arm64
        put_be_u32(&mut fat, 32, 0);
        put_be_u32(&mut fat, 36, 0x120);
        put_be_u32(&mut fat, 40, 0x20);
        put_be_u32(&mut fat, 44, 4);
        let slices = parse_macho_fat_slices(&fat).expect("valid FAT header").expect("FAT file");
        assert_eq!(slices.len(), 2);
        assert_eq!(slices[0].cpu_type, 0x0100_0007);
        assert_eq!(slices[1].cpu_type, 0x0100_000c);
        assert_eq!(slices[0].offset, 0x100);

        let mut fat64 = vec![0u8; 0x140];
        fat64[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbf]);
        put_be_u32(&mut fat64, 4, 1);
        put_be_u32(&mut fat64, 8, 0x0100_000c);
        put_be_u32(&mut fat64, 12, 0);
        put_be_u64(&mut fat64, 16, 0x100);
        put_be_u64(&mut fat64, 24, 0x40);
        put_be_u32(&mut fat64, 32, 4);
        let slices = parse_macho_fat_slices(&fat64).expect("valid FAT64 header").expect("FAT64 file");
        assert_eq!(slices.len(), 1);
        assert_eq!(slices[0].offset, 0x100);
        assert_eq!(slices[0].size, 0x40);
    }


    #[test]
    fn parses_little_endian_fat64_universal_header() {
        let mut data = vec![0u8; 0x140];
        data[0..4].copy_from_slice(&[0xbf, 0xba, 0xfe, 0xca]); // FAT_CIGAM_64
        data[4..8].copy_from_slice(&1u32.to_le_bytes());
        data[8..12].copy_from_slice(&0x0100_000c_u32.to_le_bytes());
        data[12..16].copy_from_slice(&0u32.to_le_bytes());
        data[16..24].copy_from_slice(&0x100u64.to_le_bytes());
        data[24..32].copy_from_slice(&0x40u64.to_le_bytes());
        data[32..36].copy_from_slice(&4u32.to_le_bytes());
        let slices = parse_macho_fat_slices(&data).expect("valid FAT_CIGAM_64").expect("universal file");
        assert_eq!(slices.len(), 1);
        assert_eq!(slices[0].cpu_type, 0x0100_000c);
        assert_eq!(slices[0].offset, 0x100);
        assert_eq!(slices[0].size, 0x40);
    }

    #[test]
    fn disassembles_each_macho_universal_slice_independently() {
        fn put_u32(data: &mut [u8], offset: usize, value: u32) {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put_u64(data: &mut [u8], offset: usize, value: u64) {
            data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        fn put_be_u32(data: &mut [u8], offset: usize, value: u32) {
            data[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        }

        let mut thin = vec![0u8; 209];
        thin[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        put_u32(&mut thin, 4, 0x0100_0007); // CPU_TYPE_X86_64
        put_u32(&mut thin, 8, 3);
        put_u32(&mut thin, 12, 2); // MH_EXECUTE
        put_u32(&mut thin, 16, 2);
        put_u32(&mut thin, 20, 176);

        let segment = 32;
        put_u32(&mut thin, segment, 0x19); // LC_SEGMENT_64
        put_u32(&mut thin, segment + 4, 152);
        thin[segment + 8..segment + 14].copy_from_slice(b"__TEXT");
        put_u64(&mut thin, segment + 24, 0x1_0000_0000);
        put_u64(&mut thin, segment + 32, 0x1000);
        put_u64(&mut thin, segment + 40, 0);
        let thin_size = thin.len() as u64;
        put_u64(&mut thin, segment + 48, thin_size);
        put_u32(&mut thin, segment + 64, 1); // one section

        let entry_command = segment + 152;
        put_u32(&mut thin, entry_command, 0x8000_0028); // LC_MAIN
        put_u32(&mut thin, entry_command + 4, 24);
        put_u64(&mut thin, entry_command + 8, 208); // entry file offset

        let section = segment + 72;
        thin[section..section + 6].copy_from_slice(b"__text");
        thin[section + 16..section + 22].copy_from_slice(b"__TEXT");
        put_u64(&mut thin, section + 32, 0x1_0000_00d0);
        put_u64(&mut thin, section + 40, 1);
        put_u32(&mut thin, section + 48, 208);
        put_u32(&mut thin, section + 52, 4);
        put_u32(&mut thin, section + 64, 0x8000_0400); // S_ATTR_PURE_INSTRUCTIONS | S_REGULAR
        thin[208] = 0xc3; // ret

        let mut fat = vec![0u8; 0x100];
        fat[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        put_be_u32(&mut fat, 4, 1);
        put_be_u32(&mut fat, 8, 0x0100_0007);
        put_be_u32(&mut fat, 12, 3);
        put_be_u32(&mut fat, 16, 0x100);
        put_be_u32(&mut fat, 20, thin.len() as u32);
        put_be_u32(&mut fat, 24, 4);
        fat.extend_from_slice(&thin);

        let report = disassemble_binary_bytes("universal-test", &fat, 32)
            .expect("universal Mach-O should be analyzed");
        assert_eq!(report.format, "MachOUniversal");
        assert_eq!(report.macho_slices.len(), 1);
        let slice = &report.macho_slices[0];
        assert_eq!(slice.architecture, "X86_64");
        assert!(slice.error.is_none());
        let child = slice.report.as_ref().expect("slice report");
        assert_eq!(child.functions.len(), 1);
        assert_eq!(child.functions[0].address, 0x1_0000_00d0);
        assert_eq!(child.functions[0].instructions[0].mnemonic, "ret");
    }

    #[test]
    fn rejects_overlapping_and_truncated_macho_fat_slices() {
        fn put_be_u32(data: &mut [u8], offset: usize, value: u32) {
            data[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        }
        let mut data = vec![0u8; 0x100];
        data[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        put_be_u32(&mut data, 4, 2);
        put_be_u32(&mut data, 16, 0x80);
        put_be_u32(&mut data, 20, 0x40);
        put_be_u32(&mut data, 24, 0);
        put_be_u32(&mut data, 28, 0x0100_000c);
        put_be_u32(&mut data, 36, 0xa0);
        put_be_u32(&mut data, 40, 0x40);
        put_be_u32(&mut data, 44, 0);
        assert!(parse_macho_fat_slices(&data).is_err());
        assert!(parse_macho_fat_slices(&data[..12]).is_err());
    }

    #[test]
    fn rejects_truncated_macho_function_starts_and_malformed_uleb128() {
        assert!(parse_macho_function_starts(&[0xcf, 0xfa, 0xed, 0xfe]).is_empty());
        let mut offset = 0;
        assert_eq!(read_uleb128(&[0x80], &mut offset), None);
        let mut offset = 0;
        assert_eq!(read_uleb128(&[0xff; 10], &mut offset), None);
    }

    #[test]
    fn rejects_malformed_eh_frame_without_panicking() {
        let mut limitations = Vec::new();
        let functions = parse_eh_frame_function_ranges(
            &[0xff; 8],
            gimli::RunTimeEndian::Little,
            8,
            0x1000,
            Some(0x2000),
            None,
            &mut limitations,
        );
        assert!(functions.is_empty());
        assert!(!limitations.is_empty());
    }

}
