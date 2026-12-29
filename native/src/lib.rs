//! Bounded native instruction decoding and basic-block construction for the browser worker.

mod arm64;
mod debug_info;

use iced_x86::{
    Decoder, DecoderError, DecoderOptions, FlowControl, Formatter, IntelFormatter, Mnemonic,
    OpKind, Register,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const LINEAR_CAPACITY: usize = 4096;
const INPUT_CAPACITY: usize = 65_536;
const OUTPUT_CAPACITY: usize = 512 * 1024;
const INSTRUCTION_LIMIT: usize = 256;
const REACHABLE_LIMIT: usize = 512;
const SCAN_LIMIT: usize = 32_768;
const SCAN_HEADER: usize = 16;
const SCAN_RECORD: usize = 16;

// The worker owns this instance and invokes it synchronously. These buffers never
// escape the instance except as offsets into its WebAssembly linear memory.
static mut INPUT: [u8; INPUT_CAPACITY] = [0; INPUT_CAPACITY];
static mut OUTPUT: [u8; OUTPUT_CAPACITY] = [0; OUTPUT_CAPACITY];

#[derive(Serialize)]
struct Reference {
    kind: &'static str,
    #[serde(serialize_with = "serialize_address")]
    address: u64,
    #[serde(skip_serializing_if = "is_false")]
    inferred: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Serialize)]
struct AddressField {
    offset: usize,
    length: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    mask: Option<u32>,
}

#[derive(Serialize)]
struct Instruction {
    offset: usize,
    length: usize,
    #[serde(serialize_with = "serialize_address")]
    address: u64,
    text: String,
    flow: &'static str,
    references: Vec<Reference>,
    address_fields: Vec<AddressField>,
}

#[derive(Serialize)]
struct Edge {
    kind: &'static str,
    target: Option<String>,
    block: Option<usize>,
}

#[derive(Serialize)]
struct Block {
    first: usize,
    count: usize,
    edges: Vec<Edge>,
}

#[derive(Serialize)]
struct Report {
    instructions: Vec<Instruction>,
    blocks: Vec<Block>,
    consumed: usize,
    reason: &'static str,
    warnings: Vec<&'static str>,
}

fn address(value: u64) -> String {
    format!("0x{value:016X}")
}

fn serialize_address<S: serde::Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&address(*value))
}

fn flow(instruction: &iced_x86::Instruction) -> &'static str {
    if instruction.mnemonic() == Mnemonic::Hlt {
        return "halt";
    }
    match instruction.flow_control() {
        FlowControl::Next => "next",
        FlowControl::UnconditionalBranch => "jump",
        FlowControl::ConditionalBranch => "conditional",
        FlowControl::IndirectBranch => "indirect_jump",
        FlowControl::Call => "call",
        FlowControl::IndirectCall => "indirect_call",
        FlowControl::Return => "return",
        FlowControl::Interrupt => "interrupt",
        FlowControl::Exception => "exception",
        FlowControl::XbeginXabortXend => match instruction.mnemonic() {
            Mnemonic::Xbegin => "conditional",
            Mnemonic::Xend => "next",
            _ => "transaction_abort",
        },
    }
}

fn references(instruction: &iced_x86::Instruction, flow: &str) -> Vec<Reference> {
    let mut result = Vec::new();
    if matches!(
        instruction.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    ) {
        result.push(Reference {
            kind: if flow == "call" { "call" } else { "branch" },
            address: instruction.near_branch_target(),
            inferred: false,
        });
    }
    // FS/GS bases can be nonzero at runtime, so their memory operands do not
    // establish a static virtual address in the image.
    if !matches!(instruction.segment_prefix(), Register::FS | Register::GS) {
        if instruction.is_ip_rel_memory_operand() {
            result.push(Reference {
                kind: "memory",
                address: instruction.ip_rel_memory_address(),
                inferred: false,
            });
        } else if (0..instruction.op_count()).any(|i| instruction.op_kind(i) == OpKind::Memory)
            && instruction.memory_base() == Register::None
            && instruction.memory_index() == Register::None
            && instruction.memory_displ_size() != 0
        {
            result.push(Reference {
                kind: "memory",
                address: instruction.memory_displacement64(),
                inferred: false,
            });
        }
    }
    result
}

fn direct_reference(reference: &Reference) -> bool {
    matches!(reference.kind, "call" | "branch")
}

fn edge(kind: &'static str, target: Option<u64>, blocks: &BTreeMap<u64, usize>) -> Edge {
    Edge {
        kind,
        target: target.map(address),
        block: target.and_then(|value| blocks.get(&value).copied()),
    }
}

fn basic_blocks(instructions: &[Instruction], entry: u64) -> Vec<Block> {
    if instructions.is_empty() {
        return Vec::new();
    }
    let starts: BTreeMap<_, _> = instructions
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.address, i))
        .collect();
    let mut leaders = BTreeSet::from([0]);
    for (i, ins) in instructions.iter().enumerate() {
        if ins.address == entry {
            leaders.insert(i);
        }
        if i + 1 < instructions.len()
            && (ins.flow != "next"
                || ins.address.checked_add(ins.length as u64) != Some(instructions[i + 1].address))
        {
            leaders.insert(i + 1);
        }
        for reference in &ins.references {
            if direct_reference(reference) {
                if let Some(&target) = starts.get(&reference.address) {
                    leaders.insert(target);
                }
            }
        }
    }
    let leaders: Vec<_> = leaders.into_iter().collect();
    let block_addresses: BTreeMap<_, _> = leaders
        .iter()
        .enumerate()
        .map(|(block, &first)| (instructions[first].address, block))
        .collect();
    leaders
        .iter()
        .enumerate()
        .map(|(index, &first)| {
            let end = leaders
                .get(index + 1)
                .copied()
                .unwrap_or(instructions.len());
            let last = &instructions[end - 1];
            let fallthrough = last.address.wrapping_add(last.length as u64);
            let direct = last
                .references
                .iter()
                .find(|reference| direct_reference(reference))
                .map(|reference| reference.address);
            let mut edges = Vec::new();
            match last.flow {
                "next" => edges.push(edge("fallthrough", Some(fallthrough), &block_addresses)),
                "conditional" => {
                    edges.push(edge("taken", direct, &block_addresses));
                    edges.push(edge("fallthrough", Some(fallthrough), &block_addresses));
                }
                "jump" | "indirect_jump" => edges.push(edge("jump", direct, &block_addresses)),
                "call" | "indirect_call" => {
                    edges.push(edge("call", direct, &block_addresses));
                    edges.push(edge("return site", Some(fallthrough), &block_addresses));
                }
                _ => {}
            }
            Block {
                first,
                count: end - first,
                edges,
            }
        })
        .collect()
}

fn decode_one(
    decoder: &mut Decoder<'_>,
    base_offset: usize,
    formatter: &mut IntelFormatter,
) -> (Instruction, Option<&'static str>) {
    let position = decoder.position();
    let decoded = decoder.decode();
    let length = decoder.position() - position;
    let mut text = String::new();
    let (flow, refs, error) = if decoded.is_invalid() {
        text.push_str("<invalid instruction>");
        let reason = if decoder.last_error() == DecoderError::NoMoreBytes {
            "truncated"
        } else {
            "invalid"
        };
        ("invalid", Vec::new(), Some(reason))
    } else {
        formatter.format(&decoded, &mut text);
        let flow = flow(&decoded);
        (flow, references(&decoded, flow), None)
    };
    let mut address_fields = Vec::new();
    if !refs.is_empty() {
        let constants = decoder.get_constant_offsets(&decoded);
        let mut add = |offset: usize, size: usize| {
            if size > 0 && offset <= length && size <= length - offset {
                address_fields.push(AddressField {
                    offset,
                    length: size,
                    mask: None,
                });
            }
        };
        if refs.iter().any(|reference| reference.kind != "memory") {
            add(constants.immediate_offset(), constants.immediate_size());
        }
        if refs.iter().any(|reference| reference.kind == "memory") {
            add(
                constants.displacement_offset(),
                constants.displacement_size(),
            );
        }
    }
    (
        Instruction {
            offset: base_offset + position,
            length,
            address: decoded.ip(),
            text,
            flow,
            references: refs,
            address_fields,
        },
        error,
    )
}

fn analyze(bytes: &[u8], ip: u64) -> Report {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut instructions = Vec::new();
    let mut reason = "end";
    while decoder.can_decode() && instructions.len() < INSTRUCTION_LIMIT {
        let (instruction, error) = decode_one(&mut decoder, 0, &mut formatter);
        instructions.push(instruction);
        if let Some(error) = error {
            reason = error;
            break;
        }
    }
    if reason == "end" && decoder.can_decode() {
        reason = "limit";
    }
    let blocks = basic_blocks(&instructions, ip);
    Report {
        instructions,
        blocks,
        consumed: decoder.position(),
        reason,
        warnings: Vec::new(),
    }
}

fn warn(warnings: &mut Vec<&'static str>, warning: &'static str) {
    if !warnings.contains(&warning) {
        warnings.push(warning);
    }
}

fn analyze_reachable(bytes: &[u8], ip: u64, start: usize, is_arm64: bool) -> Report {
    let entry = ip + start as u64;
    let mut formatter = IntelFormatter::new();
    let mut queue = VecDeque::from([start]);
    let mut scheduled = BTreeSet::from([start]);
    let mut instructions: BTreeMap<usize, Instruction> = BTreeMap::new();
    let mut warnings = Vec::new();
    while instructions.len() < REACHABLE_LIMIT {
        let Some(offset) = queue.pop_front() else {
            break;
        };
        // A branch into the middle of an accepted instruction does not establish
        // a second, overlapping instruction boundary.
        if instructions
            .range(..=offset)
            .next_back()
            .is_some_and(|(_, ins)| ins.offset + ins.length > offset)
        {
            warn(
                &mut warnings,
                "An instruction target overlaps previously decoded bytes.",
            );
            continue;
        }
        let (instruction, error) = if is_arm64 {
            arm64::decode_one(bytes, ip, offset, true)
        } else {
            let mut decoder = Decoder::with_ip(
                64,
                &bytes[offset..],
                ip + offset as u64,
                DecoderOptions::NONE,
            );
            decode_one(&mut decoder, offset, &mut formatter)
        };
        if instructions
            .range(offset..)
            .next()
            .is_some_and(|(&next, _)| next < offset + instruction.length)
        {
            warn(
                &mut warnings,
                "An instruction target overlaps previously decoded bytes.",
            );
            continue;
        }
        let fallthrough = instruction.address.checked_add(instruction.length as u64);
        let direct = instruction
            .references
            .iter()
            .find(|reference| direct_reference(reference))
            .map(|reference| reference.address);
        // Explore the current routine: direct calls remain edges, but their
        // callees are entered only when the user explicitly follows a target.
        let successors = match instruction.flow {
            "next" | "call" | "indirect_call" => [fallthrough, None],
            "conditional" => [fallthrough, direct],
            "jump" => [direct, None],
            _ => [None, None],
        };
        if error.is_some() {
            warn(
                &mut warnings,
                if error == Some("unsupported") {
                    "An unsupported ARM64 instruction ended a reachable path."
                } else {
                    "An invalid or truncated instruction ended a reachable path."
                },
            );
        }
        instructions.insert(offset, instruction);
        for target in successors.into_iter().flatten() {
            if let Some(delta) = target
                .checked_sub(ip)
                .filter(|delta| *delta < bytes.len() as u64)
            {
                let offset = delta as usize;
                if scheduled.insert(offset) {
                    queue.push_back(offset);
                }
            } else {
                warn(
                    &mut warnings,
                    "A direct transfer or fallthrough leaves the bounded analysis range.",
                );
            }
        }
    }
    let reason = if queue.is_empty() {
        "complete"
    } else {
        "limit"
    };
    let mut instructions: Vec<_> = instructions.into_values().collect();
    if is_arm64 {
        arm64::enrich_report(bytes, ip, entry, &mut instructions);
    }
    let consumed = instructions.iter().map(|ins| ins.length).sum();
    let blocks = basic_blocks(&instructions, entry);
    Report {
        instructions,
        blocks,
        consumed,
        reason,
        warnings,
    }
}

#[no_mangle]
pub extern "C" fn native_input() -> *mut u8 {
    std::ptr::addr_of_mut!(INPUT).cast()
}

#[no_mangle]
pub extern "C" fn native_output() -> *const u8 {
    std::ptr::addr_of!(OUTPUT).cast()
}

fn encode_report(report: Report) -> usize {
    let Ok(result) = serde_json::to_vec(&report) else {
        return 0;
    };
    if result.len() > OUTPUT_CAPACITY {
        return 0;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(
            result.as_ptr(),
            std::ptr::addr_of_mut!(OUTPUT).cast(),
            result.len(),
        )
    };
    result.len()
}

#[no_mangle]
pub extern "C" fn native_decode(length: usize, ip: u64) -> usize {
    if length == 0 || length > LINEAR_CAPACITY || ip.checked_add((length - 1) as u64).is_none() {
        return 0;
    }
    // The caller has written exactly `length` bytes to INPUT. Both pointers
    // designate separate fixed-size allocations, within the exported memory.
    let bytes = unsafe { std::slice::from_raw_parts(native_input(), length) };
    encode_report(analyze(bytes, ip))
}

#[no_mangle]
pub extern "C" fn native_reachable(length: usize, ip: u64, start: usize) -> usize {
    if length == 0
        || length > INPUT_CAPACITY
        || start >= length
        || ip.checked_add((length - 1) as u64).is_none()
    {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(native_input(), length) };
    encode_report(analyze_reachable(bytes, ip, start, false))
}

#[no_mangle]
pub extern "C" fn native_arm64_decode(length: usize, ip: u64) -> usize {
    if length == 0
        || length > LINEAR_CAPACITY
        || !ip.is_multiple_of(4)
        || ip.checked_add((length - 1) as u64).is_none()
    {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(native_input(), length) };
    encode_report(arm64::analyze(bytes, ip))
}

#[no_mangle]
pub extern "C" fn native_arm64_reachable(length: usize, ip: u64, start: usize) -> usize {
    if length == 0
        || length > INPUT_CAPACITY
        || start >= length
        || !ip.is_multiple_of(4)
        || !start.is_multiple_of(4)
        || ip.checked_add((length - 1) as u64).is_none()
    {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(native_input(), length) };
    encode_report(analyze_reachable(bytes, ip, start, true))
}

// Compact little-endian records avoid formatting or retaining millions of
// instructions when searching an entire executable. Offset, length, kind and
// target follow a 16-byte header with coverage counters and record count.
fn scan_record(
    output: &mut Vec<u8>,
    offset: usize,
    length: usize,
    kind: u8,
    inferred: bool,
    target: u64,
) {
    output.extend_from_slice(&(offset as u32).to_le_bytes());
    output.extend_from_slice(&[length as u8, kind, u8::from(inferred), 0]);
    output.extend_from_slice(&target.to_le_bytes());
}

fn scan_kind(reference: &Reference, flow: &str) -> u8 {
    match (reference.kind, flow) {
        ("call", _) => 1,
        ("branch", _) => 2,
        ("memory", "indirect_call") => 4,
        ("memory", "indirect_jump") => 5,
        ("address", _) => 7,
        ("page", _) => 8,
        _ => 3,
    }
}

fn finish_scan(mut output: Vec<u8>, consumed: usize, decoded: u32, invalid: u32) -> Vec<u8> {
    let count = ((output.len() - SCAN_HEADER) / SCAN_RECORD) as u32;
    output[0..4].copy_from_slice(&(consumed as u32).to_le_bytes());
    output[4..8].copy_from_slice(&decoded.to_le_bytes());
    output[8..12].copy_from_slice(&invalid.to_le_bytes());
    output[12..16].copy_from_slice(&count.to_le_bytes());
    output
}

fn x86_prologue(bytes: &[u8], offset: usize) -> bool {
    let tail = &bytes[offset..];
    let frame = |value: &[u8]| {
        value.starts_with(&[0x55, 0x48, 0x89, 0xe5]) || value.starts_with(&[0x55, 0x48, 0x8b, 0xec])
    };
    if let Some(after) = tail.strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa]) {
        return frame(after);
    }
    frame(tail) && !(offset >= 4 && bytes[offset - 4..offset] == [0xf3, 0x0f, 0x1e, 0xfa])
}

fn scan_references(bytes: &[u8], ip: u64, limit: usize, discoveries: bool) -> Vec<u8> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    let mut output = vec![0; SCAN_HEADER];
    let (mut consumed, mut decoded, mut invalid) = (0usize, 0u32, 0u32);
    while decoder.can_decode() && decoder.position() < limit {
        let offset = decoder.position();
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            // Linear sweep resynchronizes one byte at a time after an invalid
            // encoding. Such bytes are counted separately from instructions.
            let next = offset + 1;
            if decoder.set_position(next).is_err() {
                break;
            }
            decoder.set_ip(ip.wrapping_add(next as u64));
            consumed = next;
            invalid += 1;
            continue;
        }
        let flow = flow(&instruction);
        let refs = references(&instruction, flow);
        let unresolved_call = flow == "indirect_call" && refs.is_empty();
        let prologue = discoveries && x86_prologue(bytes, offset);
        if output.len()
            + (refs.len() + usize::from(unresolved_call) + usize::from(prologue)) * SCAN_RECORD
            > OUTPUT_CAPACITY
        {
            break;
        }
        if prologue {
            scan_record(
                &mut output,
                offset,
                instruction.len(),
                9,
                false,
                ip + offset as u64,
            );
        }
        if unresolved_call {
            // Kind 6 has no address. Keep the call site for the executable graph.
            scan_record(&mut output, offset, instruction.len(), 6, false, 0);
        }
        for reference in refs {
            scan_record(
                &mut output,
                offset,
                instruction.len(),
                scan_kind(&reference, flow),
                reference.inferred,
                reference.address,
            );
        }
        consumed = decoder.position();
        decoded += 1;
    }
    finish_scan(output, consumed, decoded, invalid)
}

fn native_scan_impl(length: usize, ip: u64, limit: usize, discoveries: bool) -> usize {
    if length == 0
        || length > INPUT_CAPACITY
        || limit == 0
        || limit > SCAN_LIMIT
        || limit > length
        || ip.checked_add((length - 1) as u64).is_none()
    {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(native_input(), length) };
    let result = scan_references(bytes, ip, limit, discoveries);
    unsafe {
        std::ptr::copy_nonoverlapping(
            result.as_ptr(),
            std::ptr::addr_of_mut!(OUTPUT).cast(),
            result.len(),
        );
    }
    result.len()
}

#[no_mangle]
pub extern "C" fn native_scan(length: usize, ip: u64, limit: usize) -> usize {
    native_scan_impl(length, ip, limit, false)
}

#[no_mangle]
pub extern "C" fn native_discover_scan(length: usize, ip: u64, limit: usize) -> usize {
    native_scan_impl(length, ip, limit, true)
}

// A scan may include up to three preceding aligned words for local ADRP pairs.
// Output offsets and coverage are relative to the requested start.
fn native_arm64_scan_impl(
    length: usize,
    ip: u64,
    start: usize,
    limit: usize,
    discoveries: bool,
) -> usize {
    if length == 0
        || length > INPUT_CAPACITY
        || !ip.is_multiple_of(4)
        || start > 12
        || !start.is_multiple_of(4)
        || start >= length
        || limit == 0
        || limit > SCAN_LIMIT
        || limit > length - start
        || ip.checked_add((length - 1) as u64).is_none()
    {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(native_input(), length) };
    let result = arm64::scan(bytes, ip, start, limit, discoveries);
    unsafe {
        std::ptr::copy_nonoverlapping(
            result.as_ptr(),
            std::ptr::addr_of_mut!(OUTPUT).cast(),
            result.len(),
        )
    };
    result.len()
}

#[no_mangle]
pub extern "C" fn native_arm64_scan(length: usize, ip: u64, start: usize, limit: usize) -> usize {
    native_arm64_scan_impl(length, ip, start, limit, false)
}

#[no_mangle]
pub extern "C" fn native_arm64_discover_scan(
    length: usize,
    ip: u64,
    start: usize,
    limit: usize,
) -> usize {
    native_arm64_scan_impl(length, ip, start, limit, true)
}
