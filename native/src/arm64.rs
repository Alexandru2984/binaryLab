//! AArch64 instruction metadata, PC-relative fields and bounded adjacent
//! address formation. Runtime register values are never read.

use super::{
    basic_blocks, finish_scan, scan_kind, scan_record, AddressField, Instruction, Reference,
    Report, INSTRUCTION_LIMIT, OUTPUT_CAPACITY, SCAN_HEADER, SCAN_RECORD,
};
use std::collections::BTreeSet;
use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{
    DecodeError, InstDecoder, Instruction as A64Instruction, Opcode, Operand,
};

fn word_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn decode_word(word: u32) -> Result<A64Instruction, DecodeError> {
    InstDecoder::default().decode(&mut U8Reader::new(&word.to_le_bytes()))
}

fn signed(value: u32, bits: u32) -> i64 {
    (i64::from(value) << (64 - bits)) >> (64 - bits)
}

fn flow(opcode: Opcode) -> &'static str {
    match opcode {
        Opcode::BL => "call",
        Opcode::BLR | Opcode::BLRAA | Opcode::BLRAAZ | Opcode::BLRAB | Opcode::BLRABZ => {
            "indirect_call"
        }
        Opcode::B | Opcode::Bcc(14 | 15) | Opcode::BCcc(14 | 15) => "jump",
        Opcode::Bcc(_)
        | Opcode::BCcc(_)
        | Opcode::CBZ
        | Opcode::CBNZ
        | Opcode::TBZ
        | Opcode::TBNZ => "conditional",
        Opcode::BR | Opcode::BRAA | Opcode::BRAAZ | Opcode::BRAB | Opcode::BRABZ => "indirect_jump",
        Opcode::RET
        | Opcode::RETAA
        | Opcode::RETAB
        | Opcode::RETAASPPC
        | Opcode::RETABSPPC
        | Opcode::RETAASPPCR
        | Opcode::RETABSPPCR
        | Opcode::ERET
        | Opcode::ERETAA
        | Opcode::ERETAB
        | Opcode::DRPS => "return",
        Opcode::HLT => "halt",
        Opcode::SVC | Opcode::HVC | Opcode::SMC => "interrupt",
        Opcode::BRK | Opcode::UDF | Opcode::DCPS1 | Opcode::DCPS2 | Opcode::DCPS3 => "exception",
        _ => "next",
    }
}

fn field(mask: u32) -> AddressField {
    AddressField {
        offset: 0,
        length: 4,
        mask: Some(mask),
    }
}

// A64 splits immediate fields across instruction bits; masking whole bytes
// would erase branch conditions, register numbers and ordinary operands.
fn static_reference(instruction: &A64Instruction, ip: u64) -> Option<(Reference, AddressField)> {
    let offset = instruction
        .operands
        .iter()
        .find_map(|operand| match operand {
            Operand::PCOffset(value) => Some(*value),
            _ => None,
        })?;
    let (kind, base, mask) = match instruction.opcode {
        Opcode::B => ("branch", ip, 0x03ff_ffff),
        Opcode::BL => ("call", ip, 0x03ff_ffff),
        Opcode::Bcc(_) | Opcode::BCcc(_) | Opcode::CBZ | Opcode::CBNZ => {
            ("branch", ip, 0x00ff_ffe0)
        }
        Opcode::TBZ | Opcode::TBNZ => ("branch", ip, 0x0007_ffe0),
        Opcode::ADR => ("address", ip, 0x60ff_ffe0),
        Opcode::ADRP => ("page", ip & !0xfff, 0x60ff_ffe0),
        Opcode::LDR | Opcode::LDRSW | Opcode::PRFM => ("memory", ip, 0x00ff_ffe0),
        _ => return None,
    };
    let address = base.checked_add_signed(offset)?;
    Some((
        Reference {
            kind,
            address,
            inferred: false,
        },
        field(mask),
    ))
}

pub(super) fn decode_one(
    bytes: &[u8],
    ip: u64,
    offset: usize,
    format: bool,
) -> (Instruction, Option<&'static str>) {
    let length = (bytes.len() - offset).min(4);
    let address = ip + offset as u64;
    let mut result = Instruction {
        offset,
        length,
        address,
        text: String::new(),
        flow: "invalid",
        references: Vec::new(),
        address_fields: Vec::new(),
    };
    let Some(word) = word_at(bytes, offset) else {
        result.text = "<truncated ARM64 instruction>".into();
        return (result, Some("truncated"));
    };
    match decode_word(word) {
        Ok(decoded) if decoded.opcode != Opcode::Invalid => {
            result.flow = flow(decoded.opcode);
            if format {
                result.text = decoded.to_string();
            }
            if let Some((reference, field)) = static_reference(&decoded, address) {
                result.references.push(reference);
                result.address_fields.push(field);
            }
            (result, None)
        }
        Err(DecodeError::IncompleteDecoder) => {
            result.text = "<unsupported ARM64 instruction>".into();
            (result, Some("unsupported"))
        }
        _ => {
            result.text = "<invalid ARM64 instruction>".into();
            (result, Some("invalid"))
        }
    }
}

fn adrp(word: u32, ip: u64) -> Option<(u32, u64)> {
    if word & 0x9f00_0000 != 0x9000_0000 || word & 31 == 31 {
        return None;
    }
    let imm = ((word >> 5) & 0x7ffff) << 2 | ((word >> 29) & 3);
    Some((
        word & 31,
        (ip & !0xfff).checked_add_signed(signed(imm, 21) << 12)?,
    ))
}

// Restrict low-page inference to adjacent ADD Xd, Xn, #imm12 and the unsigned
// immediate load/store form. Their exact immediate fields remain distinguishable
// from ordinary arithmetic outside this pattern.
fn pair_reference(previous: u32, previous_ip: u64, word: u32) -> Option<(Reference, AddressField)> {
    let (register, page) = adrp(previous, previous_ip)?;
    if (word >> 5) & 31 != register {
        return None;
    }
    let (kind, offset) = if word & 0xffc0_0000 == 0x9100_0000 && word & 31 != 31 {
        ("address", ((word >> 10) & 0xfff) as i64)
    } else if word & 0x3b00_0000 == 0x3900_0000 {
        let instruction = decode_word(word).ok()?;
        let offset = instruction.operands.iter().find_map(|op| match op {
            Operand::RegPreIndex(base, offset, false)
                if u32::from(*base) == register && *offset >= 0 =>
            {
                Some(i64::from(*offset))
            }
            _ => None,
        })?;
        ("memory", offset)
    } else {
        return None;
    };
    Some((
        Reference {
            kind,
            address: page.checked_add_signed(offset)?,
            inferred: true,
        },
        field(0x003f_fc00),
    ))
}

fn indirect_slot(first: u32, first_ip: u64, load: u32, branch: u32) -> Option<Reference> {
    // ADRP Xn; LDR Xt, [Xn, #imm12 * 8]; BLR/BR Xt. The address identifies
    // the slot, never the runtime value loaded into the branch register.
    let (register, page) = adrp(first, first_ip)?;
    if load & 0xffc0_0000 != 0xf940_0000 || (load >> 5) & 31 != register || load & 31 == 31 {
        return None;
    }
    if !matches!(branch & 0xffff_fc1f, 0xd63f_0000 | 0xd61f_0000) || (branch >> 5) & 31 != load & 31
    {
        return None;
    }
    let address = page.checked_add(u64::from((load >> 10) & 0xfff) * 8)?;
    Some(Reference {
        kind: "memory",
        address,
        inferred: true,
    })
}

// A common ELF PLT sequence has an ADD to the page register between
// the load and branch; it must preserve the loaded target register.
fn plt_add(first: u32, first_ip: u64, load: u32, add: u32) -> bool {
    let Some((base, _)) = adrp(first, first_ip) else {
        return false;
    };
    load & 0xffc0_0000 == 0xf940_0000
        && (load >> 5) & 31 == base
        && load & 31 != base
        && load & 31 != 31
        && add & 0xffc0_0000 == 0x9100_0000
        && (add >> 5) & 31 == base
        && add & 31 == base
        && (add >> 10) & 0xfff == ((load >> 10) & 0xfff) * 8
}

fn enrich_one(
    bytes: &[u8],
    ip: u64,
    instruction: &mut Instruction,
    pair_allowed: bool,
    chain_allowed: bool,
    long_chain_allowed: bool,
) {
    let at = instruction.offset;
    if instruction.flow == "invalid" || at < 4 || !pair_allowed {
        return;
    }
    let (Some(previous), Some(word)) = (word_at(bytes, at - 4), word_at(bytes, at)) else {
        return;
    };
    if let Some((reference, mask)) = pair_reference(previous, ip + (at - 4) as u64, word) {
        instruction.references.push(reference);
        instruction.address_fields.push(mask);
        return;
    }
    if chain_allowed && at >= 8 {
        if let Some(first) = word_at(bytes, at - 8) {
            let first_ip = ip + (at - 8) as u64;
            if plt_add(first, first_ip, previous, word) {
                if let Some((reference, mask)) = pair_reference(first, first_ip, word) {
                    instruction.references.push(reference);
                    instruction.address_fields.push(mask);
                }
                return;
            }
            if matches!(instruction.flow, "indirect_call" | "indirect_jump") {
                if let Some(reference) = indirect_slot(first, first_ip, previous, word) {
                    instruction.references.push(reference);
                    return;
                }
                if long_chain_allowed && at >= 12 {
                    if let Some(adrp_word) = word_at(bytes, at - 12) {
                        let adrp_ip = ip + (at - 12) as u64;
                        if plt_add(adrp_word, adrp_ip, first, previous) {
                            if let Some(reference) = indirect_slot(adrp_word, adrp_ip, first, word)
                            {
                                instruction.references.push(reference);
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn enrich_report(bytes: &[u8], ip: u64, entry: u64, instructions: &mut [Instruction]) {
    let mut entries = BTreeSet::from([entry]);
    for ins in instructions.iter() {
        for reference in &ins.references {
            if super::direct_reference(reference) {
                entries.insert(reference.address);
            }
        }
    }
    for i in 1..instructions.len() {
        let current = &instructions[i];
        let previous = &instructions[i - 1];
        let adjacent = previous.flow == "next"
            && previous.offset + previous.length == current.offset
            && !entries.contains(&current.address);
        let chain = adjacent
            && i >= 2
            && !entries.contains(&previous.address)
            && instructions[i - 2].flow == "next"
            && instructions[i - 2].offset + instructions[i - 2].length == previous.offset;
        let long_chain = chain
            && i >= 3
            && !entries.contains(&instructions[i - 2].address)
            && instructions[i - 3].flow == "next"
            && instructions[i - 3].offset + instructions[i - 3].length
                == instructions[i - 2].offset;
        enrich_one(bytes, ip, &mut instructions[i], adjacent, chain, long_chain);
    }
}

pub(super) fn analyze(bytes: &[u8], ip: u64) -> Report {
    let mut instructions = Vec::new();
    let mut consumed = 0;
    let mut reason = "end";
    while consumed < bytes.len() && instructions.len() < INSTRUCTION_LIMIT {
        let (instruction, error) = decode_one(bytes, ip, consumed, true);
        consumed += instruction.length;
        instructions.push(instruction);
        if let Some(error) = error {
            reason = error;
            break;
        }
    }
    if reason == "end" && consumed < bytes.len() {
        reason = "limit";
    }
    enrich_report(bytes, ip, ip, &mut instructions);
    Report {
        blocks: basic_blocks(&instructions, ip),
        instructions,
        consumed,
        reason,
        warnings: Vec::new(),
    }
}

fn frame_setup(word: u32) -> bool {
    word & 0xffc0_03ff == 0x9100_03fd
}

fn frame_store(word: u32, preindex: bool) -> bool {
    let base = if preindex { 0xa980_7bfd } else { 0xa900_7bfd };
    word & 0xffc0_7fff == base
        && if preindex {
            word & 0x0020_0000 != 0
        } else {
            word & 0x0020_0000 == 0
        }
}

fn prologue(bytes: &[u8], at: usize) -> bool {
    let Some(first) = word_at(bytes, at) else {
        return false;
    };
    if matches!(first, 0xd503_233f | 0xd503_237f) {
        return frame_prologue(bytes, at + 4);
    }
    if at >= 4 && matches!(word_at(bytes, at - 4), Some(0xd503_233f | 0xd503_237f)) {
        return false;
    }
    frame_prologue(bytes, at)
}

fn frame_prologue(bytes: &[u8], at: usize) -> bool {
    let (Some(first), Some(second)) = (word_at(bytes, at), word_at(bytes, at + 4)) else {
        return false;
    };
    if frame_store(first, true) && frame_setup(second) {
        return true;
    }
    first & 0xffc0_03ff == 0xd100_03ff
        && frame_store(second, false)
        && word_at(bytes, at + 8).is_some_and(frame_setup)
}

pub(super) fn scan(
    bytes: &[u8],
    ip: u64,
    start: usize,
    limit: usize,
    discoveries: bool,
) -> Vec<u8> {
    let mut output = vec![0; SCAN_HEADER];
    let mut at = start;
    let mut decoded = 0u32;
    let mut invalid = 0u32;
    while at < start + limit {
        let (mut instruction, error) = decode_one(bytes, ip, at, false);
        if error.is_some() {
            at += instruction.length;
            invalid += instruction.length as u32;
            continue;
        }
        // The executable-wide scan is a linear sweep. Adjacent pair findings
        // are marked inferred, including those spanning a bounded chunk.
        enrich_one(bytes, ip, &mut instruction, true, true, true);
        let unresolved = instruction.flow == "indirect_call" && instruction.references.is_empty();
        let candidate = discoveries && prologue(bytes, at);
        if output.len()
            + (instruction.references.len() + usize::from(unresolved) + usize::from(candidate))
                * SCAN_RECORD
            > OUTPUT_CAPACITY
        {
            break;
        }
        if candidate {
            scan_record(&mut output, at - start, 4, 9, false, ip + at as u64);
        }
        if unresolved {
            scan_record(&mut output, at - start, 4, 6, false, 0);
        }
        for reference in &instruction.references {
            scan_record(
                &mut output,
                at - start,
                4,
                scan_kind(reference, instruction.flow),
                reference.inferred,
                reference.address,
            );
        }
        at += 4;
        decoded += 1;
    }
    finish_scan(output, at - start, decoded, invalid)
}
