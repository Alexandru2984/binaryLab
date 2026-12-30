//! Bounded DWARF catalog for the worker. Addresses are encoded as exact hex
//! strings; the browser resolves them through the independently verified map.
use gimli::{
    AttributeValue, DebuggingInformationEntry, Dwarf, EndianSlice, RunTimeEndian, Section, Unit,
};
use object::{Object, ObjectSection};
use serde::Serialize;
use std::{borrow::Cow, io::Read};

const MAX_FILE: usize = 64 * 1024 * 1024;
const MAX_DEBUG_BYTES: usize = 32 * 1024 * 1024;
const MAX_REPORT: usize = 16 * 1024 * 1024;
const MAX_UNITS: usize = 512;
const MAX_DIES: usize = 131_072;
const MAX_FUNCTIONS: usize = 4096;
const MAX_TYPES: usize = 4096;
const MAX_LINES: usize = 16_384;
const MAX_MEMBERS: usize = 8192;
const MAX_LINE_STEPS: usize = 131_072;
type R<'a> = EndianSlice<'a, RunTimeEndian>;

#[derive(Default, Serialize)]
struct Catalog {
    supported: bool,
    linked: bool,
    units: usize,
    dies: usize,
    compressed_sections: usize,
    debug_bytes: usize,
    functions: Vec<Function>,
    types: Vec<TypeEntry>,
    lines: Vec<Line>,
    warnings: Vec<&'static str>,
    limited: bool,
}
#[derive(Serialize)]
struct Range {
    begin: String,
    end: String,
}
#[derive(Serialize)]
struct Function {
    id: String,
    name: String,
    linkage: String,
    unit: String,
    file: String,
    line: Option<u64>,
    ranges: Vec<Range>,
    type_ref: String,
    declaration: bool,
}
#[derive(Serialize)]
struct TypeEntry {
    id: String,
    name: String,
    kind: &'static str,
    size: Option<u64>,
    type_ref: String,
    members: Vec<Member>,
}
#[derive(Serialize)]
struct Member {
    name: String,
    type_ref: String,
    offset: Option<u64>,
}
#[derive(Serialize)]
struct Line {
    address: String,
    end: String,
    file: String,
    line: Option<u64>,
    column: Option<u64>,
}

fn warning(catalog: &mut Catalog, message: &'static str) {
    if !catalog.warnings.contains(&message) {
        catalog.warnings.push(message);
    }
}
fn addr(value: u64) -> String {
    format!("0x{value:016X}")
}
fn bounded_text(raw: &[u8]) -> String {
    String::from_utf8_lossy(&raw[..raw.len().min(192)])
        .chars()
        .map(|ch| if ch.is_control() { '?' } else { ch })
        .collect()
}
fn text(value: R<'_>) -> String {
    bounded_text(value.slice())
}

// A hostile string table can direct thousands of DIEs to one huge string.
// Read only the bounded preview from a referenced offset, rather than scan
// the entire string repeatedly to locate its terminator.
fn string_at(section: R<'_>, offset: usize) -> String {
    let Some(tail) = section.slice().get(offset..) else {
        return String::new();
    };
    let prefix = &tail[..tail.len().min(192)];
    let end = prefix.iter().position(|byte| *byte == 0);
    if end.is_none() && tail.len() <= 192 {
        return String::new();
    }
    bounded_text(&prefix[..end.unwrap_or(prefix.len())])
}
fn attribute_text<'a>(
    dwarf: &Dwarf<R<'a>>,
    unit: &Unit<R<'a>>,
    value: AttributeValue<R<'a>>,
) -> String {
    match value {
        AttributeValue::String(value) => text(value),
        AttributeValue::DebugStrRef(offset) => string_at(*dwarf.debug_str.reader(), offset.0),
        AttributeValue::DebugLineStrRef(offset) => {
            string_at(*dwarf.debug_line_str.reader(), offset.0)
        }
        AttributeValue::DebugStrOffsetsIndex(index) => dwarf
            .string_offset(unit, index)
            .ok()
            .map(|offset| string_at(*dwarf.debug_str.reader(), offset.0))
            .unwrap_or_default(),
        _ => String::new(),
    }
}
fn attribute<'a>(
    dwarf: &Dwarf<R<'a>>,
    unit: &Unit<R<'a>>,
    entry: &DebuggingInformationEntry<'_, '_, R<'a>>,
    key: gimli::DwAt,
) -> String {
    entry
        .attr_value(key)
        .ok()
        .flatten()
        .map(|value| attribute_text(dwarf, unit, value))
        .unwrap_or_default()
}
fn number(entry: &DebuggingInformationEntry<'_, '_, R<'_>>, key: gimli::DwAt) -> Option<u64> {
    match entry.attr_value(key).ok().flatten()? {
        AttributeValue::FileIndex(index) => Some(index),
        value => value
            .udata_value()
            .filter(|value| *value <= 9_007_199_254_740_991),
    }
}
fn type_ref(unit: &Unit<R<'_>>, entry: &DebuggingInformationEntry<'_, '_, R<'_>>) -> String {
    match entry.attr_value(gimli::DW_AT_type).ok().flatten() {
        Some(AttributeValue::UnitRef(offset)) => offset
            .to_debug_info_offset(&unit.header)
            .map(|offset| format!("0x{:X}", offset.0))
            .unwrap_or_default(),
        Some(AttributeValue::DebugInfoRef(offset)) => format!("0x{:X}", offset.0),
        _ => String::new(),
    }
}
fn entry_id(unit: &Unit<R<'_>>, entry: &DebuggingInformationEntry<'_, '_, R<'_>>) -> String {
    entry
        .offset()
        .to_debug_info_offset(&unit.header)
        .map(|offset| format!("0x{:X}", offset.0))
        .unwrap_or_default()
}
fn source_file<'a>(
    dwarf: &Dwarf<R<'a>>,
    unit: &Unit<R<'a>>,
    header: &gimli::LineProgramHeader<R<'a>>,
    index: u64,
) -> String {
    let Some(file) = header.file(index) else {
        return String::new();
    };
    let name = attribute_text(dwarf, unit, file.path_name());
    if name.starts_with('/') || name.starts_with('\\') || name.as_bytes().get(1) == Some(&b':') {
        return name;
    }
    let dir = file
        .directory(header)
        .map(|value| attribute_text(dwarf, unit, value))
        .unwrap_or_default();
    if dir.is_empty() {
        name
    } else {
        format!("{}/{}", dir.trim_end_matches('/'), name)
    }
}
fn type_kind(tag: gimli::DwTag) -> Option<&'static str> {
    Some(match tag {
        gimli::DW_TAG_base_type => "Base",
        gimli::DW_TAG_structure_type => "Struct",
        gimli::DW_TAG_class_type => "Class",
        gimli::DW_TAG_union_type => "Union",
        gimli::DW_TAG_enumeration_type => "Enum",
        gimli::DW_TAG_typedef => "Typedef",
        gimli::DW_TAG_pointer_type => "Pointer",
        gimli::DW_TAG_array_type => "Array",
        gimli::DW_TAG_reference_type => "Reference",
        gimli::DW_TAG_rvalue_reference_type => "Rvalue reference",
        gimli::DW_TAG_const_type => "Const",
        gimli::DW_TAG_volatile_type => "Volatile",
        gimli::DW_TAG_subroutine_type => "Subroutine",
        _ => return None,
    })
}

fn scan_entries<'a>(
    dwarf: &Dwarf<R<'a>>,
    unit: &Unit<R<'a>>,
    catalog: &mut Catalog,
    member_count: &mut usize,
) -> gimli::Result<()> {
    let unit_name = unit.name.map(text).unwrap_or_default();
    let mut entries = unit.entries();
    let mut depth = 0isize;
    let mut parents: Vec<(isize, usize)> = Vec::new();
    while let Some((delta, entry)) = entries.next_dfs()? {
        depth += delta;
        if !(0..=128).contains(&depth) || catalog.dies >= MAX_DIES {
            catalog.limited = true;
            break;
        }
        catalog.dies += 1;
        while parents.last().is_some_and(|(level, _)| *level >= depth) {
            parents.pop();
        }
        if entry.tag() == gimli::DW_TAG_subprogram {
            if catalog.functions.len() >= MAX_FUNCTIONS {
                catalog.limited = true;
                continue;
            }
            let mut ranges = Vec::new();
            if catalog.linked {
                match dwarf.die_ranges(unit, entry) {
                    Ok(mut iter) => {
                        for attempt in 0..64 {
                            let Some(range) = iter.next()? else {
                                break;
                            };
                            if attempt == 63 {
                                catalog.limited = true;
                            }
                            if range.end <= range.begin {
                                continue;
                            }
                            if ranges.len() >= 8 {
                                catalog.limited = true;
                                break;
                            }
                            ranges.push(Range {
                                begin: addr(range.begin),
                                end: addr(range.end),
                            });
                        }
                    }
                    Err(_) => warning(catalog, "Some DWARF function ranges could not be decoded."),
                }
            }
            let file = unit
                .line_program
                .as_ref()
                .and_then(|program| {
                    number(entry, gimli::DW_AT_decl_file)
                        .map(|index| source_file(dwarf, unit, program.header(), index))
                })
                .unwrap_or_default();
            let mut linkage = attribute(dwarf, unit, entry, gimli::DW_AT_linkage_name);
            if linkage.is_empty() {
                linkage = attribute(dwarf, unit, entry, gimli::DW_AT_MIPS_linkage_name);
            }
            catalog.functions.push(Function {
                id: entry_id(unit, entry),
                name: attribute(dwarf, unit, entry, gimli::DW_AT_name),
                linkage,
                unit: unit_name.clone(),
                file,
                line: number(entry, gimli::DW_AT_decl_line),
                ranges,
                type_ref: type_ref(unit, entry),
                declaration: matches!(
                    entry.attr_value(gimli::DW_AT_declaration)?,
                    Some(AttributeValue::Flag(true))
                ),
            });
        } else if let Some(kind) = type_kind(entry.tag()) {
            if catalog.types.len() >= MAX_TYPES {
                catalog.limited = true;
                continue;
            }
            let index = catalog.types.len();
            catalog.types.push(TypeEntry {
                id: entry_id(unit, entry),
                name: attribute(dwarf, unit, entry, gimli::DW_AT_name),
                kind,
                size: number(entry, gimli::DW_AT_byte_size),
                type_ref: type_ref(unit, entry),
                members: Vec::new(),
            });
            parents.push((depth, index));
        } else if entry.tag() == gimli::DW_TAG_member {
            if let Some(&(parent_depth, index)) = parents.last() {
                if parent_depth + 1 == depth {
                    let members = &mut catalog.types[index].members;
                    if members.len() >= 32 || *member_count >= MAX_MEMBERS {
                        catalog.limited = true;
                        continue;
                    }
                    members.push(Member {
                        name: attribute(dwarf, unit, entry, gimli::DW_AT_name),
                        type_ref: type_ref(unit, entry),
                        offset: number(entry, gimli::DW_AT_data_member_location),
                    });
                    *member_count += 1;
                }
            }
        }
    }
    Ok(())
}

fn scan_lines<'a>(
    dwarf: &Dwarf<R<'a>>,
    unit: &Unit<R<'a>>,
    catalog: &mut Catalog,
    steps: &mut usize,
) -> gimli::Result<()> {
    let Some(program) = unit.line_program.clone() else {
        return Ok(());
    };
    let mut rows = program.rows();
    let mut previous: Option<(u64, Line)> = None;
    let mut files = std::collections::BTreeMap::new();
    while let Some((header, row)) = rows.next_row()? {
        if *steps >= MAX_LINE_STEPS || catalog.lines.len() >= MAX_LINES {
            catalog.limited = true;
            return Ok(());
        }
        *steps += 1;
        if let Some((address, mut line)) = previous.take() {
            if catalog.linked && row.address() > address {
                line.end = addr(row.address());
            }
            catalog.lines.push(line);
        }
        if row.end_sequence() {
            continue;
        }
        let address = row.address();
        let file = if files.len() < 4096 || files.contains_key(&row.file_index()) {
            files
                .entry(row.file_index())
                .or_insert_with(|| source_file(dwarf, unit, header, row.file_index()))
                .clone()
        } else {
            catalog.limited = true;
            String::new()
        };
        previous = Some((
            address,
            Line {
                address: if catalog.linked {
                    addr(address)
                } else {
                    String::new()
                },
                end: String::new(),
                file,
                line: row.line().map(|value| value.get()),
                column: match row.column() {
                    gimli::ColumnType::LeftEdge => None,
                    gimli::ColumnType::Column(value) => Some(value.get()),
                },
            },
        ));
    }
    if let Some((_, line)) = previous {
        if catalog.lines.len() < MAX_LINES {
            catalog.lines.push(line);
        }
    }
    Ok(())
}

// Allocate exactly the advertised, already bounded output. Verify the stream
// terminates, consumes all compressed bytes, and matches its declared length.
// This also rejects decompression bombs with forged section-size headers.
fn decompress_section(
    data: object::CompressedData<'_>,
    remaining: usize,
) -> Result<Cow<'_, [u8]>, &'static str> {
    if data.format == object::CompressionFormat::None {
        if data.data.len() > remaining {
            return Err("DWARF section byte limit was reached.");
        }
        return Ok(Cow::Borrowed(data.data));
    }
    let size = usize::try_from(data.uncompressed_size)
        .map_err(|_| "DWARF section byte limit was reached.")?;
    if size > remaining {
        return Err("DWARF section byte limit was reached.");
    }
    let mut output = Vec::new();
    // One extra byte detects a forged smaller length, and permits a decoder
    // to consume any stream trailer after producing the declared output.
    output
        .try_reserve_exact(size + 1)
        .map_err(|_| "Could not allocate the bounded DWARF section.")?;
    output.resize(size + 1, 0);
    match data.format {
        object::CompressionFormat::Zlib => {
            let mut decoder = flate2::Decompress::new(true);
            let status = decoder
                .decompress(data.data, &mut output, flate2::FlushDecompress::Finish)
                .map_err(|_| "Invalid zlib-compressed DWARF section.")?;
            if status != flate2::Status::StreamEnd
                || decoder.total_in() != data.data.len() as u64
                || decoder.total_out() != size as u64
            {
                return Err("Compressed DWARF section size or stream termination is invalid.");
            }
        }
        object::CompressionFormat::Zstandard => {
            let mut decoder = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
                data.data,
                MAX_DEBUG_BYTES as u64,
            )
            .map_err(|_| "Invalid or oversized Zstandard DWARF frame.")?;
            decoder
                .read_exact(&mut output[..size])
                .map_err(|_| "Truncated or malformed Zstandard DWARF section.")?;
            if decoder
                .read(&mut output[size..])
                .map_err(|_| "Invalid Zstandard DWARF trailer.")?
                != 0
            {
                return Err("Compressed DWARF section size or stream termination is invalid.");
            }
            let (remaining_input, frame) = decoder.into_parts();
            if !remaining_input.is_empty()
                || !frame.is_finished()
                || (frame.content_size() != 0 && frame.content_size() != size as u64)
            {
                return Err("Compressed DWARF section size or stream termination is invalid.");
            }
            if let Some(expected) = frame.get_checksum_from_data() {
                if frame.get_calculated_checksum() != Some(expected) {
                    return Err("Zstandard DWARF checksum mismatch.");
                }
            }
        }
        _ => return Err("Unsupported DWARF compression format."),
    }
    output.truncate(size);
    Ok(Cow::Owned(output))
}

fn parse(bytes: &[u8]) -> Catalog {
    let mut catalog = Catalog::default();
    let Ok(file) = object::File::parse(bytes) else {
        warning(
            &mut catalog,
            "DWARF inspection requires a supported ELF, Mach-O or PE/COFF file.",
        );
        return catalog;
    };
    catalog.linked = matches!(
        file.kind(),
        object::ObjectKind::Executable | object::ObjectKind::Dynamic
    );
    if !catalog.linked {
        warning(&mut catalog, "Addresses in relocatable objects or detached debug files are not treated as linked addresses.");
    }
    let endian = if file.is_little_endian() {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    let mut section_bytes = 0usize;
    let mut has_info = false;
    let sections = gimli::DwarfSections::load(|id| -> gimli::Result<Cow<'_, [u8]>> {
        let section = file.section_by_name(id.name()).or_else(|| {
            // Legacy GNU compression changes the section name rather than
            // setting SHF_COMPRESSED. Object exposes the GNU container once
            // its actual section name is resolved.
            let suffix = id.name().strip_prefix(".debug_")?;
            file.section_by_name(&format!(".zdebug_{suffix}"))
        });
        let Some(section) = section else {
            return Ok(Cow::Borrowed(&[]));
        };
        let Ok(data) = section.compressed_data() else {
            warning(&mut catalog, "Invalid DWARF section data.");
            return Ok(Cow::Borrowed(&[]));
        };
        let compressed = data.format != object::CompressionFormat::None;
        let bytes = match decompress_section(data, MAX_DEBUG_BYTES - section_bytes) {
            Ok(bytes) => bytes,
            Err(message) => {
                if message == "DWARF section byte limit was reached." {
                    catalog.limited = true;
                }
                warning(&mut catalog, message);
                return Ok(Cow::Borrowed(&[]));
            }
        };
        section_bytes += bytes.len();
        catalog.debug_bytes = section_bytes;
        if compressed {
            catalog.compressed_sections += 1;
        }
        if id == gimli::SectionId::DebugInfo && !bytes.is_empty() {
            has_info = true;
        }
        Ok(bytes)
    });
    let Ok(sections) = sections else {
        warning(&mut catalog, "Could not load DWARF sections.");
        return catalog;
    };
    let dwarf = sections.borrow(|section| R::new(section.as_ref(), endian));
    if !has_info {
        warning(
            &mut catalog,
            "No usable embedded DWARF compilation units were found.",
        );
        return catalog;
    }
    catalog.supported = true;
    let mut units = dwarf.units();
    let (mut steps, mut members) = (0, 0);
    loop {
        if catalog.units >= MAX_UNITS || catalog.dies >= MAX_DIES {
            catalog.limited = true;
            break;
        }
        let header = match units.next() {
            Ok(Some(header)) => header,
            Ok(None) => break,
            Err(_) => {
                warning(&mut catalog, "Malformed DWARF compilation unit header.");
                break;
            }
        };
        catalog.units += 1;
        let Ok(unit) = dwarf.unit(header) else {
            warning(&mut catalog, "Could not decode a DWARF compilation unit.");
            continue;
        };
        if unit.dwo_id.is_some() {
            warning(
                &mut catalog,
                "Split DWARF units require external data; only embedded details are inspected.",
            );
        }
        if scan_entries(&dwarf, &unit, &mut catalog, &mut members).is_err() {
            warning(&mut catalog, "A DWARF entry or range list was malformed.");
        }
        if steps < MAX_LINE_STEPS
            && catalog.lines.len() < MAX_LINES
            && scan_lines(&dwarf, &unit, &mut catalog, &mut steps).is_err()
        {
            warning(&mut catalog, "A DWARF line program was malformed.");
        }
    }
    if catalog.limited {
        warning(
            &mut catalog,
            "DWARF catalog coverage is partial because a scan limit was reached.",
        );
    }
    catalog
}

// The worker transfers the file once on demand. Dynamic buffers are released
// immediately after catalog generation and consumption.
static mut DEBUG_INPUT: Vec<u8> = Vec::new();
static mut DEBUG_OUTPUT: Vec<u8> = Vec::new();

#[no_mangle]
pub extern "C" fn native_debug_input(length: usize) -> *mut u8 {
    if length == 0 || length > MAX_FILE {
        return std::ptr::null_mut();
    }
    unsafe {
        let input = &mut *std::ptr::addr_of_mut!(DEBUG_INPUT);
        input.clear();
        if input.try_reserve_exact(length).is_err() {
            return std::ptr::null_mut();
        }
        input.resize(length, 0);
        input.as_mut_ptr()
    }
}
#[no_mangle]
pub extern "C" fn native_debug_parse() -> usize {
    let input = unsafe { std::mem::take(&mut *std::ptr::addr_of_mut!(DEBUG_INPUT)) };
    let mut catalog = parse(&input);
    // The total serialized report has a separate bound. Reduce coverage
    // predictably rather than publish an incomplete JSON document.
    let mut output = serde_json::to_vec(&catalog).unwrap_or_default();
    while output.len() > MAX_REPORT {
        catalog.limited = true;
        warning(&mut catalog, "DWARF report size limit was reached.");
        if catalog.lines.len() > 1 {
            catalog.lines.truncate(catalog.lines.len() / 2);
        } else if catalog.types.len() > 1 {
            catalog.types.truncate(catalog.types.len() / 2);
        } else if catalog.functions.len() > 1 {
            catalog.functions.truncate(catalog.functions.len() / 2);
        } else {
            return 0;
        }
        output = serde_json::to_vec(&catalog).unwrap_or_default();
    }
    let size = output.len();
    unsafe {
        *std::ptr::addr_of_mut!(DEBUG_OUTPUT) = output;
    }
    size
}
#[no_mangle]
pub extern "C" fn native_debug_output() -> *const u8 {
    unsafe { (&*std::ptr::addr_of!(DEBUG_OUTPUT)).as_ptr() }
}
#[no_mangle]
pub extern "C" fn native_debug_clear() {
    unsafe {
        *std::ptr::addr_of_mut!(DEBUG_INPUT) = Vec::new();
        *std::ptr::addr_of_mut!(DEBUG_OUTPUT) = Vec::new();
    }
}
