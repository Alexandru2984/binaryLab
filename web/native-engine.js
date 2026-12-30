import { NOT_FOUND } from './engine.js';

const MAX_INPUT = 4096;
const MAX_REACHABLE_INPUT = 65536;
const MAX_STRING_PREVIEW = 96;
const MAX_REPORT = 512 * 1024;
export const NATIVE_SCAN_CHUNK = 32768;
const MAX_ADDRESS = 0xffffffffffffffffn;

export const NATIVE_ARCHITECTURES = ['x86-64', 'arm64'];
export const nativeArchitectureLabel = architecture => architecture === 'arm64' ? 'ARM64' : 'x86-64';
export const nativeAligned = (layout, address) => layout.architecture !== 'arm64' || address % 4n === 0n;

export const hexAddress = value => '0x' + value.toString(16).toUpperCase().padStart(16, '0');

// The instruction decoder has a small, import-free WASM ABI. The Blood engine
// remains the source of file structure and virtual address mappings.
export class NativeDecoder {
    constructor(instance) {
        this.exports = instance.exports;
    }

    static async load(url = new URL('./native-code.wasm', import.meta.url)) {
        const response = await fetch(url);
        if (!response.ok) throw new Error('Could not load the native instruction decoder.');
        return new NativeDecoder((await WebAssembly.instantiate(await response.arrayBuffer(), {})).instance);
    }

    scan(bytes, address, limit, { architecture = 'x86-64', startOffset = 0, discover = false } = {}) {
        const arm = architecture === 'arm64';
        if (!(bytes instanceof Uint8Array) || bytes.length > NATIVE_SCAN_CHUNK + (arm ? 24 : 14) ||
            !NATIVE_ARCHITECTURES.includes(architecture) || !Number.isInteger(startOffset) || startOffset < 0 || (arm ? startOffset > 12 || startOffset % 4 !== 0 : startOffset !== 0) ||
            !Number.isInteger(limit) || limit < 1 || limit > NATIVE_SCAN_CHUNK || limit > bytes.length - startOffset ||
            typeof address !== 'bigint' || address < 0n || address + BigInt(bytes.length - 1) > MAX_ADDRESS || (arm && address % 4n !== 0n)) {
            throw new Error('Invalid executable scan range.');
        }
        const input = this.exports.native_input() >>> 0;
        new Uint8Array(this.exports.memory.buffer, input, bytes.length).set(bytes);
        const scan = arm ? (discover ? this.exports.native_arm64_discover_scan : this.exports.native_arm64_scan)
            : (discover ? this.exports.native_discover_scan : this.exports.native_scan);
        const size = (arm ? scan(bytes.length, address, startOffset, limit) : scan(bytes.length, address, limit)) >>> 0;
        if (size < 16 || size > MAX_REPORT || (size - 16) % 16 !== 0) throw new Error('Invalid native reference report.');
        const output = this.exports.native_output() >>> 0;
        const data = new DataView(this.exports.memory.buffer, output, size);
        const consumed = data.getUint32(0, true);
        const decoded = data.getUint32(4, true);
        const invalid = data.getUint32(8, true);
        const count = data.getUint32(12, true);
        if (!consumed || consumed > bytes.length - startOffset || consumed > limit + (arm ? 3 : 14) || decoded + invalid > consumed || count !== (size - 16) / 16) {
            throw new Error('Invalid native reference coverage.');
        }
        const raw = new Uint8Array(this.exports.memory.buffer, output + 16, size - 16);
        if (!discover) return { consumed, decoded, invalid, count, records: raw.slice() };
        const candidates = [];
        let write = 0;
        const records = raw.slice();
        for (let at = 0; at < raw.length; at += 16) {
            if (raw[at + 5] === 9) candidates.push(data.getBigUint64(16 + at + 8, true));
            else { if (write !== at) records.copyWithin(write, at, at + 16); write += 16; }
        }
        return { consumed, decoded, invalid, count: write / 16, records: records.subarray(0, write), candidates };
    }

    debugCatalog(bytes) {
        if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > 64 * 1024 * 1024) throw new Error('Choose a supported file for DWARF inspection.');
        try {
            const input = this.exports.native_debug_input(bytes.length) >>> 0;
            if (!input) throw new Error('Insufficient memory for DWARF inspection.');
            new Uint8Array(this.exports.memory.buffer, input, bytes.length).set(bytes);
            const size = this.exports.native_debug_parse() >>> 0;
            if (!size || size > 16 * 1024 * 1024) throw new Error('The DWARF catalog exceeded its report limit.');
            const output = this.exports.native_debug_output() >>> 0;
            return JSON.parse(new TextDecoder().decode(new Uint8Array(this.exports.memory.buffer, output, size)));
        } finally { this.exports.native_debug_clear(); }
    }

    decode(bytes, address, { mode = 'linear', startOffset = 0, architecture = 'x86-64' } = {}) {
        const arm = architecture === 'arm64';
        const capacity = mode === 'reachable' ? MAX_REACHABLE_INPUT : MAX_INPUT;
        if (!NATIVE_ARCHITECTURES.includes(architecture) || !['linear', 'reachable'].includes(mode) || !Number.isInteger(startOffset) || startOffset < 0 ||
            (mode === 'linear' && startOffset !== 0) || !(bytes instanceof Uint8Array) || !bytes.length || bytes.length > capacity || startOffset >= bytes.length ||
            typeof address !== 'bigint' || address < 0n || address + BigInt(bytes.length - 1) > MAX_ADDRESS || (arm && (address % 4n !== 0n || startOffset % 4 !== 0))) {
            throw new Error('Invalid native instruction range.');
        }
        const input = this.exports.native_input() >>> 0;
        new Uint8Array(this.exports.memory.buffer, input, bytes.length).set(bytes);
        const size = (arm ? (mode === 'reachable' ? this.exports.native_arm64_reachable(bytes.length, address, startOffset) : this.exports.native_arm64_decode(bytes.length, address))
            : (mode === 'reachable' ? this.exports.native_reachable(bytes.length, address, startOffset) : this.exports.native_decode(bytes.length, address))) >>> 0;
        if (!size || size > MAX_REPORT) throw new Error('The native instruction report exceeded its limit.');
        const output = this.exports.native_output() >>> 0;
        return JSON.parse(new TextDecoder().decode(new Uint8Array(this.exports.memory.buffer, output, size)));
    }
}

function fileField(report, name) {
    return Number(report.fields.find(field => field.name === name)?.value);
}

export function nativeLayout(engine, buffer, rawArchitecture = 'x86-64') {
    const report = engine.inspect(buffer);
    if (report.format === 'Raw') {
        const ranges = buffer.length ? [{ name: 'Raw bytes', va: hexAddress(0n), offset: 0, length: buffer.length, virtual_length: hexAddress(BigInt(buffer.length)), executable: true }] : [];
        if (!NATIVE_ARCHITECTURES.includes(rawArchitecture)) throw new Error('Unsupported raw instruction architecture.');
        return { supported: !!ranges.length, architecture: rawArchitecture, format: 'Raw', base: '', raw: true, entry: '', ranges, warnings: [] };
    }
    const machine = fileField(report, 'Machine');
    const elf64 = report.format === 'ELF' && fileField(report, 'Class') === 2 && fileField(report, 'Byte order') === 1;
    const pe64 = report.format === 'PE' && fileField(report, 'Optional header magic') === 0x20b;
    const mach64 = report.format === 'Mach-O' && buffer.length >= 32 && new DataView(engine.view(buffer, 0, 4).slice().buffer).getUint32(0, true) === 0xfeedfacf;
    const architecture = (elf64 && machine === 62 || pe64 && machine === 0x8664 || mach64 && machine === 0x01000007) ? 'x86-64' :
        (elf64 && machine === 183 || pe64 && machine === 0xaa64 || mach64 && machine === 0x0100000c) ? 'arm64' : null;
    if (!architecture) return { supported: false, architecture: null, format: report.format, base: '', raw: false, entry: '', ranges: [], warnings: [
        'Native code inspection supports little-endian x86-64 and AArch64 ELF64, AMD64 and ARM64 PE32+, linked 64-bit Mach-O for x86-64 and ARM64, and raw bytes. Open a universal slice before decoding it.'
    ] };
    const map = engine.addressMap(buffer);
    const ranges = [];
    for (const range of map.regions) {
        const length = Number(BigInt(range.virtual_size) < BigInt(range.file_length) ? BigInt(range.virtual_size) : BigInt(range.file_length));
        if (BigInt(range.virtual_size) > 0n) ranges.push({ name: range.name, va: range.va, offset: range.file_offset, length,
            virtual_length: range.virtual_size, executable: range.permissions.includes('X') });
    }
    const supported = ranges.some(range => range.executable && range.length > 0);
    const warnings = [...map.warnings];
    if (!supported) warnings.push('No file-backed executable ranges are available.');
    const layout = { supported, architecture, format: report.format, base: map.image_base, raw: false, entry: map.entry_va, ranges, warnings, codeStarts: [] };
    if (elf64 || mach64) for (const section of report.regions) {
        if (!section.code_va || !section.selectable || !section.length) continue;
        const address = BigInt(section.code_va);
        const match = resolveAddress(layout, address);
        if (match?.range.executable && match.offset === section.offset && nativeAligned(layout, address)) layout.codeStarts.push(hexAddress(address));
    }
    if (mach64 && layout.codeStarts.length) {
        // Mach-O's executable __TEXT mapping often includes the file header,
        // string literals and unwind data. Restrict its executable spans to
        // verified instruction sections while retaining their data mappings.
        const sections = report.regions.filter(section => section.code_va && section.selectable && section.length)
            .map(section => ({ start: BigInt(section.code_va), end: BigInt(section.code_va) + BigInt(section.length), offset: section.offset, name: section.name }))
            .sort((a, b) => a.start < b.start ? -1 : a.start > b.start ? 1 : 0);
        layout.ranges = ranges.flatMap(range => {
            if (!range.executable) return [range];
            const start = BigInt(range.va), end = start + BigInt(range.virtual_length);
            const parts = [];
            let cursor = start;
            function append(stop, executable, name) {
                if (stop <= cursor) return;
                const delta = Number(cursor - start);
                const length = Number(stop - cursor);
                parts.push({ name, va: hexAddress(cursor), offset: range.offset + Math.min(delta, range.length), length: Math.max(0, Math.min(length, range.length - delta)), virtual_length: hexAddress(stop - cursor), executable });
                cursor = stop;
            }
            for (const section of sections) {
                if (section.start < cursor || section.end > end || section.offset !== range.offset + Number(section.start - start) || section.end > start + BigInt(range.length)) continue;
                append(section.start, false, range.name);
                append(section.end, true, section.name);
            }
            append(end, false, range.name);
            return parts;
        });
        layout.supported = layout.ranges.some(range => range.executable && range.length);
    }
    return layout;
}

// Only unambiguous file-backed virtual addresses are navigable. Raw alignment
// padding and zero-filled virtual memory were excluded by nativeLayout().
export function resolveAddress(layout, address) {
    const candidates = [];
    for (const range of layout.ranges) {
        const delta = address - BigInt(range.va);
        if (delta >= 0n && delta < BigInt(range.virtual_length)) {
            candidates.push({ range, delta });
        }
    }
    if (candidates.length !== 1) return null;
    const { range, delta } = candidates[0];
    if (delta >= BigInt(range.length)) return null;
    return { range, offset: range.offset + Number(delta), remaining: range.length - Number(delta) };
}

export function nativeAddressForOffset(layout, offset) {
    if (!Number.isSafeInteger(offset) || offset < 0) return null;
    const candidates = layout.ranges.filter(range => range.executable && offset >= range.offset && offset - range.offset < range.length);
    if (candidates.length !== 1) return null;
    const range = candidates[0];
    let address = BigInt(range.va) + BigInt(offset - range.offset);
    if (layout.architecture === 'arm64') address &= ~3n;
    const resolved = resolveAddress(layout, address);
    return resolved?.range === range ? hexAddress(address) : null;
}

export function nativeStartAddress(layout, preferred = '') {
    if (preferred && nativeAligned(layout, BigInt(preferred)) && resolveAddress(layout, BigInt(preferred))?.range.executable) return preferred;
    if (layout.entry && nativeAligned(layout, BigInt(layout.entry)) && resolveAddress(layout, BigInt(layout.entry))?.range.executable) return layout.entry;
    for (const range of layout.ranges) {
        if (!range.executable) continue;
        let address = BigInt(range.va);
        if (layout.architecture === 'arm64') address = (address + 3n) & ~3n;
        if (resolveAddress(layout, address)?.range === range) return hexAddress(address);
    }
    return '';
}

// A symbol is usable only when its advertised address resolves to the same
// bytes the Blood symbol parser found. In particular, PE IAT slots are data.
function mappedSymbol(layout, symbol) {
    if (!symbol.target_length) return null;
    let value;
    if (['ELF', 'Mach-O'].includes(layout.format) && /^0x[0-9a-f]+$/i.test(symbol.value)) {
        value = BigInt(symbol.value);
    } else if (layout.format === 'PE' && layout.base && /^(?:RVA|IAT) 0x[0-9a-f]+$/i.test(symbol.value)) {
        value = BigInt(layout.base) + BigInt(symbol.value.split(' ')[1]);
    } else return null;
    if (value > MAX_ADDRESS) return null;
    const match = resolveAddress(layout, value);
    return match?.offset === symbol.target_offset && (layout.format !== 'Mach-O' || symbol.target_length <= match.remaining) ? { address: hexAddress(value), executable: match.range.executable } : null;
}

export function nativeReferenceAddress(layout, symbol) {
    return mappedSymbol(layout, symbol)?.address ?? null;
}

export function nativeSymbolAddress(layout, symbol) {
    const mapped = mappedSymbol(layout, symbol);
    if (!mapped?.executable || !nativeAligned(layout, BigInt(mapped.address)) || symbol.detail.includes('Forwarder to')) return null;
    if (symbol.category === 1 && !(layout.format === 'Mach-O' && symbol.detail.startsWith('Code · Import stub'))) return null;
    if (layout.format === 'ELF' && !/^(?:FUNC|IFUNC|NOTYPE) ·/.test(symbol.detail)) return null;
    if (layout.format === 'Mach-O' && !symbol.detail.startsWith('Code ·')) return null;
    return mapped.address;
}

// A declared size is trusted for bounding reads only when the entire interval
// has one executable virtual mapping with the same backing as the parser.
function verifiedMappedRange(layout, address, length, offset, executable) {
    if (!Number.isSafeInteger(length) || length <= 0) return false;
    const value = BigInt(address);
    const resolved = resolveAddress(layout, value);
    if (!resolved || (executable && !resolved.range.executable) || resolved.offset !== offset || length > resolved.remaining) return false;
    const end = value + BigInt(length);
    for (const range of layout.ranges) {
        if (range === resolved.range) continue;
        const start = BigInt(range.va);
        if (start < end && start + BigInt(range.virtual_length) > value) return false;
    }
    return true;
}

export function nativeSymbolIndex(engine, buffer, layout) {
    const names = new Map();
    const slots = new Set();
    const functions = new Set();
    const functionNames = new Map();
    const extents = new Map();
    const declaredStarts = new Set();
    const conflicts = new Set();
    let symbolUnwindConflicts = 0;
    const warnings = [];
    if (!layout.supported || layout.raw) return { names, slots, functions, functionNames, extents, warnings, declaredStarts };
    function addExtent(address, length, offset, source) {
        if (!nativeAligned(layout, BigInt(address)) || (layout.architecture === 'arm64' && length % 4 !== 0) || !verifiedMappedRange(layout, address, length, offset, true) || conflicts.has(address)) return;
        const previous = extents.get(address);
        if (previous && previous.length !== length) {
            // FDEs may cover only one contiguous part of a symbol's function.
            if (previous.source === 'ELF symbol' && source.startsWith('ELF unwind')) { symbolUnwindConflicts++; return; }
            extents.delete(address);
            conflicts.add(address);
            return;
        }
        if (!previous) extents.set(address, { length, source });
    }
    function add(address, name) {
        if (!names.has(address)) names.set(address, []);
        const aliases = names.get(address);
        if (aliases.length < 4 && !aliases.includes(name)) aliases.push(name);
    }
    try {
        const page = engine.nativeSymbols(buffer);
        warnings.push(...page.warnings);
        if (page.next !== NOT_FOUND) warnings.push('Symbol annotations are limited to the first 2,048 named, file-backed symbol entries.');
        for (const symbol of page.entries) {
            const mapped = mappedSymbol(layout, symbol);
            if (!mapped) continue;
            const imported = symbol.category === 1 && (layout.format === 'PE' || (layout.format === 'Mach-O' && symbol.detail.startsWith('Pointer slot ·') && !mapped.executable));
            const stub = layout.format === 'Mach-O' && symbol.category === 1 && symbol.detail.startsWith('Code · Import stub');
            const name = (imported || stub) && symbol.module ? symbol.module + '!' + symbol.name : symbol.name;
            add(mapped.address, name);
            if (nativeSymbolAddress(layout, symbol)) {
                functions.add(mapped.address);
                if (!functionNames.has(mapped.address)) functionNames.set(mapped.address, []);
                const codeAliases = functionNames.get(mapped.address);
                if (codeAliases.length < 4 && !codeAliases.includes(name)) codeAliases.push(name);
                if (layout.format === 'ELF' && /^(?:FUNC|IFUNC) ·/.test(symbol.detail) && symbol.declared_size === symbol.target_length) {
                    addExtent(mapped.address, symbol.declared_size, symbol.target_offset, 'ELF symbol');
                }
            }
            if (imported) slots.add(mapped.address);
        }
    } catch (error) {
        warnings.push('Symbol annotations are unavailable: ' + error.message);
    }
    if (layout.format === 'Mach-O') {
        try {
            const report = engine.nativeMachStarts(buffer);
            warnings.push(...report.warnings);
            for (const address of report.addresses) {
                const value = BigInt(address);
                if (nativeAligned(layout, value) && resolveAddress(layout, value)?.range.executable) declaredStarts.add(hexAddress(value));
            }
        } catch (error) { warnings.push('Mach-O function starts are unavailable: ' + error.message); }
        try {
            const report = engine.nativeMachUnwind(buffer);
            warnings.push(...report.warnings);
            const starts = [...declaredStarts].map(BigInt).sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
            let cursor = 0;
            for (const entry of report.entries) {
                if (!verifiedMappedRange(layout, entry.record_va, entry.record_length, entry.record_offset, false)) {
                    const warning = 'A Mach-O compact-unwind record has no unambiguous virtual backing.';
                    if (!warnings.includes(warning)) warnings.push(warning);
                    continue;
                }
                const begin = BigInt(entry.begin_va), end = BigInt(entry.end_va);
                const boundaries = [begin];
                // Adjacent functions sharing an unwind encoding can be merged
                // in the compact-unwind table. Split at corroborating starts
                // so a merged interval does not own all subsequent functions.
                while (cursor < starts.length && starts[cursor] <= begin) cursor++;
                while (cursor < starts.length && starts[cursor] < end) boundaries.push(starts[cursor++]);
                boundaries.push(end);
                for (let i = entry.fragment ? 1 : 0; i + 1 < boundaries.length; i++) {
                    const address = boundaries[i];
                    addExtent(hexAddress(address), Number(boundaries[i + 1] - address), entry.target_offset + Number(address - begin),
                        boundaries.length > 2 ? 'Mach-O compact unwind / function starts' : 'Mach-O compact unwind range');
                }
            }
        } catch (error) { warnings.push('Mach-O compact unwind ranges are unavailable: ' + error.message); }
    }
    if (layout.format === 'ELF') {
        try {
            const page = engine.nativeSlots(buffer);
            warnings.push(...page.warnings);
            if (page.next !== NOT_FOUND) warnings.push('ELF linkage-slot annotations are limited to 2,048 entries.');
            for (const slot of page.entries) {
                const value = BigInt(slot.address);
                const match = resolveAddress(layout, value);
                if (match?.offset !== slot.target_offset || match.remaining < 8) continue;
                const address = hexAddress(value);
                slots.add(address);
                add(address, slot.symbol + ' [GOT]');
            }
        } catch (error) {
            warnings.push('ELF linkage-slot annotations are unavailable: ' + error.message);
        }
    }
    if (layout.format === 'ELF') {
        try {
            const report = engine.nativeUnwindFunctions(buffer);
            warnings.push(...report.warnings);
            const source = report.source === 'PT_GNU_EH_FRAME' ? 'ELF unwind FDE (.eh_frame_hdr)' : 'ELF unwind FDE (.eh_frame)';
            for (const entry of report.entries) {
                if (!verifiedMappedRange(layout, entry.record_va, entry.record_length, entry.record_offset, false)) {
                    const warning = 'An ELF unwind FDE record has no unambiguous virtual backing.';
                    if (!warnings.includes(warning)) warnings.push(warning);
                    continue;
                }
                addExtent(entry.begin_va, entry.target_length, entry.target_offset, source);
            }
        } catch (error) {
            warnings.push('ELF unwind function bounds are unavailable: ' + error.message);
        }
    }
    if (layout.format === 'PE' && layout.base) {
        try {
            const report = engine.nativeRuntimeFunctions(buffer);
            warnings.push(...report.warnings);
            for (const entry of report.entries) {
                const value = BigInt(layout.base) + BigInt(entry.begin_rva);
                const record = BigInt(layout.base) + BigInt(entry.record_rva);
                if (value > MAX_ADDRESS || record > MAX_ADDRESS || !verifiedMappedRange(layout, hexAddress(record), entry.record_length, entry.record_offset, false)) {
                    const warning = 'A PE runtime function record has no unambiguous virtual backing.';
                    if (!warnings.includes(warning)) warnings.push(warning);
                    continue;
                }
                if (entry.unwind_length && layout.architecture === 'arm64') {
                    const unwind = BigInt(layout.base) + BigInt(entry.unwind_rva);
                    if (unwind > MAX_ADDRESS || !verifiedMappedRange(layout, hexAddress(unwind), entry.unwind_length, entry.unwind_offset, false)) {
                        const warning = 'A PE ARM64 .xdata record has no unambiguous virtual backing.';
                        if (!warnings.includes(warning)) warnings.push(warning);
                        continue;
                    }
                }
                addExtent(hexAddress(value), entry.target_length, entry.target_offset, entry.source);
            }
        } catch (error) {
            warnings.push('PE runtime function bounds are unavailable: ' + error.message);
        }
    }
    if (symbolUnwindConflicts) warnings.push(symbolUnwindConflicts + ' ELF unwind FDE range(s) disagree with verified ELF symbol sizes; symbol bounds are retained.');
    if (conflicts.size) warnings.push(conflicts.size + ' conflicting declared function extent(s) were omitted.');
    return { names, slots, functions, functionNames, extents, warnings, declaredStarts };
}

// Restrict both sides of the available run to a single unambiguous virtual
// mapping. A reachable window can extend backwards from the requested address.
function analysisRange(layout, address, resolved, mode, extent = null) {
    const rangeStart = BigInt(resolved.range.va);
    let lower = mode === 'reachable' && !extent ? (address > 32768n ? address - 32768n : 0n) : address;
    if (lower < rangeStart) lower = rangeStart;
    let upper = lower + BigInt(mode === 'reachable' ? MAX_REACHABLE_INPUT : MAX_INPUT);
    const rangeEnd = rangeStart + BigInt(resolved.range.length);
    if (upper > rangeEnd) upper = rangeEnd;
    if (extent && upper > address + BigInt(extent.length)) upper = address + BigInt(extent.length);
    for (const range of layout.ranges) {
        if (range === resolved.range) continue;
        const start = BigInt(range.va);
        const end = start + BigInt(range.virtual_length);
        if (start > address && start < upper) upper = start;
        if (end <= address && end > lower) lower = end;
    }
    if (layout.architecture === 'arm64' && mode === 'reachable') lower = (lower + 3n) & ~3n;
    return { address: lower, offset: resolved.range.offset + Number(lower - rangeStart), length: Number(upper - lower) };
}

function printable(text) {
    return [...text].length >= 4 && !/[\p{C}]/u.test(text.replace(/[\t\r\n]/g, ''));
}

function staticString(engine, buffer, layout, address, match) {
    const range = analysisRange(layout, address, match, 'linear');
    const bytes = engine.view(buffer, range.offset, Math.min(range.length, MAX_STRING_PREVIEW));
    const end = bytes.indexOf(0);
    if (end >= 4) {
        try {
            const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, end));
            if (printable(text)) return { encoding: 'UTF-8', text, length: end + 1 };
        } catch { /* Invalid UTF-8 is not a string preview. */ }
    }
    for (let i = 0; i + 1 < bytes.length; i += 2) {
        if (bytes[i] || bytes[i + 1]) continue;
        if (i < 8) break;
        try {
            const text = new TextDecoder('utf-16le', { fatal: true }).decode(bytes.subarray(0, i));
            if (printable(text)) return { encoding: 'UTF-16LE', text, length: i + 2 };
        } catch { /* Invalid UTF-16 is not a string preview. */ }
        break;
    }
    return null;
}

export function nativeDisassemble(engine, decoder, buffer, { address, mode = 'linear', layout = nativeLayout(engine, buffer), symbols = null }) {
    if (typeof address !== 'bigint' || address < 0n || address > MAX_ADDRESS || !['linear', 'reachable', 'function', 'auto'].includes(mode)) throw new Error('Invalid native start address or analysis mode.');
    if (!nativeAligned(layout, address)) throw new Error('ARM64 instruction addresses must be aligned to four bytes.');
    const resolved = resolveAddress(layout, address);
    if (!layout.supported || !resolved?.range.executable) throw new Error('Choose an unambiguous, file-backed executable address.');
    symbols ??= nativeSymbolIndex(engine, buffer, layout);
    const extent = symbols.extents.get(hexAddress(address)) ?? null;
    if (mode === 'auto') mode = extent ? 'function' : 'reachable';
    if (mode === 'function' && !extent) throw new Error('No verified declared body exists at this address. Choose Reachable paths.');
    const decoderMode = mode === 'function' ? 'reachable' : mode;
    const range = analysisRange(layout, address, resolved, decoderMode, mode === 'function' ? extent : null);
    const bytes = engine.view(buffer, range.offset, range.length);
    const page = decoder.decode(bytes, range.address, { mode: decoderMode, startOffset: Number(address - range.address), architecture: layout.architecture });
    const names = target => symbols.names.get(target) ?? [];
    const navigate = (target, memory = false) => {
        const match = target === null ? null : resolveAddress(layout, BigInt(target));
        const result = { target_offset: match?.offset ?? null, target_executable: !!match?.range.executable && nativeAligned(layout, BigInt(target ?? 0)) };
        const aliases = names(target);
        if (aliases.length) result.symbols = aliases;
        if (memory && match && !symbols.slots.has(target)) {
            const preview = staticString(engine, buffer, layout, BigInt(target), match);
            if (preview) result.preview = preview;
        }
        return result;
    };
    for (const instruction of page.instructions) {
        instruction.file_offset = range.offset + instruction.offset;
        instruction.bytes = Array.from(bytes.subarray(instruction.offset, instruction.offset + instruction.length),
            byte => byte.toString(16).toUpperCase().padStart(2, '0')).join(' ');
        const aliases = names(instruction.address);
        if (aliases.length) instruction.symbols = aliases;
        for (const reference of instruction.references) Object.assign(reference, navigate(reference.address, reference.kind === 'memory' || reference.kind === 'address'));
    }
    for (const block of page.blocks) for (const edge of block.edges) Object.assign(edge, navigate(edge.target));
    const next = address + BigInt(page.consumed);
    page.next = mode === 'linear' && page.reason === 'limit' && next <= MAX_ADDRESS && resolveAddress(layout, next)?.range.executable ? hexAddress(next) : null;
    page.start = hexAddress(address);
    page.range = resolved.range.name;
    page.mode = mode;
    page.architecture = layout.architecture;
    page.extent = extent;
    page.window_start = hexAddress(range.address);
    page.window_size = range.length;
    page.warnings.push(...symbols.warnings);
    return page;
}
