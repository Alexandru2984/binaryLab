import { resolveAddress } from './native-engine.js';

const PAGE = 64;

export class DebugCatalog {
    constructor(report, map, nativeLayout) {
        this.report = report;
        this.nativeLayout = nativeLayout;
        this.layout = { ranges: map.regions.map(range => ({ va: range.va, virtual_length: range.virtual_size,
            offset: range.file_offset, length: Number(BigInt(range.virtual_size) < BigInt(range.file_length) ? BigInt(range.virtual_size) : BigInt(range.file_length)),
            executable: range.permissions.includes('X') })) };
        this.types = new Map(report.types.map(type => [type.id, type]));
    }

    location(begin, end = '') {
        if (!this.report.linked || !begin) return null;
        const address = BigInt(begin);
        const match = resolveAddress(this.layout, address);
        if (!match?.range.executable) return null;
        const length = end && BigInt(end) > address ? BigInt(end) - address : 1n;
        const bounded = length <= BigInt(match.remaining) ? Number(length) : 1;
        // A second mapping can begin inside the requested interval.
        const unique = !this.layout.ranges.some(range => range !== match.range && BigInt(range.va) < address + BigInt(bounded) && BigInt(range.va) + BigInt(range.virtual_length) > address);
        return { offset: match.offset, length: unique ? bounded : 1, native: !!this.nativeLayout?.supported && !!resolveAddress(this.nativeLayout, address)?.range.executable && (this.nativeLayout.architecture !== 'arm64' || address % 4n === 0n) };
    }

    typeName(ref) {
        const type = this.types.get(ref);
        return type ? (type.name || type.kind) + ' · ' + ref : ref;
    }

    query({ kind = 'functions', query = '', from = 0 } = {}) {
        if (!['functions', 'lines', 'types'].includes(kind) || typeof query !== 'string' || query.length > 512 || !Number.isInteger(from) || from < 0 || from > 131072) throw new Error('Invalid DWARF catalog query.');
        const term = query.trim().toLowerCase();
        const address = /^0x[0-9a-f]{1,16}$/i.test(term) ? BigInt(term) : null;
        const contains = (begin, end) => !!begin && (address === BigInt(begin) || (end && address >= BigInt(begin) && address < BigInt(end)));
        const entries = [];
        let total = 0;
        for (const item of this.report[kind]) {
            let matches = !term;
            if (term) {
                if (kind === 'functions') matches = [item.name, item.linkage, item.file, item.unit, item.id].some(value => value.toLowerCase().includes(term)) || (address !== null && item.ranges.some(range => contains(range.begin, range.end)));
                else if (kind === 'lines') matches = item.file.toLowerCase().includes(term) || String(item.line ?? '').includes(term) || (address !== null && contains(item.address, item.end));
                else matches = [item.name, item.id, item.kind].some(value => value.toLowerCase().includes(term));
            }
            if (!matches) continue;
            if (total >= from && entries.length < PAGE) {
                if (kind === 'functions') entries.push({ ...item, typeName: this.typeName(item.type_ref), ranges: item.ranges.map(range => ({ ...range, location: this.location(range.begin, range.end) })) });
                else if (kind === 'lines') entries.push({ ...item, location: this.location(item.address, item.end) });
                else entries.push({ ...item, typeName: this.typeName(item.type_ref), members: item.members.map(member => ({ ...member, typeName: this.typeName(member.type_ref) })) });
            }
            total++;
        }
        return { kind, entries, total, next: from + entries.length < total ? from + entries.length : null, supported: this.report.supported,
            limited: this.report.limited, warnings: this.report.warnings, compressedSections: this.report.compressed_sections, debugBytes: this.report.debug_bytes, counts: { units: this.report.units, functions: this.report.functions.length, lines: this.report.lines.length, types: this.report.types.length } };
    }
}
