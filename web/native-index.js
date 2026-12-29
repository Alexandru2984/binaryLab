import { hexAddress, NATIVE_SCAN_CHUNK, resolveAddress, nativeAligned } from './native-engine.js';
import { NativeCallGraph } from './native-call-graph.js';

const MAX_SCAN_BYTES = 64 * 1024 * 1024;
const MAX_REFERENCES = 1048576;
const MAX_DISTINCT_TARGETS = 65536;
const MAX_FUNCTIONS = 16384;
const STEP_BYTES = 512 * 1024;
const STEP_CHUNKS = 128;
const RECORD_SIZE = 16;
const PAGE_SIZE = 64;
const MAX_ADDRESS = 0xffffffffffffffffn;
const KINDS = ['', 'call', 'branch', 'memory', 'indirect_call', 'indirect_jump', 'unresolved_call', 'address', 'page'];

// Each span belongs to exactly one virtual mapping, including against other
// mappings whose overlapping portion has no file backing.
export function nativeScanSpans(layout, starts = []) {
    const spans = [];
    let excludedBytes = 0;
    const ranges = layout.ranges.map(range => ({ range, start: BigInt(range.va), end: BigInt(range.va) + BigInt(range.virtual_length) }));
    const byAddress = (a, b) => a.start < b.start ? -1 : a.start > b.start ? 1 : 0;
    for (const item of ranges) {
        if (!item.range.executable || !item.range.length) continue;
        const end = item.start + BigInt(item.range.length);
        const overlaps = ranges.filter(other => other !== item && other.start < end && other.end > item.start).sort(byAddress);
        let cursor = item.start;
        let included = 0;
        const add = (start, stop) => {
            if (stop <= start) return;
            const length = Number(stop - start);
            spans.push({ start, end: stop, offset: item.range.offset + Number(start - item.start), length });
            included += length;
        };
        for (const overlap of overlaps) {
            if (overlap.start > cursor) add(cursor, overlap.start < end ? overlap.start : end);
            if (overlap.end > cursor) cursor = overlap.end;
            if (cursor >= end) break;
        }
        add(cursor, end);
        excludedBytes += item.range.length - included;
    }
    spans.sort(byAddress);
    let alignmentExcludedBytes = 0;
    if (layout.architecture === 'arm64') {
        for (const span of spans) {
            const start = (span.start + 3n) & ~3n;
            const end = span.end & ~3n;
            const length = end > start ? Number(end - start) : 0;
            alignmentExcludedBytes += span.length - length;
            span.offset += Number(start - span.start);
            span.start = start; span.end = end; span.length = length;
        }
    }
    // Restart at declared code boundaries even if a sweep through preceding
    // padding or embedded data interpreted an instruction at the wrong offset.
    const anchors = [...new Set([...starts, ...(layout.codeStarts ?? []), ...(layout.entry ? [layout.entry] : [])].map(BigInt))].filter(address => nativeAligned(layout, address))
        .sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
    const split = [];
    let next = 0;
    for (const span of spans) {
        if (!span.length) continue;
        let cursor = span.start;
        while (next < anchors.length && anchors[next] <= cursor) next++;
        const add = end => {
            split.push({ start: cursor, end, offset: span.offset + Number(cursor - span.start), length: Number(end - cursor) });
            cursor = end;
        };
        while (next < anchors.length && anchors[next] < span.end) add(anchors[next++]);
        add(span.end);
    }
    return { spans: split, excludedBytes, alignmentExcludedBytes, totalBytes: spans.reduce((sum, span) => sum + span.length, 0) };
}

function findSpan(spans, address) {
    let low = 0;
    let high = spans.length;
    while (low < high) {
        const mid = Math.floor((low + high) / 2);
        const span = spans[mid];
        if (address < span.start) high = mid;
        else if (address >= span.end) low = mid + 1;
        else return span;
    }
    return null;
}

function matchTargets(query, names) {
    const input = query.trim();
    if (!input) return null;
    if (/^(?:0x[0-9a-f]{1,16}|[0-9]{1,20})$/i.test(input)) {
        const address = BigInt(input);
        if (address > MAX_ADDRESS) throw new Error('The address exceeds 64 bits.');
        return new Set([address]);
    }
    if (/^0x/i.test(input) || /^\d+$/.test(input)) throw new Error('Enter a valid 64-bit address or symbol name.');
    const needle = input.toLowerCase();
    const targets = new Set();
    for (const [address, aliases] of names) if (aliases.some(name => name.toLowerCase().includes(needle))) targets.add(BigInt(address));
    return targets;
}

// Worker-only state. Each chunk retains compact 16-byte reference records, not
// formatted assembly or per-instruction JS objects. Edits discard the index.
export class NativeCodeIndex {
    constructor(layout, symbols) {
        this.layout = layout;
        this.symbols = symbols;
        const { spans, excludedBytes, alignmentExcludedBytes, totalBytes } = nativeScanSpans(layout, [...symbols.functions, ...symbols.extents.keys(), ...(symbols.declaredStarts ?? [])]);
        this.spans = spans;
        this.excludedBytes = excludedBytes;
        this.alignmentExcludedBytes = alignmentExcludedBytes;
        this.totalBytes = totalBytes;
        this.spanIndex = 0;
        this.cursor = 0;
        this.scannedBytes = 0;
        this.decoded = 0;
        this.invalid = 0;
        this.referenceCount = 0;
        this.chunks = [];
        this.kindCounts = new Uint32Array(KINDS.length);
        this.targetIndex = null;
        this.targetFilter = null;
        this.functions = new Map();
        this.functionLimit = false;
        this.limit = null;
        this.callGraph = null;
        if (layout.entry) this.addFunction(BigInt(layout.entry), 'entry');
        for (const address of symbols.functions) this.addFunction(BigInt(address), 'symbol');
        for (const address of symbols.extents.keys()) this.addFunction(BigInt(address), 'declared');
        for (const address of symbols.declaredStarts ?? []) this.addFunction(BigInt(address), 'start');
    }

    addFunction(address, origin) {
        if (!nativeAligned(this.layout, address)) return;
        let candidate = this.functions.get(address);
        if (!candidate) {
            const span = findSpan(this.spans, address);
            if (!span) return;
            if (this.functions.size >= MAX_FUNCTIONS) { this.functionLimit = true; return; }
            candidate = { offset: span.offset + Number(address - span.start), entry: false, symbol: false, calls: 0, extent: this.symbols.extents.get(hexAddress(address)) ?? null };
            this.functions.set(address, candidate);
        }
        if (origin === 'call') candidate.calls++;
        else if (origin === 'entry' || origin === 'symbol' || origin === 'start' || origin === 'prologue') candidate[origin] = true;
    }

    state() {
        const complete = this.spanIndex === this.spans.length;
        return { architecture: this.layout.architecture, totalBytes: this.totalBytes, excludedBytes: this.excludedBytes, alignmentExcludedBytes: this.alignmentExcludedBytes, scannedBytes: this.scannedBytes,
            decoded: this.decoded, invalid: this.invalid, references: this.referenceCount, functions: this.functions.size,
            complete, done: complete || this.limit !== null, limit: this.limit, functionLimit: this.functionLimit,
            warnings: this.symbols.warnings };
    }

    step(engine, decoder, buffer) {
        const start = this.scannedBytes;
        let chunks = 0;
        while (this.spanIndex < this.spans.length && !this.limit && this.scannedBytes - start < STEP_BYTES && chunks < STEP_CHUNKS) {
            chunks++;
            if (this.scannedBytes >= MAX_SCAN_BYTES) { this.limit = 'bytes'; break; }
            const span = this.spans[this.spanIndex];
            const available = Math.min(span.length - this.cursor, MAX_SCAN_BYTES - this.scannedBytes);
            const limit = Math.min(NATIVE_SCAN_CHUNK, available);
            const arm = this.layout.architecture === 'arm64';
            const startOffset = arm ? Math.min(12, this.cursor) : 0;
            const length = Math.min(available, limit + (arm ? 12 : 14));
            const address = span.start + BigInt(this.cursor);
            const offset = span.offset + this.cursor;
            const result = decoder.scan(engine.view(buffer, offset - startOffset, length + startOffset), address - BigInt(startOffset), limit, { architecture: this.layout.architecture, startOffset, discover: true });
            if (this.referenceCount + result.count > MAX_REFERENCES) { this.limit = 'references'; break; }
            for (const candidate of result.candidates) {
                if (!arm && candidate >= 4n && this.functions.get(candidate - 4n)?.prologue && candidate === address && offset >= 4) {
                    const prefix = engine.view(buffer, offset - 4, 4);
                    if (prefix[0] === 0xf3 && prefix[1] === 0x0f && prefix[2] === 0x1e && prefix[3] === 0xfa) continue;
                }
                this.addFunction(candidate, 'prologue');
            }
            if (result.count) {
                const records = new DataView(result.records.buffer, result.records.byteOffset, result.records.byteLength);
                const counts = new Uint32Array(KINDS.length);
                for (let at = 0; at < records.byteLength; at += RECORD_SIZE) {
                    const kind = records.getUint8(at + 5);
                    counts[kind]++;
                    if (kind === 1) this.addFunction(records.getBigUint64(at + 8, true), 'call');
                }
                for (let kind = 1; kind < counts.length; kind++) this.kindCounts[kind] += counts[kind];
                this.chunks.push({ address, offset, records, first: this.referenceCount, counts });
                this.targetIndex = this.targetFilter = null;
            }
            this.referenceCount += result.count;
            this.scannedBytes += result.consumed;
            this.decoded += result.decoded;
            this.invalid += result.invalid;
            this.cursor += result.consumed;
            if (this.cursor === span.length) {
                this.cursor = 0;
                this.spanIndex++;
            }
        }
        return this.state();
    }

    query({ view = 'references', query = '', kind = 'all', from = 0 } = {}) {
        if (!['references', 'functions'].includes(view) || typeof query !== 'string' || query.length > 512 ||
            !['all', ...KINDS.slice(1)].includes(kind) || !Number.isInteger(from) || from < 0 || from > MAX_REFERENCES) {
            throw new Error('Invalid executable index query.');
        }
        const targets = matchTargets(query, this.symbols.names);
        return { ...(view === 'functions' ? this.functionPage(targets, from) : this.referencePage(targets, kind, from)), scannedBytes: this.scannedBytes };
    }

    executableTarget(address) { return nativeAligned(this.layout, address) && !!findSpan(this.spans, address); }

    graphQuery({ query = '', direction = 'both', depth = 1 } = {}) {
        if (typeof query !== 'string' || query.length > 512 || !['incoming', 'outgoing', 'both'].includes(direction) ||
            !Number.isInteger(depth) || depth < 1 || depth > 3) throw new Error('Invalid call graph query.');
        const entry = this.layout.entry ? BigInt(this.layout.entry) : null;
        const defaultRoot = entry !== null && this.executableTarget(entry) ? entry : this.functions.keys().next().value ?? this.spans[0]?.start;
        const targets = matchTargets(query, this.symbols.names) ?? new Set(defaultRoot === undefined ? [] : [defaultRoot]);
        const candidates = [...targets].filter(address => nativeAligned(this.layout, address) && resolveAddress(this.layout, address)?.range.executable).sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
        if (candidates.length !== 1) return { roots: candidates.slice(0, PAGE_SIZE).map(address => ({ address: hexAddress(address), names: this.symbols.names.get(hexAddress(address)) ?? [] })),
            rootCount: candidates.length, coverage: this.state(), graph: null };
        if (!this.callGraph || this.callGraph.referenceCount !== this.referenceCount) this.callGraph = new NativeCallGraph(this);
        return { graph: this.callGraph.neighborhood(candidates[0], { direction, depth }), roots: [], rootCount: 1 };
    }

    validateCandidate(engine, decoder, buffer, address) {
        const candidate = this.functions.get(address);
        if (!candidate) throw new Error('Choose an indexed function candidate.');
        if (candidate.extent) return candidate.extent;
        if (!this.state().done) throw new Error('Complete the executable index before validating candidates.');
        const span = findSpan(this.spans, address);
        let end = span.end < address + 65536n ? span.end : address + 65536n;
        for (const other of this.functions.keys()) if (other > address && other < end) end = other;
        const length = Number(end - address);
        if (!length) throw new Error('No backed instruction bytes are available for this candidate.');
        const page = decoder.decode(engine.view(buffer, candidate.offset, length), address, { mode: 'reachable', architecture: this.layout.architecture });
        let cursor = 0;
        let contiguous = true;
        for (const ins of page.instructions) {
            if (ins.offset !== cursor) contiguous = false;
            cursor = ins.offset + ins.length;
        }
        const returned = page.instructions.some(ins => ins.flow === 'return');
        const terminal = page.instructions.some(ins => ['invalid', 'indirect_jump', 'halt', 'exception', 'interrupt'].includes(ins.flow));
        const closed = page.reason === 'complete' && !page.warnings.length && !terminal && returned && contiguous;
        candidate.inference = { status: closed ? 'return-bounded' : 'incomplete', length: cursor, instructions: page.instructions.length,
            warnings: page.warnings, contiguous, returned };
        return candidate.inference;
    }

    functionPage(targets, from) {
        const entries = [];
        let total = 0;
        const addresses = [...this.functions.keys()].sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
        for (const address of addresses) {
            if (targets && !targets.has(address)) continue;
            if (total >= from && entries.length < PAGE_SIZE) {
                const hex = hexAddress(address);
                entries.push({ address: hex, names: this.symbols.names.get(hex) ?? [], ...this.functions.get(address) });
            }
            total++;
        }
        return { entries, total, next: from + entries.length < total ? from + entries.length : null };
    }

    recordEntry(chunk, at) {
        const records = chunk.records;
        const recordKind = records.getUint8(at + 5);
        const relative = records.getUint32(at, true);
        const source = hexAddress(chunk.address + BigInt(relative));
        const value = recordKind === 6 ? null : records.getBigUint64(at + 8, true);
        const target = value === null ? null : hexAddress(value);
        const resolved = value === null ? null : resolveAddress(this.layout, value);
        return { source, offset: chunk.offset + relative, length: records.getUint8(at + 4), kind: KINDS[recordKind], target,
            names: this.symbols.names.get(target) ?? [], target_offset: resolved?.offset ?? null,
            target_executable: !!resolved?.range.executable && nativeAligned(this.layout, value ?? 0n),
            ...(records.getUint8(at + 6) & 1 ? { inferred: true } : {}) };
    }

    entryAt(ordinal) {
        let low = 0, high = this.chunks.length;
        while (low < high) {
            const mid = Math.floor((low + high) / 2);
            if (this.chunks[mid].first <= ordinal) low = mid + 1;
            else high = mid;
        }
        const chunk = this.chunks[low - 1];
        return this.recordEntry(chunk, (ordinal - chunk.first) * RECORD_SIZE);
    }

    // Build compact postings only when an exact-target query needs them and
    // the scan is complete. High-cardinality inputs retain the bounded sweep.
    buildTargetIndex() {
        const targets = new Map();
        let count = 0;
        for (const { records } of this.chunks) for (let at = 0; at < records.byteLength; at += RECORD_SIZE) {
            if (records.getUint8(at + 5) === 6) continue;
            const address = records.getBigUint64(at + 8, true);
            let item = targets.get(address);
            if (!item) {
                if (targets.size >= MAX_DISTINCT_TARGETS) { this.targetIndex = false; return; }
                item = { start: 0, count: 0, cursor: 0 };
                targets.set(address, item);
            }
            item.count++;
            count++;
        }
        let start = 0;
        for (const item of targets.values()) { item.start = item.cursor = start; start += item.count; }
        const postings = new Uint32Array(count);
        for (const chunk of this.chunks) for (let at = 0; at < chunk.records.byteLength; at += RECORD_SIZE) {
            const kind = chunk.records.getUint8(at + 5);
            if (kind === 6) continue;
            const item = targets.get(chunk.records.getBigUint64(at + 8, true));
            postings[item.cursor++] = (chunk.first + at / RECORD_SIZE) * 16 + kind;
        }
        this.targetIndex = { targets, postings };
    }

    exactTargetPage(target, kind, from) {
        if (this.targetIndex === null) this.buildTargetIndex();
        if (!this.targetIndex) return null;
        const item = this.targetIndex.targets.get(target);
        if (!item) return { entries: [], total: 0, next: null };
        if (this.targetFilter?.target !== target || this.targetFilter.kind !== kind) {
            const postings = this.targetIndex.postings.subarray(item.start, item.start + item.count);
            this.targetFilter = { target, kind, postings: kind < 1 ? postings : postings.filter(value => (value & 15) === kind) };
        }
        const postings = this.targetFilter.postings;
        const entries = Array.from(postings.subarray(from, from + PAGE_SIZE), value => this.entryAt(value >>> 4));
        return { entries, total: postings.length, next: from + entries.length < postings.length ? from + entries.length : null };
    }

    referencePage(targets, kind, from) {
        const entries = [];
        let total = 0;
        const kindNumber = KINDS.indexOf(kind);
        if (targets?.size === 1 && this.state().done) {
            const indexed = this.exactTargetPage(targets.values().next().value, kindNumber, from);
            if (indexed) return indexed;
        }
        if (!targets) {
            const matching = kindNumber < 1 ? this.referenceCount : this.kindCounts[kindNumber];
            for (const chunk of this.chunks) {
                const count = kindNumber < 1 ? chunk.records.byteLength / RECORD_SIZE : chunk.counts[kindNumber];
                if (total + count <= from) { total += count; continue; }
                for (let at = 0; at < chunk.records.byteLength && entries.length < PAGE_SIZE; at += RECORD_SIZE) {
                    if (kindNumber >= 1 && chunk.records.getUint8(at + 5) !== kindNumber) continue;
                    if (total++ >= from) entries.push(this.recordEntry(chunk, at));
                }
                if (entries.length === PAGE_SIZE) break;
            }
            return { entries, total: matching, next: from + entries.length < matching ? from + entries.length : null };
        }
        for (const chunk of this.chunks) {
            const records = chunk.records;
            for (let at = 0; at < records.byteLength; at += RECORD_SIZE) {
                const recordKind = records.getUint8(at + 5);
                if (kindNumber >= 1 && recordKind !== kindNumber) continue;
                if (recordKind === 6 || !targets.has(records.getBigUint64(at + 8, true))) continue;
                if (total >= from && entries.length < PAGE_SIZE) entries.push(this.recordEntry(chunk, at));
                total++;
            }
        }
        return { entries, total, next: from + entries.length < total ? from + entries.length : null };
    }

}
