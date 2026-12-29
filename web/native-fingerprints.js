import { resolveAddress } from './native-engine.js';
import { addressByteMask } from './native-address-fields.js';

const MAX_BODY_BYTES = 65536;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_FUNCTIONS = 16384;
const STEP_FUNCTIONS = 16;
const STEP_BYTES = 256 * 1024;
const PAGE_SIZE = 32;
const MAX_FEATURE_WORDS = 2097152;
const KINDS = ['shared', 'ambiguous', 'only-a', 'only-b'];
const encoder = new TextEncoder();

async function sha256(bytes) {
    if (!globalThis.crypto?.subtle) throw new Error('Function fingerprints require Web Crypto (HTTPS or localhost).');
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}

// Keep the entire declared body, including unreachable bytes and padding.
// Mask only recognized static address fields on decoded reachable instructions.
// Relative targets inside the body remain part of the signature.
// Only the heuristic similarity layer uses these compact 32-bit hashes.
// Exact and address-normalized matching retain their SHA-256 digests.
function instructionToken(instruction, bytes) {
    let hash = 2166136261;
    const mix = value => { hash = Math.imul(hash ^ value, 16777619) >>> 0; };
    for (const char of instruction.flow) mix(char.charCodeAt(0));
    for (const reference of instruction.references) {
        mix(257);
        for (const char of reference.kind) mix(char.charCodeAt(0));
    }
    mix(258);
    for (let i = 0; i < instruction.length; i++) {
        const mask = addressByteMask(instruction, i);
        mix(mask === 255 ? 256 : bytes[instruction.offset + i] & ~mask);
        if (mask && mask !== 255) mix(256 + mask);
    }
    return hash;
}

function instructionFeatures(instructions, bytes) {
    const tokens = instructions.map(instruction => instructionToken(instruction, bytes));
    const words = new Uint32Array(Math.max(0, tokens.length - 1) || tokens.length);
    if (tokens.length === 1) words[0] = tokens[0];
    else for (let i = 0; i + 1 < tokens.length; i++) words[i] = Math.imul(tokens[i] ^ 0x9e3779b9, 16777619) ^ tokens[i + 1];
    words.sort();
    return { count: tokens.length, words };
}

async function normalizedBody(decoder, bytes, address, architecture = 'x86-64') {
    let page;
    try { page = decoder.decode(bytes, address, { mode: 'reachable', architecture }); }
    catch (error) {
        if (error.message === 'The native instruction report exceeded its limit.') return null;
        throw error;
    }
    if (page.reason !== 'complete' || page.instructions.some(ins => ins.flow === 'invalid') ||
        page.warnings.some(warning => warning.includes('overlaps'))) return null;
    const normalized = Uint8Array.from(bytes);
    const references = [];
    const end = address + BigInt(bytes.length);
    for (const instruction of page.instructions) {
        if (!instruction.address_fields.length) continue;
        for (let i = 0; i < instruction.length; i++) normalized[instruction.offset + i] &= ~addressByteMask(instruction, i);
        references.push([instruction.offset, instruction.address_fields, instruction.references.map(reference => {
            const target = BigInt(reference.address);
            return [reference.kind, target >= address && target < end ? Number(target - address) : 'external'];
        })]);
    }
    const metadata = encoder.encode(JSON.stringify(references));
    const payload = new Uint8Array(4 + normalized.length + metadata.length);
    new DataView(payload.buffer).setUint32(0, normalized.length, true);
    payload.set(normalized, 4);
    payload.set(metadata, 4 + normalized.length);
    return { digest: await sha256(payload), features: instructionFeatures(page.instructions, bytes) };
}

export async function normalizedBodyFingerprint(decoder, bytes, address, architecture = 'x86-64') {
    return (await normalizedBody(decoder, bytes, address, architecture))?.digest ?? null;
}

export class NativeFingerprintCatalog {
    constructor(layout, symbols) {
        this.layout = layout;
        this.symbols = symbols;
        this.candidates = [...symbols.extents].sort(([a], [b]) => a.localeCompare(b)).slice(0, MAX_FUNCTIONS);
        this.records = [];
        this.features = new Map();
        this.featureWords = 0;
        this.skippedFeatures = 0;
        this.cursor = 0;
        this.bytes = 0;
        this.normalized = 0;
        this.skippedSize = 0;
        this.skippedBudget = 0;
        this.skippedMapping = 0;
        this.omitted = symbols.extents.size - this.candidates.length;
    }

    state() {
        return { architecture: this.layout.architecture, total: this.candidates.length, processed: this.cursor, bytes: this.bytes, exact: this.records.length,
            normalized: this.normalized, similarityAvailable: this.features.size, skippedFeatures: this.skippedFeatures, skippedSize: this.skippedSize, skippedBudget: this.skippedBudget,
            skippedMapping: this.skippedMapping, omitted: this.omitted, done: this.cursor === this.candidates.length,
            warnings: this.symbols.warnings };
    }

    async step(engine, decoder, buffer) {
        const start = this.cursor;
        const startBytes = this.bytes;
        while (this.cursor < this.candidates.length && this.cursor - start < STEP_FUNCTIONS && this.bytes - startBytes < STEP_BYTES) {
            const [address, extent] = this.candidates[this.cursor];
            if (extent.length > MAX_BODY_BYTES) this.skippedSize++;
            else if (this.bytes + extent.length > MAX_TOTAL_BYTES) this.skippedBudget++;
            else {
                const target = resolveAddress(this.layout, BigInt(address));
                if (!target?.range.executable || extent.length > target.remaining) this.skippedMapping++;
                else {
                    const bytes = engine.read(buffer, target.offset, extent.length);
                    const exact = await sha256(bytes);
                    const analysis = await normalizedBody(decoder, bytes, BigInt(address), this.layout.architecture);
                    const normalized = analysis?.digest ?? null;
                    if (analysis) {
                        if (this.featureWords + analysis.features.words.length <= MAX_FEATURE_WORDS) {
                            this.features.set(address, analysis.features);
                            this.featureWords += analysis.features.words.length;
                        } else this.skippedFeatures++;
                    }
                    this.records.push({ address, offset: target.offset, length: extent.length, source: extent.source,
                        names: this.symbols.functionNames.get(address) ?? [], exact, normalized });
                    this.bytes += extent.length;
                    if (normalized !== null) this.normalized++;
                }
            }
            this.cursor++;
        }
        return this.state();
    }
}

export function fingerprintState(a, b) {
    const left = a.state(), right = b.state();
    return { a: left, b: right, done: left.done && right.done };
}

function entriesByHash(records, method) {
    const groups = new Map();
    for (const entry of records) {
        const hash = entry[method];
        if (hash === null) continue;
        if (!groups.has(hash)) groups.set(hash, []);
        groups.get(hash).push(entry);
    }
    return groups;
}

function makeGroups(a, b, method) {
    if (!['exact', 'normalized'].includes(method)) throw new Error('Invalid function fingerprint method.');
    const left = entriesByHash(a.records, method), right = entriesByHash(b.records, method);
    const hashes = [...new Set([...left.keys(), ...right.keys()])].sort();
    return hashes.map(hash => {
        const aEntries = left.get(hash) ?? [], bEntries = right.get(hash) ?? [];
        const kind = !aEntries.length ? 'only-b' : !bEntries.length ? 'only-a' : aEntries.length === 1 && bEntries.length === 1 ? 'shared' : 'ambiguous';
        return { hash, kind, a: aEntries, b: bEntries };
    });
}

export function fingerprintQuery(a, b, { method = 'exact', filter = 'shared', query = '', from = 0 } = {}) {
    if (!['all', ...KINDS].includes(filter) || typeof query !== 'string' || query.length > 512 ||
        !Number.isInteger(from) || from < 0 || from > 2 * MAX_FUNCTIONS) throw new Error('Invalid fingerprint query.');
    const groups = makeGroups(a, b, method);
    const counts = Object.fromEntries(KINDS.map(kind => [kind, 0]));
    const entries = [];
    const needle = query.trim().toLowerCase();
    let total = 0;
    for (const group of groups) {
        counts[group.kind]++;
        if (filter !== 'all' && group.kind !== filter) continue;
        if (needle && !group.hash.includes(needle) && ![...group.a, ...group.b].some(entry =>
            entry.address.toLowerCase().includes(needle) || entry.names.some(name => name.toLowerCase().includes(needle)))) continue;
        if (total >= from && entries.length < PAGE_SIZE) entries.push({ ...group, a: group.a.slice(0, 4), b: group.b.slice(0, 4), aCount: group.a.length, bCount: group.b.length });
        total++;
    }
    return { entries, counts, total, next: from + entries.length < total ? from + entries.length : null, coverage: fingerprintState(a, b) };
}

export function fingerprintExport(a, b, method) {
    return { version: 1, method, coverage: fingerprintState(a, b), groups: makeGroups(a, b, method),
        scope: 'Verified declared bodies within the fingerprint catalog coverage. Matching hashes do not establish behavioral equivalence.' };
}
