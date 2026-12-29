import { MAX_FILE_BYTES, MAX_EDIT_BYTES, MAX_BATCH_MATCHES } from './engine.js';

const MAGIC = new TextEncoder().encode('BLWORK01');
const HEADER_BYTES = 12;
const MAX_HEADER = 16 * 1024 * 1024;
export const HISTORY_LIMIT = 8 * 1024 * 1024;
export const HISTORY_COUNT = 128;
export const MAX_WORKSPACE_BYTES = HEADER_BYTES + MAX_HEADER + 2 * MAX_FILE_BYTES + HISTORY_LIMIT;

function invalid(message = 'Invalid workspace data.') { throw new Error(message); }
function object(value) { if (!value || typeof value !== 'object' || Array.isArray(value)) invalid(); return value; }
function integer(value, maximum, minimum = 0) {
    if (!Number.isSafeInteger(value) || value < minimum || value > maximum) invalid();
    return value;
}
function string(value, maximum) {
    if (typeof value !== 'string' || value.length > maximum) invalid();
    return value;
}
function choice(value, options) { if (!options.includes(value)) invalid(); return value; }
function boolean(value) { if (typeof value !== 'boolean') invalid(); return value; }
const sides = ['primary', 'comparison'];
const architectures = ['x86-64', 'arm64'];
const addresses = value => {
    const text = string(value, 20);
    if (text && (!/^(?:0x[0-9a-f]{1,16}|[0-9]{1,20})$/i.test(text) || BigInt(text) > 0xffffffffffffffffn)) invalid();
    return text;
};

export function workspaceName(value) {
    const name = string(value, 128).trim();
    if (!name) invalid('Enter a workspace name.');
    return name;
}

// Only these navigation fields are persisted. Runtime reports and worker
// handles are regenerated from the restored bytes.
function validateView(value, aLength, bLength) {
    const view = object(value), selection = object(view.selection), native = object(view.native), diff = object(view.diff);
    const strings = object(view.strings), symbols = object(view.symbols);
    const side = val => {
        const selected = choice(val, sides);
        if (selected === 'comparison' && bLength === null) invalid();
        return selected;
    };
    const selectedSide = side(selection.side);
    const limit = Math.max(0, (selectedSide === 'primary' ? aLength : bLength) - 1);
    const comparison = { a: addresses(diff.a), b: addresses(diff.b), mode: choice(diff.mode, ['auto', 'reachable', 'linear']), compared: boolean(diff.compared) };
    if (comparison.compared && (bLength === null || !comparison.a || !comparison.b)) invalid();
    return {
        selection: { side: selectedSide, anchor: integer(selection.anchor, limit), cursor: integer(selection.cursor, limit) },
        page: integer(view.page, Math.max(0, Math.ceil(Math.max(aLength, bLength ?? 0) / 65536) - 1)),
        scrollTop: integer(view.scrollTop, 65536 * 26), scrollLeft: integer(view.scrollLeft, 20000),
        tab: choice(view.tab, ['value', 'structure', 'diff', 'analysis', 'search', 'journal']),
        structureMode: choice(view.structureMode, ['headers', 'symbols', 'code', 'native', 'addresses', 'relocations', 'dynamic', 'resources', 'debug']),
        structureSide: side(view.structureSide),
        compareMode: choice(view.compareMode, ['offset', 'aligned', 'code']),
        analysisMode: choice(view.analysisMode, ['statistics', 'strings']), analysisSide: side(view.analysisSide),
        searchView: choice(view.searchView, ['matches', 'replace']), searchSide: side(view.searchSide),
        endian: choice(view.endian, ['little', 'big']), searchMode: choice(view.searchMode, ['hex', 'text']),
        search: string(view.search, 4 * MAX_EDIT_BYTES),
        strings: { encoding: integer(strings.encoding, 2), minimum: integer(strings.minimum, 256, 2), query: string(strings.query, 128) },
        symbols: { category: integer(symbols.category, 3), query: string(symbols.query, 128) },
        wasmFunction: view.wasmFunction === null ? null : integer(view.wasmFunction, 131071),
        native: { address: addresses(native.address), mode: choice(native.mode, ['linear', 'reachable', 'function']),
            view: choice(native.view, ['instructions', 'references', 'flow', 'index']),
            index: choice(native.index, ['references', 'functions', 'graph']), query: string(native.query, 512),
            kind: choice(native.kind, ['all', 'call', 'branch', 'memory', 'address', 'page', 'indirect_call', 'indirect_jump', 'unresolved_call']),
            direction: choice(native.direction, ['both', 'incoming', 'outgoing']), depth: integer(native.depth, 3, 1) },
        diff: comparison,
        ...(view.journalMode !== undefined ? { journalMode: choice(view.journalMode, ['notes', 'patches']) } : {}),
        ...(view.annotations !== undefined ? { annotations: validateAnnotations(view.annotations, bLength) } : {})
    };
}

function validateAnnotations(value, comparisonLength) {
    if (!Array.isArray(value) || value.length > 1024) invalid('Invalid workspace bookmarks.');
    const ids = new Set();
    return value.map(entry => {
        object(entry);
        const id = string(entry.id, 128);
        const side = choice(entry.side, sides);
        const offset = integer(entry.offset, MAX_FILE_BYTES - 1);
        const length = integer(entry.length, MAX_FILE_BYTES - offset, 1);
        const revision = integer(entry.revision, Number.MAX_SAFE_INTEGER);
        const title = string(entry.title, 128);
        if (!id || ids.has(id) || !title.trim() || (side === 'comparison' && (comparisonLength === null || offset + length > comparisonLength || revision !== 0))) invalid('Invalid workspace bookmark range.');
        ids.add(id);
        return { id, side, offset, length, revision, title,
            tag: string(entry.tag, 64), text: string(entry.text, 2048) };
    });
}

async function sha256(bytes) {
    if (!globalThis.crypto?.subtle) throw new Error('Workspace integrity checks require HTTPS or localhost.');
    return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), byte => byte.toString(16).padStart(2, '0')).join('');
}

function fileHeader(value) {
    const file = object(value);
    const hash = string(file.hash, 64);
    if (!/^[0-9a-f]{64}$/.test(hash)) invalid();
    return { name: string(file.name, 1024), length: integer(file.length, MAX_FILE_BYTES),
        architecture: choice(file.architecture, architectures), hash };
}

export function patchSize(patch) {
    return patch.batch ? patch.offsets.byteLength + patch.before.length + patch.after.length * patch.offsets.length : patch.before.length + patch.after.length;
}

function patchHeader(patch) {
    const entry = object(patch);
    const before = integer(entry.before, MAX_EDIT_BYTES), after = integer(entry.after, MAX_EDIT_BYTES);
    const batch = boolean(entry.batch);
    const count = batch ? integer(entry.count, MAX_BATCH_MATCHES, 1) : 1;
    const width = batch ? integer(entry.width, MAX_EDIT_BYTES, 1) : before;
    if (before !== count * width || count * after > MAX_EDIT_BYTES || (!before && !after)) invalid('Invalid workspace edit history.');
    const revision = integer(entry.revision, Number.MAX_SAFE_INTEGER, 1);
    const previous = integer(entry.previous, revision - 1);
    return { batch, count, width, before, after, offset: integer(entry.offset, MAX_FILE_BYTES), previous, revision };
}

function validateHeader(raw) {
    const header = object(raw);
    if (header.version !== 1) invalid('Unsupported workspace version.');
    const primary = fileHeader(header.primary);
    const comparison = header.comparison === null ? null : fileHeader(header.comparison);
    const nextRevision = integer(header.nextRevision, Number.MAX_SAFE_INTEGER);
    const revision = integer(header.revision, nextRevision);
    if (!Array.isArray(header.undo) || !Array.isArray(header.redo) || header.undo.length + header.redo.length > HISTORY_COUNT) invalid('Invalid workspace edit history.');
    const undo = header.undo.map(patchHeader), redo = header.redo.map(patchHeader);
    let historyBytes = 0, payloadLength = 0;
    for (const patch of [...undo, ...redo]) {
        if (patch.revision > nextRevision) invalid('Invalid workspace revision.');
        const offsets = patch.batch ? patch.count * 4 : 0;
        historyBytes += offsets + patch.before + patch.after * patch.count;
        payloadLength += offsets + patch.before + patch.after;
    }
    if (historyBytes > HISTORY_LIMIT) invalid('Workspace edit history exceeds its limit.');
    const historyHash = string(header.historyHash, 64);
    if (!/^[0-9a-f]{64}$/.test(historyHash)) invalid();
    return { name: workspaceName(header.name), primary, comparison, revision, nextRevision, undo, redo, historyBytes, payloadLength, historyHash,
        view: validateView(header.view, primary.length, comparison?.length ?? null) };
}

function validateHistories(undo, redo, length, revision) {
    // Undo and redo stacks are traversed from their ends, with the original
    // offsets interpreted in the pre-edit buffer for both directions.
    for (const [stack, reverse] of [[undo, true], [redo, false]]) {
        let size = length, current = revision;
        for (let i = stack.length - 1; i >= 0; i--) {
            const patch = stack[i];
            if (current !== (reverse ? patch.revision : patch.previous)) invalid('Workspace edit history has inconsistent revisions.');
            const count = patch.batch ? patch.offsets.length : 1;
            const width = patch.batch ? patch.width : patch.before.length;
            const delta = count * (patch.after.length - width);
            const beforeLength = reverse ? size - delta : size;
            const afterLength = beforeLength + delta;
            if (beforeLength < 0 || beforeLength > MAX_FILE_BYTES || afterLength < 0 || afterLength > MAX_FILE_BYTES) invalid('Workspace edit history exceeds the file limit.');
            if (patch.batch) {
                if (patch.offset !== patch.offsets[0]) invalid('Invalid workspace replacement offsets.');
                let end = 0;
                for (const offset of patch.offsets) {
                    if (offset < end || offset > beforeLength - width) invalid('Invalid workspace replacement offsets.');
                    end = offset + width;
                }
            } else if (patch.offset > beforeLength - width) invalid('Invalid workspace edit offset.');
            size = reverse ? beforeLength : afterLength;
            current = reverse ? patch.previous : patch.revision;
        }
    }
}

// Check the bytes about to be replaced before replaying a restored edit.
// This also catches a history whose contents disagree with the current file.
export function verifyHistoryPatch(bytes, patch, reverse) {
    if (!patch) return;
    const count = patch.batch ? patch.offsets.length : 1;
    const width = patch.batch ? patch.width : patch.before.length;
    const delta = patch.after.length - width;
    const expected = reverse ? patch.after : patch.before;
    const length = reverse ? patch.after.length : width;
    for (let i = 0; i < count; i++) {
        const original = patch.batch ? patch.offsets[i] : patch.offset;
        const offset = original + (reverse ? i * delta : 0);
        const start = reverse ? 0 : i * width;
        if (offset < 0 || offset > bytes.length - length) invalid('Workspace edit history no longer matches the file.');
        for (let n = 0; n < length; n++) if (bytes[offset + n] !== expected[start + n]) invalid('Workspace edit history no longer matches the file.');
    }
}

async function describeFile(entry) {
    if (!(entry.bytes instanceof Uint8Array)) invalid();
    return fileHeader({ name: entry.name, length: entry.bytes.length, architecture: entry.architecture, hash: await sha256(entry.bytes) });
}

function serializePatch(patch, parts) {
    const batch = !!patch.batch;
    const count = batch ? patch.offsets.length : 1;
    const width = batch ? patch.width : patch.before.length;
    if (batch) {
        const positions = new Uint8Array(count * 4);
        const view = new DataView(positions.buffer);
        for (let i = 0; i < count; i++) view.setUint32(i * 4, patch.offsets[i], true);
        parts.push(positions);
    }
    parts.push(patch.before, patch.after);
    return patchHeader({ batch, count, width, offset: patch.offset, before: patch.before.length, after: patch.after.length,
        previous: patch.previous, revision: patch.revision });
}

export async function encodeWorkspace({ name, primary, comparison, undo, redo, revision, nextRevision, view }) {
    const parts = [];
    const header = { version: 1, name: workspaceName(name), primary: await describeFile(primary),
        comparison: comparison ? await describeFile(comparison) : null, revision, nextRevision,
        undo: undo.map(patch => serializePatch(patch, parts)), redo: redo.map(patch => serializePatch(patch, parts)), view };
    const history = new Blob(parts);
    if (history.size > HISTORY_LIMIT) invalid('Workspace edit history exceeds its limit.');
    header.historyHash = await sha256(await history.arrayBuffer());
    validateHeader(header);
    validateHistories(undo, redo, primary.bytes.length, revision);
    const manifest = new TextEncoder().encode(JSON.stringify(header));
    if (manifest.length > MAX_HEADER) invalid('Workspace navigation data exceeds its limit.');
    const prefix = new Uint8Array(HEADER_BYTES);
    prefix.set(MAGIC);
    new DataView(prefix.buffer).setUint32(MAGIC.length, manifest.length, true);
    return new Blob([prefix, manifest, primary.bytes, ...(comparison ? [comparison.bytes] : []), history], { type: 'application/octet-stream' });
}

export async function decodeWorkspace(blob) {
    if (!(blob instanceof Blob) || blob.size < HEADER_BYTES || blob.size > MAX_WORKSPACE_BYTES) invalid('Invalid workspace file size.');
    const prefix = new Uint8Array(await blob.slice(0, HEADER_BYTES).arrayBuffer());
    if (!MAGIC.every((byte, index) => prefix[index] === byte)) invalid('Unrecognized workspace format.');
    const size = new DataView(prefix.buffer).getUint32(MAGIC.length, true);
    if (!size || size > MAX_HEADER || size > blob.size - HEADER_BYTES) invalid('Invalid workspace header length.');
    let raw;
    try { raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await blob.slice(HEADER_BYTES, HEADER_BYTES + size).arrayBuffer())); }
    catch { invalid('Malformed workspace header.'); }
    const header = validateHeader(raw);
    let cursor = HEADER_BYTES + size;
    if (cursor + header.primary.length + (header.comparison?.length ?? 0) + header.payloadLength !== blob.size) invalid('Workspace payload length does not match its header.');
    async function readBytes(length, hash) {
        const bytes = new Uint8Array(await blob.slice(cursor, cursor + length).arrayBuffer());
        cursor += length;
        if (await sha256(bytes) !== hash) invalid('Workspace payload checksum verification failed.');
        return bytes;
    }
    async function readFile(file) { return { name: file.name, architecture: file.architecture, bytes: await readBytes(file.length, file.hash) }; }
    const primary = await readFile(header.primary);
    const comparison = header.comparison ? await readFile(header.comparison) : null;
    const history = await readBytes(header.payloadLength, header.historyHash);
    const data = new DataView(history.buffer);
    let at = 0;
    const readPatch = patch => {
        let offsets;
        if (patch.batch) {
            offsets = new Uint32Array(patch.count);
            for (let i = 0; i < offsets.length; i++, at += 4) offsets[i] = data.getUint32(at, true);
        }
        const before = history.slice(at, at + patch.before);
        at += patch.before;
        const after = history.slice(at, at + patch.after);
        at += patch.after;
        return { offset: patch.offset, before, after, previous: patch.previous, revision: patch.revision,
            ...(patch.batch ? { batch: true, offsets, width: patch.width } : {}) };
    };
    const undo = header.undo.map(readPatch), redo = header.redo.map(readPatch);
    validateHistories(undo, redo, primary.bytes.length, header.revision);
    verifyHistoryPatch(primary.bytes, undo.at(-1), true);
    verifyHistoryPatch(primary.bytes, redo.at(-1), false);
    return { ...header, primary, comparison, undo, redo };
}
