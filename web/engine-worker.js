import { BinaryEngine, MAX_FILE_BYTES, MAX_EDIT_BYTES, MAX_BPS_BYTES, NOT_FOUND } from './engine.js';

const ready = BinaryEngine.load();
let primary = null;
let comparison = null;
let undo = [];
let redo = [];
let historyBytes = 0;
let revision = 0;
let nextRevision = 0;
let report = null;
let differences = null;
let alignmentCache = null;
let alignmentSerial = 0;

const historyLimit = 8 * 1024 * 1024;

function metadata() {
    return {
        primary: primary && { name: primary.name, length: primary.buffer.length },
        comparison: comparison && { name: comparison.name, length: comparison.buffer.length, report: comparison.report },
        report, differences, dirty: revision !== 0, canUndo: undo.length > 0, canRedo: redo.length > 0
    };
}

function refresh(engine) {
    report = primary ? engine.inspect(primary.buffer) : null;
    differences = primary && comparison ? engine.diffCount(primary.buffer, comparison.buffer) : null;
}

function patchSize(patch) {
    return patch.before.length + patch.after.length;
}

function apply(engine, offset, removed, bytes) {
    primary.buffer = engine.replace(primary.buffer, offset, removed, bytes);
    alignmentCache = null;
}

function editPrimary(engine, offset, removed, bytes) {
    if (!primary) throw new Error('Open a primary file first.');
    if (removed > MAX_EDIT_BYTES || bytes.length > MAX_EDIT_BYTES) throw new Error('Each edit is limited to 1 MiB.');
    if (!Number.isInteger(offset) || !Number.isInteger(removed) || offset < 0 || removed < 0 || offset + removed > primary.buffer.length) {
        throw new Error('The selection is outside the primary file.');
    }
    const before = engine.read(primary.buffer, offset, removed);
    if (before.length === bytes.length && before.every((byte, i) => byte === bytes[i])) return metadata();
    apply(engine, offset, removed, bytes);
    const patch = { offset, before, after: bytes, previous: revision, revision: ++nextRevision };
    for (const item of redo) historyBytes -= patchSize(item);
    redo = [];
    undo.push(patch);
    historyBytes += patchSize(patch);
    while (undo.length > 128 || historyBytes > historyLimit) {
        historyBytes -= patchSize(undo.shift());
    }
    revision = patch.revision;
    refresh(engine);
    return metadata();
}

function alignedHunk({ id, index }) {
    if (!primary || !comparison || !alignmentCache || id !== alignmentCache.id ||
        !Number.isInteger(index) || index < 0 || index >= alignmentCache.report.hunks.length) {
        throw new Error('The comparison changed. Refresh the aligned changes.');
    }
    const hunk = alignmentCache.report.hunks[index];
    const valid = (buffer, offset, length) => Number.isSafeInteger(offset) && Number.isSafeInteger(length) &&
        offset >= 0 && length >= 0 && offset <= buffer.length && length <= buffer.length - offset;
    if (!valid(primary.buffer, hunk.a_offset, hunk.a_length) || !valid(comparison.buffer, hunk.b_offset, hunk.b_length)) {
        throw new Error('The aligned change points outside the current files.');
    }
    return hunk;
}

async function handle(engine, action, params) {
    const { offset, length, file, side } = params;
    switch (action) {
        case 'open': {
            if (side !== 'primary' && side !== 'comparison') throw new Error('Invalid file slot.');
            if (side === 'comparison' && !primary) throw new Error('Open a primary file first.');
            if (!(file instanceof File) || file.size > MAX_FILE_BYTES) throw new Error('Select a file up to 64 MiB.');
            const buffer = engine.upload(new Uint8Array(await file.arrayBuffer()));
            let structure;
            try {
                structure = engine.inspect(buffer);
            } catch (error) {
                engine.free(buffer);
                throw error;
            }
            const entry = { name: file.name, buffer, report: structure };
            if (side === 'primary') {
                engine.free(primary?.buffer);
                primary = entry;
                undo = [];
                redo = [];
                historyBytes = 0;
                revision = 0;
                nextRevision = 0;
                report = structure;
            } else {
                engine.free(comparison?.buffer);
                comparison = entry;
            }
            alignmentCache = null;
            differences = primary && comparison ? engine.diffCount(primary.buffer, comparison.buffer) : null;
            return metadata();
        }
        case 'closeComparison':
            engine.free(comparison?.buffer);
            comparison = null;
            differences = null;
            alignmentCache = null;
            return metadata();
        case 'viewport': {
            const read = entry => {
                if (!entry || offset >= entry.buffer.length) return new Uint8Array();
                return engine.read(entry.buffer, offset, Math.min(length, entry.buffer.length - offset));
            };
            const a = read(primary);
            const b = read(comparison);
            return { result: { a, b }, transfer: [a.buffer, b.buffer] };
        }
        case 'values': {
            const entry = side === 'comparison' ? comparison : primary;
            if (!entry) return {};
            const values = {};
            for (const width of [1, 2, 4, 8]) {
                values[width] = engine.uint(entry.buffer, offset, width, params.little);
            }
            return values;
        }
        case 'profile':
        case 'strings':
        case 'symbols': {
            const entry = side === 'comparison' ? comparison : primary;
            if (!entry) throw new Error('Open the file before analyzing it.');
            if (action === 'profile') return engine.profile(entry.buffer);
            if (action === 'symbols') return engine.symbols(entry.buffer, params);
            return engine.strings(entry.buffer, params);
        }
        case 'find': {
            const entry = side === 'comparison' ? comparison : primary;
            if (!entry) return NOT_FOUND;
            return engine.find(entry.buffer, params.needle, offset, params.reverse);
        }
        case 'diff':
            return primary && comparison ? engine.diffRun(primary.buffer, comparison.buffer, offset, params.reverse, params.skipCurrent) : null;
        case 'createBps': {
            if (!primary || !comparison) throw new Error('Open both files to generate a patch.');
            const source = params.reverse ? comparison : primary;
            const target = params.reverse ? primary : comparison;
            const bytes = engine.createBps(source.buffer, target.buffer);
            return { result: { name: target.name + '.bps', bytes }, transfer: [bytes.buffer] };
        }
        case 'applyBps': {
            if (!primary) throw new Error('Open the source file first.');
            if (!(file instanceof File) || file.size > MAX_BPS_BYTES) throw new Error('Select a BPS patch up to 65 MiB.');
            const buffer = engine.applyBps(primary.buffer, new Uint8Array(await file.arrayBuffer()));
            let structure;
            let count;
            try {
                structure = engine.inspect(buffer);
                count = engine.diffCount(primary.buffer, buffer);
            } catch (error) {
                engine.free(buffer);
                throw error;
            }
            const dot = primary.name.lastIndexOf('.');
            const name = dot > 0 ? primary.name.slice(0, dot) + '.patched' + primary.name.slice(dot) : primary.name + '.patched';
            engine.free(comparison?.buffer);
            comparison = { name, buffer, report: structure };
            differences = count;
            alignmentCache = null;
            return metadata();
        }
        case 'alignment': {
            if (!primary || !comparison) throw new Error('Open both files to align their changes.');
            if (!alignmentCache) {
                alignmentCache = { id: ++alignmentSerial, report: engine.align(primary.buffer, comparison.buffer) };
            }
            return { id: alignmentCache.id, ...alignmentCache.report };
        }
        case 'alignmentPreview': {
            const hunk = alignedHunk(params);
            const a = engine.read(primary.buffer, hunk.a_offset, Math.min(32, hunk.a_length));
            const b = engine.read(comparison.buffer, hunk.b_offset, Math.min(32, hunk.b_length));
            return { result: { a, b }, transfer: [a.buffer, b.buffer] };
        }
        case 'applyAlignedChange': {
            const hunk = alignedHunk(params);
            if (hunk.a_length > MAX_EDIT_BYTES || hunk.b_length > MAX_EDIT_BYTES) throw new Error('This change exceeds the 1 MiB edit limit.');
            const bytes = engine.read(comparison.buffer, hunk.b_offset, hunk.b_length);
            const next = editPrimary(engine, hunk.a_offset, hunk.a_length, bytes);
            return { ...next, editOffset: hunk.a_offset, editLength: hunk.b_length };
        }
        case 'edit':
            return editPrimary(engine, offset, params.removed, params.bytes);
        case 'undo':
        case 'redo': {
            const source = action === 'undo' ? undo : redo;
            const target = action === 'undo' ? redo : undo;
            const patch = source.at(-1);
            if (!patch) return metadata();
            const reverse = action === 'undo';
            apply(engine, patch.offset, (reverse ? patch.after : patch.before).length, reverse ? patch.before : patch.after);
            source.pop();
            target.push(patch);
            revision = reverse ? patch.previous : patch.revision;
            refresh(engine);
            return { ...metadata(), editOffset: patch.offset };
        }
        case 'copy': {
            const entry = side === 'comparison' ? comparison : primary;
            if (!entry || offset < 0 || length < 0 || length > MAX_EDIT_BYTES || offset + length > entry.buffer.length) {
                throw new Error('Select up to 1 MiB of file bytes.');
            }
            const bytes = engine.read(entry.buffer, offset, length);
            return { result: bytes, transfer: [bytes.buffer] };
        }
        case 'export': {
            const entry = side === 'comparison' ? comparison : primary;
            if (!entry) throw new Error('Open a file before exporting it.');
            const bytes = engine.read(entry.buffer);
            return { result: { name: entry.name, bytes }, transfer: [bytes.buffer] };
        }
        default:
            throw new Error('Unknown engine operation.');
    }
}

let queue = Promise.resolve();
self.addEventListener('message', ({ data }) => {
    queue = queue.then(async () => {
        try {
            const engine = await ready;
            const value = await handle(engine, data.action, data.params ?? {});
            if (value && typeof value === 'object' && 'transfer' in value) {
                self.postMessage({ id: data.id, ok: true, result: value.result }, value.transfer);
            } else {
                self.postMessage({ id: data.id, ok: true, result: value });
            }
        } catch (error) {
            self.postMessage({ id: data.id, ok: false, error: error.message || 'Binary engine failure.' });
        }
    });
});
