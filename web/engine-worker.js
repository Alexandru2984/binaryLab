import { BinaryEngine, MAX_FILE_BYTES, MAX_EDIT_BYTES, MAX_BPS_BYTES, MAX_BATCH_MATCHES, NOT_FOUND } from './engine.js';

import { NativeDecoder, nativeLayout, nativeDisassemble, nativeSymbolIndex, nativeSymbolAddress, nativeReferenceAddress, NATIVE_ARCHITECTURES } from './native-engine.js';
import { NativeCodeIndex } from './native-index.js';
import { DebugCatalog } from './debug-info.js';
import { nativeFunctionPairs, compareNativeReports } from './native-compare.js';
import { NativeFingerprintCatalog, fingerprintState, fingerprintQuery, fingerprintExport } from './native-fingerprints.js';
import { NativeBatchDiff, batchDiffCsv } from './native-batch-diff.js';
import { encodeWorkspace, decodeWorkspace, verifyHistoryPatch, patchSize, HISTORY_COUNT, HISTORY_LIMIT } from './workspace-format.js';
import { listWorkspaces, saveWorkspace, readWorkspace, deleteWorkspace } from './workspace-store.js';
import { MAX_JOURNAL_PATCH_BYTES, describeJournalPatch, exportJournalPatch, importJournalPatch, previewJournalPatch } from './patch-journal.js';

const ready = BinaryEngine.load();
let nativeReady;
let nativeFiles = new WeakMap();
let nativeBatch = null;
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
let replacementPlan = null;
let replacementSerial = 0;
let codeSession = null;
let codeSerial = 0;
let resourceSession = null;
let resourceSerial = 0;
let stagedEdit = null;
let stagedSerial = 0;

function nativeFile(engine, entry) {
    const buffer = entry.buffer;
    let cached = nativeFiles.get(buffer);
    if (!cached) {
        cached = { layout: nativeLayout(engine, buffer, entry.rawArchitecture ?? 'x86-64'), symbols: null, index: null };
        nativeFiles.set(buffer, cached);
    }
    return cached;
}

function metadata() {
    return {
        primary: primary && { name: primary.name, length: primary.buffer.length },
        comparison: comparison && { name: comparison.name, length: comparison.buffer.length, report: comparison.report },
        report, differences, revision, dirty: revision !== 0, canUndo: undo.length > 0, canRedo: redo.length > 0
    };
}

function refresh(engine) {
    report = primary ? engine.inspect(primary.buffer) : null;
    differences = primary && comparison ? engine.diffCount(primary.buffer, comparison.buffer) : null;
}

function invalidateDerivedState() {
    nativeFiles = new WeakMap();
    nativeBatch = null;
    alignmentCache = null;
    replacementPlan = null;
    codeSession = null;
    resourceSession = null;
    stagedEdit = null;
}

function rememberPatch(patch) {
    for (const item of redo) historyBytes -= patchSize(item);
    redo = [];
    undo.push(patch);
    historyBytes += patchSize(patch);
    while (undo.length > HISTORY_COUNT || historyBytes > HISTORY_LIMIT) {
        historyBytes -= patchSize(undo.shift());
    }
    revision = patch.revision;
}

function apply(engine, offset, removed, bytes) {
    primary.buffer = engine.replace(primary.buffer, offset, removed, bytes);
    invalidateDerivedState();
}

function editPrimary(engine, offset, removed, bytes) {
    if (!primary) throw new Error('Open a primary file first.');
    if (removed > MAX_EDIT_BYTES || bytes.length > MAX_EDIT_BYTES) throw new Error('Each edit is limited to 1 MiB.');
    if (!Number.isInteger(offset) || !Number.isInteger(removed) || offset < 0 || removed < 0 || offset + removed > primary.buffer.length) {
        throw new Error('The selection is outside the primary file.');
    }
    const before = engine.read(primary.buffer, offset, removed);
    if (before.length === bytes.length && before.every((byte, i) => byte === bytes[i])) return metadata();
    if (nextRevision === Number.MAX_SAFE_INTEGER) throw new Error('The edit revision limit has been reached.');
    apply(engine, offset, removed, bytes);
    const patch = { offset, before, after: bytes, previous: revision, revision: ++nextRevision };
    rememberPatch(patch);
    refresh(engine);
    return metadata();
}

function applyBatch(engine, patch, reverse) {
    const delta = patch.after.length - patch.width;
    const offsets = reverse ? Uint32Array.from(patch.offsets, (offset, i) => offset + i * delta) : patch.offsets;
    const removed = reverse ? patch.after.length : patch.width;
    const inserted = reverse ? patch.width : patch.after.length;
    const candidate = engine.replaceMany(primary.buffer, offsets, removed, inserted,
        reverse ? patch.before : patch.after, !reverse);
    let structure;
    let count;
    try {
        structure = engine.inspect(candidate);
        count = comparison ? engine.diffCount(candidate, comparison.buffer) : null;
    } catch (error) {
        engine.free(candidate);
        throw error;
    }
    const previous = primary.buffer;
    primary.buffer = candidate;
    report = structure;
    differences = count;
    invalidateDerivedState();
    engine.free(previous);
}

function planReplacement(engine, { needle, masks, replacement }) {
    if (!primary) throw new Error('Open a primary file first.');
    if (!(replacement instanceof Uint8Array) || replacement.length > MAX_EDIT_BYTES) throw new Error('Invalid replacement bytes.');
    replacementPlan = null;
    const page = engine.scanMatches(primary.buffer, needle, masks, { overlap: false, countAll: true, limit: MAX_BATCH_MATCHES });
    const count = page.total;
    const removed = count * needle.length;
    const inserted = count * replacement.length;
    const resultLength = primary.buffer.length - removed + inserted;
    let reason = '';
    if (!count) reason = 'No non-overlapping matches in file A.';
    else if (count > MAX_BATCH_MATCHES) reason = 'A replacement batch is limited to 65,536 matches.';
    else if (removed > MAX_EDIT_BYTES || inserted > MAX_EDIT_BYTES) reason = 'A batch can remove and insert up to 1 MiB each.';
    else if (resultLength > MAX_FILE_BYTES) reason = 'The result would exceed the 64 MiB file limit.';
    else if (masks.length === 0 && needle.length === replacement.length && needle.every((byte, i) => byte === replacement[i])) {
        reason = 'The replacement equals the search bytes.';
    }
    if (!reason) {
        if (page.offsets.length !== count) throw new Error('The engine returned an incomplete replacement plan.');
        replacementPlan = { id: ++replacementSerial, offsets: page.offsets, width: needle.length, replacement };
    }
    return { id: replacementPlan?.id ?? null, count, removed, inserted, resultLength, allowed: !reason, reason };
}

function applyReplacement(engine, id) {
    if (!primary || !replacementPlan || replacementPlan.id !== id) {
        throw new Error('The replacement plan changed. Preview the replacement again.');
    }
    const { offsets, width, replacement } = replacementPlan;
    const before = new Uint8Array(offsets.length * width);
    const source = engine.view(primary.buffer);
    for (let i = 0; i < offsets.length; i++) {
        const offset = offsets[i];
        if (offset > source.length - width || (i > 0 && offset < offsets[i - 1] + width)) {
            throw new Error('The replacement ranges are invalid.');
        }
        before.set(source.subarray(offset, offset + width), i * width);
    }
    if (width === replacement.length && before.every((byte, i) => byte === replacement[i % width])) {
        replacementPlan = null;
        return { ...metadata(), replacedCount: 0 };
    }
    const patch = { batch: true, offset: offsets[0], offsets, width, before, after: replacement, previous: revision };
    if (nextRevision === Number.MAX_SAFE_INTEGER) throw new Error('The edit revision limit has been reached.');
    applyBatch(engine, patch, false);
    patch.revision = ++nextRevision;
    rememberPatch(patch);
    return { ...metadata(), replacedCount: offsets.length, editOffset: patch.offset, editLength: replacement.length };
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

function codePage(engine, id, index) {
    if (!codeSession || id !== codeSession.id || !Number.isInteger(index) ||
        index < 0 || index >= codeSession.tokens.length) {
        throw new Error('The instruction session has expired. Reopen the function.');
    }
    const { entry, func, tokens } = codeSession;
    const page = engine.wasmDisassemble(entry.buffer, func, tokens[index]);
    if (page.next !== NOT_FOUND && tokens.length === index + 1) {
        tokens.push({ from: page.next, depth: page.depth });
    }
    return { id, func, index, page };
}

function resourceEntry(engine, { id, index }) {
    if (!resourceSession || id !== resourceSession.id || !Number.isInteger(index) || index < 0 || index >= 131072) {
        throw new Error('The resource session has expired. Reopen the resource catalog.');
    }
    const { entry } = resourceSession;
    const resource = engine.resources(entry.buffer, { from: index }).entries[0];
    if (!resource || resource.index !== index) throw new Error('The resource is outside the available catalog.');
    return { entry, resource };
}

async function snapshotWorkspace(engine, { name, view }) {
    if (!primary) throw new Error('Open a primary file before saving a workspace.');
    const file = entry => ({ name: entry.name, bytes: engine.read(entry.buffer), architecture: entry.rawArchitecture ?? 'x86-64' });
    return encodeWorkspace({ name, view, primary: file(primary), comparison: comparison ? file(comparison) : null,
        undo, redo, revision, nextRevision });
}

async function restoreWorkspace(engine, blob) {
    const snapshot = await decodeWorkspace(blob);
    let a, b, count;
    function upload(file) {
        const buffer = engine.upload(file.bytes);
        try { return { name: file.name, rawArchitecture: file.architecture, buffer, report: engine.inspect(buffer) }; }
        catch (error) { engine.free(buffer); throw error; }
    }
    try {
        a = upload(snapshot.primary);
        if (snapshot.comparison) b = upload(snapshot.comparison);
        count = b ? engine.diffCount(a.buffer, b.buffer) : null;
    } catch (error) {
        engine.free(a?.buffer);
        engine.free(b?.buffer);
        throw error;
    }
    // Publish the replacement only after decoding and validating both files.
    engine.free(primary?.buffer);
    engine.free(comparison?.buffer);
    primary = a;
    comparison = b ?? null;
    undo = snapshot.undo;
    redo = snapshot.redo;
    historyBytes = snapshot.historyBytes;
    revision = snapshot.revision;
    nextRevision = snapshot.nextRevision;
    report = a.report;
    differences = count;
    invalidateDerivedState();
    return { state: metadata(), view: snapshot.view, name: snapshot.name };
}

async function handle(engine, action, params) {
    const { offset, length, file, side } = params;
    switch (action) {
        case 'workspaceList': return listWorkspaces();
        case 'workspaceSave': {
            const blob = await snapshotWorkspace(engine, params);
            return saveWorkspace({ name: params.name, primary: { name: primary.name, length: primary.buffer.length },
                comparison: comparison ? { name: comparison.name, length: comparison.buffer.length } : null, blob, expected: params.expected });
        }
        case 'workspaceExport': return snapshotWorkspace(engine, params);
        case 'workspaceDownload': return (await readWorkspace(params.expected)).blob;
        case 'workspaceLoad': {
            const { entry, blob } = await readWorkspace(params.expected);
            return { ...await restoreWorkspace(engine, blob), entry };
        }
        case 'workspaceImport': return restoreWorkspace(engine, file);
        case 'workspaceDelete': await deleteWorkspace(params.expected); return null;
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
            invalidateDerivedState();
            differences = primary && comparison ? engine.diffCount(primary.buffer, comparison.buffer) : null;
            return metadata();
        }
        case 'machSlice': {
            const entry = side === 'comparison' ? comparison : side === 'primary' ? primary : null;
            if (!entry || !primary) throw new Error('Open a universal binary first.');
            const structure = engine.inspect(entry.buffer);
            const region = structure.regions[params.index];
            if (structure.format !== 'Mach-O Universal' || !Number.isInteger(params.index) || region?.kind !== 'Slice' || !region.selectable || !region.length) throw new Error('Choose a verified Mach-O slice.');
            const name = entry.name + '.' + region.name.replace(/[^a-zA-Z0-9_-]/g, '_') + '.macho';
            const bytes = engine.read(entry.buffer, region.offset, region.length);
            if (params.download) return { result: { name, bytes }, transfer: [bytes.buffer] };
            const buffer = engine.upload(bytes);
            let parsed, count;
            try {
                parsed = engine.inspect(buffer);
                if (parsed.format !== 'Mach-O') throw new Error('The selected slice is no longer a Mach-O file.');
                count = engine.diffCount(primary.buffer, buffer);
            } catch (error) { engine.free(buffer); throw error; }
            engine.free(comparison?.buffer);
            comparison = { name, buffer, report: parsed };
            differences = count;
            invalidateDerivedState();
            return metadata();
        }
        case 'closeComparison':
            engine.free(comparison?.buffer);
            comparison = null;
            differences = null;
            invalidateDerivedState();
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
        case 'symbols':
        case 'relocations':
        case 'dynamic':
        case 'wasmFunctions': {
            const entry = side === 'comparison' ? comparison : primary;
            if (!entry) throw new Error('Open the file before analyzing it.');
            if (action === 'profile') return engine.profile(entry.buffer);
            if (action === 'symbols') {
                const page = engine.symbols(entry.buffer, params);
                if (['ELF', 'PE', 'Mach-O'].includes(page.format)) {
                    const { layout } = nativeFile(engine, entry);
                    if (layout.supported) for (const symbol of page.entries) {
                        symbol.native_address = nativeSymbolAddress(layout, symbol);
                        symbol.native_reference_address = nativeReferenceAddress(layout, symbol);
                    }
                }
                return page;
            }
            if (action === 'relocations') return engine.relocations(entry.buffer, params);
            if (action === 'dynamic') return engine.dynamic(entry.buffer, params);
            if (action === 'wasmFunctions') return engine.wasmFunctions(entry.buffer, params);
            return engine.strings(entry.buffer, params);
        }
        case 'resources': {
            const entry = side === 'comparison' ? comparison : side === 'primary' ? primary : null;
            if (!entry) throw new Error('Open the file before inspecting resources.');
            const page = engine.resources(entry.buffer, params);
            if (!resourceSession || resourceSession.entry !== entry) resourceSession = { id: ++resourceSerial, entry };
            return { ...page, id: resourceSession.id };
        }
        case 'openResource': {
            const { entry, resource } = resourceEntry(engine, params);
            const details = resource.available ? engine.resourceDetails(entry.buffer, resource) : { fields: [], warnings: [] };
            const text = resource.type_id === 24 || resource.type_id === 23;
            const preview = resource.available ? engine.read(entry.buffer, resource.data_offset,
                Math.min(resource.data_length, text ? 16384 : 256)) : new Uint8Array();
            return { result: { resource, details, preview }, transfer: [preview.buffer] };
        }
        case 'downloadResource': {
            const { entry, resource } = resourceEntry(engine, params);
            if (!resource.available) throw new Error('The resource does not have complete file backing.');
            const bytes = engine.read(entry.buffer, resource.data_offset, resource.data_length);
            const name = 'resource-' + resource.index + (resource.type_id === 24 ? '.xml' : '.bin');
            return { result: { name, bytes }, transfer: [bytes.buffer] };
        }
        case 'nativeSetArchitecture': {
            const entry = side === 'comparison' ? comparison : side === 'primary' ? primary : null;
            if (!entry || !NATIVE_ARCHITECTURES.includes(params.architecture)) throw new Error('Choose a supported raw instruction architecture.');
            if (!nativeFile(engine, entry).layout.raw) throw new Error('Executable instruction architecture comes from its file header.');
            entry.rawArchitecture = params.architecture;
            nativeFiles.delete(entry.buffer);
            nativeBatch = null;
            return nativeFile(engine, entry).layout;
        }
        case 'nativeBatchState':
        case 'nativeBatchStep':
        case 'nativeBatchQuery':
        case 'nativeBatchExport':
        case 'nativeFingerprintState':
        case 'nativeFingerprintStep':
        case 'nativeFingerprintQuery':
        case 'nativeFingerprintExport':
        case 'nativeCompareLayout':
        case 'nativeFunctionPairs':
        case 'nativeCompare': {
            if (!primary || !comparison) throw new Error('Open both files before comparing native code.');
            const a = nativeFile(engine, primary);
            const b = nativeFile(engine, comparison);
            if (action === 'nativeCompareLayout') return { a: a.layout, b: b.layout };
            if (!a.layout.supported || !b.layout.supported) throw new Error('Both files need supported native code mappings.');
            if (a.layout.architecture !== b.layout.architecture) throw new Error('Native code comparison requires the same architecture in both files.');
            a.symbols ??= nativeSymbolIndex(engine, primary.buffer, a.layout);
            b.symbols ??= nativeSymbolIndex(engine, comparison.buffer, b.layout);
            if (action.startsWith('nativeFingerprint') || action.startsWith('nativeBatch')) {
                a.fingerprints ??= new NativeFingerprintCatalog(a.layout, a.symbols);
                b.fingerprints ??= new NativeFingerprintCatalog(b.layout, b.symbols);
                const left = a.fingerprints, right = b.fingerprints;
                if (action === 'nativeFingerprintQuery') return fingerprintQuery(left, right, params);
                if (action === 'nativeFingerprintExport') return { ...fingerprintExport(left, right, params.method), files: { a: primary.name, b: comparison.name } };
                if (action === 'nativeFingerprintStep' || action === 'nativeBatchStep') {
                    if (!left.state().done || !right.state().done) {
                        nativeReady ??= NativeDecoder.load().catch(error => { nativeReady = null; throw error; });
                        const decoder = await nativeReady;
                        if (!left.state().done) await left.step(engine, decoder, primary.buffer);
                        else if (!right.state().done) await right.step(engine, decoder, comparison.buffer);
                    }
                }
                const coverage = fingerprintState(left, right);
                if (action.startsWith('nativeFingerprint')) return coverage;
                if (!coverage.done) {
                    if (action === 'nativeBatchQuery' || action === 'nativeBatchExport') throw new Error('Complete the function comparison before reading its report.');
                    return { phase: 'catalog', done: false, coverage };
                }
                nativeBatch ??= new NativeBatchDiff(left, right);
                if (action === 'nativeBatchStep') nativeBatch.step();
                if (action === 'nativeBatchQuery') return nativeBatch.query(params);
                if (action === 'nativeBatchExport') {
                    const format = params.format ?? 'json';
                    if (!['json', 'csv'].includes(format)) throw new Error('Invalid batch comparison export format.');
                    const comparisonReport = { ...nativeBatch.export(), files: { a: primary.name, b: comparison.name } };
                    const bytes = new TextEncoder().encode(format === 'csv' ? batchDiffCsv(comparisonReport) : JSON.stringify(comparisonReport, null, 2) + '\n');
                    return { result: { bytes, name: 'batch-function-diff.' + format }, transfer: [bytes.buffer] };
                }
                return { phase: 'matching', ...nativeBatch.state() };
            }
            if (action === 'nativeFunctionPairs') return { ...nativeFunctionPairs(a.symbols, b.symbols, params), warnings: [
                ...a.symbols.warnings.map(value => 'A · ' + value), ...b.symbols.warnings.map(value => 'B · ' + value)
            ] };
            const { aAddress, bAddress, mode = 'auto' } = params;
            if (!['auto', 'reachable', 'linear'].includes(mode)) throw new Error('Invalid comparison analysis mode.');
            nativeReady ??= NativeDecoder.load().catch(error => { nativeReady = null; throw error; });
            const decoder = await nativeReady;
            const left = nativeDisassemble(engine, decoder, primary.buffer, { address: aAddress, mode, ...a });
            const right = nativeDisassemble(engine, decoder, comparison.buffer, { address: bAddress, mode, ...b });
            return { ...compareNativeReports(left, right, { aSymbols: a.symbols, bSymbols: b.symbols }),
                files: { a: primary.name, b: comparison.name }, mode };
        }
        case 'nativeIndexValidate':
        case 'nativeIndexState':
        case 'nativeIndexStep':
        case 'nativeIndexQuery':
        case 'nativeCallGraphQuery': {
            const entry = side === 'comparison' ? comparison : side === 'primary' ? primary : null;
            if (!entry) throw new Error('Open a file before indexing executable code.');
            const cached = nativeFile(engine, entry);
            if (!cached.layout.supported) throw new Error('No supported executable code is available.');
            cached.symbols ??= nativeSymbolIndex(engine, entry.buffer, cached.layout);
            cached.index ??= new NativeCodeIndex(cached.layout, cached.symbols);
            if (action === 'nativeIndexState') return cached.index.state();
            if (action === 'nativeIndexQuery') return cached.index.query(params);
            if (action === 'nativeCallGraphQuery') return cached.index.graphQuery(params);
            nativeReady ??= NativeDecoder.load().catch(error => { nativeReady = null; throw error; });
            if (action === 'nativeIndexValidate') return cached.index.validateCandidate(engine, await nativeReady, entry.buffer, params.address);
            return cached.index.step(engine, await nativeReady, entry.buffer);
        }
        case 'debugQuery': {
            const entry = side === 'comparison' ? comparison : side === 'primary' ? primary : null;
            if (!entry || !entry.buffer.length) throw new Error('Open a file before inspecting debug information.');
            const cached = nativeFile(engine, entry);
            if (!cached.debug) {
                nativeReady ??= NativeDecoder.load().catch(error => { nativeReady = null; throw error; });
                const decoder = await nativeReady;
                cached.debug = new DebugCatalog(decoder.debugCatalog(engine.view(entry.buffer)), engine.addressMap(entry.buffer), cached.layout);
            }
            return cached.debug.query(params);
        }
        case 'nativeLayout':
        case 'nativeDisassemble': {
            const entry = side === 'comparison' ? comparison : side === 'primary' ? primary : null;
            if (!entry) throw new Error('Open a file before inspecting native instructions.');
            const cached = nativeFile(engine, entry);
            if (action === 'nativeLayout') return cached.layout;
            nativeReady ??= NativeDecoder.load().catch(error => { nativeReady = null; throw error; });
            cached.symbols ??= nativeSymbolIndex(engine, entry.buffer, cached.layout);
            return nativeDisassemble(engine, await nativeReady, entry.buffer, { ...params, ...cached });
        }
        case 'addressMap': {
            const entry = side === 'comparison' ? comparison : side === 'primary' ? primary : null;
            if (!entry) throw new Error('Open the file before mapping addresses.');
            return engine.addressMap(entry.buffer, params);
        }
        case 'openWasmFunction': {
            const entry = side === 'comparison' ? comparison : primary;
            if (!entry || !Number.isInteger(params.index) || params.index < 0 || params.index >= 131072) {
                throw new Error('Invalid WebAssembly function.');
            }
            const result = engine.wasmFunctions(entry.buffer, { from: params.index });
            const func = result.functions[0];
            if (!func || func.index !== params.index) throw new Error('The function is outside the available catalog.');
            const id = ++codeSerial;
            codeSession = { id, entry, func, tokens: [{ from: 0, depth: 0 }] };
            if (func.imported) return { id, func, index: 0, page: null };
            return codePage(engine, id, 0);
        }
        case 'wasmCodePage':
            return codePage(engine, params.id, params.index);
        case 'find': {
            const entry = side === 'comparison' ? comparison : primary;
            if (!entry) return NOT_FOUND;
            return engine.findPattern(entry.buffer, params.needle, params.masks ?? new Uint8Array(), offset, params.reverse);
        }
        case 'matchPage': {
            const entry = side === 'comparison' ? comparison : primary;
            if (!entry) throw new Error('Open a file before searching.');
            const page = engine.scanMatches(entry.buffer, params.needle, params.masks, {
                from: params.from, countAll: params.countAll, limit: 64
            });
            const width = Math.min(16, params.needle.length);
            const previews = new Uint8Array(page.offsets.length * width);
            const bytes = engine.view(entry.buffer);
            for (let i = 0; i < page.offsets.length; i++) {
                previews.set(bytes.subarray(page.offsets[i], page.offsets[i] + width), i * width);
            }
            return { result: { ...page, width, previews }, transfer: [page.offsets.buffer, previews.buffer] };
        }
        case 'replacementPlan':
            return planReplacement(engine, params);
        case 'applyReplacement':
            return applyReplacement(engine, params.id);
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
            invalidateDerivedState();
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
        case 'patchJournal': return [...undo.map(patch => describeJournalPatch(patch, true)), ...redo.slice().reverse().map(patch => describeJournalPatch(patch, false))];
        case 'patchExport':
        case 'patchStage': {
            if (!primary) throw new Error('Open file A first.');
            const patch = [...undo, ...redo].find(item => item.revision === params.revision);
            if (!patch) throw new Error('This edit is no longer in the journal.');
            if (action === 'patchExport') {
                const bytes = exportJournalPatch(patch);
                return { result: { bytes, name: 'edit-' + patch.revision + '.blpatch' }, transfer: [bytes.buffer] };
            }
            stagedEdit = { patch, id: ++stagedSerial };
            return { ...previewJournalPatch(engine.view(primary.buffer), patch), id: stagedEdit.id };
        }
        case 'patchImport': {
            if (!primary || !(file instanceof File) || file.size > MAX_JOURNAL_PATCH_BYTES) throw new Error('Select a portable edit up to 5 MiB.');
            stagedEdit = null;
            const patch = importJournalPatch(new Uint8Array(await file.arrayBuffer()));
            stagedEdit = { patch, id: ++stagedSerial };
            return { ...previewJournalPatch(engine.view(primary.buffer), patch), id: stagedEdit.id };
        }
        case 'patchApply': {
            if (!primary || !stagedEdit || stagedEdit.id !== params.id) throw new Error('The staged edit changed. Preview it again.');
            const patch = stagedEdit.patch;
            const preview = previewJournalPatch(engine.view(primary.buffer), patch);
            if (!preview.allowed) throw new Error(preview.reason);
            if (!patch.batch) return { ...editPrimary(engine, patch.offset, patch.before.length, patch.after), editOffset: patch.offset, editLength: patch.after.length };
            if (nextRevision === Number.MAX_SAFE_INTEGER) throw new Error('The edit revision limit has been reached.');
            const applied = { ...patch, previous: revision, revision: nextRevision + 1 };
            applyBatch(engine, applied, false);
            nextRevision++;
            rememberPatch(applied);
            return { ...metadata(), editOffset: patch.offset, editLength: patch.after.length };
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
            verifyHistoryPatch(engine.view(primary.buffer), patch, reverse);
            if (patch.batch) applyBatch(engine, patch, reverse);
            else apply(engine, patch.offset, (reverse ? patch.after : patch.before).length, reverse ? patch.before : patch.after);
            source.pop();
            target.push(patch);
            revision = reverse ? patch.previous : patch.revision;
            if (!patch.batch) refresh(engine);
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
