import test from 'node:test';
import assert from 'node:assert/strict';
import { encodeWorkspace, decodeWorkspace, verifyHistoryPatch, patchSize, MAX_WORKSPACE_BYTES } from '../web/workspace-format.js';

const bytes = (...values) => Uint8Array.of(...values);
const view = (comparison = true) => ({
    selection: { side: comparison ? 'comparison' : 'primary', anchor: 0, cursor: comparison ? 1 : 0 },
    page: 0, scrollTop: 16, scrollLeft: 8, tab: 'structure', structureMode: 'native', structureSide: 'primary',
    compareMode: 'code', analysisMode: 'strings', analysisSide: 'primary', searchView: 'matches', searchSide: 'primary',
    endian: 'big', searchMode: 'hex', search: 'AA ?? BB', strings: { encoding: 1, minimum: 4, query: 'hello' },
    symbols: { category: 1, query: 'printf' }, wasmFunction: null,
    native: { address: '0x0000000000000000', mode: 'reachable', view: 'index', index: 'graph', query: '0xFFFFFFFFFFFFFFFC', kind: 'all', direction: 'both', depth: 2 },
    diff: { a: '0x0000000000000000', b: '0xFFFFFFFFFFFFFFFC', mode: 'auto', compared: comparison }
});
function fixture() {
    const batch = { batch: true, offset: 1, offsets: Uint32Array.of(1, 5), width: 1, before: bytes(1, 5), after: bytes(0xaa, 0xbb), previous: 0, revision: 1 };
    const patch = { offset: 3, before: bytes(2), after: bytes(0xcc), previous: 1, revision: 2 };
    return { name: 'ARM64 / audit', primary: { name: 'a.bin', architecture: 'arm64', bytes: bytes(0, 0xaa, 0xbb, 2, 3, 4, 0xaa, 0xbb, 6, 7) },
        comparison: { name: 'b.elf', architecture: 'x86-64', bytes: bytes(1, 2) }, undo: [batch], redo: [patch], revision: 1, nextRevision: 2, view: view() };
}

async function changeHeader(blob, edit) {
    const prefix = new Uint8Array(await blob.slice(0, 12).arrayBuffer());
    const size = new DataView(prefix.buffer).getUint32(8, true);
    const header = JSON.parse(await blob.slice(12, 12 + size).text());
    edit(header);
    const updated = new TextEncoder().encode(JSON.stringify(header));
    new DataView(prefix.buffer).setUint32(8, updated.length, true);
    return new Blob([prefix, updated, blob.slice(12 + size)]);
}

test('workspace portable format round-trips both files, exact UI state and variable-length edit stacks', async () => {
    const original = fixture();
    const blob = await encodeWorkspace(original);
    const restored = await decodeWorkspace(blob);
    for (const key of ['name', 'primary', 'comparison', 'undo', 'redo', 'revision', 'nextRevision', 'view']) assert.deepEqual(restored[key], original[key]);
    assert.equal(restored.historyBytes, patchSize(original.undo[0]) + patchSize(original.redo[0]));
    assert.doesNotThrow(() => verifyHistoryPatch(restored.primary.bytes, restored.undo.at(-1), true));
    assert.doesNotThrow(() => verifyHistoryPatch(restored.primary.bytes, restored.redo.at(-1), false));
    const roundtrip = await encodeWorkspace(restored);
    assert.deepEqual(new Uint8Array(await roundtrip.arrayBuffer()), new Uint8Array(await blob.arrayBuffer()));
});

test('workspace round-trip supports empty files, no comparison and no edit history', async () => {
    const original = { name: 'Empty file', primary: { name: 'empty.bin', architecture: 'x86-64', bytes: bytes() }, comparison: null, undo: [], redo: [], revision: 0, nextRevision: 0, view: view(false) };
    const restored = await decodeWorkspace(await encodeWorkspace(original));
    assert.equal(restored.primary.bytes.length, 0);
    assert.equal(restored.comparison, null);
    assert.equal(restored.historyBytes, 0);
});

test('workspace rejects corrupted payloads, malformed manifests and invalid edit transitions', async () => {
    const blob = await encodeWorkspace(fixture());
    await assert.rejects(decodeWorkspace(new Blob(['invalid format'])), /format|size/);
    await assert.rejects(decodeWorkspace(blob.slice(0, blob.size - 1)), /length/);
    await assert.rejects(decodeWorkspace(new Blob([blob, bytes(0)])), /length/);
    const corrupt = new Uint8Array(await blob.arrayBuffer());
    corrupt[corrupt.length - 1] ^= 0xff;
    await assert.rejects(decodeWorkspace(new Blob([corrupt])), /checksum/);
    for (const edit of [
        header => { header.version = 2; },
        header => { header.primary.length = MAX_WORKSPACE_BYTES; },
        header => { header.undo[0].count = 65537; },
        header => { header.undo[0].offset = 0; },
        header => { header.redo[0].previous = 0; },
        header => { header.view.selection.cursor = 3; },
        header => { header.view.native.address = '0x10000000000000000'; },
        header => { header.view.searchMode = 'script'; },
        header => { header.primary.architecture = 'unknown'; }
    ]) await assert.rejects(decodeWorkspace(await changeHeader(blob, edit)), /workspace|Workspace/);
    const broken = fixture();
    broken.undo[0].offsets[1] = 1;
    await assert.rejects(encodeWorkspace(broken), /offset/);
    const impossible = fixture();
    impossible.primary.bytes[1] = 0xff;
    await assert.rejects(decodeWorkspace(await encodeWorkspace(impossible)), /no longer matches/);
});

test('workspace edit replay checks expected bytes and repeated deletion offsets', () => {
    const deletion = { batch: true, offset: 1, offsets: Uint32Array.of(1, 2), width: 1, before: bytes(3, 4), after: bytes() };
    assert.doesNotThrow(() => verifyHistoryPatch(bytes(0, 5), deletion, true));
    assert.doesNotThrow(() => verifyHistoryPatch(bytes(0, 3, 4, 5), deletion, false));
    assert.throws(() => verifyHistoryPatch(bytes(0, 3, 8, 5), deletion, false), /no longer matches/);
    assert.throws(() => verifyHistoryPatch(bytes(0), { offset: 2, before: bytes(1), after: bytes(2) }, true), /no longer matches/);
});


test('workspace bookmarks survive round trip, including stale primary ranges and legacy snapshots', async () => {
    const original = fixture();
    original.view.journalMode = 'notes';
    original.view.tab = 'journal';
    original.view.annotations = [{ id: 'one', side: 'primary', offset: 20, length: 3, revision: 0, title: 'Stale region', tag: 'review', text: 'Verify after resize' },
        { id: 'two', side: 'comparison', offset: 0, length: 2, revision: 0, title: 'Reference', tag: '', text: '' }];
    assert.deepEqual((await decodeWorkspace(await encodeWorkspace(original))).view, original.view);
    original.view.annotations[1].offset = 2;
    await assert.rejects(encodeWorkspace(original), /bookmark/);
});
