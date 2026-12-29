import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeSymbolIndex, hexAddress } from '../web/native-engine.js';
import { NativeFingerprintCatalog } from '../web/native-fingerprints.js';
import { NativeBatchDiff, instructionSimilarity, batchDiffCsv } from '../web/native-batch-diff.js';
import { nativeBatchFixture, nativeCompareFixture, nativeFingerprintFixture } from './fixtures.js';

const decoder = new NativeDecoder((await WebAssembly.instantiate(await readFile(new URL('../dist/native-code.wasm', import.meta.url)), {})).instance);
const engine = new BinaryEngine((await WebAssembly.instantiate(await readFile(new URL('../dist/binarylab.wasm', import.meta.url)), {})).instance);

async function catalog(bytes) {
    const buffer = engine.upload(bytes);
    try {
        const layout = nativeLayout(engine, buffer);
        const result = new NativeFingerprintCatalog(layout, nativeSymbolIndex(engine, buffer, layout));
        while (!result.state().done) await result.step(engine, decoder, buffer);
        return result;
    } finally { engine.free(buffer); }
}

function fakeCatalog(entries) {
    const functionNames = new Map(), extents = new Map(), features = new Map(), records = [];
    for (const [address, names, exact, normalized, words] of entries) {
        if (names.length) functionNames.set(address, names);
        if (exact !== null) {
            extents.set(address, { length: 10, source: 'test declaration' });
            records.push({ address, names, exact, normalized, length: 10, offset: 0, source: 'test declaration' });
        }
        if (words) features.set(address, { count: words.length + 1, words: Uint32Array.from([...words].sort((a, b) => a - b)) });
    }
    return { symbols: { functionNames, extents }, records, features, state: () => ({ done: true, exact: records.length, total: records.length }) };
}

function compare(left, right) {
    const result = new NativeBatchDiff(left, right);
    while (!result.state().done) result.step();
    return result;
}

test('Batch report compares real decoded unnamed PE bodies by exact, normalized and heuristic evidence', async () => {
    const fixture = nativeBatchFixture();
    const a = await catalog(fixture.a), b = await catalog(fixture.b);
    const result = new NativeBatchDiff(a, b);
    assert.equal(result.state().done, false);
    assert.throws(() => result.query(), /Complete the function comparison/);
    result.step();
    assert.equal(result.state().done, true);
    assert.equal(result.counts.identical.groups, 1);
    assert.equal(result.counts.changed.groups, 1);
    const changed = result.query({ filter: 'changed' }).rows[0];
    assert.equal(changed.method, 'similarity');
    assert.equal(result.query({ query: '0x8000000000401020' }).total, 1);
    assert.equal(changed.similarity, 75);
    assert.equal(changed.moved, true);
    assert.equal(result.query({ filter: 'moved' }).total, 1);
    assert.equal(changed.a[0].address, hexAddress(fixture.base + 0x1010n));
    assert.equal(changed.b[0].address, hexAddress(fixture.base + 0x1020n));
    assert.notEqual(changed.a[0].exact, changed.b[0].exact);
    const relocation = nativeFingerprintFixture();
    const relocated = compare(await catalog(relocation.a), await catalog(relocation.b));
    assert.equal(relocated.counts.normalized.groups, 1);
    assert.equal(relocated.query({ method: 'normalized' }).rows[0].method, 'normalized');
});

test('Named bodies with changed encodings and named candidates with unavailable extents remain distinct', async () => {
    const fixture = nativeCompareFixture();
    const report = compare(await catalog(fixture.a), await catalog(fixture.b));
    const named = report.query({ query: 'DEFINED' }).rows[0];
    assert.equal(named.kind, 'changed');
    assert.equal(named.method, 'symbol');
    assert.equal(report.query({ query: '0x3008' }).total, 1);
    const noBody = report.query({ query: 'hidden' }).rows[0];
    assert.equal(noBody.kind, 'unverified');
    assert.equal(noBody.method, 'symbol');
    assert.equal(noBody.a[0].exact, null);
});

test('Unique symbols take precedence, conflicting evidence and duplicate body groups remain explicit', () => {
    const left = fakeCatalog([
        ['0x0010', ['same'], 'x', 'nx'], ['0x0020', ['changed'], 'y', 'ny'],
        ['0x0030', ['one', 'two'], 'z', 'nz'], ['0x0040', [], 'duplicate', 'nd'], ['0x0050', [], 'duplicate', 'nd'],
        ['0x0060', ['removed'], 'l', 'nl'], ['0x0070', ['rename'], 'e', 'ne']
    ]);
    const right = fakeCatalog([
        ['0x1010', ['same'], 'y', 'ny'], ['0x1020', ['changed'], 'x', 'nx'],
        ['0x1030', ['one'], 'z', 'nz'], ['0x1040', ['two'], 'w', 'nw'], ['0x1050', [], 'duplicate', 'nd'],
        ['0x1060', ['added'], 'r', 'nr'], ['0x1070', ['newname'], 'e', 'ne']
    ]);
    const result = compare(left, right);
    assert.equal(result.counts.changed.groups, 2);
    const same = result.query({ query: 'same' }).rows[0];
    assert.equal(same.method, 'symbol');
    assert.ok(same.conflicts.some(conflict => conflict.method === 'exact' && conflict.address === '0x1020'));
    assert.deepEqual(result.counts.ambiguous, { groups: 2, a: 3, b: 3 });
    const conflict = result.query({ query: 'one' }).rows[0];
    assert.equal(conflict.kind, 'ambiguous');
    assert.equal(conflict.aCount, 1);
    assert.equal(conflict.bCount, 2);
    assert.equal(result.query({ query: 'rename' }).rows[0].method, 'exact');
    assert.equal(result.counts['only-a'].groups, 1);
    assert.equal(result.counts['only-b'].groups, 1);
    const represented = result.export().rows;
    assert.equal(new Set(represented.flatMap(row => row.a.map(e => e.address))).size, left.symbols.extents.size);
    assert.equal(represented.flatMap(row => row.a).length, left.symbols.extents.size);
    assert.equal(represented.flatMap(row => row.b).length, right.symbols.extents.size);
});

test('Similarity uses mutual best and a margin, treats tied candidates as ambiguous and rejects weak evidence', () => {
    const left = fakeCatalog([
        ['0x10', [], 'a', 'na', [1,2,3,4,5,6,7,8]],
        ['0x20', [], 'b', 'nb', [101,102,103,104,105,106,107,108]],
        ['0x30', [], 'c', 'nc', [201,202,203,204,205,206,207,208]]
    ]);
    const right = fakeCatalog([
        ['0x100', [], 'd', 'nd', [1,2,3,4,5,6,9,10]],
        ['0x200', [], 'e', 'ne', [101,102,103,104,105,106,109,110]],
        ['0x300', [], 'f', 'nf', [101,102,103,104,105,106,111,112]],
        ['0x400', [], 'g', 'ng', [201,202,209,210,211,212,213,214]]
    ]);
    const report = compare(left, right);
    assert.equal(report.query({ method: 'similarity' }).total, 1);
    assert.equal(report.query({ method: 'similarity' }).rows[0].similarity, 75);
    const ambiguous = report.query({ filter: 'ambiguous' }).rows[0];
    assert.equal(ambiguous.suggestionCount, 2);
    assert.equal(ambiguous.bCount, 2);
    assert.equal(report.counts['only-a'].groups, 1);
    assert.equal(report.counts['only-b'].groups, 1);
    assert.equal(instructionSimilarity({ words: Uint32Array.of(1,1,2) }, { words: Uint32Array.of(1,2,2) }), 67);
});

test('Similarity work is resumable and candidate caps cannot silently produce a heuristic pair', () => {
    const left = fakeCatalog(Array.from({ length: 80 }, (_, i) => [`A${i}`, [], `a${i}`, `x${i}`, Array.from({ length: 8 }, (_, j) => i * 100 + j)]));
    const right = fakeCatalog(Array.from({ length: 80 }, (_, i) => [`B${i}`, [], `b${i}`, `y${i}`, Array.from({ length: 8 }, (_, j) => i * 100 + (j < 6 ? j : j + 2))]));
    const report = new NativeBatchDiff(left, right);
    assert.equal(report.state().similarityProcessed, 0);
    assert.equal(report.step().similarityProcessed, 32);
    assert.equal(report.state().done, false);
    report.step(); report.step();
    assert.equal(report.state().done, true);
    assert.equal(report.counts.changed.groups, 80);
    assert.equal(report.query().next, 32);
    assert.equal(report.query({ from: 64 }).rows.length, 16);
    assert.equal(report.query({ query: 'A79' }).total, 1);
    // Twelve low anchors arranged into six separate postings buckets. No
    // bucket by itself is saturated, but the union exceeds the candidate cap.
    const cappedA = fakeCatalog([['A', [], 'a', 'x', Array.from({ length: 12 }, (_, i) => i + 1)]]);
    const cappedB = fakeCatalog(Array.from({ length: 120 }, (_, i) => {
        const k = Math.floor(i / 20) * 2 + 1;
        return [`B${i}`, [], `b${i}`, `y${i}`, [k, k+1, ...Array.from({ length: 10 }, (_, j) => 1000 + i * 10 + j)]];
    }));
    const capped = compare(cappedA, cappedB);
    assert.equal(capped.state().candidateLimit, 1);
    assert.equal(capped.counts.changed.groups, 0);
    assert.equal(capped.counts['only-a'].groups, 1);
});

test('Global scoring exhaustion withholds even strong tentative automatic similarity pairs', () => {
    const left = fakeCatalog([['0SpecialA', [], 'special-a', 'sa', Array.from({ length: 12 }, (_, i) => 100 + i)],
        ...Array.from({ length: 2050 }, (_, i) => [`A${i}`, [], `a${i}`, `x${i}`, Array.from({ length: 12 }, (_, j) => j + 1)])]);
    const right = fakeCatalog([['0SpecialB', [], 'special-b', 'sb', [...Array.from({ length: 11 }, (_, i) => 100 + i), 112]],
        ...Array.from({ length: 64 }, (_, i) => [`B${i}`, [], `b${i}`, `y${i}`, [...Array.from({ length: 6 }, (_, j) => j + (i < 32 ? 1 : 7)), ...Array.from({ length: 6 }, (_, j) => 1000 + i * 6 + j)]])]);
    const report = compare(left, right);
    assert.equal(report.state().comparisonLimit, true);
    assert.ok(report.state().comparisons <= 131072);
    assert.equal(report.counts.changed.groups, 0);
    const special = report.query({ query: '0SpecialA' }).rows[0];
    assert.equal(special.kind, 'ambiguous');
    assert.equal(special.suggestions[0].similarity, 92);
});

test('Batch exports retain all groups and neutralize formula-like file and symbol names in CSV', () => {
    const a = fakeCatalog([['0x10', ['=HYPERLINK("x")'], 'same', 'norm']]);
    const b = fakeCatalog([['0x20', ['+formula'], 'same', 'norm']]);
    const report = { ...compare(a, b).export(), files: { a: '=file', b: 'b,c' } };
    assert.equal(report.rows.length, 1);
    assert.equal(report.rows[0].a[0].names[0], '=HYPERLINK("x")');
    const csv = batchDiffCsv(report);
    assert.ok(csv.includes('"\'=file"'));
    assert.ok(csv.includes('"\'=HYPERLINK(""x"")"'));
    assert.ok(csv.includes('"\'+formula"'));
    assert.ok(csv.includes('"b,c"'));
});
