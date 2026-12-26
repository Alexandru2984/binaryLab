import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine, MAX_FILE_BYTES } from '../web/engine.js';

const wasm = await readFile(new URL('../dist/binarylab.wasm', import.meta.url));
const engine = new BinaryEngine((await WebAssembly.instantiate(wasm, {})).instance);

function compare(left, right) {
    const a = engine.upload(left);
    const b = engine.upload(right);
    try { return engine.align(a, b); }
    finally { engine.free(a); engine.free(b); }
}

function verifyAlignment(a, b, result) {
    let ai = 0;
    let bi = 0;
    let matched = 0;
    const rebuilt = [];
    assert.ok(result.hunks.length <= 4096);
    for (const hunk of result.hunks) {
        const { a_offset, a_length, b_offset, b_length } = hunk;
        assert.ok(a_length > 0 || b_length > 0);
        assert.ok(a_offset >= ai && b_offset >= bi);
        assert.ok(a_offset + a_length <= a.length && b_offset + b_length <= b.length);
        const left = a.subarray(ai, a_offset);
        const right = b.subarray(bi, b_offset);
        assert.deepEqual(left, right, 'Aligned unchanged gaps must be byte-identical.');
        matched += left.length;
        rebuilt.push(left, b.subarray(b_offset, b_offset + b_length));
        ai = a_offset + a_length;
        bi = b_offset + b_length;
    }
    const tail = a.subarray(ai);
    assert.deepEqual(tail, b.subarray(bi));
    matched += tail.length;
    rebuilt.push(tail);
    assert.equal(result.matched, matched);
    assert.deepEqual(Buffer.concat(rebuilt), b, 'Applying all hunks must reproduce the target.');
}

function randomGenerator(seed) {
    return length => Buffer.from(Array.from({ length }, () => {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return seed >>> 24;
    }));
}

test('alignment handles empty files, identical bytes and pure insertions or deletions', () => {
    const cases = [
        [Buffer.alloc(0), Buffer.alloc(0)],
        [Buffer.from('abc'), Buffer.from('abc')],
        [Buffer.alloc(0), Buffer.from('abc')],
        [Buffer.from('abc'), Buffer.alloc(0)],
        [Buffer.from('abc'), Buffer.from('abXYZc')],
        [Buffer.from('abXYZc'), Buffer.from('abc')],
        [Buffer.from('abc'), Buffer.from('abcXYZ')]
    ];
    for (const [a, b] of cases) {
        const result = compare(a, b);
        assert.equal(result.limited, false);
        assert.equal(result.hunks.length, a.equals(b) ? 0 : 1);
        verifyAlignment(a, b, result);
    }
    assert.deepEqual(compare(Buffer.from('abc'), Buffer.from('abXYZc')).hunks,
        [{ a_offset: 2, a_length: 0, b_offset: 2, b_length: 3 }]);
});

test('exact small gaps separate nearby insertions, deletions and replacements', () => {
    const a = Buffer.from('abcdef');
    const b = Buffer.from('abXcdeYf');
    const result = compare(a, b);
    assert.deepEqual(result.hunks, [
        { a_offset: 2, a_length: 0, b_offset: 2, b_length: 1 },
        { a_offset: 5, a_length: 0, b_offset: 6, b_length: 1 }
    ]);
    verifyAlignment(a, b, result);
    const reverse = compare(b, a);
    assert.ok(reverse.hunks.every(hunk => hunk.b_length === 0));
    verifyAlignment(b, a, reverse);
    const mixed = Buffer.from('abXdeZhi');
    const original = Buffer.from('abcdefghi');
    verifyAlignment(original, mixed, compare(original, mixed));
});

test('large internal insertions resynchronize with later replacements and deletions', () => {
    const random = randomGenerator(481);
    const a = random(20000);
    const inserted = random(15000);
    const replacement = random(7);
    const b = Buffer.concat([
        a.subarray(0, 1000), inserted, a.subarray(1000, 8000), replacement,
        a.subarray(8007, 12000), a.subarray(12300)
    ]);
    const result = compare(a, b);
    verifyAlignment(a, b, result);
    assert.deepEqual(result.hunks, [
        { a_offset: 1000, a_length: 0, b_offset: 1000, b_length: 15000 },
        { a_offset: 8000, a_length: 7, b_offset: 23000, b_length: 7 },
        { a_offset: 12000, a_length: 300, b_offset: 27000, b_length: 0 }
    ]);
    assert.equal(result.limited, false);
});

test('aligned ranges reconstruct randomized edit sequences and unrelated data', () => {
    const random = randomGenerator(831);
    let seed = 193;
    function next(max) {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return seed % max;
    }
    for (let i = 0; i < 180; i++) {
        const a = random(next(2048));
        let b = Buffer.from(a);
        for (let edit = 0; edit < 5; edit++) {
            const offset = next(b.length + 1);
            const removed = next(Math.min(140, b.length - offset) + 1);
            b = Buffer.concat([b.subarray(0, offset), random(next(140)), b.subarray(offset + removed)]);
        }
        verifyAlignment(a, b, compare(a, b));
    }
    const a = Buffer.alloc(2 * 1024 * 1024, 0x55);
    const b = Buffer.alloc(a.length, 0xaa);
    const result = compare(a, b);
    assert.equal(result.hunks.length, 1);
    verifyAlignment(a, b, result);
});

test('alignment bounds highly fragmented changes while retaining an exact transformation', () => {
    const a = randomGenerator(830)(17 * 5000);
    const b = Buffer.from(a);
    for (let i = 0; i < b.length; i += 17) b[i] ^= 0xff;
    const result = compare(a, b);
    assert.equal(result.hunks.length, 4096);
    assert.equal(result.limited, true);
    verifyAlignment(a, b, result);
});

test('alignment supports 64 MiB buffers and applying an individual hunk', () => {
    const a = engine.allocate(MAX_FILE_BYTES);
    const b = engine.allocate(MAX_FILE_BYTES);
    try {
        engine.view(a).fill(0xa5);
        engine.view(b).fill(0xa5);
        engine.view(b)[MAX_FILE_BYTES - 2] = 0x42;
        const result = engine.align(a, b);
        assert.deepEqual(result.hunks, [
            { a_offset: MAX_FILE_BYTES - 2, a_length: 1, b_offset: MAX_FILE_BYTES - 2, b_length: 1 }
        ]);
        assert.equal(result.matched, MAX_FILE_BYTES - 1);
        const change = result.hunks[0];
        const updated = engine.replace(a, change.a_offset, change.a_length, engine.read(b, change.b_offset, change.b_length));
        assert.equal(updated.ptr, a.ptr);
        assert.deepEqual(engine.align(updated, b), { hunks: [], matched: MAX_FILE_BYTES, limited: false });
    } finally { engine.free(a); engine.free(b); }
});
