import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine, MAX_FILE_BYTES, MAX_MASKED_BYTES, MAX_BATCH_MATCHES, NOT_FOUND } from '../web/engine.js';
import { parseHex, parseSearchPattern, parseReplacement } from '../web/patterns.js';

const wasm = await readFile(new URL('../dist/binarylab.wasm', import.meta.url));
const engine = new BinaryEngine((await WebAssembly.instantiate(wasm, {})).instance);

function scan(data, needle, masks, options) {
    const buffer = engine.upload(data);
    try { return engine.scanMatches(buffer, needle, masks, options); }
    finally { engine.free(buffer); }
}

function reference(data, needle, masks, from, reverse, overlap) {
    const offsets = [];
    if (!needle.length || needle.length > data.length) return offsets;
    let at = reverse ? Math.min(from, data.length - needle.length) : from;
    while (at >= 0 && at + needle.length <= data.length) {
        const match = needle.every((byte, i) => {
            const mask = masks.length ? masks[i] : 255;
            return (data[at + i] & mask) === (byte & mask);
        });
        if (match) offsets.push(at);
        at += (reverse ? -1 : 1) * (match && !overlap ? needle.length : 1);
    }
    return offsets;
}

test('search parser supports full-byte and nibble wildcards without weakening edit parsing', () => {
    const { needle, masks } = parseSearchPattern('DE AD ?? B? ?f', 'hex');
    assert.deepEqual([...needle], [0xde, 0xad, 0, 0xb0, 0x0f]);
    assert.deepEqual([...masks], [255, 255, 0, 240, 15]);
    assert.deepEqual([...parseSearchPattern('AB CD', 'hex').masks], []);
    assert.deepEqual([...parseSearchPattern('é', 'text').needle], [0xc3, 0xa9]);
    assert.throws(() => parseHex('DE ??'), /complete hexadecimal/);
    assert.throws(() => parseSearchPattern('A??', 'hex'), /byte pairs/);
    assert.throws(() => parseSearchPattern('??'.repeat(MAX_MASKED_BYTES + 1), 'hex'), /256 bytes/);
    assert.throws(() => parseReplacement('', 'text'), /Delete matches/);
    assert.deepEqual([...parseReplacement('', 'delete')], []);
    assert.deepEqual([...parseReplacement('AB CD', 'hex')], [0xab, 0xcd]);
});

test('masked next and previous search and match-page continuation', () => {
    const data = Uint8Array.of(0xab, 0x1f, 0xab, 0x2f, 0xae, 0x5f, 0x11);
    const { needle, masks } = parseSearchPattern('A? ?F', 'hex');
    const page = scan(data, needle, masks, { countAll: true, limit: 2 });
    assert.deepEqual([...page.offsets], [0, 2]);
    assert.equal(page.total, 3);
    assert.equal(page.next, 4);
    assert.deepEqual([...scan(data, needle, masks, { from: page.next }).offsets], [4]);
    const buffer = engine.upload(data);
    try {
        assert.equal(engine.findPattern(buffer, needle, masks, 1, false), 2);
        assert.equal(engine.findPattern(buffer, needle, masks, data.length, true), 4);
        assert.equal(engine.findPattern(buffer, needle, masks, 3, true), 2);
        assert.equal(engine.findPattern(buffer, needle, masks, -1, true), NOT_FOUND);
    } finally { engine.free(buffer); }
});

test('exact and masked scans match a reference in both directions and overlap modes', () => {
    let seed = 113;
    function random(max) {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return (seed >>> 16) % max;
    }
    for (let i = 0; i < 180; i++) {
        const data = Uint8Array.from({ length: random(256) }, () => random(8) * 17);
        const length = 1 + random(24);
        const needle = Uint8Array.from({ length }, () => random(8) * 17);
        const masks = i % 3 === 0 ? new Uint8Array() : Uint8Array.from({ length }, () => [0, 15, 240, 255][random(4)]);
        const from = random(data.length + 1);
        for (const reverse of [false, true]) for (const overlap of [false, true]) {
            const expected = reference(data, needle, masks, from, reverse, overlap);
            const actual = scan(data, needle, masks, { from, reverse, overlap, countAll: true, limit: 7 });
            assert.deepEqual([...actual.offsets], expected.slice(0, 7));
            assert.equal(actual.total, expected.length);
            assert.equal(actual.next, expected[7] ?? NOT_FOUND);
        }
    }
});

test('masked matching crosses 64-bit state boundaries up to the 256-byte pattern limit', () => {
    for (const length of [64, 65, 128, 129, 256]) {
        const needle = Uint8Array.from({ length }, (_, i) => (i * 43 + 11) % 256);
        const masks = Uint8Array.from({ length }, (_, i) => [255, 240, 15, 0][i % 4]);
        const data = new Uint8Array(length * 3 + 20).fill(0xff);
        data.set(needle, 3);
        data.set(needle, length + 11);
        for (const reverse of [false, true]) {
            const from = reverse ? data.length : 0;
            const expected = reference(data, needle, masks, from, reverse, true);
            assert.deepEqual([...scan(data, needle, masks, { from, reverse, countAll: true }).offsets], expected);
        }
    }
});

test('large repetitive exact patterns count overlapping matches in linear time', () => {
    const length = 1024 * 1024;
    const source = engine.upload(new Uint8Array(length * 2).fill(65));
    const needle = new Uint8Array(length).fill(65);
    const masks = new Uint8Array();
    try {
        const all = engine.scanMatches(source, needle, masks, { countAll: true, limit: 2 });
        assert.equal(all.total, length + 1);
        assert.deepEqual([...all.offsets], [0, 1]);
        assert.equal(all.next, 2);
        const nonOverlapping = engine.scanMatches(source, needle, masks, { countAll: true, overlap: false, limit: 2 });
        assert.deepEqual([...nonOverlapping.offsets], [0, length]);
        assert.equal(nonOverlapping.total, 2);
        const reverse = engine.scanMatches(source, needle, masks, { from: source.length, reverse: true, limit: 2 });
        assert.deepEqual([...reverse.offsets], [length, length - 1]);
        assert.equal(reverse.next, length - 2);
    } finally { engine.free(source); }
});

test('64 MiB all-wildcard and partial-wildcard result counts stay bounded', () => {
    const buffer = engine.allocate(MAX_FILE_BYTES);
    try {
        engine.view(buffer).fill(0xa5);
        const wildcard = parseSearchPattern('?? ??', 'hex');
        const result = engine.scanMatches(buffer, wildcard.needle, wildcard.masks, { countAll: true, limit: 2 });
        assert.equal(result.total, MAX_FILE_BYTES - 1);
        assert.deepEqual([...result.offsets], [0, 1]);
        assert.equal(result.next, 2);
        const partial = parseSearchPattern('A?', 'hex');
        const masked = engine.scanMatches(buffer, partial.needle, partial.masks, { countAll: true, limit: 0 });
        assert.equal(masked.total, MAX_FILE_BYTES);
        assert.equal(masked.next, 0);
        const exact = engine.scanMatches(buffer, Uint8Array.of(0xa5), new Uint8Array(), { countAll: true, limit: 1 });
        assert.equal(exact.total, MAX_FILE_BYTES);
        assert.equal(exact.next, 1);
    } finally { engine.free(buffer); }
});

test('batch replacement supports resizing and reversing adjacent deletions', () => {
    const original = Buffer.from('abXXcdXXef');
    const source = engine.upload(original);
    let next;
    let restored;
    try {
        next = engine.replaceMany(source, Uint32Array.of(2, 6), 2, 3, Buffer.from('YYY'), true);
        assert.equal(Buffer.from(engine.read(next)).toString(), 'abYYYcdYYYef');
        assert.deepEqual(Buffer.from(engine.read(source)), original);
        restored = engine.replaceMany(next, Uint32Array.of(2, 7), 3, 2, Buffer.from('XXXX'), false);
        assert.deepEqual(Buffer.from(engine.read(restored)), original);
    } finally { engine.free(restored); engine.free(next); engine.free(source); }

    const adjacent = engine.upload(Buffer.from('ABCD'));
    try {
        next = engine.replaceMany(adjacent, Uint32Array.of(0, 2), 2, 0, new Uint8Array(), true);
        assert.equal(next.length, 0);
        restored = engine.replaceMany(next, Uint32Array.of(0, 0), 0, 2, Buffer.from('ABCD'), false);
        assert.equal(Buffer.from(engine.read(restored)).toString(), 'ABCD');
    } finally { engine.free(restored); engine.free(next); engine.free(adjacent); }
});

test('batch replacement rejects invalid ranges and limits without modifying input', () => {
    const original = Buffer.from('abcdefgh');
    const source = engine.upload(original);
    try {
        assert.throws(() => engine.replaceMany(source, Uint32Array.of(2, 3), 2, 1, Buffer.from('X'), true), /rejected/);
        assert.throws(() => engine.replaceMany(source, Uint32Array.of(7), 2, 1, Buffer.from('X'), true), /rejected/);
        assert.throws(() => engine.replaceMany(source, Uint32Array.of(2), 1, 2, Buffer.from('X'), true), /rejected/);
        assert.throws(() => engine.replaceMany(source, new Uint32Array(MAX_BATCH_MATCHES + 1), 0, 1, Buffer.from('X'), true), /limits/);
        assert.deepEqual(Buffer.from(engine.read(source)), original);
    } finally { engine.free(source); }
});
