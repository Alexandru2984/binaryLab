import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { BinaryEngine, NOT_FOUND, MAX_FILE_BYTES } from '../web/engine.js';
import { elfFixture, peFixture, wasmFixture } from './fixtures.js';

const wasm = await readFile(new URL('../dist/binarylab.wasm', import.meta.url));
const module = await WebAssembly.compile(wasm);
const engine = new BinaryEngine(await WebAssembly.instantiate(module, {}));

function inspect(bytes) {
    const buffer = engine.upload(bytes);
    try { return engine.inspect(buffer); }
    finally { engine.free(buffer); }
}

test('standalone Blood module has no host imports', () => {
    assert.deepEqual(WebAssembly.Module.imports(module), []);
});

test('ELF32 and ELF64 sections, both byte orders', () => {
    for (const wide of [false, true]) for (const little of [false, true]) {
        const result = inspect(elfFixture(wide, little));
        assert.equal(result.format, 'ELF');
        assert.equal(result.warnings.length, 0);
        const text = result.regions.find(region => region.name === '.text');
        assert.equal(text.offset, 400);
        assert.equal(text.length, 4);
        assert.equal(result.fields.find(field => field.name === 'Entry point').value, wide ? '0x0000000000001234' : '0x00001234');
    }
});

test('PE32 and PE32+ headers and section table', () => {
    for (const wide of [false, true]) {
        const result = inspect(peFixture(wide));
        assert.equal(result.format, 'PE');
        assert.equal(result.warnings.length, 0);
        assert.equal(result.regions.find(region => region.name === '.text').offset, 400);
        assert.equal(result.fields.find(field => field.name === 'Image base').value, wide ? '0x0000000140000000' : '0x00400000');
    }
});

test('WASM custom section and invalid length', () => {
    const result = inspect(wasmFixture);
    assert.equal(result.format, 'WASM');
    assert.equal(result.regions[1].name, 'Custom: foo');
    assert.equal(result.regions[2].name, 'Type');
    assert.ok(inspect(Uint8Array.from([...wasmFixture.slice(0, 8), 1, 0x80, 0x80, 0x80, 0x80, 0x10])).warnings.length);
});

test('truncated and malformed data never expose invalid file ranges', () => {
    for (const data of [elfFixture(), peFixture(), wasmFixture]) {
        for (let length = 0; length < data.length; length++) {
            const result = inspect(data.subarray(0, length));
            for (const field of result.fields) assert.ok(field.offset + field.length <= length);
            for (const region of result.regions) if (region.selectable) assert.ok(region.offset + region.length <= length);
        }
    }
    let seed = 193;
    for (let i = 0; i < 250; i++) {
        const bytes = new Uint8Array(i);
        for (let j = 0; j < bytes.length; j++) {
            seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
            bytes[j] = seed >>> 24;
        }
        bytes.set([Uint8Array.of(0x7f, 69, 76, 70), Uint8Array.of(77, 90), Uint8Array.of(0, 97, 115, 109)][i % 3].subarray(0, i));
        const result = inspect(bytes);
        for (const region of result.regions) if (region.selectable) assert.ok(region.offset + region.length <= bytes.length);
    }
});

test('search, numeric values and bounded edits', () => {
    let a = engine.upload(Uint8Array.of(1, 2, 3, 1, 2, 255));
    try {
        assert.equal(engine.find(a, Uint8Array.of(1, 2), 0, false), 0);
        assert.equal(engine.find(a, Uint8Array.of(1, 2), 6, true), 3);
        assert.equal(engine.find(a, Uint8Array.of(3, 4), 0, false), NOT_FOUND);
        assert.equal(engine.uint(a, 0, 2, true), 513n);
        assert.equal(engine.uint(a, 0, 2, false), 258n);
        assert.equal(engine.uint(a, 5, 2, true), null);
        a = engine.replace(a, 1, 2, Uint8Array.of(9, 8, 7));
        assert.deepEqual([...engine.read(a)], [1, 9, 8, 7, 1, 2, 255]);
        a = engine.replace(a, 0, 1, Uint8Array.of(4));
        assert.equal(engine.read(a)[0], 4);
        a = engine.replace(a, 1, 3, new Uint8Array());
        assert.deepEqual([...engine.read(a)], [4, 1, 2, 255]);
        assert.throws(() => engine.replace(a, 4, 1, Uint8Array.of(0)));
        a = engine.replace(a, 0, 4, new Uint8Array());
        assert.equal(a.length, 0);
        a = engine.replace(a, 0, 0, Uint8Array.of(42));
        assert.deepEqual([...engine.read(a)], [42]);
    } finally { engine.free(a); }
});

test('positional comparison handles unequal sizes and complete ranges', () => {
    const a = engine.upload(Uint8Array.of(0, 1, 2, 3, 4, 5));
    const b = engine.upload(Uint8Array.of(9, 8, 2, 3, 8, 5, 0));
    try {
        assert.equal(engine.diffCount(a, b), 4);
        assert.deepEqual(engine.diffRun(a, b, 0, false, false), { start: 0, end: 2 });
        assert.deepEqual(engine.diffRun(a, b, 0, false, true), { start: 4, end: 5 });
        assert.deepEqual(engine.diffRun(a, b, 6, true, true), { start: 4, end: 5 });
        assert.deepEqual(engine.diffRun(a, b, 6, false, false), { start: 6, end: 7 });
        assert.equal(engine.diffRun(a, b, 0, true, true), null);
    } finally { engine.free(a); engine.free(b); }
});

test('maximum size and high unsigned 64-bit values', async () => {
    const a = engine.upload(new Uint8Array(MAX_FILE_BYTES).fill(255));
    try {
        assert.equal(engine.uint(a, 0, 8, true), 0xffffffffffffffffn);
        assert.throws(() => engine.replace(a, 0, 0, Uint8Array.of(1)));
        assert.equal(engine.find(a, Uint8Array.of(255, 255), MAX_FILE_BYTES - 2, false), MAX_FILE_BYTES - 2);
        const profile = await engine.profile(a);
        assert.equal(profile.counts[255], MAX_FILE_BYTES);
        assert.equal(profile.entropy, 0);
        assert.equal(profile.blocks.length, 128);
        assert.equal(profile.blocks.at(-1).offset + profile.blocks.at(-1).length, MAX_FILE_BYTES);
        assert.deepEqual(engine.strings(a), { strings: [], next_offset: MAX_FILE_BYTES });
        engine.view(a).fill(65);
        const largeString = engine.strings(a);
        assert.equal(largeString.strings.length, 1);
        assert.equal(largeString.strings[0].length, MAX_FILE_BYTES);
        assert.equal(largeString.strings[0].preview.length, 160);
    } finally { engine.free(a); }
});

test('byte distribution, precise block entropy and SHA-256', async () => {
    const bytes = Uint8Array.from({ length: 4096 + 257 }, (_, i) => i < 4096 ? i % 256 : 0);
    const buffer = engine.upload(bytes);
    try {
        const profile = await engine.profile(buffer);
        assert.equal(profile.length, bytes.length);
        assert.equal(profile.counts.length, 256);
        assert.equal(profile.counts[0], 16 + 257);
        assert.ok(profile.counts.slice(1).every(count => count === 16));
        assert.equal(profile.counts.reduce((sum, count) => sum + count, 0), bytes.length);
        assert.deepEqual(profile.blocks, [{ offset: 0, length: 4096, entropy: 8 }, { offset: 4096, length: 257, entropy: 0 }]);
        assert.equal(profile.sha256, createHash('sha256').update(bytes).digest('hex'));
    } finally { engine.free(buffer); }
    const empty = engine.upload(new Uint8Array());
    try {
        const profile = await engine.profile(empty);
        assert.equal(profile.entropy, 0);
        assert.equal(profile.blocks.length, 0);
        assert.ok(profile.counts.every(count => count === 0));
        assert.equal(profile.sha256, createHash('sha256').digest('hex'));
    } finally { engine.free(empty); }
});

test('ASCII and unaligned UTF-16 strings, bounded filtering and previews', () => {
    const bytes = Buffer.concat([
        Buffer.from([255]), Buffer.from('Hello <world>'), Buffer.from([255]),
        Buffer.from('Wide LE', 'utf16le'), Buffer.from([255, 255, 255]),
        Buffer.from('Wide BE', 'utf16le').swap16(), Buffer.from([255]),
        Buffer.from('A'.repeat(500) + 'FINDME' + 'Z'.repeat(500))
    ]);
    const buffer = engine.upload(bytes);
    try {
        const ascii = engine.strings(buffer);
        assert.equal(ascii.strings[0].offset, 1);
        assert.equal(ascii.strings[0].preview, 'Hello <world>');
        assert.equal(ascii.strings.at(-1).length, 1006);
        assert.ok(ascii.strings.at(-1).preview.length <= 160);
        const little = engine.strings(buffer, { encoding: 1, query: 'Wide LE' });
        assert.equal(little.strings.length, 1);
        assert.equal(little.strings[0].offset, 15);
        assert.equal(little.strings[0].length, 14);
        const big = engine.strings(buffer, { encoding: 2, query: 'Wide BE' });
        assert.equal(big.strings.length, 1);
        assert.equal(big.strings[0].preview, 'Wide BE');
        const late = engine.strings(buffer, { query: 'FINDME' });
        assert.equal(late.strings.length, 1);
        assert.ok(late.strings[0].preview.includes('FINDME'));
        assert.ok(late.strings[0].preview_offset > late.strings[0].offset);
        assert.equal(engine.strings(buffer, { query: 'findme' }).strings.length, 0);
        assert.equal(engine.strings(buffer, { minimum: 256 }).strings.length, 1);
        assert.throws(() => engine.strings(buffer, { minimum: 1 }), /Invalid/);
        assert.throws(() => engine.strings(buffer, { query: 'é' }), /ASCII/);
    } finally { engine.free(buffer); }
});

test('string pagination returns each match once and resumes at its exact file offset', () => {
    const bytes = Buffer.from(Array.from({ length: 130 }, (_, i) => 'record-' + String(i).padStart(3, '0')).join('\0'));
    const buffer = engine.upload(bytes);
    try {
        const found = [];
        let offset = 0;
        while (offset < bytes.length) {
            const page = engine.strings(buffer, { offset });
            assert.ok(page.strings.length <= 64);
            assert.ok(page.next_offset > offset);
            found.push(...page.strings);
            offset = page.next_offset;
        }
        assert.equal(found.length, 130);
        assert.equal(new Set(found.map(match => match.offset)).size, 130);
        for (const [i, match] of found.entries()) {
            assert.equal(match.offset, i * 11);
            assert.equal(match.preview, 'record-' + String(i).padStart(3, '0'));
        }
        const filtered = engine.strings(buffer, { query: 'record-129' });
        assert.equal(filtered.strings[0].offset, 129 * 11);
        assert.equal(filtered.next_offset, bytes.length);
    } finally { engine.free(buffer); }
});
