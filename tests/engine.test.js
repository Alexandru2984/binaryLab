import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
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

test('maximum size and high unsigned 64-bit values', () => {
    const a = engine.upload(new Uint8Array(MAX_FILE_BYTES).fill(255));
    try {
        assert.equal(engine.uint(a, 0, 8, true), 0xffffffffffffffffn);
        assert.throws(() => engine.replace(a, 0, 0, Uint8Array.of(1)));
        assert.equal(engine.find(a, Uint8Array.of(255, 255), MAX_FILE_BYTES - 2, false), MAX_FILE_BYTES - 2);
    } finally { engine.free(a); }
});
