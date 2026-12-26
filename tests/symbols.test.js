import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine, NOT_FOUND } from '../web/engine.js';
import { elfSymbolFixture, peSymbolFixture, wasmSymbolFixture, wasmManyExportsFixture } from './fixtures.js';

const wasm = await readFile(new URL('../dist/binarylab.wasm', import.meta.url));
const engine = new BinaryEngine((await WebAssembly.instantiate(wasm, {})).instance);

function scan(bytes, settings) {
    const buffer = engine.upload(bytes);
    try { return engine.symbols(buffer, settings); }
    finally { engine.free(buffer); }
}

function verifyRanges(page, length) {
    for (const entry of page.entries) {
        assert.ok(entry.record_length > 0);
        assert.ok(entry.record_offset + entry.record_length <= length);
        if (entry.target_length) assert.ok(entry.target_offset + entry.target_length <= length);
    }
}

test('ELF32 and ELF64 symbols, both byte orders, relocatable and linked addresses', () => {
    for (const wide of [false, true]) for (const little of [false, true]) for (const relocatable of [false, true]) {
        const bytes = elfSymbolFixture(wide, little, relocatable, wide && little);
        const page = scan(bytes);
        assert.equal(page.format, 'ELF');
        assert.equal(page.entries.length, 8);
        assert.deepEqual(page.warnings, []);
        const external = page.entries.find(entry => entry.name === 'external');
        assert.equal(external.category, 1);
        assert.equal(external.target_length, 0);
        const defined = page.entries.find(entry => entry.name === 'defined');
        assert.equal(defined.category, 2);
        assert.equal(defined.target_offset, 1032);
        assert.equal(defined.target_length, 4);
        const hidden = page.entries.find(entry => entry.name === 'hidden');
        assert.equal(hidden.category, 3);
        assert.equal(hidden.target_offset, 1040);
        assert.equal(hidden.target_length, 1);
        assert.equal(page.entries.find(entry => entry.name === 'zero').target_length, 0);
        assert.equal(page.entries.find(entry => entry.name === 'tls').target_length, 0);
        assert.equal(page.entries.find(entry => entry.name === 'extended').target_offset, 1044);
        assert.equal(scan(bytes, { category: 1 }).entries.length, 1);
        assert.equal(scan(bytes, { query: '.symtab' }).entries.length, 3);
        verifyRanges(page, bytes.length);
    }
});

test('PE32 and PE32+ named imports, ordinal imports, aliases and forwarded exports', () => {
    for (const wide of [false, true]) {
        const bytes = peSymbolFixture(wide);
        const page = scan(bytes);
        assert.equal(page.format, 'PE');
        assert.equal(page.entries.length, 6);
        assert.deepEqual(page.warnings, []);
        const imports = scan(bytes, { category: 1 }).entries;
        assert.equal(imports.length, 2);
        assert.equal(imports[0].name, 'Imported');
        assert.equal(imports[0].module, 'LIB.dll');
        assert.equal(imports[0].detail, 'Hint 9');
        assert.equal(imports[0].target_length, wide ? 8 : 4);
        assert.equal(imports[1].name, 'Ordinal 42');
        const exports = scan(bytes, { category: 2 }).entries;
        assert.deepEqual(exports.map(entry => entry.name), ['Alpha', 'Alias', 'Forward', 'Ordinal 9']);
        assert.equal(exports[0].target_offset, 512 + 0x500);
        assert.equal(exports[0].target_offset, exports[1].target_offset);
        assert.ok(exports[2].detail.includes('Forwarder to OTHER.Run'));
        assert.equal(exports[2].target_offset, 512 + 0x1b0);
        assert.equal(scan(bytes, { query: 'LIB.dll' }).entries.length, 2);
        verifyRanges(page, bytes.length);
        bytes.writeUInt32LE(0, 512 + 0x300);
        assert.equal(scan(bytes, { category: 1 }).entries.length, 2, 'IAT fallback');
    }
});

test('WebAssembly linkage decodes all external kinds, UTF-8 names and function body offsets', () => {
    const bytes = wasmSymbolFixture();
    const page = scan(bytes);
    assert.equal(page.format, 'WASM');
    assert.equal(page.entries.length, 14);
    assert.deepEqual(page.warnings, []);
    const imports = scan(bytes, { category: 1 }).entries;
    assert.equal(imports.length, 8);
    assert.equal(imports.find(entry => entry.name === 'log').detail, 'Function · Type 0');
    assert.ok(imports.find(entry => entry.name === 'memory').detail.includes('Shared'));
    assert.ok(imports.find(entry => entry.name === 'wideMemory').detail.includes('64-bit'));
    assert.ok(imports.find(entry => entry.name === 'typedTable').detail.includes('ref null type 0'));
    assert.equal(scan(bytes, { query: 'módulo' }).entries[0].name, 'ação');
    const exports = scan(bytes, { category: 2 }).entries;
    assert.equal(exports.length, 6);
    const run = exports.find(entry => entry.name === 'run');
    assert.equal(run.value, 'Index 1');
    assert.equal(run.target_offset, bytes.length - 2);
    assert.equal(run.target_length, 2);
    assert.equal(exports.find(entry => entry.name === 'log').target_length, 0);
    verifyRanges(page, bytes.length);
});

test('symbol pagination and filtering find late entries without duplicates', () => {
    const bytes = wasmManyExportsFixture(140);
    const found = [];
    let from = 0;
    do {
        const page = scan(bytes, { from, category: 2 });
        assert.ok(page.entries.length <= 64);
        found.push(...page.entries.map(entry => entry.name));
        assert.ok(page.next === NOT_FOUND || page.next > from);
        from = page.next;
    } while (from !== NOT_FOUND);
    assert.equal(found.length, 140);
    assert.equal(new Set(found).size, 140);
    assert.deepEqual(scan(bytes, { query: 'symbol-139' }).entries.map(entry => entry.name), ['symbol-139']);
});

test('symbol scan rejects malformed ranges and bounds work on huge vectors', () => {
    for (const bytes of [elfSymbolFixture(), peSymbolFixture(), wasmSymbolFixture()]) {
        for (let length = 0; length < bytes.length; length += 7) verifyRanges(scan(bytes.subarray(0, length)), length);
    }
    const pe = peSymbolFixture();
    pe.writeUInt32LE(0, 512 + 0x100 + 28);
    assert.ok(scan(pe).warnings.some(message => message.includes('export address table')));
    const huge = wasmManyExportsFixture(131073, true);
    const bounded = scan(huge, { query: 'not-present' });
    assert.equal(bounded.entries.length, 0);
    assert.ok(bounded.warnings.some(message => message.includes('entry limit') || message.includes('131,072')));
});

test('actual BinaryLab WebAssembly exports match the platform module descriptors', async () => {
    const module = await WebAssembly.compile(wasm);
    const expected = WebAssembly.Module.exports(module).map(entry => entry.name);
    const page = scan(wasm, { category: 2 });
    assert.deepEqual(page.entries.map(entry => entry.name), expected);
    assert.ok(page.entries.find(entry => entry.name === 'bl_symbols').target_length > 0);
});
