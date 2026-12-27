import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine, NOT_FOUND } from '../web/engine.js';
import { elfDynamicFixture, elfAddressFixture, wasmFixture } from './fixtures.js';

const wasm = await readFile(new URL('../dist/binarylab.wasm', import.meta.url));
const engine = new BinaryEngine((await WebAssembly.instantiate(wasm, {})).instance);

function scan(bytes, method = 'dynamic', settings) {
    const buffer = engine.upload(bytes);
    try { return engine[method](buffer, settings); }
    finally { engine.free(buffer); }
}

function all(bytes, method, settings = {}) {
    const entries = [];
    const warnings = new Set();
    let from = 0;
    do {
        const page = scan(bytes, method, { ...settings, from });
        entries.push(...page.entries);
        page.warnings.forEach(w => warnings.add(w));
        from = page.next;
    } while (from !== NOT_FOUND);
    return { entries, warnings: [...warnings] };
}

function checkRanges(page, length) {
    for (const entry of page.entries) {
        assert.ok(entry.record_offset + entry.record_length <= length);
        assert.ok(entry.target_offset + entry.target_length <= length);
    }
    if (page.interpreter_length) assert.ok(page.interpreter_offset + page.interpreter_length <= length);
}

test('PT_DYNAMIC dependencies, interpreter, paths, flags and pointers decode without section headers', () => {
    for (const wide of [false, true]) for (const little of [false, true]) {
        const { bytes, entries, base, word } = elfDynamicFixture(wide, little);
        const page = scan(bytes);
        assert.equal(page.format, 'ELF');
        assert.equal(page.total, entries.length);
        assert.equal(page.interpreter, '/lib/ld-test.so');
        assert.equal(page.interpreter_offset, 0x200);
        assert.deepEqual(page.warnings, []);
        const libraries = scan(bytes, 'dynamic', { category: 1 });
        assert.deepEqual(libraries.entries.map(e => e.detail), ['libone.so', 'libtwo.so', 'sample.so']);
        assert.equal(libraries.entries[0].target_offset, 0x1001);
        assert.equal(libraries.entries[0].target_length, 10);
        assert.equal(libraries.entries[0].record_length, word * 2);
        const paths = scan(bytes, 'dynamic', { category: 2 });
        assert.deepEqual(paths.entries.map(e => e.detail), ['$ORIGIN/lib:/opt/local', '/old/path']);
        const flags = scan(bytes, 'dynamic', { category: 4 });
        assert.deepEqual(flags.entries.map(e => e.detail), ['ORIGIN · BIND_NOW', 'NOW · PIE']);
        const pointer = page.entries.find(e => e.name === 'DT_STRTAB');
        assert.equal(BigInt(pointer.value), base + 0x1000n);
        assert.equal(pointer.target_offset, 0x1000);
        const unknown = page.entries.find(e => e.name === 'Unknown tag');
        assert.equal(BigInt(unknown.value), wide ? 0xfedcba9876543210n : 0xfedcba98n);
        assert.equal(unknown.target_length, 0);
        assert.equal(page.entries.at(-1).name, 'DT_NULL');
        checkRanges(page, bytes.length);
    }
});

test('dynamic tags page in file order and repeated dependencies remain distinct', () => {
    const { bytes } = elfDynamicFixture(true, true, { many: 70 });
    const first = scan(bytes, 'dynamic', { category: 1 });
    assert.equal(first.entries.length, 64);
    assert.notEqual(first.next, NOT_FOUND);
    const result = all(bytes, 'dynamic', { category: 1 });
    assert.equal(result.entries.length, 73);
    assert.deepEqual(result.warnings, []);
    assert.deepEqual(result.entries.slice(0, 3).map(e => e.detail), ['libone.so', 'libtwo.so', 'sample.so']);
    assert.equal(all(bytes, 'dynamic', { category: 1, query: 'libtwo' }).entries.length, 1);
    assert.equal(new Set(result.entries.map(e => e.record_offset)).size, 73);
});

test('sectionless dynamic symbols derive bounded counts from SysV, GNU hash or DT_SYMTABSZ', () => {
    for (const wide of [false, true]) for (const little of [false, true]) for (const hash of ['gnu', 'sysv', 'size']) {
        const { bytes, base } = elfDynamicFixture(wide, little, { hash });
        const page = scan(bytes, 'symbols');
        assert.deepEqual(page.warnings, []);
        assert.deepEqual(page.entries.map(e => e.name), ['external', 'defined', 'other']);
        assert.deepEqual(page.entries.map(e => e.category), [1, 2, 2]);
        assert.equal(page.entries[0].target_length, 0);
        assert.equal(BigInt(page.entries[1].value), base + 0x1a00n);
        assert.equal(page.entries[1].target_offset, 0x1a00);
        assert.equal(page.entries[1].target_length, 4);
        assert.equal(scan(bytes, 'symbols', { category: 1 }).entries.length, 1);
        checkRanges(page, bytes.length);
    }
});

test('sectionless REL, RELA, RELR and JMPREL preserve names, signed addends and target offsets', () => {
    for (const wide of [false, true]) for (const little of [false, true]) for (const overlap of [false, true]) {
        const { bytes, word, base } = elfDynamicFixture(wide, little, { overlap });
        const page = scan(bytes, 'relocations');
        assert.deepEqual(page.warnings, []);
        assert.equal(page.entries.length, overlap ? 7 : 8);
        const rela = page.entries[0];
        assert.equal(rela.table, 'DT_RELA');
        assert.equal(rela.symbol, 'external');
        assert.equal(rela.addend, '-7');
        assert.equal(rela.target_offset, 0x1a20);
        assert.equal(rela.target_length, 4);
        assert.equal(page.entries.find(e => e.table === 'DT_REL').addend, 'Implicit');
        assert.deepEqual(page.entries.filter(e => e.encoding === 'RELR').map(e => BigInt(e.address)),
            [base + 0x1a40n, base + 0x1a40n + BigInt(word), base + 0x1a40n + BigInt(word * 3)]);
        assert.equal(page.entries.filter(e => e.table === 'DT_JMPREL').length, overlap ? 0 : 1);
        assert.equal(new Set(page.entries.filter(e => e.encoding !== 'RELR').map(e => e.record_offset)).size, overlap ? 4 : 5);
        checkRanges(page, bytes.length);
    }
});

test('unavailable symbol counts do not prevent numeric relocation records', () => {
    const { bytes } = elfDynamicFixture(true, true, { hash: 'none' });
    const symbols = scan(bytes, 'symbols');
    assert.equal(symbols.entries.length, 0);
    assert.ok(symbols.warnings.some(w => w.includes('count is unavailable')));
    const relocations = scan(bytes, 'relocations');
    assert.equal(relocations.entries.length, 8);
    assert.equal(relocations.entries[0].symbol, '');
    assert.equal(relocations.entries[0].symbol_index, '1');
    assert.equal(relocations.entries[0].target_length, 4);
});

test('malformed dynamic metadata, hash chains and overlapping relocation tables stay bounded', () => {
    const missingNull = elfDynamicFixture();
    missingNull.write(0x300 + missingNull.dynamicLength - missingNull.word * 2, 0x1234, missingNull.word);
    assert.ok(scan(missingNull.bytes).warnings.some(w => w.includes('DT_NULL')));
    assert.equal(scan(missingNull.bytes, 'symbols').entries.length, 0);
    assert.equal(scan(missingNull.bytes, 'relocations').entries.length, 0);

    const badHash = elfDynamicFixture();
    badHash.write(0x1410 + badHash.word, 1, 4);
    assert.equal(scan(badHash.bytes, 'symbols').entries.length, 0);
    assert.ok(scan(badHash.bytes, 'symbols').warnings.some(w => w.includes('bucket')));

    const conflicting = elfDynamicFixture();
    const unknown = conflicting.entries.findIndex(([tag]) => tag === 0x70001234);
    conflicting.write(0x300 + unknown * conflicting.word * 2, 5, conflicting.word);
    conflicting.write(0x300 + unknown * conflicting.word * 2 + conflicting.word, conflicting.va(0x1100), conflicting.word);
    assert.ok(scan(conflicting.bytes).warnings.some(w => w.includes('Conflicting singleton')));
    assert.equal(scan(conflicting.bytes, 'dynamic', { category: 1 }).entries[0].target_length, 0);

    const overlap = elfDynamicFixture(true, true, { overlap: true });
    const plt = overlap.entries.findIndex(([tag]) => tag === 23);
    overlap.write(0x300 + plt * overlap.word * 2 + overlap.word, overlap.va(0x1601), overlap.word);
    const result = scan(overlap.bytes, 'relocations');
    assert.equal(result.entries.length, 7);
    assert.ok(result.warnings.some(w => w.includes('conflicting record layouts')));

    for (const bytes of [elfDynamicFixture().bytes, elfDynamicFixture(false, false).bytes]) {
        for (let length = 0; length < bytes.length; length += 53) {
            for (const method of ['dynamic', 'symbols', 'relocations']) checkRanges(scan(bytes.subarray(0, length), method), length);
        }
    }
    assert.equal(scan(wasmFixture).format, 'Raw');
    assert.equal(scan(elfAddressFixture().bytes).entries.length, 0);
});
