import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeSymbolIndex, nativeDisassemble, hexAddress } from '../web/native-engine.js';
import { NativeCodeIndex } from '../web/native-index.js';
import { NativeFingerprintCatalog, fingerprintQuery } from '../web/native-fingerprints.js';
import { elfUnwindFixture } from './fixtures.js';

const engine = new BinaryEngine((await WebAssembly.instantiate(await readFile(new URL('../dist/binarylab.wasm', import.meta.url)), {})).instance);
const decoder = new NativeDecoder((await WebAssembly.instantiate(await readFile(new URL('../dist/native-code.wasm', import.meta.url)), {})).instance);

function report(bytes) {
    const b = engine.upload(bytes);
    try { return engine.nativeUnwindFunctions(b); }
    finally { engine.free(b); }
}
function bounds(result) { return result.entries.map(e => [e.begin_va, e.target_length]); }
const expected = fixture => fixture.records.map(e => [hexAddress(e.begin), e.length]);

test('ELF FDEs recover exact 64-bit bounds through named sections and sectionless GNU unwind headers', () => {
    for (const sectionless of [false, true]) {
        const fixture = elfUnwindFixture({ sectionless });
        const result = report(fixture.bytes);
        assert.equal(result.source, sectionless ? 'PT_GNU_EH_FRAME' : '.eh_frame');
        assert.deepEqual(result.warnings, []);
        assert.deepEqual(bounds(result), expected(fixture));
        assert.deepEqual(result.entries.map(e => e.target_offset), [0x210, 0x230]);
        assert.deepEqual(result.entries.map(e => e.record_offset), fixture.records.map(e => e.offset));
        assert.ok(result.entries.every(e => e.cie_offset === fixture.frameOffset));
    }
});

test('Unwind encodings support fixed-width and LEB representations, extended records and CIE versions', () => {
    for (const settings of [
        { encoding: 0x1a }, { encoding: 0x1c, extended: true }, { encoding: 0x19 },
        { encoding: 0x04, version: 3 }, { encoding: 0x01, version: 4 }, { encoding: 0x09 },
        { augmented: false, encoding: 0, extended: true }
    ]) {
        const fixture = elfUnwindFixture(settings);
        const result = report(fixture.bytes);
        assert.deepEqual(bounds(result), expected(fixture), JSON.stringify(settings));
        assert.deepEqual(result.warnings, []);
    }
});

test('Sectionless search tables corroborate actual record offsets and initial addresses', () => {
    const fixture = elfUnwindFixture({ sectionless: true });
    const { bytes, tableStart, records } = fixture;
    bytes.writeInt32LE(bytes.readInt32LE(tableStart) + 1, tableStart);
    let result = report(bytes);
    assert.deepEqual(bounds(result), expected(fixture).slice(1));
    assert.ok(result.warnings.some(w => w.includes('disagrees with its FDE')));
    bytes.writeInt32LE(bytes.readInt32LE(tableStart) - 1, tableStart);
    bytes.writeInt32LE(records[0].offset - fixture.headerOffset + 1, tableStart + 4);
    result = report(bytes);
    assert.deepEqual(bounds(result), expected(fixture).slice(1));
    assert.ok(result.warnings.some(w => w.includes('no verified FDE record')));
    bytes.writeUInt32LE(0xffffffff, fixture.headerOffset + 8);
    assert.ok(report(bytes).warnings.some(w => w.includes('16,384')));
});

test('Sectionless frames without a search table require a verified terminator', () => {
    const fixture = elfUnwindFixture({ sectionless: true, headerTable: false });
    assert.deepEqual(bounds(report(fixture.bytes)), expected(fixture));
    fixture.bytes.fill(0xff, fixture.terminator, 0x800);
    const result = report(fixture.bytes);
    assert.equal(result.entries.length, 0);
    assert.ok(result.warnings.some(w => w.includes('no verified terminator')));
});

test('Malformed CIE links, unsupported encodings, truncated records and ambiguous executable backing are rejected', () => {
    const fixture = elfUnwindFixture();
    const { bytes, records } = fixture;
    bytes.writeUInt32LE(0xffffffff, records[0].idOffset);
    let result = report(bytes);
    assert.deepEqual(bounds(result), expected(fixture).slice(1));
    assert.ok(result.warnings.some(w => w.includes('invalid bounds')));
    const truncated = elfUnwindFixture({ extended: true });
    truncated.bytes.writeBigUInt64LE(0xffffffffffffffffn, truncated.records[0].offset + 4);
    result = report(truncated.bytes);
    assert.equal(result.entries.length, 0);
    assert.ok(result.warnings.some(w => w.includes('truncated or malformed')));
    const indirect = elfUnwindFixture({ encoding: 0x1b });
    indirect.bytes[indirect.frameOffset + 16] = 0x9b; // indirect FDE initial locations require runtime data
    assert.equal(report(indirect.bytes).entries.length, 0);
    const overlapping = elfUnwindFixture();
    overlapping.bytes.writeUInt16LE(4, 56);
    overlapping.program(3, 1, 4, 0, overlapping.records[0].begin + 2n, 0, 2);
    assert.deepEqual(bounds(report(overlapping.bytes)), expected(overlapping).slice(1));
    const nonExecutable = elfUnwindFixture();
    nonExecutable.bytes.writeUInt32LE(4, 64 + 4);
    assert.equal(report(nonExecutable.bytes).entries.length, 0);
});

test('Conflicting unwind sizes do not overrule verified symbol extents or choose between ambiguous FDEs', () => {
    const fixture = elfUnwindFixture();
    const { bytes, records } = fixture;
    bytes.writeUInt16LE(7, 60);
    // Add a minimal string/symbol table with one function whose declared size
    // is shorter than its FDE, leaving the other unwind function unnamed.
    const strings = 0x900 + 5 * 64, symbols = strings + 64;
    bytes.writeUInt32LE(3, strings + 4);
    bytes.writeBigUInt64LE(0xb00n, strings + 24);
    bytes.writeBigUInt64LE(8n, strings + 32);
    bytes.set(Buffer.from('\0named\0'), 0xb00);
    bytes.writeUInt32LE(2, symbols + 4);
    bytes.writeBigUInt64LE(0xb40n, symbols + 24);
    bytes.writeBigUInt64LE(48n, symbols + 32);
    bytes.writeUInt32LE(5, symbols + 40);
    bytes.writeBigUInt64LE(24n, symbols + 56);
    bytes.writeUInt32LE(1, 0xb58);
    bytes[0xb5c] = 0x12;
    bytes.writeUInt16LE(2, 0xb5e);
    bytes.writeBigUInt64LE(records[0].begin, 0xb60);
    bytes.writeBigUInt64LE(5n, 0xb68);
    const b = engine.upload(bytes);
    try {
        const layout = nativeLayout(engine, b), index = nativeSymbolIndex(engine, b, layout);
        assert.deepEqual(index.extents.get(hexAddress(records[0].begin)), { length: 5, source: 'ELF symbol' });
        assert.ok(index.warnings.some(w => w.includes('symbol bounds are retained')));
        assert.equal(index.extents.get(hexAddress(records[1].begin)).length, 4);
    } finally { engine.free(b); }
    const duplicate = elfUnwindFixture();
    const { pointerOffset } = duplicate.records[1];
    const fieldVA = duplicate.base + 0x2080n + BigInt(pointerOffset - duplicate.frameOffset);
    duplicate.bytes.writeInt32LE(Number(duplicate.records[0].begin - fieldVA), pointerOffset);
    const bb = engine.upload(duplicate.bytes);
    try {
        const index = nativeSymbolIndex(engine, bb, nativeLayout(engine, bb));
        assert.equal(index.extents.size, 0);
        assert.ok(index.warnings.some(w => w.includes('conflicting declared function extent')));
    } finally { engine.free(bb); }
});

test('Recovered FDEs participate in native function limits, call index and fingerprint matching', async () => {
    const fixtures = [elfUnwindFixture(), elfUnwindFixture({ sectionless: true })];
    const catalogs = [];
    for (const fixture of fixtures) {
        const b = engine.upload(fixture.bytes);
        try {
            const layout = nativeLayout(engine, b), symbols = nativeSymbolIndex(engine, b, layout);
            const first = hexAddress(fixture.records[0].begin);
            assert.equal(symbols.functionNames.size, 0);
            assert.equal(symbols.extents.size, 2);
            assert.match(symbols.extents.get(first).source, /ELF unwind FDE/);
            const page = nativeDisassemble(engine, decoder, b, { address: fixture.records[0].begin, mode: 'auto', layout, symbols });
            assert.equal(page.mode, 'function');
            assert.equal(page.window_size, 6);
            assert.equal(page.instructions.length, 2);
            const index = new NativeCodeIndex(layout, symbols);
            assert.equal(index.query({ view: 'functions' }).total, 2);
            while (!index.state().done) index.step(engine, decoder, b);
            assert.equal(index.query({ query: hexAddress(fixture.records[1].begin), kind: 'call' }).total, 1);
            const catalog = new NativeFingerprintCatalog(layout, symbols);
            while (!catalog.state().done) await catalog.step(engine, decoder, b);
            catalogs.push(catalog);
        } finally { engine.free(b); }
    }
    assert.equal(fingerprintQuery(...catalogs, { method: 'exact' }).counts.shared, 2);
});

test('ELF unwind scanning remains bounded on hostile record and header data', () => {
    const fixture = elfUnwindFixture({ sectionless: true });
    let random = 0x12345678;
    for (let i = 0; i < 80; i++) {
        const bytes = Buffer.from(fixture.bytes);
        for (let j = 0; j < 5; j++) {
            random = (Math.imul(random, 1664525) + 1013904223) >>> 0;
            const at = fixture.headerOffset + (random % (fixture.terminator + 4 - fixture.headerOffset));
            bytes[at] ^= (random >>> 24) | 1;
        }
        const result = report(bytes);
        for (const entry of result.entries) {
            assert.ok(entry.target_length > 0 && entry.target_offset + entry.target_length <= bytes.length);
            assert.ok(entry.record_length > 0 && entry.record_offset + entry.record_length <= bytes.length);
        }
    }
});
