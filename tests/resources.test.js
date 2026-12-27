import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine, NOT_FOUND } from '../web/engine.js';
import { peResourceFixture, peAddressFixture, wasmFixture } from './fixtures.js';

const wasm = await readFile(new URL('../dist/binarylab.wasm', import.meta.url));
const engine = new BinaryEngine((await WebAssembly.instantiate(wasm, {})).instance);

function scan(bytes, settings) {
    const buffer = engine.upload(bytes);
    try { return engine.resources(buffer, settings); }
    finally { engine.free(buffer); }
}

function details(bytes, resource) {
    const buffer = engine.upload(bytes);
    try { return engine.resourceDetails(buffer, resource); }
    finally { engine.free(buffer); }
}

function all(bytes, settings = {}) {
    const entries = [];
    const warnings = new Set();
    let from = 0;
    do {
        const page = scan(bytes, { ...settings, from });
        entries.push(...page.entries);
        page.warnings.forEach(w => warnings.add(w));
        from = page.next;
    } while (from !== NOT_FOUND);
    return { entries, warnings: [...warnings] };
}

function checkRanges(page, length) {
    for (const resource of page.entries) {
        assert.ok(resource.entry_offset + 8 <= length);
        assert.ok(resource.record_offset + 16 <= length);
        assert.ok(resource.data_offset + resource.data_length <= length);
        if (resource.available) assert.equal(resource.data_length, resource.size);
        else assert.equal(resource.data_length, 0);
    }
}

test('PE resource directories preserve named and numeric types, Unicode names, languages and exact payloads', () => {
    for (const wide of [false, true]) {
        const fixture = peResourceFixture(wide);
        const { bytes, records } = fixture;
        const page = scan(bytes);
        assert.equal(page.format, 'PE');
        assert.equal(page.entries.length, 6);
        assert.deepEqual(page.warnings, []);
        const named = page.entries.find(e => e.type_id === NOT_FOUND);
        assert.equal(named.path, 'Módulo 🚀 / Ștergător / 0x0418');
        assert.equal(named.language_id, 0x418);
        const manifest = page.entries.find(e => e.type_id === 24);
        assert.equal(manifest.path, 'MANIFEST (#24) / #1 / 0x0409');
        assert.equal(manifest.name_id, 1);
        assert.equal(manifest.code_page, 65001);
        for (const [i, entry] of page.entries.entries()) {
            assert.equal(entry.index, i);
            const expected = records.find(r => r.record === entry.record_offset);
            assert.ok(expected);
            assert.equal(entry.entry_offset, expected.entry);
            assert.equal(entry.size, expected.data.length);
            assert.equal(entry.available, true);
            assert.deepEqual(bytes.subarray(entry.data_offset, entry.data_offset + entry.data_length), expected.data);
        }
        assert.equal(scan(bytes, { type: 24 }).entries.length, 1);
        assert.equal(scan(bytes, { query: 'Ștergător' }).entries.length, 1);
        checkRanges(page, bytes.length);
    }
});

test('resource filtering and pagination maintain stable leaf indexes across language variants', () => {
    const { bytes } = peResourceFixture(true, 70);
    const page = scan(bytes, { type: 10 });
    assert.equal(page.entries.length, 64);
    assert.notEqual(page.next, NOT_FOUND);
    const result = all(bytes, { type: 10 });
    assert.equal(result.entries.length, 72);
    assert.deepEqual(result.warnings, []);
    assert.equal(new Set(result.entries.map(e => e.index)).size, 72);
    const first = result.entries[0];
    assert.equal(scan(bytes, { from: first.index }).entries[0].path, first.path);
    assert.equal(result.entries[1].size, 0);
    assert.equal(result.entries[1].available, true);
});

test('resource string blocks and version records decode Unicode text with exact selectable ranges', () => {
    const { bytes } = peResourceFixture();
    const page = scan(bytes);
    const string = page.entries.find(e => e.type_id === 6);
    const stringReport = details(bytes, string);
    assert.deepEqual(stringReport.warnings, []);
    assert.deepEqual(stringReport.fields.map(f => [f.name, f.value]), [['String #16', 'Hello'], ['String #17', 'măr 🚀']]);
    assert.equal(stringReport.fields[0].offset, string.data_offset + 2);
    assert.equal(stringReport.fields[0].length, 10);
    const version = page.entries.find(e => e.type_id === 16);
    const report = details(bytes, version);
    assert.deepEqual(report.warnings, []);
    assert.equal(report.fields.find(f => f.name === 'File version').value, '1.2.3.4');
    assert.equal(report.fields.find(f => f.name === 'Product version').value, '5.6.7.8');
    assert.equal(report.fields.find(f => f.name.endsWith('CompanyName')).value, 'Test 🚀');
    assert.equal(report.fields.find(f => f.name.endsWith('FileDescription')).value, 'Example');
    assert.equal(report.fields.find(f => f.name === 'Translation').value, '0x0409 · Code page 1200');
    for (const field of report.fields) {
        assert.ok(field.offset >= version.data_offset);
        assert.ok(field.offset + field.length <= version.data_offset + version.data_length);
    }
});

test('cycles, invalid names, out-of-bounds payloads and corrupt detail records stay bounded', () => {
    const cyclic = peResourceFixture();
    cyclic.bytes.writeUInt32LE(0x80000000, cyclic.root + 20);
    const cycle = scan(cyclic.bytes);
    assert.ok(cycle.warnings.some(w => w.includes('cycle')));
    assert.equal(cycle.entries.length, 5);

    const named = peResourceFixture();
    named.bytes.writeUInt32LE(0xffffffff, named.root + 16);
    assert.ok(scan(named.bytes).warnings.some(w => w.includes('resource name')));
    const malformed = peResourceFixture();
    const record = malformed.records.find(r => r.path[0] === 24);
    malformed.bytes.writeUInt32LE(0xfffffffe, record.record);
    const unavailable = scan(malformed.bytes).entries.find(e => e.type_id === 24);
    assert.equal(unavailable.available, false);
    assert.equal(unavailable.data_length, 0);
    assert.throws(() => details(malformed.bytes, unavailable));

    const corrupt = peResourceFixture();
    const version = scan(corrupt.bytes).entries.find(e => e.type_id === 16);
    corrupt.bytes.writeUInt16LE(0, version.data_offset);
    assert.ok(details(corrupt.bytes, version).warnings.length);
    const string = scan(corrupt.bytes).entries.find(e => e.type_id === 6);
    corrupt.bytes.writeUInt16LE(0xffff, string.data_offset);
    assert.ok(details(corrupt.bytes, string).warnings.length);

    for (const bytes of [peResourceFixture().bytes, peResourceFixture(false).bytes]) {
        for (let length = 0; length < bytes.length; length += 97) checkRanges(scan(bytes.subarray(0, length)), length);
    }
    assert.equal(scan(wasmFixture).format, 'Raw');
    assert.equal(scan(peAddressFixture().bytes).entries.length, 0);
});

test('conflicting payload RVA mappings cannot be extracted', () => {
    const fixture = peResourceFixture();
    const manifest = scan(fixture.bytes).entries.find(e => e.type_id === 24);
    // Repoint .data to the manifest's RVA while the directory remains in .rsrc.
    const table = fixture.section - 3 * 40;
    fixture.bytes.writeUInt32LE(Number(BigInt(manifest.rva)), table + 40 + 12);
    fixture.bytes.writeUInt32LE(0x100, table + 40 + 16);
    fixture.bytes.writeUInt32LE(0x300, table + 40 + 20);
    const ambiguous = scan(fixture.bytes).entries.find(e => e.type_id === 24);
    assert.equal(ambiguous.available, false);
    assert.equal(ambiguous.data_length, 0);
});
