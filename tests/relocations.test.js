import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine, NOT_FOUND } from '../web/engine.js';
import { elfRelocationFixture, peRelocationFixture, elfAddressFixture, wasmFixture } from './fixtures.js';

const wasm = await readFile(new URL('../dist/binarylab.wasm', import.meta.url));
const engine = new BinaryEngine((await WebAssembly.instantiate(wasm, {})).instance);

function scan(bytes, settings) {
    const buffer = engine.upload(bytes);
    try { return engine.relocations(buffer, settings); }
    finally { engine.free(buffer); }
}

function all(bytes, query = '') {
    let from = 0;
    const entries = [];
    const warnings = new Set();
    do {
        const page = scan(bytes, { from, query });
        entries.push(...page.entries);
        for (const warning of page.warnings) warnings.add(warning);
        from = page.next;
    } while (from !== NOT_FOUND);
    return { entries, warnings: [...warnings] };
}

function checkRanges(entries, length) {
    for (const entry of entries) {
        assert.ok(entry.record_length > 0 && entry.record_offset + entry.record_length <= length);
        assert.ok(entry.target_offset + entry.target_length <= length);
        if (entry.target_length) assert.equal(entry.target_length, entry.field_width || 1);
    }
}

test('ELF REL and RELA decode both classes and byte orders, linked symbols, offsets and signed addends', () => {
    for (const wide of [false, true]) for (const little of [false, true]) for (const relocatable of [false, true]) {
        const { bytes, base, word } = elfRelocationFixture(wide, little, relocatable);
        const first = scan(bytes);
        assert.equal(first.format, 'ELF');
        assert.equal(first.entries.length, 64);
        assert.equal(first.next, 64);
        const result = all(bytes);
        assert.deepEqual(result.warnings, []);
        assert.equal(result.entries.length, relocatable ? 73 : 77);
        const entry = first.entries[1];
        assert.equal(entry.type_name, wide ? 'R_X86_64_PC32' : 'R_386_PC32');
        assert.equal(entry.table, '.rel.text');
        assert.equal(entry.symbol, 'defined');
        assert.equal(entry.symbol_index, '2');
        assert.equal(entry.encoding, 'REL');
        assert.equal(entry.addend, 'Implicit');
        assert.equal(entry.address_kind, relocatable ? 'Section offset' : 'VA');
        assert.equal(BigInt(entry.address), base + 4n);
        assert.equal(entry.target_section, '.text');
        assert.equal(entry.record_offset, 2048 + word * 2);
        assert.equal(entry.target_offset, 1028);
        assert.equal(entry.target_length, 4);
        const rela = all(bytes, '.rela.text').entries;
        assert.deepEqual(rela.map(e => e.addend), ['-7', wide ? '-9223372036854775808' : '-2147483648',
            wide ? '9223372036854775807' : '2147483647']);
        assert.deepEqual(rela.map(e => e.symbol), ['external', 'defined', 'hidden']);
        assert.equal(rela[0].target_length, word);
        assert.equal(rela[2].field_width, 0);
        assert.equal(rela[2].target_length, 1);
        assert.match(rela[2].type_name, /^Type /);
        assert.equal(all(bytes, 'external').entries.length, 36);
        checkRanges(result.entries, bytes.length);
    }
});

test('RELR expands address words and bitmap bits with shared record offsets', () => {
    for (const wide of [false, true]) for (const little of [false, true]) {
        const { bytes, word } = elfRelocationFixture(wide, little, false);
        const { entries, warnings } = all(bytes, 'RELR');
        assert.deepEqual(warnings, []);
        assert.deepEqual(entries.map(e => BigInt(e.address)), [0x1000n, 0x1000n + BigInt(word),
            0x1000n + BigInt(word * 3), 0x1030n]);
        assert.deepEqual(entries.map(e => e.record_offset), [6144, 6144 + word, 6144 + word, 6144 + 2 * word]);
        assert.deepEqual(entries.map(e => e.detail), ['Address word', 'Bitmap bit 1', 'Bitmap bit 3', 'Address word']);
        assert.ok(entries.every(e => e.target_length === word));
    }
});

test('PE base relocations decode DIR64, HIGHLOW, HIGHADJ pairs and padding without inventing target bytes', () => {
    for (const wide of [false, true]) {
        const { bytes, blockLength } = peRelocationFixture(wide, 70);
        const first = scan(bytes);
        assert.equal(first.format, 'PE');
        assert.equal(first.entries.length, 64);
        assert.equal(first.next, 64);
        const result = all(bytes);
        assert.equal(result.entries.length, 75);
        assert.deepEqual(result.warnings, []);
        const target = result.entries[0];
        assert.equal(target.type_name, wide ? 'DIR64' : 'HIGHLOW');
        assert.equal(target.address_kind, 'RVA');
        assert.equal(target.address, '0x00001010');
        assert.equal(target.record_offset, 0x308);
        assert.equal(target.target_offset, 0x210);
        assert.equal(target.target_length, wide ? 8 : 4);
        const paired = result.entries.find(e => e.type_name === 'HIGHADJ');
        assert.equal(paired.record_length, 4);
        assert.equal(paired.addend, '-2');
        assert.equal(paired.target_offset, 0x218);
        assert.equal(paired.target_length, 2);
        const absolute = result.entries.filter(e => e.type_name === 'ABSOLUTE');
        assert.equal(absolute.length, 2);
        assert.ok(absolute.every(e => e.target_length === 0));
        const bss = result.entries.find(e => e.record_offset === 0x308 + blockLength);
        assert.equal(bss.address, '0x00003008');
        assert.equal(bss.target_length, 0);
        assert.equal(all(bytes, 'HIGHADJ').entries.length, 1);
        checkRanges(result.entries, bytes.length);
    }
});

test('malformed RELR, invalid symbol references, truncated PE blocks and out-of-bounds inputs are bounded', () => {
    const elf = elfRelocationFixture(true, true, false);
    elf.bytes.writeBigUInt64LE(3n, 6144);
    const relr = all(elf.bytes, 'RELR');
    assert.equal(relr.entries.length, 0);
    assert.ok(relr.warnings.some(w => w.includes('bitmap')));
    elf.bytes.writeBigUInt64LE(99n << 32n | 2n, 2056);
    assert.ok(all(elf.bytes).warnings.some(w => w.includes('outside its linked table')));
    assert.ok(scan(elfAddressFixture().bytes).warnings.some(w => w.includes('section table')));
    const pe = peRelocationFixture();
    pe.bytes.writeUInt32LE(7, 0x304);
    assert.ok(scan(pe.bytes).warnings.some(w => w.includes('block size')));
    const paired = peRelocationFixture();
    paired.bytes.writeUInt32LE(10, 0x304);
    paired.bytes.writeUInt16LE(0x4018, 0x308);
    assert.ok(scan(paired.bytes).warnings.some(w => w.includes('paired slot')));
    for (const bytes of [elfRelocationFixture().bytes, peRelocationFixture().bytes]) {
        for (let length = 0; length < bytes.length; length += 53) {
            checkRanges(scan(bytes.subarray(0, length)).entries, length);
        }
    }
    assert.equal(scan(wasmFixture).format, 'Raw');
});

test('PE relocation targets with conflicting file mappings are unavailable', () => {
    const { bytes, table } = peRelocationFixture();
    // Map a second section to the .text VA with a different raw offset.
    bytes.writeUInt16LE(4, 70);
    const extra = table + 3 * 40;
    bytes.write('.alias', extra);
    bytes.writeUInt32LE(0x40, extra + 8);
    bytes.writeUInt32LE(0x1000, extra + 12);
    bytes.writeUInt32LE(0x40, extra + 16);
    bytes.writeUInt32LE(0x400, extra + 20);
    const first = scan(bytes).entries[0];
    assert.equal(first.address, '0x00001010');
    assert.equal(first.target_length, 0);
});

test('packed ELF64 MIPS and SPARC relocation information preserves the encoded symbol and operation fields', () => {
    for (const little of [true, false]) {
        const { bytes } = elfRelocationFixture(true, little);
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        view.setUint16(18, 8, little);
        view.setUint32(2056, 2, little);
        bytes.set([1, 0, 18, 2], 2060);
        const mips = scan(bytes).entries[0];
        assert.equal(mips.symbol, 'defined');
        assert.equal(mips.type_name, 'R_MIPS_32');
        assert.equal(mips.detail, 'Type2 18 · Type3 0 · Special symbol 1');

        view.setUint16(18, 43, little);
        view.setBigUint64(2056, 2n << 32n | 0x123456n << 8n | 7n, little);
        const sparc = scan(bytes).entries[0];
        assert.equal(sparc.symbol, 'defined');
        assert.equal(sparc.type_id, '7');
        assert.equal(sparc.detail, 'Type data 0x123456');
    }
});

test('RELR paging resumes within bitmap words and bounds empty encoded records', () => {
    const { bytes, stride } = elfRelocationFixture(true, true, false);
    bytes.writeBigUInt64LE(0xffffffffffffffffn, 6152);
    bytes.writeBigUInt64LE(0xffffffffffffffffn, 6160);
    const expanded = all(bytes, 'RELR');
    assert.equal(expanded.entries.length, 127);
    assert.deepEqual(expanded.entries.map(e => BigInt(e.address)), Array.from({ length: 127 }, (_, i) => 0x1000n + BigInt(i * 8)));
    assert.equal(expanded.entries[63].record_offset, 6152);
    assert.equal(expanded.entries[64].record_offset, 6160);
    const large = Buffer.alloc(12288 + 131073 * 8);
    bytes.copy(large);
    const section = 64 + 10 * stride;
    large.writeBigUInt64LE(12288n, section + 24);
    large.writeBigUInt64LE(131073n * 8n, section + 32);
    large.writeBigUInt64LE(0x1000n, 12288);
    for (let i = 1; i < 131073; i++) large.writeBigUInt64LE(1n, 12288 + i * 8);
    const bounded = scan(large, { query: 'RELR' });
    assert.equal(bounded.entries.length, 1);
    assert.ok(bounded.warnings.some(w => w.includes('encoded relocation records')));
});
