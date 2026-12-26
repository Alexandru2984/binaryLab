import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { parseAddress } from '../web/addresses.js';
import { elfAddressFixture, peAddressFixture, elfFixture, peFixture, wasmFixture } from './fixtures.js';

const wasm = await readFile(new URL('../dist/binarylab.wasm', import.meta.url));
const engine = new BinaryEngine((await WebAssembly.instantiate(wasm, {})).instance);

function scan(bytes, mode = 'none', value = 0n) {
    const buffer = engine.upload(bytes);
    try { return engine.addressMap(buffer, { mode, value: BigInt(value) }); }
    finally { engine.free(buffer); }
}

function checkRanges(report, length) {
    for (const range of report.regions) {
        assert.ok(range.record_length > 0 && range.record_offset + range.record_length <= length);
        assert.ok(range.file_offset + range.file_length <= length);
    }
    for (const match of report.matches) {
        assert.ok(match.file_offset + match.file_length <= length);
        assert.equal(match.file_length > 0, ['file', 'padding'].includes(match.status));
    }
}

test('ELF PT_LOAD mappings support both classes, byte orders and extended program counts', () => {
    for (const wide of [false, true]) for (const little of [false, true]) for (const extended of [false, true]) {
        const { bytes, base } = elfAddressFixture(wide, little, extended);
        const report = scan(bytes, 'va', base + 0x120n);
        assert.equal(report.format, 'ELF');
        assert.equal(report.supported, true);
        assert.equal(report.address_bits, wide ? 64 : 32);
        assert.equal(BigInt(report.entry_va), base + 0x120n);
        assert.deepEqual(report.warnings, []);
        assert.deepEqual(report.regions.map(r => [r.name, r.permissions]), [['LOAD #0', 'R-X'], ['LOAD #1', 'RW-'], ['LOAD #3', 'R--']]);
        assert.equal(report.matches.length, 1);
        assert.equal(report.matches[0].file_offset, 0x120);
        assert.equal(report.matches[0].file_length, 0x60);
        assert.equal(BigInt(report.matches[0].va), base + 0x120n);
        const initialized = scan(bytes, 'va', base + 0x103fn).matches[0];
        assert.equal(initialized.status, 'file');
        assert.equal(initialized.file_offset, 0x23f);
        assert.equal(initialized.file_length, 1);
        const zero = scan(bytes, 'va', base + 0x1040n).matches[0];
        assert.equal(zero.status, 'zero');
        assert.equal(zero.raw_offset, '');
        assert.equal(zero.file_length, 0);
        assert.equal(scan(bytes, 'va', base + 0x1080n).matches.length, 0);
        assert.equal(scan(bytes, 'va', base + 0x3000n).matches.length, 0);
        const aliases = scan(bytes, 'offset', 0x225);
        assert.deepEqual(aliases.matches.map(m => BigInt(m.va)), [base + 0x1025n, base + 0x2005n]);
        assert.deepEqual(aliases.matches.map(m => m.file_offset), [0x225, 0x225]);
        assert.equal(scan(bytes, 'offset', 0x300).matches.length, 0);
        assert.equal(scan(bytes, 'rva', 0x120).matches.length, 0);
        checkRanges(aliases, bytes.length);
    }
});

test('PE RVA, preferred VA and raw offsets map headers, sections, zero-fill and raw alignment padding', () => {
    for (const wide of [false, true]) {
        const { bytes, base } = peAddressFixture(wide);
        const report = scan(bytes, 'rva', 0x1010);
        assert.equal(report.format, 'PE');
        assert.equal(report.supported, true);
        assert.equal(report.address_bits, wide ? 64 : 32);
        assert.equal(BigInt(report.image_base), base);
        assert.equal(BigInt(report.entry_va), base + 0x1010n);
        assert.equal(BigInt(report.entry_rva), 0x1010n);
        assert.deepEqual(report.warnings, []);
        assert.deepEqual(report.regions.map(r => [r.name, r.permissions]), [
            ['Image headers', ''], ['.text', 'R-X'], ['.data', 'RW-'], ['.bss', 'RW-']
        ]);
        assert.equal(report.matches[0].file_offset, 0x210);
        assert.equal(report.matches[0].file_length, 0x80);
        assert.deepEqual(scan(bytes, 'va', base + 0x1010n).matches, report.matches);
        assert.deepEqual(scan(bytes, 'offset', 0x210).matches, report.matches);
        const header = scan(bytes, 'rva', 0).matches[0];
        assert.equal(header.file_offset, 0);
        assert.equal(header.file_length, 0x200);
        assert.equal(BigInt(header.va), base);
        const padding = scan(bytes, 'rva', 0x1090).matches[0];
        assert.equal(padding.status, 'padding');
        assert.equal(padding.file_offset, 0x290);
        assert.equal(padding.file_length, 0x70);
        assert.deepEqual(scan(bytes, 'offset', 0x290).matches, [padding]);
        for (const rva of [0x2100, 0x217f, 0x3000, 0x307f]) {
            const match = scan(bytes, 'rva', rva).matches[0];
            assert.equal(match.status, 'zero');
            assert.equal(match.file_length, 0);
        }
        assert.equal(scan(bytes, 'rva', 0x1100).matches.length, 0);
        assert.equal(scan(bytes, 'rva', 0x3080).matches.length, 0);
        assert.equal(scan(bytes, 'rva', 0x100000000n).matches.length, 0);
        assert.equal(scan(bytes, 'offset', 0x410).matches.length, 0);
        assert.equal(scan(bytes, 'va', base - 1n).matches.length, 0);
        checkRanges(report, bytes.length);
    }
});

test('overlapping virtual and raw image ranges expose all candidates', () => {
    const { bytes, base, header, stride } = elfAddressFixture();
    bytes.writeBigUInt64LE(base + 0x1020n, header + 3 * stride + 16);
    const elf = scan(bytes, 'va', base + 0x1025n);
    assert.deepEqual(elf.matches.map(m => m.name), ['LOAD #1', 'LOAD #3']);
    assert.deepEqual(elf.matches.map(m => m.file_offset), [0x225, 0x225]);

    const pe = peAddressFixture();
    pe.bytes.writeUInt32LE(0x1080, pe.table + 40 + 12);
    pe.bytes.writeUInt32LE(0x280, pe.table + 40 + 20);
    const overlapping = scan(pe.bytes, 'rva', 0x1085);
    assert.deepEqual(overlapping.matches.map(m => m.name), ['.text', '.data']);
    assert.deepEqual(overlapping.matches.map(m => m.file_offset), [0x285, 0x285]);
    assert.deepEqual(scan(pe.bytes, 'offset', 0x285).matches, overlapping.matches);
});

test('truncated raw bytes remain distinct from zero-filled memory', () => {
    const elf = elfAddressFixture();
    const short = elf.bytes.subarray(0, 0x220);
    const backed = scan(short, 'va', elf.base + 0x101fn).matches[0];
    assert.equal(backed.status, 'file');
    assert.equal(backed.file_length, 1);
    const missing = scan(short, 'va', elf.base + 0x1020n);
    assert.equal(missing.matches[0].status, 'missing');
    assert.equal(BigInt(missing.matches[0].raw_offset), 0x220n);
    assert.equal(missing.matches[0].file_length, 0);
    assert.ok(missing.warnings.length);
    assert.equal(scan(short, 'va', elf.base + 0x1040n).matches[0].status, 'zero');
    assert.equal(scan(short, 'offset', 0x220).matches.length, 0);

    const pe = peAddressFixture();
    const truncated = pe.bytes.subarray(0, 0x350);
    assert.equal(scan(truncated, 'rva', 0x204f).matches[0].file_length, 1);
    assert.equal(scan(truncated, 'rva', 0x2050).matches[0].status, 'missing');
    assert.equal(scan(truncated, 'rva', 0x2100).matches[0].status, 'zero');
    pe.bytes.writeUInt32LE(0, pe.table + 20);
    const invalid = scan(pe.bytes, 'rva', 0x1000);
    assert.equal(invalid.matches[0].status, 'missing');
    assert.equal(invalid.matches[0].raw_offset, '');
    assert.equal(invalid.matches[0].file_length, 0);
});

test('invalid range arithmetic, unsupported formats and malformed headers remain bounded', () => {
    const elf = elfAddressFixture();
    elf.bytes.writeBigUInt64LE(0xffffffffffffffffn, elf.header + 16);
    const overflow = scan(elf.bytes, 'va', 0xffffffffffffffffn);
    assert.equal(overflow.matches.length, 0);
    assert.ok(overflow.warnings.some(w => w.includes('address space')));
    elf.bytes.writeBigUInt64LE(0x100n, elf.header + elf.stride + 32);
    assert.ok(scan(elf.bytes).warnings.some(w => w.includes('greater than memory size')));
    elf.bytes.writeUInt16LE(1, 16);
    assert.equal(scan(elf.bytes).supported, false);

    const pe = peAddressFixture();
    pe.bytes.writeBigUInt64LE(0xfffffffffffff000n, 112);
    const peOverflow = scan(pe.bytes);
    assert.equal(peOverflow.regions.length, 1);
    assert.ok(peOverflow.warnings.some(w => w.includes('address space')));
    assert.equal(scan(wasmFixture).supported, false);
    assert.equal(scan(new Uint8Array()).supported, false);
    assert.equal(scan(elfFixture()).regions.length, 0);
    assert.ok(scan(peFixture()).regions.length);

    for (const bytes of [elfAddressFixture().bytes, elfAddressFixture(false, false, true).bytes, peAddressFixture().bytes]) {
        for (let length = 0; length < bytes.length; length += 7) {
            const report = scan(bytes.subarray(0, length), 'offset', Math.max(0, length - 1));
            checkRanges(report, length);
        }
    }
});

test('address mapping keeps 64-bit values exact and bounds large overlapping tables', () => {
    assert.equal(parseAddress(' 18446744073709551615 '), 0xffffffffffffffffn);
    assert.equal(parseAddress('0xFFFFFFFFFFFFFFFF'), 0xffffffffffffffffn);
    assert.equal(parseAddress('0'), 0n);
    for (const value of ['18446744073709551616', '0x10000000000000000', '-1', '1e6', '0xabZ', '']) {
        assert.throws(() => parseAddress(value));
    }
    const { bytes, header, stride, base } = elfAddressFixture();
    const many = Buffer.alloc(header + 513 * stride);
    bytes.copy(many, 0, 0, header);
    many.writeUInt16LE(513, 56);
    for (let i = 0; i < 513; i++) bytes.copy(many, header + i * stride, header, header + stride);
    const report = scan(many, 'va', base);
    assert.equal(report.regions.length, 512);
    assert.equal(report.matches.length, 512);
    assert.ok(report.warnings.some(w => w.includes('first 512')));
    checkRanges(report, many.length);
});
