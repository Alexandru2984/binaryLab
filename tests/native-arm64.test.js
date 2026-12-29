import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeSymbolIndex, nativeDisassemble, nativeAddressForOffset, hexAddress } from '../web/native-engine.js';
import { NativeCodeIndex, nativeScanSpans } from '../web/native-index.js';
import { compareNativeReports } from '../web/native-compare.js';
import { NativeFingerprintCatalog, normalizedBodyFingerprint } from '../web/native-fingerprints.js';
import { NativeBatchDiff } from '../web/native-batch-diff.js';
import { exportNative } from '../web/native-export.js';
import { arm64Words, arm64Adrp, arm64Branch, arm64ElfFixture, arm64PeFixture, elfDynamicFixture } from './fixtures.js';

const nativeModule = await WebAssembly.compile(await readFile(new URL('../dist/native-code.wasm', import.meta.url)));
const decoder = new NativeDecoder(await WebAssembly.instantiate(nativeModule, {}));
const engine = new BinaryEngine((await WebAssembly.instantiate(await readFile(new URL('../dist/binarylab.wasm', import.meta.url)), {})).instance);
const arm = { architecture: 'arm64' };
const ret = 0xd65f03c0, nop = 0xd503201f;
const decode = (words, ip, options = {}) => decoder.decode(arm64Words(words), ip, { ...arm, ...options });

function withFile(bytes, fn, architecture) {
    const buffer = engine.upload(bytes);
    try {
        const layout = nativeLayout(engine, buffer, architecture), symbols = nativeSymbolIndex(engine, buffer, layout);
        return fn({ buffer, layout, symbols });
    } finally { engine.free(buffer); }
}

function scanAll(file) {
    const index = new NativeCodeIndex(file.layout, file.symbols);
    while (!index.state().done) index.step(engine, decoder, file.buffer);
    return index;
}

const refs = instruction => instruction.references.map(reference => [reference.kind, reference.address, !!reference.inferred]);

test('ARM64 direct branches, conditional branches, returns and PC-relative fields retain exact 64-bit addresses', () => {
    const ip = 0x8000000000401000n;
    const page = decode([0x54000040, 0x34000040, 0x36000040, arm64Branch(ip + 12n, ip, true), ret], ip);
    assert.deepEqual(WebAssembly.Module.imports(nativeModule), []);
    assert.deepEqual(page.instructions.map(ins => ins.flow), ['conditional', 'conditional', 'conditional', 'call', 'return']);
    assert.deepEqual(page.instructions.slice(0, 4).map(ins => ins.references[0].address), [ip + 8n, ip + 12n, ip + 16n, ip].map(hexAddress));
    assert.deepEqual(page.instructions.slice(0, 4).map(ins => ins.address_fields[0].mask), [0x00ffffe0, 0x00ffffe0, 0x0007ffe0, 0x03ffffff]);
    assert.equal(page.blocks[0].edges[0].kind, 'taken');
    const unconditional = decode([0x5400004e, nop, ret], ip, { mode: 'reachable' });
    assert.deepEqual(unconditional.instructions.map(ins => ins.offset), [0, 8]);
    const adr = decode([0x10000080, 0x58ffffe1, ret], ip);
    assert.deepEqual(refs(adr.instructions[0]), [['address', hexAddress(ip + 16n), false]]);
    assert.deepEqual(refs(adr.instructions[1]), [['memory', hexAddress(ip), false]]);
});

test('Adjacent ADRP address and slot chains are inferred, with intervening writes and entry joins rejected', () => {
    const ip = 0x8000000000401000n, page = ip + 0x3000n, slot = page + 0x40n;
    const adrp = arm64Adrp(16, ip, page), load = 0xf9402211, add = 0x91010210, br = 0xd61f0220, blr = 0xd63f0220;
    const decoded = decode([adrp, load, add, br], ip);
    assert.deepEqual(refs(decoded.instructions[0]), [['page', hexAddress(page), false]]);
    assert.deepEqual(refs(decoded.instructions[1]), [['memory', hexAddress(slot), true]]);
    assert.deepEqual(refs(decoded.instructions[2]), [['address', hexAddress(slot), true]]);
    assert.deepEqual(refs(decoded.instructions[3]), [['memory', hexAddress(slot), true]]);
    assert.equal(decoded.instructions[3].flow, 'indirect_jump');
    assert.equal(decoded.blocks.at(-1).edges[0].target, null);
    const indirect = decode([adrp, load, blr, ret], ip);
    assert.equal(indirect.instructions[2].references[0].inferred, true);
    const changed = decode([adrp, load, 0x91010211, br], ip);
    assert.deepEqual(changed.instructions[3].references, []); // x17 is overwritten
    const joined = decode([0x54000040, arm64Adrp(16, ip + 4n, page), load, blr, ret], ip, { mode: 'reachable' });
    assert.deepEqual(joined.instructions.find(ins => ins.offset === 8).references, []);
    assert.deepEqual(joined.instructions.find(ins => ins.offset === 12).references, []);
});

test('ARM64 byte masks preserve opcode/register bits and ordinary immediates during comparison', async () => {
    const a = arm64Words([arm64Adrp(0, 0x1000n, 0x3000n), 0x91008000, ret]);
    const b = arm64Words([arm64Adrp(0, 0x1000n, 0x8000n), 0x91010000, ret]);
    const changedRegister = arm64Words([arm64Adrp(1, 0x1000n, 0x8000n), 0x91010021, ret]);
    const hash = bytes => normalizedBodyFingerprint(decoder, bytes, 0x1000n, 'arm64');
    assert.equal(await hash(a), await hash(b));
    assert.notEqual(await hash(a), await hash(changedRegister));
    assert.notEqual(await hash(arm64Words([0x11000c00, ret])), await hash(arm64Words([0x11002400, ret])));
    assert.notEqual(await hash(arm64Words([0x34000040, nop, ret])), await hash(arm64Words([0x34000020, nop, ret])));
    withFile(a, left => withFile(changedRegister, right => {
        const report = compareNativeReports(nativeDisassemble(engine, decoder, left.buffer, { address: 0n, ...left }),
            nativeDisassemble(engine, decoder, right.buffer, { address: 0n, ...right }), { aSymbols: left.symbols, bSymbols: right.symbols });
        assert.equal(report.counts.modified, 2);
    }, 'arm64'), 'arm64');
});

test('ARM64 scan resumes across chunk boundaries, excludes unaligned spans and reports unresolved calls', () => {
    const ip = 0x1000n, target = 0x6000n;
    const words = arm64Words([arm64Adrp(16, ip, target), 0xf9402211, 0x91010210, 0xd61f0220, 0xd63f0000]);
    const scan = decoder.scan(words, ip, 8, { ...arm, startOffset: 12 });
    const data = new DataView(scan.records.buffer, scan.records.byteOffset, scan.records.byteLength);
    assert.equal(scan.consumed, 8);
    assert.equal(scan.count, 2);
    assert.equal(data.getUint8(5), 5); assert.equal(data.getUint8(6), 1); assert.equal(data.getBigUint64(8, true), target + 0x40n);
    assert.equal(data.getUint8(16 + 5), 6);
    const layout = { architecture: 'arm64', ranges: [{ va: '0x1001', length: 10, virtual_length: '0xA', offset: 1, executable: true }] };
    const spans = nativeScanSpans(layout, ['0x1005']);
    assert.deepEqual(spans.spans.map(span => [span.start, span.offset, span.length]), [[0x1004n, 4, 4]]);
    assert.equal(spans.alignmentExcludedBytes, 6);
    // Put the canonical PLT sequence across the 32 KiB sweep boundary.
    const bytes = arm64Words(Array(8200).fill(nop));
    bytes.set(arm64Words([arm64Adrp(16, 32760n, 0x9000n), 0xf9402211, 0x91010210, 0xd61f0220]), 32760);
    withFile(bytes, file => {
        const index = scanAll(file);
        const jump = index.query({ kind: 'indirect_jump' }).entries[0];
        assert.equal(jump.source, hexAddress(32772n));
        assert.equal(jump.target, hexAddress(0x9040n));
        assert.equal(jump.inferred, true);
        assert.equal(index.state().scannedBytes, bytes.length);
    }, 'arm64');
});

test('ARM64 ELF FDEs, inferred string targets, graph ownership and PE packed/full unwind ranges share native workflows', () => {
    for (const sectionless of [false, true]) {
        const fixture = arm64ElfFixture({ sectionless });
        withFile(fixture.bytes, file => {
            assert.equal(file.layout.architecture, 'arm64');
            assert.equal(file.symbols.extents.size, 2);
            const report = nativeDisassemble(engine, decoder, file.buffer, { address: fixture.first, mode: 'auto', ...file });
            assert.equal(report.window_size, 16);
            assert.equal(report.instructions.length, 4);
            assert.equal(report.instructions[1].references[0].preview.text, 'ARM64 fixture string');
            assert.match(exportNative(report, 'asm'), /BinaryLab ARM64/);
            const index = scanAll(file);
            assert.equal(index.query({ query: hexAddress(fixture.target), kind: 'address' }).entries[0].inferred, true);
            const graph = index.graphQuery({ query: hexAddress(fixture.first) }).graph;
            assert.equal(graph.edges.length, 1);
            assert.equal(graph.edges[0].to, 'function:' + hexAddress(fixture.second));
            assert.equal(nativeAddressForOffset(file.layout, 0x215), hexAddress(fixture.first + 4n));
            assert.throws(() => nativeDisassemble(engine, decoder, file.buffer, { address: fixture.first + 1n, ...file }), /aligned/);
        });
    }
    const pe = arm64PeFixture();
    withFile(pe.bytes, file => {
        assert.equal(file.layout.architecture, 'arm64');
        const report = engine.nativeRuntimeFunctions(file.buffer);
        assert.equal(report.entries.length, 3);
        assert.deepEqual(report.entries.map(e => [e.target_length, e.record_length, e.unwind_length]), [[16, 8, 0], [8, 8, 16], [4, 8, 0]]);
        assert.ok(report.warnings.some(w => w.includes('jump-island')));
        assert.ok(report.warnings.some(w => w.includes('truncated ARM64 PE .xdata')));
        assert.equal(file.symbols.extents.size, 3);
        const page = nativeDisassemble(engine, decoder, file.buffer, { address: pe.base + 0x1040n, mode: 'auto', ...file });
        assert.equal(page.extent.source, 'PE ARM64 .xdata');
        assert.equal(page.instructions.length, 2);
    });
});

test('ARM64 named linkage relocations and mixed architectures are distinguished', () => {
    const { bytes, base } = elfDynamicFixture();
    bytes.writeUInt16LE(183, 18);
    // Update the two linked x86-64 relocation type IDs to their AArch64 equivalents.
    // The dynamic fixture exposes actual relocation records, rather than a guessed GOT name.
    const x86 = elfDynamicFixture();
    withFile(x86.bytes, file => {
        for (const slot of engine.nativeSlots(file.buffer).entries) {
            const at = slot.record_offset + 8;
            bytes.writeBigUInt64LE((bytes.readBigUInt64LE(at) & ~0xffffffffn) | (slot.type_name.endsWith('GLOB_DAT') ? 1025n : 1026n), at);
        }
    });
    withFile(bytes, file => {
        assert.equal(file.layout.architecture, 'arm64');
        assert.ok(file.symbols.slots.has(hexAddress(base + 0x1a80n)));
    });
    withFile(arm64Words([ret]), left => withFile(Uint8Array.of(0xc3), right => {
        assert.throws(() => compareNativeReports(nativeDisassemble(engine, decoder, left.buffer, { address: 0n, ...left }),
            nativeDisassemble(engine, decoder, right.buffer, { address: 0n, ...right }), { aSymbols: left.symbols, bSymbols: right.symbols }), /same architecture/);
    }), 'arm64');
});

test('ARM64 stripped-body batch comparison detects a changed immediate and tolerates unsupported/hostile instruction bytes', async () => {
    const a = arm64ElfFixture(), b = arm64ElfFixture({ sectionless: true });
    b.bytes.writeUInt32LE(0x11002400, 0x230);
    const catalogs = [];
    for (const fixture of [a, b]) {
        const buffer = engine.upload(fixture.bytes);
        try {
            const layout = nativeLayout(engine, buffer);
            const catalog = new NativeFingerprintCatalog(layout, nativeSymbolIndex(engine, buffer, layout));
            while (!catalog.state().done) await catalog.step(engine, decoder, buffer);
            catalogs.push(catalog);
        } finally { engine.free(buffer); }
    }
    const comparison = new NativeBatchDiff(...catalogs);
    while (!comparison.state().done) comparison.step();
    assert.equal(comparison.counts.identical.groups, 1);
    assert.equal(comparison.counts['only-a'].groups, 1); // too short for heuristic identity
    assert.equal(comparison.counts['only-b'].groups, 1);
    assert.equal(decoder.decode(Uint8Array.of(1, 2, 3), 0n, arm).reason, 'truncated');
    assert.equal(decode([0x2518e3e0], 0n).reason, 'unsupported');
    let x = 0x12345678;
    for (let i = 0; i < 16; i++) {
        const words = Array.from({ length: 8192 }, () => (x = (Math.imul(x, 1664525) + 1013904223) >>> 0));
        const result = decoder.scan(arm64Words(words), 0x1000n, 32768, arm);
        assert.ok(result.consumed > 0 && result.consumed <= 32768 && result.decoded + result.invalid <= result.consumed);
    }
    for (let i = 0; i < 4096; i++) {
        x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
        assert.equal(decode([x], 0x1000n).instructions.length, 1);
    }
});
