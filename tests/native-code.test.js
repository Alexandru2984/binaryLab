import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeDisassemble, nativeAddressForOffset, nativeStartAddress, nativeSymbolIndex, nativeSymbolAddress, nativeReferenceAddress } from '../web/native-engine.js';
import { elfAddressFixture, peAddressFixture, nativeSymbolFixture, peSymbolFixture, elfDynamicFixture, wasmFixture } from './fixtures.js';

import { exportNative } from '../web/native-export.js';

const nativeModule = await WebAssembly.compile(await readFile(new URL('../dist/native-code.wasm', import.meta.url)));
const decoder = new NativeDecoder(await WebAssembly.instantiate(nativeModule, {}));
const engine = new BinaryEngine((await WebAssembly.instantiate(await readFile(new URL('../dist/binarylab.wasm', import.meta.url)), {})).instance);
const va = address => '0x' + address.toString(16).toUpperCase().padStart(16, '0');

function withFile(bytes, fn) {
    const buffer = engine.upload(bytes);
    try { return fn(buffer); }
    finally { engine.free(buffer); }
}

test('Native WASM has no imports and decodes prefixes, ModRM, SSE, RIP-relative addressing and direct branches', () => {
    assert.deepEqual(WebAssembly.Module.imports(nativeModule), []);
    const start = 0xf000000012340120n;
    const bytes = Uint8Array.of(0x55, 0x48, 0x89, 0xe5, 0xf3, 0x0f, 0x10, 0x05, 0x10, 0, 0, 0, 0x75, 0x02, 0x90, 0xc3, 0xeb, 0xee);
    const page = decoder.decode(bytes, start);
    assert.equal(page.reason, 'end');
    assert.equal(page.consumed, bytes.length);
    assert.deepEqual(page.instructions.map(ins => ins.length), [1, 3, 8, 2, 1, 1, 2]);
    assert.match(page.instructions[1].text, /^mov rbp,rsp$/);
    assert.match(page.instructions[2].text, /^movss xmm0,/);
    assert.deepEqual(page.instructions[2].references, [{ kind: 'memory', address: va(start + 28n) }]);
    assert.deepEqual(page.instructions[3].references, [{ kind: 'branch', address: va(start + 16n) }]);
    assert.deepEqual(page.blocks.map(block => [block.first, block.count]), [[0, 4], [4, 2], [6, 1]]);
    assert.deepEqual(page.blocks[0].edges.map(edge => [edge.kind, edge.block]), [['taken', 2], ['fallthrough', 1]]);
    assert.deepEqual(page.blocks[2].edges.map(edge => [edge.kind, edge.block]), [['jump', 0]]);
});

test('Control flow distinguishes calls, indirect branches, mid-instruction targets and returns', () => {
    const page = decoder.decode(Uint8Array.of(0xe8, 3, 0, 0, 0, 0xff, 0xe0, 0x90, 0xc3), 0x1000n);
    assert.deepEqual(page.blocks[0].edges.map(edge => [edge.kind, edge.block]), [['call', 3], ['return site', 1]]);
    assert.deepEqual(page.blocks[1].edges, [{ kind: 'jump', target: null, block: null }]);
    assert.deepEqual(page.blocks[3].edges, []);
    const toMiddle = decoder.decode(Uint8Array.of(0xeb, 1, 0x48, 0x89, 0xc0, 0xc3), 0x1000n);
    assert.equal(toMiddle.blocks[0].edges[0].target, va(0x1003n));
    assert.equal(toMiddle.blocks[0].edges[0].block, null);
});

test('Invalid and truncated instructions stop safely, FS/GS bases do not produce static addresses', () => {
    assert.equal(decoder.decode(Uint8Array.of(0x0f), 0n).reason, 'truncated');
    const invalid = decoder.decode(Uint8Array.of(0x06, 0x90), 0n);
    assert.equal(invalid.reason, 'invalid');
    assert.equal(invalid.instructions.length, 1);
    const fs = decoder.decode(Uint8Array.of(0x64, 0x48, 0x8b, 0x05, 0, 0, 0, 0), 0x1000n);
    assert.deepEqual(fs.instructions[0].references, []);
    assert.throws(() => decoder.decode(Uint8Array.of(0x90, 0x90), 0xffffffffffffffffn), /Invalid native/);
    assert.throws(() => decoder.decode(new Uint8Array(4097), 0n), /Invalid native/);
});

test('ELF and PE use Blood mappings for exact 64-bit addresses, byte selection and targets', () => {
    const elf = elfAddressFixture();
    // lea rax,[rip + disp32] points into a non-executable data range.
    elf.bytes.set([0x48, 0x8d, 0x05, 0xd9, 0x0e, 0, 0, 0xc3], 0x120);
    withFile(elf.bytes, buffer => {
        const layout = nativeLayout(engine, buffer);
        assert.equal(nativeStartAddress(layout), va(elf.base + 0x120n));
        assert.equal(nativeAddressForOffset(layout, 0x120), va(elf.base + 0x120n));
        const page = nativeDisassemble(engine, decoder, buffer, { address: elf.base + 0x120n });
        assert.equal(page.instructions[0].file_offset, 0x120);
        assert.equal(page.instructions[0].bytes, '48 8D 05 D9 0E 00 00');
        assert.deepEqual(page.instructions[0].references[0], { kind: 'memory', address: va(elf.base + 0x1000n), target_offset: 0x200, target_executable: false });
        assert.throws(() => nativeDisassemble(engine, decoder, buffer, { address: elf.base + 0x1000n }), /executable address/);
        assert.equal(nativeAddressForOffset(layout, 0x200), null);
    });
    const pe = peAddressFixture();
    pe.bytes.set([0x75, 0x01, 0xc3, 0xc3], 0x210);
    withFile(pe.bytes, buffer => {
        const page = nativeDisassemble(engine, decoder, buffer, { address: pe.base + 0x1010n });
        assert.equal(page.instructions[0].file_offset, 0x210);
        assert.equal(page.instructions[0].references[0].target_offset, 0x213);
        assert.equal(page.instructions[0].references[0].target_executable, true);
        assert.throws(() => nativeDisassemble(engine, decoder, buffer, { address: pe.base + 0x1090n }), /executable address/);
        assert.throws(() => nativeDisassemble(engine, decoder, buffer, { address: pe.base + 0x3000n }), /executable address/);
    });
});

test('Unambiguous mappings, architecture detection, native windows and bounded hostile byte streams', () => {
    const elf = elfAddressFixture();
    // A second load overlaps the first in VA while its file offset is different.
    new DataView(elf.bytes.buffer, elf.bytes.byteOffset).setBigUint64(elf.header + elf.stride + 16, elf.base + 0x100n, true);
    withFile(elf.bytes, buffer => {
        assert.throws(() => nativeDisassemble(engine, decoder, buffer, { address: elf.base + 0x120n }), /executable address/);
        const page = nativeDisassemble(engine, decoder, buffer, { address: elf.base + 0xffn });
        assert.equal(page.consumed, 1);
    });
    for (const bytes of [elfAddressFixture(false).bytes, elfAddressFixture(true, false).bytes, peAddressFixture(false).bytes, wasmFixture]) {
        withFile(bytes, buffer => assert.equal(nativeLayout(engine, buffer).supported, false));
    }
    withFile(new Uint8Array(700).fill(0x90), buffer => {
        const first = nativeDisassemble(engine, decoder, buffer, { address: 0n });
        assert.equal(first.instructions.length, 256);
        assert.equal(first.next, va(256n));
        const second = nativeDisassemble(engine, decoder, buffer, { address: BigInt(first.next) });
        assert.equal(second.instructions[0].file_offset, 256);
        assert.equal(second.next, va(512n));
        assert.equal(nativeDisassemble(engine, decoder, buffer, { address: 512n }).next, null);
    });
    // Deterministic malformed input exercises instruction boundaries and report limits.
    let seed = 127;
    for (let iteration = 0; iteration < 80; iteration++) {
        const bytes = Uint8Array.from({ length: 256 }, () => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed >>> 24; });
        const page = decoder.decode(bytes, 0x1000n);
        assert.ok(page.consumed <= bytes.length);
        let end = 0;
        for (const instruction of page.instructions) {
            assert.equal(instruction.offset, end);
            assert.ok(instruction.length > 0 && instruction.length <= 15);
            end += instruction.length;
        }
        assert.equal(end, page.consumed);
        assert.equal(page.blocks.reduce((sum, block) => sum + block.count, 0), page.instructions.length);
    }
});


test('Reachable traversal follows direct branches and backward edges, skips unreachable bytes and leaves callees external', () => {
    const bytes = new Uint8Array(32).fill(0x06); // invalid long-mode instructions in gaps
    bytes[0] = 0xc3;
    bytes.set([0x75, 0xf6, 0xe8, 9, 0, 0, 0, 0xeb, 3], 8);
    bytes[20] = 0xc3;
    bytes[24] = 0xc3;
    const page = decoder.decode(bytes, 0x1000n, { mode: 'reachable', startOffset: 8 });
    assert.equal(page.reason, 'complete');
    assert.deepEqual(page.instructions.map(ins => ins.offset), [0, 8, 10, 15, 20]);
    assert.equal(page.blocks[1].edges[0].block, 0);
    assert.deepEqual(page.blocks[2].edges.map(edge => [edge.kind, edge.block]), [['call', null], ['return site', 3]]);
    assert.equal(page.blocks[3].edges[0].block, 4);
    assert.deepEqual(page.warnings, []);
    withFile(bytes, buffer => {
        const report = nativeDisassemble(engine, decoder, buffer, { address: 8n, mode: 'reachable' });
        assert.equal(report.start, va(8n));
        assert.equal(report.instructions[0].file_offset, 0);
        assert.equal(report.next, null);
        assert.equal(report.blocks[2].edges[0].target_offset, 24);
    });
});

test('Reachable traversal rejects overlapping boundaries, reports out-of-window edges and bounds work', () => {
    const overlap = decoder.decode(Uint8Array.of(0x75, 1, 0x48, 0x89, 0xc0, 0xc3), 0n, { mode: 'reachable' });
    assert.deepEqual(overlap.instructions.map(ins => ins.offset), [0, 2, 5]);
    assert.match(overlap.warnings[0], /overlaps/);
    assert.equal(overlap.blocks[0].edges[0].block, null);
    const halted = decoder.decode(Uint8Array.of(0xf4, 0x90, 0xc3), 0n, { mode: 'reachable' });
    assert.deepEqual(halted.instructions.map(ins => ins.flow), ['halt']);
    const limit = decoder.decode(new Uint8Array(1000).fill(0x90), 0n, { mode: 'reachable' });
    assert.equal(limit.instructions.length, 512);
    assert.equal(limit.reason, 'limit');
    const outside = decoder.decode(Uint8Array.of(0xeb, 0x7f), 0n, { mode: 'reachable' });
    assert.match(outside.warnings[0], /leaves the bounded/);
    assert.throws(() => decoder.decode(Uint8Array.of(0x90), 0n, { mode: 'reachable', startOffset: 1 }), /Invalid native/);
});

test('Native symbol index annotates accurate addresses and previews bounded UTF-8/UTF-16LE static strings', () => {
    withFile(nativeSymbolFixture(), buffer => {
        const layout = nativeLayout(engine, buffer);
        const index = nativeSymbolIndex(engine, buffer, layout);
        assert.deepEqual(index.names.get(va(0x1008n)), ['defined']);
        assert.deepEqual(index.names.get(va(0x1010n)), ['hidden']);
        const defined = engine.symbols(buffer, { query: 'defined' }).entries.find(entry => entry.name === 'defined');
        assert.equal(nativeSymbolAddress(layout, defined), va(0x1008n));
        assert.equal(nativeSymbolAddress(layout, { ...defined, target_offset: 1033 }), null);
        const page = nativeDisassemble(engine, decoder, buffer, { address: 0x1008n, mode: 'reachable' });
        assert.deepEqual(page.instructions[0].symbols, ['defined']);
        assert.deepEqual(page.instructions[0].references[0].symbols, ['hidden']);
        const hidden = nativeDisassemble(engine, decoder, buffer, { address: 0x1010n, mode: 'reachable' });
        assert.deepEqual(hidden.instructions[0].references[0].preview, { encoding: 'UTF-8', text: 'native hello', length: 13 });
        assert.deepEqual(hidden.instructions[1].references[0].preview, { encoding: 'UTF-16LE', text: 'wide!', length: 12 });
        assert.equal(hidden.instructions[0].references[0].target_offset, 1140);
        assert.equal(hidden.instructions[0].references[0].target_executable, false);
        const json = JSON.parse(exportNative(hidden, 'json'));
        assert.deepEqual(json, hidden);
        assert.match(exportNative(hidden, 'asm'), /UTF-8 "native hello"/);
        assert.match(exportNative(page, 'dot'), /b0 -> exit_0_0 \[label="call"\]/);
        assert.throws(() => exportNative(page, 'xml'), /Unsupported/);
    });
    const pe = peSymbolFixture();
    pe.writeBigUInt64LE(0x140000000n, 112);
    pe.writeUInt32LE(0x60000020, 88 + 240 + 36);
    withFile(pe, buffer => {
        const layout = nativeLayout(engine, buffer);
        const symbols = engine.nativeSymbols(buffer).entries;
        const alpha = symbols.find(symbol => symbol.name === 'Alpha');
        const forward = symbols.find(symbol => symbol.name === 'Forward');
        const imported = symbols.find(symbol => symbol.category === 1);
        assert.equal(nativeSymbolAddress(layout, alpha), va(0x140001500n));
        assert.equal(nativeSymbolAddress(layout, forward), null);
        assert.equal(nativeSymbolAddress(layout, imported), null);
        assert.equal(nativeReferenceAddress(layout, imported), va(0x140000000n + BigInt(imported.value.split(' ')[1])));
        const index = nativeSymbolIndex(engine, buffer, layout);
        assert.deepEqual(index.names.get(va(0x140001500n)), ['Alpha', 'Alias']);
        assert.ok([...index.names.values()].flat().some(name => name.startsWith('LIB.dll!')));
    });
});


test('Sectionless ELF GOT linkage slots annotate indirect calls without resolving the callee or guessing strings', () => {
    const fixture = elfDynamicFixture();
    const { bytes, base } = fixture;
    bytes.set([0xff, 0x15, 0x7a, 0xff, 0xff, 0xff, 0xc3], 0x1b00);
    bytes.set(Buffer.from('hello!!\0'), 0x1a80);
    withFile(bytes, buffer => {
        const layout = nativeLayout(engine, buffer);
        const index = nativeSymbolIndex(engine, buffer, layout);
        assert.ok(index.slots.has(va(base + 0x1a80n)));
        assert.deepEqual(index.names.get(va(base + 0x1a80n)), ['external [GOT]']);
        const page = nativeDisassemble(engine, decoder, buffer, { address: base + 0x1b00n, mode: 'reachable', layout, symbols: index });
        assert.equal(page.instructions[0].flow, 'indirect_call');
        const reference = page.instructions[0].references[0];
        assert.deepEqual(reference.symbols, ['external [GOT]']);
        assert.equal(reference.target_offset, 0x1a80);
        assert.equal(reference.preview, undefined);
        assert.equal(page.blocks[0].edges[0].target, null);
        assert.equal(page.blocks[0].edges[1].block, 1);
    });
});
