import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeSymbolIndex, hexAddress, NATIVE_SCAN_CHUNK } from '../web/native-engine.js';
import { NativeCodeIndex, nativeScanSpans } from '../web/native-index.js';
import { nativeSymbolFixture, elfDynamicFixture } from './fixtures.js';

const decoder = new NativeDecoder((await WebAssembly.instantiate(await readFile(new URL('../dist/native-code.wasm', import.meta.url)), {})).instance);
const engine = new BinaryEngine((await WebAssembly.instantiate(await readFile(new URL('../dist/binarylab.wasm', import.meta.url)), {})).instance);

function withIndex(bytes, fn) {
    const buffer = engine.upload(bytes);
    try {
        const layout = nativeLayout(engine, buffer);
        const index = new NativeCodeIndex(layout, nativeSymbolIndex(engine, buffer, layout));
        const step = () => index.step(engine, decoder, buffer);
        const finish = () => { while (!index.state().done) step(); return index.state(); };
        return fn(index, step, finish);
    } finally { engine.free(buffer); }
}

function records(report, base) {
    const view = new DataView(report.records.buffer, report.records.byteOffset, report.records.byteLength);
    return Array.from({ length: report.count }, (_, i) => {
        const at = i * 16;
        return { source: base + BigInt(view.getUint32(at, true)), length: view.getUint8(at + 4), kind: view.getUint8(at + 5), target: view.getBigUint64(at + 8, true) };
    });
}

test('Native scan retains exact high addresses and kinds, resynchronizes invalid bytes and completes boundary instructions', () => {
    const base = 0xf000000023450000n;
    const bytes = new Uint8Array(NATIVE_SCAN_CHUNK + 24).fill(0x90);
    bytes.set([0x06, 0x75, 0x04, 0xff, 0x15, 0x08, 0, 0, 0], 0);
    const at = NATIVE_SCAN_CHUNK - 2;
    bytes.set([0xe8, 0x05, 0, 0, 0], at);
    bytes.set([0xff, 0x25, 0x02, 0, 0, 0], at + 5);
    const first = decoder.scan(bytes.subarray(0, NATIVE_SCAN_CHUNK + 14), base, NATIVE_SCAN_CHUNK);
    assert.equal(first.invalid, 1);
    assert.equal(first.consumed, at + 5);
    assert.deepEqual(records(first, base), [
        { source: base + 1n, length: 2, kind: 2, target: base + 7n },
        { source: base + 3n, length: 6, kind: 4, target: base + 17n },
        { source: base + BigInt(at), length: 5, kind: 1, target: base + BigInt(at + 10) }
    ]);
    const second = decoder.scan(bytes.subarray(first.consumed), base + BigInt(first.consumed), bytes.length - first.consumed);
    assert.deepEqual(records(second, base + BigInt(first.consumed)), [
        { source: base + BigInt(at + 5), length: 6, kind: 5, target: base + BigInt(at + 13) }
    ]);
    assert.equal(first.consumed + second.consumed, bytes.length);
    assert.throws(() => decoder.scan(bytes.subarray(0, 8), base, 9), /Invalid executable scan/);
    assert.throws(() => decoder.scan(bytes.subarray(0, 8), 0xffffffffffffffffn, 8), /Invalid executable scan/);
});

test('Executable spans exclude all ambiguous virtual overlaps, including zero-filled mappings', () => {
    const layout = { ranges: [
        { va: '0x1000', offset: 100, length: 32, virtual_length: '0x40', executable: true },
        { va: '0x1008', offset: 0, length: 0, virtual_length: '0x10', executable: false },
        { va: '0x1010', offset: 500, length: 16, virtual_length: '0x10', executable: true },
        { va: '0x2000', offset: 300, length: 16, virtual_length: '0x20', executable: true }
    ] };
    const { spans, totalBytes, excludedBytes } = nativeScanSpans(layout);
    assert.deepEqual(spans.map(span => [span.start, span.offset, span.length]), [[0x1000n, 100, 8], [0x2000n, 300, 16]]);
    assert.equal(totalBytes, 24);
    assert.equal(excludedBytes, 40);
    const anchored = nativeScanSpans({ ...layout, codeStarts: ['0x2008'] }, ['0x1003', '0x100A']);
    assert.deepEqual(anchored.spans.map(span => [span.start, span.offset, span.length]),
        [[0x1000n, 100, 3], [0x1003n, 103, 5], [0x2000n, 300, 8], [0x2008n, 308, 8]]);
    assert.equal(anchored.totalBytes, 24);
    assert.equal(anchored.excludedBytes, 40);
});

test('Indexed ELF references locate named functions, direct callers and static memory targets across the image', () => {
    withIndex(nativeSymbolFixture(), (index, step, finish) => {
        const initial = index.query({ view: 'functions', query: 'defined' });
        assert.equal(initial.total, 1);
        assert.equal(initial.entries[0].symbol, true);
        assert.equal(initial.entries[0].entry, true);
        assert.equal(index.state().scannedBytes, 0);
        const state = finish();
        assert.equal(state.complete, true);
        assert.equal(state.scannedBytes, 64);
        assert.equal(state.excludedBytes, 0);
        const hidden = index.query({ view: 'functions', query: 'hidden' }).entries[0];
        assert.equal(hidden.address, hexAddress(0x1010n));
        assert.equal(hidden.calls, 1);
        const callers = index.query({ query: 'hidden', kind: 'call' });
        assert.equal(callers.total, 1);
        assert.deepEqual(callers.entries[0], { source: hexAddress(0x1008n), offset: 1032, length: 5, kind: 'call', target: hexAddress(0x1010n), names: ['hidden'], target_offset: 1040, target_executable: true });
        const memory = index.query({ query: '0x2028', kind: 'memory' });
        assert.equal(memory.total, 1);
        assert.equal(memory.entries[0].target_offset, 1140);
        assert.equal(memory.entries[0].target_executable, false);
        assert.equal(index.query({ query: '0x2028', kind: 'call' }).total, 0);
        assert.throws(() => index.query({ query: '0x10000000000000000' }), /64-bit address/);
        assert.throws(() => index.query({ kind: 'unknown' }), /Invalid executable/);
    });
});

test('Sectionless ELF linkage search distinguishes an indirect call slot from a resolved callee', () => {
    const { bytes, base } = elfDynamicFixture();
    bytes.writeBigUInt64LE(base + 0x1b00n, 24); // declare the code entry inside the sectionless load
    bytes.set([0xff, 0x15, 0x7a, 0xff, 0xff, 0xff, 0xc3], 0x1b00);
    withIndex(bytes, (index, step, finish) => {
        assert.equal(finish().complete, true);
        const result = index.query({ query: 'external [GOT]', kind: 'indirect_call' });
        const call = result.entries.find(entry => entry.source === hexAddress(base + 0x1b00n));
        assert.ok(call);
        assert.equal(call.target, hexAddress(base + 0x1a80n));
        assert.equal(call.target_offset, 0x1a80);
        assert.equal(index.query({ view: 'functions', query: 'external [GOT]' }).total, 0);
    });
});

test('Executable index supports paging, pause/resume and exact reference-limited coverage', () => {
    const bytes = Buffer.alloc(800000, 0x90);
    for (let i = 0; i < 80; i++) {
        const at = i * 5;
        bytes[at] = 0xe8;
        bytes.writeInt32LE(1024 - at - 5, at + 1);
    }
    bytes[1024] = 0xc3;
    withIndex(bytes, (index, step, finish) => {
        const partial = step();
        assert.equal(partial.done, false);
        assert.ok(partial.scannedBytes >= 512 * 1024 && partial.scannedBytes <= 512 * 1024 + 14);
        const first = index.query({ kind: 'call', query: '1024' });
        const second = index.query({ kind: 'call', query: '1024', from: first.next });
        assert.equal(first.total, 80);
        assert.equal(first.entries.length, 64);
        assert.equal(second.entries.length, 16);
        assert.equal(second.next, null);
        assert.equal(index.query({ view: 'functions', query: '1024' }).entries[0].calls, 80);
        assert.equal(finish().scannedBytes, bytes.length);
    });
    const dense = Buffer.alloc(2 * 1024 * 1024 + 64);
    for (let i = 0; i < dense.length; i += 2) dense[i] = 0xeb;
    withIndex(dense, (index, step, finish) => {
        const result = finish();
        assert.equal(result.limit, 'references');
        assert.equal(result.complete, false);
        assert.equal(result.scannedBytes, 2 * 1024 * 1024);
        assert.equal(result.references, 1048576);
        assert.equal(index.query({ kind: 'branch', from: 1048575 }).entries.length, 1);
    });
});
