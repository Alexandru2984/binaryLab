import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeSymbolIndex, hexAddress } from '../web/native-engine.js';
import { NativeFingerprintCatalog, normalizedBodyFingerprint, fingerprintQuery, fingerprintExport } from '../web/native-fingerprints.js';
import { nativeFingerprintFixture } from './fixtures.js';

const decoder = new NativeDecoder((await WebAssembly.instantiate(await readFile(new URL('../dist/native-code.wasm', import.meta.url)), {})).instance);
const engine = new BinaryEngine((await WebAssembly.instantiate(await readFile(new URL('../dist/binarylab.wasm', import.meta.url)), {})).instance);

async function catalog(bytes) {
    const buffer = engine.upload(bytes);
    try {
        const layout = nativeLayout(engine, buffer);
        const result = new NativeFingerprintCatalog(layout, nativeSymbolIndex(engine, buffer, layout));
        while (!result.state().done) await result.step(engine, decoder, buffer);
        return result;
    } finally { engine.free(buffer); }
}

test('Unnamed PE bodies match by exact bytes or normalized address fields across moved addresses', async () => {
    const { a, b, base } = nativeFingerprintFixture();
    const left = await catalog(a), right = await catalog(b);
    const first = hexAddress(base + 0x1010n), moved = hexAddress(base + 0x1020n), second = hexAddress(base + 0x1040n);
    assert.equal(left.state().exact, 2);
    assert.equal(right.state().normalized, 2);
    assert.deepEqual(left.records.map(entry => entry.names), [[], []]);
    assert.equal(left.records[0].exact, createHash('sha256').update(a.subarray(0x210, 0x218)).digest('hex'));
    const exact = fingerprintQuery(left, right, { method: 'exact' });
    assert.equal(exact.total, 1);
    assert.equal(exact.entries[0].a[0].address, second);
    const normalized = fingerprintQuery(left, right, { method: 'normalized' });
    assert.equal(normalized.total, 2);
    assert.equal(normalized.entries.find(group => group.a[0].address === first).b[0].address, moved);
    assert.equal(fingerprintQuery(left, right, { method: 'normalized', query: moved }).total, 1);
    const report = fingerprintExport(left, right, 'normalized');
    assert.equal(report.groups.length, 2);
    assert.equal(report.coverage.done, true);
    assert.equal(report.groups[0].a[0].normalized.length, 64);
    assert.equal(fingerprintQuery(left, right, { method: 'exact', filter: 'only-a' }).total, 1);
});

test('Normalization preserves normal immediates, internal targets and untouched padding', async () => {
    const hash = (bytes, address = 0x1000n) => normalizedBodyFingerprint(decoder, Uint8Array.from(bytes), address);
    assert.equal(await hash([0xe8, 0x20, 0, 0, 0, 0xc3]), await hash([0xe8, 0x30, 0, 0, 0, 0xc3], 0x2000n));
    assert.notEqual(await hash([0xb8, 1, 0, 0, 0, 0xc3]), await hash([0xb8, 2, 0, 0, 0, 0xc3]));
    assert.notEqual(await hash([0x75, 1, 0x90, 0xc3]), await hash([0x75, 0, 0x90, 0xc3]));
    assert.notEqual(await hash([0xc3, 0x90]), await hash([0xc3, 0xcc]));
    assert.equal(await hash([0x0f]), null);
    assert.equal(await hash([0x75, 0x01, 0x66, 0x90, 0xc3]), null);
    assert.equal(await hash(Array(513).fill(0x90)), null);
    // Known internal absolute memory references normalize to relative offsets.
    const absolute = (target) => [0x48, 0xa1, ...Array.from({ length: 8 }, (_, i) => Number((target >> BigInt(i * 8)) & 255n)), 0xc3];
    assert.equal(await hash(absolute(0x100an)), await hash(absolute(0x200an), 0x2000n));
    assert.notEqual(await hash(absolute(0x100an)), await hash(absolute(0x2009n), 0x2000n));
});

test('Ambiguous duplicate groups preserve all addresses in export and never produce automatic pairs', async () => {
    const { a, b } = nativeFingerprintFixture();
    // Make both mapped extents eight bytes and give them identical bodies.
    a.writeUInt32LE(0x1048, 0x310);
    a.set(a.subarray(0x210, 0x218), 0x240);
    const left = await catalog(a), right = await catalog(b);
    const same = fingerprintQuery(left, right, { method: 'normalized', filter: 'ambiguous' });
    assert.equal(same.total, 1);
    assert.equal(same.entries[0].aCount, 2);
    assert.equal(same.entries[0].bCount, 1);
    assert.equal(fingerprintQuery(left, right, { method: 'normalized' }).total, 0);
    assert.equal(fingerprintExport(left, right, 'normalized').groups.find(group => group.kind === 'ambiguous').a.length, 2);
});

test('Catalog steps are bounded, pauseable and report oversized and unavailable normalized bodies', async () => {
    const bytes = new Uint8Array(1024 * 80).fill(0x90);
    bytes[0] = 0x0f; // truncated one-byte function
    const buffer = engine.upload(bytes);
    try {
        const layout = nativeLayout(engine, buffer);
        const extents = new Map(Array.from({ length: 40 }, (_, i) => [hexAddress(BigInt(i)), { length: 1, source: 'test' }]));
        extents.set(hexAddress(100n), { length: 65537, source: 'test' });
        const scan = new NativeFingerprintCatalog(layout, { extents, functionNames: new Map(), warnings: [] });
        await scan.step(engine, decoder, buffer);
        assert.equal(scan.state().processed, 16);
        assert.equal(scan.state().done, false);
        const saved = scan.records[0];
        while (!scan.state().done) await scan.step(engine, decoder, buffer);
        assert.equal(scan.records[0], saved);
        assert.equal(scan.state().exact, 40);
        assert.equal(scan.state().normalized, 39);
        assert.equal(scan.state().skippedSize, 1);
        const duplicates = fingerprintQuery(scan, scan, { filter: 'ambiguous' });
        assert.equal(duplicates.entries[0].aCount, 39);
        assert.equal(duplicates.entries[0].a.length, 4);
        assert.equal(fingerprintExport(scan, scan, 'exact').groups.find(group => group.kind === 'ambiguous').a.length, 39);
    } finally { engine.free(buffer); }
});
