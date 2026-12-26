import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { crc32 } from 'node:zlib';
import { BinaryEngine, MAX_FILE_BYTES } from '../web/engine.js';

const wasm = await readFile(new URL('../dist/binarylab.wasm', import.meta.url));
const engine = new BinaryEngine((await WebAssembly.instantiate(wasm, {})).instance);

function number(value) {
    const bytes = [];
    while (value >= 128) {
        bytes.push(value % 128);
        value = Math.floor(value / 128) - 1;
    }
    bytes.push(value + 128);
    return Buffer.from(bytes);
}

function seal(body, sourceChecksum, targetChecksum) {
    const patch = Buffer.concat([body, Buffer.alloc(12)]);
    patch.writeUInt32LE(sourceChecksum, patch.length - 12);
    patch.writeUInt32LE(targetChecksum, patch.length - 8);
    patch.writeUInt32LE(crc32(patch.subarray(0, -4)), patch.length - 4);
    return patch;
}

function referencePatch(source, target, actions, metadata = Buffer.alloc(0)) {
    const header = Buffer.concat([Buffer.from('BPS1'), number(source.length), number(target.length), number(metadata.length), metadata]);
    return seal(Buffer.concat([header, Buffer.from(actions)]), crc32(source), crc32(target));
}

function apply(source, patch) {
    const buffer = engine.upload(source);
    let output;
    try {
        output = engine.applyBps(buffer, patch);
        return Buffer.from(engine.read(output));
    } finally {
        engine.free(output);
        engine.free(buffer);
    }
}

function generate(source, target) {
    const a = engine.upload(source);
    const b = engine.upload(target);
    try {
        return Buffer.from(engine.createBps(a, b));
    } finally {
        engine.free(a);
        engine.free(b);
    }
}

test('BPS decoder accepts all four standard actions, signed deltas and overlapping target copies', () => {
    const source = Buffer.from('0123456789');
    const target = Buffer.from('012AB6712ABABABABABAB');
    // Hand-encoded action sequence: read 3; literal AB; copy 67; copy 12;
    // copy AB from the target twice; repeat the final AB through an overlapping copy.
    const actions = [0x88, 0x85, 65, 66, 0x86, 0x8c, 0x86, 0x8f, 0x87, 0x86, 0x87, 0x85, 0x9f, 0x8c];
    const patch = referencePatch(source, target, actions, Buffer.from('<patch/>'));
    assert.deepEqual(apply(source, patch), target);
});

test('BPS generator uses standard CRC32 and compact commands for local and shifted edits', () => {
    const source = Buffer.alloc(8192);
    for (let i = 0; i < source.length; i++) source[i] = i % 251;
    const modified = Buffer.from(source);
    modified.set([13, 37, 42], 100);
    const cases = [
        [source, source],
        [source, modified],
        [source, Buffer.concat([Buffer.from('prefix'), source])],
        [source, Buffer.concat([source.subarray(0, 100), source.subarray(150)])],
        [Buffer.alloc(0), Buffer.from('new')],
        [Buffer.from('remove'), Buffer.alloc(0)],
        [Buffer.alloc(0), Buffer.alloc(0)]
    ];
    for (const [a, b] of cases) {
        const patch = generate(a, b);
        assert.equal(patch.subarray(0, 4).toString(), 'BPS1');
        assert.equal(patch.readUInt32LE(patch.length - 12), crc32(a));
        assert.equal(patch.readUInt32LE(patch.length - 8), crc32(b));
        assert.equal(patch.readUInt32LE(patch.length - 4), crc32(patch.subarray(0, -4)));
        assert.ok(patch.length < 100);
        assert.deepEqual(apply(a, patch), b);
    }
});

test('BPS patches round-trip randomized edits and unrelated files within the output bound', () => {
    let seed = 198;
    function random() {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return seed;
    }
    function randomBytes(length) {
        return Buffer.from(Array.from({ length }, () => random() >>> 24));
    }
    for (let i = 0; i < 128; i++) {
        const source = randomBytes(random() % 1024);
        const offset = random() % (source.length + 1);
        const removed = random() % (source.length - offset + 1);
        const target = Buffer.concat([source.subarray(0, offset), randomBytes(random() % 128), source.subarray(offset + removed)]);
        const patch = generate(source, target);
        assert.ok(patch.length <= target.length + 64);
        assert.deepEqual(apply(source, patch), target);
    }
    const source = Buffer.alloc(2 * 1024 * 1024, 0x55);
    const target = Buffer.alloc(source.length, 0xaa);
    const patch = generate(source, target);
    assert.ok(patch.length <= target.length + 64);
    assert.deepEqual(apply(source, patch), target);
});

test('BPS rejects corrupt patches, wrong source bytes and wrong target checksums', () => {
    const source = Buffer.from('source bytes');
    const target = Buffer.from('target bytes');
    const patch = generate(source, target);
    const corrupted = Buffer.from(patch);
    corrupted[8] ^= 0x20;
    assert.throws(() => apply(source, corrupted), /patch CRC32/);
    assert.throws(() => apply(Buffer.from('wrong! bytes'), patch), /source file size or CRC32/);
    assert.throws(() => apply(Buffer.alloc(0), patch), /source file size or CRC32/);
    const badTarget = Buffer.from(patch);
    badTarget.writeUInt32LE(0, badTarget.length - 8);
    badTarget.writeUInt32LE(crc32(badTarget.subarray(0, -4)), badTarget.length - 4);
    assert.throws(() => apply(source, badTarget), /target CRC32/);
    assert.throws(() => apply(source, patch.subarray(0, 10)), /BPS header/);
});

test('BPS rejects malformed actions and declared output beyond the file limit', () => {
    const source = Buffer.from('abc');
    const target = Buffer.from('x');
    const malformed = [
        [0x80],                  // A source-read may be legal, but would fail target CRC.
        [0x85, 120, 121],        // A two-byte literal cannot fit a one-byte target.
        [0x81],                  // A literal without its byte.
        [0x82, 0x83],            // SourceCopy seeks before the source.
        [0x82, 0x88],            // SourceCopy seeks beyond the source.
        [0x83, 0x80],            // TargetCopy reads a byte that hasn't been written.
        [0, 0, 0, 0, 0, 0x80],  // Oversized encoded action.
        [],                      // A nonempty target without actions.
        [0x81, 120, 0x80]        // Extra action after the target is complete.
    ];
    for (const [index, actions] of malformed.entries()) {
        const patch = referencePatch(source, target, actions);
        assert.throws(() => apply(source, patch), index === 0 ? /target CRC32/ : /Malformed BPS action/);
    }
    const hugeHeader = Buffer.concat([Buffer.from('BPS1'), number(source.length), number(MAX_FILE_BYTES + 1), number(0)]);
    assert.throws(() => apply(source, seal(hugeHeader, crc32(source), 0)), /64 MiB/);
    const badMetadata = Buffer.concat([Buffer.from('BPS1'), number(source.length), number(target.length), number(100)]);
    assert.throws(() => apply(source, seal(badMetadata, crc32(source), crc32(target))), /BPS header/);
});

test('BPS supports the 64 MiB file limit without changing the source buffer', () => {
    const a = engine.allocate(MAX_FILE_BYTES);
    const b = engine.allocate(MAX_FILE_BYTES);
    let output;
    try {
        engine.view(a).fill(0xa5);
        engine.view(b).fill(0xa5);
        engine.view(b)[MAX_FILE_BYTES - 1] = 0x42;
        const patch = engine.createBps(a, b);
        assert.ok(patch.length < 64);
        output = engine.applyBps(a, patch);
        assert.equal(output.length, MAX_FILE_BYTES);
        assert.equal(engine.view(output)[MAX_FILE_BYTES - 1], 0x42);
        assert.equal(engine.view(a)[MAX_FILE_BYTES - 1], 0xa5);
        assert.equal(crc32(engine.view(output)), crc32(engine.view(b)));
    } finally {
        engine.free(output);
        engine.free(a);
        engine.free(b);
    }
});

test('BPS delta generation compresses moved source blocks and repeated target bytes', () => {
    let seed = 12;
    const source = Buffer.from(Array.from({ length: 262144 }, () => {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return seed >>> 24;
    }));
    const target = Buffer.concat([
        source.subarray(0, 12), Buffer.from('local patch test'), source.subarray(100, 100000),
        Buffer.alloc(16384, 0x33), source.subarray(180000), source.subarray(125000, 140000)
    ]);
    const patch = generate(source, target);
    assert.ok(patch.length < 1024);
    assert.deepEqual(apply(source, patch), target);
});

test('BPS structure reports expose bounded encoded fields, metadata, actions and CRC32 footer', () => {
    const source = Buffer.from('abc');
    const target = Buffer.from('x');
    const patch = referencePatch(source, target, [0x81, 120], Buffer.from('metadata'));
    function inspect(bytes) {
        const buffer = engine.upload(bytes);
        try { return engine.inspect(buffer); }
        finally { engine.free(buffer); }
    }
    const report = inspect(patch);
    assert.equal(report.format, 'BPS');
    assert.equal(report.warnings.length, 0);
    assert.equal(report.fields.find(field => field.name === 'Source size').value, '3 B');
    assert.equal(report.fields.find(field => field.name === 'Target size').value, '1 B');
    assert.equal(report.regions.find(region => region.name === 'Metadata').length, 8);
    assert.equal(report.regions.find(region => region.name === 'Action stream').length, 2);
    assert.equal(report.regions.find(region => region.name === 'Checksums').offset, patch.length - 12);
    const broken = Buffer.from(patch);
    broken[broken.length - 1] ^= 1;
    assert.ok(inspect(broken).warnings.includes('Patch CRC32 mismatch.'));
    for (let length = 4; length < patch.length; length++) {
        const truncated = inspect(patch.subarray(0, length));
        assert.equal(truncated.format, 'BPS');
        assert.ok(truncated.warnings.length);
        for (const field of truncated.fields) assert.ok(field.offset + field.length <= length);
        for (const region of truncated.regions) if (region.selectable) assert.ok(region.offset + region.length <= length);
    }
});
