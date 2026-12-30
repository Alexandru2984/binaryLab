import { deflateSync, zstdCompressSync, constants } from 'node:zlib';
import { arm64Words, dwarfFixture } from './fixtures.js';

function uleb(value) {
    const bytes = [];
    do {
        bytes.push((value & 127) | (value > 127 ? 128 : 0));
        value >>>= 7;
    } while (value);
    return Buffer.from(bytes);
}

export function machLinkageFixture(arm = false, legacy = false) {
    const bytes = Buffer.alloc(0x800), base = 0x100000000n;
    const u32 = (at, value) => bytes.writeUInt32LE(value, at);
    const u16 = (at, value) => bytes.writeUInt16LE(value, at);
    const u64 = (at, value) => bytes.writeBigUInt64LE(BigInt(value), at);
    u32(0, 0xfeedfacf); u32(4, arm ? 0x0100000c : 0x01000007); u32(8, arm ? 0 : 3);
    u32(12, 2); u32(16, 6);
    function segment(at, size, name, address, offset, length, prot, sections) {
        u32(at, 0x19); u32(at + 4, size); bytes.write(name, at + 8);
        u64(at + 24, address); u64(at + 32, length); u64(at + 40, offset); u64(at + 48, length);
        u32(at + 56, prot); u32(at + 60, prot); u32(at + 64, sections);
    }
    function section(at, name, offset, size, flags) {
        bytes.write(name, at); bytes.write('__TEXT', at + 16);
        u64(at + 32, base + BigInt(offset)); u64(at + 40, size); u32(at + 48, offset); u32(at + 52, 2); u32(at + 64, flags);
    }
    segment(32, 232, '__TEXT', base, 0, 0x600, 5, 2);
    section(104, '__text', 0x200, 0x40, 0x80000400);
    section(184, '__unwind_info', 0x300, 0x100, 0);
    segment(264, 72, '__LINKEDIT', base + 0x1000n, 0x600, 0x200, 1, 0);
    u32(336, 0x80000028); u32(340, 24); u64(344, 0x200);
    u32(360, 0x26); u32(364, 16); u32(368, 0x600); u32(372, 6);
    bytes.set([0x80, 4, 16, 16, 16, 0], 0x600);
    const exportCommand = 376, trieOffset = 0x620;
    const exports = [
        ['_entry', 0, 0x200], ['_helper', 0, 0x210], ['_weak', 4, 0x220],
        ['_reexport', 8, 1, Buffer.from('_external\0')], ['_abs', 2, 0x1234],
        ['_tls', 1, 0x260], ['_stub', 16, 0x230, uleb(0x210)],
    ];
    const leaves = exports.map(([, flags, value, extra = Buffer.alloc(0)]) => {
        const payload = Buffer.concat([uleb(flags), uleb(value), extra]);
        return Buffer.concat([uleb(payload.length), payload, Buffer.of(0)]);
    });
    let rootLength = 0, root, leafOffsets;
    do {
        let next = rootLength;
        leafOffsets = leaves.map(leaf => { const offset = next; next += leaf.length; return offset; });
        root = Buffer.concat([Buffer.of(0, exports.length), ...exports.flatMap(([name], i) => [Buffer.from(name + '\0'), uleb(leafOffsets[i])])]);
        if (root.length === rootLength) break;
        rootLength = root.length;
    } while (true);
    const trie = Buffer.concat([root, ...leaves]);
    const exportFields = exportCommand + (legacy ? 40 : 8);
    const dylib = exportCommand + (legacy ? 48 : 16);
    u32(exportCommand, legacy ? 0x80000022 : 0x80000033); u32(exportCommand + 4, legacy ? 48 : 16);
    u32(exportFields, trieOffset); u32(exportFields + 4, trie.length); bytes.set(trie, trieOffset);
    u32(dylib, 12); u32(dylib + 4, 48); u32(dylib + 8, 24); bytes.write('/usr/lib/libTest.dylib', dylib + 24);
    u32(20, dylib + 48 - 32);
    if (!arm) bytes.fill(0x90, 0x200, 0x240);
    for (let i = 0; i < 4; i++) {
        const code = arm ? arm64Words([0xa9bf7bfd, 0x52800000 | ((i + 1) << 5), 0xa8c17bfd, 0xd65f03c0])
            : Buffer.from([0x55, 0x48, 0x89, 0xe5, 0xb8, i + 1, 0, 0, 0, 0x5d, 0xc3]);
        bytes.set(code, 0x200 + i * 16);
    }
    const unwindOffset = 0x300, encoding = arm ? 0x04000000 : 0x01000000;
    for (const [i, value] of [1, 28, 1, 32, 0, 32, 3, encoding, 0x200, 0x60, 0, 0x220, 0x80, 0, 0x240, 0, 0].entries()) u32(unwindOffset + 4 * i, value);
    u32(0x360, 2); u16(0x364, 8); u16(0x366, 1); u32(0x368, 0x200); u32(0x36c, encoding);
    u32(0x380, 3); u16(0x384, 12); u16(0x386, 2); u16(0x388, 20); u16(0x38a, 1);
    u32(0x38c, 0); u32(0x390, 0x01000010); u32(0x394, encoding + 0x80000000);
    return { bytes, base, trieOffset, trieLength: trie.length, leafOffsets, exportFields, unwindOffset };
}

export function compressedDwarfFixture(format) {
    const { bytes, start } = dwarfFixture();
    const names = Buffer.from(`\0.text\0${format === 'gnu' ? '.zdebug_info\0.zdebug_abbrev\0.zdebug_line' : '.debug_info\0.debug_abbrev\0.debug_line'}\0.shstrtab\0`);
    for (const [i, name] of ['info', 'abbrev', 'line'].entries()) {
        const header = 0x800 + (i + 2) * 64, offset = 0x300 + i * 0x100;
        const raw = bytes.subarray(offset, offset + Number(bytes.readBigUInt64LE(header + 32)));
        const compressed = format === 'zstd' ? zstdCompressSync(raw, { params: { [constants.ZSTD_c_checksumFlag]: 1 } }) : deflateSync(raw);
        const prefix = Buffer.alloc(format === 'gnu' ? 12 : 24);
        if (format === 'gnu') {
            prefix.write('ZLIB'); prefix.writeBigUInt64BE(BigInt(raw.length), 4);
        } else {
            prefix.writeUInt32LE(format === 'zstd' ? 2 : 1); prefix.writeBigUInt64LE(BigInt(raw.length), 8); prefix.writeBigUInt64LE(1n, 16);
            bytes.writeBigUInt64LE(0x800n, header + 8); bytes.writeBigUInt64LE(8n, header + 48);
        }
        const data = Buffer.concat([prefix, compressed]);
        if (data.length > 0x100) throw new Error('Compressed fixture section exceeds its slot');
        bytes.set(data, offset);
        bytes.writeUInt32LE(names.indexOf(`.${format === 'gnu' ? 'z' : ''}debug_${name}`), header);
        bytes.writeBigUInt64LE(BigInt(data.length), header + 32);
    }
    bytes.set(names, 0x600); bytes.writeUInt32LE(names.indexOf('.shstrtab'), 0x800 + 5 * 64); bytes.writeBigUInt64LE(BigInt(names.length), 0x800 + 5 * 64 + 32);
    return { bytes, start };
}

export function machImportFixture({ arm = false, chained = false, pointerFormat = arm ? 9 : 2, importFormat = 1, indirect = true, multi = false } = {}) {
    const bytes = Buffer.alloc(0x3000), base = 0x100000000n;
    const u32 = (at, value) => bytes.writeUInt32LE(value, at);
    const u16 = (at, value) => bytes.writeUInt16LE(value, at);
    const u64 = (at, value) => bytes.writeBigUInt64LE(BigInt(value), at);
    u32(0, 0xfeedfacf); u32(4, arm ? 0x0100000c : 0x01000007); u32(8, arm ? 0 : 3); u32(12, 2); u32(24, 128);
    let cursor = 32, commands = 0;
    function command(kind, size) {
        const at = cursor;
        u32(at, kind); u32(at + 4, size); cursor += size; commands++;
        return at;
    }
    function segment(name, offset, prot, sections) {
        const at = command(0x19, 72 + 80 * sections);
        bytes.write(name, at + 8); u64(at + 24, base + BigInt(offset)); u64(at + 32, 0x1000);
        u64(at + 40, offset); u64(at + 48, 0x1000); u32(at + 56, prot); u32(at + 60, prot); u32(at + 64, sections);
        return at + 72;
    }
    function section(at, name, segment, offset, size, flags, indirectStart = 0, stubSize = 0) {
        bytes.write(name, at); bytes.write(segment, at + 16); u64(at + 32, base + BigInt(offset)); u64(at + 40, size);
        u32(at + 48, offset); u32(at + 52, 2); u32(at + 64, flags); u32(at + 68, indirectStart); u32(at + 72, stubSize);
    }
    const text = segment('__TEXT', 0, 5, 2), stubSize = arm ? 12 : 6;
    section(text, '__text', '__TEXT', 0x400, 0x40, 0x80000400);
    section(text + 80, '__stubs', '__TEXT', 0x440, stubSize, 0x80000408, 0, stubSize);
    const got = segment('__DATA', 0x1000, 3, 1);
    section(got, '__got', '__DATA', 0x1000, 0x80, 6, 1);
    segment('__LINKEDIT', 0x2000, 1, 0);
    u64(command(0x80000028, 24) + 8, 0x400);
    const library = command(12, 48); u32(library + 8, 24); bytes.write('/usr/lib/libTest.dylib', library + 24);
    const binding = command(chained ? 0x80000034 : 0x80000022, chained ? 16 : 48);
    const sym = command(2, 24); u32(sym + 8, 0x2180); u32(sym + 12, 3); u32(sym + 16, 0x21c0); u32(sym + 20, 32);
    bytes.write('\0_entry\0_external\0_weak\0', 0x21c0);
    for (const [i, nameOffset] of [1, 8, 18].entries()) {
        const at = 0x2180 + i * 16; u32(at, nameOffset); bytes[at + 4] = i === 0 ? 15 : 1;
        bytes[at + 5] = i === 0 ? 1 : 0; u16(at + 6, i ? 0x100 | (i === 2 ? 64 : 0) : 0);
        if (i === 0) u64(at + 8, base + 0x400n);
    }
    let dysym = 0;
    if (indirect) {
        dysym = command(11, 80); u32(dysym + 56, 0x2200); u32(dysym + 60, 17);
        for (let i = 0; i < 17; i++) u32(0x2200 + 4 * i, i === 0 || i === 1 ? 1 : 0x80000000);
    }
    u32(16, commands); u32(20, cursor - 32);
    if (arm) {
        bytes.set(arm64Words([0x94000010, 0xb0000008, 0xf9400108, 0xd63f0100, 0xd65f03c0]), 0x400);
        bytes.set(arm64Words([0xb0000010, 0xf9400210, 0xd61f0200]), 0x440);
    } else {
        bytes.fill(0x90, 0x400, 0x440);
        bytes.set([0xe8, 0, 0, 0, 0, 0xff, 0x15, 0, 0, 0, 0, 0xc3], 0x400);
        bytes.writeInt32LE(0x440 - 0x405, 0x401); bytes.writeInt32LE(0x1000 - 0x40b, 0x407);
        bytes.set([0xff, 0x25, 0, 0, 0, 0], 0x440); bytes.writeInt32LE(0x1000 - 0x446, 0x442);
    }
    const name = value => Buffer.from(value + '\0');
    let info = 0, importTable = 0, chainSize = 0;
    if (!chained) {
        const streams = [
            Buffer.concat([Buffer.of(0x11, 0x40), name('_external'), Buffer.of(0x51, 0x60, 0x7e, 0x71, 0, 0x90, 0x80, 8, 0xa0, 0, 0xb0, 0x3e, 0x41), name('_weak'), Buffer.of(0xc0, 2, 0, 0)]),
            Buffer.concat([Buffer.of(0x40), name('_weak'), Buffer.of(0x51, 0x71, 48, 0x90, 0)]),
            Buffer.concat([Buffer.of(0x11, 0x40), name('_external'), Buffer.of(0x71, 56, 0x90, 0, 0x3f, 0x40), name('_main'), Buffer.of(0x71, 64, 0x90, 0)]),
        ];
        for (const [i, stream] of streams.entries()) {
            const at = 0x2000 + i * 0x60; bytes.set(stream, at); u32(binding + 16 + i * 8, at); u32(binding + 20 + i * 8, stream.length);
        }
    } else {
        const starts = 0x201c;
        u32(starts, 3); u32(starts + 8, 16);
        info = starts + 16;
        const size = multi ? 28 : 24;
        u32(info, size); u16(info + 4, 4096); u16(info + 6, pointerFormat); u64(info + 8, 0x1000); u16(info + 20, 1);
        u16(info + 22, multi ? 0x8001 : 0);
        if (multi) { u16(info + 24, 0); u16(info + 26, 0x8020); }
        importTable = info + size;
        const width = importFormat === 1 ? 4 : importFormat === 2 ? 8 : 16;
        const strings = importTable + width * 2;
        bytes.set(Buffer.concat([name('_external'), name('_weak')]), strings);
        for (const [i, offset] of [0, 10].entries()) {
            const at = importTable + width * i;
            if (importFormat === 3) { u64(at, BigInt(i ? 0x1fffe : 1) | BigInt(offset) << 32n); u64(at + 8, i ? 7 : 0); }
            else { u32(at, (i ? 0x1fe : 1) | (offset << 9)); if (importFormat === 2) bytes.writeInt32LE(i ? -7 : 0, at + 4); }
        }
        chainSize = strings + 16 - 0x2000;
        u32(binding + 8, 0x2000); u32(binding + 12, chainSize);
        u32(0x2004, starts - 0x2000); u32(0x2008, importTable - 0x2000); u32(0x200c, strings - 0x2000); u32(0x2010, 2); u32(0x2014, importFormat);
        const auth = [1, 9, 12].includes(pointerFormat);
        const bind = 1n << BigInt(auth ? 62 : 63), next = BigInt(auth ? 1 : 2) << 51n;
        u64(0x1000, bind | next); u64(0x1008, 0x400n | next);
        u64(0x1010, bind | 1n | (auth ? (1n << 63n) : (3n << 24n)));
        if (multi) u64(0x1020, bind);
    }
    return { bytes, base, binding, sym, dysym, info, importTable, chainSize, got };
}
