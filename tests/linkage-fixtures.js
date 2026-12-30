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
