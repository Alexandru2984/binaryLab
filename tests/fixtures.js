export function elfFixture(wide = true, little = true) {
    const bytes = new Uint8Array(512);
    bytes.set([0x7f, 0x45, 0x4c, 0x46, wide ? 2 : 1, little ? 1 : 2, 1]);
    const v = new DataView(bytes.buffer);
    const word = wide ? 8 : 4;
    const write = (offset, value, width) => {
        if (width === 8) v.setBigUint64(offset, BigInt(value), little);
        else if (width === 4) v.setUint32(offset, value, little);
        else v.setUint16(offset, value, little);
    };
    write(16, 2, 2);
    write(18, wide ? 62 : 3, 2);
    write(24, 0x1234, word);
    write(24 + word, 0, word);
    write(24 + 2 * word, 64, word);
    const tail = 24 + 3 * word;
    write(tail + 4, wide ? 64 : 52, 2);
    write(tail + 10, wide ? 64 : 40, 2);
    write(tail + 12, 3, 2);
    write(tail + 14, 1, 2);
    const stride = wide ? 64 : 40;
    const addr = 8 + word;
    const strings = new TextEncoder().encode('\0.shstrtab\0.text\0');
    bytes.set(strings, 300);
    for (const [index, name, type, offset, size] of [[1, 1, 3, 300, strings.length], [2, 11, 1, 400, 4]]) {
        const s = 64 + index * stride;
        write(s, name, 4);
        write(s + 4, type, 4);
        write(s + addr + word, offset, word);
        write(s + addr + 2 * word, size, word);
    }
    bytes.set([0xde, 0xad, 0xbe, 0xef], 400);
    return bytes;
}

export function peFixture(wide = true) {
    const bytes = new Uint8Array(512);
    const v = new DataView(bytes.buffer);
    bytes.set([77, 90]);
    v.setUint32(60, 64, true);
    bytes.set([80, 69, 0, 0], 64);
    v.setUint16(68, wide ? 0x8664 : 0x14c, true);
    v.setUint16(70, 1, true);
    v.setUint16(84, 112, true);
    v.setUint16(88, wide ? 0x20b : 0x10b, true);
    v.setUint32(104, 0x1000, true);
    if (wide) v.setBigUint64(112, 0x140000000n, true);
    else v.setUint32(116, 0x400000, true);
    bytes.set(new TextEncoder().encode('.text'), 200);
    v.setUint32(212, 0x1000, true);
    v.setUint32(216, 16, true);
    v.setUint32(220, 400, true);
    return bytes;
}

export const wasmFixture = Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0, 0, 4, 3, 102, 111, 111, 1, 1, 0);

export function elfSymbolFixture(wide = true, little = true, relocatable = false, extendedCount = false) {
    const bytes = Buffer.alloc(2048);
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const word = wide ? 8 : 4;
    const stride = wide ? 64 : 40;
    const entrySize = wide ? 24 : 16;
    const write = (offset, value, width) => {
        if (width === 8) v.setBigUint64(offset, BigInt(value), little);
        else if (width === 4) v.setUint32(offset, value, little);
        else if (width === 2) v.setUint16(offset, value, little);
        else v.setUint8(offset, value);
    };
    bytes.set([0x7f, 0x45, 0x4c, 0x46, wide ? 2 : 1, little ? 1 : 2, 1]);
    write(16, relocatable ? 1 : 3, 2);
    write(18, wide ? 62 : 3, 2);
    write(20, 1, 4);
    const tail = 24 + 3 * word;
    write(24 + 2 * word, 64, word);
    write(tail + 4, wide ? 64 : 52, 2);
    write(tail + 10, stride, 2);
    write(tail + 12, extendedCount ? 0 : 8, 2);
    const section = (index, type, address, offset, size, link = 0, entries = 0, flags = 0) => {
        const s = 64 + index * stride;
        write(s + 4, type, 4);
        write(s + 8, flags, word);
        write(s + 8 + word, address, word);
        write(s + 8 + word * 2, offset, word);
        write(s + 8 + word * 3, size, word);
        write(s + 8 + word * 4, link, 4);
        write(s + 16 + word * 5, entries, word);
    };
    if (extendedCount) section(0, 0, 0, 0, 8);
    const address = relocatable ? 0 : 0x1000;
    section(1, 1, address, 1024, 64, 0, 0, 6);
    bytes.fill(0x90, 1024, 1088);
    const dynamicNames = Buffer.from('\0external\0defined\0hidden\0zero\0tls\0');
    bytes.set(dynamicNames, 1100);
    section(2, 3, 0, 1100, dynamicNames.length);
    section(3, 11, 0, 1200, 6 * entrySize, 2, entrySize);
    const staticNames = Buffer.from('\0local_data\0extended\0unresolved\0');
    bytes.set(staticNames, 1400);
    section(4, 3, 0, 1400, staticNames.length);
    section(5, 2, 0, 1500, 4 * entrySize, 4, entrySize);
    section(6, 8, relocatable ? 0 : 0x2000, 0, 64, 0, 0, 3);
    section(7, 18, 0, 1700, 16, 5, 4);
    write(1700 + 2 * 4, 1, 4);
    const symbol = (table, strings, index, name, info, other, shndx, value, size) => {
        const s = table + index * entrySize;
        const infoAt = s + (wide ? 4 : 12);
        const valueAt = s + (wide ? 8 : 4);
        write(s, strings.indexOf(Buffer.from(name)), 4);
        write(infoAt, info, 1);
        write(infoAt + 1, other, 1);
        write(infoAt + 2, shndx, 2);
        write(valueAt, value, word);
        write(valueAt + word, size, word);
    };
    symbol(1200, dynamicNames, 1, 'external', 0x12, 0, 0, 0, 0);
    symbol(1200, dynamicNames, 2, 'defined', 0x12, 0, 1, address + 8, 4);
    symbol(1200, dynamicNames, 3, 'hidden', 0x12, 2, 1, address + 16, 0);
    symbol(1200, dynamicNames, 4, 'zero', 0x11, 0, 6, relocatable ? 0 : 0x2000, 8);
    symbol(1200, dynamicNames, 5, 'tls', 0x16, 0, 1, 4, 4);
    symbol(1500, staticNames, 1, 'local_data', 0x01, 0, 1, address + 12, 2);
    symbol(1500, staticNames, 2, 'extended', 0x12, 0, 65535, address + 20, 4);
    symbol(1500, staticNames, 3, 'unresolved', 0x12, 0, 0, 0, 0);
    return bytes;
}

export function nativeSymbolFixture() {
    const bytes = elfSymbolFixture();
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    v.setBigUint64(24, 0x1008n, true);
    v.setBigUint64(32, 1800n, true);
    v.setUint16(54, 56, true);
    v.setUint16(56, 2, true);
    for (const [i, offset, va, flags] of [[0, 1024, 0x1000, 5], [1, 1100, 0x2000, 4]]) {
        const p = 1800 + i * 56;
        v.setUint32(p, 1, true);
        v.setUint32(p + 4, flags, true);
        v.setBigUint64(p + 8, BigInt(offset), true);
        v.setBigUint64(p + 16, BigInt(va), true);
        v.setBigUint64(p + 32, i === 0 ? 64n : 80n, true);
        v.setBigUint64(p + 40, i === 0 ? 64n : 80n, true);
    }
    v.setBigUint64(1200 + 2 * 24 + 16, 6n, true); // defined's call and return
    v.setBigUint64(1500 + 2 * 24 + 8, 0x1020n, true);
    bytes.set([0xe8, 3, 0, 0, 0, 0xc3], 1032); // defined -> hidden
    bytes.set([0x48, 0x8d, 0x05, 0x11, 0x10, 0, 0, 0x48, 0x8d, 0x1d, 0x18, 0x10, 0, 0, 0xc3], 1040);
    bytes[1056] = 0xc3;
    bytes.set(Buffer.from('native hello\0'), 1140);
    bytes.set(Buffer.from('wide!\0', 'utf16le'), 1154);
    return bytes;
}

export function nativeCompareFixture() {
    const a = nativeSymbolFixture();
    const b = Buffer.from(a);
    const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
    v.setBigUint64(24, 0x3008n, true);
    v.setBigUint64(64 + 64 + 16, 0x3000n, true); // .text VA
    v.setBigUint64(1800 + 16, 0x3000n, true); // executable PT_LOAD VA
    v.setBigUint64(1200 + 2 * 24 + 8, 0x3008n, true);
    v.setBigUint64(1200 + 2 * 24 + 16, 7n, true);
    v.setBigUint64(1200 + 3 * 24 + 8, 0x3020n, true);
    v.setBigUint64(1500 + 1 * 24 + 8, 0x300cn, true);
    v.setBigUint64(1500 + 2 * 24 + 8, 0x3038n, true);
    b.set([0xe8, 0x13, 0, 0, 0, 0x90, 0xc3], 1032); // moved named call target, inserted NOP
    b[1056] = 0xc3;
    b[1080] = 0xc3;
    return { a, b };
}

export function peSymbolFixture(wide = true) {
    const bytes = Buffer.alloc(4096);
    const width = wide ? 8 : 4;
    const opt = 88;
    const optSize = wide ? 240 : 224;
    const dir = opt + (wide ? 112 : 96);
    const section = opt + optSize;
    const off = rva => 512 + rva - 0x1000;
    const u16 = (at, value) => bytes.writeUInt16LE(value, at);
    const u32 = (at, value) => bytes.writeUInt32LE(value, at);
    const text = (rva, value) => bytes.write(value + '\0', off(rva));
    bytes.set([77, 90]);
    u32(60, 64);
    bytes.set([80, 69, 0, 0], 64);
    u16(68, wide ? 0x8664 : 0x14c);
    u16(70, 1);
    u16(84, optSize);
    u16(opt, wide ? 0x20b : 0x10b);
    u32(opt + 60, 512);
    u32(dir - 4, 16);
    u32(dir, 0x1100);
    u32(dir + 4, 0x100);
    u32(dir + 8, 0x1300);
    u32(dir + 12, 40);
    bytes.write('.data', section);
    u32(section + 8, bytes.length - 512);
    u32(section + 12, 0x1000);
    u32(section + 16, bytes.length - 512);
    u32(section + 20, 512);

    const e = off(0x1100);
    u32(e + 12, 0x1150);
    u32(e + 16, 7);
    u32(e + 20, 4);
    u32(e + 24, 3);
    u32(e + 28, 0x1160);
    u32(e + 32, 0x1170);
    u32(e + 36, 0x1180);
    text(0x1150, 'TEST.dll');
    [0x1500, 0x11b0, 0x1510, 0].forEach((value, i) => u32(off(0x1160) + i * 4, value));
    [0x1190, 0x1198, 0x11a0].forEach((value, i) => u32(off(0x1170) + i * 4, value));
    [0, 0, 1].forEach((value, i) => u16(off(0x1180) + i * 2, value));
    text(0x1190, 'Alpha');
    text(0x1198, 'Alias');
    text(0x11a0, 'Forward');
    text(0x11b0, 'OTHER.Run');
    bytes[off(0x1500)] = 0xc3;
    bytes[off(0x1510)] = 0xc3;

    const i = off(0x1300);
    u32(i, 0x1340);
    u32(i + 12, 0x1380);
    u32(i + 16, 0x1360);
    const ordinal = (wide ? 1n << 63n : 1n << 31n) | 42n;
    for (const rva of [0x1340, 0x1360]) {
        [0x13a0n, ordinal, 0n].forEach((value, j) => {
            const at = off(rva) + width * j;
            if (wide) bytes.writeBigUInt64LE(value, at);
            else u32(at, Number(value));
        });
    }
    text(0x1380, 'LIB.dll');
    u16(off(0x13a0), 9);
    text(0x13a2, 'Imported');
    return bytes;
}

function wasmNumber(value) {
    const bytes = [];
    let n = BigInt(value);
    do {
        const low = Number(n & 127n);
        n >>= 7n;
        bytes.push(n ? low | 128 : low);
    } while (n);
    return Buffer.from(bytes);
}

function wasmName(value) {
    const bytes = Buffer.from(value);
    return Buffer.concat([wasmNumber(bytes.length), bytes]);
}

function wasmVector(items) {
    return Buffer.concat([wasmNumber(items.length), ...items.map(item => Buffer.from(item))]);
}

function wasmSection(id, items) {
    const payload = wasmVector(items);
    return Buffer.concat([Buffer.of(id), wasmNumber(payload.length), payload]);
}

function wasmImport(module, name, descriptor) {
    return Buffer.concat([wasmName(module), wasmName(name), Buffer.from(descriptor)]);
}

function wasmExport(name, kind, index) {
    return Buffer.concat([wasmName(name), Buffer.of(kind), wasmNumber(index)]);
}

export function wasmSymbolFixture() {
    return Buffer.concat([
        Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
        wasmSection(1, [[0x60, 0, 0]]),
        wasmSection(2, [
            wasmImport('env', 'log', [0, 0]),
            wasmImport('env', 'table', [1, 0x70, 1, 2, 4]),
            wasmImport('env', 'memory', [2, 3, 1, 2]),
            wasmImport('env', 'global', [3, 0x7f, 1]),
            wasmImport('env', 'tag', [4, 0, 0]),
            wasmImport('módulo', 'ação', [3, 0x7c, 0]),
            wasmImport('env', 'wideMemory', [2, 5, 1, 2]),
            wasmImport('env', 'typedTable', [1, 0x63, 0, 0, 1])
        ]),
        wasmSection(3, [[0]]),
        wasmSection(7, [
            wasmExport('run', 0, 1), wasmExport('log', 0, 0), wasmExport('table', 1, 0),
            wasmExport('memory', 2, 0), wasmExport('global', 3, 0), wasmExport('tag', 4, 0)
        ]),
        wasmSection(10, [[2, 0, 0x0b]])
    ]);
}

export function wasmManyExportsFixture(count, repetitive = false) {
    const entries = Array.from({ length: count }, (_, i) => wasmExport(repetitive ? 'A' : 'symbol-' + String(i).padStart(3, '0'), 0, 0));
    return Buffer.concat([
        Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
        wasmSection(1, [[0x60, 0, 0]]),
        wasmSection(3, [[0]]),
        wasmSection(7, entries),
        wasmSection(10, [[2, 0, 0x0b]])
    ]);
}

export function wasmCodeFixture() {
    const run = Buffer.from([2, 2, 0x7f, 1, 0x7e, 0x02, 0x40,
        ...Array(130).fill(1), 0x41, 0x7f, 0x1a, 0x10, 0, 0x0b, 0x10, 2, 0x0b]);
    const bodies = [run, ...Array.from({ length: 69 }, () => Buffer.from([0, 0x0b]))];
    const names = wasmVector([
        Buffer.concat([wasmNumber(1), wasmName('named_run')]),
        Buffer.concat([wasmNumber(2), wasmName('helper')]),
        Buffer.concat([wasmNumber(70), wasmName('last')])
    ]);
    const custom = Buffer.concat([wasmName('name'), Buffer.of(1), wasmNumber(names.length), names]);
    return Buffer.concat([
        Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
        wasmSection(1, [[0x60, 0, 0]]),
        wasmSection(2, [wasmImport('env', 'log', [0, 0]), wasmImport('env', 'memory', [2, 0, 1])]),
        wasmSection(3, bodies.map(() => [0])),
        wasmSection(7, [wasmExport('run', 0, 1), wasmExport('exported', 0, 3)]),
        wasmSection(10, bodies.map(body => Buffer.concat([wasmNumber(body.length), body]))),
        Buffer.of(0), wasmNumber(custom.length), custom
    ]);
}

export function elfAddressFixture(wide = true, little = true, extended = false) {
    const bytes = Buffer.alloc(1024);
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const word = wide ? 8 : 4;
    const header = wide ? 64 : 52;
    const stride = wide ? 56 : 32;
    const base = wide ? 0xf000000012340000n : 0x8048000n;
    const write = (offset, value, width) => {
        if (width === 8) v.setBigUint64(offset, BigInt(value), little);
        else if (width === 4) v.setUint32(offset, Number(value), little);
        else v.setUint16(offset, Number(value), little);
    };
    bytes.set([0x7f, 69, 76, 70, wide ? 2 : 1, little ? 1 : 2, 1]);
    write(16, 2, 2);
    write(18, wide ? 62 : 3, 2);
    write(24, base + 0x120n, word);
    write(24 + word, header, word);
    const tail = 24 + 3 * word;
    write(tail + 4, header, 2);
    write(tail + 6, stride, 2);
    write(tail + 8, extended ? 65535 : 4, 2);
    if (extended) {
        write(24 + 2 * word, 0x380, word);
        write(tail + 10, wide ? 64 : 40, 2);
        write(tail + 12, 1, 2);
        write(0x380 + 12 + 4 * word, 4, 4);
    }
    const items = [
        [1, 5, 0, base, 0x180, 0x180],
        [1, 6, 0x200, base + 0x1000n, 0x40, 0x80],
        [4, 4, 0x300, base + 0x3000n, 0x20, 0x20],
        [1, 4, 0x220, base + 0x2000n, 0x10, 0x20]
    ];
    for (const [i, [type, flags, offset, va, filesz, memsz]] of items.entries()) {
        const p = header + i * stride;
        const fileAt = p + (wide ? 8 : 4);
        write(p, type, 4);
        write(p + (wide ? 4 : 24), flags, 4);
        write(fileAt, offset, word);
        write(fileAt + word, va, word);
        write(fileAt + 3 * word, filesz, word);
        write(fileAt + 4 * word, memsz, word);
    }
    return { bytes, base, header, stride };
}

export function peAddressFixture(wide = true) {
    const bytes = Buffer.alloc(0x500);
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const base = wide ? 0x8000000000400000n : 0x400000n;
    const opt = 88;
    const optsize = wide ? 240 : 224;
    const table = opt + optsize;
    bytes.set([77, 90]);
    v.setUint32(60, 64, true);
    bytes.set([80, 69, 0, 0], 64);
    v.setUint16(68, wide ? 0x8664 : 0x14c, true);
    v.setUint16(70, 3, true);
    v.setUint16(84, optsize, true);
    v.setUint16(opt, wide ? 0x20b : 0x10b, true);
    v.setUint32(opt + 16, 0x1010, true);
    if (wide) v.setBigUint64(opt + 24, base, true);
    else v.setUint32(opt + 28, Number(base), true);
    v.setUint32(opt + 32, 0x1000, true);
    v.setUint32(opt + 36, 0x100, true);
    v.setUint32(opt + 56, 0x4000, true);
    v.setUint32(opt + 60, 0x200, true);
    v.setUint32(opt + (wide ? 108 : 92), 16, true);
    const sections = [
        ['.text', 0x90, 0x1000, 0x100, 0x200, 0x60000020],
        ['.data', 0x180, 0x2000, 0x100, 0x300, 0xc0000040],
        ['.bss', 0x80, 0x3000, 0, 0, 0xc0000080]
    ];
    for (const [i, [name, virtualSize, rva, rawSize, rawOffset, flags]] of sections.entries()) {
        const at = table + i * 40;
        bytes.write(name, at, 'ascii');
        v.setUint32(at + 8, virtualSize, true);
        v.setUint32(at + 12, rva, true);
        v.setUint32(at + 16, rawSize, true);
        v.setUint32(at + 20, rawOffset, true);
        v.setUint32(at + 36, flags, true);
    }
    return { bytes, base, table };
}

export function peRuntimeFixture() {
    const { bytes, base, table } = peAddressFixture();
    const directory = 88 + 112 + 3 * 8;
    bytes.writeUInt32LE(0x2000, directory);
    bytes.writeUInt32LE(48, directory + 4);
    const records = [[0x1010, 0x1018, 0x2050], [0x1040, 0x1044, 0x2058],
        [0x108e, 0x1094, 0x2050], [0x1060, 0x1050, 0x2050]];
    for (const [i, record] of records.entries()) for (const [j, value] of record.entries()) bytes.writeUInt32LE(value, 0x300 + i * 12 + j * 4);
    bytes.fill(0x90, 0x210, 0x218);
    bytes[0x218] = 0xc3;
    bytes[0x240] = 0xc3;
    bytes.set([1, 0, 0, 0], 0x350);
    bytes.set([1, 0, 0, 0], 0x358);
    return { bytes, base, table };
}

export function nativeFingerprintFixture() {
    const { bytes: a, base } = peRuntimeFixture();
    const b = Buffer.from(a);
    // Two unnamed, verified PE bodies. The first is moved and calls the
    // second; its call displacement changes while the remaining body bytes match.
    a.set([0xe8, 0x2b, 0, 0, 0, 0xc3, 0x90, 0x90], 0x210);
    b.writeUInt32LE(0x1020, 0x300);
    b.writeUInt32LE(0x1028, 0x304);
    b.set([0xe8, 0x1b, 0, 0, 0, 0xc3, 0x90, 0x90], 0x220);
    a.set([0x31, 0xc0, 0xc3, 0x90], 0x240);
    b.set([0x31, 0xc0, 0xc3, 0x90], 0x240);
    return { a, b, base };
}

export function elfRelocationFixture(wide = true, little = true, relocatable = true, count = 70) {
    const bytes = Buffer.alloc(12288);
    elfSymbolFixture(wide, little, relocatable).copy(bytes);
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const word = wide ? 8 : 4;
    const stride = wide ? 64 : 40;
    const base = relocatable ? 0n : 0x1000n;
    const names = Buffer.from('\0.text\0.rel.text\0.rela.text\0.relr.dyn\0.shstrtab\0');
    const write = (at, value, width) => {
        if (width === 8) v.setBigUint64(at, BigInt.asUintN(64, BigInt(value)), little);
        else if (width === 4) v.setUint32(at, Number(BigInt.asUintN(32, BigInt(value))), little);
        else v.setUint16(at, Number(value), little);
    };
    write(24 + 3 * word + 12, 12, 2);
    write(24 + 3 * word + 14, 11, 2);
    const section = (index, type, name, offset, size, link, target, entrySize) => {
        const s = 64 + index * stride;
        write(s, names.indexOf(Buffer.from(name)), 4);
        write(s + 4, type, 4);
        write(s + 8 + word * 2, offset, word);
        write(s + 8 + word * 3, size, word);
        write(s + 8 + word * 4, link, 4);
        write(s + 12 + word * 4, target, 4);
        write(s + 16 + word * 5, entrySize, word);
    };
    write(64 + stride, 1, 4);
    section(8, 9, '.rel.text', 2048, count * word * 2, 3, 1, word * 2);
    section(9, 4, '.rela.text', 4096, 3 * word * 3, 3, 1, word * 3);
    if (!relocatable) section(10, 19, '.relr.dyn', 6144, 3 * word, 0, 1, word);
    section(11, 3, '.shstrtab', 8192, names.length, 0, 0, 0);
    bytes.set(names, 8192);
    const info = (symbol, type) => BigInt(symbol) << BigInt(wide ? 32 : 8) | BigInt(type);
    for (let i = 0; i < count; i++) {
        const at = 2048 + i * word * 2;
        write(at, base + BigInt(i % 12 * 4), word);
        write(at + word, info(i % 2 + 1, 2), word);
    }
    const addends = [-7n, wide ? -0x8000000000000000n : -0x80000000n, wide ? 0x7fffffffffffffffn : 0x7fffffffn];
    const types = [1, 1, wide ? 0x1234 : 0xfe];
    for (let i = 0; i < 3; i++) {
        const at = 4096 + i * word * 3;
        write(at, base + BigInt(i * 8 + 4), word);
        write(at + word, info(i + 1, types[i]), word);
        write(at + 2 * word, addends[i], word);
    }
    if (!relocatable) {
        write(6144, base, word);
        write(6144 + word, 0b1011, word);
        write(6144 + 2 * word, base + 0x30n, word);
    }
    return { bytes, word, stride, base };
}

export function peRelocationFixture(wide = true, count = 4) {
    const fixture = peAddressFixture(wide);
    const { bytes } = fixture;
    const dir = 88 + (wide ? 112 : 96) + 5 * 8;
    const kind = wide ? 10 : 3;
    const entries = Array.from({ length: count }, (_, i) => kind << 12 | 0x10 + i % 8 * 4);
    entries.push(0x4018, 0xfffe, 0x1020, 0);
    if (entries.length % 2) entries.push(0);
    const length = 8 + entries.length * 2;
    bytes.writeUInt32LE(0x2000, dir);
    bytes.writeUInt32LE(length + 12, dir + 4);
    bytes.writeUInt32LE(0x1000, 0x300);
    bytes.writeUInt32LE(length, 0x304);
    entries.forEach((value, i) => bytes.writeUInt16LE(value, 0x308 + i * 2));
    bytes.writeUInt32LE(0x3000, 0x300 + length);
    bytes.writeUInt32LE(12, 0x304 + length);
    bytes.writeUInt16LE(kind << 12 | 0x8, 0x308 + length);
    bytes.writeUInt16LE(0, 0x30a + length);
    return { ...fixture, directory: dir, blockLength: length };
}

export function elfDynamicFixture(wide = true, little = true, { hash = 'gnu', many = 0, overlap = false } = {}) {
    const bytes = Buffer.alloc(8192);
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const word = wide ? 8 : 4;
    const header = wide ? 64 : 52;
    const stride = wide ? 56 : 32;
    const symbolStride = wide ? 24 : 16;
    const base = wide ? 0xf000000023450000n : 0x10000n;
    const va = offset => base + BigInt(offset);
    const write = (at, value, width) => {
        if (width === 8) v.setBigUint64(at, BigInt.asUintN(64, BigInt(value)), little);
        else if (width === 4) v.setUint32(at, Number(BigInt.asUintN(32, BigInt(value))), little);
        else if (width === 2) v.setUint16(at, Number(value), little);
        else v.setUint8(at, Number(value));
    };
    bytes.set([0x7f, 69, 76, 70, wide ? 2 : 1, little ? 1 : 2, 1]);
    write(16, 3, 2);
    write(18, wide ? 62 : 3, 2);
    write(24 + word, header, word);
    const tail = 24 + 3 * word;
    write(tail + 4, header, 2);
    write(tail + 6, stride, 2);
    write(tail + 8, 3, 2);
    const strings = Buffer.from('\0libone.so\0libtwo.so\0sample.so\0$ORIGIN/lib:/opt/local\0/old/path\0external\0defined\0other\0');
    const string = name => strings.indexOf(Buffer.from(name));
    bytes.set(strings, 0x1000);
    const interpreter = Buffer.from('/lib/ld-test.so\0');
    bytes.set(interpreter, 0x200);
    const entries = [
        [1, string('libone.so')], [1, string('libtwo.so')], [14, string('sample.so')],
        [29, string('$ORIGIN/lib:/opt/local')], [15, string('/old/path')],
        [5, va(0x1000)], [10, strings.length], [6, va(0x1200)], [11, symbolStride],
        [7, va(0x1600)], [8, 3 * word * 3], [9, word * 3],
        [17, va(0x1700)], [18, word * 2], [19, word * 2],
        [36, va(0x1800)], [35, word * 2], [37, word],
        [23, va(overlap ? 0x1600 + 2 * word * 3 : 0x1900)], [2, word * 3], [20, 7],
        [12, va(0x1a00)], [30, 9], [0x6ffffffb, 0x08000001], [21, 0],
        [0x70001234, wide ? 0xfedcba9876543210n : 0xfedcba98n]
    ];
    if (hash === 'sysv') {
        entries.push([4, va(0x1400)]);
        [1, 4, 2, 0, 0, 3, 0].forEach((value, i) => write(0x1400 + i * 4, value, 4));
    } else if (hash === 'gnu') {
        entries.push([0x6ffffef5, va(0x1400)]);
        [1, 2, 1, 5].forEach((value, i) => write(0x1400 + i * 4, value, 4));
        write(0x1410, 0, word);
        write(0x1410 + word, 2, 4);
        write(0x1414 + word, 0x1234, 4);
        write(0x1418 + word, 0x5679, 4);
    } else if (hash === 'size') entries.push([39, 4 * symbolStride]);
    for (let i = 0; i < many; i++) entries.push([1, string('libone.so')]);
    entries.push([0, 0]);
    const dynamicLength = entries.length * word * 2;
    const program = (i, kind, offset, length, flags) => {
        const p = header + i * stride;
        const fileAt = p + (wide ? 8 : 4);
        write(p, kind, 4);
        write(p + (wide ? 4 : 24), flags, 4);
        write(fileAt, offset, word);
        write(fileAt + word, va(offset), word);
        write(fileAt + word * 3, length, word);
        write(fileAt + word * 4, length, word);
    };
    program(0, 1, 0, bytes.length, 7);
    program(1, 2, 0x300, dynamicLength, 6);
    program(2, 3, 0x200, interpreter.length, 4);
    entries.forEach(([tag, value], i) => {
        write(0x300 + i * 2 * word, tag, word);
        write(0x300 + i * 2 * word + word, value, word);
    });
    const symbol = (i, name, info, section, value, size) => {
        const at = 0x1200 + i * symbolStride;
        const infoAt = at + (wide ? 4 : 12);
        const valueAt = at + (wide ? 8 : 4);
        write(at, string(name), 4);
        write(infoAt, info, 1);
        write(infoAt + 2, section, 2);
        write(valueAt, value, word);
        write(valueAt + word, size, word);
    };
    symbol(1, 'external', 0x12, 0, 0, 0);
    symbol(2, 'defined', 0x12, 1, va(0x1a00), 4);
    symbol(3, 'other', 0x22, 1, va(0x1a10), 8);
    const reloc = (at, target, type, symbol, addend) => {
        write(at, va(target), word);
        write(at + word, BigInt(symbol) << BigInt(wide ? 32 : 8) | BigInt(type), word);
        if (addend !== undefined) write(at + 2 * word, addend, word);
    };
    reloc(0x1600, 0x1a20, 2, 1, -7);
    reloc(0x1600 + word * 3, 0x1a28, 1, 2, 12);
    reloc(0x1600 + word * 6, 0x1a30, 7, 3, 0);
    reloc(0x1700, 0x1a38, 2, 1);
    write(0x1800, va(0x1a40), word);
    write(0x1800 + word, 0b1011, word);
    reloc(0x1900, 0x1a80, 7, 1, 0);
    return { bytes, word, header, stride, base, dynamicLength, entries, write, va };
}

function versionBlock(key, value = Buffer.alloc(0), kind = 0, children = []) {
    const prefix = Buffer.concat([Buffer.alloc(6), Buffer.from(key + '\0', 'utf16le')]);
    const align = bytes => Buffer.concat([bytes, Buffer.alloc((4 - bytes.length % 4) % 4)]);
    let result = Buffer.concat([align(prefix), value]);
    for (const child of children) result = Buffer.concat([align(result), child]);
    result.writeUInt16LE(result.length, 0);
    result.writeUInt16LE(kind === 1 ? value.length / 2 : value.length, 2);
    result.writeUInt16LE(kind, 4);
    return result;
}

export function peResourceFixture(wide = true, many = 0) {
    const header = peAddressFixture(wide);
    const bytes = Buffer.alloc(0x5000);
    header.bytes.copy(bytes);
    const root = 0x800;
    const resourceRva = 0x4000;
    const imageSize = 0x8000;
    const section = header.table + 3 * 40;
    const directory = 88 + (wide ? 112 : 96) + 2 * 8;
    bytes.writeUInt16LE(4, 70);
    bytes.writeUInt32LE(imageSize, 88 + 56);
    bytes.write('.rsrc', section);
    bytes.writeUInt32LE(0x4000, section + 8);
    bytes.writeUInt32LE(resourceRva, section + 12);
    bytes.writeUInt32LE(0x4000, section + 16);
    bytes.writeUInt32LE(root, section + 20);
    bytes.writeUInt32LE(0x40000040, section + 36);
    bytes.writeUInt32LE(resourceRva, directory);
    bytes.writeUInt32LE(0x4000, directory + 4);

    const manifest = Buffer.from('<?xml version="1.0"?><assembly><script>window.resourceExecuted = true</script><name>Test</name></assembly>');
    const raw = Buffer.from([0xde, 0xad, 0xbe, 0xef, 0, 0xff]);
    const strings = Buffer.concat(Array.from({ length: 16 }, (_, i) => {
        const value = Buffer.from(i === 0 ? 'Hello' : i === 1 ? 'măr 🚀' : '', 'utf16le');
        const size = Buffer.alloc(2);
        size.writeUInt16LE(value.length / 2);
        return Buffer.concat([size, value]);
    }));
    const fixed = Buffer.alloc(52);
    fixed.writeUInt32LE(0xfeef04bd, 0);
    fixed.writeUInt32LE(0x10000, 4);
    fixed.writeUInt32LE(0x10002, 8);
    fixed.writeUInt32LE(0x30004, 12);
    fixed.writeUInt32LE(0x50006, 16);
    fixed.writeUInt32LE(0x70008, 20);
    fixed.writeUInt32LE(0x3f, 24);
    fixed.writeUInt32LE(0x40004, 32);
    fixed.writeUInt32LE(1, 36);
    const translation = Buffer.alloc(4);
    translation.writeUInt16LE(0x409, 0);
    translation.writeUInt16LE(1200, 2);
    const version = versionBlock('VS_VERSION_INFO', fixed, 0, [
        versionBlock('StringFileInfo', Buffer.alloc(0), 1, [
            versionBlock('040904B0', Buffer.alloc(0), 1, [
                versionBlock('CompanyName', Buffer.from('Test 🚀\0', 'utf16le'), 1),
                versionBlock('FileDescription', Buffer.from('Example\0', 'utf16le'), 1)
            ])
        ]),
        versionBlock('VarFileInfo', Buffer.alloc(0), 1, [versionBlock('Translation', translation, 0)])
    ]);
    const items = [
        [6, 2, 0x409, strings, 1200],
        [10, 7, 0x409, raw, 0],
        [10, 7, 0x418, Buffer.alloc(0), 0],
        [16, 1, 0x409, version, 1200],
        [24, 1, 0x409, manifest, 65001],
        ['Módulo 🚀', 'Ștergător', 0x418, Buffer.from('named'), 65001],
        ...Array.from({ length: many }, (_, i) => [10, i + 10, 0x409, Buffer.from([i & 255]), 0])
    ];
    const tree = new Map();
    for (const [type, name, lang, data, codePage] of items) {
        if (!tree.has(type)) tree.set(type, new Map());
        const names = tree.get(type);
        if (!names.has(name)) names.set(name, new Map());
        names.get(name).set(lang, { data, codePage });
    }
    let metadata = 0;
    let payload = 0x2000;
    const records = [];
    function allocate(length, alignment = 4) {
        metadata = Math.ceil(metadata / alignment) * alignment;
        const at = metadata;
        metadata += length;
        if (metadata >= 0x2000) throw new Error('Resource fixture metadata exceeds its reserved range.');
        return at;
    }
    function label(value) {
        if (typeof value === 'number') return value;
        const text = Buffer.from(value, 'utf16le');
        const at = allocate(text.length + 2, 2);
        bytes.writeUInt16LE(text.length / 2, root + at);
        text.copy(bytes, root + at + 2);
        return (0x80000000 | at) >>> 0;
    }
    function writeTree(map, path = []) {
        const keys = [...map.keys()].sort((a, b) => typeof a === typeof b
            ? typeof a === 'number' ? a - b : a.localeCompare(b)
            : typeof a === 'string' ? -1 : 1);
        const at = allocate(16 + keys.length * 8);
        const named = keys.filter(k => typeof k === 'string').length;
        bytes.writeUInt16LE(named, root + at + 12);
        bytes.writeUInt16LE(keys.length - named, root + at + 14);
        keys.forEach((key, i) => {
            const entry = root + at + 16 + i * 8;
            bytes.writeUInt32LE(label(key), entry);
            const child = map.get(key);
            if (child instanceof Map) {
                bytes.writeUInt32LE((0x80000000 | writeTree(child, [...path, key])) >>> 0, entry + 4);
            } else {
                const relative = allocate(16);
                payload = Math.ceil(payload / 4) * 4;
                bytes.writeUInt32LE(relative, entry + 4);
                bytes.writeUInt32LE(resourceRva + payload, root + relative);
                bytes.writeUInt32LE(child.data.length, root + relative + 4);
                bytes.writeUInt32LE(child.codePage, root + relative + 8);
                child.data.copy(bytes, root + payload);
                records.push({ path: [...path, key], record: root + relative, entry, offset: root + payload, data: child.data });
                payload += child.data.length;
            }
        });
        return at;
    }
    writeTree(tree);
    return { bytes, root, resourceRva, section, directory, records, manifest, version, strings, raw };
}

// A linked ELF64 image with executable bytes, a read-only unwind segment and
// an optional section table. The deliberately high VA exercises exact u64s.
export function elfUnwindFixture({ sectionless = false, encoding = 0x1b, extended = false, version = 1, augmented = true, headerTable = true } = {}) {
    const bytes = Buffer.alloc(4096);
    const base = 0x8000000000400000n;
    const code = base + 0x1000n, headerVA = base + 0x2000n, frameVA = base + 0x2080n;
    const frameOffset = 0x480, headerOffset = 0x400;
    const u16 = (at, value) => bytes.writeUInt16LE(value, at);
    const u32 = (at, value) => bytes.writeUInt32LE(value, at);
    const u64 = (at, value) => bytes.writeBigUInt64LE(BigInt(value), at);
    bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
    u16(16, 3); u16(18, 62); u32(20, 1); u64(24, code + 0x10n); u64(32, 64);
    u16(52, 64); u16(54, 56); u16(56, 3);
    const program = (i, type, flags, offset, va, length, memory = length) => {
        const at = 64 + i * 56;
        u32(at, type); u32(at + 4, flags); u64(at + 8, offset); u64(at + 16, va);
        u64(at + 24, va); u64(at + 32, length); u64(at + 40, memory); u64(at + 48, 1);
    };
    program(0, 1, 5, 0x200, code, 0x80);
    program(1, 1, 4, 0x400, headerVA, 0x400);
    bytes.fill(0x90, 0x200, 0x280);
    bytes.set([0xe8, 0x1b, 0, 0, 0, 0xc3], 0x210);
    bytes.set([0x31, 0xc0, 0xc3, 0x90], 0x230);
    let cursor = frameOffset;
    const record = (body, wide = false) => {
        const start = cursor;
        if (wide) { u32(cursor, 0xffffffff); u64(cursor + 4, body.length); cursor += 12; }
        else { u32(cursor, body.length); cursor += 4; }
        bytes.set(body, cursor);
        cursor += body.length;
        return start;
    };
    const cie = [0, 0, 0, 0, version, ...(augmented ? [0x7a, 0x52, 0] : [0])];
    if (version === 4) cie.push(8, 0);
    cie.push(1, 0x78, 16);
    if (augmented) cie.push(1, encoding);
    while (cie.length % 4) cie.push(0);
    record(cie);
    const scalar = (value, format) => {
        if (format === 1 || format === 9) {
            let v = BigInt(value);
            const out = [];
            while (true) {
                const byte = Number(v & 127n);
                v >>= 7n;
                const done = format === 1 ? v === 0n : (v === 0n && !(byte & 64)) || (v === -1n && !!(byte & 64));
                out.push(byte | (done ? 0 : 128));
                if (done) return out;
            }
        }
        const width = { 0: 8, 2: 2, 3: 4, 4: 8, 8: 8, 10: 2, 11: 4, 12: 8 }[format];
        return Array.from({ length: width }, (_, i) => Number((BigInt(value) >> BigInt(i * 8)) & 255n));
    };
    const records = [];
    for (const [begin, length] of [[code + 0x10n, 6], [code + 0x30n, 4]]) {
        const idOffset = cursor + (extended ? 12 : 4);
        const pointerOffset = idOffset + 4;
        const format = (augmented ? encoding : 0) & 15;
        const relative = augmented && (encoding & 112) === 16;
        const value = relative ? begin - (frameVA + BigInt(pointerOffset - frameOffset)) : begin;
        const signed = format & 8 ? BigInt.asIntN(64, value) : value;
        const body = [...scalar(idOffset - frameOffset, 3), ...scalar(signed, format), ...scalar(length, format)];
        if (augmented) body.push(0);
        while (body.length % 4) body.push(0);
        const offset = record(body, extended);
        records.push({ offset, idOffset, pointerOffset, begin, length, recordLength: cursor - offset });
    }
    const terminator = cursor;
    u32(cursor, 0); cursor += 4;
    const frameLength = cursor - frameOffset;
    // The GNU header search table uses data-relative signed 32-bit entries.
    bytes.set([1, 0x1b, headerTable ? 3 : 0xff, headerTable ? 0x3b : 0xff], headerOffset);
    bytes.writeInt32LE(Number(frameVA - (headerVA + 4n)), headerOffset + 4);
    let tableStart = headerOffset + 8;
    if (headerTable) {
        u32(tableStart, records.length); tableStart += 4;
        for (const [i, entry] of records.entries()) {
            bytes.writeInt32LE(Number(entry.begin - headerVA), tableStart + i * 8);
            bytes.writeInt32LE(entry.offset - headerOffset, tableStart + i * 8 + 4);
        }
    }
    program(2, 0x6474e550, 4, headerOffset, headerVA, tableStart - headerOffset + (headerTable ? 16 : 0));
    if (!sectionless) {
        u64(40, 0x900); u16(58, 64); u16(60, 5); u16(62, 1);
        const names = Buffer.from('\0.shstrtab\0.text\0.eh_frame\0.eh_frame_hdr\0');
        bytes.set(names, 0x880);
        const section = (i, name, type, flags, offset, va, length) => {
            const at = 0x900 + i * 64;
            u32(at, names.indexOf(Buffer.from(name))); u32(at + 4, type); u64(at + 8, flags);
            u64(at + 16, va); u64(at + 24, offset); u64(at + 32, length); u64(at + 48, 1);
        };
        section(1, '.shstrtab', 3, 0, 0x880, 0, names.length);
        section(2, '.text', 1, 6, 0x200, code, 0x80);
        section(3, '.eh_frame\0', 0x70000001, 2, frameOffset, frameVA, frameLength);
        section(4, '.eh_frame_hdr', 1, 2, headerOffset, headerVA, tableStart - headerOffset + (headerTable ? 16 : 0));
    }
    return { bytes, base, code, frameOffset, frameLength, headerOffset, tableStart, records, terminator, program };
}

export function nativeBatchFixture() {
    const { a, b, base } = nativeFingerprintFixture();
    const routine = [0x55, 0x48, 0x89, 0xe5, 0x89, 0xc8, 0x83, 0xc0, 3, 0x31, 0xd2, 0x01, 0xd0, 0x83, 0xc0, 5, 0x5d, 0xc3];
    a.writeUInt32LE(0x1010 + routine.length, 0x304);
    b.writeUInt32LE(0x1020 + routine.length, 0x304);
    a.set(routine, 0x210);
    b.set(routine, 0x220);
    b[0x228] = 9;
    return { a, b, base };
}

export function arm64Words(words) {
    const bytes = Buffer.alloc(words.length * 4);
    for (const [i, word] of words.entries()) bytes.writeUInt32LE(word >>> 0, i * 4);
    return bytes;
}

export function arm64Adrp(register, ip, target) {
    const pages = ((target & ~0xfffn) - (ip & ~0xfffn)) >> 12n;
    const immediate = Number(BigInt.asUintN(21, pages));
    return (0x90000000 | ((immediate & 3) << 29) | ((immediate >>> 2) << 5) | register) >>> 0;
}

export function arm64Branch(ip, target, link = false) {
    const immediate = Number(BigInt.asUintN(26, (target - ip) >> 2n));
    return ((link ? 0x94000000 : 0x14000000) | immediate) >>> 0;
}

export function arm64ElfFixture({ sectionless = false } = {}) {
    const fixture = elfUnwindFixture({ sectionless });
    const { bytes, records, base } = fixture;
    bytes.writeUInt16LE(183, 18);
    const [first, second] = records.map(record => record.begin);
    const target = base + 0x2200n;
    bytes.writeInt32LE(16, records[0].pointerOffset + 4);
    bytes.writeInt32LE(8, records[1].pointerOffset + 4);
    for (let at = 0x200; at < 0x280; at += 4) bytes.writeUInt32LE(0xd503201f, at);
    bytes.set(arm64Words([arm64Adrp(0, first, target), 0x91080000, arm64Branch(first + 8n, second, true), 0xd65f03c0]), 0x210);
    bytes.set(arm64Words([0x11000c00, 0xd65f03c0]), 0x230);
    bytes.write('ARM64 fixture string\0', 0x600);
    return { ...fixture, first, second, target };
}

export function arm64PeFixture() {
    const { bytes, base, table } = peAddressFixture();
    bytes.writeUInt16LE(0xaa64, 68);
    const directory = 88 + 112 + 3 * 8;
    bytes.writeUInt32LE(0x2000, directory);
    bytes.writeUInt32LE(48, directory + 4);
    const records = [[0x1010, (4 << 2) | 1], [0x1040, 0x2050], [0x1060, (1 << 2) | 2],
        [0x1070, 0x2003], [0x1080, 0x20fc], [0x1085, (1 << 2) | 1]];
    for (const [i, [begin, data]] of records.entries()) {
        bytes.writeUInt32LE(begin, 0x300 + i * 8);
        bytes.writeUInt32LE(data, 0x304 + i * 8);
    }
    // Full .xdata with two-word extended header, one epilog scope and one unwind word.
    bytes.writeUInt32LE(2, 0x350);
    bytes.writeUInt32LE(1 | (1 << 16), 0x354);
    bytes.writeUInt32LE(1, 0x358);
    bytes.writeUInt32LE(0xe4, 0x35c);
    bytes.writeUInt32LE(2 | (1 << 27), 0x3fc); // metadata beyond raw backing
    for (let at = 0x200; at < 0x290; at += 4) bytes.writeUInt32LE(0xd503201f, at);
    bytes.set(arm64Words([0xd503201f, arm64Branch(base + 0x1014n, base + 0x1040n, true), 0x11000c00, 0xd65f03c0]), 0x210);
    bytes.set(arm64Words([0x11000400, 0xd65f03c0]), 0x240);
    bytes.writeUInt32LE(0xd65f03c0, 0x260);
    return { bytes, base, table };
}

export function machFixture(arm = false) {
    const bytes = Buffer.alloc(0x350);
    const base = 0x100000000n, cpu = arm ? 0x0100000c : 0x01000007, subtype = arm ? 0 : 3;
    bytes.writeUInt32LE(0xfeedfacf, 0); bytes.writeUInt32LE(cpu, 4); bytes.writeUInt32LE(subtype, 8);
    bytes.writeUInt32LE(2, 12); bytes.writeUInt32LE(4, 16); bytes.writeUInt32LE(216, 20);
    const segment = 32, text = segment + 72;
    bytes.writeUInt32LE(0x19, segment); bytes.writeUInt32LE(152, segment + 4); bytes.write('__TEXT', segment + 8);
    bytes.writeBigUInt64LE(base, segment + 24); bytes.writeBigUInt64LE(0x300n, segment + 32);
    bytes.writeBigUInt64LE(0x300n, segment + 48); bytes.writeUInt32LE(7, segment + 56); bytes.writeUInt32LE(5, segment + 60); bytes.writeUInt32LE(1, segment + 64);
    bytes.write('__text', text); bytes.write('__TEXT', text + 16); bytes.writeBigUInt64LE(base + 0x200n, text + 32);
    bytes.writeBigUInt64LE(0x20n, text + 40); bytes.writeUInt32LE(0x200, text + 48); bytes.writeUInt32LE(2, text + 52); bytes.writeUInt32LE(0x80000400, text + 64);
    const main = segment + 152;
    bytes.writeUInt32LE(0x80000028, main); bytes.writeUInt32LE(24, main + 4); bytes.writeBigUInt64LE(0x200n, main + 8);
    const sym = main + 24;
    bytes.writeUInt32LE(2, sym); bytes.writeUInt32LE(24, sym + 4); bytes.writeUInt32LE(0x300, sym + 8);
    bytes.writeUInt32LE(2, sym + 12); bytes.writeUInt32LE(0x320, sym + 16); bytes.writeUInt32LE(16, sym + 20);
    const starts = sym + 24;
    bytes.writeUInt32LE(0x26, starts); bytes.writeUInt32LE(16, starts + 4); bytes.writeUInt32LE(0x340, starts + 8); bytes.writeUInt32LE(4, starts + 12);
    bytes.set([0x80, 4, 0x10, 0], 0x340);
    bytes.write('\0_entry\0_helper\0', 0x320);
    for (let i = 0; i < 2; i++) { const at = 0x300 + i * 16; bytes.writeUInt32LE(i ? 8 : 1, at); bytes[at + 4] = 15; bytes[at + 5] = 1; bytes.writeBigUInt64LE(base + BigInt(0x200 + i * 16), at + 8); }
    if (arm) {
        bytes.set(arm64Words([0xa9bf7bfd, 0x910003fd, 0xa8c17bfd, 0xd65f03c0, 0xa9bf7bfd, 0x910003fd, 0xa8c17bfd, 0xd65f03c0]), 0x200);
    } else {
        bytes.fill(0x90, 0x200, 0x220);
        bytes.set([0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3], 0x200); bytes.set([0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3], 0x210);
    }
    return { bytes, base, cpu, subtype };
}

export function machUniversalFixture(wide = false) {
    const a = machFixture(), b = machFixture(true), bytes = Buffer.alloc(0x3000), stride = wide ? 32 : 20;
    bytes.writeUInt32BE(wide ? 0xcafebabf : 0xcafebabe, 0); bytes.writeUInt32BE(2, 4);
    for (const [i, fixture] of [a, b].entries()) {
        const at = 8 + i * stride, offset = 0x1000 * (i + 1);
        bytes.writeUInt32BE(fixture.cpu, at); bytes.writeUInt32BE(fixture.subtype, at + 4);
        if (wide) { bytes.writeBigUInt64BE(BigInt(offset), at + 8); bytes.writeBigUInt64BE(BigInt(fixture.bytes.length), at + 16); bytes.writeUInt32BE(12, at + 24); }
        else { bytes.writeUInt32BE(offset, at + 8); bytes.writeUInt32BE(fixture.bytes.length, at + 12); bytes.writeUInt32BE(12, at + 16); }
        bytes.set(fixture.bytes, offset);
    }
    return { bytes, a, b };
}

export function dwarfFixture() {
    const bytes = Buffer.alloc(0x1000), base = 0x400000n, start = base + 0x200n, sections = 0x800;
    bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0); bytes.writeUInt16LE(2, 16); bytes.writeUInt16LE(62, 18);
    bytes.writeUInt32LE(1, 20); bytes.writeBigUInt64LE(start, 24); bytes.writeBigUInt64LE(64n, 32); bytes.writeBigUInt64LE(BigInt(sections), 40);
    bytes.writeUInt16LE(64, 52); bytes.writeUInt16LE(56, 54); bytes.writeUInt16LE(1, 56); bytes.writeUInt16LE(64, 58); bytes.writeUInt16LE(6, 60); bytes.writeUInt16LE(5, 62);
    bytes.writeUInt32LE(1, 64); bytes.writeUInt32LE(5, 68); bytes.writeBigUInt64LE(base, 80); bytes.writeBigUInt64LE(base, 88); bytes.writeBigUInt64LE(BigInt(bytes.length), 96); bytes.writeBigUInt64LE(BigInt(bytes.length), 104); bytes.writeBigUInt64LE(0x1000n, 112);
    bytes.set([0x55, 0x48, 0x89, 0xe5, 0x90, 0x5d, 0xc3, 0x90], 0x200);
    const abbrev = Buffer.from([1,0x11,1, 3,8, 0x10,0x17, 0x11,1, 0,0,
        2,0x2e,0, 3,8, 0x11,1, 0x12,6, 0x3a,0x0b, 0x3b,0x0b, 0x49,0x13, 0,0,
        3,0x24,0, 3,8, 0x0b,0x0b, 0x3e,0x0b, 0,0,
        4,0x13,1, 3,8, 0x0b,0x0b, 0,0,
        5,0x0d,0, 3,8, 0x49,0x13, 0x38,0x0b, 0,0, 0]);
    const info = Buffer.alloc(256); let cursor = 4;
    function u8(value) { info[cursor++] = value; } function u32(value) { info.writeUInt32LE(value, cursor); cursor += 4; } function u64(value) { info.writeBigUInt64LE(value, cursor); cursor += 8; } function str(value) { cursor += info.write(value, cursor); u8(0); }
    info.writeUInt16LE(4, cursor); cursor += 2; u32(0); u8(8); u8(1); str('sample.c'); u32(0); u64(start);
    u8(2); str('helper'); u64(start); u32(7); u8(1); u8(12); const typePointer = cursor; u32(0);
    const intOffset = cursor; u8(3); str('int'); u8(4); u8(5); info.writeUInt32LE(intOffset, typePointer);
    u8(4); str('Packet'); u8(4); u8(5); str('tag'); u32(intOffset); u8(0); u8(0); u8(0);
    info.writeUInt32LE(cursor - 4, 0);
    const line = Buffer.alloc(256); let at = 4; line.writeUInt16LE(4, at); at += 2; const headerLengthAt = at; at += 4; const headerStart = at;
    line.set([1,1,1,0xfb,14,13,0,1,1,1,1,0,0,0,1,0,0,1,0], at); at += 19;
    at += line.write('sample.c', at); line.set([0,0,0,0,0], at); at += 5;
    line.writeUInt32LE(at - headerStart, headerLengthAt);
    line.set([0,9,2], at); at += 3; line.writeBigUInt64LE(start, at); at += 8;
    line.set([1,2,4,3,1,1,2,3,0,1,1], at); at += 11; line.writeUInt32LE(at - 4, 0);
    const names = Buffer.from('\0.text\0.debug_info\0.debug_abbrev\0.debug_line\0.shstrtab\0');
    for (const [i, [name, offset, data, flags, address]] of [['.text',0x200,bytes.subarray(0x200,0x208),6,start],['.debug_info',0x300,info.subarray(0,cursor),0,0n],['.debug_abbrev',0x400,abbrev,0,0n],['.debug_line',0x500,line.subarray(0,at),0,0n],['.shstrtab',0x600,names,0,0n]].entries()) {
        bytes.set(data, offset); const s = sections + (i + 1) * 64; bytes.writeUInt32LE(names.indexOf(name), s); bytes.writeUInt32LE(i === 4 ? 3 : 1, s + 4); bytes.writeBigUInt64LE(BigInt(flags), s + 8); bytes.writeBigUInt64LE(address, s + 16); bytes.writeBigUInt64LE(BigInt(offset), s + 24); bytes.writeBigUInt64LE(BigInt(data.length), s + 32); bytes.writeBigUInt64LE(1n, s + 48);
    }
    return { bytes, start };
}
