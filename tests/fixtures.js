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
