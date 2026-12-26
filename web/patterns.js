import { MAX_EDIT_BYTES, MAX_MASKED_BYTES } from './engine.js';

export function parseHex(text) {
    const clean = text.trim().replace(/\s+/g, '');
    if (!clean || clean.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(clean)) {
        throw new Error('Enter complete hexadecimal bytes, for example DE AD BE EF.');
    }
    if (clean.length / 2 > MAX_EDIT_BYTES) throw new Error('Hex input is limited to 1 MiB.');
    const result = new Uint8Array(clean.length / 2);
    for (let i = 0; i < result.length; i++) result[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return result;
}

export function parseSearchPattern(text, mode) {
    if (mode === 'text') {
        const needle = new TextEncoder().encode(text);
        if (!needle.length || needle.length > MAX_EDIT_BYTES) throw new Error('Enter a search pattern up to 1 MiB.');
        return { needle, masks: new Uint8Array() };
    }
    if (!text.includes('?')) return { needle: parseHex(text), masks: new Uint8Array() };
    const clean = text.trim().replace(/\s+/g, '');
    if (!clean || clean.length % 2 !== 0 || !/^[0-9a-f?]+$/i.test(clean)) {
        throw new Error('Enter byte pairs such as DE AD ?? B? ?F.');
    }
    if (clean.length / 2 > MAX_MASKED_BYTES) throw new Error('Masked patterns are limited to 256 bytes.');
    const needle = new Uint8Array(clean.length / 2);
    const masks = new Uint8Array(needle.length);
    for (let i = 0; i < needle.length; i++) {
        const high = clean[i * 2];
        const low = clean[i * 2 + 1];
        if (high !== '?') {
            needle[i] |= Number.parseInt(high, 16) << 4;
            masks[i] |= 0xf0;
        }
        if (low !== '?') {
            needle[i] |= Number.parseInt(low, 16);
            masks[i] |= 0x0f;
        }
    }
    return { needle, masks };
}

export function parseReplacement(text, mode) {
    if (mode === 'delete') return new Uint8Array();
    if (mode === 'hex') return parseHex(text);
    const bytes = new TextEncoder().encode(text);
    if (!bytes.length || bytes.length > MAX_EDIT_BYTES) {
        throw new Error('Enter replacement text up to 1 MiB, or choose Delete matches.');
    }
    return bytes;
}
