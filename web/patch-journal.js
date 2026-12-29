import { MAX_FILE_BYTES, MAX_EDIT_BYTES, MAX_BATCH_MATCHES } from './engine.js';
import { verifyHistoryPatch } from './workspace-format.js';

export const MAX_JOURNAL_PATCH_BYTES = 5 * 1024 * 1024;
const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
const previewHex = bytes => hex(bytes.subarray(0, 32)).replace(/(..)(?=.)/g, '$1 ').toUpperCase() + (bytes.length > 32 ? ' …' : '');
function decodeHex(value) {
    if (typeof value !== 'string' || value.length > MAX_EDIT_BYTES * 2 || value.length % 2 || !/^[0-9a-f]*$/i.test(value)) throw new Error('Invalid patch byte data.');
    const bytes = new Uint8Array(value.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
    return bytes;
}
function integer(value, max, min = 0) { if (!Number.isSafeInteger(value) || value < min || value > max) throw new Error('Invalid patch bounds.'); return value; }

export function exportJournalPatch(patch) {
    return new TextEncoder().encode(JSON.stringify({ format: 'binarylab-edit', version: 1, offset: patch.offset,
        before: hex(patch.before), after: hex(patch.after), ...(patch.batch ? { offsets: Array.from(patch.offsets), width: patch.width } : {}) }));
}

export function importJournalPatch(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length > MAX_JOURNAL_PATCH_BYTES) throw new Error('Patch file exceeds its limit.');
    let value;
    try { value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { throw new Error('Malformed patch file.'); }
    if (value?.format !== 'binarylab-edit' || value.version !== 1) throw new Error('Unsupported patch format.');
    const patch = { offset: integer(value.offset, MAX_FILE_BYTES), before: decodeHex(value.before), after: decodeHex(value.after) };
    if (value.offsets !== undefined) {
        if (!Array.isArray(value.offsets) || !value.offsets.length || value.offsets.length > MAX_BATCH_MATCHES) throw new Error('Invalid batch patch offsets.');
        patch.batch = true;
        patch.width = integer(value.width, MAX_EDIT_BYTES, 1);
        patch.offsets = Uint32Array.from(value.offsets, offset => integer(offset, MAX_FILE_BYTES));
        if (patch.offset !== patch.offsets[0] || patch.width * patch.offsets.length !== patch.before.length || patch.after.length * patch.offsets.length > MAX_EDIT_BYTES) throw new Error('Invalid batch patch lengths.');
        let end = 0;
        for (const offset of patch.offsets) { if (offset < end || offset > MAX_FILE_BYTES - patch.width) throw new Error('Overlapping or invalid batch patch offsets.'); end = offset + patch.width; }
    }
    if (!patch.before.length && !patch.after.length) throw new Error('Empty patch.');
    return patch;
}

export function describeJournalPatch(patch, applied) {
    const count = patch.batch ? patch.offsets.length : 1;
    return { revision: patch.revision ?? null, applied, offset: patch.offset, count,
        removed: patch.before.length, inserted: patch.after.length * count, width: patch.batch ? patch.width : patch.before.length,
        before: previewHex(patch.before), after: previewHex(patch.after) };
}

export function previewJournalPatch(bytes, patch) {
    const description = describeJournalPatch(patch, false);
    const resultLength = bytes.length - description.removed + description.inserted;
    let reason = '';
    try {
        if (resultLength < 0 || resultLength > MAX_FILE_BYTES) throw new Error('The result exceeds the file size limit.');
        verifyHistoryPatch(bytes, patch, false);
        if (description.removed === description.inserted && (patch.batch ? patch.width === patch.after.length && patch.before.every((byte, i) => byte === patch.after[i % patch.width]) : patch.before.every((byte, i) => byte === patch.after[i]))) throw new Error('The patch would not change the file.');
    } catch (error) { reason = error.message.replace('Workspace edit history no longer matches the file.', 'The expected original bytes do not match at the recorded offsets.'); }
    return { ...description, resultLength, allowed: !reason, reason };
}
