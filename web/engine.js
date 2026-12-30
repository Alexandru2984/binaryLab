export const MAX_FILE_BYTES = 64 * 1024 * 1024;
export const MAX_EDIT_BYTES = 1024 * 1024;
export const MAX_MASKED_BYTES = 256;
export const MAX_BATCH_MATCHES = 65536;
export const MAX_BPS_BYTES = MAX_FILE_BYTES + 1024 * 1024;
export const NOT_FOUND = 0xffffffff;

function entropy(counts, length) {
    if (!length) return 0;
    let result = 0;
    for (const count of counts) {
        if (count) {
            const probability = count / length;
            result -= probability * Math.log2(probability);
        }
    }
    return result;
}

function checkBpsStatus(status) {
    if (status === 0) return;
    const messages = {
        1: 'Invalid or truncated BPS header.',
        2: 'BPS patches may be up to 65 MiB, with source and target files up to 64 MiB.',
        3: 'BPS patch CRC32 verification failed.',
        4: 'The source file size or CRC32 does not match the BPS patch.',
        5: 'Malformed BPS action or out-of-bounds copy.',
        6: 'The patched result failed its target CRC32 verification.',
        7: 'The BPS engine rejected the output buffer.'
    };
    throw new Error(messages[status] ?? 'The BPS engine rejected the patch.');
}

export class BinaryEngine {
    constructor(instance) {
        this.exports = instance.exports;
        this.exports.__wasm_call_ctors();
    }

    static async load(url = new URL('./binarylab.wasm', import.meta.url)) {
        const response = await fetch(url);
        if (!response.ok) throw new Error('Could not load the BinaryLab engine.');
        return new BinaryEngine((await WebAssembly.instantiate(await response.arrayBuffer(), {})).instance);
    }

    allocate(length) {
        const ptr = this.exports.blood_alloc(Math.max(1, length), 16) >>> 0;
        if (!ptr) throw new Error('The engine has insufficient memory.');
        return { ptr, length };
    }

    free(buffer) {
        if (buffer) this.exports.blood_free(buffer.ptr, Math.max(1, buffer.length));
    }

    view(buffer, offset = 0, length = buffer.length - offset) {
        return new Uint8Array(this.exports.memory.buffer, buffer.ptr + offset, length);
    }

    read(buffer, offset = 0, length = buffer.length - offset) {
        return this.view(buffer, offset, length).slice();
    }

    upload(bytes) {
        const buffer = this.allocate(bytes.length);
        this.view(buffer).set(bytes);
        return buffer;
    }

    inspect(buffer) {
        const out = this.allocate(1024 * 1024);
        try {
            const size = this.exports.bl_inspect(buffer.ptr, buffer.length, out.ptr, out.length) >>> 0;
            if (!size || size > out.length) throw new Error('The structural report exceeded its limit.');
            return JSON.parse(new TextDecoder().decode(this.view(out, 0, size)));
        } finally {
            this.free(out);
        }
    }

    async profile(buffer) {
        // Keep the map bounded to 128 blocks and scan each file byte once.
        const blockSize = Math.max(4096, Math.ceil(buffer.length / (128 * 4096)) * 4096);
        const counts = new Uint32Array(256);
        const blocks = [];
        const output = this.allocate(counts.byteLength);
        try {
            for (let offset = 0; offset < buffer.length; offset += blockSize) {
                const length = Math.min(blockSize, buffer.length - offset);
                if (!this.exports.bl_histogram(buffer.ptr + offset, length, output.ptr, 256)) {
                    throw new Error('The engine rejected the byte histogram.');
                }
                const local = new Uint32Array(this.exports.memory.buffer, output.ptr, 256);
                for (let byte = 0; byte < 256; byte++) counts[byte] += local[byte];
                blocks.push({ offset, length, entropy: entropy(local, length) });
            }
        } finally {
            this.free(output);
        }
        let sha256 = null;
        if (globalThis.crypto?.subtle) {
            const digest = await crypto.subtle.digest('SHA-256', this.view(buffer));
            sha256 = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
        }
        return {
            length: buffer.length, counts, blocks, blockSize, sha256,
            entropy: entropy(counts, buffer.length)
        };
    }

    strings(buffer, { offset = 0, encoding = 0, minimum = 4, query = '' } = {}) {
        if (!Number.isInteger(offset) || offset < 0 || offset > buffer.length ||
            ![0, 1, 2].includes(encoding) || !Number.isInteger(minimum) || minimum < 2 || minimum > 256) {
            throw new Error('Invalid string scan settings.');
        }
        if (typeof query !== 'string' || query.length > 128 || !/^[\x20-\x7e]*$/.test(query)) {
            throw new Error('The filter must contain up to 128 printable ASCII characters.');
        }
        const width = encoding === 0 ? 1 : 2;
        const needle = new Uint8Array(query.length * width);
        for (let i = 0; i < query.length; i++) needle[i * width + (encoding === 2 ? 1 : 0)] = query.charCodeAt(i);
        const pattern = this.upload(needle);
        let output;
        try {
            output = this.allocate(128 * 1024);
            const size = this.exports.bl_strings(buffer.ptr, buffer.length, offset, encoding, minimum,
                pattern.ptr, pattern.length, output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('The string report exceeded its limit.');
            return JSON.parse(new TextDecoder().decode(this.view(output, 0, size)));
        } finally {
            this.free(output);
            this.free(pattern);
        }
    }

    symbols(buffer, { from = 0, category = 0, query = '' } = {}) {
        if (!Number.isInteger(from) || from < 0 || from > 131072 || ![0, 1, 2, 3].includes(category) ||
            typeof query !== 'string') throw new Error('Invalid symbol scan settings.');
        const bytes = new TextEncoder().encode(query);
        if (bytes.length > 512) throw new Error('Symbol filters are limited to 512 UTF-8 bytes.');
        const filter = this.upload(bytes);
        let output;
        try {
            output = this.allocate(512 * 1024);
            const size = this.exports.bl_symbols(buffer.ptr, buffer.length, from, category,
                filter.ptr, filter.length, output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('The symbol report exceeded its limit.');
            return JSON.parse(new TextDecoder().decode(this.view(output, 0, size)));
        } finally {
            this.free(output);
            this.free(filter);
        }
    }

    nativeSymbols(buffer) {
        return this.nativeIndex(buffer, this.exports.bl_native_symbols);
    }

    nativeSlots(buffer) {
        return this.nativeIndex(buffer, this.exports.bl_native_slots);
    }

    nativeUnwindFunctions(buffer) {
        return this.nativeIndex(buffer, this.exports.bl_elf_unwind_functions);
    }

    nativeMachUnwind(buffer) {
        return this.nativeIndex(buffer, this.exports.bl_mach_unwind);
    }

    nativeMachStarts(buffer) {
        return this.nativeIndex(buffer, this.exports.bl_mach_starts);
    }

    nativeRuntimeFunctions(buffer) {
        return this.nativeIndex(buffer, this.exports.bl_pe_runtime_functions);
    }

    nativeIndex(buffer, inspect) {
        const output = this.allocate(8 * 1024 * 1024);
        try {
            const size = inspect(buffer.ptr, buffer.length, output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('The native linkage index exceeded its limit.');
            return JSON.parse(new TextDecoder().decode(this.view(output, 0, size)));
        } finally {
            this.free(output);
        }
    }

    resources(buffer, { from = 0, type = NOT_FOUND, query = '' } = {}) {
        if (!Number.isInteger(from) || from < 0 || from > 131072 || !Number.isInteger(type) ||
            type < 0 || type > NOT_FOUND || typeof query !== 'string') throw new Error('Invalid resource scan settings.');
        const bytes = new TextEncoder().encode(query);
        if (bytes.length > 512) throw new Error('Resource filters are limited to 512 UTF-8 bytes.');
        const filter = this.upload(bytes);
        let output;
        try {
            output = this.allocate(1024 * 1024);
            const size = this.exports.bl_resources(buffer.ptr, buffer.length, from, type,
                filter.ptr, filter.length, output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('The resource catalog exceeded its limit.');
            return JSON.parse(new TextDecoder().decode(this.view(output, 0, size)));
        } finally {
            this.free(output);
            this.free(filter);
        }
    }

    resourceDetails(buffer, resource) {
        const { data_offset: offset, data_length: length, type_id: type, name_id: name } = resource;
        if (!resource.available || !Number.isInteger(offset) || !Number.isInteger(length) ||
            offset < 0 || length < 0 || offset + length > buffer.length ||
            !Number.isInteger(type) || type < 0 || type > NOT_FOUND || !Number.isInteger(name) || name < 0 || name > NOT_FOUND) {
            throw new Error('Invalid resource payload.');
        }
        const output = this.allocate(2 * 1024 * 1024);
        try {
            const size = this.exports.bl_resource_details(buffer.ptr + offset, length, type, name,
                output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('The resource details exceeded their limit.');
            const report = JSON.parse(new TextDecoder().decode(this.view(output, 0, size)));
            for (const field of report.fields) field.offset += offset;
            return report;
        } finally {
            this.free(output);
        }
    }

    dynamic(buffer, { from = 0, category = 0, query = '' } = {}) {
        if (!Number.isInteger(from) || from < 0 || from > 4096 || ![0, 1, 2, 3, 4, 5].includes(category) ||
            typeof query !== 'string') throw new Error('Invalid dynamic scan settings.');
        const bytes = new TextEncoder().encode(query);
        if (bytes.length > 512) throw new Error('Dynamic filters are limited to 512 UTF-8 bytes.');
        const filter = this.upload(bytes);
        let output;
        try {
            output = this.allocate(512 * 1024);
            const size = this.exports.bl_dynamic(buffer.ptr, buffer.length, from, category,
                filter.ptr, filter.length, output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('The dynamic report exceeded its limit.');
            return JSON.parse(new TextDecoder().decode(this.view(output, 0, size)));
        } finally {
            this.free(output);
            this.free(filter);
        }
    }

    relocations(buffer, { from = 0, query = '' } = {}) {
        if (!Number.isInteger(from) || from < 0 || from > 131072 || typeof query !== 'string') {
            throw new Error('Invalid relocation scan settings.');
        }
        const bytes = new TextEncoder().encode(query);
        if (bytes.length > 512) throw new Error('Relocation filters are limited to 512 UTF-8 bytes.');
        const filter = this.upload(bytes);
        let output;
        try {
            output = this.allocate(512 * 1024);
            const size = this.exports.bl_relocations(buffer.ptr, buffer.length, from, filter.ptr, filter.length,
                output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('The relocation report exceeded its limit.');
            return JSON.parse(new TextDecoder().decode(this.view(output, 0, size)));
        } finally {
            this.free(output);
            this.free(filter);
        }
    }

    addressMap(buffer, { mode = 'none', value = 0n } = {}) {
        const modes = { none: 0, va: 1, rva: 2, offset: 3 };
        if (!Object.hasOwn(modes, mode) || typeof value !== 'bigint' || value < 0n || value > 0xffffffffffffffffn) {
            throw new Error('Invalid address map settings.');
        }
        const output = this.allocate(1024 * 1024);
        try {
            const size = this.exports.bl_addresses(buffer.ptr, buffer.length, modes[mode], value,
                output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('The address report exceeded its limit.');
            return JSON.parse(new TextDecoder().decode(this.view(output, 0, size)));
        } finally {
            this.free(output);
        }
    }

    wasmFunctions(buffer, { from = 0, query = '' } = {}) {
        if (!Number.isInteger(from) || from < 0 || from > 131072 || typeof query !== 'string') {
            throw new Error('Invalid function scan settings.');
        }
        const bytes = new TextEncoder().encode(query);
        if (bytes.length > 512) throw new Error('Function filters are limited to 512 UTF-8 bytes.');
        const filter = this.upload(bytes);
        let output;
        try {
            output = this.allocate(512 * 1024);
            const size = this.exports.bl_wasm_functions(buffer.ptr, buffer.length, from,
                filter.ptr, filter.length, output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('The function report exceeded its limit.');
            return JSON.parse(new TextDecoder().decode(this.view(output, 0, size)));
        } finally {
            this.free(output);
            this.free(filter);
        }
    }

    wasmDisassemble(buffer, func, { from = 0, depth = 0 } = {}) {
        const { body_offset: offset, body_length: length } = func;
        if (func.imported || !Number.isInteger(offset) || !Number.isInteger(length) ||
            offset < 0 || length < 0 || offset + length > buffer.length ||
            !Number.isInteger(from) || from < 0 || from > length ||
            !Number.isInteger(depth) || depth < 0 || depth > from) {
            throw new Error('Invalid WebAssembly function or instruction page.');
        }
        const output = this.allocate(512 * 1024);
        try {
            const size = this.exports.bl_wasm_disasm(buffer.ptr + offset, length, from, depth,
                output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('The instruction report exceeded its limit.');
            const page = JSON.parse(new TextDecoder().decode(this.view(output, 0, size)));
            for (const entry of [...page.instructions, ...page.locals]) entry.offset += offset;
            return page;
        } finally {
            this.free(output);
        }
    }

    uint(buffer, offset, width, little) {
        if (offset < 0 || offset + width > buffer.length) return null;
        return BigInt.asUintN(64, this.exports.bl_uint(buffer.ptr, buffer.length, offset, width, +little));
    }

    find(buffer, needle, from, reverse) {
        if (!needle.length || from < 0 || from > buffer.length) return NOT_FOUND;
        const pattern = this.upload(needle);
        try {
            return this.exports.bl_find(buffer.ptr, buffer.length, pattern.ptr, pattern.length, from, +reverse) >>> 0;
        } finally {
            this.free(pattern);
        }
    }

    scanMatches(buffer, needle, masks, { from = 0, reverse = false, overlap = true, countAll = false, limit = 64 } = {}) {
        if (!(needle instanceof Uint8Array) || !(masks instanceof Uint8Array) ||
            !needle.length || needle.length > MAX_EDIT_BYTES ||
            (masks.length !== 0 && masks.length !== needle.length) ||
            (masks.some(mask => mask !== 255) && needle.length > MAX_MASKED_BYTES)) {
            throw new Error('Invalid search pattern or pattern length.');
        }
        if (!Number.isInteger(from) || from < 0 || from > buffer.length ||
            !Number.isInteger(limit) || limit < 0 || limit > MAX_BATCH_MATCHES) {
            throw new Error('Invalid match scan settings.');
        }
        const pattern = this.upload(needle);
        let maskBuffer;
        let output;
        try {
            maskBuffer = this.upload(masks);
            output = this.allocate((limit + 3) * 4);
            const ok = this.exports.bl_scan_matches(buffer.ptr, buffer.length, pattern.ptr, pattern.length,
                maskBuffer.ptr, maskBuffer.length, from, +reverse, +overlap, +countAll, output.ptr, limit + 3);
            if (!ok) throw new Error('The engine rejected the match scan.');
            const view = new DataView(this.exports.memory.buffer, output.ptr, output.length);
            const written = view.getUint32(0, true);
            if (written > limit) throw new Error('The engine returned an invalid match page.');
            const offsets = new Uint32Array(written);
            for (let i = 0; i < written; i++) offsets[i] = view.getUint32((i + 3) * 4, true);
            return { offsets, total: view.getUint32(4, true), next: view.getUint32(8, true) };
        } finally {
            this.free(output);
            this.free(maskBuffer);
            this.free(pattern);
        }
    }

    findPattern(buffer, needle, masks, from, reverse) {
        if (from < 0 || from > buffer.length) return NOT_FOUND;
        if (!masks.length) return this.find(buffer, needle, from, reverse);
        return this.scanMatches(buffer, needle, masks, { from, reverse, limit: 1 }).offsets[0] ?? NOT_FOUND;
    }

    // Return a separate candidate buffer; the caller commits it after verification.
    replaceMany(buffer, offsets, removed, inserted, bytes, repeat) {
        if (!(offsets instanceof Uint32Array) || !(bytes instanceof Uint8Array) ||
            !offsets.length || offsets.length > MAX_BATCH_MATCHES ||
            !Number.isInteger(removed) || !Number.isInteger(inserted) || removed < 0 || inserted < 0 ||
            removed * offsets.length > MAX_EDIT_BYTES || inserted * offsets.length > MAX_EDIT_BYTES) {
            throw new Error('The replacement batch exceeds the edit limits.');
        }
        const length = buffer.length - removed * offsets.length + inserted * offsets.length;
        if (length < 0 || length > MAX_FILE_BYTES) throw new Error('The replacement result exceeds the file limit.');
        const positions = this.allocate(offsets.byteLength);
        let payload;
        let output;
        try {
            const view = new DataView(this.exports.memory.buffer, positions.ptr, positions.length);
            for (let i = 0; i < offsets.length; i++) view.setUint32(i * 4, offsets[i], true);
            payload = this.upload(bytes);
            output = this.allocate(length);
            if (!this.exports.bl_replace_many(buffer.ptr, buffer.length, positions.ptr, offsets.length, removed, inserted,
                payload.ptr, payload.length, +repeat, output.ptr, output.length)) {
                throw new Error('The engine rejected the replacement batch.');
            }
            return output;
        } catch (error) {
            this.free(output);
            throw error;
        } finally {
            this.free(payload);
            this.free(positions);
        }
    }

    align(a, b) {
        const output = this.allocate(1024 * 1024);
        try {
            const size = this.exports.bl_align(a.ptr, a.length, b.ptr, b.length, output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('The aligned comparison exceeded its limit.');
            return JSON.parse(new TextDecoder().decode(this.view(output, 0, size)));
        } finally {
            this.free(output);
        }
    }

    diffCount(a, b) {
        return this.exports.bl_diff_count(a.ptr, a.length, b.ptr, b.length) >>> 0;
    }

    diffRun(a, b, from, reverse, skipCurrent) {
        const args = [a.ptr, a.length, b.ptr, b.length];
        if (from < 0 || from >= Math.max(a.length, b.length)) return null;
        if (skipCurrent && reverse) {
            const start = this.exports.bl_diff_start(...args, from) >>> 0;
            from = (start === NOT_FOUND ? from : start) - 1;
        } else if (skipCurrent) {
            const end = this.exports.bl_diff_end(...args, from) >>> 0;
            from = end === from ? from + 1 : end;
        }
        if (from < 0 || from >= Math.max(a.length, b.length)) return null;
        const hit = this.exports.bl_diff_next(...args, from, +reverse) >>> 0;
        if (hit === NOT_FOUND) return null;
        const start = this.exports.bl_diff_start(...args, hit) >>> 0;
        const end = this.exports.bl_diff_end(...args, hit) >>> 0;
        return { start, end };
    }

    createBps(source, target) {
        if (source.length > MAX_FILE_BYTES || target.length > MAX_FILE_BYTES) {
            throw new Error('BPS source and target files are limited to 64 MiB.');
        }
        // The minimum match lengths leave room for every command and the footer.
        const output = this.allocate(target.length + 64);
        try {
            const size = this.exports.bl_bps_create(source.ptr, source.length, target.ptr, target.length, output.ptr, output.length) >>> 0;
            if (!size || size > output.length) throw new Error('Could not generate the BPS patch.');
            return this.read(output, 0, size);
        } finally {
            this.free(output);
        }
    }

    applyBps(source, bytes) {
        if (bytes.length > MAX_BPS_BYTES) throw new Error('BPS patches are limited to 65 MiB.');
        const patch = this.upload(bytes);
        let sizes;
        let output;
        try {
            sizes = this.allocate(8);
            checkBpsStatus(this.exports.bl_bps_info(patch.ptr, patch.length, sizes.ptr, 2));
            const view = new Uint32Array(this.exports.memory.buffer, sizes.ptr, 2);
            const [sourceSize, targetSize] = view;
            if (sourceSize !== source.length) checkBpsStatus(4);
            output = this.allocate(targetSize);
            checkBpsStatus(this.exports.bl_bps_apply(source.ptr, source.length, patch.ptr, patch.length, output.ptr, output.length));
            return output;
        } catch (error) {
            this.free(output);
            throw error;
        } finally {
            this.free(sizes);
            this.free(patch);
        }
    }

    replace(buffer, offset, removed, bytes) {
        const length = buffer.length - removed + bytes.length;
        if (!Number.isInteger(offset) || !Number.isInteger(removed) || offset < 0 || removed < 0 ||
            offset + removed > buffer.length || length > MAX_FILE_BYTES) {
            throw new Error('The edit is outside the file or exceeds 64 MiB.');
        }
        const patch = this.upload(bytes);
        let out;
        try {
            if (removed === bytes.length) {
                if (!this.exports.bl_overwrite(buffer.ptr, buffer.length, offset, patch.ptr, patch.length)) {
                    throw new Error('The engine rejected the overwrite.');
                }
                return buffer;
            }
            out = this.allocate(length);
            if (!this.exports.bl_replace(buffer.ptr, buffer.length, offset, removed, patch.ptr, patch.length, out.ptr, out.length)) {
                throw new Error('The engine rejected the edit.');
            }
            this.free(buffer);
            return out;
        } catch (error) {
            this.free(out);
            throw error;
        } finally {
            this.free(patch);
        }
    }
}
