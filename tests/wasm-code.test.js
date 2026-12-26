import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine, NOT_FOUND } from '../web/engine.js';
import { wasmCodeFixture, wasmSymbolFixture } from './fixtures.js';

const wasm = await readFile(new URL('../dist/binarylab.wasm', import.meta.url));
const engine = new BinaryEngine((await WebAssembly.instantiate(wasm, {})).instance);

function withBuffer(bytes, operation) {
    const buffer = engine.upload(bytes);
    try { return operation(buffer); }
    finally { engine.free(buffer); }
}

function decode(bytes, settings) {
    return withBuffer(Uint8Array.from(bytes), buffer =>
        engine.wasmDisassemble(buffer, { body_offset: 0, body_length: buffer.length, imported: false }, settings));
}

test('function catalog includes imports, private functions, exported and custom names, and pagination', () => {
    const bytes = wasmCodeFixture();
    assert.equal(WebAssembly.validate(bytes), true);
    withBuffer(bytes, buffer => {
        const first = engine.wasmFunctions(buffer);
        assert.equal(first.total, 71);
        assert.equal(first.functions.length, 64);
        assert.equal(first.next, 64);
        assert.deepEqual(first.warnings, []);
        assert.deepEqual(first.functions.slice(0, 5).map(func => func.name),
            ['env.log', 'named_run', 'helper', 'exported', '']);
        assert.equal(first.functions[0].imported, true);
        assert.equal(first.functions[0].body_length, 0);
        assert.equal(first.functions[1].type_index, 0);
        const second = engine.wasmFunctions(buffer, { from: first.next });
        assert.equal(second.functions.length, 7);
        assert.equal(second.functions.at(-1).name, 'last');
        assert.equal(second.next, NOT_FOUND);
        assert.deepEqual(engine.wasmFunctions(buffer, { query: 'named_' }).functions.map(func => func.index), [1]);
        assert.deepEqual(engine.wasmFunctions(buffer, { query: '70' }).functions.map(func => func.index), [70]);
        for (const func of [...first.functions, ...second.functions]) {
            assert.ok(func.record_offset + func.record_length <= bytes.length);
            if (!func.imported) assert.equal(bytes[func.body_offset + func.body_length - 1], 0x0b);
        }
        const symbols = engine.symbols(buffer);
        assert.equal(symbols.entries.find(entry => entry.name === 'run').function_index, 1);
        assert.equal(symbols.entries.find(entry => entry.name === 'memory').function_index, NOT_FOUND);
    });
});

test('instruction pages retain nesting, locals, byte ranges and direct call targets', () => {
    withBuffer(wasmCodeFixture(), buffer => {
        const func = engine.wasmFunctions(buffer, { from: 1 }).functions[0];
        const first = engine.wasmDisassemble(buffer, func);
        assert.equal(first.local_count, 3);
        assert.deepEqual(first.locals.map(local => [local.count, local.value_type]), [[2, 'i32'], [1, 'i64']]);
        assert.equal(first.instructions[0].offset, func.body_offset + 5);
        assert.equal(first.instructions[0].mnemonic, 'block');
        assert.equal(first.instructions[1].depth, 1);
        assert.equal(first.instructions.length, 128);
        assert.equal(first.depth, 1);
        assert.notEqual(first.next, NOT_FOUND);
        const second = engine.wasmDisassemble(buffer, func, { from: first.next, depth: first.depth });
        assert.equal(second.instructions[0].depth, 1);
        assert.equal(second.instructions[0].offset, first.instructions.at(-1).offset + 1);
        assert.deepEqual(second.instructions.filter(i => i.mnemonic === 'call').map(i => i.target), [0, 2]);
        assert.equal(second.instructions.find(i => i.mnemonic === 'i32.const').operands, '-1');
        assert.equal(second.instructions.at(-1).mnemonic, 'end');
        assert.equal(second.instructions.at(-1).depth, 0);
        assert.equal(second.complete, true);
        assert.equal(second.next, NOT_FOUND);
        assert.deepEqual(second.warnings, []);
        const all = [...first.instructions, ...second.instructions];
        for (let i = 1; i < all.length; i++) assert.equal(all[i].offset, all[i-1].offset + all[i-1].length);
        assert.equal(all.at(-1).offset + all.at(-1).length, func.body_offset + func.body_length);
    });
});

test('signed LEB immediates, floating-point bits, memory indices, branch tables, and typed references', () => {
    const page = decode([0,
        0x41, 0xff, 0x7f,
        0x41, 0x80, 0x80, 0x80, 0x80, 0x78,
        0x42, ...Array(9).fill(0x80), 0x7f,
        0x42, ...Array(9).fill(0xff), 0,
        0x43, 0x00, 0x00, 0x80, 0x3f,
        0x44, 0, 0, 0, 0, 0, 0, 0, 0x80,
        0x28, 0x42, 3, 0x80, 1,
        0x3f, 2,
        0x11, 4, 5,
        0x0e, 3, 0, 1, 2, 3,
        0x1c, 1, 0x63, 0xc0, 0,
        0xd0, 0x70,
        0xd2, 17,
        0x02, 0xc0, 0, 0x0b,
        0x0b
    ]);
    assert.equal(page.complete, true);
    assert.deepEqual(page.warnings, []);
    assert.deepEqual(page.instructions.slice(0, 13).map(i => i.operands), [
        '-1', '-2147483648', '-9223372036854775808', '9223372036854775807',
        'bits 0x3F800000', 'bits 0x8000000000000000',
        'memory 3 align_exp=2 offset=128', '2', '4 5', '0 1 2 default=3',
        'ref null type 64', 'func', '17'
    ]);
    assert.equal(page.instructions[12].target, 17);
    assert.equal(page.instructions[13].operands, 'type 64');
});

test('bulk memory, SIMD, relaxed SIMD, atomics, exception and GC instructions', () => {
    const page = decode([0,
        0xfc, 8, 2, 3,
        0xfc, 10, 1, 0,
        0xfd, 12, ...Array.from({ length: 16 }, (_, i) => i),
        0xfd, 13, ...Array.from({ length: 16 }, (_, i) => i + 16),
        0xfd, 21, 3,
        0xfd, 84, 0, 0, 7,
        0xfd, 0x80, 2,
        0xfe, 0x10, 2, 0,
        0xfe, 3, 0,
        0xfb, 2, 6, 1,
        0xfb, 17, 7, 8,
        0xfb, 21, 0x70,
        0xfb, 24, 3, 0, 0x70, 0x70,
        0x1f, 0x40, 2, 0, 1, 2, 3, 4, 0x0b,
        0x0b
    ]);
    assert.equal(page.complete, true);
    assert.deepEqual(page.warnings, []);
    assert.deepEqual(page.instructions.map(i => i.mnemonic), ['memory.init', 'memory.copy', 'v128.const', 'i8x16.shuffle',
        'i8x16.extract_lane_s', 'v128.load8_lane', 'i8x16.relaxed_swizzle',
        'i32.atomic.load', 'atomic.fence', 'struct.get', 'array.copy', 'ref.test', 'br_on_cast', 'try_table', 'end', 'end']);
    assert.equal(page.instructions[5].operands, 'memory 0 align_exp=0 offset=0 lane=7');
    assert.equal(page.instructions[11].operands, 'ref null func');
    assert.equal(page.instructions[12].operands, '0 (ref null func) (ref null func)');
    assert.match(page.instructions[13].operands, /catch 1 2 catch_all_ref 4/);
});

test('malformed, incomplete and unsupported instructions stop without inventing boundaries', () => {
    for (const bytes of [
        [0, 1, 0xff, 0x0b],
        [0, 1, 0x41, 0x80],
        [0, 1, 0x41, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x0b],
        [0, 1, 0xfd, 12, 0x0b],
        [0, 1, 0xfe, 3, 1, 0x0b],
        [0, 1, 0xfb, 24, 4, 0x0b],
        [0, 1, 0x0e, 0x80, 0x80, 0x04],
        [0, 1, 0x18, 0]
    ]) {
        const page = decode(bytes);
        assert.equal(page.complete, false);
        assert.equal(page.next, NOT_FOUND);
        assert.equal(page.instructions.length, 1);
        assert.ok(page.warnings.length);
    }
    for (const bytes of [[], [1, 1], [1, 0, 0xff], [0, 0x0b, 1], [0, 0x02, 0x40, 0x0b], [0]]) {
        const page = decode(bytes);
        assert.equal(page.complete, false);
        assert.ok(page.warnings.length);
    }
    const symbols = wasmSymbolFixture();
    withBuffer(symbols.subarray(0, symbols.length - 1), buffer => {
        const page = engine.wasmFunctions(buffer);
        assert.ok(page.warnings.length);
        assert.ok(page.functions.every(func => func.record_offset + func.record_length <= buffer.length));
    });
});

test('the compiled BinaryLab module disassembles completely with contiguous instruction ranges', () => {
    withBuffer(wasm, buffer => {
        let catalogFrom = 0;
        let functions = 0;
        let instructions = 0;
        do {
            const catalog = engine.wasmFunctions(buffer, { from: catalogFrom });
            assert.deepEqual(catalog.warnings, []);
            for (const func of catalog.functions) {
                if (func.imported) continue;
                let token = { from: 0, depth: 0 };
                let cursor = null;
                do {
                    const page = engine.wasmDisassemble(buffer, func, token);
                    assert.deepEqual(page.warnings, [], 'function ' + func.index);
                    for (const instruction of page.instructions) {
                        if (cursor !== null) assert.equal(instruction.offset, cursor);
                        cursor = instruction.offset + instruction.length;
                        instructions++;
                    }
                    token = { from: page.next, depth: page.depth };
                    if (page.next === NOT_FOUND) assert.equal(page.complete, true);
                } while (token.from !== NOT_FOUND);
                assert.equal(cursor, func.body_offset + func.body_length);
                functions++;
            }
            catalogFrom = catalog.next;
        } while (catalogFrom !== NOT_FOUND);
        assert.ok(functions > 100);
        assert.ok(instructions > 10000);
    });
});
