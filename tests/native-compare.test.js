import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeDisassemble, nativeSymbolIndex, hexAddress } from '../web/native-engine.js';
import { NativeCodeIndex } from '../web/native-index.js';
import { nativeFunctionPairs, compareNativeReports, nativeComparisonText } from '../web/native-compare.js';
import { nativeCompareFixture, nativeSymbolFixture, peRuntimeFixture } from './fixtures.js';

const decoder = new NativeDecoder((await WebAssembly.instantiate(await readFile(new URL('../dist/native-code.wasm', import.meta.url)), {})).instance);
const engine = new BinaryEngine((await WebAssembly.instantiate(await readFile(new URL('../dist/binarylab.wasm', import.meta.url)), {})).instance);

function withFile(bytes, fn) {
    const buffer = engine.upload(bytes);
    try {
        const layout = nativeLayout(engine, buffer);
        const symbols = nativeSymbolIndex(engine, buffer, layout);
        return fn({ buffer, layout, symbols });
    } finally { engine.free(buffer); }
}
const disassemble = (file, address, mode = 'auto') => nativeDisassemble(engine, decoder, file.buffer, { address, mode, ...file });
const compare = (a, b, aAddress = 0n, bAddress = 0n, mode = 'auto') => withFile(a, left => withFile(b, right =>
    compareNativeReports(disassemble(left, aAddress, mode), disassemble(right, bAddress, mode), { aSymbols: left.symbols, bSymbols: right.symbols })));

test('Native decoder exposes only encoded static address fields for normalization', () => {
    const bytes = Uint8Array.of(0xe8, 1, 0, 0, 0, 0x83, 0x3d, 0x10, 0, 0, 0, 0x2a, 0xb8, 1, 0, 0, 0, 0x48, 0x8b, 0x40, 0x10, 0xc3);
    const page = decoder.decode(bytes, 0x1000n);
    assert.deepEqual(page.instructions[0].address_fields, [{ offset: 1, length: 4 }]);
    assert.deepEqual(page.instructions[1].address_fields, [{ offset: 2, length: 4 }]);
    assert.deepEqual(page.instructions[2].address_fields, []);
    assert.deepEqual(page.instructions[3].address_fields, []);
});

test('Code comparison aligns relocated named routines, includes insertions and leaves unchanged bytes intact', () => {
    const { a, b } = nativeCompareFixture();
    withFile(a, left => withFile(b, right => {
        const pairs = nativeFunctionPairs(left.symbols, right.symbols, { query: 'defined' });
        assert.equal(pairs.total, 1);
        assert.deepEqual(pairs.entries[0], { name: 'defined', kind: 'shared', a: [hexAddress(0x1008n)], b: [hexAddress(0x3008n)], aCount: 1, bCount: 1 });
        const report = compareNativeReports(disassemble(left, 0x1008n), disassemble(right, 0x3008n), { aSymbols: left.symbols, bSymbols: right.symbols });
        assert.equal(report.a.mode, 'function');
        assert.equal(report.b.mode, 'function');
        assert.deepEqual(report.a.extent, { length: 6, source: 'ELF symbol' });
        assert.deepEqual(report.b.extent, { length: 7, source: 'ELF symbol' });
        assert.deepEqual(report.rows, [
            { kind: 'address', a: 0, b: 0, references: ['indexed symbol'] },
            { kind: 'added', a: null, b: 1, references: [] },
            { kind: 'identical', a: 1, b: 2, references: [] }
        ]);
        assert.equal(report.counts.address, 1);
        assert.equal(report.counts.added, 1);
        assert.match(nativeComparisonText(report), /Address adjustment · indexed symbol/);
    }));
});

test('Local branch correspondence is used conservatively and different encoded operands are modifications', () => {
    const a = Uint8Array.of(0x75, 1, 0x90, 0xc3);
    const b = Uint8Array.of(0x75, 2, 0x90, 0x90, 0xc3);
    const relocated = compare(a, b);
    assert.equal(relocated.rows[0].kind, 'address');
    assert.deepEqual(relocated.rows[0].references, ['aligned target']);
    assert.equal(relocated.counts.added, 1);
    const changed = compare(a, Uint8Array.of(0x75, 0, 0x90, 0xc3));
    assert.equal(changed.rows[0].kind, 'reference');
    assert.deepEqual(changed.rows[0].references, ['changed']);
    const operand = compare(Uint8Array.of(0xb8, 1, 0, 0, 0, 0xc3), Uint8Array.of(0xb8, 2, 0, 0, 0, 0xc3));
    assert.equal(operand.rows[0].kind, 'modified');
    assert.equal(operand.rows[1].kind, 'identical');
    const noSymbols = compare(Uint8Array.of(0xe8, 0x20, 0, 0, 0, 0xc3), Uint8Array.of(0xe8, 0x21, 0, 0, 0, 0xc3));
    assert.equal(noSymbols.rows[0].kind, 'reference');
});

test('Function matching never silently selects one of several same-named addresses', () => {
    const a = { functionNames: new Map([['0x10', ['main', 'alias']], ['0x20', ['main', 'onlyA']]]) };
    const b = { functionNames: new Map([['0x30', ['main', 'alias', 'onlyB']]]) };
    const page = nativeFunctionPairs(a, b, { filter: 'all' });
    assert.deepEqual(page.counts, { shared: 1, 'only-a': 1, 'only-b': 1, ambiguous: 1 });
    assert.deepEqual(page.entries.find(pair => pair.name === 'main'), { name: 'main', kind: 'ambiguous', a: ['0x10', '0x20'], b: ['0x30'], aCount: 2, bCount: 1 });
    assert.equal(nativeFunctionPairs(a, b, { filter: 'shared', query: 'MAIN' }).total, 0);
});

test('ELF declared bodies stop before adjacent code even without an explicit terminator', () => {
    const bytes = nativeSymbolFixture();
    bytes[1037] = 0x90; // replace last ret of the declared six-byte function
    withFile(bytes, file => {
        const bounded = disassemble(file, 0x1008n, 'function');
        assert.equal(bounded.mode, 'function');
        assert.equal(bounded.window_size, 6);
        assert.deepEqual(bounded.instructions.map(ins => ins.address), [hexAddress(0x1008n), hexAddress(0x100dn)]);
        assert.ok(bounded.warnings.some(warning => warning.includes('leaves the bounded')));
        assert.throws(() => disassemble(file, 0x100an, 'function'), /No verified declared body/);
        assert.equal(disassemble(file, 0x1010n).mode, 'reachable'); // hidden has no declared size
    });
});

test('PE AMD64 runtime function extents include unnamed functions and exclude padding and invalid ranges', () => {
    const { bytes, base } = peRuntimeFixture();
    withFile(bytes, file => {
        const runtime = engine.nativeRuntimeFunctions(file.buffer);
        assert.equal(runtime.entries.length, 3); // third is raw-backed padding, rejected by the virtual map below
        assert.ok(runtime.warnings.some(warning => warning.includes('invalid PE runtime')));
        const entry = hexAddress(base + 0x1010n);
        const second = hexAddress(base + 0x1040n);
        assert.deepEqual(file.symbols.extents.get(entry), { length: 8, source: 'PE runtime function' });
        assert.deepEqual(file.symbols.extents.get(second), { length: 4, source: 'PE runtime function' });
        assert.equal(file.symbols.extents.has(hexAddress(base + 0x108en)), false);
        const index = new NativeCodeIndex(file.layout, file.symbols);
        const candidate = index.query({ view: 'functions', query: second }).entries[0];
        assert.deepEqual(candidate.extent, { length: 4, source: 'PE runtime function' });
        assert.equal(candidate.symbol, false);
        const page = disassemble(file, base + 0x1010n);
        assert.equal(page.mode, 'function');
        assert.equal(page.instructions.length, 8);
        assert.equal(page.window_size, 8);
        assert.ok(page.instructions.every(ins => ins.text === 'nop'));
    });
    bytes.writeUInt32LE(13, 88 + 112 + 3 * 8 + 4);
    withFile(bytes, file => assert.ok(file.symbols.warnings.some(warning => warning.includes('partial runtime function'))));
});
