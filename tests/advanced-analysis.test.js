import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeSymbolIndex, nativeDisassemble } from '../web/native-engine.js';
import { NativeCodeIndex } from '../web/native-index.js';
import { DebugCatalog } from '../web/debug-info.js';
import { exportJournalPatch, importJournalPatch, previewJournalPatch } from '../web/patch-journal.js';
import { machFixture, machUniversalFixture, dwarfFixture, arm64Words } from './fixtures.js';

import { machLinkageFixture, compressedDwarfFixture } from './linkage-fixtures.js';

const load = async name => (await WebAssembly.instantiate(await readFile(new URL('../dist/'+name, import.meta.url)), {})).instance;
const engine = new BinaryEngine(await load('binarylab.wasm'));
const decoder = new NativeDecoder(await load('native-code.wasm'));
function withFile(bytes, callback) { const buffer = engine.upload(bytes); try { return callback(buffer); } finally { engine.free(buffer); } }

test('Mach-O x86-64/ARM64 headers, mapped code, nlist symbols and function starts share native workflows', () => {
    for (const arm of [false, true]) {
        const fixture = machFixture(arm);
        withFile(fixture.bytes, buffer => {
            assert.equal(engine.inspect(buffer).format, 'Mach-O');
            const map = engine.addressMap(buffer, { kind: 'va', value: fixture.base+0x200n });
            assert.equal(map.entry_va, '0x0000000100000200');
            const layout = nativeLayout(engine, buffer), symbols = nativeSymbolIndex(engine, buffer, layout);
            assert.equal(layout.architecture, arm ? 'arm64' : 'x86-64');
            assert.equal(symbols.functionNames.size, 2); assert.equal(symbols.declaredStarts.size, 2);
            const page = nativeDisassemble(engine, decoder, buffer, { address: fixture.base+0x200n, layout, symbols, mode: 'reachable' });
            assert.equal(page.instructions.at(-1).flow, 'return');
            assert.throws(() => nativeDisassemble(engine, decoder, buffer, { address: fixture.base, layout, symbols }), /executable address/);
        });
    }
});
test('Mach-O 32/64-bit universal tables select exact members and reject overlaps or CPU mismatches', () => {
    for (const wide of [false, true]) {
        const { bytes, a, b } = machUniversalFixture(wide);
        withFile(bytes, buffer => {
            const report = engine.inspect(buffer); assert.equal(report.format, 'Mach-O Universal');
            const slices = report.regions.filter(region => region.kind === 'Slice');
            assert.deepEqual(slices.map(slice => slice.selectable), [true,true]);
            assert.deepEqual(Buffer.from(engine.read(buffer,slices[0].offset,slices[0].length)),a.bytes);
            assert.deepEqual(Buffer.from(engine.read(buffer,slices[1].offset,slices[1].length)),b.bytes);
        });
        const invalid = Buffer.from(bytes); invalid.writeUInt32BE(0x01000007, 8 + (wide ? 32 : 20));
        withFile(invalid, buffer => assert.equal(engine.inspect(buffer).regions.filter(region => region.kind === 'Slice')[1].selectable, false));
        const overlap = Buffer.from(bytes);
        if (wide) overlap.writeBigUInt64BE(0x1000n, 8 + 32 + 8); else overlap.writeUInt32BE(0x1000, 8 + 20 + 8);
        withFile(overlap, buffer => assert.deepEqual(engine.inspect(buffer).regions.filter(region => region.kind === 'Slice').map(slice => slice.selectable),[false,false]));
    }
    const javaHeader = Buffer.from([0xca,0xfe,0xba,0xbe,0,0,0,52,0,10,7,0]);
    withFile(javaHeader, buffer => assert.equal(engine.inspect(buffer).format,'Raw'));
});
test('function discovery finds uncalled frame prologues and conservatively validates reachable return-bounded bodies', () => {
    const x86 = Buffer.from([0x90,0x55,0x48,0x89,0xe5,0x5d,0xc3]);
    const arm = arm64Words([0xd503201f,0xa9bf7bfd,0x910003fd,0xa8c17bfd,0xd65f03c0]);
    for (const [bytes,architecture,start] of [[x86,'x86-64',1n],[arm,'arm64',4n]]) withFile(bytes, buffer => {
        const layout = nativeLayout(engine,buffer,architecture), index = new NativeCodeIndex(layout,nativeSymbolIndex(engine,buffer,layout));
        while (!index.state().done) index.step(engine,decoder,buffer);
        assert.ok(index.functions.get(start)?.prologue); assert.equal(index.state().references,0);
        const inferred = index.validateCandidate(engine,decoder,buffer,start);
        assert.equal(inferred.status,'return-bounded'); assert.equal(inferred.length,bytes.length-Number(start));
        assert.equal(index.symbols.extents.size,0);
    });
});
test('DWARF functions, exact line addresses, type references and members are parsed and mapped', () => {
    const fixture = dwarfFixture();
    withFile(fixture.bytes,buffer => {
        const report = decoder.debugCatalog(engine.view(buffer));
        assert.ok(report.supported); assert.equal(report.units,1);
        assert.equal(report.functions[0].name,'helper'); assert.equal(report.functions[0].file,'sample.c'); assert.equal(report.types.find(type=>type.name==='Packet').members[0].name,'tag');
        assert.ok(report.lines.some(line=>line.file==='sample.c' && line.line===2));
        const catalog = new DebugCatalog(report,engine.addressMap(buffer),nativeLayout(engine,buffer));
        const result = catalog.query({kind:'functions',query:'0x400200'});
        assert.equal(result.entries[0].ranges[0].location.offset,0x200); assert.match(result.entries[0].typeName,/int/);
        assert.equal(catalog.query({kind:'types',query:'Packet'}).entries[0].members[0].offset,0);
    });
});
test('portable journal edits validate expected bytes, offsets, variable-length batch data and malformed input', () => {
    const patch = { batch:true, offset:1, offsets:Uint32Array.of(1,3), width:1, before:Uint8Array.of(2,4), after:Uint8Array.of(8,9) };
    const restored = importJournalPatch(exportJournalPatch(patch)); assert.deepEqual(restored,patch);
    const preview = previewJournalPatch(Uint8Array.of(1,2,3,4),restored); assert.ok(preview.allowed); assert.equal(preview.resultLength,6);
    assert.equal(previewJournalPatch(Uint8Array.of(1,9,3,4),restored).allowed,false);
    assert.throws(()=>importJournalPatch(new TextEncoder().encode('{"format":"binarylab-edit","version":1,"offset":0,"before":"ff","after":"00","offsets":[0,0],"width":1}')),/Invalid|Overlapping/);
});

test('DWARF truncated or hostile metadata returns bounded diagnostics', () => {
    const raw = decoder.debugCatalog(Uint8Array.of(1,2,3,4)); assert.equal(raw.supported,false);
    const malformed = dwarfFixture().bytes;
    malformed.writeUInt32LE(0xffffffff,0x300);
    const report = decoder.debugCatalog(malformed); assert.equal(report.functions.length,0); assert.ok(report.warnings.length);
});

test('stripped Mach-O export tries and both compact-unwind page kinds supply names and declared bodies', () => {
    for (const arm of [false, true]) for (const legacy of [false, true]) {
        const fixture = machLinkageFixture(arm, legacy);
        withFile(fixture.bytes, buffer => {
            const report = engine.symbols(buffer, { category: 2 });
            assert.deepEqual(report.warnings, []);
            assert.equal(report.entries.length, 7);
            const byName = new Map(report.entries.map(symbol => [symbol.name, symbol]));
            for (const symbol of report.entries) {
                assert.ok(symbol.record_offset >= fixture.trieOffset);
                assert.ok(symbol.record_offset + symbol.record_length <= fixture.trieOffset + fixture.trieLength);
            }
            assert.equal(byName.get('_helper').target_offset, 0x210);
            assert.match(byName.get('_weak').detail, /Weak definition/);
            assert.equal(byName.get('_reexport').module, '/usr/lib/libTest.dylib');
            assert.match(byName.get('_reexport').detail, /Forwarder to _external/);
            assert.equal(byName.get('_reexport').target_length, 0);
            assert.equal(byName.get('_abs').value, '0x0000000000001234');
            assert.equal(byName.get('_abs').target_length, 0);
            assert.match(byName.get('_tls').detail, /Thread-local/);
            assert.match(byName.get('_stub').detail, /Resolver 0x0000000100000210/);
            const unwind = engine.nativeMachUnwind(buffer);
            assert.deepEqual(unwind.warnings, []);
            assert.deepEqual(unwind.entries.map(item => [item.target_offset, item.target_length, item.record_length, item.fragment]),
                [[0x200, 32, 8, false], [0x220, 16, 4, false], [0x230, 16, 4, true]]);
            const layout = nativeLayout(engine, buffer), symbols = nativeSymbolIndex(engine, buffer, layout);
            assert.equal(symbols.functionNames.size, 4);
            assert.equal(symbols.declaredStarts.size, 4);
            assert.deepEqual([...symbols.extents.values()].map(item => item.length), [16, 16, 16]);
            const page = nativeDisassemble(engine, decoder, buffer, { address: fixture.base + 0x210n, mode: 'function', layout, symbols });
            assert.equal(page.window_size, 16); assert.equal(page.extent.source, 'Mach-O compact unwind / function starts');
            assert.equal(page.instructions.at(-1).flow, 'return');
            assert.throws(() => nativeDisassemble(engine, decoder, buffer, { address: fixture.base + 0x230n, mode: 'function', layout, symbols }), /No verified declared body/);
        });
    }
});

test('Mach-O rejects invalid export backing and cyclic trie paths while preserving independent valid terminals', () => {
    const fixture = machLinkageFixture();
    let bad = Buffer.from(fixture.bytes);
    bad.writeUInt32LE(0x200, fixture.exportFields);
    withFile(bad, buffer => {
        const report = engine.symbols(buffer);
        assert.equal(report.entries.length, 0); assert.match(report.warnings.join(' '), /link-edit backing/);
    });
    // Replace the last leaf's child count with an edge back to itself.
    bad = Buffer.from(fixture.bytes);
    const child = fixture.leafOffsets.at(-1), edge = fixture.trieOffset + fixture.trieLength - 1;
    assert.ok(child < 128);
    bad.set([1, 0x78, 0, child], edge);
    bad.writeUInt32LE(fixture.trieLength + 3, fixture.exportFields + 4);
    withFile(bad, buffer => {
        const report = engine.symbols(buffer);
        assert.equal(report.entries.length, 7); assert.match(report.warnings.join(' '), /Cyclic/);
    });
    bad = Buffer.from(fixture.bytes);
    bad.writeUInt32LE(7, 16); // The declared command table is incomplete.
    withFile(bad, buffer => {
        const report = engine.symbols(buffer);
        assert.equal(report.entries.length, 0); assert.match(report.warnings.join(' '), /complete segment/);
        assert.equal(engine.nativeMachUnwind(buffer).entries.length, 0);
    });
    bad = Buffer.from(fixture.bytes);
    bad[fixture.trieOffset + fixture.leafOffsets[0]] = 0xff;
    withFile(bad, buffer => {
        const report = engine.symbols(buffer);
        assert.equal(report.entries.length, 6); assert.match(report.warnings.join(' '), /Truncated|Malformed/);
    });
});

test('Mach-O invalid compact-unwind pages cannot supply partial or overlapping declared extents', () => {
    const { bytes } = machLinkageFixture();
    for (const [at, value, width] of [[0x390, 0xff000010, 4], [0x386, 0xffff, 2], [0x388, 12, 2]]) {
        const bad = Buffer.from(bytes);
        if (width === 4) bad.writeUInt32LE(value, at); else bad.writeUInt16LE(value, at);
        withFile(bad, buffer => {
            const report = engine.nativeMachUnwind(buffer);
            assert.deepEqual(report.entries.map(entry => entry.target_offset), [0x200]);
            assert.match(report.warnings.join(' '), /second-level page/);
            assert.equal(nativeSymbolIndex(engine, buffer, nativeLayout(engine, buffer)).extents.size, 2);
        });
    }
    for (const [offset, value] of [[0x338, 0x220], [0x328, 0x64]]) {
        const bad = Buffer.from(bytes); bad.writeUInt32LE(value, offset);
        withFile(bad, buffer => {
            const report = engine.nativeMachUnwind(buffer);
            assert.equal(report.entries.length, 0); assert.match(report.warnings.join(' '), /index or sentinel/);
        });
    }
});

test('standard ELF Zlib/Zstandard and GNU compressed DWARF preserve functions, types and lines', () => {
    const plain = decoder.debugCatalog(dwarfFixture().bytes);
    for (const format of ['zlib', 'gnu', 'zstd']) {
        const report = decoder.debugCatalog(compressedDwarfFixture(format).bytes);
        assert.deepEqual(report.warnings, []); assert.equal(report.compressed_sections, 3);
        assert.equal(report.debug_bytes, plain.debug_bytes);
        for (const key of ['functions', 'types', 'lines']) assert.deepEqual(report[key], plain[key]);
    }
});

test('compressed DWARF rejects forged lengths, extra stream bytes, invalid checksums and oversized output', () => {
    for (const format of ['zlib', 'gnu', 'zstd']) {
        for (const fault of ['short', 'large', 'trailing', 'truncated', 'checksum']) {
            const { bytes } = compressedDwarfFixture(format), header = 0x880, raw = 0x300;
            const size = Number(bytes.readBigUInt64LE(header + 32));
            if (fault === 'short' || fault === 'large') {
                const declared = fault === 'short' ? 1n : 33n * 1024n * 1024n;
                if (format === 'gnu') bytes.writeBigUInt64BE(declared, raw + 4); else bytes.writeBigUInt64LE(declared, raw + 8);
            } else if (fault === 'trailing' || fault === 'truncated') {
                bytes.writeBigUInt64LE(BigInt(size + (fault === 'trailing' ? 1 : -1)), header + 32);
            } else bytes[raw + size - 1] ^= 0xff;
            const report = decoder.debugCatalog(bytes);
            assert.equal(report.functions.length, 0, `${format}: ${fault}`);
            assert.ok(report.warnings.length, `${format}: ${fault}`);
            if (fault === 'large') assert.ok(report.limited, format);
        }
    }
});
