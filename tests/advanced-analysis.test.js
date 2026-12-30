import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeSymbolIndex, nativeDisassemble } from '../web/native-engine.js';
import { NativeCodeIndex } from '../web/native-index.js';
import { DebugCatalog } from '../web/debug-info.js';
import { exportJournalPatch, importJournalPatch, previewJournalPatch } from '../web/patch-journal.js';
import { machFixture, machUniversalFixture, dwarfFixture, arm64Words } from './fixtures.js';

import { machLinkageFixture, compressedDwarfFixture, machImportFixture } from './linkage-fixtures.js';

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

test('Mach-O classic binding streams map repeated, lazy and weak imports with exact record bytes', () => {
    for (const arm of [false, true]) {
        const fixture = machImportFixture({ arm, indirect: false });
        withFile(fixture.bytes, buffer => {
            const report = engine.symbols(buffer, { category: 1 });
            assert.deepEqual(report.warnings, []);
            const slots = report.entries.filter(entry => entry.target_length);
            assert.deepEqual(slots.map(entry => entry.target_offset), [0x1000, 0x1010, 0x1018, 0x1020, 0x1028, 0x1030, 0x1038, 0x1040]);
            assert.match(slots[0].detail, /dyld bind · Addend -2/);
            assert.equal(slots[0].module, '/usr/lib/libTest.dylib');
            assert.equal(slots[3].module, 'Flat lookup'); assert.match(slots[3].detail, /Weak import/);
            assert.equal(slots[3].record_offset, slots[4].record_offset); assert.equal(slots[3].record_length, 3);
            assert.equal(fixture.bytes[slots[3].record_offset], 0xc0);
            assert.equal(slots[5].module, 'Weak lookup'); assert.match(slots[5].detail, /weak bind/);
            assert.equal(slots[7].module, 'Main executable'); assert.match(slots[7].detail, /lazy bind · Addend 0/);
            assert.ok(slots.every(entry => entry.target_length === 8));
            const query = engine.symbols(buffer, { category: 1, query: 'Flat lookup' });
            assert.equal(query.entries.length, 2);
        });
    }
});

test('Mach-O chained fixups recover imports after nlist removal across 64-bit pointer and import formats', () => {
    for (const pointerFormat of [2, 6, 1, 9, 12]) for (const importFormat of [1, 2, 3]) {
        const arm = [1, 9, 12].includes(pointerFormat);
        const fixture = machImportFixture({ arm, chained: true, pointerFormat, importFormat, indirect: false, multi: true });
        fixture.bytes.writeUInt32LE(0, fixture.sym + 12);
        withFile(fixture.bytes, buffer => {
            const report = engine.symbols(buffer, { category: 1 });
            assert.deepEqual(report.warnings, []);
            const slots = report.entries.filter(entry => entry.target_length);
            assert.deepEqual(slots.map(entry => entry.target_offset), [0x1000, 0x1010, 0x1020]);
            assert.equal(slots[0].name, '_external'); assert.equal(slots[1].name, '_weak');
            assert.equal(slots[1].module, 'Flat lookup'); assert.match(slots[1].detail, /Weak import/);
            assert.match(slots[1].detail, new RegExp(`Import addend ${importFormat === 1 ? 0 : importFormat === 2 ? -7 : 7}`));
            if (arm) assert.match(slots[1].detail, /Authenticated pointer encoding/);
            else assert.match(slots[1].detail, /Pointer addend 3/);
            assert.ok(slots.every(entry => entry.record_offset === entry.target_offset && entry.record_length === 8));
            const declarations = report.entries.filter(entry => entry.detail.startsWith('Chained import declaration'));
            assert.equal(declarations.length, 2); assert.equal(declarations[0].record_offset, fixture.importTable);
            assert.equal(declarations[1].record_length, [0, 4, 8, 16][importFormat]);
            const symbols = nativeSymbolIndex(engine, buffer, nativeLayout(engine, buffer));
            assert.equal(symbols.slots.size, 3); assert.equal(symbols.functionNames.size, 0);
        });
    }
});

test('Mach-O imported stubs and pointer slots annotate direct and indirect references and the executable call graph', () => {
    for (const arm of [false, true]) for (const chained of [false, true]) {
        const fixture = machImportFixture({ arm, chained });
        withFile(fixture.bytes, buffer => {
            const report = engine.symbols(buffer, { category: 1 });
            const stub = report.entries.find(entry => entry.detail.startsWith('Code · Import stub'));
            assert.equal(stub.target_offset, 0x440); assert.equal(stub.target_length, arm ? 12 : 6);
            assert.equal(stub.record_offset, 0x2200);
            const layout = nativeLayout(engine, buffer), symbols = nativeSymbolIndex(engine, buffer, layout);
            const name = '/usr/lib/libTest.dylib!_external';
            assert.deepEqual(symbols.names.get('0x0000000100001000'), [name]);
            assert.deepEqual(symbols.functionNames.get(stub.value), [name]);
            assert.equal(symbols.slots.has(stub.value), false);
            const page = nativeDisassemble(engine, decoder, buffer, { address: fixture.base + 0x400n, layout, symbols, mode: 'reachable' });
            const refs = page.instructions.flatMap(instruction => instruction.references);
            assert.ok(refs.some(ref => ref.kind === 'call' && ref.address === stub.value && ref.symbols?.includes(name)));
            assert.ok(refs.some(ref => ref.address === '0x0000000100001000' && ref.symbols?.includes(name) && !ref.target_executable));
            const index = new NativeCodeIndex(layout, symbols);
            while (!index.state().done) index.step(engine, decoder, buffer);
            assert.ok(index.query({ query: name }).entries.length >= 2);
            const { graph } = index.graphQuery({ query: stub.value, direction: 'incoming' });
            assert.ok(graph.edges.some(edge => edge.kind === 'call' && edge.to === graph.root));
            assert.ok(graph.nodes.some(node => node.names?.includes(name)));
        });
    }
});

test('Mach-O binding streams and chained pages reject malformed operations, indices and overlapping backing', () => {
    const classic = machImportFixture({ indirect: false });
    for (const edit of [
        bytes => bytes.writeUInt32LE(0x400, classic.binding + 16),
        bytes => { bytes[0x2000] = 0xd0; },
        bytes => { bytes[0x2000] = 0x1f; },
        bytes => bytes.writeUInt32LE(1, classic.binding + 20),
    ]) {
        const bytes = Buffer.from(classic.bytes); edit(bytes);
        withFile(bytes, buffer => {
            const report = engine.symbols(buffer, { category: 1 });
            assert.ok(report.warnings.length);
            assert.equal(report.entries.filter(entry => entry.detail.includes('dyld bind ·')).length, 0);
            assert.equal(report.entries.filter(entry => entry.detail.includes('lazy bind')).length, 2);
        });
    }
    const chain = machImportFixture({ chained: true, indirect: false, multi: true });
    for (const edit of [
        bytes => bytes.writeBigUInt64LE((1n << 63n) | (1n << 51n), 0x1000), // overlapping pointer words
        bytes => bytes.writeBigUInt64LE((1n << 63n) | (1024n << 51n), 0x1000), // next crosses page
        bytes => bytes.writeBigUInt64LE((1n << 63n) | 999n, 0x1010), // invalid import ordinal after a valid bind
        bytes => bytes.writeUInt16LE(0x8000, chain.info + 22), // overflow list points into page starts
        bytes => bytes.writeUInt16LE(0x8004, chain.info + 26), // overlapping second chain
        bytes => bytes.writeBigUInt64LE(0x1008n, chain.info + 8), // wrong segment offset
        bytes => bytes.writeUInt16LE(99, chain.info + 6), // unsupported pointer format
    ]) {
        const bytes = Buffer.from(chain.bytes); edit(bytes);
        withFile(bytes, buffer => {
            const report = engine.symbols(buffer, { category: 1 });
            assert.ok(report.warnings.length);
            assert.equal(report.entries.filter(entry => entry.target_length).length, 0);
            assert.equal(report.entries.filter(entry => entry.detail.startsWith('Chained import declaration')).length, 2);
        });
    }
    const bytes = Buffer.from(chain.bytes); bytes.writeUInt32LE(0xffffffff, chain.importTable);
    withFile(bytes, buffer => {
        const report = engine.symbols(buffer, { category: 1 });
        assert.match(report.warnings.join(' '), /Invalid Mach-O chained-fixup import record/);
        assert.equal(report.entries.filter(entry => entry.target_length).length, 0);
    });
});

test('Mach-O indirect symbol-table records with invalid indices or aliasing cannot create named code stubs', () => {
    const fixture = machImportFixture();
    for (const edit of [
        bytes => bytes.writeUInt32LE(99, 0x2200),
        bytes => bytes.writeUInt32LE(0x400, fixture.dysym + 56),
        bytes => bytes.writeUInt32LE(0, 32 + 72 + 80 + 72), // zero stub stride
    ]) {
        const bytes = Buffer.from(fixture.bytes); edit(bytes);
        withFile(bytes, buffer => {
            const report = engine.symbols(buffer, { category: 1 });
            assert.ok(report.warnings.length);
            assert.ok(!report.entries.some(entry => entry.detail.startsWith('Code · Import stub')));
        });
    }
});

test('Mach-O binding pagination preserves repeated symbol locations and filters across pages', () => {
    const fixture = machImportFixture({ indirect: false });
    const stream = Buffer.concat([Buffer.of(0x11, 0x40), Buffer.from('_repeat\0'), Buffer.of(0x51, 0x71, 0, 0xc0, 80, 0, 0)]);
    fixture.bytes.set(stream, 0x2000);
    fixture.bytes.writeUInt32LE(stream.length, fixture.binding + 20);
    withFile(fixture.bytes, buffer => {
        const first = engine.symbols(buffer, { category: 1, query: '_repeat' });
        assert.equal(first.entries.length, 64);
        assert.ok(first.next < 0xffffffff);
        const second = engine.symbols(buffer, { category: 1, query: '_repeat', from: first.next });
        assert.equal(second.entries.length, 16); assert.equal(second.next, 0xffffffff);
        assert.deepEqual([...first.entries, ...second.entries].map(entry => entry.target_offset), Array.from({ length: 80 }, (_, i) => 0x1000 + i * 8));
    });
});
