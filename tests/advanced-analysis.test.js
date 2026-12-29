import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeSymbolIndex, nativeDisassemble } from '../web/native-engine.js';
import { NativeCodeIndex } from '../web/native-index.js';
import { DebugCatalog } from '../web/debug-info.js';
import { exportJournalPatch, importJournalPatch, previewJournalPatch } from '../web/patch-journal.js';
import { machFixture, machUniversalFixture, dwarfFixture, arm64Words } from './fixtures.js';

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
