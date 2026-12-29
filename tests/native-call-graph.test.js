import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeSymbolIndex, hexAddress } from '../web/native-engine.js';
import { NativeCodeIndex } from '../web/native-index.js';
import { callGraphDot } from '../web/native-call-graph.js';
import { elfUnwindFixture } from './fixtures.js';

const decoder = new NativeDecoder((await WebAssembly.instantiate(await readFile(new URL('../dist/native-code.wasm', import.meta.url)), {})).instance);
const engine = new BinaryEngine((await WebAssembly.instantiate(await readFile(new URL('../dist/binarylab.wasm', import.meta.url)), {})).instance);

function explore(bytes, fn, editSymbols) {
    const buffer = engine.upload(bytes);
    try {
        const layout = nativeLayout(engine, buffer), symbols = nativeSymbolIndex(engine, buffer, layout);
        editSymbols?.(symbols);
        const index = new NativeCodeIndex(layout, symbols);
        const finish = () => { while (!index.state().done) index.step(engine, decoder, buffer); };
        return fn(index, finish);
    } finally { engine.free(buffer); }
}
const graph = (index, address, direction = 'both', depth = 1) => index.graphQuery({ query: hexAddress(address), direction, depth }).graph;
const call = (bytes, at, targetOffset) => { bytes[at] = 0xe8; bytes.writeInt32LE(targetOffset - at - 5, at + 1); };

test('Executable call graph groups calls under verified FDE owners and refreshes after index progress', () => {
    const fixture = elfUnwindFixture({ sectionless: true });
    const [a, b] = fixture.records.map(record => record.begin);
    explore(fixture.bytes, (index, finish) => {
        assert.equal(graph(index, a).edges.length, 0);
        const old = index.callGraph;
        finish();
        const report = graph(index, a, 'outgoing');
        assert.notEqual(index.callGraph, old);
        assert.equal(report.nodes.length, 2);
        assert.deepEqual(report.edges, [{ from: 'function:' + hexAddress(a), to: 'function:' + hexAddress(b), kind: 'call', count: 1,
            sites: [{ address: hexAddress(a), offset: 0x210, length: 5 }] }]);
        assert.equal(report.coverage.complete, true);
        assert.match(report.nodes[0].extent.source, /eh_frame_hdr/);
        assert.equal(graph(index, b, 'incoming').edges[0].from, report.root);
        assert.match(callGraphDot(report), /digraph BinaryLabCalls/);
        assert.equal(graph(index, a, 'incoming').edges.length, 0);
    });
});

test('Graph preserves recursion, groups call sites, distinguishes indirect slots and unattributed callers', () => {
    const fixture = elfUnwindFixture(), { bytes, records, base } = fixture;
    const [a, b] = records.map(record => record.begin);
    bytes.writeInt32LE(32, records[0].pointerOffset + 4);
    bytes.writeInt32LE(6, records[1].pointerOffset + 4);
    call(bytes, 0x215, 0x230);
    call(bytes, 0x21a, 0x210);
    bytes.set([0xff, 0xd0, 0xff, 0x15, 0, 0, 0, 0, 0xc3], 0x21f);
    const slot = base + 0x2040n;
    bytes.writeInt32LE(Number(slot - (base + 0x1000n + BigInt(0x227 - 0x200))), 0x223);
    call(bytes, 0x230, 0x210);
    bytes[0x235] = 0xc3;
    call(bytes, 0x250, 0x210);
    explore(bytes, (index, finish) => {
        finish();
        const report = graph(index, a, 'both', 2);
        const root = report.root;
        assert.equal(report.edges.find(edge => edge.from === root && edge.to === 'function:' + hexAddress(b)).count, 2);
        assert.ok(report.edges.some(edge => edge.from === root && edge.to === root));
        assert.ok(report.nodes.some(node => node.kind === 'slot' && node.address === hexAddress(slot) && node.offset === 0x440));
        assert.ok(report.nodes.some(node => node.kind === 'unresolved' && node.address === null));
        assert.ok(report.nodes.some(node => node.kind === 'site' && node.address === hexAddress(base + 0x1050n)));
        assert.equal(index.query({ kind: 'unresolved_call' }).entries[0].target, null);
        assert.equal(index.query({ kind: 'unresolved_call', query: '0x0' }).total, 0);
        assert.equal(graph(index, a, 'outgoing').edges.some(edge => edge.from.startsWith('site:')), false);
        assert.equal(graph(index, a, 'incoming').edges.some(edge => edge.kind === 'indirect_call'), false);
    });
});

test('Partially overlapping declared bodies leave the call site unattributed', () => {
    const fixture = elfUnwindFixture();
    const [a, b] = fixture.records.map(record => record.begin);
    const second = fixture.records[1];
    const pointerVA = fixture.base + 0x2080n + BigInt(second.pointerOffset - fixture.frameOffset);
    fixture.bytes.writeInt32LE(Number(a - 8n - pointerVA), second.pointerOffset);
    fixture.bytes.writeInt32LE(10, second.pointerOffset + 4);
    explore(fixture.bytes, (index, finish) => {
        finish();
        assert.equal(graph(index, a, 'outgoing').edges.length, 0);
        const incoming = graph(index, b, 'incoming');
        assert.equal(incoming.edges.length, 1);
        assert.equal(incoming.nodes.find(node => node.id === incoming.edges[0].from).kind, 'site');
    });
});

test('Ambiguous symbol roots require selection and graph neighborhoods are bounded', () => {
    const bytes = Buffer.alloc(2048, 0x90);
    for (let i = 0; i < 100; i++) call(bytes, i * 5, 1024 + i * 4);
    explore(bytes, (index, finish) => {
        finish();
        const roots = index.graphQuery({ query: 'duplicate' });
        assert.equal(roots.graph, null);
        assert.equal(roots.rootCount, 2);
        const report = graph(index, 0n, 'outgoing');
        assert.equal(report.nodes.length, 64);
        assert.equal(report.truncated, true);
        assert.ok(report.edges.every(edge => edge.from === report.root));
        assert.equal(report.counts.outgoing, 100);
        assert.throws(() => index.graphQuery({ depth: 4 }), /Invalid call graph query/);
    }, symbols => {
        symbols.extents.set(hexAddress(0n), { source: 'test declaration', length: 500 });
        symbols.names.set(hexAddress(0n), ['duplicate']);
        symbols.names.set(hexAddress(1024n), ['duplicate']);
    });
});
