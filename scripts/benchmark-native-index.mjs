import { readFile } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { BinaryEngine } from '../web/engine.js';
import { NativeDecoder, nativeLayout, nativeSymbolIndex } from '../web/native-engine.js';
import { NativeCodeIndex } from '../web/native-index.js';

const size = 4 * 1024 * 1024;
const bytes = Buffer.alloc(size, 0x90);
// Repeated code blocks contain a direct call, a RIP-relative read, and a
// return. Targets are distributed over the image, with one shared callee.
for (let offset = 0; offset < bytes.length; offset += 16) {
    bytes[offset] = 0xe8;
    bytes.writeInt32LE(0x1000 - (offset + 5), offset + 1);
    bytes.set([0x48, 0x8b, 0x05], offset + 5);
    bytes.writeInt32LE(0x2000 + (offset % 4096) - (offset + 12), offset + 8);
    bytes[offset + 12] = 0xc3;
}
const instantiate = async name => (await WebAssembly.instantiate(await readFile(new URL('../dist/' + name, import.meta.url)), {})).instance;
const engine = new BinaryEngine(await instantiate('binarylab.wasm'));
const decoder = new NativeDecoder(await instantiate('native-code.wasm'));
const buffer = engine.upload(bytes);
try {
    const layout = nativeLayout(engine, buffer);
    const index = new NativeCodeIndex(layout, nativeSymbolIndex(engine, buffer, layout));
    const start = performance.now();
    while (!index.state().done) index.step(engine, decoder, buffer);
    const buildMs = performance.now() - start;
    const run = (label, query) => {
        let count = 0, firstWarmupMs = 0;
        for (let i = 0; i < 3; i++) {
            const started = performance.now();
            index.query(query(i));
            if (i === 0) firstWarmupMs = +(performance.now() - started).toFixed(3);
        }
        const samples = [];
        for (let i = 0; i < 9; i++) {
            const started = performance.now();
            const page = index.query(query(i));
            samples.push(performance.now() - started);
            count += page.total;
        }
        samples.sort((a, b) => a - b);
        return { label, firstWarmupMs, medianMs: +samples[4].toFixed(3), minMs: +samples[0].toFixed(3), maxMs: +samples[8].toFixed(3), count };
    };
    const results = [run('all pages', i => ({ from: i * 64 })), run('shared call target pages', i => ({ query: '0x1000', kind: 'call', from: i * 64 })),
        run('distinct memory targets', i => ({ query: '0x' + (0x2000 + i * 16).toString(16), kind: 'memory' }))];
    console.log(JSON.stringify({ node: process.version, bytes: size, buildMs: +buildMs.toFixed(2), references: index.state().references, results }, null, 2));
} finally { engine.free(buffer); }
