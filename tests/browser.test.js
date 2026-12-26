import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { crc32 } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { chromium } from 'playwright';
import { elfFixture, elfSymbolFixture, peSymbolFixture, wasmSymbolFixture, wasmManyExportsFixture } from './fixtures.js';

const root = fileURLToPath(new URL('../dist/', import.meta.url));
const types = { html: 'text/html', js: 'text/javascript', css: 'text/css', wasm: 'application/wasm', svg: 'image/svg+xml' };
const csp = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; worker-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
let server;
let url = process.env.BINARYLAB_TEST_URL;
if (!url) {
    server = createServer(async (req, res) => {
        const name = new URL(req.url, 'http://localhost').pathname.slice(1) || 'index.html';
        if (!/^[\w.-]+$/.test(name)) { res.writeHead(404).end(); return; }
        try {
            const data = await readFile(join(root, name));
            res.writeHead(200, { 'Content-Type': types[name.split('.').at(-1)], 'Content-Security-Policy': csp }).end(data);
        } catch { res.writeHead(404).end(); }
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    url = 'http://127.0.0.1:' + server.address().port;
}

test('browser end-to-end editing, inspection, comparison, analysis, symbols, BPS patches, download and privacy', { timeout: 60000 }, async t => {
    const browser = await chromium.launch({ headless: true });
    t.after(async () => { await browser.close(); if (server) await new Promise(resolve => server.close(resolve)); });
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
    page.setDefaultTimeout(8000);
    const errors = [];
    const network = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
    page.on('request', request => network.push({ method: request.method(), url: request.url() }));
    await page.goto(url, { waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: 'Explore every byte.' }).waitFor();
    const fixture = elfFixture();
    await page.locator('#file').setInputFiles({ name: 'sample.elf', mimeType: 'application/octet-stream', buffer: Buffer.from(fixture) });
    await page.locator('#file-name').getByText('sample.elf', { exact: true }).waitFor();
    await page.locator('#structure-report').getByText('ELF64 · little endian').waitFor();
    await page.locator('#structure-report').getByText('.text', { exact: true }).click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('0x00000190'));
    const cell = page.locator('.byte[data-side="primary"][data-offset="400"]');
    await cell.waitFor();
    assert.equal(await cell.textContent(), 'DE');
    await page.getByRole('button', { name: 'Values', exact: true }).click();
    await page.locator('#values').getByText('222', { exact: true }).waitFor();
    await page.locator('#search').fill('DE AD BE EF');
    await page.getByRole('button', { name: 'Find next' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Found at 0x00000190'));
    await page.locator('#patch').fill('CA FE');
    await page.getByRole('button', { name: 'Apply', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Edit applied'));
    assert.equal(await cell.textContent(), 'CA');
    await page.getByRole('button', { name: 'Undo' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Edit undone'));
    assert.equal(await cell.textContent(), 'DE');
    await page.getByRole('button', { name: 'Redo' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Edit redone'));
    assert.equal(await cell.textContent(), 'CA');

    await page.locator('#comparison-file').setInputFiles({ name: 'original.elf', mimeType: 'application/octet-stream', buffer: Buffer.from(fixture) });
    await page.locator('#comparison-name').getByText('original.elf', { exact: true }).waitFor();
    await page.locator('.diff-total').getByText('2', { exact: true }).waitFor();
    await page.locator('#next-diff').click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Difference 0x00000190'));
    assert.ok((await cell.getAttribute('class')).includes('changed'));

    const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Export', exact: true }).click()]);
    const actual = await readFile(await download.path());
    const expected = Buffer.from(fixture);
    expected.set([0xca, 0xfe], 400);
    assert.deepEqual(actual, expected);
    assert.equal(download.suggestedFilename(), 'sample.elf');

    await page.getByRole('button', { name: 'Remove comparison' }).click();
    await page.locator('#comparison-label').waitFor({ state: 'hidden' });
    await page.locator('#edit-mode').selectOption('insert');
    await page.locator('#patch').fill('AB');
    await page.getByRole('button', { name: 'Apply', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('file-details').textContent.includes('513 B'));
    await page.getByRole('button', { name: 'Undo' }).click();
    await page.waitForFunction(() => document.getElementById('file-details').textContent.includes('512 B'));
    await page.getByRole('button', { name: 'Toggle color theme' }).click();
    assert.equal(await page.locator('html').getAttribute('data-theme'), 'light');

    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    await page.getByRole('button', { name: 'Structure', exact: true }).click();
    await page.locator('#structure-report').getByText('ELF64 · little endian').waitFor();

    if (process.env.BINARYLAB_SCREENSHOT) {
        await page.setViewportSize({ width: 1440, height: 900 });
        await page.screenshot({ path: process.env.BINARYLAB_SCREENSHOT, fullPage: true });
    }
    await page.setViewportSize({ width: 1440, height: 900 });
    page.once('dialog', dialog => dialog.accept());
    const large = Buffer.alloc(65552);
    large.set(Buffer.from('BinaryLab'), 65540);
    await page.locator('#file').setInputFiles({ name: 'large.bin', mimeType: 'application/octet-stream', buffer: large });
    await page.locator('#file-name').getByText('large.bin', { exact: true }).waitFor();
    await page.locator('#jump').fill('0x10004');
    await page.locator('#jump-form').getByRole('button', { name: 'Go' }).click();
    await page.locator('.byte[data-side="primary"][data-offset="65540"]').getByText('42').waitFor();
    await page.locator('#search-mode').selectOption('text');
    await page.locator('#search').fill('BinaryLab');
    await page.getByRole('button', { name: 'Find next' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Found at 0x00010004'));
    await page.locator('#edit-mode').selectOption('delete');
    await page.getByRole('button', { name: 'Apply', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('file-details').textContent.includes('65,543 B'));
    await page.getByRole('button', { name: 'Undo' }).click();
    await page.waitForFunction(() => document.getElementById('file-details').textContent.includes('65,552 B'));
    await page.locator('#file').setInputFiles({ name: 'empty.bin', mimeType: 'application/octet-stream', buffer: Buffer.alloc(0) });
    await page.locator('#file-name').getByText('empty.bin', { exact: true }).waitFor();
    await page.locator('#edit-mode').selectOption('insert');
    await page.locator('#patch').fill('AA');
    await page.getByRole('button', { name: 'Apply', exact: true }).click();
    await page.locator('.byte[data-side="primary"][data-offset="0"]').getByText('AA').waitFor();
    page.once('dialog', dialog => dialog.accept());
    const sample = Buffer.alloc(8192, 255);
    sample.set(Buffer.from('HELLO'), 16);
    sample.set(Buffer.from('FINDER'), 128);
    sample.set(Buffer.from('Wide text', 'utf16le'), 201);
    sample.set(Buffer.from('Big endian', 'utf16le').swap16(), 333);
    sample.set(Buffer.from(Array.from({ length: 70 }, (_, i) => 'record-' + String(i).padStart(3, '0')).join('\0')), 4100);
    const digest = createHash('sha256').update(sample).digest('hex');
    await page.locator('#file').setInputFiles({ name: 'analysis.bin', mimeType: 'application/octet-stream', buffer: sample });
    await page.locator('#file-name').getByText('analysis.bin', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Analysis', exact: true }).click();
    await page.locator('#analysis-sha256').getByText(digest, { exact: true }).waitFor();
    assert.equal(await page.locator('.byte-heatmap span').count(), 256);
    assert.equal(await page.locator('.entropy-grid button').count(), 2);
    await page.locator('.entropy-grid button').nth(1).click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('0x00001000'));
    await page.getByRole('button', { name: 'Strings', exact: true }).click();
    await page.locator('.string-result').getByText('FINDER', { exact: true }).click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('0x00000080'));
    await page.locator('#strings-next').click();
    await page.locator('.string-result').getByText('record-069', { exact: true }).waitFor();
    await page.locator('#strings-previous').click();
    await page.locator('.string-result').getByText('FINDER', { exact: true }).waitFor();
    await page.locator('#strings-query').fill('record-069');
    await page.locator('#strings-scan').click();
    await page.locator('.string-result').getByText('record-069', { exact: true }).click();
    assert.equal(await page.locator('.string-result').count(), 1);
    await page.locator('#strings-query').fill('');
    await page.locator('#strings-encoding').selectOption('1');
    await page.locator('#strings-scan').click();
    await page.locator('.string-result').getByText('Wide text', { exact: true }).waitFor();
    await page.locator('#strings-encoding').selectOption('2');
    await page.locator('#strings-scan').click();
    await page.locator('.string-result').getByText('Big endian', { exact: true }).waitFor();

    const second = Buffer.from('second-file');
    await page.locator('#comparison-file').setInputFiles({ name: 'second.bin', mimeType: 'application/octet-stream', buffer: second });
    await page.locator('#comparison-name').getByText('second.bin', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Analysis', exact: true }).click();
    await page.locator('#analysis-side').selectOption('comparison');
    await page.getByRole('button', { name: 'Statistics', exact: true }).click();
    await page.locator('#analysis-sha256').getByText(createHash('sha256').update(second).digest('hex'), { exact: true }).waitFor();
    await page.locator('#analysis-side').selectOption('primary');
    await page.locator('#analysis-sha256').getByText(digest, { exact: true }).waitFor();
    await page.locator('#jump').fill('16');
    await page.locator('#jump-form').getByRole('button', { name: 'Go' }).click();
    await page.locator('#edit-mode').selectOption('overwrite');
    await page.locator('#patch').fill('58');
    await page.getByRole('button', { name: 'Apply', exact: true }).click();
    const changed = Buffer.from(sample);
    changed[16] = 88;
    await page.locator('#analysis-sha256').getByText(createHash('sha256').update(changed).digest('hex'), { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Undo' }).click();
    await page.locator('#analysis-sha256').getByText(digest, { exact: true }).waitFor();
    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    await page.locator('#analysis-sha256').getByText(digest, { exact: true }).waitFor();
    if (process.env.BINARYLAB_ANALYSIS_SCREENSHOT) {
        await page.setViewportSize({ width: 1440, height: 900 });
        await page.screenshot({ path: process.env.BINARYLAB_ANALYSIS_SCREENSHOT, fullPage: true });
    }
    await page.setViewportSize({ width: 1440, height: 900 });
    const target = Buffer.concat([sample.subarray(0, 123), Buffer.from([1, 2, 3]), sample.subarray(123)]);
    await page.locator('#comparison-file').setInputFiles({ name: 'target.bin', mimeType: 'application/octet-stream', buffer: target });
    await page.locator('#comparison-name').getByText('target.bin', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Compare', exact: true }).last().click();
    async function downloadFile(selector) {
        const [file] = await Promise.all([page.waitForEvent('download'), page.locator(selector).click()]);
        return { name: file.suggestedFilename(), bytes: await readFile(await file.path()) };
    }
    const forwardPatch = await downloadFile('#create-bps');
    assert.equal(forwardPatch.name, 'target.bin.bps');
    assert.equal(forwardPatch.bytes.subarray(0, 4).toString(), 'BPS1');
    assert.equal(forwardPatch.bytes.readUInt32LE(forwardPatch.bytes.length - 12), crc32(sample));
    assert.equal(forwardPatch.bytes.readUInt32LE(forwardPatch.bytes.length - 8), crc32(target));
    await page.locator('#bps-direction').selectOption('reverse');
    const reversePatch = await downloadFile('#create-bps');
    assert.equal(reversePatch.name, 'analysis.bin.bps');
    assert.equal(reversePatch.bytes.readUInt32LE(reversePatch.bytes.length - 12), crc32(target));
    assert.equal(reversePatch.bytes.readUInt32LE(reversePatch.bytes.length - 8), crc32(sample));

    const corrupted = Buffer.from(forwardPatch.bytes);
    corrupted[corrupted.length - 1] ^= 0x80;
    await page.locator('#bps-file').setInputFiles({ name: 'corrupted.bps', mimeType: 'application/octet-stream', buffer: corrupted });
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('patch CRC32 verification failed'));
    assert.equal(await page.locator('#comparison-name').textContent(), 'target.bin');
    await page.locator('#bps-file').setInputFiles({ name: 'forward.bps', mimeType: 'application/octet-stream', buffer: forwardPatch.bytes });
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('BPS patch verified'));
    assert.equal(await page.locator('#comparison-name').textContent(), 'analysis.patched.bin');
    assert.deepEqual((await downloadFile('#export-b')).bytes, target);
    assert.deepEqual((await downloadFile('#export')).bytes, sample);

    await page.locator('#bps-file').setInputFiles({ name: 'reverse.bps', mimeType: 'application/octet-stream', buffer: reversePatch.bytes });
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('source file size or CRC32'));
    assert.equal(await page.locator('#comparison-name').textContent(), 'analysis.patched.bin');

    await page.locator('#file').setInputFiles({ name: 'target.bin', mimeType: 'application/octet-stream', buffer: target });
    await page.locator('#file-name').getByText('target.bin', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Compare', exact: true }).last().click();
    await page.locator('#bps-file').setInputFiles({ name: 'reverse.bps', mimeType: 'application/octet-stream', buffer: reversePatch.bytes });
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('BPS patch verified'));
    assert.equal(await page.locator('#comparison-name').textContent(), 'target.patched.bin');
    assert.deepEqual((await downloadFile('#export-b')).bytes, sample);
    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    await page.locator('#apply-bps').waitFor();
    if (process.env.BINARYLAB_PATCH_SCREENSHOT) {
        await page.setViewportSize({ width: 1440, height: 900 });
        await page.locator('#create-bps').scrollIntoViewIfNeeded();
        await page.screenshot({ path: process.env.BINARYLAB_PATCH_SCREENSHOT, fullPage: true });
    }
    await page.locator('#file').setInputFiles({ name: 'forward.bps', mimeType: 'application/octet-stream', buffer: forwardPatch.bytes });
    await page.locator('#file-name').getByText('forward.bps', { exact: true }).waitFor();
    await page.locator('#structure-report').getByText('BPS1 · Binary patch', { exact: true }).waitFor();
    await page.locator('#structure-report').getByText('Source CRC32', { exact: true }).waitFor();
    await page.setViewportSize({ width: 1440, height: 900 });
    const elfSymbols = elfSymbolFixture();
    await page.locator('#file').setInputFiles({ name: 'symbols.elf', mimeType: 'application/octet-stream', buffer: elfSymbols });
    await page.locator('#file-name').getByText('symbols.elf', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Structure', exact: true }).click();
    await page.locator('#structure-side').selectOption('primary');
    await page.getByRole('button', { name: 'Symbols', exact: true }).click();
    const defined = page.locator('.symbol-entry').filter({ has: page.getByText('defined', { exact: true }) });
    await defined.getByText('defined', { exact: true }).click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('0x000004E0'));
    await defined.locator('.symbol-target').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('0x00000408'));
    assert.equal(await page.locator('.byte[data-side="primary"][data-offset="1032"]').textContent(), '90');

    async function filterSymbols(category, query) {
        await page.locator('#symbols-category').selectOption(category);
        await page.locator('#symbols-query').fill(query);
        await page.locator('#symbols-scan').click();
        await page.waitForFunction(() => /entr(?:y|ies) ·/.test(document.getElementById('symbols-status').textContent));
    }
    await filterSymbols('1', 'external');
    assert.equal(await page.locator('.symbol-entry').count(), 1);
    await page.locator('.symbol-name').getByText('external', { exact: true }).waitFor();
    await filterSymbols('0', 'defined');
    await page.locator('.symbol-name').getByText('defined', { exact: true }).waitFor();
    await page.locator('#jump').fill('1110');
    await page.locator('#jump-form').getByRole('button', { name: 'Go' }).click();
    await page.locator('#edit-mode').selectOption('overwrite');
    await page.locator('#patch').fill('58');
    await page.getByRole('button', { name: 'Apply', exact: true }).click();
    await page.locator('#symbols-results').getByText('No matching symbol entries.').waitFor();
    await page.getByRole('button', { name: 'Undo' }).click();
    await page.locator('.symbol-name').getByText('defined', { exact: true }).waitFor();

    const peSymbols = peSymbolFixture();
    await page.locator('#comparison-file').setInputFiles({ name: 'symbols.dll', mimeType: 'application/octet-stream', buffer: peSymbols });
    await page.locator('#comparison-name').getByText('symbols.dll', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Structure', exact: true }).click();
    await page.locator('#structure-side').selectOption('comparison');
    await filterSymbols('0', '');
    await page.locator('.symbol-name').getByText('Imported', { exact: true }).waitFor();
    const forwarded = page.locator('.symbol-entry').filter({ has: page.getByText('Forward', { exact: true }) });
    await forwarded.locator('.symbol-target').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('B · 0x000003B0'));
    await filterSymbols('1', 'LIB.dll');
    assert.equal(await page.locator('.symbol-entry').count(), 2);
    await page.locator('.symbol-name').getByText('Ordinal 42', { exact: true }).waitFor();

    const wasmSymbols = wasmSymbolFixture();
    await page.locator('#file').setInputFiles({ name: 'linkage.wasm', mimeType: 'application/octet-stream', buffer: wasmSymbols });
    await page.locator('#file-name').getByText('linkage.wasm', { exact: true }).waitFor();
    await page.locator('#structure-side').selectOption('primary');
    await filterSymbols('2', 'run');
    const run = page.locator('.symbol-entry').filter({ has: page.getByText('run', { exact: true }) });
    await run.locator('.symbol-target').click();
    await page.waitForFunction(offset => document.getElementById('selection-label').textContent.includes('0x' + offset.toString(16).toUpperCase().padStart(8, '0')), wasmSymbols.length - 2);
    await filterSymbols('1', 'módulo');
    await page.locator('.symbol-name').getByText('ação', { exact: true }).waitFor();

    const many = wasmManyExportsFixture(140);
    await page.locator('#file').setInputFiles({ name: 'many.wasm', mimeType: 'application/octet-stream', buffer: many });
    await page.locator('#file-name').getByText('many.wasm', { exact: true }).waitFor();
    await filterSymbols('2', '');
    await page.locator('.symbol-name').getByText('symbol-000', { exact: true }).waitFor();
    await page.locator('#symbols-next').click();
    await page.locator('.symbol-name').getByText('symbol-064', { exact: true }).waitFor();
    await page.locator('#symbols-next').click();
    await page.locator('.symbol-name').getByText('symbol-139', { exact: true }).waitFor();
    assert.equal(await page.locator('#symbols-next').isDisabled(), true);
    await page.locator('#symbols-previous').click();
    await page.locator('.symbol-name').getByText('symbol-064', { exact: true }).waitFor();
    await filterSymbols('2', 'symbol-139');
    assert.equal(await page.locator('.symbol-entry').count(), 1);
    if (process.env.BINARYLAB_SYMBOLS_SCREENSHOT) {
        await page.screenshot({ path: process.env.BINARYLAB_SYMBOLS_SCREENSHOT, fullPage: true });
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    await page.locator('.symbol-name').getByText('symbol-139', { exact: true }).waitFor();
    assert.deepEqual(errors, []);
    assert.ok(network.every(request => request.method === 'GET' && request.url.startsWith(url)), JSON.stringify(network));
});
