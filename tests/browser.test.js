import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { crc32 } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { chromium } from 'playwright';
import { elfFixture, elfSymbolFixture, peSymbolFixture, wasmSymbolFixture, wasmManyExportsFixture, wasmCodeFixture, elfAddressFixture, peAddressFixture, elfRelocationFixture, peRelocationFixture, elfDynamicFixture, peResourceFixture } from './fixtures.js';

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

test('browser end-to-end editing, search, replacement, inspection, aligned comparison, analysis, symbols, WASM code, addresses, relocations, dynamic tables, resources, BPS patches and privacy', { timeout: 60000 }, async t => {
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
    await page.setViewportSize({ width: 1440, height: 900 });
    const alignSource = Buffer.from(Array.from({ length: 128 }, (_, i) => i));
    const alignTarget = Buffer.concat([
        alignSource.subarray(0, 12), Buffer.from([200, 201, 202]),
        alignSource.subarray(12, 50), Buffer.from([203, 204]),
        alignSource.subarray(53, 90), alignSource.subarray(95)
    ]);
    await page.locator('#file').setInputFiles({ name: 'aligned-source.bin', mimeType: 'application/octet-stream', buffer: alignSource });
    await page.locator('#file-name').getByText('aligned-source.bin', { exact: true }).waitFor();
    await page.locator('#comparison-file').setInputFiles({ name: 'aligned-target.bin', mimeType: 'application/octet-stream', buffer: alignTarget });
    await page.locator('#comparison-name').getByText('aligned-target.bin', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Aligned changes', exact: true }).click();
    async function waitChanges(count) {
        await page.locator('.alignment-total').getByText(String(count), { exact: true }).waitFor();
    }
    await waitChanges(3);
    await page.locator('#alignment-b-preview').getByText('C8 C9 CA', { exact: true }).waitFor();
    assert.equal(await page.locator('#alignment-jump-a').isDisabled(), true);
    assert.ok((await page.locator('.byte[data-side="comparison"][data-offset="12"]').getAttribute('class')).includes('changed'));
    assert.ok(!(await page.locator('.byte[data-side="primary"][data-offset="12"]').getAttribute('class')).includes('changed'));
    await page.locator('#alignment-jump-b').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('B · 0x0000000C'));

    await page.locator('[data-change-index="1"]').click();
    await page.locator('#alignment-a-preview').getByText('32 33 34', { exact: true }).waitFor();
    await page.locator('#alignment-b-preview').getByText('CB CC', { exact: true }).waitFor();
    await page.locator('#alignment-jump-a').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('A · 0x00000032'));
    await page.locator('#alignment-jump-b').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('B · 0x00000035'));
    await page.getByRole('button', { name: 'By offset', exact: true }).click();
    await page.locator('#diff-report').getByText(/Different offsets/).waitFor();
    await page.getByRole('button', { name: 'Aligned changes', exact: true }).click();
    await page.locator('#alignment-b-preview').getByText('CB CC', { exact: true }).waitFor();
    if (process.env.BINARYLAB_ALIGNMENT_SCREENSHOT) {
        await page.screenshot({ path: process.env.BINARYLAB_ALIGNMENT_SCREENSHOT, fullPage: true });
    }

    await page.locator('[data-change-index="0"]').click();
    await page.locator('#alignment-apply').click();
    await waitChanges(2);
    assert.deepEqual((await downloadFile('#export')).bytes,
        Buffer.concat([alignSource.subarray(0, 12), Buffer.from([200, 201, 202]), alignSource.subarray(12)]));
    await page.getByRole('button', { name: 'Undo' }).click();
    await waitChanges(3);
    await page.getByRole('button', { name: 'Redo' }).click();
    await waitChanges(2);
    await page.locator('#alignment-apply').click();
    await waitChanges(1);
    await page.locator('#alignment-apply').click();
    await waitChanges(0);
    await page.locator('#alignment-summary').getByText('Files are identical.', { exact: true }).waitFor();
    assert.deepEqual((await downloadFile('#export')).bytes, alignTarget);
    assert.deepEqual((await downloadFile('#export-b')).bytes, alignTarget);

    page.once('dialog', dialog => dialog.accept());
    const manySource = Buffer.from(Array.from({ length: 17 * 65 }, (_, i) => i % 251));
    const manyTarget = Buffer.from(manySource);
    for (let i = 0; i < manyTarget.length; i += 17) manyTarget[i] ^= 0xff;
    await page.locator('#file').setInputFiles({ name: 'many-source.bin', mimeType: 'application/octet-stream', buffer: manySource });
    await page.locator('#file-name').getByText('many-source.bin', { exact: true }).waitFor();
    await page.locator('#comparison-file').setInputFiles({ name: 'many-target.bin', mimeType: 'application/octet-stream', buffer: manyTarget });
    await page.locator('#comparison-name').getByText('many-target.bin', { exact: true }).waitFor();
    await waitChanges(65);
    await page.locator('#alignment-next').click();
    await page.locator('[data-change-index="32"]').waitFor();
    await page.locator('#alignment-next').click();
    await page.locator('[data-change-index="64"]').waitFor();
    assert.equal(await page.locator('#alignment-next').isDisabled(), true);
    await page.locator('#alignment-previous').click();
    await page.locator('[data-change-index="32"]').waitFor();
    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));

    await page.locator('#file').setInputFiles({ name: 'empty-source.bin', mimeType: 'application/octet-stream', buffer: Buffer.alloc(0) });
    await page.locator('#file-name').getByText('empty-source.bin', { exact: true }).waitFor();
    const largeChange = Buffer.alloc(1024 * 1024 + 1, 0xab);
    await page.locator('#comparison-file').setInputFiles({ name: 'large-change.bin', mimeType: 'application/octet-stream', buffer: largeChange });
    await page.locator('#comparison-name').getByText('large-change.bin', { exact: true }).waitFor();
    await waitChanges(1);
    await page.locator('#alignment-edit-note').getByText('This change exceeds the 1 MiB edit limit.').waitFor();
    assert.equal(await page.locator('#alignment-apply').isDisabled(), true);

    // The worker must reject stale change IDs independently of the interface.
    const rejected = await page.evaluate(async ({ wasmBytes, resourceBytes }) => {
        const worker = new Worker(new URL('./engine-worker.js', location.href), { type: 'module' });
        let id = 0;
        function request(action, params = {}) {
            return new Promise(resolve => {
                const expected = ++id;
                const listener = ({ data }) => {
                    if (data.id !== expected) return;
                    worker.removeEventListener('message', listener);
                    resolve(data);
                };
                worker.addEventListener('message', listener);
                worker.postMessage({ id: expected, action, params });
            });
        }
        try {
            await request('open', { side: 'primary', file: new File([Uint8Array.of(1, 2, 3)], 'a.bin') });
            await request('open', { side: 'comparison', file: new File([Uint8Array.of(1, 9, 2, 3)], 'b.bin') });
            const snapshot = await request('alignment');
            await request('edit', { offset: 0, removed: 1, bytes: Uint8Array.of(4) });
            const stale = await request('applyAlignedChange', { id: snapshot.result.id, index: 0 });
            const updated = await request('alignment');
            await request('open', { side: 'comparison', file: new File([Uint8Array.of(4, 2, 3)], 'new-b.bin') });
            const stalePreview = await request('alignmentPreview', { id: updated.result.id, index: 0 });
            const plan = await request('replacementPlan', { needle: Uint8Array.of(4), masks: new Uint8Array(), replacement: Uint8Array.of(5) });
            await request('edit', { offset: 1, removed: 1, bytes: Uint8Array.of(8) });
            const stalePlan = await request('applyReplacement', { id: plan.result.id });
            await request('open', { side: 'primary', file: new File([Uint8Array.from(wasmBytes)], 'code.wasm') });
            const code = await request('openWasmFunction', { side: 'primary', index: 1 });
            await request('edit', { offset: 0, removed: 1, bytes: Uint8Array.of(1) });
            const staleCode = await request('wasmCodePage', { id: code.result.id, index: 1 });
            await request('open', { side: 'primary', file: new File([Uint8Array.from(resourceBytes)], 'resources.exe') });
            const catalog = await request('resources', { side: 'primary' });
            await request('edit', { offset: 0, removed: 1, bytes: Uint8Array.of(0) });
            const staleResource = await request('downloadResource', { id: catalog.result.id, index: catalog.result.entries[0].index });
            return !stale.ok && stale.error.includes('comparison changed') && !stalePreview.ok && stalePreview.error.includes('comparison changed') &&
                !stalePlan.ok && stalePlan.error.includes('replacement plan changed') && !staleCode.ok && staleCode.error.includes('session has expired') &&
                !staleResource.ok && staleResource.error.includes('resource session has expired');
        } finally { worker.terminate(); }
    }, { wasmBytes: Array.from(wasmCodeFixture()), resourceBytes: Array.from(peResourceFixture().bytes) });
    assert.equal(rejected, true);
    await page.setViewportSize({ width: 1440, height: 900 });
    const searchSource = Buffer.from([0xab, 0x1f, 0xab, 0x2f, 0xae, 0x5f, 0x11]);
    await page.locator('#file').setInputFiles({ name: 'search.bin', mimeType: 'application/octet-stream', buffer: searchSource });
    await page.locator('#file-name').getByText('search.bin', { exact: true }).waitFor();
    await page.locator('#search-mode').selectOption('hex');
    await page.locator('#search').fill('A? ?F');
    await page.getByRole('button', { name: 'Find next' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Found at 0x00000000'));
    await page.getByRole('button', { name: 'Find next' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Found at 0x00000002'));
    await page.getByRole('button', { name: 'Find previous' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Found at 0x00000000'));
    await page.getByRole('button', { name: 'Find previous' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Found at 0x00000004'));

    async function waitMatches(count) {
        const label = count.toLocaleString('en-US') + (count === 1 ? ' match ·' : ' matches ·');
        await page.waitForFunction(text => document.getElementById('match-status').textContent.startsWith(text), label);
    }
    await page.getByRole('button', { name: 'Find all matches' }).click();
    await waitMatches(3);
    await page.locator('#match-results').getByText('AE 5F', { exact: true }).waitFor();
    assert.ok((await page.locator('.byte[data-side="primary"][data-offset="2"]').getAttribute('class')).includes('match'));
    await page.locator('#match-results').getByText('0x00000004', { exact: true }).click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('A · 0x00000004'));

    const searchB = Buffer.from([0xa1, 0x2f, 0x11, 0xab, 0x3f]);
    await page.locator('#comparison-file').setInputFiles({ name: 'search-b.bin', mimeType: 'application/octet-stream', buffer: searchB });
    await page.locator('#comparison-name').getByText('search-b.bin', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await page.locator('#match-side').selectOption('comparison');
    await waitMatches(2);
    await page.locator('#match-results').getByText('0x00000003', { exact: true }).click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('B · 0x00000003'));
    await page.getByRole('button', { name: 'Replace all', exact: true }).click();
    assert.equal(await page.locator('#replace-preview').isDisabled(), true);
    await page.locator('#match-side').selectOption('primary');

    async function previewReplacement(mode, value) {
        await page.locator('#replace-mode').selectOption(mode);
        if (mode !== 'delete') await page.locator('#replace-value').fill(value);
        await page.locator('#replace-preview').click();
    }
    await previewReplacement('hex', 'FF');
    await page.locator('#replace-status').getByText('Ready to apply as one undoable edit.').waitFor();
    await page.locator('#replace-plan').getByText('4 B', { exact: true }).waitFor();
    await page.locator('#replace-value').fill('AA');
    assert.equal(await page.locator('#replace-all').isDisabled(), true);
    await previewReplacement('hex', 'FF');
    await page.locator('#replace-status').getByText('Ready to apply as one undoable edit.').waitFor();
    if (process.env.BINARYLAB_SEARCH_SCREENSHOT) {
        await page.screenshot({ path: process.env.BINARYLAB_SEARCH_SCREENSHOT, fullPage: true });
    }
    await page.locator('#replace-all').click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Replaced 3 matches'));
    const replaced = Buffer.from([0xff, 0xff, 0xff, 0x11]);
    assert.deepEqual((await downloadFile('#export')).bytes, replaced);
    await page.getByRole('button', { name: 'Undo' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Edit undone'));
    assert.deepEqual((await downloadFile('#export')).bytes, searchSource);
    await page.getByRole('button', { name: 'Redo' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Edit redone'));
    assert.deepEqual((await downloadFile('#export')).bytes, replaced);

    page.once('dialog', dialog => dialog.accept());
    const adjacent = Buffer.from('AAAAA');
    await page.locator('#file').setInputFiles({ name: 'adjacent.bin', mimeType: 'application/octet-stream', buffer: adjacent });
    await page.locator('#file-name').getByText('adjacent.bin', { exact: true }).waitFor();
    await page.locator('#search-mode').selectOption('text');
    await page.locator('#search').fill('AA');
    await page.getByRole('button', { name: 'Find all matches' }).click();
    await waitMatches(4);
    await page.getByRole('button', { name: 'Replace all', exact: true }).click();
    await previewReplacement('delete', '');
    await page.locator('#replace-status').getByText('Ready to apply as one undoable edit.').waitFor();
    await page.locator('#replace-plan').getByText('1 B', { exact: true }).waitFor();
    await page.locator('#replace-all').click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Replaced 2 matches'));
    assert.equal((await downloadFile('#export')).bytes.toString(), 'A');
    await page.getByRole('button', { name: 'Undo' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Edit undone'));
    assert.deepEqual((await downloadFile('#export')).bytes, adjacent);
    await previewReplacement('text', 'XYZ');
    await page.locator('#replace-status').getByText('Ready to apply as one undoable edit.').waitFor();
    await page.locator('#replace-all').click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Replaced 2 matches'));
    assert.equal((await downloadFile('#export')).bytes.toString(), 'XYZXYZA');
    await page.getByRole('button', { name: 'Undo' }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Edit undone'));
    assert.deepEqual((await downloadFile('#export')).bytes, adjacent);

    await page.locator('#file').setInputFiles({ name: 'many-matches.bin', mimeType: 'application/octet-stream', buffer: Buffer.alloc(140, 0xab) });
    await page.locator('#file-name').getByText('many-matches.bin', { exact: true }).waitFor();
    await page.locator('#search-mode').selectOption('hex');
    await page.locator('#search').fill('A?');
    await page.getByRole('button', { name: 'Find all matches' }).click();
    await waitMatches(140);
    await page.locator('#match-next').click();
    await page.locator('#match-results').getByText('0x00000040', { exact: true }).waitFor();
    await page.locator('#match-next').click();
    await page.locator('#match-results').getByText('0x0000008B', { exact: true }).waitFor();
    assert.equal(await page.locator('#match-next').isDisabled(), true);
    await page.locator('#match-previous').click();
    await page.locator('#match-results').getByText('0x00000040', { exact: true }).waitFor();

    await page.locator('#file').setInputFiles({ name: 'too-many.bin', mimeType: 'application/octet-stream', buffer: Buffer.alloc(70000, 0xff) });
    await page.locator('#file-name').getByText('too-many.bin', { exact: true }).waitFor();
    await page.locator('#search').fill('??');
    await page.getByRole('button', { name: 'Find all matches' }).click();
    await waitMatches(70000);
    await page.getByRole('button', { name: 'Replace all', exact: true }).click();
    await previewReplacement('hex', '00');
    await page.locator('#replace-status').getByText('A replacement batch is limited to 65,536 matches.').waitFor();
    assert.equal(await page.locator('#replace-all').isDisabled(), true);
    const codeFixture = wasmCodeFixture();
    await page.locator('#file').setInputFiles({ name: 'code.wasm', mimeType: 'application/octet-stream', buffer: codeFixture });
    await page.locator('#file-name').getByText('code.wasm', { exact: true }).waitFor();
    await page.locator('#structure-side').selectOption('primary');
    await page.getByRole('button', { name: 'WASM code', exact: true }).click();
    await page.locator('#wasm-code-results').getByText('named_run', { exact: true }).waitFor();
    await page.locator('#wasm-next').click();
    await page.locator('#wasm-code-results').getByText('last', { exact: true }).waitFor();
    assert.equal(await page.locator('#wasm-next').isDisabled(), true);
    await page.locator('#wasm-previous').click();
    await page.locator('#wasm-code-results').getByText('named_run', { exact: true }).waitFor();
    await page.locator('#wasm-function-query').fill('named_');
    await page.locator('#wasm-function-filter').click();
    await page.locator('#wasm-code-status').getByText(/1 shown · 71/).waitFor();
    await page.locator('.wasm-function').getByText('named_run', { exact: true }).click();
    await page.locator('#wasm-code-status').getByText(/128 instructions/).waitFor();
    await page.locator('.wasm-locals summary').click();
    await page.locator('.wasm-local').getByText(/2 × i32/).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Selected 2 B'));
    await page.locator('#wasm-next').click();
    await page.locator('.wasm-mnemonic').getByText('i32.const', { exact: true }).waitFor();
    const constant = page.locator('.wasm-instruction').filter({ has: page.getByText('i32.const', { exact: true }) });
    const constantOffset = (await constant.locator('.wasm-offset').textContent()).split(' · ')[0];
    await constant.locator('.wasm-instruction-record').click();
    await page.waitForFunction(offset => document.getElementById('selection-label').textContent.includes(offset), constantOffset);
    assert.equal(await page.locator('#wasm-next').isDisabled(), true);
    await page.locator('#wasm-previous').click();
    await page.locator('.wasm-mnemonic').getByText('block', { exact: true }).waitFor();
    await page.locator('#wasm-next').click();
    await page.locator('.wasm-call').getByText('Open function 0', { exact: true }).click();
    await page.locator('#wasm-code-results').getByText('Imported functions have no local code body.').waitFor();
    await page.locator('#wasm-back').click();
    await page.locator('.wasm-function').getByText('named_run', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Symbols', exact: true }).click();
    await filterSymbols('2', 'run');
    await page.locator('.symbol-entry').filter({ has: page.getByText('run', { exact: true }) })
        .getByRole('button', { name: 'Open function 1', exact: true }).click();
    await page.locator('#wasm-function-heading').getByText('named_run', { exact: true }).waitFor();

    await page.locator('#comparison-file').setInputFiles({ name: 'code-b.wasm', mimeType: 'application/octet-stream', buffer: codeFixture });
    await page.locator('#comparison-name').getByText('code-b.wasm', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Structure', exact: true }).click();
    await page.locator('#structure-side').selectOption('comparison');
    await page.locator('.wasm-function').getByText('named_run', { exact: true }).click();
    await page.locator('.wasm-mnemonic').getByText('block', { exact: true }).click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.startsWith('B ·'));
    const elfImage = elfAddressFixture();
    await page.locator('#file').setInputFiles({ name: 'image.elf', mimeType: 'application/octet-stream', buffer: elfImage.bytes });
    await page.locator('#file-name').getByText('image.elf', { exact: true }).waitFor();
    await page.locator('#structure-side').selectOption('primary');
    await page.getByRole('button', { name: 'Addresses', exact: true }).click();
    await page.locator('#address-status').getByText('Select a range or enter an address.').waitFor();
    await page.locator('#address-range-summary').getByText('3 mapped ranges').waitFor();
    assert.equal(await page.locator('#address-kind option[value="rva"]').isDisabled(), true);
    await page.locator('#address-entry').click();
    await page.locator('#address-results').getByText('File-backed', { exact: true }).waitFor();
    await page.locator('#address-results').getByText('0xF000000012340120', { exact: true }).waitFor();
    await page.locator('#address-results').getByRole('button', { name: 'Jump to byte', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent === 'A · 0x00000120');
    await page.locator('#address-selection').click();
    await page.locator('#address-status').getByText('1 matching range', { exact: true }).waitFor();
    assert.equal(await page.locator('#address-kind').inputValue(), 'offset');
    assert.equal(await page.locator('#address-value').inputValue(), '0x00000120');

    async function resolveAddress(mode, value, message) {
        await page.locator('#address-kind').selectOption(mode);
        await page.locator('#address-value').fill(value);
        await page.locator('#address-resolve').click();
        await page.locator('#address-status').getByText(message, { exact: true }).waitFor();
    }
    await resolveAddress('offset', '0x225', '2 matching ranges');
    assert.equal(await page.locator('.address-match').count(), 2);
    await resolveAddress('va', '0xF000000012341040', '1 matching range');
    await page.locator('#address-results').getByText('Zero-filled memory', { exact: true }).waitFor();
    assert.equal(await page.locator('#address-results').getByRole('button').count(), 0);
    await resolveAddress('va', '18446744073709551616', 'The address exceeds 64 bits.');
    const load = page.locator('.address-region').filter({ has: page.getByText('LOAD #1', { exact: true }) });
    await load.getByRole('button', { name: 'Header record', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('A · 0x00000078'));
    await page.locator('#jump').fill('0');
    await page.locator('#jump-form').getByRole('button').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent === 'A · 0x00000000');
    await page.locator('#edit-mode').selectOption('overwrite');
    await page.locator('#patch').fill('00');
    await page.getByRole('button', { name: 'Apply', exact: true }).click();
    await page.locator('#address-status').getByText('No virtual address map available.').waitFor();
    assert.equal(await page.locator('#address-resolve').isDisabled(), true);
    await page.getByRole('button', { name: 'Undo' }).click();
    await page.locator('#address-status').getByText('Select a range or enter an address.').waitFor();

    const peImage = peAddressFixture();
    await page.locator('#comparison-file').setInputFiles({ name: 'image.exe', mimeType: 'application/octet-stream', buffer: peImage.bytes });
    await page.locator('#comparison-name').getByText('image.exe', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Structure', exact: true }).click();
    await page.locator('#structure-side').selectOption('comparison');
    await page.locator('#address-image').getByText('0x8000000000400000', { exact: true }).waitFor();
    await resolveAddress('rva', '0x1010', '1 matching range');
    await page.locator('#address-results').getByText('0x8000000000401010', { exact: true }).waitFor();
    await page.locator('#address-results').getByRole('button', { name: 'Jump to byte', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent === 'B · 0x00000210');
    await resolveAddress('rva', '0x1090', '1 matching range');
    await page.locator('#address-results').getByText('Raw alignment padding', { exact: true }).waitFor();
    await resolveAddress('offset', '0x410', 'No mapped range contains this value.');
    await resolveAddress('rva', '0x2100', '1 matching range');
    await page.locator('#address-results').getByText('Zero-filled memory', { exact: true }).waitFor();
    const relocationImage = elfRelocationFixture(true, true, false);
    await page.locator('#file').setInputFiles({ name: 'relocations.elf', mimeType: 'application/octet-stream', buffer: relocationImage.bytes });
    await page.locator('#file-name').getByText('relocations.elf', { exact: true }).waitFor();
    await page.locator('#structure-side').selectOption('primary');
    await page.getByRole('button', { name: 'Relocations', exact: true }).click();
    await page.locator('#relocation-status').getByText('64 relocations · more results available').waitFor();
    await page.locator('#relocation-next').click();
    await page.locator('#relocation-status').getByText('13 relocations · end of results').waitFor();
    assert.equal(await page.locator('#relocation-next').isDisabled(), true);
    await page.locator('#relocation-previous').click();
    await page.locator('#relocation-status').getByText('64 relocations · more results available').waitFor();

    async function filterRelocations(value, message) {
        await page.locator('#relocation-query').fill(value);
        await page.locator('#relocation-filter').click();
        await page.locator('#relocation-status').getByText(message, { exact: true }).waitFor();
    }
    await filterRelocations('.rela.text', '3 relocations · end of results');
    const relative = page.locator('.relocation-entry').filter({ has: page.getByText('Addend -7', { exact: true }) });
    await relative.locator('.relocation-record').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('A · 0x00001000'));
    await relative.locator('.relocation-target').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('A · 0x00000404'));
    await filterRelocations('RELR', '4 relocations · end of results');
    await page.locator('#relocation-results').getByText('Bitmap bit 3', { exact: true }).waitFor();

    const peRelocations = peRelocationFixture(true, 70);
    await page.locator('#comparison-file').setInputFiles({ name: 'relocations.exe', mimeType: 'application/octet-stream', buffer: peRelocations.bytes });
    await page.locator('#comparison-name').getByText('relocations.exe', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Structure', exact: true }).click();
    await page.locator('#structure-side').selectOption('comparison');
    await filterRelocations('HIGHADJ', '1 relocation · end of results');
    await page.locator('#relocation-results').getByText('Addend -2', { exact: true }).waitFor();
    await page.locator('.relocation-target').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('B · 0x00000218'));
    await filterRelocations('DIR64', '64 relocations · more results available');
    await page.locator('#relocation-next').click();
    await page.locator('#relocation-status').getByText('7 relocations · end of results').waitFor();
    await page.locator('#relocation-results').getByText('Target bytes unavailable', { exact: true }).waitFor();
    const dynamicElf = elfDynamicFixture(true, true, { many: 70 });
    await page.locator('#file').setInputFiles({ name: 'sectionless.elf', mimeType: 'application/octet-stream', buffer: dynamicElf.bytes });
    await page.locator('#file-name').getByText('sectionless.elf', { exact: true }).waitFor();
    await page.locator('#structure-side').selectOption('primary');
    await page.getByRole('button', { name: 'Dynamic', exact: true }).click();
    await page.locator('#dynamic-interpreter').getByText('/lib/ld-test.so', { exact: true }).waitFor();
    await page.locator('.dynamic-interpreter').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('A · 0x00000200'));
    async function filterDynamic(category, query) {
        await page.locator('#dynamic-category').selectOption(category);
        await page.locator('#dynamic-query').fill(query);
        await page.locator('#dynamic-filter').click();
        await page.waitForFunction(() => /shown ·/.test(document.getElementById('dynamic-status').textContent));
    }
    await filterDynamic('1', '');
    await page.locator('#dynamic-status').getByText(/64 shown/).waitFor();
    await page.locator('#dynamic-next').click();
    await page.locator('#dynamic-status').getByText(/9 shown/).waitFor();
    assert.equal(await page.locator('#dynamic-next').isDisabled(), true);
    await page.locator('#dynamic-previous').click();
    await filterDynamic('1', 'libtwo');
    await page.locator('.dynamic-detail').getByText('libtwo.so', { exact: true }).waitFor();
    await page.locator('.dynamic-target').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('A · 0x0000100B'));
    await filterDynamic('2', '');
    await page.locator('.dynamic-detail').getByText('$ORIGIN/lib:/opt/local', { exact: true }).waitFor();
    await filterDynamic('4', '');
    await page.locator('.dynamic-detail').getByText('NOW · PIE', { exact: true }).waitFor();

    await page.getByRole('button', { name: 'Symbols', exact: true }).click();
    await filterSymbols('0', 'defined');
    await page.locator('.symbol-name').getByText('defined', { exact: true }).waitFor();
    await page.locator('#symbols-results .symbol-target').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('A · 0x00001A00'));
    await page.getByRole('button', { name: 'Relocations', exact: true }).click();
    await filterRelocations('DT_JMPREL', '1 relocation · end of results');
    await page.locator('.relocation-symbol').getByText('Symbol #1 · external', { exact: true }).waitFor();

    const dynamicB = elfDynamicFixture(false, false, { hash: 'sysv' });
    await page.locator('#comparison-file').setInputFiles({ name: 'sectionless32.elf', mimeType: 'application/octet-stream', buffer: dynamicB.bytes });
    await page.locator('#comparison-name').getByText('sectionless32.elf', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Structure', exact: true }).click();
    await page.locator('#structure-side').selectOption('comparison');
    await page.getByRole('button', { name: 'Dynamic', exact: true }).click();
    await filterDynamic('1', 'libone');
    await page.locator('.dynamic-detail').getByText('libone.so', { exact: true }).waitFor();
    await page.locator('.dynamic-target').click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.includes('B · 0x00001001'));
    const resourceImage = peResourceFixture(true, 70);
    await page.locator('#file').setInputFiles({ name: 'resources.exe', mimeType: 'application/octet-stream', buffer: resourceImage.bytes });
    await page.locator('#file-name').getByText('resources.exe', { exact: true }).waitFor();
    await page.locator('#structure-side').selectOption('primary');
    await page.getByRole('button', { name: 'Resources', exact: true }).click();
    await page.locator('#resource-status').getByText('64 resources · more results available').waitFor();
    await page.locator('.resource-path').getByText('Módulo 🚀 / Ștergător / 0x0418', { exact: true }).waitFor();
    await page.locator('#resource-next').click();
    await page.locator('#resource-status').getByText('12 resources · end of results').waitFor();
    assert.equal(await page.locator('#resource-next').isDisabled(), true);
    await page.locator('#resource-previous').click();

    async function filterResources(type, query, message) {
        await page.locator('#resource-type').selectOption(type);
        await page.locator('#resource-query').fill(query);
        await page.locator('#resource-filter').click();
        await page.locator('#resource-status').getByText(message, { exact: true }).waitFor();
    }
    await filterResources('24', '', '1 resource · end of results');
    await page.locator('.resource-entry').getByText('MANIFEST (#24) / #1 / 0x0409', { exact: true }).click();
    await page.locator('.resource-preview').getByText(/<script>window.resourceExecuted = true<\/script>/).waitFor();
    assert.equal(await page.evaluate(() => window.resourceExecuted), undefined);
    await page.getByRole('button', { name: 'Select payload', exact: true }).click();
    const manifestRecord = resourceImage.records.find(r => r.path[0] === 24);
    await page.waitForFunction(offset => document.getElementById('selection-label').textContent.includes('A · 0x' + offset.toString(16).toUpperCase().padStart(8, '0')), manifestRecord.offset);
    assert.deepEqual((await downloadFile('#resource-download')).bytes, resourceImage.manifest);
    await page.locator('#resource-back').click();
    await filterResources('16', '', '1 resource · end of results');
    await page.locator('.resource-entry').click();
    await page.locator('.resource-field-value').getByText('1.2.3.4', { exact: true }).waitFor();
    await page.locator('.resource-field').filter({ has: page.getByText('File version', { exact: true }) }).click();
    await page.waitForFunction(() => document.getElementById('status').textContent.includes('Selected 8 B'));
    await page.locator('.resource-field-value').getByText('Test 🚀', { exact: true }).waitFor();
    await page.locator('#resource-back').click();
    await filterResources('6', '', '1 resource · end of results');
    await page.locator('.resource-entry').click();
    await page.locator('.resource-field-value').getByText('măr 🚀', { exact: true }).waitFor();

    const resourceB = peResourceFixture(false);
    await page.locator('#comparison-file').setInputFiles({ name: 'resources-b.exe', mimeType: 'application/octet-stream', buffer: resourceB.bytes });
    await page.locator('#comparison-name').getByText('resources-b.exe', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Structure', exact: true }).click();
    await page.locator('#structure-side').selectOption('comparison');
    await filterResources('10', '0x0418', '1 resource · end of results');
    await page.locator('.resource-entry').click();
    await page.locator('#resource-results').getByText('Empty resource.', { exact: true }).waitFor();
    assert.equal((await downloadFile('#resource-download')).bytes.length, 0);
    await page.locator('#resource-back').click();
    await filterResources('10', '0x0409', '1 resource · end of results');
    await page.locator('.resource-entry').click();
    await page.getByRole('button', { name: 'Data entry', exact: true }).click();
    await page.waitForFunction(() => document.getElementById('selection-label').textContent.startsWith('B ·'));
    assert.deepEqual((await downloadFile('#resource-download')).bytes, resourceB.raw);
    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    assert.deepEqual(errors, []);
    assert.ok(network.every(request => request.method === 'GET' && request.url.startsWith(url)), JSON.stringify(network));
});
