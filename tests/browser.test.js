import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { chromium } from 'playwright';
import { elfFixture } from './fixtures.js';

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

test('browser end-to-end editing, inspection, comparison, download and privacy', { timeout: 60000 }, async t => {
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
    await page.getByRole('button', { name: 'Apply' }).click();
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

    const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Export' }).click()]);
    const actual = await readFile(await download.path());
    const expected = Buffer.from(fixture);
    expected.set([0xca, 0xfe], 400);
    assert.deepEqual(actual, expected);
    assert.equal(download.suggestedFilename(), 'sample.elf');

    await page.getByRole('button', { name: 'Remove comparison' }).click();
    await page.locator('#comparison-label').waitFor({ state: 'hidden' });
    await page.locator('#edit-mode').selectOption('insert');
    await page.locator('#patch').fill('AB');
    await page.getByRole('button', { name: 'Apply' }).click();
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
    await page.getByRole('button', { name: 'Apply' }).click();
    await page.waitForFunction(() => document.getElementById('file-details').textContent.includes('65,543 B'));
    await page.getByRole('button', { name: 'Undo' }).click();
    await page.waitForFunction(() => document.getElementById('file-details').textContent.includes('65,552 B'));
    await page.locator('#file').setInputFiles({ name: 'empty.bin', mimeType: 'application/octet-stream', buffer: Buffer.alloc(0) });
    await page.locator('#file-name').getByText('empty.bin', { exact: true }).waitFor();
    await page.locator('#edit-mode').selectOption('insert');
    await page.locator('#patch').fill('AA');
    await page.getByRole('button', { name: 'Apply' }).click();
    await page.locator('.byte[data-side="primary"][data-offset="0"]').getByText('AA').waitFor();
    assert.deepEqual(errors, []);
    assert.ok(network.every(request => request.method === 'GET' && request.url.startsWith(url)), JSON.stringify(network));
});
