import { MAX_FILE_BYTES, MAX_EDIT_BYTES, MAX_BPS_BYTES, NOT_FOUND } from './engine.js';
import { setupAnalysis } from './analysis.js';
import { setupSymbols } from './symbols.js';
import { setupWasmCode } from './wasm-code.js';
import { setupNativeCode } from './native-code.js';
import { setupAddresses } from './addresses.js';
import { setupRelocations } from './relocations.js';
import { setupDynamic } from './dynamic.js';
import { setupResources } from './resources.js';
import { setupDebugView } from './debug-view.js';
import { setupAlignment } from './alignment.js';
import { setupNativeComparison } from './native-compare-view.js';
import { setupSearch } from './search.js';
import { setupWorkspaces } from './workspace-view.js';
import { setupJournal } from './journal-view.js';
import { parseHex, parseSearchPattern } from './patterns.js';

const $ = id => document.getElementById(id);
const worker = new Worker(new URL('./engine-worker.js', import.meta.url), { type: 'module' });
const pending = new Map();
let messageId = 0;
let state = { primary: null, comparison: null, dirty: false };
let selection = { side: 'primary', anchor: 0, cursor: 0 };
let page = 0;
let pageBytes = { a: new Uint8Array(), b: new Uint8Array() };
let viewportVersion = 0;
let valuesVersion = 0;
let busy = false;
let currentTab = 'value';
let lastSearch = null;
let lastDiff = null;
const PAGE_SIZE = 65536;
const ROW_HEIGHT = 26;
const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).toUpperCase().padStart(2, '0'));

function rpc(action, params = {}) {
    return new Promise((resolve, reject) => {
        const id = ++messageId;
        pending.set(id, { resolve, reject });
        worker.postMessage({ id, action, params });
    });
}

worker.addEventListener('message', ({ data }) => {
    const request = pending.get(data.id);
    if (!request) return;
    pending.delete(data.id);
    if (data.ok) request.resolve(data.result);
    else request.reject(new Error(data.error));
});
worker.addEventListener('error', () => {
    for (const request of pending.values()) request.reject(new Error('The local engine stopped. Reload BinaryLab to continue.'));
    pending.clear();
    status('The local engine stopped. Reload BinaryLab to continue.', true);
});

function status(message, error = false) {
    $('status').textContent = message;
    $('status').classList.toggle('error', error);
}

function element(tag, className = '', text = '') {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== '') node.textContent = text;
    return node;
}

const hex = (value, width = 8) => '0x' + value.toString(16).toUpperCase().padStart(width, '0');
const bytesLabel = n => n.toLocaleString('en-US') + ' B';
const totalLength = () => Math.max(state.primary?.length ?? 0, state.comparison?.length ?? 0);
const inspectorOptions = {
    rpc, getState: () => state, element, hex, bytesLabel, getBusy: () => busy,
    setNativeArchitecture: (side, architecture) => action(async () => {
        try { await rpc('nativeSetArchitecture', { side, architecture }); workspaces.changed(); }
        finally { nativeComparison.reset(); await nativeView.reset(); }
        status('Raw instruction architecture set to ' + (architecture === 'arm64' ? 'ARM64' : 'x86-64') + '.');
    }),
    bookmarkRange: async (side, offset, length, title) => {
        if (busy) return;
        try {
            await selectOffset(offset, side, false, offset + length - 1);
            showTab('journal'); journal.setMode('notes'); journal.begin(); $('note-title').value = title;
        } catch (error) { status(error.message, true); }
    },
    getSelection: () => ({ side: selection.side, ...range() }),
    downloadBytes,
    reportError: error => status(error.message, true),
    selectRange: async (side, offset, length) => {
        if (busy) return;
        lastSearch = lastDiff = null;
        await selectOffset(offset, side, false, offset + length - 1);
        status('Selected ' + bytesLabel(length) + ' at ' + hex(offset) + '.');
    }
};
const analysis = setupAnalysis(inspectorOptions);
const codeView = setupWasmCode(inspectorOptions);
const nativeView = setupNativeCode(inspectorOptions);
const addressView = setupAddresses(inspectorOptions);
const relocationView = setupRelocations(inspectorOptions);
const dynamicView = setupDynamic(inspectorOptions);
const resourceView = setupResources(inspectorOptions);
const debugView = setupDebugView({ ...inspectorOptions, openNative: address => { symbols.setMode('native'); nativeView.openAddress(address); } });
const symbols = setupSymbols({ ...inspectorOptions, codeView, nativeView, addressView, relocationView, dynamicView, resourceView, debugView });
const nativeComparison = setupNativeComparison({ ...inspectorOptions, getBusy: () => busy });
const alignment = setupAlignment({
    ...inspectorOptions, nativeComparison,
    getBusy: () => busy,
    applyChange: (id, index) => action(async () => {
        const next = await rpc('applyAlignedChange', { id, index });
        updateMetadata(next, true);
        await loadPage(false);
        await selectOffset(next.editOffset, 'primary', false, next.editOffset + Math.max(0, next.editLength - 1));
        status('Aligned change applied to file A.');
    }),
    onHighlightChanged: () => {
        $('hex-view-title').textContent = alignment.isAligned() ? 'Hex view · file offsets' : 'Hex view';
        renderRows();
    }
});


const searchResults = setupSearch({
    ...inspectorOptions,
    getBusy: () => busy,
    getPatternInput: () => ({ text: $('search').value, mode: $('search-mode').value }),
    onHighlightChanged: () => renderRows(),
    applyReplacement: id => action(async () => {
        const next = await rpc('applyReplacement', { id });
        updateMetadata(next, true);
        await loadPage(false);
        if (next.editOffset !== undefined) {
            await selectOffset(next.editOffset, 'primary', false, next.editOffset + Math.max(0, next.editLength - 1));
        }
        status(next.replacedCount ? 'Replaced ' + next.replacedCount.toLocaleString('en-US') + ' matches in file A.' : 'Matching bytes already equal the replacement.');
    })
});


const journal = setupJournal({ ...inspectorOptions, onNotesChanged: () => workspaces.changed(), onHighlightChanged: () => renderRows(),
    applyPatch: id => action(async () => {
        const next = await rpc('patchApply', { id });
        updateMetadata(next, true);
        await loadPage(false);
        await selectOffset(next.editOffset, 'primary', false, next.editOffset + Math.max(0, next.editLength - 1));
        status('Staged edit applied to file A.');
    }) });
const workspaces = setupWorkspaces({ rpc, getState: () => state, getBusy: () => busy, action,
    captureView, restoreView, confirmDiscard, downloadBlob, status, element, bytesLabel, onSaved: () => journal.markSaved() });

function selectedView(attribute) {
    return document.querySelector(`[data-${attribute}][aria-pressed="true"]`).getAttribute('data-' + attribute);
}

function captureView() {
    return {
        selection: { ...selection }, page, scrollTop: Math.round($('hex-scroll').scrollTop), scrollLeft: Math.round($('hex-scroll').scrollLeft),
        tab: currentTab, structureMode: selectedView('structure-view'), structureSide: $('structure-side').value,
        compareMode: selectedView('compare-view'), analysisMode: selectedView('analysis-view'), analysisSide: $('analysis-side').value,
        searchView: selectedView('search-view'), searchSide: searchResults.currentSide(),
        endian: $('endian').value, searchMode: $('search-mode').value, search: $('search').value,
        strings: analysis.workspaceState(), symbols: symbols.workspaceState(), wasmFunction: codeView.workspaceFunction(),
        native: nativeView.workspaceState(), diff: nativeComparison.workspaceState(), journalMode: journal.getMode(), annotations: journal.snapshot()
    };
}

async function restoreView({ state: next, view }) {
    // Deactivate inspectors before replacing buffers so stale asynchronous
    // reports cannot publish into the restored session.
    showTab('value');
    selection = view.selection;
    page = view.page;
    $('endian').value = view.endian;
    $('search-mode').value = view.searchMode;
    $('search').value = view.search;
    $('search-mode').onchange();
    $('patch').value = '';
    updateMetadata(next);
    journal.restore(view.annotations ?? []);
    journal.setMode(view.journalMode ?? 'notes');
    $('structure-side').value = view.structureSide;
    $('analysis-side').value = view.analysisSide;
    renderStructure();
    symbols.setMode(view.structureMode);
    symbols.restoreWorkspaceState(view.symbols);
    analysis.restoreWorkspaceState(view.strings);
    document.querySelector(`[data-compare-view="${view.compareMode}"]`).click();
    document.querySelector(`[data-analysis-view="${view.analysisMode}"]`).click();
    searchResults.prepare(view.searchSide);
    document.querySelector(`[data-search-view="${view.searchView}"]`).click();
    await loadPage(true);
    showTab(view.tab);
    if (view.tab === 'structure' && view.structureMode === 'native') await nativeView.restoreWorkspaceState(view.native);
    if (view.tab === 'structure' && view.structureMode === 'code' && view.wasmFunction !== null) codeView.openFunction(view.wasmFunction);
    if (view.tab === 'diff' && view.compareMode === 'code') nativeComparison.restoreWorkspaceState(view.diff);
    if (view.tab === 'search' && view.searchView === 'matches' && view.search) searchResults.scan();
    $('hex-scroll').scrollTop = view.scrollTop;
    $('hex-scroll').scrollLeft = view.scrollLeft;
    renderRows();
    updateSelection();
}

const selectedFile = () => state[selection.side];
const range = () => {
    const length = selectedFile()?.length ?? 0;
    const start = Math.min(selection.anchor, selection.cursor, length);
    const end = Math.min(Math.max(selection.anchor, selection.cursor) + 1, length);
    return { start, length: Math.max(0, end - start) };
};

function updateControls() {
    const open = !!state.primary;
    $('open').disabled = $('empty-open').disabled = busy;
    $('compare').disabled = $('export').disabled = !open || busy;
    $('close-compare').disabled = busy;
    $('undo').disabled = !state.canUndo || busy;
    $('redo').disabled = !state.canRedo || busy;
    $('copy').disabled = $('bookmark-selection').disabled = !range().length || busy;
    journal.updateControls();
    $('prev-diff').disabled = $('next-diff').disabled = !state.differences || busy;
    $('create-bps').disabled = $('export-b').disabled = $('bps-direction').disabled = !state.comparison || busy;
    $('apply-bps').disabled = !open || busy;
    const editable = open && selection.side === 'primary' && !busy;
    $('edit-mode').disabled = !editable;
    const mode = $('edit-mode').value;
    $('patch').disabled = !editable || mode === 'delete';
    $('apply').disabled = !editable || (mode === 'delete' && !range().length);
    nativeView.updateControls();
    alignment.updateControls();
    workspaces.updateControls();
    $('find-prev').disabled = $('find-next').disabled = $('find-all').disabled = !open || busy;
    searchResults.updateControls();
}

async function action(callback) {
    if (busy) return;
    busy = true;
    updateControls();
    try {
        await callback();
    } catch (error) {
        status(error.message, true);
    } finally {
        busy = false;
        updateControls();
    }
}

function updateMetadata(next, preserveNative = false) {
    state = next;
    workspaces.changed();
    $('empty').hidden = !!state.primary;
    $('workspace').hidden = !state.primary;
    if (!state.primary) return;
    $('file-name').textContent = state.primary.name;
    $('file-details').textContent = bytesLabel(state.primary.length) + ' · ' + state.report.format;
    $('modified').hidden = !state.dirty;
    $('comparison-label').hidden = !state.comparison;
    $('structure-side').options[1].disabled = !state.comparison;
    if (state.comparison) {
        $('comparison-name').textContent = state.comparison.name;
        $('comparison-details').textContent = bytesLabel(state.comparison.length) + ' · ' + state.comparison.report.format;
    } else {
        $('structure-side').value = 'primary';
        if (selection.side === 'comparison') selection.side = 'primary';
    }
    const length = selectedFile()?.length ?? 0;
    selection.anchor = Math.min(selection.anchor, Math.max(0, length - 1));
    selection.cursor = Math.min(selection.cursor, Math.max(0, length - 1));
    page = Math.min(page, Math.max(0, Math.ceil(totalLength() / PAGE_SIZE) - 1));
    lastSearch = null;
    lastDiff = null;
    renderHeading();
    renderStructure();
    symbols.reset({ preserveNative });
    renderDiff();
    alignment.reset({ preserveCode: preserveNative });
    analysis.reset();
    searchResults.reset();
    journal.reset();
    updateSelection();
    updateControls();
}

function confirmDiscard() {
    return (!state.dirty && !journal.hasUnsaved()) || workspaces.isSaved() || window.confirm('Discard the current unsaved edits or bookmarks? Export a copy or save a workspace first to keep them.');
}

async function openFile(file, side) {
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) { status('Files are limited to 64 MiB.', true); return; }
    if (side === 'primary' && !confirmDiscard()) return;
    if (side === 'comparison' && journal.hasNotes('comparison') && !workspaces.isSaved() && !window.confirm('Replace file B and discard its current bookmarks?')) return;
    await action(async () => {
        status('Opening ' + file.name + '…');
        const next = await rpc('open', { file, side });
        journal.clearSide(side);
        if (side === 'primary') {
            selection = { side: 'primary', anchor: 0, cursor: 0 };
            page = 0;
            workspaces.changed(true);
        }
        updateMetadata(next);
        await loadPage(true);
        if (side === 'comparison') showTab('diff');
        else showTab(next.report.format === 'Raw' ? 'value' : 'structure');
        status('Opened ' + file.name + ' locally.');
    });
}

$('open').onclick = $('empty-open').onclick = () => $('file').click();
$('compare').onclick = () => $('comparison-file').click();
$('file').onchange = event => {
    const file = event.target.files[0];
    event.target.value = '';
    openFile(file, 'primary');
};
$('comparison-file').onchange = event => {
    const file = event.target.files[0];
    event.target.value = '';
    openFile(file, 'comparison');
};
$('close-compare').onclick = () => action(async () => {
    if (journal.hasNotes('comparison') && !workspaces.isSaved() && !window.confirm('Remove file B and its current bookmarks?')) return;
    const next = await rpc('closeComparison'); journal.clearSide('comparison'); updateMetadata(next);
    await loadPage(false);
    status('Comparison removed.');
});
document.addEventListener('dragover', event => {
    if (event.dataTransfer.types.includes('Files')) {
        event.preventDefault();
        $('empty').classList.add('dragging');
    }
});
document.addEventListener('dragleave', event => {
    if (!event.relatedTarget) $('empty').classList.remove('dragging');
});
document.addEventListener('drop', event => {
    event.preventDefault();
    $('empty').classList.remove('dragging');
    const files = event.dataTransfer.files;
    if (files.length > 0) openFile(files[0], 'primary');
});
window.addEventListener('beforeunload', event => {
    if ((state.dirty || journal.hasUnsaved()) && !workspaces.isSaved()) { event.preventDefault(); event.returnValue = ''; }
});

function renderHeading() {
    const heading = $('hex-heading');
    const cells = () => {
        const group = element('div', 'hex-bytes');
        for (let i = 0; i < 16; i++) group.append(element('span', '', i.toString(16).toUpperCase().padStart(2, '0')));
        return group;
    };
    heading.replaceChildren(element('span', 'address', 'Offset'), cells(), element('span', 'ascii', state.comparison ? 'ASCII A' : 'ASCII'));
    if (state.comparison) {
        const compare = element('div', 'compare-group');
        compare.append(cells(), element('span', 'ascii', 'ASCII B'));
        heading.append(compare);
    }
    $('hex-canvas').style.minWidth = heading.scrollWidth + 'px';
}

function renderRows() {
    const scroll = $('hex-scroll');
    const rows = Math.ceil(Math.min(PAGE_SIZE, Math.max(0, totalLength() - page * PAGE_SIZE)) / 16);
    const first = Math.max(0, Math.floor(scroll.scrollTop / ROW_HEIGHT) - 4);
    const end = Math.min(rows, first + Math.ceil(scroll.clientHeight / ROW_HEIGHT) + 10);
    const host = $('hex-rows');
    host.style.top = first * ROW_HEIGHT + 'px';
    const fragment = document.createDocumentFragment();
    const selected = range();
    function group(rowIndex, side) {
        const own = side === 'primary' ? pageBytes.a : pageBytes.b;
        const other = side === 'primary' ? pageBytes.b : pageBytes.a;
        const hexes = element('div', 'hex-bytes');
        const ascii = element('div', 'ascii');
        for (let i = rowIndex * 16; i < rowIndex * 16 + 16; i++) {
            const offset = page * PAGE_SIZE + i;
            const byte = own[i];
            const difference = !!state.comparison && (alignment.isAligned() ? alignment.isHighlighted(side, offset) : byte !== other[i]);
            const isSelected = side === selection.side && offset >= selected.start && offset < selected.start + selected.length;
            const isMatch = byte !== undefined && searchResults.isHighlighted(side, offset);
            const bookmarked = byte !== undefined && journal.isMarked(side, offset);
            for (const [parent, type, text] of [[hexes, 'byte', byte === undefined ? '··' : HEX[byte]], [ascii, 'char', byte === undefined ? ' ' : byte >= 32 && byte < 127 ? String.fromCharCode(byte) : '·']]) {
                const cell = element('span', type + (byte === undefined ? ' missing' : '') + (difference ? ' changed' : '') + (isMatch ? ' match' : '') + (bookmarked ? ' bookmark' : '') + (isSelected ? ' selected' : '') + (isSelected && offset === selection.cursor ? ' cursor' : ''), text);
                if (byte !== undefined) {
                    cell.dataset.offset = offset;
                    cell.dataset.side = side;
                    cell.title = hex(offset) + ' · ' + HEX[byte];
                }
                parent.append(cell);
            }
        }
        return [hexes, ascii];
    }
    for (let rowIndex = first; rowIndex < end; rowIndex++) {
        const row = element('div', 'hex-row');
        row.append(element('span', 'address', hex(page * PAGE_SIZE + rowIndex * 16).slice(2)), ...group(rowIndex, 'primary'));
        if (state.comparison) {
            const compare = element('div', 'compare-group');
            compare.append(...group(rowIndex, 'comparison'));
            row.append(compare);
        }
        fragment.append(row);
    }
    if (rows === 0) fragment.append(element('p', 'small-note', '  Empty file — insert bytes to begin.'));
    host.replaceChildren(fragment);
    $('hex-canvas').style.height = Math.max(ROW_HEIGHT, rows * ROW_HEIGHT) + 'px';
}

async function loadPage(resetScroll) {
    const version = ++viewportVersion;
    const start = page * PAGE_SIZE;
    if (resetScroll) $('hex-scroll').scrollTop = 0;
    const result = await rpc('viewport', { offset: start, length: PAGE_SIZE });
    if (version !== viewportVersion) return;
    pageBytes = result;
    const end = Math.min(totalLength(), start + PAGE_SIZE);
    $('prev-page').disabled = page === 0;
    $('next-page').disabled = end >= totalLength();
    $('page-label').textContent = totalLength() ? hex(start) + ' – ' + hex(end - 1) + ' / ' + hex(totalLength()) : '0 bytes';
    renderRows();
}
$('hex-scroll').addEventListener('scroll', renderRows, { passive: true });
new ResizeObserver(() => {
    if (state.primary) { $('hex-canvas').style.minWidth = $('hex-heading').scrollWidth + 'px'; renderRows(); }
}).observe($('hex-scroll'));
$('prev-page').onclick = () => { if (page > 0) { page--; loadPage(true).catch(error => status(error.message, true)); } };
$('next-page').onclick = () => { if ((page + 1) * PAGE_SIZE < totalLength()) { page++; loadPage(true).catch(error => status(error.message, true)); } };

async function selectOffset(offset, side = 'primary', extend = false, end = offset, reveal = true) {
    const file = state[side];
    if (!file) return;
    const maximum = Math.max(0, file.length - 1);
    offset = Math.max(0, Math.min(offset, maximum));
    end = Math.max(0, Math.min(end, maximum));
    selection = { side, anchor: extend && side === selection.side ? selection.anchor : offset, cursor: end };
    updateSelection();
    if (reveal) {
        const nextPage = Math.floor(offset / PAGE_SIZE);
        if (nextPage !== page) { page = nextPage; await loadPage(true); }
        const row = Math.floor((offset - page * PAGE_SIZE) / 16);
        const scroll = $('hex-scroll');
        const top = row * ROW_HEIGHT;
        if (top < scroll.scrollTop || top + ROW_HEIGHT > scroll.scrollTop + scroll.clientHeight - 34) {
            scroll.scrollTop = Math.max(0, top - ROW_HEIGHT * 3);
        }
    }
    renderRows();
}

function updateSelection() {
    const selected = range();
    const side = selection.side === 'primary' ? 'A' : 'B';
    $('selection-label').textContent = selected.length ? side + ' · ' + hex(selected.start) + (selected.length > 1 ? ' · ' + bytesLabel(selected.length) : '') : 'Empty selection';
    $('edit-target').textContent = selection.side === 'primary' ? '@ ' + hex(selected.start) : 'Select bytes in file A to edit';
    $('jump').value = hex(selection.cursor);
    updateControls();
    if (currentTab === 'value') renderValues();
}

$('hex-scroll').addEventListener('click', event => {
    const cell = event.target.closest('[data-offset]');
    if (cell && !busy) {
        lastDiff = null;
        lastSearch = null;
        selectOffset(Number(cell.dataset.offset), cell.dataset.side, event.shiftKey).catch(error => status(error.message, true));
        $('hex-scroll').focus({ preventScroll: true });
    }
});
$('hex-scroll').addEventListener('keydown', event => {
    const moves = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -16, ArrowDown: 16, PageUp: -16 * Math.max(1, Math.floor($('hex-scroll').clientHeight / ROW_HEIGHT) - 2), PageDown: 16 * Math.max(1, Math.floor($('hex-scroll').clientHeight / ROW_HEIGHT) - 2) };
    if (busy || !selectedFile()) return;
    let offset = selection.cursor;
    if (event.key in moves) offset += moves[event.key];
    else if (event.key === 'Home') offset = event.ctrlKey ? 0 : offset - offset % 16;
    else if (event.key === 'End') offset = event.ctrlKey ? selectedFile().length - 1 : offset + (15 - offset % 16);
    else return;
    event.preventDefault();
    lastDiff = lastSearch = null;
    selectOffset(offset, selection.side, event.shiftKey).catch(error => status(error.message, true));
});

$('jump-form').onsubmit = event => {
    event.preventDefault();
    if (busy) return;
    const input = $('jump').value.trim();
    const offset = /^(?:0x[0-9a-f]+|[0-9]+)$/i.test(input) ? Number(input) : NaN;
    if (!Number.isSafeInteger(offset) || offset < 0 || offset >= totalLength() && !(offset === 0 && totalLength() === 0)) {
        status('Enter an offset inside the file (decimal or 0x hexadecimal).', true);
        return;
    }
    const side = offset < state.primary.length || !state.comparison ? 'primary' : 'comparison';
    lastDiff = lastSearch = null;
    selectOffset(offset, side).then(() => status('Jumped to ' + hex(offset) + '.')).catch(error => status(error.message, true));
};

function showTab(tab) {
    currentTab = tab;
    document.querySelectorAll('.tab').forEach(button => {
        const active = button.dataset.tab === tab;
        button.classList.toggle('active', active);
        button.setAttribute('aria-selected', String(active));
        $('tab-' + button.dataset.tab).hidden = !active;
    });
    if (tab === 'value') renderValues();
    analysis.setActive(tab === 'analysis');
    symbols.setActive(tab === 'structure');
    alignment.setActive(tab === 'diff');
    searchResults.setActive(tab === 'search');
    journal.setActive(tab === 'journal');
}
document.querySelectorAll('.tab').forEach(button => button.onclick = () => showTab(button.dataset.tab));

async function renderValues() {
    const version = ++valuesVersion;
    const file = selectedFile();
    const offset = range().start;
    $('value-location').textContent = (selection.side === 'primary' ? 'File A' : 'File B') + ' · ' + hex(offset);
    if (!file || offset >= file.length) { $('values').replaceChildren(); return; }
    try {
        const values = await rpc('values', { side: selection.side, offset, little: $('endian').value === 'little' });
        if (version !== valuesVersion) return;
        const list = $('values');
        const items = [];
        const add = (name, value) => {
            const row = element('div', 'value-pair');
            row.append(element('dt', '', name), element('dd', '', value));
            items.push(row);
        };
        for (const width of [1, 2, 4, 8]) {
            const value = values[width];
            add('UInt' + width * 8, value === null ? '—' : value.toString());
            add('Int' + width * 8, value === null ? '—' : BigInt.asIntN(width * 8, value).toString());
            if (width === 1) add('ASCII', value !== null && value >= 32n && value < 127n ? String.fromCharCode(Number(value)) : '—');
            if (width === 4 || width === 8) {
                let display = '—';
                if (value !== null) {
                    const view = new DataView(new ArrayBuffer(width));
                    if (width === 4) view.setUint32(0, Number(value));
                    else view.setBigUint64(0, value);
                    display = String(width === 4 ? view.getFloat32(0) : view.getFloat64(0));
                }
                add('Float' + width * 8, display);
            }
        }
        list.replaceChildren(...items);
    } catch (error) { status(error.message, true); }
}
$('endian').onchange = renderValues;

function renderStructure() {
    const host = $('structure-report');
    const side = $('structure-side').value;
    const report = side === 'primary' ? state.report : state.comparison?.report;
    if (!report) { host.replaceChildren(); return; }
    const summary = element('div', 'structure-summary');
    summary.append(element('strong', '', report.format), element('span', '', report.summary));
    const nodes = [summary];
    if (report.warnings.length) {
        const warning = element('div', 'warnings');
        for (const message of report.warnings) warning.append(element('p', '', message));
        nodes.push(warning);
    }
    function row(name, value, detail, offset, length, selectable) {
        const button = element('button', 'structure-row');
        const line = element('span', 'field-line');
        line.append(element('span', '', name), element('span', 'field-value', value));
        button.append(line);
        if (detail) button.append(element('small', '', detail));
        button.disabled = !selectable || length === 0;
        button.onclick = () => {
            if (busy) return;
            selectOffset(offset, side, false, offset + length - 1).catch(error => status(error.message, true));
        };
        return button;
    }
    if (report.fields.length) nodes.push(element('h3', 'subheading', 'Header fields'));
    for (const field of report.fields) nodes.push(row(field.name, field.value, hex(field.offset) + ' · ' + bytesLabel(field.length), field.offset, field.length, true));
    if (report.regions.length) nodes.push(element('h3', 'subheading', 'Regions'));
    for (const [index, region] of report.regions.entries()) {
        nodes.push(row(region.name, region.kind, (region.selectable ? hex(region.offset) + ' · ' + bytesLabel(region.length) : 'No selectable file bytes') + (region.detail ? ' · ' + region.detail : ''), region.offset, region.length, region.selectable));
        if (region.kind === 'Slice' && region.selectable) {
            const actions = element('div', 'address-actions');
            const open = element('button', 'button compact', 'Open ' + region.name + ' slice as B');
            const download = element('button', 'button compact', 'Download slice');
            open.onclick = () => action(async () => {
                if (journal.hasNotes('comparison') && !workspaces.isSaved() && !window.confirm('Replace file B and discard its current bookmarks?')) return;
                const next = await rpc('machSlice', { side, index }); journal.clearSide('comparison'); updateMetadata(next);
                $('structure-side').value = 'comparison';
                renderStructure();
                symbols.reset({ syncNative: true });
                await loadPage(false);
                status('Opened Mach-O slice as file B.');
            });
            download.onclick = () => action(async () => {
                const file = await rpc('machSlice', { side, index, download: true });
                downloadBytes(file.name, file.bytes);
            });
            actions.append(open, download);
            nodes.push(actions);
        }
    }
    if (!report.fields.length && !report.regions.length) nodes.push(element('p', 'small-note', 'Open the hex view and data inspector to explore raw bytes.'));
    host.replaceChildren(...nodes);
}
$('structure-side').onchange = () => { renderStructure(); symbols.reset({ syncNative: true }); };

function renderDiff() {
    const host = $('diff-report');
    if (!state.comparison) {
        host.replaceChildren(element('p', 'small-note', 'Open a second file to highlight changed bytes and navigate difference ranges.'));
        return;
    }
    const total = totalLength();
    const count = state.differences;
    const percent = total ? (100 * count / total).toFixed(2) : '0.00';
    const meter = element('div', 'diff-meter');
    const progress = document.createElement('progress');
    progress.max = Math.max(1, total);
    progress.value = count;
    progress.setAttribute('aria-label', 'Different bytes');
    meter.append(progress);
    host.replaceChildren(element('div', 'diff-total', count.toLocaleString('en-US')), element('p', 'small-note', 'Different offsets · ' + percent + '% of ' + bytesLabel(total)), meter,
        element('p', 'small-note', 'A: ' + bytesLabel(state.primary.length) + ' · B: ' + bytesLabel(state.comparison.length)));
}

async function navigateDiff(reverse) {
    await action(async () => {
        let run = await rpc('diff', { offset: lastDiff ?? selection.cursor, reverse, skipCurrent: lastDiff !== null });
        if (!run) run = await rpc('diff', { offset: reverse ? totalLength() - 1 : 0, reverse, skipCurrent: false });
        if (!run) { status('No differences found.'); return; }
        lastDiff = run.start;
        const side = run.start < state.primary.length ? 'primary' : 'comparison';
        await selectOffset(run.start, side, false, Math.min(run.end - 1, state[side].length - 1));
        showTab('diff');
        status('Difference ' + hex(run.start) + ' – ' + hex(run.end - 1) + ' · ' + bytesLabel(run.end - run.start));
    });
}
$('prev-diff').onclick = () => navigateDiff(true);
$('next-diff').onclick = () => navigateDiff(false);

async function find(reverse) {
    await action(async () => {
        const query = $('search').value;
        const mode = $('search-mode').value;
        const { needle, masks } = parseSearchPattern(query, mode);
        const side = currentTab === 'search' ? searchResults.currentSide() : selection.side;
        const length = state[side].length;
        const repeated = lastSearch && lastSearch.query === query && lastSearch.mode === mode && lastSearch.side === side;
        const start = side === selection.side ? range().start : reverse ? length : 0;
        const offset = repeated ? lastSearch.offset + (reverse ? -1 : 1) : start;
        let hit = await rpc('find', { needle, masks, offset, reverse, side });
        let wrapped = false;
        if (hit === NOT_FOUND) {
            hit = await rpc('find', { needle, masks, offset: reverse ? length : 0, reverse, side });
            wrapped = true;
        }
        if (hit === NOT_FOUND) { status('Pattern not found.'); return; }
        lastSearch = { query, mode, side, offset: hit };
        await selectOffset(hit, side, false, hit + needle.length - 1);
        status('Found at ' + hex(hit) + (wrapped ? ' · wrapped' : ''));
    });
}
$('search-form').onsubmit = event => { event.preventDefault(); find(false); };
$('find-prev').onclick = () => find(true);
$('search-mode').onchange = () => {
    $('search').placeholder = $('search-mode').value === 'hex' ? 'DE AD ?? B?' : 'Search UTF-8 text';
    lastSearch = null;
    searchResults.queryChanged();
};
$('search').addEventListener('input', () => {
    lastSearch = null;
    searchResults.queryChanged();
});
$('find-all').onclick = () => {
    searchResults.prepare(currentTab === 'search' ? searchResults.currentSide() : selection.side);
    showTab('search');
    searchResults.scan();
};

$('edit-mode').onchange = updateControls;
$('edit-form').onsubmit = event => {
    event.preventDefault();
    if (selection.side !== 'primary') return;
    action(async () => {
        const mode = $('edit-mode').value;
        const selected = range();
        const bytes = mode === 'delete' ? new Uint8Array() : parseHex($('patch').value);
        const removed = mode === 'insert' ? 0 : mode === 'overwrite' ? bytes.length : selected.length;
        if (removed > MAX_EDIT_BYTES) throw new Error('Each edit is limited to 1 MiB.');
        if (selected.start + removed > state.primary.length) throw new Error('Overwrite exceeds file length. Use Insert or Replace.');
        const next = await rpc('edit', { offset: selected.start, removed, bytes });
        updateMetadata(next, true);
        await loadPage(false);
        await selectOffset(selected.start, 'primary', false, selected.start + Math.max(0, bytes.length - 1));
        $('patch').value = '';
        status('Edit applied · ' + bytesLabel(removed) + ' removed, ' + bytesLabel(bytes.length) + ' written.');
    });
};
function history(direction) {
    return action(async () => {
        const next = await rpc(direction);
        updateMetadata(next, true);
        await loadPage(false);
        if (next.editOffset !== undefined) await selectOffset(next.editOffset, 'primary');
        status(direction === 'undo' ? 'Edit undone.' : 'Edit redone.');
    });
}
$('undo').onclick = () => history('undo');
$('redo').onclick = () => history('redo');
$('bookmark-selection').onclick = () => { showTab('journal'); journal.setMode('notes'); journal.begin(); };
$('copy').onclick = () => action(async () => {
    const selected = range();
    const bytes = await rpc('copy', { side: selection.side, offset: selected.start, length: selected.length });
    await navigator.clipboard.writeText(Array.from(bytes, byte => HEX[byte]).join(' '));
    status('Copied ' + bytesLabel(bytes.length) + ' as hex.');
});
function downloadBytes(name, bytes) {
    downloadBlob(name, new Blob([bytes], { type: 'application/octet-stream' }));
}

function downloadBlob(name, blob) {
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = name;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    status('Exported ' + name + ' · ' + bytesLabel(blob.size));
}

function exportFile(side) {
    return action(async () => {
        const { name, bytes } = await rpc('export', { side });
        downloadBytes(name, bytes);
    });
}
$('export').onclick = () => exportFile('primary');
$('export-b').onclick = () => exportFile('comparison');
$('create-bps').onclick = () => action(async () => {
    status('Generating BPS patch…');
    const { name, bytes } = await rpc('createBps', { reverse: $('bps-direction').value === 'reverse' });
    downloadBytes(name, bytes);
});
$('apply-bps').onclick = () => $('bps-file').click();
$('bps-file').onchange = event => {
    const file = event.target.files[0];
    event.target.value = '';
    if (!file) return;
    if (file.size > MAX_BPS_BYTES) { status('BPS patches are limited to 65 MiB.', true); return; }
    action(async () => {
        status('Verifying and applying ' + file.name + '…');
        if (journal.hasNotes('comparison') && !workspaces.isSaved() && !window.confirm('Replace file B and discard its current bookmarks?')) return;
        const next = await rpc('applyBps', { file }); journal.clearSide('comparison'); updateMetadata(next);
        await loadPage(false);
        showTab('diff');
        status('BPS patch verified. Result opened as file B.');
    });
};

document.addEventListener('keydown', event => {
    if (!(event.ctrlKey || event.metaKey)) return;
    const key = event.key.toLowerCase();
    if (key === 'o') { event.preventDefault(); if (!busy) $('file').click(); }
    else if (key === 'f' && state.primary) { event.preventDefault(); $('search').focus(); }
    else if (key === 's' && state.primary) { event.preventDefault(); $('export').click(); }
    else if (key === 'z' && state.primary && !['INPUT', 'TEXTAREA'].includes(event.target.tagName)) {
        event.preventDefault();
        (event.shiftKey ? $('redo') : $('undo')).click();
    }
});
try { document.documentElement.dataset.theme = localStorage.getItem('binarylab-theme') || 'dark'; } catch {}
$('theme').onclick = () => {
    const theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem('binarylab-theme', theme); } catch {}
};
