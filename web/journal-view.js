import { MAX_JOURNAL_PATCH_BYTES } from './patch-journal.js';

export function setupJournal({ rpc, getState, getSelection, getBusy, selectRange, downloadBytes, element, hex, bytesLabel, reportError, onNotesChanged, onHighlightChanged, applyPatch }) {
    const $ = id => document.getElementById(id);
    let notes = [], editing = null, anchor = null;
    const dirtySides = new Set();
    let active = false, mode = 'notes', version = 0, staged = null, patchLoading = false;
    let ranges = { primary: [], comparison: [] };
    const fileLabel = side => side === 'primary' ? 'A' : 'B';
    const revision = side => side === 'primary' ? getState().revision ?? 0 : 0;
    const backed = note => !!getState()[note.side] && note.offset + note.length <= getState()[note.side].length;
    const current = note => backed(note) && note.revision === revision(note.side);
    const button = (label, callback) => { const node = element('button', 'button compact', label); node.type = 'button'; node.onclick = callback; return node; };

    function updateRanges() {
        for (const side of ['primary', 'comparison']) {
            const intervals = notes.filter(note => note.side === side && current(note)).map(note => ({ start: note.offset, end: note.offset + note.length })).sort((a, b) => a.start - b.start);
            const merged = [];
            for (const interval of intervals) {
                const last = merged.at(-1);
                if (last && interval.start <= last.end) last.end = Math.max(last.end, interval.end);
                else merged.push(interval);
            }
            ranges[side] = merged;
        }
    }
    function isMarked(side, offset) {
        const items = ranges[side];
        let low = 0, high = items.length;
        while (low < high) { const mid = Math.floor((low + high) / 2); if (items[mid].end <= offset) low = mid + 1; else high = mid; }
        return !!items[low] && items[low].start <= offset;
    }
    function changed(...sides) { for (const side of sides) dirtySides.add(side); updateRanges(); renderNotes(); onNotesChanged(); onHighlightChanged(); }
    function anchorFromSelection() {
        const selected = getSelection();
        return selected.length ? { side: selected.side, offset: selected.start, length: selected.length, revision: revision(selected.side) } : null;
    }
    function renderAnchor() {
        $('note-location').textContent = anchor ? 'File ' + fileLabel(anchor.side) + ' · ' + hex(anchor.offset) + ' · ' + bytesLabel(anchor.length) : 'Select bytes to place a bookmark.';
        $('note-save').disabled = !anchor || getBusy();
        $('note-cancel').hidden = !editing && !anchor;
    }
    function begin(note = null) {
        editing = note?.id ?? null; anchor = note ? { side: note.side, offset: note.offset, length: note.length, revision: note.revision } : anchorFromSelection();
        $('note-title').value = note?.title ?? (anchor ? 'Bookmark ' + hex(anchor.offset) : '');
        $('note-text').value = note?.text ?? ''; $('note-tag').value = note?.tag ?? ''; renderAnchor();
    }
    function renderNotes() {
        const query = $('note-query').value.toLowerCase(), side = $('note-side').value;
        const items = notes.filter(note => (side === 'all' || side === note.side) && [note.title, note.text, note.tag, hex(note.offset)].some(value => value.toLowerCase().includes(query)));
        const nodes = items.map(note => {
            const row = element('div', 'native-block');
            const heading = element('div', 'field-line');
            heading.append(element('strong', 'symbol-name', note.title), element('span', 'field-value', 'File ' + fileLabel(note.side)));
            row.append(heading, element('small', 'small-note', hex(note.offset) + ' · ' + bytesLabel(note.length) + (note.tag ? ' · ' + note.tag : '')));
            if (note.text) row.append(element('p', 'journal-note-text', note.text));
            if (!current(note)) row.append(element('p', 'small-note', backed(note) ? 'File edited since placement; verify this fixed offset.' : 'Range is outside the current file. Reposition or remove it.'));
            const actions = element('div', 'address-actions');
            const jump = button('Jump', () => selectRange(note.side, note.offset, note.length).catch(reportError)); jump.disabled = !backed(note);
            actions.append(jump, button('Edit', () => begin(note)), button('Delete', () => { notes = notes.filter(item => item.id !== note.id); if (editing === note.id) begin(); changed(note.side); }));
            row.append(actions); return row;
        });
        if (!nodes.length) nodes.push(element('p', 'small-note', 'No matching bookmarks. Select bytes to add one.'));
        $('note-list').replaceChildren(...nodes); $('note-count').textContent = items.length + ' / ' + notes.length + ' bookmarks'; renderAnchor();
    }
    function clearSide(side) {
        notes = notes.filter(note => note.side !== side);
        dirtySides.delete(side);
        if (anchor?.side === side) { editing = null; anchor = null; $('note-title').value = $('note-text').value = $('note-tag').value = ''; }
        updateRanges(); renderNotes();
    }
    $('note-place').onclick = () => { anchor = anchorFromSelection(); renderAnchor(); };
    $('note-new').onclick = () => begin(); $('note-cancel').onclick = () => { editing = null; anchor = null; $('note-title').value = $('note-text').value = $('note-tag').value = ''; renderAnchor(); };
    $('note-form').onsubmit = event => {
        event.preventDefault();
        if (!anchor || getBusy()) return;
        if (!editing && notes.length >= 1024) { reportError(new Error('The workspace bookmark limit has been reached.')); return; }
        const title = $('note-title').value.trim();
        if (!title) { reportError(new Error('Enter a bookmark title.')); return; }
        const item = { id: editing ?? crypto.randomUUID(), ...anchor, title, text: $('note-text').value, tag: $('note-tag').value.trim() };
        const previous = notes.find(note => note.id === editing);
        if (editing) notes = notes.map(note => note.id === editing ? item : note); else notes.push(item);
        $('note-cancel').click(); changed(item.side, ...(previous ? [previous.side] : []));
    };
    $('note-query').oninput = $('note-side').onchange = renderNotes;

    function patchControls() {
        $('patch-journal-import').disabled = patchLoading || getBusy() || !getState().primary;
        $('patch-journal-apply').disabled = patchLoading || getBusy() || !staged?.allowed;
    }
    function renderStaged(info) {
        staged = info;
        const host = $('patch-journal-preview');
        host.replaceChildren();
        if (info) host.append(element('strong', '', 'Staged edit · ' + hex(info.offset)), element('p', 'small-note', info.count + ' site(s) · remove ' + bytesLabel(info.removed) + ' · write ' + bytesLabel(info.inserted) + ' · result ' + bytesLabel(info.resultLength)),
            element('p', 'small-note', 'Before: ' + (info.before || '(empty)')), element('p', 'small-note', 'After: ' + (info.after || '(empty)')), element('p', info.allowed ? 'small-note' : 'error', info.allowed ? (info.removed ? 'Expected bytes match. Ready to apply.' : 'Insertion at the recorded offset. Ready to apply.') : info.reason));
        patchControls();
    }
    async function stage(action, params) {
        if (patchLoading || getBusy()) return;
        const current = ++version; patchLoading = true; renderStaged(null);
        try { const info = await rpc(action, params); if (current === version) renderStaged(info); }
        catch (error) { if (current === version) reportError(error); }
        finally { if (current === version) { patchLoading = false; patchControls(); } }
    }
    async function refreshPatches() {
        if (!active || mode !== 'patches' || !getState().primary) return;
        const current = ++version; patchLoading = true; patchControls();
        try {
            const entries = await rpc('patchJournal');
            if (current !== version) return;
            const nodes = entries.map(entry => {
                const row = element('div', 'native-block');
                row.append(element('strong', 'symbol-name', 'Edit ' + entry.revision + ' · ' + (entry.applied ? 'Applied' : 'Undone')), element('small', 'small-note', hex(entry.offset) + ' · ' + entry.count + ' site(s) · ' + bytesLabel(entry.removed) + ' → ' + bytesLabel(entry.inserted)),
                    element('p', 'small-note', 'Before: ' + (entry.before || '(empty)')), element('p', 'small-note', 'After: ' + (entry.after || '(empty)')));
                const actions = element('div', 'address-actions');
                actions.append(button('Stage edit', () => stage('patchStage', { revision: entry.revision })), button('Export edit', async () => { try { const file = await rpc('patchExport', { revision: entry.revision }); downloadBytes(file.name, file.bytes); } catch (error) { reportError(error); } }));
                row.append(actions); return row;
            });
            if (!nodes.length) nodes.push(element('p', 'small-note', 'No edits retained in the journal.'));
            $('patch-journal-list').replaceChildren(...nodes);
        } catch (error) { if (current === version) reportError(error); }
        finally { if (current === version) { patchLoading = false; patchControls(); } }
    }
    $('patch-journal-import').onclick = () => $('patch-journal-file').click();
    $('patch-journal-file').onchange = event => {
        const file = event.target.files[0]; event.target.value = ''; if (!file) return;
        if (file.size > MAX_JOURNAL_PATCH_BYTES) { reportError(new Error('Portable edits are limited to 5 MiB.')); return; }
        stage('patchImport', { file });
    };
    $('patch-journal-apply').onclick = () => { if (staged?.allowed && !getBusy()) applyPatch(staged.id); };
    function setMode(value) {
        mode = value; version++; patchLoading = false;
        for (const node of document.querySelectorAll('[data-journal-view]')) { const selected = node.dataset.journalView === mode; node.classList.toggle('active', selected); node.setAttribute('aria-pressed', String(selected)); }
        $('journal-notes').hidden = mode !== 'notes'; $('journal-patches').hidden = mode !== 'patches';
        if (mode === 'notes') renderNotes(); else refreshPatches();
    }
    for (const node of document.querySelectorAll('[data-journal-view]')) node.onclick = () => setMode(node.dataset.journalView);
    return { isMarked, clearSide, begin, setMode, getMode: () => mode, hasNotes: side => notes.some(note => note.side === side), hasUnsaved: () => dirtySides.size > 0,
        snapshot: () => notes.map(note => ({ ...note })), restore(value) { notes = value.map(note => ({ ...note })); dirtySides.clear(); $('note-cancel').click(); updateRanges(); renderNotes(); },
        markSaved() { dirtySides.clear(); },
        setActive(value) { active = value; version++; patchLoading = false; if (active) setMode(mode); },
        updateControls() { renderAnchor(); patchControls(); },
        reset() { version++; patchLoading = false; renderStaged(null); updateRanges(); if (active) { if (mode === 'notes') renderNotes(); else refreshPatches(); } }
    };
}
