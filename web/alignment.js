import { MAX_EDIT_BYTES, MAX_FILE_BYTES } from './engine.js';

const PAGE_SIZE = 32;

function changeKind(hunk) {
    if (!hunk.a_length) return 'Insert';
    if (!hunk.b_length) return 'Delete';
    return 'Replace';
}

function previewLabel(bytes, total) {
    if (!total) return 'No bytes';
    const hex = Array.from(bytes, byte => byte.toString(16).toUpperCase().padStart(2, '0')).join(' ');
    return hex + (bytes.length < total ? ' …' : '');
}

export function setupAlignment({ rpc, getState, getBusy, selectRange, applyChange, reportError, onHighlightChanged, element, hex, bytesLabel, nativeComparison }) {
    const $ = id => document.getElementById(id);
    const status = $('alignment-status');
    const summary = $('alignment-summary');
    const list = $('alignment-list');
    const detail = $('alignment-detail');
    let active = false;
    let mode = 'offset';
    let report = null;
    let selected = -1;
    let page = 0;
    let generation = 0;
    let previewVersion = 0;
    let loading = false;

    const isAligned = () => active && mode === 'aligned';
    const hunk = () => report?.hunks[selected];

    function isHighlighted(side, offset) {
        const entry = hunk();
        if (!entry || !isAligned()) return false;
        const start = side === 'primary' ? entry.a_offset : entry.b_offset;
        const length = side === 'primary' ? entry.a_length : entry.b_length;
        return offset >= start && offset < start + length;
    }

    function notice(message, error = false) {
        status.textContent = message;
        status.classList.toggle('error', error);
    }

    function rangeLabel(offset, length) {
        return hex(offset) + ' · ' + bytesLabel(length);
    }

    function updateControls() {
        nativeComparison.updateControls();
        const entry = hunk();
        const unavailable = loading || getBusy() || !entry || !isAligned();
        $('alignment-jump-a').disabled = unavailable || !entry?.a_length;
        $('alignment-jump-b').disabled = unavailable || !entry?.b_length;
        let reason = '';
        if (entry && (entry.a_length > MAX_EDIT_BYTES || entry.b_length > MAX_EDIT_BYTES)) {
            reason = 'This change exceeds the 1 MiB edit limit.';
        } else if (entry && getState().primary.length - entry.a_length + entry.b_length > MAX_FILE_BYTES) {
            reason = 'The result would exceed the 64 MiB file limit.';
        }
        $('alignment-apply').disabled = unavailable || !!reason;
        $('alignment-edit-note').hidden = !reason;
        $('alignment-edit-note').textContent = reason;
        $('alignment-previous').disabled = unavailable || page === 0;
        $('alignment-next').disabled = unavailable || (page + 1) * PAGE_SIZE >= (report?.hunks.length ?? 0);
        $('alignment-pages').hidden = !report || report.hunks.length <= PAGE_SIZE;
        $('alignment-page').textContent = report ? 'Page ' + (page + 1) + ' / ' + Math.max(1, Math.ceil(report.hunks.length / PAGE_SIZE)) : '';
    }

    function renderSummary() {
        if (!report) { summary.replaceChildren(); return; }
        const { primary, comparison } = getState();
        const count = report.hunks.length;
        const counts = { Insert: 0, Delete: 0, Replace: 0 };
        for (const entry of report.hunks) counts[changeKind(entry)]++;
        const nodes = [element('div', 'diff-total alignment-total', count.toLocaleString('en-US')),
            element('p', 'small-note', (count === 1 ? 'Aligned change' : 'Aligned changes') + ' · ' + bytesLabel(report.matched) + ' matched'),
            element('p', 'small-note', counts.Insert + ' insert · ' + counts.Delete + ' delete · ' + counts.Replace + ' replace'),
            element('p', 'small-note', 'Changed ranges: A ' + bytesLabel(primary.length - report.matched) + ' · B ' + bytesLabel(comparison.length - report.matched))];
        if (report.limited) nodes.push(element('div', 'warnings', 'The alignment limit was reached. Remaining bytes were grouped into the final change.'));
        if (!count) nodes.push(element('p', 'small-note', 'Files are identical.'));
        summary.replaceChildren(...nodes);
    }

    function renderList() {
        const first = page * PAGE_SIZE;
        const nodes = [];
        for (let index = first; index < Math.min(first + PAGE_SIZE, report?.hunks.length ?? 0); index++) {
            const entry = report.hunks[index];
            const kind = changeKind(entry);
            const button = element('button', 'alignment-hunk' + (index === selected ? ' active' : ''));
            button.type = 'button';
            button.dataset.changeIndex = index;
            button.setAttribute('aria-pressed', String(index === selected));
            const heading = element('span', 'alignment-hunk-heading');
            heading.append(element('strong', 'alignment-kind ' + kind.toLowerCase(), kind), element('small', '', '#' + (index + 1)));
            button.append(heading,
                element('small', '', 'A ' + rangeLabel(entry.a_offset, entry.a_length)),
                element('small', '', 'B ' + rangeLabel(entry.b_offset, entry.b_length)));
            button.onclick = () => {
                if (!getBusy() && selected !== index) select(index);
            };
            nodes.push(button);
        }
        list.replaceChildren(...nodes);
        updateControls();
    }

    async function select(index) {
        selected = index;
        renderList();
        const entry = hunk();
        const version = ++previewVersion;
        detail.hidden = !entry;
        onHighlightChanged();
        if (!entry) return;
        $('alignment-selection-title').textContent = changeKind(entry) + ' · change ' + (index + 1);
        $('alignment-a-range').textContent = rangeLabel(entry.a_offset, entry.a_length);
        $('alignment-b-range').textContent = rangeLabel(entry.b_offset, entry.b_length);
        $('alignment-a-preview').textContent = entry.a_length ? 'Reading bytes…' : 'No bytes';
        $('alignment-b-preview').textContent = entry.b_length ? 'Reading bytes…' : 'No bytes';
        const id = report.id;
        try {
            const preview = await rpc('alignmentPreview', { id, index });
            if (version !== previewVersion || report?.id !== id) return;
            $('alignment-a-preview').textContent = previewLabel(preview.a, entry.a_length);
            $('alignment-b-preview').textContent = previewLabel(preview.b, entry.b_length);
        } catch (error) {
            if (version === previewVersion && report?.id === id) notice(error.message, true);
        }
    }

    async function refresh() {
        if (!isAligned()) return;
        const version = ++generation;
        if (!getState().comparison) {
            report = null;
            selected = -1;
            notice('Open a second file to align their changes.');
            summary.replaceChildren();
            list.replaceChildren();
            detail.hidden = true;
            updateControls();
            return;
        }
        loading = true;
        notice('Aligning file contents…');
        updateControls();
        try {
            const next = await rpc('alignment');
            if (version !== generation) return;
            const changed = report?.id !== next.id;
            report = next;
            if (changed) {
                page = 0;
                selected = next.hunks.length ? 0 : -1;
            }
            renderSummary();
            notice('');
            select(selected);
        } catch (error) {
            if (version === generation) notice(error.message, true);
        } finally {
            if (version === generation) {
                loading = false;
                updateControls();
            }
        }
    }

    function reset({ preserveCode = false } = {}) {
        nativeComparison.reset({ preserve: preserveCode });
        generation++;
        previewVersion++;
        report = null;
        selected = -1;
        page = 0;
        loading = false;
        summary.replaceChildren();
        list.replaceChildren();
        detail.hidden = true;
        updateControls();
        if (isAligned()) onHighlightChanged();
        refresh();
    }

    function setActive(value) {
        if (active === value) return;
        const wasAligned = isAligned();
        active = value;
        nativeComparison.setActive(active && mode === 'code');
        generation++;
        previewVersion++;
        loading = false;
        if (wasAligned || isAligned()) onHighlightChanged();
        if (active) refresh();
        else updateControls();
    }

    document.querySelectorAll('[data-compare-view]').forEach(button => {
        button.onclick = () => {
            if (button.dataset.compareView === mode) return;
            mode = button.dataset.compareView;
            for (const choice of document.querySelectorAll('[data-compare-view]')) {
                const chosen = choice.dataset.compareView === mode;
                choice.classList.toggle('active', chosen);
                choice.setAttribute('aria-pressed', String(chosen));
            }
            $('offset-comparison').hidden = mode !== 'offset';
            $('aligned-comparison').hidden = mode !== 'aligned';
            $('native-comparison').hidden = mode !== 'code';
            $('bps-comparison-controls').hidden = mode === 'code';
            nativeComparison.setActive(active && mode === 'code');
            generation++;
            previewVersion++;
            loading = false;
            onHighlightChanged();
            refresh();
        };
    });
    $('alignment-jump-a').onclick = () => {
        const entry = hunk();
        if (entry?.a_length) selectRange('primary', entry.a_offset, entry.a_length).catch(reportError);
    };
    $('alignment-jump-b').onclick = () => {
        const entry = hunk();
        if (entry?.b_length) selectRange('comparison', entry.b_offset, entry.b_length).catch(reportError);
    };
    $('alignment-apply').onclick = () => {
        if (report && hunk()) applyChange(report.id, selected).catch(reportError);
    };
    $('alignment-previous').onclick = () => {
        if (page > 0) { page--; select(page * PAGE_SIZE); }
    };
    $('alignment-next').onclick = () => {
        if ((page + 1) * PAGE_SIZE < (report?.hunks.length ?? 0)) { page++; select(page * PAGE_SIZE); }
    };

    return { reset, setActive, isAligned, isHighlighted, updateControls };
}
