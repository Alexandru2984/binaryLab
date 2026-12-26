import { NOT_FOUND } from './engine.js';
import { parseSearchPattern, parseReplacement } from './patterns.js';

const PAGE_SIZE = 64;
const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).toUpperCase().padStart(2, '0'));

export function setupSearch({ rpc, getState, getBusy, getPatternInput, selectRange, applyReplacement, reportError, onHighlightChanged, element, hex, bytesLabel }) {
    const $ = id => document.getElementById(id);
    const sideSelect = $('match-side');
    const results = $('match-results');
    const planHost = $('replace-plan');
    let active = false;
    let mode = 'matches';
    let scanGeneration = 0;
    let planGeneration = 0;
    let loading = false;
    let planning = false;
    let pattern = null;
    let result = null;
    let pages = [0];
    let total = null;
    let next = NOT_FOUND;
    let plan = null;

    function notice(host, message, error = false) {
        $(host).textContent = message;
        $(host).classList.toggle('error', error);
    }

    function updateSummary() {
        const { text, mode: kind } = getPatternInput();
        const excerpt = text.length > 80 ? text.slice(0, 80) + '…' : text;
        $('search-summary').textContent = text ? (kind === 'hex' ? 'Hex · ' : 'UTF-8 · ') + excerpt : 'Enter a pattern in the Find toolbar.';
    }

    function updateControls() {
        const { primary, comparison } = getState();
        sideSelect.options[1].disabled = !comparison;
        if (!comparison) sideSelect.value = 'primary';
        const busy = getBusy();
        const available = !!getState()[sideSelect.value];
        sideSelect.disabled = busy || !primary;
        $('match-scan').disabled = busy || loading || !available;
        $('match-previous').disabled = busy || loading || pages.length <= 1;
        $('match-next').disabled = busy || loading || next === NOT_FOUND;
        $('match-pages').hidden = total === null || total <= PAGE_SIZE;
        $('match-page').textContent = total === null ? '' : 'Page ' + pages.length + ' / ' + Math.max(1, Math.ceil(total / PAGE_SIZE));
        const editable = !!primary && sideSelect.value === 'primary' && !busy;
        $('replace-mode').disabled = !editable || planning;
        $('replace-value').disabled = !editable || planning || $('replace-mode').value === 'delete';
        $('replace-preview').disabled = !editable || planning;
        $('replace-all').disabled = !editable || planning || !plan?.allowed;
    }

    function isHighlighted(side, offset) {
        if (!active || mode !== 'matches' || side !== sideSelect.value || !result || !pattern) return false;
        return result.offsets.some(start => offset >= start && offset < start + pattern.needle.length);
    }

    function clearMatches() {
        scanGeneration++;
        loading = false;
        pattern = null;
        result = null;
        pages = [0];
        total = null;
        next = NOT_FOUND;
        results.replaceChildren();
        notice('match-status', 'Scan the current pattern to list its matches.');
    }

    function clearPlan() {
        planGeneration++;
        planning = false;
        plan = null;
        planHost.replaceChildren();
        notice('replace-status', sideSelect.value === 'primary' ? 'Preview the replacement to check the affected ranges.' : 'Select File A to replace matches.');
    }

    function renderMatches(page, side) {
        const nodes = [];
        for (const [i, offset] of page.offsets.entries()) {
            const row = element('button', 'structure-row match-result');
            row.type = 'button';
            const title = element('span', 'field-line');
            title.append(element('strong', 'symbol-name', hex(offset)), element('span', 'field-value', bytesLabel(pattern.needle.length)));
            const bytes = page.previews.subarray(i * page.width, (i + 1) * page.width);
            const preview = Array.from(bytes, byte => HEX[byte]).join(' ') + (pattern.needle.length > page.width ? ' …' : '');
            row.append(title, element('small', 'match-preview', preview));
            row.onclick = () => selectRange(side, offset, pattern.needle.length).catch(reportError);
            nodes.push(row);
        }
        if (!nodes.length) nodes.push(element('p', 'small-note', 'No matching bytes.'));
        results.replaceChildren(...nodes);
    }

    async function requestPage() {
        if (!active || mode !== 'matches' || !pattern) return;
        const version = ++scanGeneration;
        const side = sideSelect.value;
        loading = true;
        next = NOT_FOUND;
        result = null;
        results.replaceChildren();
        notice('match-status', 'Scanning bytes…');
        updateControls();
        onHighlightChanged();
        try {
            const page = await rpc('matchPage', { side, ...pattern, from: pages.at(-1), countAll: total === null });
            if (version !== scanGeneration) return;
            if (total === null) total = page.total;
            next = page.next;
            result = page;
            renderMatches(page, side);
            notice('match-status', total.toLocaleString('en-US') + (total === 1 ? ' match' : ' matches') + ' · overlapping hits included');
            onHighlightChanged();
        } catch (error) {
            if (version === scanGeneration) notice('match-status', error.message, true);
        } finally {
            if (version === scanGeneration) {
                loading = false;
                updateControls();
            }
        }
    }

    async function scan() {
        if (!active || mode !== 'matches') return;
        clearMatches();
        clearPlan();
        updateSummary();
        try { const input = getPatternInput(); pattern = parseSearchPattern(input.text, input.mode); }
        catch (error) {
            notice('match-status', error.message, true);
            updateControls();
            onHighlightChanged();
            return;
        }
        await requestPage();
    }

    function changeMode(value) {
        if (loading) clearMatches();
        mode = value;
        for (const choice of document.querySelectorAll('[data-search-view]')) {
            const chosen = choice.dataset.searchView === mode;
            choice.classList.toggle('active', chosen);
            choice.setAttribute('aria-pressed', String(chosen));
        }
        $('match-panel').hidden = mode !== 'matches';
        $('replace-panel').hidden = mode !== 'replace';
        scanGeneration++;
        loading = false;
        clearPlan();
        updateControls();
        if (active) onHighlightChanged();
    }

    function prepare(side) {
        sideSelect.value = getState()[side] ? side : 'primary';
        clearMatches();
        changeMode('matches');
        updateSummary();
    }

    function reset() {
        const hadPattern = !!pattern;
        clearMatches();
        clearPlan();
        updateSummary();
        updateControls();
        if (active) {
            onHighlightChanged();
            if (mode === 'matches' && hadPattern) scan();
        }
    }

    function setActive(value) {
        if (active === value) return;
        active = value;
        if (!active) {
            if (loading) clearMatches();
            if (planning) clearPlan();
        }
        updateSummary();
        updateControls();
        onHighlightChanged();
    }

    function queryChanged() {
        clearMatches();
        clearPlan();
        updateSummary();
        updateControls();
        if (active) onHighlightChanged();
    }

    function renderPlan(value) {
        const metrics = element('dl', 'value-list');
        for (const [label, text] of [
            ['Matches', value.count.toLocaleString('en-US')],
            ['Remove', bytesLabel(value.removed)],
            ['Write', bytesLabel(value.inserted)],
            ['Result size', bytesLabel(value.resultLength)]
        ]) {
            const row = element('div', 'value-pair');
            row.append(element('dt', '', label), element('dd', '', text));
            metrics.append(row);
        }
        planHost.replaceChildren(metrics);
    }

    async function preview() {
        if (!active || mode !== 'replace' || sideSelect.value !== 'primary' || getBusy()) return;
        clearPlan();
        const version = ++planGeneration;
        planning = true;
        notice('replace-status', 'Calculating replacement…');
        updateControls();
        try {
            const input = getPatternInput();
            const compiled = parseSearchPattern(input.text, input.mode);
            const replacement = parseReplacement($('replace-value').value, $('replace-mode').value);
            const value = await rpc('replacementPlan', { ...compiled, replacement });
            if (version !== planGeneration) return;
            plan = value;
            renderPlan(value);
            notice('replace-status', value.allowed ? 'Ready to apply as one undoable edit.' : value.reason, !value.allowed);
        } catch (error) {
            if (version === planGeneration) notice('replace-status', error.message, true);
        } finally {
            if (version === planGeneration) {
                planning = false;
                updateControls();
            }
        }
    }

    document.querySelectorAll('[data-search-view]').forEach(button => {
        button.onclick = () => { if (mode !== button.dataset.searchView) changeMode(button.dataset.searchView); };
    });
    sideSelect.onchange = () => {
        clearMatches();
        clearPlan();
        updateControls();
        if (mode === 'matches') scan();
        else onHighlightChanged();
    };
    $('match-scan').onclick = () => scan();
    $('match-previous').onclick = () => {
        if (loading || pages.length <= 1) return;
        pages.pop();
        requestPage();
    };
    $('match-next').onclick = () => {
        if (loading || next === NOT_FOUND) return;
        pages.push(next);
        requestPage();
    };
    $('replace-mode').onchange = () => {
        $('replace-value').placeholder = $('replace-mode').value === 'text' ? 'Replacement text' : 'DE AD BE EF';
        clearPlan();
        updateControls();
    };
    $('replace-value').oninput = () => { clearPlan(); updateControls(); };
    $('replace-form').onsubmit = event => { event.preventDefault(); if (!planning) preview(); };
    $('replace-all').onclick = () => {
        if (plan?.allowed && !planning && !getBusy()) applyReplacement(plan.id).catch(reportError);
    };

    return { prepare, scan, reset, setActive, queryChanged, updateControls, isHighlighted, currentSide: () => sideSelect.value };
}
