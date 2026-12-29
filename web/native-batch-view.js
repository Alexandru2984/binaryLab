const PAGE_SIZE = 32;
const LABELS = { identical: 'Identical body bytes', normalized: 'Address-normalized match', changed: 'Changed bodies',
    unverified: 'Unverified body', ambiguous: 'Ambiguous', 'only-a': 'Unmatched in A', 'only-b': 'Unmatched in B' };
const METHODS = { symbol: 'Symbol name', exact: 'Exact hash', normalized: 'Normalized hash', similarity: 'Instruction similarity' };
const count = value => value.toLocaleString('en-US');

export function setupNativeBatchView({ rpc, element, bytesLabel, downloadBytes, onPair, onAddress }) {
    const $ = id => document.getElementById(id);
    const panel = $('native-batch-diff'), results = $('native-batch-results');
    const status = $('native-batch-status'), queryStatus = $('native-batch-query-status');
    let active = false, available = false, busy = false;
    let generation = 0, request = 0;
    let state = null, running = false, inFlight = false, querying = false, exporting = false;
    let pendingRefresh = false, from = 0, next = null;

    function updateControls() {
        const blocked = !active || busy || !state;
        $('native-batch-build').disabled = blocked || running || inFlight || !!state?.done;
        $('native-batch-pause').disabled = !running;
        $('native-batch-report').hidden = !state?.done;
        const searching = blocked || !state?.done || running || inFlight || querying || exporting;
        for (const id of ['native-batch-filter', 'native-batch-method', 'native-batch-query', 'native-batch-search', 'native-batch-export', 'native-batch-export-format']) $(id).disabled = searching;
        $('native-batch-prev').disabled = searching || from === 0;
        $('native-batch-next').disabled = searching || next === null;
        for (const node of panel.querySelectorAll('#native-batch-results button, #native-batch-counts button')) node.disabled = searching;
    }

    function describeState() {
        if (!state) return;
        const { coverage } = state;
        const catalogTotal = coverage.a.total + coverage.b.total;
        const catalogProcessed = coverage.a.processed + coverage.b.processed;
        const processed = state.phase === 'catalog' ? catalogProcessed : state.similarityProcessed;
        const total = state.phase === 'catalog' ? catalogTotal : state.similarityTotal;
        $('native-batch-progress').max = Math.max(1, total);
        $('native-batch-progress').value = state.done && !total ? 1 : processed;
        $('native-batch-build').textContent = state.done ? 'Report built' : (catalogProcessed || state.phase === 'matching') ? 'Resume report' : 'Build report';
        status.classList.remove('error');
        status.textContent = state.done ? (state.comparisonLimit || state.candidateLimit ? 'Report ready · similarity searches limited' : 'Comparison complete') : running ? (state.phase === 'catalog' ? 'Fingerprinting function bodies…' : 'Matching function catalogs…') : inFlight ? 'Pausing after current batch…' : (catalogProcessed || state.phase === 'matching') ? 'Comparison paused' : 'Ready to build report';
        const lines = [], warnings = [];
        for (const [label, body] of [['A', coverage.a], ['B', coverage.b]]) {
            lines.push(element('p', 'small-note', `${label} · ${count(body.processed)}/${count(body.total)} bodies processed · ${count(body.exact)} exact · ${count(body.normalized)} normalized · ${count(body.similarityAvailable)} similarity features · ${bytesLabel(body.bytes)}`));
            for (const warning of body.warnings) warnings.push(label + ' · ' + warning);
            if (body.skippedSize + body.skippedBudget + body.skippedMapping + body.omitted) warnings.push(`${label} · ${count(body.skippedSize + body.skippedBudget + body.skippedMapping + body.omitted)} declared bodies outside scan limits or usable mappings.`);
            if (body.exact > body.normalized) warnings.push(`${label} · ${count(body.exact - body.normalized)} exact bodies have no complete, non-overlapping reachable decode.`);
            if (body.skippedFeatures) warnings.push(`${label} · ${count(body.skippedFeatures)} bodies exceed the similarity feature budget.`);
        }
        if (state.phase === 'matching') {
            lines.push(element('p', 'small-note', `${count(state.a)} indexed functions in A · ${count(state.b)} in B · ${count(state.similarityProcessed)}/${count(state.similarityTotal)} similarity candidates checked · ${count(state.comparisons)} ${state.comparisons === 1 ? 'score' : 'scores'} evaluated`));
            if (state.candidateLimit) warnings.push(`${count(state.candidateLimit)} candidate searches exceeded the per-function limit; automatic similarity matches involving those alternatives are withheld.`);
            if (state.comparisonLimit) warnings.push('Similarity comparison limit reached; automatic similarity matches are withheld for this report.');
            if (state.commonAnchors) warnings.push(`${count(state.commonAnchors)} common instruction anchors were excluded from candidate searches.`);
            if (state.noCandidates) warnings.push(`${count(state.noCandidates)} searched functions had no candidates under the sampled-anchor and size rules.`);
        }
        $('native-batch-coverage').replaceChildren(...lines);
        $('native-batch-warnings').hidden = !warnings.length;
        $('native-batch-warning-list').replaceChildren(...warnings.map(value => element('p', 'small-note', value)));
        updateControls();
    }

    function button(label, action, className = 'button compact native-target') {
        const node = element('button', className, label);
        node.type = 'button'; node.onclick = action;
        return node;
    }

    function render(page) {
        const summary = [];
        for (const [kind, label] of Object.entries(LABELS)) {
            const group = page.counts[kind];
            const node = button(label + ' · ' + count(group.groups), () => {
                $('native-batch-filter').value = $('native-batch-filter').value === kind ? 'all' : kind;
                refresh();
            }, 'button compact');
            node.setAttribute('aria-pressed', String($('native-batch-filter').value === kind));
            if (kind === 'ambiguous') node.title = count(group.a) + ' functions in A · ' + count(group.b) + ' in B';
            summary.push(node);
        }
        const moved = button('Moved addresses · ' + count(page.state.movedPairs), () => {
            $('native-batch-filter').value = $('native-batch-filter').value === 'moved' ? 'all' : 'moved';
            refresh();
        }, 'button compact');
        moved.setAttribute('aria-pressed', String($('native-batch-filter').value === 'moved'));
        summary.push(moved);
        $('native-batch-counts').replaceChildren(...summary);
        const nodes = [];
        for (const group of page.rows) {
            const row = element('div', 'native-block');
            row.append(element('strong', '', LABELS[group.kind] + (group.method ? ' · ' + METHODS[group.method] : '') +
                (group.similarity !== null ? ' · ' + group.similarity + '% instruction similarity' : '') + (group.method === 'similarity' ? ' (heuristic)' : '') + (group.moved ? ' · Moved address' : '')));
            const pair = element('div', 'native-diff-pair');
            for (const [label, members, total] of [['A', group.a, group.aCount], ['B', group.b, group.bCount]]) {
                const side = element('div', 'native-diff-side');
                side.append(element('strong', '', label + (total > 1 ? ' · ' + count(total) : '')));
                if (!members.length) side.append(element('small', '', '—'));
                for (const entry of members) {
                    side.append(element('small', '', (entry.names.join(' / ') || 'Unnamed function') + ' · ' + (entry.length === null ? 'No declared body' : bytesLabel(entry.length))),
                        button('Use ' + label + ' ' + entry.address, () => onAddress(label, entry.address)));
                }
                if (total > members.length) side.append(element('small', '', count(total - members.length) + ' more in export'));
                pair.append(side);
            }
            row.append(pair);
            if (group.method) row.append(button('Compare ' + group.a[0].address + ' ↔ ' + group.b[0].address, () => onPair(group.a[0].address, group.b[0].address)));
            for (const reason of group.evidence) row.append(element('small', 'native-fingerprint-hash', reason));
            if (group.evidenceCount > group.evidence.length) row.append(element('small', 'small-note', count(group.evidenceCount - group.evidence.length) + ' more evidence entries in export'));
            for (const conflict of group.conflicts) row.append(button('Other ' + METHODS[conflict.method] + ' evidence · ' + conflict.side.toUpperCase() + ' ' + conflict.address + (conflict.count > 1 ? ' and ' + count(conflict.count - 1) + ' more' : ''), () => onAddress(conflict.side.toUpperCase(), conflict.address)));
            if (group.conflictCount > group.conflicts.length) row.append(element('small', 'small-note', count(group.conflictCount - group.conflicts.length) + ' more conflicts in export'));
            for (const suggestion of group.suggestions) row.append(button('Inspect candidate ' + suggestion.a + ' ↔ ' + suggestion.b + ' · ' + suggestion.similarity + '%', () => onPair(suggestion.a, suggestion.b)));
            if (group.suggestionCount > group.suggestions.length) row.append(element('small', 'small-note', count(group.suggestionCount - group.suggestions.length) + ' more suggestions in export'));
            nodes.push(row);
        }
        if (!nodes.length) nodes.push(element('p', 'small-note', 'No results match the current filters.'));
        results.replaceChildren(...nodes);
        queryStatus.textContent = `${count(page.total)} ${page.total === 1 ? 'result' : 'results'}` + (page.total ? ` · ${count(from + 1)}–${count(from + page.rows.length)} shown` : '');
        queryStatus.classList.remove('error');
    }

    async function refresh(start = 0) {
        if (!active || !state?.done || running || inFlight) return;
        from = start;
        if (busy) { pendingRefresh = true; return; }
        pendingRefresh = false;
        const version = generation, id = ++request;
        next = null; querying = true;
        updateControls();
        try {
            const page = await rpc('nativeBatchQuery', { filter: $('native-batch-filter').value, method: $('native-batch-method').value,
                query: $('native-batch-query').value, from });
            if (version !== generation || id !== request) return;
            next = page.next;
            render(page);
        } catch (error) {
            if (version === generation && id === request) { queryStatus.textContent = error.message; queryStatus.classList.add('error'); }
        } finally {
            if (version === generation && id === request) { querying = false; updateControls(); }
        }
    }

    async function build() {
        if (!active || !state || state.done || running || inFlight || busy) return;
        const version = generation;
        running = inFlight = true;
        request++; querying = false;
        describeState();
        let failure = null;
        try {
            while (running && active && !busy && version === generation && !state.done) {
                const updated = await rpc('nativeBatchStep');
                if (version !== generation) return;
                state = updated;
                describeState();
                await new Promise(resolve => setTimeout(resolve, 0));
            }
        } catch (error) {
            if (version === generation) failure = error.message;
        } finally {
            if (version === generation) {
                running = inFlight = false;
                describeState();
                if (state.done) await refresh();
                if (failure) { status.textContent = failure; status.classList.add('error'); }
            }
        }
    }

    async function initialize() {
        const version = generation;
        status.textContent = 'Reading indexed function bounds…';
        try {
            const response = await rpc('nativeBatchState');
            if (version !== generation) return;
            state = response;
            describeState();
            if (state.done) await refresh();
        } catch (error) {
            if (version === generation) { status.textContent = error.message; status.classList.add('error'); }
        }
    }

    function stop() {
        generation++; request++;
        state = null;
        running = inFlight = querying = exporting = pendingRefresh = false;
        from = 0; next = null;
        results.replaceChildren(); $('native-batch-counts').replaceChildren();
        status.textContent = queryStatus.textContent = '';
        $('native-batch-coverage').replaceChildren();
        $('native-batch-progress').value = 0;
        $('native-batch-warnings').hidden = true;
        updateControls();
    }

    function sync() {
        const value = available && panel.open;
        if (value !== active) {
            active = value; stop();
            if (active) initialize();
        }
        updateControls();
    }

    panel.ontoggle = sync;
    $('native-batch-build').onclick = build;
    $('native-batch-pause').onclick = () => { running = false; describeState(); };
    $('native-batch-form').onsubmit = event => { event.preventDefault(); refresh(); };
    $('native-batch-filter').onchange = $('native-batch-method').onchange = () => refresh();
    $('native-batch-prev').onclick = () => refresh(Math.max(0, from - PAGE_SIZE));
    $('native-batch-next').onclick = () => { if (next !== null) refresh(next); };
    $('native-batch-export').onclick = async () => {
        if (!active || !state?.done || busy || exporting) return;
        const version = generation;
        exporting = true; updateControls();
        try {
            const report = await rpc('nativeBatchExport', { format: $('native-batch-export-format').value });
            if (version === generation) downloadBytes(report.name, report.bytes);
        } catch (error) {
            if (version === generation) { queryStatus.textContent = error.message; queryStatus.classList.add('error'); }
        } finally {
            if (version === generation) { exporting = false; updateControls(); }
        }
    };
    return {
        setContext(value, blocked) {
            available = value; busy = blocked; panel.hidden = !available;
            sync();
            if (pendingRefresh && !busy) refresh(from);
        },
        reset() { available = active = false; stop(); }
    };
}
