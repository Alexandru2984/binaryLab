import { callGraphDot } from './native-call-graph.js';
import { renderCallGraph } from './native-call-graph-view.js';

const countLabel = (count, noun) => count.toLocaleString('en-US') + ' ' + noun + (count === 1 ? '' : 's');

const KIND_LABELS = {
    call: 'Direct call', branch: 'Branch', memory: 'Memory',
    indirect_call: 'Indirect call slot', indirect_jump: 'Indirect jump slot', unresolved_call: 'Unresolved indirect call', address: 'Address formation', page: 'Page address'
};

export function setupNativeIndex({ rpc, getSide, openCode, selectRange, downloadBytes, reportError, element, hex, bytesLabel, bookmarkRange }) {
    const $ = id => document.getElementById(id);
    const panel = $('native-index-panel');
    const results = $('native-index-results');
    const status = $('native-index-status');
    const queryStatus = $('native-index-query-status');
    let active = false;
    let generation = 0;
    let queryVersion = 0;
    let state = null;
    let running = false;
    let inFlight = false;
    let queryLoading = false;
    let autoBuild = false;
    let settings = { view: 'references', query: '', kind: 'all', from: 0 };
    let next = null;
    let graphReport = null;

    function button(label, action, className = 'button compact') {
        const node = element('button', className, label);
        node.type = 'button';
        node.onclick = action;
        return node;
    }

    function controls() {
        const unavailable = !state;
        $('native-index-build').disabled = unavailable || running || inFlight || !!state?.done;
        $('native-index-build').hidden = !!state?.done;
        $('native-index-pause').hidden = !!state?.done;
        $('native-index-build').textContent = state?.done ? (state.complete ? 'Index complete' : 'Index limit reached') : state?.scannedBytes ? 'Resume index' : 'Build index';
        $('native-index-pause').disabled = !running;
        $('native-index-search').disabled = unavailable || queryLoading;
        $('native-index-query').disabled = unavailable;
        const graph = settings.view === 'graph';
        $('native-index-kind').disabled = unavailable || settings.view !== 'references';
        $('native-index-kind').hidden = $('native-index-kind-label').hidden = graph;
        $('native-call-graph-tools').hidden = !graph;
        $('native-call-export').disabled = unavailable || queryLoading || !graphReport;
        $('native-call-direction').disabled = $('native-call-depth').disabled = unavailable || queryLoading;
        $('native-index-prev').parentElement.hidden = graph;
        $('native-index-prev').disabled = unavailable || queryLoading || settings.from === 0;
        $('native-index-next').disabled = unavailable || queryLoading || next === null;
        for (const choice of panel.querySelectorAll('[data-index-view]')) {
            choice.disabled = unavailable;
            const selected = choice.dataset.indexView === settings.view;
            choice.classList.toggle('active', selected);
            choice.setAttribute('aria-pressed', String(selected));
        }
        $('native-index-query-label').textContent = graph ? 'Root address or symbol' : settings.view === 'functions' ? 'Function address or symbol' : 'Target address or symbol';
    }

    function describeState() {
        status.classList.remove('error');
        if (!state) return;
        const description = state.complete ? 'Scan complete' : state.limit === 'references' ? 'Reference limit reached' : state.limit === 'bytes' ? 'Byte limit reached' : running ? 'Indexing executable code…' : inFlight ? 'Pausing after the current batch…' : state.scannedBytes ? 'Scan paused' : 'Ready to index';
        status.textContent = description + ' · ' + bytesLabel(state.scannedBytes) + ' / ' + bytesLabel(state.totalBytes) +
            ' · ' + countLabel(state.references, 'reference') + ' · ' + countLabel(state.functions, 'function candidate');
        const coverage = $('native-index-coverage');
        coverage.textContent = countLabel(state.decoded, 'decoded instruction') + ' · ' + countLabel(state.invalid, state.architecture === 'arm64' ? 'skipped invalid or unsupported byte' : 'skipped invalid byte') + (state.excludedBytes ? ' · ' + bytesLabel(state.excludedBytes) + ' excluded for overlapping mappings' : '') + (state.alignmentExcludedBytes ? ' · ' + bytesLabel(state.alignmentExcludedBytes) + ' excluded for ARM64 alignment' : '');
        const progress = $('native-index-progress');
        progress.max = Math.max(1, state.totalBytes);
        progress.value = state.scannedBytes;
        const warnings = [...new Set(state.warnings)];
        if (state.functionLimit) warnings.push('The function candidate limit was reached; reference indexing continues.');
        $('native-index-warnings').hidden = !warnings.length;
        $('native-index-warning-list').replaceChildren(...warnings.map(warning => element('p', 'small-note', warning)));
        controls();
    }

    function renderEntries(page) {
        const nodes = [];
        for (const entry of page.entries) {
            const row = element('div', 'native-block');
            if (settings.view === 'functions') {
                const record = button('', () => openCode(entry.address), 'structure-row');
                record.append(element('strong', 'symbol-name', entry.names.length ? entry.names.join(' / ') : entry.entry ? 'Entry point' : entry.extent ? 'Declared function' : entry.start ? 'Mach-O function start' : entry.prologue ? 'Frame prologue candidate' : 'Direct-call candidate'),
                    element('small', '', entry.address + ' · file ' + hex(entry.offset)),
                    element('small', '', [entry.entry ? 'Entry point' : '', entry.symbol ? 'Symbol' : '', entry.start ? 'LC_FUNCTION_STARTS' : '', entry.prologue ? 'Prologue pattern' : '', entry.extent ? entry.extent.source + ' · ' + bytesLabel(entry.extent.length) : '', countLabel(entry.calls, 'indexed direct call site')].filter(Boolean).join(' · ')));
                row.append(record, button('Find callers', () => showTarget(entry.address, 'call')), button('Open call graph', () => showGraph(entry.address)));
                if (!entry.extent) {
                    const validate = button('Validate candidate', async () => {
                        try { await rpc('nativeIndexValidate', { side: getSide(), address: BigInt(entry.address) }); await refresh(settings.from); }
                        catch (error) { reportError(error); }
                    });
                    validate.disabled = !state?.done; row.append(validate);
                    if (entry.inference?.status === 'return-bounded') row.append(button('Bookmark inferred body', () => bookmarkRange(getSide(), entry.offset, entry.inference.length, 'Function ' + entry.address)));
                    if (entry.inference) row.append(element('p', 'small-note', (entry.inference.status === 'return-bounded' ? 'Inferred return-bounded body' : 'Incomplete heuristic analysis') + ' · ' + bytesLabel(entry.inference.length) + ' · ' + entry.inference.instructions + ' instructions'));
                }
            } else {
                const record = button('', () => openCode(entry.source), 'structure-row');
                record.append(element('strong', '', KIND_LABELS[entry.kind] + (entry.inferred ? ' (inferred)' : '')),
                    element('small', '', 'From ' + entry.source + ' · file ' + hex(entry.offset) + ' · ' + entry.length + ' B'));
                row.append(record);
                const label = (entry.names.length ? entry.names.join(' / ') + ' · ' : '') + (entry.target ?? 'Unresolved runtime target');
                if (entry.target_executable && ['call', 'branch'].includes(entry.kind)) {
                    row.append(button('Open target ' + label, () => openCode(entry.target), 'button compact native-target'));
                } else if (entry.target_offset !== null) {
                    row.append(button('Select target ' + label, () => selectRange(getSide(), entry.target_offset, 1).catch(reportError), 'button compact native-target'));
                } else row.append(element('span', 'native-unmapped', label + (entry.target === null ? '' : ' · unmapped')));
            }
            nodes.push(row);
        }
        if (!nodes.length) nodes.push(element('p', 'small-note', 'No matches in the indexed coverage.'));
        results.replaceChildren(...nodes);
        const noun = settings.view === 'functions' ? 'function candidate' : 'reference';
        queryStatus.textContent = countLabel(page.total, noun) + (page.total ? ' · ' + (settings.from + 1) + '–' + (settings.from + page.entries.length) + ' shown' : '') + ' · based on ' + bytesLabel(page.scannedBytes) + ' scanned';
        queryStatus.classList.remove('error');
    }

    function showGraph(address) {
        settings = { view: 'graph', query: address, kind: 'all', from: 0 };
        $('native-index-query').value = address;
        refresh(0);
    }

    function renderGraph(response) {
        graphReport = response.graph;
        if (!graphReport) {
            queryStatus.textContent = response.rootCount ? countLabel(response.rootCount, 'matching root') + ' · choose an address' : 'Choose a mapped executable address or indexed symbol.';
            results.replaceChildren(...response.roots.map(root => button((root.names.join(' / ') || 'Function candidate') + ' · ' + root.address, () => showGraph(root.address), 'structure-row')));
            return;
        }
        const count = graphReport.counts;
        queryStatus.textContent = countLabel(graphReport.nodes.length, 'node') + ' · ' + countLabel(graphReport.edges.length, 'edge') +
            ' · ' + countLabel(count.unownedSites, 'unattributed call site') + ' across indexed coverage' +
            (graphReport.coverage.complete ? '' : ' · partial index') + (graphReport.graphLimit ? ' · graph edge limit reached' : '') +
            (graphReport.truncated ? ' · neighborhood limit reached' : '');
        results.replaceChildren(...renderCallGraph(graphReport, { element, button, focusRoot: showGraph, openCode,
            selectTarget: offset => selectRange(getSide(), offset, 1).catch(reportError), findCallSites: showTarget, hex }));
    }

    async function refresh(from = 0) {
        if (!active || !state) return;
        const version = generation;
        const request = ++queryVersion;
        settings.from = from;
        next = null;
        queryLoading = true;
        graphReport = null;
        if (settings.view === 'graph') results.replaceChildren();
        controls();
        queryStatus.textContent = 'Searching indexed coverage…';
        try {
            const graph = settings.view === 'graph';
            const page = graph ? await rpc('nativeCallGraphQuery', { side: getSide(), query: settings.query,
                direction: $('native-call-direction').value, depth: Number($('native-call-depth').value) }) : await rpc('nativeIndexQuery', { side: getSide(), ...settings });
            if (version !== generation || request !== queryVersion) return;
            if (graph) { queryStatus.classList.remove('error'); renderGraph(page); }
            else { next = page.next; renderEntries(page); }
        } catch (error) {
            if (version !== generation || request !== queryVersion) return;
            results.replaceChildren();
            queryStatus.textContent = error.message;
            queryStatus.classList.add('error');
        } finally {
            if (version === generation && request === queryVersion) { queryLoading = false; controls(); }
        }
    }

    async function build() {
        if (!active || !state || state.done || running || inFlight) return;
        const version = generation;
        running = true;
        inFlight = true;
        describeState();
        let failure = null;
        try {
            while (running && active && version === generation && !state.done) {
                const updated = await rpc('nativeIndexStep', { side: getSide() });
                if (version !== generation) return;
                state = updated;
                describeState();
                // Yield between bounded batches so the pause control and other
                // browser actions work even for a large executable.
                await new Promise(resolve => setTimeout(resolve, 0));
            }
        } catch (error) {
            if (version === generation) failure = error.message;
        } finally {
            if (version === generation) {
                running = inFlight = false;
                describeState();
                if (failure) { status.textContent = failure; status.classList.add('error'); }
                await refresh(0);
            }
        }
    }

    async function initialize() {
        const version = generation;
        status.textContent = 'Preparing executable index…';
        try {
            const current = await rpc('nativeIndexState', { side: getSide() });
            if (version !== generation) return;
            state = current;
            describeState();
            await refresh(0);
            if (version === generation && autoBuild && !state.done) {
                autoBuild = false;
                await build();
            }
        } catch (error) {
            if (version === generation) { status.textContent = error.message; status.classList.add('error'); }
        }
    }

    function showTarget(address, kind = 'all') {
        settings = { view: 'references', query: address, kind, from: 0 };
        $('native-index-query').value = address;
        $('native-index-kind').value = kind;
        autoBuild = true;
        if (active && state) {
            autoBuild = false;
            refresh(0);
            if (!state.done && !running && !inFlight) build();
        }
    }

    function stop() {
        generation++;
        queryVersion++;
        running = inFlight = queryLoading = false;
        state = null;
        graphReport = null;
        next = null;
        results.replaceChildren();
        status.textContent = '';
        queryStatus.textContent = '';
        $('native-index-coverage').textContent = '';
        $('native-index-progress').value = 0;
        $('native-index-warnings').hidden = true;
        controls();
    }

    $('native-index-build').onclick = build;
    $('native-index-pause').onclick = () => { running = false; describeState(); };
    $('native-index-form').onsubmit = event => {
        event.preventDefault();
        settings.query = $('native-index-query').value;
        settings.kind = $('native-index-kind').value;
        refresh(0);
    };
    $('native-index-kind').onchange = () => {
        settings.kind = $('native-index-kind').value;
        settings.query = $('native-index-query').value;
        refresh(0);
    };
    for (const choice of panel.querySelectorAll('[data-index-view]')) choice.onclick = () => {
        settings.view = choice.dataset.indexView;
        settings.query = $('native-index-query').value;
        refresh(0);
    };
    $('native-call-direction').onchange = $('native-call-depth').onchange = () => refresh(0);
    $('native-call-export').onclick = () => {
        if (!graphReport || queryLoading) return;
        const format = $('native-call-export-format').value;
        const text = format === 'json' ? JSON.stringify(graphReport, null, 2) + '\n' : callGraphDot(graphReport);
        downloadBytes('call-graph.' + format, new TextEncoder().encode(text));
    };
    $('native-index-prev').onclick = () => refresh(Math.max(0, settings.from - 64));
    $('native-index-next').onclick = () => { if (next !== null) refresh(next); };
    return {
        showTarget,
        workspaceState: () => ({ index: settings.view, query: settings.query, kind: settings.kind,
            direction: $('native-call-direction').value, depth: Number($('native-call-depth').value) }),
        restoreWorkspaceState(value) {
            settings = { view: value.index, query: value.query, kind: value.kind, from: 0 };
            $('native-index-query').value = value.query;
            $('native-index-kind').value = value.kind;
            $('native-call-direction').value = value.direction;
            $('native-call-depth').value = String(value.depth);
            controls();
        },
        reset() {
            active = false;
            stop();
            autoBuild = false;
            settings = { view: 'references', query: '', kind: 'all', from: 0 };
            $('native-index-query').value = '';
            $('native-index-kind').value = 'all';
        },
        setActive(value) {
            if (active === value) return;
            active = value;
            stop();
            if (active) initialize();
        }
    };
}
