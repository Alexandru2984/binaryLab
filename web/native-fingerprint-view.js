const PAGE_SIZE = 32;
const LABELS = { shared: 'Unique match', ambiguous: 'Ambiguous match', 'only-a': 'Only in A', 'only-b': 'Only in B' };
const count = value => value.toLocaleString('en-US');

export function setupNativeFingerprintView({ rpc, element, bytesLabel, downloadBytes, onPair, onAddress }) {
    const $ = id => document.getElementById(id);
    const panel = $('native-fingerprints');
    const status = $('native-fingerprint-status');
    const results = $('native-fingerprint-results');
    let available = false, busy = false, active = false;
    let generation = 0, request = 0;
    let state = null, running = false, inFlight = false, querying = false;
    let from = 0, next = null, pendingRefresh = false;

    function updateControls() {
        const blocked = !active || busy || !state;
        $('native-fingerprint-build').disabled = blocked || running || inFlight || state.done;
        $('native-fingerprint-pause').disabled = !running;
        const searching = blocked || running || inFlight || querying;
        for (const id of ['native-fingerprint-method', 'native-fingerprint-filter', 'native-fingerprint-query', 'native-fingerprint-search', 'native-fingerprint-export']) $(id).disabled = searching;
        $('native-fingerprint-prev').disabled = searching || from === 0;
        $('native-fingerprint-next').disabled = searching || next === null;
        for (const node of results.querySelectorAll('button')) node.disabled = searching;
    }

    function describeState() {
        if (!state) return;
        const total = state.a.total + state.b.total;
        const processed = state.a.processed + state.b.processed;
        $('native-fingerprint-progress').max = Math.max(1, total);
        $('native-fingerprint-progress').value = processed;
        $('native-fingerprint-build').textContent = state.done ? 'Catalog built' : processed ? 'Resume catalog' : 'Build catalog';
        status.classList.remove('error');
        status.textContent = !total ? 'No verified declared function bodies in either indexed catalog.' : state.done ? 'Catalog complete' : running ? 'Fingerprinting function bodies…' : inFlight ? 'Pausing after current batch…' : processed ? 'Catalog paused' : 'Ready to build catalog';
        const lines = [];
        for (const [label, side] of [['A', state.a], ['B', state.b]]) {
            const skipped = side.skippedSize + side.skippedBudget + side.skippedMapping + side.omitted;
            lines.push(element('p', 'small-note', `${label} · ${count(side.processed)}/${count(side.total)} bodies · ${count(side.exact)} exact · ${count(side.normalized)} normalized · ${bytesLabel(side.bytes)}${skipped ? ' · ' + count(skipped) + ' skipped' : ''}`));
            const unavailable = side.exact - side.normalized;
            if (unavailable) lines.push(element('p', 'small-note', `${label} · ${count(unavailable)} ${unavailable === 1 ? 'body has' : 'bodies have'} no complete, non-overlapping reachable decode.`));
        }
        $('native-fingerprint-coverage').replaceChildren(...lines);
        const warnings = [];
        for (const [label, side] of [['A', state.a], ['B', state.b]]) {
            for (const warning of side.warnings) warnings.push(`${label} · ${warning}`);
            if (side.skippedSize) warnings.push(`${label} · ${count(side.skippedSize)} bodies exceed 64 KiB.`);
            if (side.skippedBudget) warnings.push(`${label} · ${count(side.skippedBudget)} bodies exceed the remaining 64 MiB scan budget.`);
            if (side.skippedMapping) warnings.push(`${label} · ${count(side.skippedMapping)} bodies lack a usable executable mapping.`);
            if (side.omitted) warnings.push(`${label} · ${count(side.omitted)} bodies exceed the catalog limit.`);
        }
        $('native-fingerprint-warnings').hidden = !warnings.length;
        $('native-fingerprint-warning-list').replaceChildren(...warnings.map(value => element('p', 'small-note', value)));
        updateControls();
    }

    function button(label, action) {
        const node = element('button', 'button compact native-target', label);
        node.type = 'button';
        node.onclick = action;
        return node;
    }

    function render(page) {
        const nodes = [];
        for (const group of page.entries) {
            const row = element('div', 'native-block');
            row.append(element('strong', '', LABELS[group.kind] + ' · ' + count(group.aCount) + ' in A · ' + count(group.bCount) + ' in B'),
                element('small', 'native-fingerprint-hash', group.hash));
            const pair = element('div', 'native-diff-pair');
            for (const [label, members, total] of [['A', group.a, group.aCount], ['B', group.b, group.bCount]]) {
                const side = element('div', 'native-diff-side');
                side.append(element('strong', '', label));
                if (!members.length) side.append(element('small', '', '—'));
                for (const entry of members) {
                    side.append(element('small', '', (entry.names.join(' / ') || 'Unnamed function') + ' · ' + bytesLabel(entry.length)),
                        button('Use ' + label + ' ' + entry.address, () => onAddress(label, entry.address)));
                }
                if (total > members.length) side.append(element('small', '', count(total - members.length) + ' more in JSON export'));
                pair.append(side);
            }
            row.append(pair);
            if (group.kind === 'shared') row.append(button('Compare ' + group.a[0].address + ' ↔ ' + group.b[0].address, () => onPair(group.a[0].address, group.b[0].address)));
            nodes.push(row);
        }
        if (!nodes.length) nodes.push(element('p', 'small-note', 'No matching fingerprints in the processed coverage.'));
        results.replaceChildren(...nodes);
        $('native-fingerprint-query-status').textContent = `${count(page.total)} ${page.total === 1 ? 'group' : 'groups'} · ${count(page.counts.shared)} unique · ${count(page.counts.ambiguous)} ambiguous · ${count(page.counts['only-a'])} only A · ${count(page.counts['only-b'])} only B` +
            (page.total ? ` · ${count(from + 1)}–${count(from + page.entries.length)} shown` : '') + (page.coverage.done ? '' : ' · partial coverage');
    }

    async function refresh(start = 0) {
        if (!active || !state || running || inFlight) return;
        from = start;
        if (busy) { pendingRefresh = true; return; }
        pendingRefresh = false;
        const version = generation, id = ++request;
        next = null;
        querying = true;
        updateControls();
        try {
            const page = await rpc('nativeFingerprintQuery', { method: $('native-fingerprint-method').value,
                query: $('native-fingerprint-query').value, filter: $('native-fingerprint-filter').value, from });
            if (version !== generation || id !== request) return;
            next = page.next;
            render(page);
        } catch (error) {
            if (version === generation && id === request) { status.textContent = error.message; status.classList.add('error'); }
        } finally {
            if (version === generation && id === request) { querying = false; updateControls(); }
        }
    }

    async function build() {
        if (!active || !state || state.done || running || inFlight || busy) return;
        const version = generation;
        running = inFlight = true;
        request++;
        querying = false;
        results.replaceChildren();
        $('native-fingerprint-query-status').textContent = '';
        describeState();
        let failure = null;
        try {
            while (running && active && !busy && version === generation && !state.done) {
                const updated = await rpc('nativeFingerprintStep');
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
                await refresh();
                if (failure) { status.textContent = failure; status.classList.add('error'); }
            }
        }
    }

    async function initialize() {
        const version = generation;
        status.textContent = 'Reading verified function bounds…';
        try {
            const response = await rpc('nativeFingerprintState');
            if (version !== generation) return;
            state = response;
            describeState();
            await refresh();
        } catch (error) {
            if (version === generation) { status.textContent = error.message; status.classList.add('error'); }
        }
    }

    function stop() {
        generation++;
        request++;
        running = inFlight = querying = pendingRefresh = false;
        state = null;
        from = 0;
        next = null;
        results.replaceChildren();
        status.textContent = '';
        $('native-fingerprint-query-status').textContent = '';
        $('native-fingerprint-coverage').replaceChildren();
        $('native-fingerprint-progress').value = 0;
        $('native-fingerprint-warnings').hidden = true;
        updateControls();
    }

    function sync() {
        const value = available && panel.open;
        if (value !== active) {
            active = value;
            stop();
            if (active) initialize();
        }
        updateControls();
    }

    panel.ontoggle = sync;
    $('native-fingerprint-build').onclick = build;
    $('native-fingerprint-pause').onclick = () => { running = false; describeState(); };
    $('native-fingerprint-form').onsubmit = event => { event.preventDefault(); refresh(); };
    $('native-fingerprint-method').onchange = () => refresh();
    $('native-fingerprint-filter').onchange = () => refresh();
    $('native-fingerprint-prev').onclick = () => refresh(Math.max(0, from - PAGE_SIZE));
    $('native-fingerprint-next').onclick = () => { if (next !== null) refresh(next); };
    $('native-fingerprint-export').onclick = async () => {
        if (!active || !state || running || inFlight || busy) return;
        const version = generation;
        try {
            const report = await rpc('nativeFingerprintExport', { method: $('native-fingerprint-method').value });
            if (version === generation) downloadBytes('function-fingerprints-' + report.method + '.json', new TextEncoder().encode(JSON.stringify(report, null, 2) + '\n'));
        } catch (error) {
            if (version === generation) { status.textContent = error.message; status.classList.add('error'); }
        }
    };
    return {
        setContext(value, blocked) {
            available = value;
            busy = blocked;
            panel.hidden = !available;
            sync();
            if (pendingRefresh && !busy) refresh(from);
        },
        reset() { available = active = false; stop(); }
    };
}
