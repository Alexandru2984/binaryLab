import { parseAddress } from './addresses.js';
import { nativeAddressForOffset, nativeStartAddress, nativeArchitectureLabel } from './native-engine.js';
import { NATIVE_DIFF_LABELS, nativeComparisonText } from './native-compare.js';
import { setupNativeFingerprintView } from './native-fingerprint-view.js';
import { setupNativeBatchView } from './native-batch-view.js';

const PAGE_SIZE = 32;
const PAIR_LABELS = { shared: 'Unique pair', 'only-a': 'Only in A', 'only-b': 'Only in B', ambiguous: 'Ambiguous' };
const REASONS = { complete: 'Reachable paths explored', end: 'Range end', limit: 'Instruction limit', invalid: 'Invalid instruction', truncated: 'Truncated instruction', unsupported: 'Unsupported instruction' };

export function setupNativeComparison({ rpc, getState, getSelection, getBusy, selectRange, downloadBytes, reportError, element, hex, bytesLabel, setNativeArchitecture }) {
    const $ = id => document.getElementById(id);
    const aInput = $('native-diff-a'), bInput = $('native-diff-b');
    const status = $('native-diff-status');
    const pairStatus = $('native-pairs-status');
    const results = $('native-diff-rows');
    let active = false;
    let generation = 0;
    let pairGeneration = 0;
    let layouts = null;
    let report = null;
    let loading = false;
    let pairLoading = false;
    let pairNext = null;
    let pairFrom = 0;
    let rowPage = 0;
    let filtered = [];
    let pendingCompare = false;
    const fingerprints = setupNativeFingerprintView({ rpc, element, bytesLabel, downloadBytes,
        onPair(a, b) { aInput.value = a; bInput.value = b; $('native-diff-mode').value = 'auto'; compare(); },
        onAddress(side, address) { (side === 'A' ? aInput : bInput).value = address; }
    });

    const batch = setupNativeBatchView({ rpc, element, bytesLabel, downloadBytes,
        onPair(a, b) { aInput.value = a; bInput.value = b; $('native-diff-mode').value = 'auto'; compare(); },
        onAddress(side, address) { (side === 'A' ? aInput : bInput).value = address; }
    });
    for (const [first, second] of [['native-fingerprints', 'native-batch-diff'], ['native-batch-diff', 'native-fingerprints']]) {
        $(first).addEventListener('toggle', () => { if ($(first).open) $(second).open = false; });
    }

    function button(label, action, className = 'button compact') {
        const node = element('button', className, label);
        node.type = 'button';
        node.onclick = action;
        return node;
    }

    function notice(message, error = false) {
        status.textContent = message;
        status.classList.toggle('error', error);
    }

    function pairsNotice(message, error = false) {
        pairStatus.textContent = message;
        pairStatus.classList.toggle('error', error);
    }

    function compatible() { return !!(layouts?.a.supported && layouts.b.supported && layouts.a.architecture === layouts.b.architecture); }

    function updateControls() {
        const ready = compatible();
        $('native-diff-architectures').hidden = !(layouts?.a.raw || layouts?.b.raw);
        for (const [label, layout] of [['a', layouts?.a], ['b', layouts?.b]]) {
            const select = $('native-diff-arch-' + label);
            select.hidden = $('native-diff-arch-' + label + '-label').hidden = !layout?.raw;
            select.disabled = !layout?.raw || loading || getBusy();
            if (layout?.raw) select.value = layout.architecture;
        }
        const unavailable = !ready || loading || getBusy();
        aInput.disabled = bInput.disabled = unavailable;
        for (const id of ['native-diff-selected-a', 'native-diff-selected-b', 'native-diff-mode', 'native-diff-entry', 'native-diff-compare']) $(id).disabled = unavailable;
        $('native-pairs').hidden = !ready;
        fingerprints.setContext(active && ready, unavailable);
        batch.setContext(active && ready, unavailable);
        $('native-pairs-search').disabled = unavailable || pairLoading;
        $('native-pairs-prev').disabled = unavailable || pairLoading || pairFrom === 0;
        $('native-pairs-next').disabled = unavailable || pairLoading || pairNext === null;
        $('native-diff-report').hidden = !report;
        $('native-diff-filter').disabled = unavailable || !report;
        $('native-diff-export-format').disabled = $('native-diff-export').disabled = unavailable || !report;
        $('native-diff-prev').disabled = unavailable || rowPage === 0;
        $('native-diff-next').disabled = unavailable || (rowPage + 1) * PAGE_SIZE >= filtered.length;
        if (pendingCompare && active && !unavailable) {
            pendingCompare = false;
            compare();
        }
    }

    function renderSummary() {
        const summary = [];
        for (const [label, page, name] of [['A', report.a, report.files.a], ['B', report.b, report.files.b]]) {
            const section = element('div', 'native-diff-side');
            section.append(element('strong', '', label + ' · ' + name), element('small', '', nativeArchitectureLabel(page.architecture) + ' · ' + page.start),
                element('small', '', (page.mode === 'function' ? 'Declared body' : page.mode === 'reachable' ? 'Reachable paths' : 'Linear sweep') + ' · ' + page.instructions.length + ' instructions'),
                element('small', '', page.extent ? page.extent.source + ' · ' + bytesLabel(page.extent.length) : 'No verified declared body'),
                element('small', '', REASONS[page.reason] ?? page.reason));
            summary.push(section);
        }
        $('native-diff-summary').replaceChildren(...summary);
        $('native-diff-counts').textContent = Object.entries(report.counts).map(([kind, count]) => NATIVE_DIFF_LABELS[kind] + ' ' + count.toLocaleString('en-US')).join(' · ');
        const messages = [...report.a.warnings.map(value => 'A · ' + value), ...report.b.warnings.map(value => 'B · ' + value)];
        $('native-diff-warnings').hidden = !messages.length;
        $('native-diff-warning-list').replaceChildren(...messages.map(value => element('p', 'small-note', value)));
    }

    function instructionCell(page, index, side) {
        const instruction = index === null ? null : page.instructions[index];
        const label = side === 'primary' ? 'A' : 'B';
        if (!instruction) return element('div', 'native-diff-empty', label + ' —');
        const record = button('', () => selectRange(side, instruction.file_offset, instruction.length).catch(reportError), 'native-diff-insn structure-row');
        if (instruction.symbols?.length) record.append(element('strong', 'native-symbol-label', instruction.symbols.join(' / ')));
        record.append(element('small', '', label + ' · ' + instruction.address + ' · ' + hex(instruction.file_offset)),
            element('small', '', instruction.bytes), element('span', 'wasm-mnemonic', instruction.text));
        for (const ref of instruction.references) {
            const label = ref.kind + (ref.inferred ? ' (inferred)' : '') + ' ' + ref.address + (ref.symbols?.length ? ' · ' + ref.symbols.join(' / ') : '') +
                (ref.preview ? ' · ' + JSON.stringify(ref.preview.text) : '');
            record.append(element('small', 'native-diff-reference', label));
        }
        return record;
    }

    function renderRows() {
        if (!report) return;
        const filter = $('native-diff-filter').value;
        filtered = report.rows.filter(row => filter === 'all' || (filter === 'changes' ? row.kind !== 'identical' : row.kind === filter));
        const start = rowPage * PAGE_SIZE;
        const rows = filtered.slice(start, start + PAGE_SIZE).map(row => {
            const node = element('div', 'native-diff-row');
            node.dataset.kind = row.kind;
            node.append(element('strong', 'native-diff-kind', NATIVE_DIFF_LABELS[row.kind]),
                element('small', 'native-diff-reasons', (row.kind === 'identical' ? [] : row.references).join(' · ')));
            const pair = element('div', 'native-diff-pair');
            pair.append(instructionCell(report.a, row.a, 'primary'), instructionCell(report.b, row.b, 'comparison'));
            node.append(pair);
            return node;
        });
        if (!rows.length) rows.push(element('p', 'small-note', 'No rows match this filter.'));
        results.replaceChildren(...rows);
        $('native-diff-page').textContent = filtered.length.toLocaleString('en-US') + ' rows' + (filtered.length ? ' · ' + (start + 1) + '–' + (start + rows.length) + ' shown' : '');
        updateControls();
    }

    async function compare() {
        if (!active || loading || getBusy() || !compatible()) return;
        let aAddress, bAddress;
        try { aAddress = parseAddress(aInput.value); bAddress = parseAddress(bInput.value); }
        catch (error) { notice(error.message, true); return; }
        const version = ++generation;
        pairGeneration++;
        pairLoading = false;
        const mode = $('native-diff-mode').value;
        loading = true;
        pendingCompare = false;
        report = null;
        results.replaceChildren();
        notice('Decoding and aligning both code windows…');
        updateControls();
        try {
            const response = await rpc('nativeCompare', { aAddress, bAddress, mode });
            if (version !== generation) return;
            report = response;
            aInput.value = report.a.start;
            bInput.value = report.b.start;
            rowPage = 0;
            $('native-pairs').open = false;
            $('native-fingerprints').open = false;
            $('native-batch-diff').open = false;
            renderSummary();
            renderRows();
            notice('Compared ' + report.a.instructions.length + ' instructions in A and ' + report.b.instructions.length + ' in B.');
        } catch (error) {
            if (version === generation) notice(error.message, true);
        } finally {
            if (version === generation) { loading = false; updateControls(); }
        }
    }

    function renderPairs(page) {
        const nodes = [];
        for (const entry of page.entries) {
            const row = element('div', 'native-block');
            row.append(element('strong', 'symbol-name', entry.name), element('small', 'small-note', PAIR_LABELS[entry.kind]));
            if (entry.kind === 'shared') {
                row.append(button('Compare ' + entry.a[0] + ' ↔ ' + entry.b[0], () => {
                    aInput.value = entry.a[0]; bInput.value = entry.b[0]; compare();
                }, 'button compact native-target'));
            } else {
                const actions = element('div', 'address-actions');
                for (const [label, addresses, input, total] of [['A', entry.a, aInput, entry.aCount], ['B', entry.b, bInput, entry.bCount]]) {
                    for (const address of addresses) actions.append(button('Use ' + label + ' ' + address, () => { input.value = address; }, 'button compact native-target'));
                    if (total > addresses.length) row.append(element('small', 'small-note', label + ' · ' + total + ' matching addresses; use Symbols for additional entries.'));
                }
                row.append(actions);
            }
            nodes.push(row);
        }
        if (!nodes.length) nodes.push(element('p', 'small-note', 'No matching indexed function names.'));
        $('native-pairs-results').replaceChildren(...nodes);
        $('native-pairs-warnings').hidden = !page.warnings?.length;
        $('native-pairs-warning-list').replaceChildren(...(page.warnings ?? []).map(value => element('p', 'small-note', value)));
        pairsNotice(page.total + ' matching indexed names · ' + page.counts.shared + ' unique pairs · ' + page.counts['only-a'] + ' only A · ' + page.counts['only-b'] + ' only B · ' + page.counts.ambiguous + ' ambiguous' +
            (page.total ? ' · ' + (pairFrom + 1) + '–' + (pairFrom + page.entries.length) + ' shown' : ''));
    }

    async function findPairs(from = 0) {
        if (!active || loading || getBusy() || !compatible()) return;
        const version = generation, request = ++pairGeneration;
        pairLoading = true;
        pairFrom = from;
        pairNext = null;
        pairsNotice('Matching indexed executable symbols…');
        updateControls();
        try {
            const page = await rpc('nativeFunctionPairs', { query: $('native-pairs-query').value, filter: $('native-pairs-filter').value, from });
            if (version !== generation || request !== pairGeneration) return;
            pairNext = page.next;
            renderPairs(page);
        } catch (error) {
            if (version === generation && request === pairGeneration) pairsNotice(error.message, true);
        } finally {
            if (version === generation && request === pairGeneration) { pairLoading = false; updateControls(); }
        }
    }

    function entries() {
        if (!layouts) return;
        aInput.value = nativeStartAddress(layouts.a);
        bInput.value = nativeStartAddress(layouts.b);
    }

    async function initialize({ preserve = false } = {}) {
        if (!active) return;
        if (!getState().comparison) {
            notice('Open file B to compare native code.');
            updateControls();
            return;
        }
        const version = ++generation;
        loading = true;
        notice('Reading executable mappings…');
        updateControls();
        try {
            const response = await rpc('nativeCompareLayout');
            if (version !== generation) return;
            layouts = response;
            loading = false;
            if (!layouts.a.supported || !layouts.b.supported) {
                notice('Both files need supported native executable mappings.');
                updateControls();
                return;
            }
            if (!compatible()) {
                notice('Choose the same architecture in both files for native code comparison.');
                updateControls();
                return;
            }
            if (!preserve) entries();
            notice('Choose two addresses or find a function pair.');
            updateControls();
            if (!pendingCompare && !loading && $('native-pairs').open) await findPairs(0);
        } catch (error) {
            if (version === generation) notice(error.message, true);
        } finally {
            if (version === generation) { loading = false; updateControls(); }
        }
    }

    function reset({ preserve = false, workspace = null } = {}) {
        pendingCompare = workspace ? workspace.compared : preserve && (pendingCompare || !!report);
        fingerprints.reset();
        batch.reset();
        generation++;
        pairGeneration++;
        layouts = report = null;
        loading = pairLoading = false;
        pairFrom = rowPage = 0;
        pairNext = null;
        filtered = [];
        if (workspace) { aInput.value = workspace.a; bInput.value = workspace.b; $('native-diff-mode').value = workspace.mode; }
        else if (!preserve) { aInput.value = ''; bInput.value = ''; }
        results.replaceChildren();
        $('native-pairs-results').replaceChildren();
        $('native-pairs-warnings').hidden = true;
        $('native-pairs-warning-list').replaceChildren();
        pairsNotice('');
        updateControls();
        if (active) initialize({ preserve: preserve || !!(workspace?.a && workspace.b) });
    }

    function setActive(value) {
        if (active === value) return;
        active = value;
        generation++;
        pairGeneration++;
        loading = pairLoading = false;
        if (active && !layouts) initialize({ preserve: !!(aInput.value && bInput.value) });
        else if (active && report) { renderSummary(); renderRows(); }
        else if (active && compatible()) notice('Choose two addresses or find a function pair.');
        else if (active && layouts?.a.supported && layouts.b.supported) notice('Choose the same architecture in both files for native code comparison.');
        updateControls();
    }

    function useSelection(side, input, layout) {
        const selection = getSelection();
        const address = selection.side === side && nativeAddressForOffset(layout, selection.start);
        if (address) input.value = address;
        else notice('Select an unambiguous executable byte in file ' + (side === 'primary' ? 'A.' : 'B.'), true);
    }

    $('native-diff-arch-a').onchange = () => setNativeArchitecture('primary', $('native-diff-arch-a').value);
    $('native-diff-arch-b').onchange = () => setNativeArchitecture('comparison', $('native-diff-arch-b').value);
    $('native-diff-form').onsubmit = event => { event.preventDefault(); compare(); };
    $('native-diff-entry').onclick = () => { entries(); notice('Entry addresses selected.'); };
    $('native-diff-selected-a').onclick = () => useSelection('primary', aInput, layouts.a);
    $('native-diff-selected-b').onclick = () => useSelection('comparison', bInput, layouts.b);
    $('native-pairs').ontoggle = () => { if ($('native-pairs').open && active) findPairs(0); };
    $('native-pairs-form').onsubmit = event => { event.preventDefault(); findPairs(0); };
    $('native-pairs-prev').onclick = () => findPairs(Math.max(0, pairFrom - 32));
    $('native-pairs-next').onclick = () => { if (pairNext !== null) findPairs(pairNext); };
    $('native-diff-filter').onchange = () => { rowPage = 0; renderRows(); };
    $('native-diff-prev').onclick = () => { if (rowPage) { rowPage--; renderRows(); } };
    $('native-diff-next').onclick = () => { if ((rowPage + 1) * PAGE_SIZE < filtered.length) { rowPage++; renderRows(); } };
    $('native-diff-export').onclick = () => {
        if (!report || loading) return;
        const format = $('native-diff-export-format').value;
        const text = format === 'json' ? JSON.stringify(report, null, 2) + '\n' : nativeComparisonText(report);
        downloadBytes('code-diff-' + report.a.start + '-' + report.b.start + '.' + format, new TextEncoder().encode(text));
    };
    function validAddress(input) {
        try { return '0x' + parseAddress(input.value).toString(16); }
        catch { return ''; }
    }
    return { reset, setActive, updateControls,
        workspaceState: () => ({ a: report?.a.start ?? validAddress(aInput), b: report?.b.start ?? validAddress(bInput),
            mode: report?.mode ?? $('native-diff-mode').value, compared: !!report }),
        restoreWorkspaceState(value) { reset({ workspace: value }); }
    };
}
