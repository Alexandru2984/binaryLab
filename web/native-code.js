import { parseAddress } from './addresses.js';
import { nativeAddressForOffset, nativeStartAddress, nativeArchitectureLabel } from './native-engine.js';
import { exportNative } from './native-export.js';
import { setupNativeIndex } from './native-index-view.js';

export function setupNativeCode({ rpc, getState, getSelection, selectRange, downloadBytes, reportError, element, hex, bytesLabel, setNativeArchitecture, getBusy, bookmarkRange }) {
    const $ = id => document.getElementById(id);
    const results = $('native-results');
    const status = $('native-status');
    const warnings = $('native-warnings');
    const address = $('native-address');
    let active = false;
    let loading = false;
    let generation = 0;
    let layout = null;
    let page = null;
    let history = [];
    let view = 'instructions';
    let mode = 'linear';

    const side = () => $('structure-side').value;
    const button = (label, action, className = 'button compact') => {
        const node = element('button', className, label);
        node.type = 'button';
        node.onclick = action;
        return node;
    };

    const index = setupNativeIndex({ rpc, getSide: side, selectRange, downloadBytes, reportError, element, hex, bytesLabel,
        bookmarkRange, openCode(target, analysisMode) {
            view = 'instructions';
            renderPage();
            navigate(target, analysisMode);
        }
    });

    function openIndex(target) {
        index.showTarget(target);
        view = 'index';
        renderPage();
        $('tab-structure').scrollTop = 0;
    }

    function notice(message, error = false) {
        status.textContent = message;
        status.classList.toggle('error', error);
    }

    function controls() {
        const unavailable = loading || !layout?.supported;
        address.disabled = unavailable;
        $('native-decode').disabled = unavailable;
        $('native-decode').textContent = layout?.architecture ? 'Decode ' + nativeArchitectureLabel(layout.architecture) : 'Decode native code';
        $('native-architecture-control').hidden = !layout?.raw;
        $('native-architecture').disabled = loading || !layout?.raw || getBusy();
        if (layout?.raw) $('native-architecture').value = layout.architecture;
        $('native-mode').disabled = unavailable;
        $('native-mode').querySelector('[value="function"]').disabled = !page?.extent;
        $('native-export-format').disabled = loading || !page || view === 'index';
        $('native-export').disabled = loading || !page || view === 'index';
        $('native-entry').disabled = unavailable || !layout.entry;
        $('native-selection').disabled = unavailable;
        $('native-incoming').disabled = loading || !page;
        $('native-bookmark').hidden = !page?.extent;
        $('native-bookmark').disabled = loading || !page?.extent || getBusy();
        $('native-previous').disabled = loading || !history.length || view === 'index';
        $('native-next').disabled = loading || !page?.next || view === 'index';
        for (const choice of document.querySelectorAll('[data-native-view]')) {
            choice.disabled = loading || (choice.dataset.nativeView === 'index' ? !layout?.supported : !page);
            const selected = choice.dataset.nativeView === view;
            choice.classList.toggle('active', selected);
            choice.setAttribute('aria-pressed', String(selected));
        }
        $('native-ranges').hidden = !layout?.supported;
        for (const range of $('native-range-list').querySelectorAll('button')) range.disabled = unavailable;
    }

    function renderRanges() {
        const ranges = layout.ranges.filter(range => range.executable && range.length > 0);
        $('native-range-summary').textContent = ranges.length + ' file-backed executable ranges';
        $('native-range-list').replaceChildren(...ranges.map(range => button(
            range.name + ' · ' + range.va, () => navigate(range.va), 'structure-row')));
        renderWarnings();
        $('native-address-label').textContent = layout.raw ? 'File offset' : 'Virtual address';
    }

    function renderWarnings() {
        warnings.replaceChildren();
        const messages = [...new Set([...(layout?.warnings ?? []), ...(page?.warnings ?? [])])];
        if (messages.length) {
            const list = element('div', 'warnings');
            for (const warning of messages) list.append(element('p', '', warning));
            warnings.append(list);
        }
    }

    function selectInstruction(instruction, fileSide) {
        return selectRange(fileSide, instruction.file_offset, instruction.length).catch(reportError);
    }

    function targetAction(reference, fileSide, code) {
        const target = reference.address ?? reference.target;
        if (target === null || target === undefined) return element('span', 'small-note', 'Indirect or unresolved target');
        const label = (reference.inferred ? 'Inferred · ' : '') + (reference.symbols?.length ? reference.symbols.join(' / ') + ' · ' : '') + target + (reference.target_offset === null ? '' : ' · ' + hex(reference.target_offset));
        if (code && reference.target_executable) return button(label, () => navigate(target), 'button compact native-target');
        if (reference.target_offset !== null) return button(label, () => selectRange(fileSide, reference.target_offset, 1).catch(reportError), 'button compact native-target');
        return element('span', 'native-unmapped', label + ' · unmapped');
    }

    function previewAction(reference, fileSide) {
        if (!reference.preview || reference.target_offset === null) return null;
        return button(reference.preview.encoding + ' ' + JSON.stringify(reference.preview.text),
            () => selectRange(fileSide, reference.target_offset, reference.preview.length).catch(reportError), 'native-string-preview');
    }

    function renderInstructions(fileSide) {
        const nodes = [];
        for (const instruction of page.instructions) {
            const row = element('div', 'wasm-instruction');
            const record = button('', () => selectInstruction(instruction, fileSide), 'structure-row wasm-instruction-record native-instruction-record');
            const code = element('span', 'native-instruction-code');
            code.append(element('small', '', instruction.bytes), element('span', 'wasm-mnemonic', instruction.text));
            if (instruction.symbols?.length) record.append(element('strong', 'native-symbol-label', instruction.symbols.join(' / ')));
            record.append(element('small', '', instruction.address + ' · ' + hex(instruction.file_offset)), code);
            row.append(record);
            for (const reference of instruction.references) {
                const link = element('div', 'native-reference');
                link.append(element('span', 'small-note', reference.kind), targetAction(reference, fileSide, ['call', 'branch'].includes(reference.kind)),
                    button('Xrefs', () => openIndex(reference.address)));
                const preview = previewAction(reference, fileSide);
                if (preview) link.append(preview);
                row.append(link);
            }
            nodes.push(row);
        }
        results.replaceChildren(...nodes);
    }

    function renderReferences(fileSide) {
        const groups = new Map();
        for (const instruction of page.instructions) for (const reference of instruction.references) {
            const key = reference.kind + ':' + reference.address;
            if (!groups.has(key)) groups.set(key, { reference, sources: [] });
            groups.get(key).sources.push(instruction);
        }
        const nodes = [element('p', 'small-note', 'References from the current analysis, grouped by target. String previews are inferred from static file bytes.')];
        for (const { reference, sources } of groups.values()) {
            const row = element('div', 'native-block');
            row.append(element('strong', '', reference.kind + (reference.inferred ? ' (inferred)' : '') + ' · ' + sources.length + ' incoming'),
                targetAction(reference, fileSide, ['call', 'branch'].includes(reference.kind)), button('Xrefs', () => openIndex(reference.address)));
            const preview = previewAction(reference, fileSide);
            if (preview) row.append(preview);
            for (const instruction of sources) row.append(button(instruction.address + ' · ' + instruction.text,
                () => selectInstruction(instruction, fileSide), 'structure-row'));
            nodes.push(row);
        }
        if (!groups.size) nodes.push(element('p', 'small-note', 'No direct control-flow or static memory references in this window.'));
        results.replaceChildren(...nodes);
    }

    function selectBlock(block, fileSide) {
        const first = page.instructions[block.first];
        const last = page.instructions[block.first + block.count - 1];
        selectRange(fileSide, first.file_offset, last.file_offset + last.length - first.file_offset).catch(reportError);
    }

    function graph(fileSide) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = (tag, attributes = {}) => {
            const node = document.createElementNS(ns, tag);
            for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
            return node;
        };
        const rowHeight = 65;
        const center = index => index * rowHeight + 27;
        const lanes = [];
        const edges = [];
        // Assign nonoverlapping intervals to the same horizontal routing lane.
        for (const [from, block] of page.blocks.entries()) for (const edge of block.edges) {
            if (edge.block === null) continue;
            const first = Math.min(from, edge.block);
            const last = Math.max(from, edge.block);
            let lane = lanes.findIndex(intervals => intervals.every(([a, b]) => last < a || first > b));
            if (lane === -1) { lane = lanes.length; lanes.push([]); }
            lanes[lane].push([first, last]);
            edges.push({ from, edge, lane });
        }
        const width = 218 + lanes.length * 12;
        const height = page.blocks.length * rowHeight;
        const diagram = svg('svg', { width, height, viewBox: `0 0 ${width} ${height}`, 'aria-label': 'Control-flow graph of decoded basic blocks' });
        const defs = svg('defs');
        const marker = svg('marker', { id: 'native-arrow', viewBox: '0 0 8 8', markerWidth: 6, markerHeight: 6, refX: 7, refY: 4, orient: 'auto' });
        marker.append(svg('path', { d: 'M 0 0 L 8 4 L 0 8 Z', class: 'native-arrow' }));
        defs.append(marker);
        diagram.append(defs);
        for (const { from, edge, lane } of edges) {
            const x = 207 + lane * 12;
            const startY = center(from) - 6;
            const endY = center(edge.block) + 6;
            const line = svg('path', { d: `M 193 ${startY} H ${x} V ${endY} H 193`,
                class: 'native-graph-edge' + (edge.kind === 'fallthrough' || edge.kind === 'return site' ? ' fallthrough' : ''),
                'marker-end': 'url(#native-arrow)' });
            const title = svg('title');
            title.textContent = edge.kind + ': B' + (from + 1) + ' → B' + (edge.block + 1);
            line.append(title);
            diagram.append(line);
        }
        for (const [index, block] of page.blocks.entries()) {
            const first = page.instructions[block.first];
            const label = 'Block ' + (index + 1) + ', ' + first.address + ', ' + block.count + ' instructions' + (first.address === page.start ? ', analysis entry' : '');
            const group = svg('g', { class: 'native-graph-node' + (first.address === page.start ? ' entry' : ''), role: 'button', tabindex: '0', 'aria-label': label });
            const y = index * rowHeight + 3;
            group.append(svg('rect', { x: 4, y, width: 189, height: 48, rx: 5 }));
            const heading = svg('text', { x: 12, y: y + 18 });
            heading.textContent = 'B' + (index + 1) + ' · ' + block.count + ' insn' + (first.address === page.start ? ' · entry' : '');
            const addressText = svg('text', { x: 12, y: y + 35 });
            addressText.textContent = first.address;
            group.append(heading, addressText);
            group.addEventListener('click', () => selectBlock(block, fileSide));
            group.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); selectBlock(block, fileSide); }
            });
            diagram.append(group);
        }
        const host = element('div', 'native-graph');
        host.append(diagram);
        return host;
    }

    function renderBlocks(fileSide) {
        const nodes = [element('p', 'small-note', (page.mode !== 'linear' ? 'Reachable direct branches and fallthrough from the entry; calls remain edges without exploring their callees.' : 'Direct edges within this linear-sweep window.') + ' Dashed edges are fallthrough or return sites. Indirect and external targets are listed below.'), graph(fileSide)];
        for (const [index, block] of page.blocks.entries()) {
            const first = page.instructions[block.first];
            const row = element('div', 'native-block');
            row.append(button('B' + (index + 1) + ' · ' + first.address + ' · ' + block.count + ' instructions',
                () => selectBlock(block, fileSide), 'structure-row'));
            for (const edge of block.edges) {
                const line = element('div', 'native-reference');
                line.append(element('span', 'small-note', edge.kind + (edge.block === null ? '' : ' → B' + (edge.block + 1))),
                    targetAction(edge, fileSide, true));
                row.append(line);
            }
            if (!block.edges.length) row.append(element('p', 'small-note', 'Ends with ' + page.instructions[block.first + block.count - 1].flow));
            nodes.push(row);
        }
        results.replaceChildren(...nodes);
    }

    function renderPage() {
        const fileSide = side();
        const indexing = view === 'index' && !!layout?.supported;
        results.hidden = indexing;
        $('native-local-controls').hidden = indexing;
        $('structure-native').querySelector('.native-pages').hidden = indexing;
        $('native-index-panel').hidden = !indexing;
        index.setActive(active && indexing);
        if (view === 'index' || !page) { controls(); return; }
        if (view === 'references') renderReferences(fileSide);
        else if (view === 'flow') renderBlocks(fileSide);
        else renderInstructions(fileSide);
        renderWarnings();
        controls();
    }

    async function decode(target, nextHistory, { syncSelection = true, analysisMode = mode } = {}) {
        if (!active || loading || !layout?.supported) return;
        let value;
        try { value = parseAddress(target); }
        catch (error) { notice(error.message, true); return; }
        const version = ++generation;
        loading = true;
        notice(analysisMode === 'linear' ? 'Decoding ' + nativeArchitectureLabel(layout.architecture) + ' instructions…' : 'Exploring reachable instructions…');
        controls();
        try {
            const response = await rpc('nativeDisassemble', { side: side(), address: value, mode: analysisMode });
            if (version !== generation) return;
            page = response;
            history = nextHistory;
            mode = page.mode;
            $('native-mode').value = mode;
            address.value = page.start;
            renderPage();
            $('tab-structure').scrollTop = 0;
            const reason = { complete: 'reachable paths explored', end: 'range end', limit: 'instruction limit', invalid: 'invalid instruction; decoding stopped', truncated: 'truncated instruction; decoding stopped', unsupported: 'unsupported instruction; decoding stopped' }[page.reason];
            notice(page.range + ' · ' + page.instructions.length + ' instructions · ' + page.blocks.length + ' blocks · ' + reason +
                (page.extent ? ' · ' + page.extent.source + ' · ' + bytesLabel(page.extent.length) + (page.mode === 'function' ? ' (bounded)' : ' declared') : ''));
            const first = page.instructions.find(instruction => instruction.address === page.start);
            if (syncSelection && first) await selectInstruction(first, side());
        } catch (error) {
            if (version === generation) {
                $('native-mode').value = mode;
                notice(error.message, true);
            }
        } finally {
            if (version === generation) { loading = false; controls(); }
        }
    }

    function navigate(target, analysisMode = mode === 'function' ? 'auto' : mode) {
        if (view === 'index') { view = 'instructions'; renderPage(); }
        const nextHistory = page ? [...history, page.start].slice(-128) : history;
        return decode(target, nextHistory, { analysisMode });
    }

    async function reset({ preserveWindow = false, syncSelection = false, requestedAddress = null, requestedReference = null, workspace = null } = {}) {
        const preferred = requestedAddress ?? (preserveWindow ? page?.start : undefined);
        const version = ++generation;
        loading = false;
        layout = page = null;
        history = [];
        index.reset();
        if (requestedReference !== null) index.showTarget(requestedReference);
        if (workspace) index.restoreWorkspaceState(workspace);
        $('native-index-panel').hidden = true;
        $('native-local-controls').hidden = false;
        $('structure-native').querySelector('.native-pages').hidden = false;
        results.hidden = false;
        results.replaceChildren();
        warnings.replaceChildren();
        address.value = '';
        notice('');
        controls();
        if (!active || !getState()[side()]) return;
        loading = true;
        notice('Reading executable ranges…');
        controls();
        try {
            const response = await rpc('nativeLayout', { side: side() });
            if (version !== generation) return;
            layout = response;
            renderRanges();
            loading = false;
            const start = nativeStartAddress(layout, preferred);
            if (start) await decode(start, [], { syncSelection, analysisMode: mode === 'function' ? 'auto' : mode });
            else {
                notice(layout.supported ? 'Choose an unambiguous executable address.' : 'Native disassembly is unavailable for this file.');
                renderPage();
            }
        } catch (error) {
            if (version === generation) notice(error.message, true);
        } finally {
            if (version === generation) { loading = false; controls(); }
        }
    }

    $('native-architecture').onchange = () => setNativeArchitecture(side(), $('native-architecture').value);
    $('native-form').onsubmit = event => { event.preventDefault(); navigate(address.value); };
    $('native-incoming').onclick = () => { if (page) openIndex(page.start); };
    $('native-bookmark').onclick = () => {
        const first = page?.instructions.find(instruction => instruction.address === page.start);
        if (first && page.extent) bookmarkRange(side(), first.file_offset, page.extent.length, 'Function ' + page.start);
    };
    $('native-entry').onclick = () => navigate(layout.entry);
    $('native-selection').onclick = () => {
        const selected = getSelection();
        const target = selected.side === side() && nativeAddressForOffset(layout, selected.start);
        if (target) navigate(target);
        else notice('Select a byte in an unambiguous executable range of this file.', true);
    };
    $('native-mode').onchange = () => {
        const requestedMode = $('native-mode').value;
        if (view === 'index') { view = 'instructions'; renderPage(); }
        if (page) decode(page.start, [], { analysisMode: requestedMode });
        else mode = requestedMode;
    };
    $('native-export').onclick = () => {
        if (!page || loading) return;
        const format = $('native-export-format').value;
        const filename = getState()[side()].name.replace(/[^a-z0-9._-]/gi, '_').slice(0, 100);
        downloadBytes(filename + '-' + page.start + '.' + format, new TextEncoder().encode(exportNative(page, format)));
    };
    $('native-previous').onclick = () => decode(history.at(-1), history.slice(0, -1), { analysisMode: mode === 'function' ? 'auto' : mode });
    $('native-next').onclick = () => navigate(page.next);
    for (const choice of document.querySelectorAll('[data-native-view]')) choice.onclick = () => {
        view = choice.dataset.nativeView;
        renderPage();
        $('tab-structure').scrollTop = 0;
    };
    return { reset, updateControls: controls,
        workspaceState: () => ({ address: page?.start ?? '', mode, view, ...index.workspaceState() }),
        restoreWorkspaceState(value) {
            mode = value.mode;
            view = value.view;
            return reset({ requestedAddress: value.address || null, workspace: value });
        },
        openAddress(value) { view = 'instructions'; reset({ requestedAddress: value, syncSelection: true }); },
        openReference(value) { view = 'index'; reset({ requestedReference: value }); }, setActive(value) { if (active !== value) { active = value; reset({ syncSelection: value }); } } };
}
