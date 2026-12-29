import { NOT_FOUND } from './engine.js';

export function setupWasmCode({ rpc, getState, selectRange, reportError, element, hex, bytesLabel }) {
    const $ = id => document.getElementById(id);
    const results = $('wasm-code-results');
    const warnings = $('wasm-code-warnings');
    const heading = $('wasm-function-heading');
    const status = $('wasm-code-status');
    let active = false;
    let generation = 0;
    let loading = false;
    let query = '';
    let catalogPages = [0];
    let catalogNext = NOT_FOUND;
    let selected = null;
    let dirty = false;

    const side = () => $('structure-side').value;
    const label = func => func.name || 'func[' + func.index + ']';

    function notice(message, error = false) {
        status.textContent = message;
        status.classList.toggle('error', error);
    }

    function button(text, className = 'button compact') {
        const node = element('button', className, text);
        node.type = 'button';
        return node;
    }

    function navigation() {
        $('wasm-catalog').hidden = !!selected;
        $('wasm-detail').hidden = !selected;
        $('wasm-function-filter').disabled = loading;
        $('wasm-back').disabled = loading;
        $('wasm-previous').disabled = loading || (selected ? selected.index === 0 : dirty || catalogPages.length === 1);
        $('wasm-next').disabled = loading || (selected
            ? !selected.page || selected.page.next === NOT_FOUND
            : dirty || catalogNext === NOT_FOUND);
        $('wasm-page').textContent = 'Page ' + (selected ? selected.index + 1 : catalogPages.length);
    }

    function renderWarnings(messages) {
        if (!messages.length) {
            warnings.replaceChildren();
            return;
        }
        const list = element('div', 'warnings');
        for (const message of messages) list.append(element('p', '', message));
        warnings.replaceChildren(list);
    }

    function renderCatalog(page) {
        catalogNext = page.next;
        const nodes = [];
        for (const func of page.functions) {
            const row = button('', 'structure-row wasm-function');
            const title = element('span', 'field-line');
            title.append(element('strong', 'symbol-name', label(func)), element('span', 'field-value', '#' + func.index));
            row.append(title, element('small', '', 'Type ' + func.type_index + ' · ' +
                (func.imported ? 'Imported' : bytesLabel(func.body_length) + ' · ' + hex(func.body_offset))));
            row.onclick = () => openFunction(func.index);
            nodes.push(row);
        }
        if (!nodes.length) nodes.push(element('p', 'small-note', 'No matching functions.'));
        results.replaceChildren(...nodes);
        renderWarnings(page.warnings);
        notice(page.functions.length + ' shown · ' + page.total + ' cataloged functions' + (dirty ? ' · Apply the updated filter' : ''));
    }

    function rangeButton(text, offset, length, fileSide, className) {
        const node = button(text, className);
        node.disabled = !length;
        node.onclick = () => selectRange(fileSide, offset, length).catch(reportError);
        return node;
    }

    function renderCode(response, fileSide) {
        selected = response;
        const { func, page } = response;
        const title = element('h3', 'wasm-title', label(func));
        const details = element('p', 'small-note', 'Function #' + func.index + ' · Type ' + func.type_index +
            (func.imported ? ' · Imported' : ' · ' + bytesLabel(func.body_length)));
        heading.replaceChildren(title, details, rangeButton(
            (func.imported ? 'Import entry ' : 'Code body ') + hex(func.record_offset),
            func.record_offset, func.record_length, fileSide));
        if (!page) {
            results.replaceChildren(element('p', 'small-note', 'Imported functions have no local code body.'));
            renderWarnings([]);
            notice('Import declaration');
            return;
        }
        const nodes = [];
        if (page.local_groups) {
            const localDetails = element('details', 'wasm-locals');
            localDetails.append(element('summary', '', page.local_count + ' locals · ' + page.local_groups + ' groups'));
            for (const local of page.locals) {
                localDetails.append(rangeButton(hex(local.offset) + ' · ' + local.count + ' × ' + local.value_type,
                    local.offset, local.length, fileSide, 'structure-row wasm-local'));
            }
            if (page.local_groups > page.locals.length) {
                localDetails.append(element('p', 'small-note', 'Showing the first ' + page.locals.length + ' local groups.'));
            }
            nodes.push(localDetails);
        }
        for (const instruction of page.instructions) {
            const row = element('div', 'wasm-instruction');
            const record = rangeButton('', instruction.offset, instruction.length, fileSide, 'structure-row wasm-instruction-record');
            record.append(element('small', 'wasm-offset', hex(instruction.offset) + ' · ' + bytesLabel(instruction.length) +
                (instruction.depth ? ' · depth ' + instruction.depth : '')));
            const code = element('span', 'wasm-mnemonic', instruction.mnemonic);
            code.style.paddingInlineStart = Math.min(instruction.depth, 8) * 7 + 'px';
            record.append(code);
            if (instruction.operands) record.append(element('small', 'wasm-operands', instruction.operands));
            row.append(record);
            if (instruction.target !== NOT_FOUND) {
                const target = button('Open function ' + instruction.target, 'button compact wasm-call');
                target.onclick = () => openFunction(instruction.target);
                row.append(target);
            }
            nodes.push(row);
        }
        if (!nodes.length) nodes.push(element('p', 'small-note', 'No instructions decoded.'));
        results.replaceChildren(...nodes);
        renderWarnings(page.warnings);
        notice(page.instructions.length + ' instructions · ' +
            (page.complete ? 'function end' : page.next !== NOT_FOUND ? 'more instructions available' : 'decoding stopped'));
    }

    async function request(action, params, render, message) {
        const version = ++generation;
        const fileSide = side();
        loading = true;
        results.replaceChildren();
        warnings.replaceChildren();
        notice(message);
        navigation();
        try {
            const response = await rpc(action, params);
            if (version === generation) render(response, fileSide);
        } catch (error) {
            if (version === generation) notice(error.message, true);
        } finally {
            if (version === generation) {
                loading = false;
                navigation();
            }
        }
    }

    function refreshCatalog() {
        selected = null;
        heading.replaceChildren();
        if (!active) return;
        const state = getState();
        const report = side() === 'comparison' ? state.comparison?.report : state.report;
        if (report?.format !== 'WASM') {
            results.replaceChildren();
            warnings.replaceChildren();
            catalogNext = NOT_FOUND;
            notice('Open a core WebAssembly module to inspect function code.');
            navigation();
            return;
        }
        catalogNext = NOT_FOUND;
        request('wasmFunctions', { side: side(), from: catalogPages.at(-1), query }, renderCatalog, 'Reading function catalog…');
    }

    function openFunction(index) {
        if (!active) return;
        request('openWasmFunction', { side: side(), index }, renderCode, 'Decoding function…');
    }

    function refreshCode(index) {
        if (!selected || loading) return;
        request('wasmCodePage', { id: selected.id, index }, renderCode, 'Decoding instructions…');
    }

    function reset() {
        generation++;
        loading = false;
        catalogPages = [0];
        catalogNext = NOT_FOUND;
        selected = null;
        results.replaceChildren();
        warnings.replaceChildren();
        heading.replaceChildren();
        navigation();
        if (active) refreshCatalog();
    }

    function setActive(value) {
        if (value === active) return;
        active = value;
        reset();
    }

    $('wasm-function-form').oninput = () => {
        dirty = true;
        if (!loading) notice('Filter to apply the updated settings.');
        navigation();
    };
    $('wasm-function-form').onsubmit = event => {
        event.preventDefault();
        if (loading) return;
        query = $('wasm-function-query').value;
        dirty = false;
        reset();
    };
    $('wasm-back').onclick = refreshCatalog;
    $('wasm-previous').onclick = () => {
        if (loading) return;
        if (selected) refreshCode(selected.index - 1);
        else if (!dirty && catalogPages.length > 1) {
            catalogPages.pop();
            refreshCatalog();
        }
    };
    $('wasm-next').onclick = () => {
        if (loading) return;
        if (selected) refreshCode(selected.index + 1);
        else if (!dirty && catalogNext !== NOT_FOUND) {
            catalogPages.push(catalogNext);
            refreshCatalog();
        }
    };
    navigation();
    return { reset, setActive, openFunction, workspaceFunction: () => selected?.func.index ?? null };
}
