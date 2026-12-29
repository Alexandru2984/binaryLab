import { NOT_FOUND } from './engine.js';

const categories = ['', 'Import', 'Export', 'Symbol'];

export function setupSymbols({ rpc, getState, selectRange, reportError, element, hex, bytesLabel, codeView, nativeView, addressView, relocationView, dynamicView, resourceView, debugView }) {
    const $ = id => document.getElementById(id);
    const form = $('symbols-form');
    const status = $('symbols-status');
    const results = $('symbols-results');
    const warnings = $('symbols-warnings');
    let active = false;
    let mode = 'headers';
    let generation = 0;
    let loading = false;
    let dirty = false;
    let settings = { category: 0, query: '' };
    let pages = [0];
    let next = NOT_FOUND;

    function notice(message, error = false) {
        status.textContent = message;
        status.classList.toggle('error', error);
    }

    function pagination() {
        $('symbols-previous').disabled = loading || dirty || pages.length <= 1;
        $('symbols-next').disabled = loading || dirty || next === NOT_FOUND;
        $('symbols-scan').disabled = loading;
        $('symbols-page').textContent = 'Page ' + pages.length;
    }

    function render(page, side) {
        const nodes = [];
        for (const entry of page.entries) {
            const row = element('div', 'symbol-entry');
            const button = element('button', 'structure-row symbol-record');
            button.type = 'button';
            const title = element('span', 'field-line');
            title.append(element('strong', 'symbol-name', entry.name || '(empty name)'), element('span', 'field-value', categories[entry.category]));
            button.append(title);
            if (entry.module) button.append(element('small', 'symbol-module', entry.module));
            button.append(element('small', '', entry.detail),
                element('small', '', entry.value + ' · Entry ' + hex(entry.record_offset)));
            button.onclick = () => selectRange(side, entry.record_offset, entry.record_length).catch(reportError);
            row.append(button);
            if (entry.target_length && (entry.target_offset !== entry.record_offset || entry.target_length !== entry.record_length)) {
                const target = element('button', 'button compact symbol-target', 'Target ' + hex(entry.target_offset) + ' · ' + bytesLabel(entry.target_length));
                target.type = 'button';
                target.onclick = () => selectRange(side, entry.target_offset, entry.target_length).catch(reportError);
                row.append(target);
            }
            if (entry.native_address) {
                const code = element('button', 'button compact symbol-code', 'Disassemble ' + entry.native_address);
                code.type = 'button';
                code.onclick = () => {
                    setMode('native');
                    nativeView.openAddress(entry.native_address);
                };
                row.append(code);
            }
            if (entry.native_reference_address) {
                const refs = element('button', 'button compact symbol-code', 'Find references');
                refs.type = 'button';
                refs.onclick = () => {
                    setMode('native');
                    nativeView.openReference(entry.native_reference_address);
                };
                row.append(refs);
            }
            if (page.format === 'WASM' && entry.function_index !== NOT_FOUND) {
                const code = element('button', 'button compact symbol-code', 'Open function ' + entry.function_index);
                code.type = 'button';
                code.onclick = () => {
                    setMode('code');
                    codeView.openFunction(entry.function_index);
                };
                row.append(code);
            }
            nodes.push(row);
        }
        if (!nodes.length) {
            const supported = ['ELF', 'PE', 'WASM', 'Mach-O'].includes(page.format);
            nodes.push(element('p', 'small-note', supported ? 'No matching symbol entries.' : 'Linkage tables are available for ELF, PE, Mach-O and WebAssembly.'));
        }
        results.replaceChildren(...nodes);
        if (page.warnings.length) {
            const list = element('div', 'warnings');
            for (const message of page.warnings) list.append(element('p', '', message));
            warnings.replaceChildren(list);
        } else warnings.replaceChildren();
    }

    async function refresh() {
        if (!active || mode !== 'symbols') return;
        const version = ++generation;
        const side = $('structure-side').value;
        if (!getState()[side]) return;
        loading = true;
        next = NOT_FOUND;
        results.replaceChildren();
        warnings.replaceChildren();
        notice('Reading symbol tables…');
        pagination();
        try {
            const page = await rpc('symbols', { side, from: pages.at(-1), ...settings });
            if (version !== generation) return;
            next = page.next;
            render(page, side);
            notice(dirty ? 'Filter to apply the updated settings.' : page.entries.length + (page.entries.length === 1 ? ' entry · ' : ' entries · ') + (next === NOT_FOUND ? 'end of results' : 'more results available'));
        } catch (error) {
            if (version === generation) notice(error.message, true);
        } finally {
            if (version === generation) {
                loading = false;
                pagination();
            }
        }
    }

    function reset({ preserveNative = false, syncNative = false } = {}) {
        codeView.reset();
        nativeView.reset({ preserveWindow: preserveNative, syncSelection: syncNative });
        addressView.reset();
        relocationView.reset();
        dynamicView.reset();
        resourceView.reset();
        debugView.reset();
        generation++;
        pages = [0];
        next = NOT_FOUND;
        loading = false;
        results.replaceChildren();
        warnings.replaceChildren();
        pagination();
        refresh();
    }

    function setActive(value) {
        if (value === active) return;
        active = value;
        generation++;
        loading = false;
        codeView.setActive(active && mode === 'code');
        nativeView.setActive(active && mode === 'native');
        addressView.setActive(active && mode === 'addresses');
        relocationView.setActive(active && mode === 'relocations');
        dynamicView.setActive(active && mode === 'dynamic');
        resourceView.setActive(active && mode === 'resources');
        debugView.setActive(active && mode === 'debug');
        if (active) refresh();
    }

    function setMode(value) {
        if (value === mode) return;
        mode = value;
        for (const choice of document.querySelectorAll('[data-structure-view]')) {
            const selected = choice.dataset.structureView === mode;
            choice.classList.toggle('active', selected);
            choice.setAttribute('aria-pressed', String(selected));
        }
        $('structure-report').hidden = mode !== 'headers';
        $('structure-symbols').hidden = mode !== 'symbols';
        $('structure-code').hidden = mode !== 'code';
        $('structure-native').hidden = mode !== 'native';
        $('structure-addresses').hidden = mode !== 'addresses';
        $('structure-relocations').hidden = mode !== 'relocations';
        $('structure-dynamic').hidden = mode !== 'dynamic';
        $('structure-resources').hidden = mode !== 'resources';
        $('structure-debug').hidden = mode !== 'debug';
        generation++;
        loading = false;
        codeView.setActive(active && mode === 'code');
        nativeView.setActive(active && mode === 'native');
        addressView.setActive(active && mode === 'addresses');
        relocationView.setActive(active && mode === 'relocations');
        dynamicView.setActive(active && mode === 'dynamic');
        resourceView.setActive(active && mode === 'resources');
        debugView.setActive(active && mode === 'debug');
        refresh();
    }

    document.querySelectorAll('[data-structure-view]').forEach(button => {
        button.onclick = () => setMode(button.dataset.structureView);
    });
    form.oninput = () => {
        dirty = true;
        pagination();
        if (!loading) notice('Filter to apply the updated settings.');
    };
    form.onsubmit = event => {
        event.preventDefault();
        if (loading) return;
        settings = { category: Number($('symbols-category').value), query: $('symbols-query').value };
        dirty = false;
        reset();
    };
    $('symbols-previous').onclick = () => {
        if (loading || dirty || pages.length <= 1) return;
        pages.pop();
        refresh();
    };
    $('symbols-next').onclick = () => {
        if (loading || dirty || next === NOT_FOUND) return;
        pages.push(next);
        refresh();
    };
    return { reset, setActive, setMode,
        workspaceState: () => ({ ...settings }),
        restoreWorkspaceState(value) {
            settings = { ...value };
            $('symbols-category').value = String(settings.category);
            $('symbols-query').value = settings.query;
            dirty = false;
            reset();
        }
    };
}
