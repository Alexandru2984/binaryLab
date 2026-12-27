import { NOT_FOUND } from './engine.js';

const categories = ['', 'Library / name', 'Search path', 'Address', 'Flag', 'Value'];

export function setupDynamic({ rpc, getState, selectRange, reportError, element, hex, bytesLabel }) {
    const $ = id => document.getElementById(id);
    const status = $('dynamic-status');
    const results = $('dynamic-results');
    const warnings = $('dynamic-warnings');
    const interpreter = $('dynamic-interpreter');
    let active = false;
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
        $('dynamic-previous').disabled = loading || dirty || pages.length <= 1;
        $('dynamic-next').disabled = loading || dirty || next === NOT_FOUND;
        $('dynamic-filter').disabled = loading;
        $('dynamic-page').textContent = 'Page ' + pages.length;
    }

    function rangeButton(label, className, fileSide, offset, length) {
        const node = element('button', className, label);
        node.type = 'button';
        node.onclick = () => selectRange(fileSide, offset, length).catch(reportError);
        return node;
    }

    function render(page, fileSide) {
        interpreter.replaceChildren();
        if (page.interpreter_length) {
            const row = rangeButton('', 'structure-row dynamic-interpreter', fileSide, page.interpreter_offset, page.interpreter_length);
            row.append(element('strong', 'symbol-name', 'Program interpreter'), element('small', 'dynamic-detail', page.interpreter));
            interpreter.append(row);
        }
        const nodes = [];
        for (const entry of page.entries) {
            const row = element('div', 'dynamic-entry');
            const record = rangeButton('', 'structure-row dynamic-record', fileSide, entry.record_offset, entry.record_length);
            const title = element('span', 'field-line');
            title.append(element('strong', 'symbol-name dynamic-tag', entry.name), element('span', 'field-value', categories[entry.category]));
            record.append(title, element('small', '', 'Tag ' + entry.tag + ' · Value ' + entry.value));
            if (entry.detail) record.append(element('small', 'dynamic-detail', entry.detail));
            record.append(element('small', '', 'Record ' + hex(entry.record_offset)));
            row.append(record);
            if (entry.target_length) {
                const label = entry.category === 1 || entry.category === 2 ? 'String bytes ' : 'Target ';
                row.append(rangeButton(label + hex(entry.target_offset) + ' · ' + bytesLabel(entry.target_length),
                    'button compact dynamic-target', fileSide, entry.target_offset, entry.target_length));
            }
            nodes.push(row);
        }
        if (!nodes.length) {
            nodes.push(element('p', 'small-note', page.format !== 'ELF'
                ? 'Dynamic table inspection is available for ELF.'
                : page.total ? 'No matching dynamic tags.' : 'No ELF dynamic table found.'));
        }
        results.replaceChildren(...nodes);
        warnings.replaceChildren();
        if (page.warnings.length) {
            const list = element('div', 'warnings');
            for (const message of page.warnings) list.append(element('p', '', message));
            warnings.append(list);
        }
    }

    async function refresh() {
        const side = $('structure-side').value;
        if (!active || !getState()[side]) return;
        const version = ++generation;
        loading = true;
        next = NOT_FOUND;
        interpreter.replaceChildren();
        results.replaceChildren();
        warnings.replaceChildren();
        notice('Reading dynamic tags…');
        pagination();
        try {
            const page = await rpc('dynamic', { side, from: pages.at(-1), ...settings });
            if (version !== generation) return;
            next = page.next;
            render(page, side);
            notice(dirty ? 'Filter to apply the updated settings.' : page.entries.length + ' shown · ' +
                page.total + ' dynamic tags' + (next !== NOT_FOUND ? ' · more results available' : ''));
        } catch (error) {
            if (version === generation) notice(error.message, true);
        } finally {
            if (version === generation) {
                loading = false;
                pagination();
            }
        }
    }

    function reset() {
        generation++;
        loading = false;
        pages = [0];
        next = NOT_FOUND;
        interpreter.replaceChildren();
        results.replaceChildren();
        warnings.replaceChildren();
        pagination();
        refresh();
    }

    function setActive(value) {
        if (active === value) return;
        active = value;
        generation++;
        loading = false;
        if (active) refresh();
    }

    $('dynamic-form').oninput = () => {
        dirty = true;
        if (!loading) notice('Filter to apply the updated settings.');
        pagination();
    };
    $('dynamic-form').onsubmit = event => {
        event.preventDefault();
        if (loading) return;
        settings = { category: Number($('dynamic-category').value), query: $('dynamic-query').value };
        dirty = false;
        reset();
    };
    $('dynamic-previous').onclick = () => {
        if (loading || dirty || pages.length <= 1) return;
        pages.pop();
        refresh();
    };
    $('dynamic-next').onclick = () => {
        if (loading || dirty || next === NOT_FOUND) return;
        pages.push(next);
        refresh();
    };
    pagination();
    return { reset, setActive };
}
