import { NOT_FOUND } from './engine.js';

export function setupRelocations({ rpc, getState, selectRange, reportError, element, hex, bytesLabel }) {
    const $ = id => document.getElementById(id);
    const status = $('relocation-status');
    const results = $('relocation-results');
    const warnings = $('relocation-warnings');
    let active = false;
    let generation = 0;
    let loading = false;
    let dirty = false;
    let query = '';
    let pages = [0];
    let next = NOT_FOUND;

    function notice(message, error = false) {
        status.textContent = message;
        status.classList.toggle('error', error);
    }

    function pagination() {
        $('relocation-previous').disabled = loading || dirty || pages.length <= 1;
        $('relocation-next').disabled = loading || dirty || next === NOT_FOUND;
        $('relocation-filter').disabled = loading;
        $('relocation-page').textContent = 'Page ' + pages.length;
    }

    function rangeButton(label, className, fileSide, offset, length) {
        const node = element('button', className, label);
        node.type = 'button';
        node.onclick = () => selectRange(fileSide, offset, length).catch(reportError);
        return node;
    }

    function render(page, fileSide) {
        const nodes = [];
        for (const entry of page.entries) {
            const row = element('div', 'relocation-entry');
            const record = rangeButton('', 'structure-row relocation-record', fileSide, entry.record_offset, entry.record_length);
            const title = element('span', 'field-line');
            title.append(element('strong', 'symbol-name relocation-type', entry.type_name),
                element('span', 'field-value', entry.encoding + (entry.type_id ? ' #' + entry.type_id : '')));
            record.append(title, element('small', 'relocation-table', entry.table));
            record.append(element('small', 'relocation-address', entry.address_kind + ' ' + entry.address +
                (entry.target_section ? ' · ' + entry.target_section : '')));
            if (entry.symbol_index) {
                record.append(element('small', 'relocation-symbol', 'Symbol #' + entry.symbol_index + (entry.symbol ? ' · ' + entry.symbol : '')));
            }
            if (entry.addend) record.append(element('small', 'relocation-addend', 'Addend ' + entry.addend));
            if (entry.detail) record.append(element('small', '', entry.detail));
            if (entry.field_width) record.append(element('small', '', 'Field ' + bytesLabel(entry.field_width)));
            record.append(element('small', '', 'Record ' + hex(entry.record_offset)));
            row.append(record);
            if (entry.target_length) {
                const label = entry.field_width ? 'Target ' + hex(entry.target_offset) + ' · ' + bytesLabel(entry.target_length)
                    : 'Location ' + hex(entry.target_offset);
                row.append(rangeButton(label, 'button compact relocation-target', fileSide, entry.target_offset, entry.target_length));
            } else if (entry.field_width) {
                row.append(element('p', 'relocation-unavailable', 'Target bytes unavailable'));
            }
            nodes.push(row);
        }
        if (!nodes.length) {
            nodes.push(element('p', 'small-note', ['ELF', 'PE'].includes(page.format)
                ? 'No matching relocation entries.' : 'Relocation inspection is available for ELF and PE.'));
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
        results.replaceChildren();
        warnings.replaceChildren();
        notice('Reading relocation tables…');
        pagination();
        try {
            const page = await rpc('relocations', { side, from: pages.at(-1), query });
            if (version !== generation) return;
            next = page.next;
            render(page, side);
            notice(dirty ? 'Filter to apply the updated value.' : page.entries.length +
                (page.entries.length === 1 ? ' relocation · ' : ' relocations · ') +
                (next === NOT_FOUND ? 'end of results' : 'more results available'));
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

    $('relocation-form').oninput = () => {
        dirty = true;
        if (!loading) notice('Filter to apply the updated value.');
        pagination();
    };
    $('relocation-form').onsubmit = event => {
        event.preventDefault();
        if (loading) return;
        query = $('relocation-query').value;
        dirty = false;
        reset();
    };
    $('relocation-previous').onclick = () => {
        if (loading || dirty || pages.length <= 1) return;
        pages.pop();
        refresh();
    };
    $('relocation-next').onclick = () => {
        if (loading || dirty || next === NOT_FOUND) return;
        pages.push(next);
        refresh();
    };
    pagination();
    return { reset, setActive };
}
