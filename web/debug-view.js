export function setupDebugView({ rpc, getState, selectRange, reportError, element, hex, bytesLabel, openNative }) {
    const $ = id => document.getElementById(id);
    let active = false, generation = 0, loading = false, from = 0, next = null;
    let kind = 'functions', query = '';
    function button(text, callback) {
        const node = element('button', 'button compact', text);
        node.type = 'button'; node.onclick = callback;
        return node;
    }
    function location(parent, address, end, mapped, side) {
        const actions = element('div', 'address-actions');
        actions.append(element('small', 'small-note', address + (end ? ' – ' + end : '')));
        if (mapped) {
            actions.append(button('Select ' + hex(mapped.offset) + ' · ' + bytesLabel(mapped.length), () => selectRange(side, mapped.offset, mapped.length).catch(reportError)));
            if (mapped.native) actions.append(button('Disassemble', () => openNative(address)));
        }
        parent.append(actions);
    }
    function typeLink(parent, item) {
        if (!item.type_ref) return;
        parent.append(button(item.typeName || item.type_ref, () => { kind = 'types'; query = item.type_ref; $('debug-kind').value = kind; $('debug-query').value = query; refresh(0); }));
    }
    function render(page, side) {
        const nodes = page.entries.map(item => {
            const row = element('div', 'native-block');
            if (page.kind === 'functions') {
                row.append(element('strong', 'symbol-name', item.name || item.linkage || '(unnamed function)'), element('small', 'small-note', item.id + (item.declaration ? ' · Declaration' : '')));
                if (item.linkage && item.linkage !== item.name) row.append(element('small', 'small-note', item.linkage));
                if (item.file || item.unit) row.append(element('small', 'small-note', (item.file || item.unit) + (item.line ? ':' + item.line : '')));
                typeLink(row, item);
                for (const range of item.ranges) location(row, range.begin, range.end, range.location, side);
            } else if (page.kind === 'lines') {
                row.append(element('strong', 'symbol-name', (item.file || '(unknown file)') + ':' + (item.line ?? '?') + (item.column ? ':' + item.column : '')));
                if (item.address) location(row, item.address, item.end, item.location, side);
            } else {
                row.append(element('strong', 'symbol-name', item.name || '(anonymous ' + item.kind.toLowerCase() + ')'), element('small', 'small-note', item.kind + ' · ' + item.id + (item.size !== null ? ' · ' + bytesLabel(item.size) : '')));
                typeLink(row, item);
                for (const member of item.members) {
                    const field = element('div', 'native-reference');
                    field.append(element('span', 'small-note', (member.name || '(anonymous member)') + (member.offset === null ? '' : ' · +' + hex(member.offset))));
                    typeLink(field, member); row.append(field);
                }
            }
            return row;
        });
        if (!nodes.length) nodes.push(element('p', 'small-note', page.supported ? 'No matching DWARF records.' : 'No supported embedded DWARF information.'));
        $('debug-results').replaceChildren(...nodes);
        $('debug-status').textContent = page.counts.units + ' units · ' + page.counts.functions + ' functions · ' + page.counts.lines + ' line rows · ' + page.counts.types + ' types' + (page.compressedSections ? ' · ' + page.compressedSections + ' compressed section(s) decoded' : '') + (page.limited ? ' · Partial coverage' : '');
        $('debug-page').textContent = page.total ? (from + 1) + '–' + (from + page.entries.length) + ' / ' + page.total : '0 results';
        $('debug-warnings').replaceChildren(...page.warnings.map(value => element('p', 'small-note', value)));
    }
    function controls() { $('debug-search').disabled = loading; $('debug-prev').disabled = loading || from === 0; $('debug-next').disabled = loading || next === null; }
    async function refresh(start = 0) {
        if (!active || !getState()[$('structure-side').value]) return;
        const version = ++generation, side = $('structure-side').value;
        from = start; next = null; loading = true; controls();
        $('debug-status').textContent = 'Reading embedded DWARF…'; $('debug-results').replaceChildren();
        try {
            const page = await rpc('debugQuery', { side, kind, query, from });
            if (version !== generation) return;
            next = page.next; render(page, side);
        } catch (error) { if (version === generation) $('debug-status').textContent = error.message; }
        finally { if (version === generation) { loading = false; controls(); } }
    }
    $('debug-form').onsubmit = event => { event.preventDefault(); kind = $('debug-kind').value; query = $('debug-query').value; refresh(0); };
    $('debug-kind').onchange = () => { kind = $('debug-kind').value; query = $('debug-query').value; refresh(0); };
    $('debug-prev').onclick = () => refresh(Math.max(0, from - 64)); $('debug-next').onclick = () => { if (next !== null) refresh(next); };
    return { reset() { generation++; loading = false; from = 0; next = null; $('debug-results').replaceChildren(); controls(); if (active) refresh(); },
        setActive(value) { if (active !== value) { active = value; this.reset(); } } };
}
