const statuses = {
    file: 'File-backed',
    zero: 'Zero-filled memory',
    missing: 'Missing file bytes',
    padding: 'Raw alignment padding'
};

export function parseAddress(input) {
    const value = input.trim();
    if (!/^(?:0x[0-9a-f]{1,16}|[0-9]{1,20})$/i.test(value)) {
        throw new Error('Enter an unsigned 64-bit address (decimal or 0x hexadecimal).');
    }
    const number = BigInt(value);
    if (number > 0xffffffffffffffffn) throw new Error('The address exceeds 64 bits.');
    return number;
}

export function setupAddresses({ rpc, getState, getSelection, selectRange, reportError, element, hex, bytesLabel }) {
    const $ = id => document.getElementById(id);
    const form = $('address-form');
    const input = $('address-value');
    const kind = $('address-kind');
    const status = $('address-status');
    const results = $('address-results');
    const regions = $('address-regions');
    const warnings = $('address-warnings');
    let active = false;
    let loading = false;
    let generation = 0;
    let report = null;

    const side = () => $('structure-side').value;
    const compactHex = value => '0x' + BigInt(value).toString(16).toUpperCase();
    const size = value => BigInt(value).toLocaleString('en-US') + ' B';

    function notice(message, error = false) {
        status.textContent = message;
        status.classList.toggle('error', error);
    }

    function controls() {
        const disabled = loading || !report?.supported;
        kind.disabled = disabled;
        input.disabled = disabled;
        $('address-resolve').disabled = disabled;
        kind.options[1].disabled = report?.format !== 'PE';
        if (kind.value === 'rva' && kind.options[1].disabled) kind.value = 'va';
        $('address-entry').disabled = disabled || !(report?.entry_va || report?.entry_rva);
        $('address-selection').disabled = disabled;
    }

    function button(label, action, className = 'button compact') {
        const node = element('button', className, label);
        node.type = 'button';
        node.onclick = action;
        return node;
    }

    function jump(label, fileSide, offset, length) {
        return button(label, () => {
            if (!loading) selectRange(fileSide, offset, length).catch(reportError);
        });
    }

    function field(parent, label, value) {
        if (!value) return;
        const line = element('div', 'address-field');
        line.append(element('span', '', label), element('strong', '', value));
        parent.append(line);
    }

    function renderImage(page) {
        const host = $('address-image');
        host.replaceChildren();
        if (!page.supported) return;
        host.append(element('p', 'small-note', page.format === 'PE'
            ? 'Preferred image addresses · ' + page.address_bits + '-bit'
            : 'Link-time virtual addresses · ' + page.address_bits + '-bit'));
        field(host, 'Image base', page.image_base);
        field(host, 'Entry VA', page.entry_va);
        field(host, 'Entry RVA', page.entry_rva);
    }

    function renderMatches(page, fileSide) {
        const nodes = [];
        for (const match of page.matches) {
            const row = element('div', 'address-match');
            const title = element('div', 'field-line');
            title.append(element('strong', 'symbol-name', match.name),
                element('span', 'address-status-tag ' + match.status, statuses[match.status]));
            row.append(title);
            field(row, 'VA', match.va);
            field(row, 'RVA', match.rva);
            field(row, match.status === 'missing' ? 'Declared offset' : 'File offset', match.raw_offset && compactHex(match.raw_offset));
            if (match.file_length) {
                const actions = element('div', 'address-actions');
                actions.append(jump('Jump to byte', fileSide, match.file_offset, 1));
                if (match.file_length > 1) {
                    actions.append(jump('Select ' + bytesLabel(match.file_length), fileSide, match.file_offset, match.file_length));
                }
                row.append(actions);
            } else {
                row.append(element('p', 'small-note', match.status === 'zero'
                    ? 'This address has no encoded file bytes.'
                    : 'The declared bytes are unavailable in this file.'));
            }
            if (match.status === 'padding') row.append(element('p', 'small-note', 'Outside the declared virtual size; raw file bytes are present.'));
            nodes.push(row);
        }
        results.replaceChildren(...nodes);
    }

    function renderRegions(page, fileSide) {
        $('address-ranges').hidden = !page.regions.length;
        $('address-range-summary').textContent = page.regions.length + ' mapped ranges';
        const nodes = [];
        for (const range of page.regions) {
            const row = element('div', 'address-region');
            const resolve = button('', () => lookup('va', range.va), 'structure-row address-region-record');
            const title = element('span', 'field-line');
            title.append(element('strong', 'symbol-name', range.name), element('span', 'field-value', range.permissions));
            resolve.append(title, element('small', '', 'VA ' + range.va));
            if (range.rva) resolve.append(element('small', '', 'RVA ' + range.rva));
            resolve.append(element('small', '', 'Virtual size ' + size(range.virtual_size)),
                element('small', '', 'Raw ' + compactHex(range.raw_offset) + ' · ' + size(range.raw_size)));
            row.append(resolve);
            const actions = element('div', 'address-actions');
            actions.append(jump('Header record', fileSide, range.record_offset, range.record_length));
            if (range.file_length) actions.append(jump('Select raw bytes', fileSide, range.file_offset, range.file_length));
            row.append(actions);
            nodes.push(row);
        }
        regions.replaceChildren(...nodes);
    }

    function render(page, fileSide, mode) {
        report = page;
        renderImage(page);
        renderMatches(page, fileSide);
        renderRegions(page, fileSide);
        warnings.replaceChildren();
        if (page.warnings.length) {
            const list = element('div', 'warnings');
            for (const message of page.warnings) list.append(element('p', '', message));
            warnings.append(list);
        }
        if (!page.supported) notice('No virtual address map available.');
        else if (mode === 'none') notice(page.regions.length ? 'Select a range or enter an address.' : 'No usable mapped ranges.');
        else if (!page.matches.length) notice('No mapped range contains this value.');
        else notice(page.matches.length + (page.matches.length === 1 ? ' matching range' : ' matching ranges'));
    }

    async function request(mode = 'none', value = 0n) {
        if (!active || !getState()[side()]) return;
        const version = ++generation;
        const fileSide = side();
        loading = true;
        results.replaceChildren();
        notice(mode === 'none' ? 'Reading address map…' : 'Resolving address…');
        controls();
        try {
            const page = await rpc('addressMap', { side: fileSide, mode, value });
            if (version === generation) render(page, fileSide, mode);
        } catch (error) {
            if (version === generation) notice(error.message, true);
        } finally {
            if (version === generation) {
                loading = false;
                controls();
            }
        }
    }

    function lookup(mode, text) {
        if (!active || loading || !report?.supported) return;
        kind.value = mode;
        input.value = text;
        results.replaceChildren();
        try {
            const value = parseAddress(text);
            if (mode === 'offset' && value >= BigInt(getState()[side()].length)) throw new Error('Enter an offset inside the inspected file.');
            if ((mode === 'rva' || mode === 'va' && report.address_bits === 32) && value > 0xffffffffn) {
                throw new Error('The value exceeds the 32-bit address space.');
            }
            request(mode, value);
        } catch (error) {
            notice(error.message, true);
        }
    }

    function reset() {
        generation++;
        loading = false;
        report = null;
        input.value = '';
        kind.value = 'va';
        $('address-image').replaceChildren();
        results.replaceChildren();
        regions.replaceChildren();
        warnings.replaceChildren();
        $('address-ranges').hidden = true;
        controls();
        if (active) request();
    }

    function setActive(value) {
        if (value === active) return;
        active = value;
        if (active && !report) request();
        else if (!active && loading) reset();
    }

    form.oninput = () => {
        results.replaceChildren();
        notice('Resolve to apply the updated value.');
    };
    form.onsubmit = event => {
        event.preventDefault();
        lookup(kind.value, input.value);
    };
    $('address-entry').onclick = () => {
        if (report?.entry_va) lookup('va', report.entry_va);
        else if (report?.entry_rva) lookup('rva', report.entry_rva);
    };
    $('address-selection').onclick = () => {
        const selected = getSelection();
        if (selected.side !== side() || !selected.length) {
            notice('Select a byte in the inspected file first.', true);
            return;
        }
        lookup('offset', hex(selected.start));
    };
    controls();
    return { reset, setActive };
}
