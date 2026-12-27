import { NOT_FOUND } from './engine.js';

function textPreview(bytes) {
    const encoding = bytes[0] === 0xff && bytes[1] === 0xfe || bytes[0] === 0x3c && bytes[1] === 0
        ? 'utf-16le'
        : bytes[0] === 0xfe && bytes[1] === 0xff || bytes[0] === 0 && bytes[1] === 0x3c ? 'utf-16be' : 'utf-8';
    return new TextDecoder(encoding).decode(bytes);
}

function hexPreview(bytes) {
    const lines = [];
    for (let i = 0; i < bytes.length; i += 16) {
        const row = bytes.subarray(i, i + 16);
        const hex = Array.from(row, value => value.toString(16).toUpperCase().padStart(2, '0')).join(' ');
        const ascii = Array.from(row, value => value >= 32 && value < 127 ? String.fromCharCode(value) : '.').join('');
        lines.push(hex.padEnd(47) + '  ' + ascii);
    }
    return lines.join('\n');
}

export function setupResources({ rpc, getState, selectRange, downloadBytes, reportError, element, hex, bytesLabel }) {
    const $ = id => document.getElementById(id);
    const status = $('resource-status');
    const results = $('resource-results');
    const warnings = $('resource-warnings');
    const heading = $('resource-heading');
    let active = false;
    let generation = 0;
    let loading = false;
    let dirty = false;
    let settings = { type: NOT_FOUND, query: '' };
    let pages = [0];
    let next = NOT_FOUND;
    let session = null;
    let selected = null;

    const side = () => $('structure-side').value;
    function notice(message, error = false) {
        status.textContent = message;
        status.classList.toggle('error', error);
    }

    function controls() {
        $('resource-catalog').hidden = !!selected;
        $('resource-detail').hidden = !selected;
        $('resource-pagination').hidden = !!selected;
        $('resource-filter').disabled = loading;
        $('resource-back').disabled = loading;
        $('resource-previous').disabled = loading || dirty || pages.length <= 1;
        $('resource-next').disabled = loading || dirty || next === NOT_FOUND;
        $('resource-page').textContent = 'Page ' + pages.length;
        const download = $('resource-download');
        if (download) download.disabled = loading || !selected?.available;
    }

    function button(label, action, className = 'button compact') {
        const node = element('button', className, label);
        node.type = 'button';
        node.onclick = action;
        return node;
    }

    function jump(label, fileSide, offset, length, className) {
        return button(label, () => {
            if (!loading) selectRange(fileSide, offset, length).catch(reportError);
        }, className);
    }

    function renderWarnings(messages) {
        warnings.replaceChildren();
        if (messages.length) {
            const list = element('div', 'warnings');
            for (const message of messages) list.append(element('p', '', message));
            warnings.append(list);
        }
    }

    function renderCatalog(page) {
        session = page.id;
        next = page.next;
        const nodes = [];
        for (const resource of page.entries) {
            const row = button('', () => openResource(resource.index), 'structure-row resource-entry');
            row.append(element('strong', 'symbol-name resource-path', resource.path),
                element('small', '', 'RVA ' + resource.rva + ' · ' + bytesLabel(resource.size)),
                element('small', '', resource.available ? 'Code page ' + resource.code_page : 'Payload unavailable'));
            nodes.push(row);
        }
        if (!nodes.length) nodes.push(element('p', 'small-note', page.format === 'PE'
            ? 'No matching resources.' : 'Resource inspection is available for PE.'));
        results.replaceChildren(...nodes);
        renderWarnings(page.warnings);
        notice(dirty ? 'Filter to apply the updated settings.' : page.entries.length +
            (page.entries.length === 1 ? ' resource · ' : ' resources · ') + (next === NOT_FOUND ? 'end of results' : 'more results available'));
    }

    async function downloadResource() {
        if (!selected?.available || loading) return;
        const version = ++generation;
        loading = true;
        controls();
        notice('Extracting resource…');
        try {
            const result = await rpc('downloadResource', { id: session, index: selected.index });
            if (version === generation) {
                downloadBytes(result.name, result.bytes);
                notice('Extracted ' + bytesLabel(result.bytes.length) + '.');
            }
        } catch (error) {
            if (version === generation) notice(error.message, true);
        } finally {
            if (version === generation) { loading = false; controls(); }
        }
    }

    function renderDetail({ resource, details, preview }, fileSide) {
        selected = resource;
        const title = element('h3', 'wasm-title', resource.path);
        const info = element('p', 'small-note', 'RVA ' + resource.rva + ' · ' + bytesLabel(resource.size) + ' · Code page ' + resource.code_page);
        const actions = element('div', 'resource-actions');
        actions.append(jump('Directory entry', fileSide, resource.entry_offset, 8),
            jump('Data entry', fileSide, resource.record_offset, 16));
        if (resource.data_length) actions.append(jump('Select payload', fileSide, resource.data_offset, resource.data_length));
        const download = button('Download resource', downloadResource, 'button compact primary');
        download.id = 'resource-download';
        actions.append(download);
        heading.replaceChildren(title, info, actions);
        renderWarnings(details.warnings);
        const nodes = [];
        for (const field of details.fields) {
            const row = jump('', fileSide, field.offset, field.length, 'structure-row resource-field');
            row.append(element('strong', 'symbol-name', field.name), element('span', 'resource-field-value', field.value));
            nodes.push(row);
        }
        if (preview.length) {
            const text = resource.type_id === 24 || resource.type_id === 23;
            nodes.push(element('h3', 'wasm-title', text ? 'Text preview' : 'Byte preview'));
            nodes.push(element('pre', 'resource-preview', text ? textPreview(preview) : hexPreview(preview)));
            if (preview.length < resource.data_length) {
                nodes.push(element('p', 'small-note', 'Showing the first ' + bytesLabel(preview.length) + '.'));
            }
        } else {
            nodes.push(element('p', 'small-note', resource.available ? 'Empty resource.' : 'The declared resource payload has no complete file backing.'));
        }
        results.replaceChildren(...nodes);
        notice(resource.available ? 'Resource details' : 'Payload unavailable');
    }

    async function request(action, params, render, message) {
        const version = ++generation;
        const fileSide = side();
        loading = true;
        results.replaceChildren();
        warnings.replaceChildren();
        notice(message);
        controls();
        try {
            const response = await rpc(action, params);
            if (version === generation) render(response, fileSide);
        } catch (error) {
            if (version === generation) notice(error.message, true);
        } finally {
            if (version === generation) { loading = false; controls(); }
        }
    }

    function refreshCatalog() {
        selected = null;
        heading.replaceChildren();
        next = NOT_FOUND;
        if (active && getState()[side()]) {
            request('resources', { side: side(), from: pages.at(-1), ...settings }, renderCatalog, 'Reading resource directory…');
        }
    }

    function openResource(index) {
        if (!active || loading || session === null) return;
        request('openResource', { id: session, index }, renderDetail, 'Reading resource…');
    }

    function reset() {
        generation++;
        loading = false;
        selected = null;
        session = null;
        pages = [0];
        next = NOT_FOUND;
        heading.replaceChildren();
        results.replaceChildren();
        warnings.replaceChildren();
        controls();
        if (active) refreshCatalog();
    }

    function setActive(value) {
        if (active === value) return;
        active = value;
        reset();
    }

    $('resource-form').oninput = () => {
        dirty = true;
        if (!loading) notice('Filter to apply the updated settings.');
        controls();
    };
    $('resource-form').onsubmit = event => {
        event.preventDefault();
        if (loading) return;
        settings = { type: Number($('resource-type').value), query: $('resource-query').value };
        dirty = false;
        reset();
    };
    $('resource-back').onclick = refreshCatalog;
    $('resource-previous').onclick = () => {
        if (loading || dirty || pages.length <= 1) return;
        pages.pop();
        refreshCatalog();
    };
    $('resource-next').onclick = () => {
        if (loading || dirty || next === NOT_FOUND) return;
        pages.push(next);
        refreshCatalog();
    };
    controls();
    return { reset, setActive };
}
