export function setupAnalysis({ rpc, getState, selectRange, reportError, element, hex, bytesLabel }) {
    const $ = id => document.getElementById(id);
    const sideSelect = $('analysis-side');
    const status = $('analysis-status');
    const statsHost = $('analysis-statistics');
    const stringsHost = $('analysis-strings');
    const resultsHost = $('strings-results');
    const form = $('strings-form');
    const cache = new Map();
    let active = false;
    let mode = 'statistics';
    let generation = 0;
    let settings = { encoding: 0, minimum: 4, query: '' };
    let settingsChanged = false;
    let pageStarts = [0];
    let nextOffset = null;
    let loading = false;

    const currentSide = () => sideSelect.value;
    const percent = (count, length) => length ? (100 * count / length).toFixed(2) + '%' : '0.00%';

    function notice(message, error = false) {
        status.textContent = message;
        status.classList.toggle('error', error);
    }

    function jump(side, offset, length) {
        selectRange(side, offset, length).catch(reportError);
    }

    function frequencyTable(entries, length) {
        const table = element('table', 'frequency-table');
        const head = element('thead');
        const header = element('tr');
        for (const name of ['Byte', 'Count', '%']) header.append(element('th', '', name));
        head.append(header);
        const body = element('tbody');
        for (const [byte, count] of entries) {
            const row = element('tr');
            row.append(element('td', '', hex(byte, 2)), element('td', '', count.toLocaleString('en-US')), element('td', '', percent(count, length)));
            body.append(row);
        }
        table.append(head, body);
        return table;
    }

    function renderStatistics(profile, side) {
        const { length, counts, entropy, sha256, blocks, blockSize } = profile;
        const metrics = element('dl', 'value-list');
        function metric(name, value) {
            const row = element('div', 'value-pair');
            row.append(element('dt', '', name), element('dd', '', value));
            metrics.append(row);
        }
        metric('Size', bytesLabel(length));
        metric('Entropy', length ? entropy.toFixed(3) + ' bits/byte' : '—');
        metric('Unique bytes', counts.filter(count => count > 0).length + ' / 256');
        metric('Zero bytes', percent(counts[0], length));
        metric('Printable ASCII', percent(counts.slice(32, 127).reduce((sum, count) => sum + count, 0), length));

        const fingerprint = element('div', 'analysis-fingerprint');
        const digest = element('code', '', sha256 ?? 'Available over HTTPS or localhost.');
        digest.id = 'analysis-sha256';
        fingerprint.append(digest);
        if (sha256) {
            const copy = element('button', 'button compact', 'Copy SHA-256');
            copy.type = 'button';
            copy.onclick = async () => {
                try { await navigator.clipboard.writeText(sha256); notice('SHA-256 copied.'); }
                catch (error) { reportError(error); }
            };
            fingerprint.append(copy);
        }

        const nodes = [metrics, element('h3', 'subheading', 'SHA-256'), fingerprint];
        if (length) {
            const grid = element('div', 'entropy-grid');
            for (const block of blocks) {
                const cell = element('button');
                cell.type = 'button';
                const description = hex(block.offset) + ' · ' + bytesLabel(block.length) + ' · ' + block.entropy.toFixed(3) + ' bits/byte';
                cell.title = description;
                cell.setAttribute('aria-label', description);
                cell.style.setProperty('--level', (block.entropy / 8 * 100).toFixed(2) + '%');
                cell.onclick = () => jump(side, block.offset, block.length);
                grid.append(cell);
            }
            const entropyLegend = element('div', 'map-legend');
            entropyLegend.append(element('span', '', '0 bits/byte'), element('span', '', '8 bits/byte'));
            nodes.push(element('h3', 'subheading', 'Entropy by block'), element('p', 'small-note', bytesLabel(blockSize) + ' per block · select a block to inspect its bytes.'), grid, entropyLegend);
        }

        const heatmap = element('div', 'byte-heatmap');
        heatmap.setAttribute('role', 'img');
        heatmap.setAttribute('aria-label', 'Byte frequency heatmap, ordered 0x00 to 0xFF from top left to bottom right.');
        const maximum = Math.max(1, ...counts);
        for (const [byte, count] of counts.entries()) {
            const cell = element('span');
            cell.title = hex(byte, 2) + ' · ' + bytesLabel(count) + ' · ' + percent(count, length);
            cell.style.setProperty('--level', (Math.sqrt(count / maximum) * 100).toFixed(2) + '%');
            heatmap.append(cell);
        }
        const frequencyLegend = element('div', 'map-legend');
        frequencyLegend.append(element('span', '', '0x00'), element('span', '', '0xFF'));
        const entries = Array.from(counts.entries());
        const top = entries.filter(([, count]) => count > 0).sort((a, b) => b[1] - a[1]).slice(0, 8);
        const details = element('details', 'frequency-details');
        details.append(element('summary', '', 'All 256 byte counts'), frequencyTable(entries, length));
        nodes.push(element('h3', 'subheading', 'Byte distribution'), heatmap, frequencyLegend,
            element('p', 'small-note', 'Color intensity uses square-root scaling. Hover a cell for its frequency.'));
        if (top.length) nodes.push(element('h3', 'subheading', 'Most common bytes'), frequencyTable(top, length));
        nodes.push(details);
        statsHost.replaceChildren(...nodes);
    }

    function updatePagination() {
        const file = getState()[currentSide()];
        $('strings-previous').disabled = loading || settingsChanged || pageStarts.length <= 1;
        $('strings-next').disabled = loading || settingsChanged || !file || nextOffset === null || nextOffset >= file.length;
        $('strings-scan').disabled = loading;
        $('strings-page').textContent = 'Page ' + pageStarts.length;
    }

    function renderStrings(result, side) {
        const nodes = [];
        for (const match of result.strings) {
            const prefix = match.preview_offset > match.offset ? '…' : '';
            const suffix = match.preview_offset + match.preview_length < match.offset + match.length ? '…' : '';
            const button = element('button', 'string-result');
            button.type = 'button';
            button.append(element('code', '', prefix + match.preview + suffix),
                element('small', '', hex(match.offset) + ' · ' + bytesLabel(match.length)));
            button.onclick = () => jump(side, match.offset, match.length);
            nodes.push(button);
        }
        if (!nodes.length) nodes.push(element('p', 'small-note', 'No matching printable strings.'));
        resultsHost.replaceChildren(...nodes);
    }

    async function refresh() {
        if (!active) return;
        const version = ++generation;
        const side = currentSide();
        const file = getState()[side];
        if (!file) return;
        if (mode === 'statistics') {
            notice('Calculating byte statistics…');
            statsHost.replaceChildren();
            try {
                let profile = cache.get(side);
                if (!profile) {
                    const requested = rpc('profile', { side });
                    cache.set(side, requested);
                    try {
                        profile = await requested;
                    } catch (error) {
                        if (cache.get(side) === requested) cache.delete(side);
                        throw error;
                    }
                    if (cache.get(side) === requested) cache.set(side, profile);
                } else {
                    profile = await profile;
                }
                if (version !== generation) return;
                renderStatistics(profile, side);
                notice('');
            } catch (error) {
                if (version === generation) notice(error.message, true);
            }
        } else {
            loading = true;
            nextOffset = null;
            notice('Scanning printable strings…');
            resultsHost.replaceChildren();
            updatePagination();
            try {
                const result = await rpc('strings', { side, offset: pageStarts.at(-1), ...settings });
                if (version !== generation) return;
                nextOffset = result.next_offset;
                renderStrings(result, side);
                notice(settingsChanged ? 'Scan to apply the updated settings.' : result.strings.length + ' strings · ' + (nextOffset >= file.length ? 'end of file' : 'more results available'));
            } catch (error) {
                if (version === generation) notice(error.message, true);
            } finally {
                if (version === generation) {
                    loading = false;
                    updatePagination();
                }
            }
        }
    }

    function resetPages() {
        pageStarts = [0];
        nextOffset = null;
        loading = false;
        resultsHost.replaceChildren();
        updatePagination();
    }

    function reset() {
        generation++;
        cache.clear();
        statsHost.replaceChildren();
        sideSelect.options[1].disabled = !getState().comparison;
        if (!getState().comparison) sideSelect.value = 'primary';
        resetPages();
        refresh();
    }

    function setActive(value) {
        active = value;
        generation++;
        loading = false;
        if (active) refresh();
    }

    sideSelect.onchange = () => { resetPages(); refresh(); };
    document.querySelectorAll('[data-analysis-view]').forEach(button => {
        button.onclick = () => {
            if (button.dataset.analysisView === mode) return;
            mode = button.dataset.analysisView;
            for (const choice of document.querySelectorAll('[data-analysis-view]')) {
                const chosen = choice.dataset.analysisView === mode;
                choice.classList.toggle('active', chosen);
                choice.setAttribute('aria-pressed', String(chosen));
            }
            statsHost.hidden = mode !== 'statistics';
            stringsHost.hidden = mode !== 'strings';
            loading = false;
            refresh();
        };
    });
    form.oninput = () => {
        settingsChanged = true;
        updatePagination();
        if (!loading) notice('Scan to apply the updated settings.');
    };
    form.onsubmit = event => {
        event.preventDefault();
        if (loading) return;
        settings = { encoding: Number($('strings-encoding').value), minimum: Number($('strings-minimum').value), query: $('strings-query').value };
        settingsChanged = false;
        resetPages();
        refresh();
    };
    $('strings-previous').onclick = () => {
        if (loading || settingsChanged || pageStarts.length <= 1) return;
        pageStarts.pop();
        refresh();
    };
    $('strings-next').onclick = () => {
        if (loading || settingsChanged || nextOffset === null || nextOffset >= getState()[currentSide()].length) return;
        pageStarts.push(nextOffset);
        refresh();
    };

    return { reset, setActive,
        workspaceState: () => ({ ...settings }),
        restoreWorkspaceState(value) {
            settings = { ...value };
            $('strings-encoding').value = String(settings.encoding);
            $('strings-minimum').value = String(settings.minimum);
            $('strings-query').value = settings.query;
            settingsChanged = false;
            reset();
        }
    };
}
