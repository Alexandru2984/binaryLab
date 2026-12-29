const KIND_LABELS = { function: 'Function candidate', site: 'Unattributed caller', slot: 'Indirect call slot', target: 'External target', unresolved: 'Unresolved call' };
const EDGE_LABELS = { call: 'Direct call', indirect_call: 'Indirect call slot', unresolved_call: 'Unresolved indirect call' };
const short = (text, max) => text.length > max ? text.slice(0, max - 1) + '…' : text;
const nodeLabel = node => node.names.join(' / ') || (node.extent ? 'Declared body' : KIND_LABELS[node.kind]);

// Draw call edges in distinct lanes beside a bounded, keyboard-operable list
// of nodes. Selecting another function makes it the next graph root.
function diagram(report, activate, element) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = (tag, attributes = {}) => {
        const node = document.createElementNS(ns, tag);
        for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
        return node;
    };
    const positions = new Map(report.nodes.map((node, i) => [node.id, i]));
    const lanes = [];
    const rowHeight = 64;
    const center = index => index * rowHeight + 27;
    const edges = report.edges.map(edge => {
        const from = positions.get(edge.from), to = positions.get(edge.to);
        const a = Math.min(from, to), b = Math.max(from, to);
        let lane = lanes.findIndex(ranges => ranges.every(([first, last]) => b < first || a > last));
        if (lane === -1) { lane = lanes.length; lanes.push([]); }
        lanes[lane].push([a, b]);
        return { edge, from, to, lane };
    });
    const width = 270 + lanes.length * 12, height = report.nodes.length * rowHeight;
    const root = svg('svg', { width, height, viewBox: `0 0 ${width} ${height}`, 'aria-label': 'Executable call graph' });
    const defs = svg('defs');
    const marker = svg('marker', { id: 'native-call-arrow', viewBox: '0 0 8 8', markerWidth: 6, markerHeight: 6, refX: 7, refY: 4, orient: 'auto' });
    marker.append(svg('path', { d: 'M 0 0 L 8 4 L 0 8 Z', class: 'native-arrow' }));
    defs.append(marker);
    root.append(defs);
    for (const { edge, from, to, lane } of edges) {
        const x = 251 + lane * 12;
        const path = svg('path', { d: `M 239 ${center(from) - 6} H ${x} V ${center(to) + 6} H 239`,
            class: 'native-graph-edge' + (edge.kind === 'call' ? '' : ' fallthrough'), 'marker-end': 'url(#native-call-arrow)' });
        const title = svg('title');
        title.textContent = EDGE_LABELS[edge.kind] + (edge.inferred ? ' (inferred)' : '') + ' · ' + edge.count + (edge.count === 1 ? ' site' : ' sites');
        path.append(title);
        root.append(path);
    }
    for (const [i, node] of report.nodes.entries()) {
        const selected = node.id === report.root;
        const actionable = node.kind === 'function' || node.offset !== null;
        const label = nodeLabel(node) + ' · ' + (node.address ?? 'unknown target');
        const group = svg('g', { class: 'native-graph-node' + (selected ? ' call-root' : ''), 'aria-label': label,
            ...(actionable ? { role: 'button', tabindex: '0' } : {}) });
        const y = i * rowHeight + 3;
        group.append(svg('rect', { x: 4, y, width: 235, height: 48, rx: 5 }));
        const heading = svg('text', { x: 12, y: y + 18 });
        heading.textContent = short(nodeLabel(node), selected ? 25 : 32) + (selected ? ' · root' : '');
        const address = svg('text', { x: 12, y: y + 35 });
        address.textContent = node.address ?? 'Unresolved runtime target';
        const title = svg('title');
        title.textContent = label;
        group.append(heading, address, title);
        if (actionable) {
            group.addEventListener('click', () => activate(node));
            group.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); activate(node); }
            });
        }
        root.append(group);
    }
    const host = element('div', 'native-graph');
    host.append(root);
    return host;
}

export function renderCallGraph(report, { element, button, focusRoot, openCode, selectTarget, findCallSites, hex }) {
    const nodes = new Map(report.nodes.map(node => [node.id, node]));
    const root = nodes.get(report.root);
    const activate = node => {
        if (node.kind === 'function') focusRoot(node.address);
        else if (node.executable && node.address) openCode(node.address);
        else if (node.offset !== null) selectTarget(node.offset);
    };
    const result = [element('p', 'small-note', (root.extent ? root.extent.source + ' · ' + root.extent.length + ' B' : 'No verified declared body; outgoing calls cannot be attributed to this candidate.') +
        ' · ' + report.counts.incoming + ' incoming ' + (report.counts.incoming === 1 ? 'group' : 'groups') + ' · ' + report.counts.outgoing + ' outgoing ' + (report.counts.outgoing === 1 ? 'group' : 'groups')),
        button('Open root code', () => openCode(root.address, 'auto')), diagram(report, activate, element)];
    for (const edge of report.edges) {
        const from = nodes.get(edge.from), to = nodes.get(edge.to);
        const row = element('div', 'native-block');
        row.append(element('strong', '', EDGE_LABELS[edge.kind] + (edge.inferred ? ' (inferred)' : '') + ' · ' + edge.count + (edge.count === 1 ? ' site' : ' sites') + (edge.from === edge.to ? ' · recursive' : '')),
            element('small', 'symbol-name', nodeLabel(from) + ' ' + from.address + ' → ' + nodeLabel(to) + (to.address ? ' ' + to.address : '')));
        for (const node of [from, to]) {
            if (node.kind === 'function' && node.id !== root.id) row.append(button('Focus ' + (node.names[0] ?? node.address), () => focusRoot(node.address), 'button compact native-target'));
            else if (node.kind === 'slot' && node.offset !== null) row.append(button('Select slot ' + node.address, () => selectTarget(node.offset), 'button compact native-target'));
        }
        for (const site of edge.sites) row.append(button('Call site ' + site.address + ' · file ' + hex(site.offset), () => openCode(site.address), 'structure-row'));
        if (edge.count > edge.sites.length) row.append(element('small', 'small-note', (edge.count - edge.sites.length) + ' additional indexed call sites.'));
        if (to.address !== null) row.append(button((edge.kind === 'indirect_call' ? 'All indexed calls through ' : 'All indexed calls to ') + to.address, () => findCallSites(to.address, edge.kind), 'button compact native-target'));
        else row.append(button('All unresolved calls', () => findCallSites('', 'unresolved_call')));
        result.push(row);
    }
    if (!report.edges.length) result.push(element('p', 'small-note', 'No call edges in the selected indexed coverage and direction.'));
    return result;
}
