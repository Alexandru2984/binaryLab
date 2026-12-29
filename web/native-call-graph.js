import { hexAddress, resolveAddress } from './native-engine.js';

const MAX_EDGES = 32768;
const MAX_NODES = 64;
const MAX_VISIBLE_EDGES = 128;
const MAX_SITE_PREVIEWS = 4;
const RECORD_SIZE = 16;
const CALL_KIND = { 1: 'call', 4: 'indirect_call', 6: 'unresolved_call' };
const addressOrder = (a, b) => a < b ? -1 : a > b ? 1 : 0;

// A call site belongs to a function only if its complete instruction range
// lies inside one verified interval and intersects no competing interval.
function functionOwners(extents) {
    const ranges = [...extents].map(([address, extent]) => ({ start: BigInt(address), end: BigInt(address) + BigInt(extent.length) }))
        .sort((a, b) => addressOrder(a.start, b.start));
    let maximum = 0n;
    for (const range of ranges) {
        range.previousEnd = maximum;
        if (range.end > maximum) maximum = range.end;
    }
    return (start, length) => {
        const end = start + BigInt(length);
        let low = 0, high = ranges.length;
        while (low < high) {
            const mid = Math.floor((low + high) / 2);
            if (ranges[mid].start < end) low = mid + 1;
            else high = mid;
        }
        const candidate = ranges[low - 1];
        return candidate && candidate.start <= start && candidate.end >= end && candidate.previousEnd <= start ? candidate.start : null;
    };
}

export class NativeCallGraph {
    constructor(index) {
        this.index = index;
        this.referenceCount = index.referenceCount;
        this.nodes = new Map();
        this.outgoing = new Map();
        this.incoming = new Map();
        this.edgeCount = 0;
        this.callSites = 0;
        this.retainedSites = 0;
        this.unownedSites = 0;
        this.limit = false;
        const ownerAt = functionOwners(index.symbols.extents);
        for (const chunk of index.chunks) {
            const records = chunk.records;
            for (let at = 0; at < records.byteLength; at += RECORD_SIZE) {
                const kind = CALL_KIND[records.getUint8(at + 5)];
                if (!kind) continue;
                this.callSites++;
                const relative = records.getUint32(at, true);
                const address = chunk.address + BigInt(relative), length = records.getUint8(at + 4);
                const owner = ownerAt(address, length);
                if (owner === null) this.unownedSites++;
                const fromAddress = owner ?? address;
                const from = (owner === null ? 'site:' : 'function:') + hexAddress(fromAddress);
                const target = kind === 'unresolved_call' ? null : records.getBigUint64(at + 8, true);
                const targetKind = kind === 'unresolved_call' ? 'unresolved' : kind === 'indirect_call' ? 'slot' : index.executableTarget(target) ? 'function' : 'target';
                const to = target === null ? 'unresolved:' + from : targetKind + ':' + hexAddress(target);
                let edges = this.outgoing.get(from);
                let edge = edges?.get(to);
                if (!edge) {
                    if (this.edgeCount >= MAX_EDGES) { this.limit = true; continue; }
                    if (!edges) { edges = new Map(); this.outgoing.set(from, edges); }
                    edge = { from, to, kind, count: 0, sites: [] };
                    edges.set(to, edge);
                    if (!this.incoming.has(to)) this.incoming.set(to, []);
                    this.incoming.get(to).push(edge);
                    this.edgeCount++;
                    this.addNode(from, owner === null ? 'site' : 'function', fromAddress);
                    this.addNode(to, targetKind, target);
                }
                edge.count++;
                const inferred = !!(records.getUint8(at + 6) & 1);
                if (inferred) edge.inferred = true;
                this.retainedSites++;
                if (edge.sites.length < MAX_SITE_PREVIEWS) edge.sites.push({ address: hexAddress(address), offset: chunk.offset + relative, length, ...(inferred ? { inferred: true } : {}) });
            }
        }
    }

    describeNode(id, kind, address) {
        const value = address === null ? null : hexAddress(address);
        const resolved = address === null ? null : resolveAddress(this.index.layout, address);
        return { id, kind, address: value, names: this.index.symbols.names.get(value) ?? [],
            extent: kind === 'function' ? this.index.symbols.extents.get(value) ?? null : null,
            offset: resolved?.offset ?? null, executable: !!resolved?.range.executable };
    }

    addNode(id, kind, address) {
        if (!this.nodes.has(id)) this.nodes.set(id, this.describeNode(id, kind, address));
    }

    neighborhood(address, { direction, depth }) {
        const id = 'function:' + hexAddress(address);
        const root = this.nodes.get(id) ?? this.describeNode(id, 'function', address);
        const selected = new Map([[root.id, root]]);
        const queue = [{ id: root.id, depth: 0 }];
        const edges = new Set();
        let truncated = false;
        for (let cursor = 0; cursor < queue.length; cursor++) {
            const current = queue[cursor];
            if (current.depth >= depth) continue;
            const adjacent = [];
            if (direction !== 'incoming') adjacent.push(...(this.outgoing.get(current.id)?.values() ?? []));
            if (direction !== 'outgoing') adjacent.push(...(this.incoming.get(current.id) ?? []));
            adjacent.sort((a, b) => b.count - a.count || addressOrder(a.from, b.from) || addressOrder(a.to, b.to));
            for (const edge of adjacent) {
                if (edges.has(edge)) continue;
                const other = edge.from === current.id ? edge.to : edge.from;
                if (edges.size >= MAX_VISIBLE_EDGES || (!selected.has(other) && selected.size >= MAX_NODES)) { truncated = true; continue; }
                edges.add(edge);
                if (selected.has(other)) continue;
                const node = this.nodes.get(other);
                selected.set(other, node);
                if (node.kind === 'function') queue.push({ id: other, depth: current.depth + 1 });
            }
        }
        return { root: root.id, nodes: [...selected.values()], edges: [...edges], direction, depth, truncated,
            counts: { callSites: this.callSites, retainedSites: this.retainedSites, unownedSites: this.unownedSites, edgeGroups: this.edgeCount,
                incoming: this.incoming.get(root.id)?.length ?? 0, outgoing: this.outgoing.get(root.id)?.size ?? 0 },
            graphLimit: this.limit, coverage: this.index.state() };
    }
}

export function callGraphDot(report) {
    const quote = value => JSON.stringify(String(value));
    const scope = ['Indexed call graph', report.direction, 'depth ' + report.depth, report.coverage.complete ? 'complete index' : 'partial index',
        report.graphLimit ? 'edge limit reached' : '', report.truncated ? 'neighborhood limit reached' : ''].filter(Boolean).join(' · ');
    const lines = ['digraph BinaryLabCalls {', '  rankdir=LR;', '  labelloc=t;', '  label=' + quote(scope) + ';'];
    for (const node of report.nodes) {
        const label = [node.names.join(' / ') || node.kind, node.address ?? 'Unresolved call target'].join('\n');
        lines.push('  ' + quote(node.id) + ' [label=' + quote(label) + (node.id === report.root ? ', penwidth=2' : '') + '];');
    }
    for (const edge of report.edges) lines.push('  ' + quote(edge.from) + ' -> ' + quote(edge.to) + ' [label=' + quote(edge.kind + (edge.inferred ? ' (inferred)' : '') + ' × ' + edge.count) + '];');
    lines.push('}');
    return lines.join('\n') + '\n';
}
