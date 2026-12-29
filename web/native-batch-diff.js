import { fingerprintState } from './native-fingerprints.js';
import { hexAddress } from './native-engine.js';

const PAGE_SIZE = 32;
const MIN_INSTRUCTIONS = 6;
const ANCHORS = 12;
const MAX_POSTINGS = 32;
const MAX_CANDIDATES = 64;
const MAX_COMPARISONS = 131072;
const STEP_FUNCTIONS = 32;
const MIN_SIMILARITY = 72;
const MIN_MARGIN = 8;
const KINDS = ['identical', 'normalized', 'changed', 'unverified', 'ambiguous', 'only-a', 'only-b'];
const METHODS = ['symbol', 'exact', 'normalized', 'similarity'];

function collectEntries(catalog) {
    const records = new Map(catalog.records.map(record => [record.address, record]));
    const addresses = [...new Set([...catalog.symbols.functionNames.keys(), ...catalog.symbols.extents.keys()])].sort();
    return addresses.map(address => {
        const extent = catalog.symbols.extents.get(address), record = records.get(address);
        return { address, names: catalog.symbols.functionNames.get(address) ?? [], length: extent?.length ?? null,
            source: extent?.source ?? null, offset: record?.offset ?? null,
            exact: record?.exact ?? null, normalized: record?.normalized ?? null };
    });
}

function byKey(entries, keys) {
    const groups = new Map();
    for (const entry of entries) for (const key of keys(entry)) {
        if (key === null) continue;
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(entry);
    }
    return groups;
}

function sharedGroups(a, b, method, keys) {
    const left = byKey(a, keys), right = byKey(b, keys);
    return [...left].filter(([key]) => right.has(key)).map(([key, entries]) => ({ method, key, a: entries, b: right.get(key) }));
}

function memberships(relations) {
    const result = { a: new Map(), b: new Map() };
    for (const relation of relations) for (const side of ['a', 'b']) for (const entry of relation[side]) {
        if (!result[side].has(entry.address)) result[side].set(entry.address, []);
        result[side].get(entry.address).push(relation);
    }
    return result;
}

function groupLabel(group) {
    if (group.method === 'symbol') return 'Shared symbol: ' + group.key;
    if (group.method === 'exact') return 'Shared exact hash: ' + group.key;
    if (group.method === 'normalized') return 'Shared normalized hash: ' + group.key;
    return 'Similar instruction sequences';
}

// A connected component can have several aliases or shared fingerprints.
// Union the members of each relation without expanding a duplicate group
// into a cartesian product of possible pairs.
function ambiguousComponents(relations, usedA, usedB) {
    const parents = new Map(), sizes = new Map(), members = new Map(), active = [];
    function find(id) {
        let root = id;
        while (parents.get(root) !== root) root = parents.get(root);
        while (id !== root) { const next = parents.get(id); parents.set(id, root); id = next; }
        return root;
    }
    function join(a, b) {
        let left = find(a), right = find(b);
        if (left === right) return;
        if (sizes.get(left) < sizes.get(right)) [left, right] = [right, left];
        parents.set(right, left);
        sizes.set(left, sizes.get(left) + sizes.get(right));
    }
    for (const relation of relations) {
        const a = relation.a.filter(entry => !usedA.has(entry.address));
        const b = relation.b.filter(entry => !usedB.has(entry.address));
        if (!a.length || !b.length) continue;
        const ids = [];
        for (const [side, entries] of [['a', a], ['b', b]]) for (const entry of entries) {
            const id = side + entry.address;
            if (!parents.has(id)) { parents.set(id, id); sizes.set(id, 1); members.set(id, { side, entry }); }
            ids.push(id);
        }
        for (const id of ids.slice(1)) join(ids[0], id);
        active.push({ id: ids[0], relation });
    }
    const groups = new Map();
    for (const [id, member] of members) {
        const root = find(id);
        if (!groups.has(root)) groups.set(root, { a: [], b: [], evidence: new Set(), suggestions: [] });
        groups.get(root)[member.side].push(member.entry);
    }
    for (const { id, relation } of active) {
        const group = groups.get(find(id));
        group.evidence.add(groupLabel(relation));
        if (relation.method === 'similarity') group.suggestions.push({ a: relation.a[0].address, b: relation.b[0].address, similarity: relation.score });
    }
    return [...groups.values()].map(group => ({ kind: 'ambiguous', method: null, moved: null, a: group.a.sort(compareAddress), b: group.b.sort(compareAddress),
        similarity: null, evidence: [...group.evidence], conflicts: [], suggestions: group.suggestions.sort((a, b) => b.similarity - a.similarity) }));
}

function compareAddress(a, b) { return a.address.localeCompare(b.address); }

export function instructionSimilarity(a, b) {
    if (!a?.words.length || !b?.words.length) return null;
    let i = 0, j = 0, common = 0;
    while (i < a.words.length && j < b.words.length) {
        if (a.words[i] === b.words[j]) { common++; i++; j++; }
        else if (a.words[i] < b.words[j]) i++;
        else j++;
    }
    return Math.round(200 * common / (a.words.length + b.words.length));
}

function anchors(features) {
    const selected = [];
    for (const hash of features.words) {
        if (selected.length && selected[selected.length - 1] === hash) continue;
        selected.push(hash);
        if (selected.length === ANCHORS) break;
    }
    return selected;
}

function addRank(ranks, address, candidate, score) {
    if (!ranks.has(address)) ranks.set(address, []);
    const rank = ranks.get(address);
    rank.push({ candidate, score });
    rank.sort((a, b) => b.score - a.score || compareAddress(a.candidate, b.candidate));
    if (rank.length > 3) rank.pop();
}

function confident(rank) {
    return rank?.length && rank[0].score >= MIN_SIMILARITY && (rank.length === 1 || rank[0].score - rank[1].score >= MIN_MARGIN);
}

export class NativeBatchDiff {
    constructor(left, right) {
        if (left.layout?.architecture && right.layout?.architecture && left.layout.architecture !== right.layout.architecture) throw new Error('Function comparison requires the same architecture in both files.');
        if (!left.state().done || !right.state().done) throw new Error('Complete both body catalogs before matching functions.');
        this.left = left;
        this.right = right;
        this.a = collectEntries(left);
        this.b = collectEntries(right);
        this.usedA = new Set();
        this.usedB = new Set();
        this.rows = [];
        this.cursor = 0;
        this.comparisons = 0;
        this.candidateLimit = 0;
        this.comparisonLimit = false;
        this.commonAnchors = 0;
        this.noCandidates = 0;
        this.rankA = new Map();
        this.rankB = new Map();
        this.uncertainB = new Set();
        const names = sharedGroups(this.a, this.b, 'symbol', entry => entry.names);
        const exact = sharedGroups(this.a, this.b, 'exact', entry => [entry.exact]);
        const normalized = sharedGroups(this.a, this.b, 'normalized', entry => [entry.normalized]);
        this.relations = [...names, ...exact, ...normalized];
        this.members = memberships(this.relations);
        const uniqueNames = names.filter(group => group.a.length === 1 && group.b.length === 1);
        const nameMembers = memberships(uniqueNames);
        const conflicts = { a: new Set(), b: new Set() };
        for (const [side, opposite] of [['a', 'b'], ['b', 'a']]) for (const [address, groups] of nameMembers[side]) {
            if (new Set(groups.map(group => group[opposite][0].address)).size > 1) {
                conflicts[side].add(address);
                for (const group of groups) conflicts[opposite].add(group[opposite][0].address);
            }
        }
        for (const group of uniqueNames) {
            const [a] = group.a, [b] = group.b;
            if (!conflicts.a.has(a.address) && !conflicts.b.has(b.address) && !this.usedA.has(a.address) && !this.usedB.has(b.address)) this.pair(a, b, 'symbol');
        }
        for (const group of [...exact, ...normalized]) {
            if (group.a.length !== 1 || group.b.length !== 1) continue;
            const [a] = group.a, [b] = group.b;
            if (conflicts.a.has(a.address) || conflicts.b.has(b.address) || this.usedA.has(a.address) || this.usedB.has(b.address)) continue;
            this.pair(a, b, group.method);
        }
        // Reserve any remaining symbol or fingerprint evidence for explicit
        // review. Similarity is only used where stronger evidence is absent.
        this.similarityA = this.a.filter(entry => !this.usedA.has(entry.address) && !this.members.a.has(entry.address) && (left.features.get(entry.address)?.count ?? 0) >= MIN_INSTRUCTIONS);
        const similarityB = this.b.filter(entry => !this.usedB.has(entry.address) && !this.members.b.has(entry.address) && (right.features.get(entry.address)?.count ?? 0) >= MIN_INSTRUCTIONS);
        this.postings = new Map();
        for (const entry of similarityB) for (const hash of anchors(right.features.get(entry.address))) {
            if (!this.postings.has(hash)) this.postings.set(hash, []);
            const bucket = this.postings.get(hash);
            if (bucket === null) continue;
            if (bucket.length >= MAX_POSTINGS) { this.postings.set(hash, null); this.commonAnchors++; }
            else bucket.push(entry);
        }
        this.done = false;
        if (!similarityB.length || !this.similarityA.length) {
            this.noCandidates = this.similarityA.length;
            this.cursor = this.similarityA.length;
            this.finish();
        }
    }

    pair(a, b, method) {
        const kind = a.exact === null || b.exact === null ? 'unverified' : a.exact === b.exact ? 'identical' : a.normalized !== null && a.normalized === b.normalized ? 'normalized' : 'changed';
        const evidence = this.members.a.get(a.address)?.filter(group => group.b.includes(b)).map(groupLabel) ?? [];
        if (method === 'similarity') evidence.push('Mutual best sampled instruction match');
        const conflicts = [];
        for (const [side, entry, counterpart] of [['a', a, b], ['b', b, a]]) {
            const other = side === 'a' ? 'b' : 'a';
            for (const group of this.members[side].get(entry.address) ?? []) {
                if (group[side].length === 1 && group[other].length === 1 && group[other][0] !== counterpart) conflicts.push({ method: group.method, key: group.key, side: other, address: group[other][0].address });
            }
        }
        this.rows.push({ kind, method, a: [a], b: [b], moved: a.address !== b.address, similarity: instructionSimilarity(this.left.features.get(a.address), this.right.features.get(b.address)), evidence, conflicts, suggestions: [] });
        this.usedA.add(a.address);
        this.usedB.add(b.address);
    }

    step() {
        if (this.done) return this.state();
        const stop = Math.min(this.similarityA.length, this.cursor + STEP_FUNCTIONS);
        for (; this.cursor < stop; this.cursor++) {
            const a = this.similarityA[this.cursor];
            const features = this.left.features.get(a.address);
            const candidates = new Map();
            for (const hash of anchors(features)) for (const b of this.postings.get(hash) ?? []) {
                const other = this.right.features.get(b.address);
                if (Math.min(features.count, other.count) * 100 < Math.max(features.count, other.count) * 65) continue;
                candidates.set(b, (candidates.get(b) ?? 0) + 1);
            }
            const eligible = [...candidates].filter(([, shared]) => shared >= 2).map(([b]) => b);
            if (!eligible.length) { this.noCandidates++; continue; }
            if (eligible.length > MAX_CANDIDATES) {
                this.candidateLimit++;
                for (const b of eligible) this.uncertainB.add(b.address);
                continue;
            }
            if (this.comparisons + eligible.length > MAX_COMPARISONS) { this.comparisonLimit = true; break; }
            for (const b of eligible) {
                const score = instructionSimilarity(features, this.right.features.get(b.address));
                this.comparisons++;
                if (score === null) continue;
                addRank(this.rankA, a.address, b, score);
                addRank(this.rankB, b.address, a, score);
            }
        }
        if (this.comparisonLimit || this.cursor === this.similarityA.length) this.finish();
        return this.state();
    }

    finish() {
        if (!this.comparisonLimit) {
            for (const a of this.similarityA) {
                const rank = this.rankA.get(a.address);
                if (!confident(rank)) continue;
                const b = rank[0].candidate, reverse = this.rankB.get(b.address);
                if (this.uncertainB.has(b.address) || !confident(reverse) || reverse[0].candidate !== a) continue;
                this.pair(a, b, 'similarity');
            }
        }
        const similar = [];
        const seen = new Set();
        const retain = (a, b, score) => {
            if (score < MIN_SIMILARITY || this.usedA.has(a.address) || this.usedB.has(b.address)) return;
            const key = a.address + b.address;
            if (!seen.has(key)) { seen.add(key); similar.push({ method: 'similarity', a: [a], b: [b], score }); }
        };
        for (const a of this.similarityA) for (const { candidate, score } of this.rankA.get(a.address) ?? []) retain(a, candidate, score);
        for (const b of this.b) for (const { candidate, score } of this.rankB.get(b.address) ?? []) retain(candidate, b, score);
        const ambiguous = ambiguousComponents([...this.relations, ...similar], this.usedA, this.usedB);
        for (const row of ambiguous) {
            this.rows.push(row);
            for (const entry of row.a) this.usedA.add(entry.address);
            for (const entry of row.b) this.usedB.add(entry.address);
        }
        for (const [side, entries, used] of [['a', this.a, this.usedA], ['b', this.b, this.usedB]]) for (const entry of entries) {
            if (used.has(entry.address)) continue;
            const opposite = side === 'a' ? 'b' : 'a';
            const conflicts = [];
            for (const group of this.members[side].get(entry.address) ?? []) {
                const counterpart = group[opposite];
                // The other side was already matched or assigned to an ambiguous group.
                conflicts.push({ method: group.method, key: group.key, side: opposite, address: counterpart[0].address, count: counterpart.length });
            }
            this.rows.push({ kind: side === 'a' ? 'only-a' : 'only-b', method: null, moved: null, a: side === 'a' ? [entry] : [], b: side === 'b' ? [entry] : [],
                similarity: null, evidence: [], conflicts, suggestions: [] });
        }
        this.rows.sort((a, b) => (a.a[0]?.address ?? 'Z').localeCompare(b.a[0]?.address ?? 'Z') || (a.b[0]?.address ?? '').localeCompare(b.b[0]?.address ?? ''));
        this.counts = Object.fromEntries(KINDS.map(kind => [kind, { groups: 0, a: 0, b: 0 }]));
        this.movedPairs = this.rows.filter(row => row.moved).length;
        for (const row of this.rows) {
            const count = this.counts[row.kind];
            count.groups++; count.a += row.a.length; count.b += row.b.length;
        }
        this.postings.clear();
        this.rankA.clear(); this.rankB.clear();
        this.members.a.clear(); this.members.b.clear();
        this.usedA.clear(); this.usedB.clear(); this.uncertainB.clear();
        this.relations = [];
        this.done = true;
    }

    state() {
        return { done: this.done, a: this.a.length, b: this.b.length, similarityTotal: this.similarityA.length,
            similarityProcessed: this.cursor, comparisons: this.comparisons, candidateLimit: this.candidateLimit,
            comparisonLimit: this.comparisonLimit, movedPairs: this.movedPairs ?? 0, commonAnchors: this.commonAnchors, noCandidates: this.noCandidates,
            coverage: fingerprintState(this.left, this.right) };
    }

    query({ filter = 'all', method = 'all', query = '', from = 0 } = {}) {
        if (!this.done) throw new Error('Complete the function comparison before reading its report.');
        if (!['all', 'moved', ...KINDS].includes(filter) || !['all', ...METHODS].includes(method) || typeof query !== 'string' || query.length > 512 || !Number.isInteger(from) || from < 0 || from > this.a.length + this.b.length) throw new Error('Invalid batch comparison query.');
        const needle = query.trim().toLowerCase();
        const numeric = /^(?:0x[0-9a-f]{1,16}|[0-9]{1,20})$/i.test(needle) ? BigInt(needle) : null;
        const address = numeric !== null && numeric <= 0xffffffffffffffffn ? hexAddress(numeric).toLowerCase() : null;
        const rows = [];
        let total = 0;
        for (const row of this.rows) {
            if (filter === 'moved' ? !row.moved : filter !== 'all' && filter !== row.kind) continue;
            if (method !== 'all' && method !== row.method) continue;
            if (needle && ![...row.a, ...row.b].some(entry => entry.address.toLowerCase() === address || entry.address.toLowerCase().includes(needle) || entry.names.some(name => name.toLowerCase().includes(needle)))) continue;
            if (total >= from && rows.length < PAGE_SIZE) rows.push({ ...row, a: row.a.slice(0, 4), b: row.b.slice(0, 4), aCount: row.a.length, bCount: row.b.length,
                evidence: row.evidence.slice(0, 4), evidenceCount: row.evidence.length, conflicts: row.conflicts.slice(0, 4), conflictCount: row.conflicts.length,
                suggestions: row.suggestions.slice(0, 4), suggestionCount: row.suggestions.length });
            total++;
        }
        return { rows, counts: this.counts, total, next: from + rows.length < total ? from + rows.length : null, state: this.state() };
    }

    export() {
        if (!this.done) throw new Error('Complete the function comparison before exporting its report.');
        return { version: 1, state: this.state(), counts: this.counts, rows: this.rows,
            matching: { similarity: 'Dice similarity of sorted, hashed adjacent normalized instruction pairs; sampled anchors, mutual best and margin required.',
                minimumInstructions: MIN_INSTRUCTIONS, minimumSimilarity: MIN_SIMILARITY, minimumMargin: MIN_MARGIN, anchors: ANCHORS,
                maxPostings: MAX_POSTINGS, maxCandidates: MAX_CANDIDATES, maxComparisons: MAX_COMPARISONS },
            scope: 'Indexed named functions and verified declared bodies. Unmatched entries are candidates within the catalog coverage; hashes and similarity do not establish behavioral equivalence.' };
    }
}

export function batchDiffCsv(report) {
    // Quote every field; neutralize formula-like names when opened in a spreadsheet.
    const field = value => {
        let text = String(value ?? '');
        if (/^[\s\u0000-\u001f]*[=+\-@]/.test(text) || /^[\t\r\n]/.test(text)) text = "'" + text;
        return '"' + text.replaceAll('"', '""') + '"';
    };
    const line = values => values.map(field).join(',');
    const addresses = entries => entries.map(entry => entry.address).join(' | ');
    const names = entries => entries.flatMap(entry => entry.names).join(' | ');
    const sizes = entries => entries.map(entry => entry.length ?? '').join(' | ');
    const output = [line(['status', 'method', 'similarity_percent', 'address_moved', 'file_a', 'file_b', 'addresses_a', 'addresses_b', 'names_a', 'names_b', 'sizes_a', 'sizes_b', 'evidence', 'conflicts', 'suggestions', 'exact_bodies_a', 'declared_bodies_a', 'exact_bodies_b', 'declared_bodies_b', 'similarity_limit_reached'])];
    for (const row of report.rows) output.push(line([row.kind, row.method, row.similarity, row.moved ?? null, report.files?.a, report.files?.b,
        addresses(row.a), addresses(row.b), names(row.a), names(row.b), sizes(row.a), sizes(row.b), row.evidence.join(' | '),
        row.conflicts.map(conflict => `${conflict.method} ${conflict.side.toUpperCase()} ${conflict.address}`).join(' | '),
        row.suggestions.map(pair => `${pair.a} ↔ ${pair.b} (${pair.similarity}%)`).join(' | '),
        report.state.coverage.a.exact, report.state.coverage.a.total, report.state.coverage.b.exact, report.state.coverage.b.total,
        report.state.comparisonLimit || report.state.candidateLimit > 0]));
    return output.join('\r\n') + '\r\n';
}
