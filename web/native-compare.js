import { addressByteMask } from './native-address-fields.js';

const PAIR_PAGE_SIZE = 32;
const ROW_KINDS = ['identical', 'address', 'reference', 'modified', 'removed', 'added'];

// Only names belonging to validated executable symbols participate in pairing.
// A name repeated at a second address in either image is ambiguous.
function byName(addresses) {
    const result = new Map();
    for (const [address, names] of addresses) for (const name of names) {
        if (!result.has(name)) result.set(name, new Set());
        result.get(name).add(address);
    }
    return result;
}

export function nativeFunctionPairs(a, b, { query = '', filter = 'shared', from = 0 } = {}) {
    if (typeof query !== 'string' || query.length > 512 || !['all', 'shared', 'only-a', 'only-b', 'ambiguous'].includes(filter) ||
        !Number.isInteger(from) || from < 0 || from > 16384) throw new Error('Invalid function pairing query.');
    const left = byName(a.functionNames);
    const right = byName(b.functionNames);
    const names = [...new Set([...left.keys(), ...right.keys()])].sort();
    const counts = { shared: 0, 'only-a': 0, 'only-b': 0, ambiguous: 0 };
    const entries = [];
    let total = 0;
    const needle = query.trim().toLowerCase();
    for (const name of names) {
        const aAddresses = left.get(name) ?? new Set();
        const bAddresses = right.get(name) ?? new Set();
        const kind = !aAddresses.size ? 'only-b' : !bAddresses.size ? 'only-a' : aAddresses.size === 1 && bAddresses.size === 1 ? 'shared' : 'ambiguous';
        counts[kind]++;
        if ((filter !== 'all' && filter !== kind) || (needle && !name.toLowerCase().includes(needle))) continue;
        if (total >= from && entries.length < PAIR_PAGE_SIZE) {
            entries.push({ name, kind, a: [...aAddresses].sort().slice(0, 4), b: [...bAddresses].sort().slice(0, 4),
                aCount: aAddresses.size, bCount: bAddresses.size });
        }
        total++;
    }
    return { entries, counts, total, next: from + entries.length < total ? from + entries.length : null };
}

// Mask only constants located by the iced decoder for recognized static
// address references. Register encodings, arithmetic constants and every other
// byte remain in the alignment key.
function shape(instruction) {
    const bytes = instruction.bytes.split(' ');
    for (let i = 0; i < bytes.length; i++) {
        const mask = addressByteMask(instruction, i);
        if (mask === 255) bytes[i] = '??';
        else if (mask) bytes[i] = (parseInt(bytes[i], 16) & ~mask).toString(16).padStart(2, '0') + '/' + mask.toString(16).padStart(2, '0');
    }
    return instruction.flow + ':' + instruction.references.map(reference => reference.kind).join(',') + ':' + bytes.join(' ');
}

// Weighted LCS over bounded decoded instruction windows. The match count is
// primary; exact byte matches break ties between equivalent-length alignments.
function alignedPairs(a, b) {
    const aKeys = a.map(shape), bKeys = b.map(shape);
    const width = b.length + 1;
    const scores = new Uint32Array((a.length + 1) * width);
    const weight = Math.max(a.length, b.length) + 1;
    const match = (i, j) => aKeys[i] === bKeys[j] ? weight + Number(a[i].bytes === b[j].bytes) : 0;
    for (let i = a.length - 1; i >= 0; i--) for (let j = b.length - 1; j >= 0; j--) {
        const at = i * width + j;
        const value = match(i, j);
        scores[at] = Math.max(scores[at + width], scores[at + 1], value ? value + scores[at + width + 1] : 0);
    }
    const anchors = [];
    let i = 0, j = 0;
    while (i < a.length && j < b.length) {
        const at = i * width + j;
        const value = match(i, j);
        if (value && scores[at] === value + scores[at + width + 1]) {
            anchors.push([i++, j++]);
        } else if (scores[at + width] >= scores[at + 1]) i++;
        else j++;
    }
    return anchors;
}

function referenceMatch(a, b, aNames, bNames, forward, reverse) {
    if (!a || !b || a.kind !== b.kind) return 'changed';
    // Targets within the aligned instruction windows must agree with the
    // chosen correspondence. A coincidentally equal VA is insufficient there.
    if (forward.has(a.address) || reverse.has(b.address)) {
        return forward.get(a.address) === b.address ? 'aligned target' : 'changed';
    }
    if (a.address === b.address) return 'same address';
    for (const name of a.symbols ?? []) {
        const left = aNames.get(name), right = bNames.get(name);
        if (left?.size === 1 && right?.size === 1 && left.has(a.address) && right.has(b.address)) return 'indexed symbol';
    }
    return 'changed';
}

export function compareNativeReports(a, b, { aSymbols, bSymbols }) {
    if (a.architecture && b.architecture && a.architecture !== b.architecture) throw new Error('Native code comparison requires the same architecture in both files.');
    if (a.instructions.length > 512 || b.instructions.length > 512) throw new Error('Native comparison exceeds the instruction limit.');
    const anchors = alignedPairs(a.instructions, b.instructions);
    const forward = new Map(anchors.map(([i, j]) => [a.instructions[i].address, b.instructions[j].address]));
    const reverse = new Map(anchors.map(([i, j]) => [b.instructions[j].address, a.instructions[i].address]));
    const aNames = byName(aSymbols.names), bNames = byName(bSymbols.names);
    const rows = [];
    const counts = Object.fromEntries(ROW_KINDS.map(kind => [kind, 0]));
    function push(kind, ai, bi, references = []) {
        rows.push({ kind, a: ai, b: bi, references });
        counts[kind]++;
    }
    let ai = 0, bi = 0;
    function gap(aEnd, bEnd) {
        while (ai < aEnd && bi < bEnd) push('modified', ai++, bi++);
        while (ai < aEnd) push('removed', ai++, null);
        while (bi < bEnd) push('added', null, bi++);
    }
    for (const [i, j] of anchors) {
        gap(i, j);
        const left = a.instructions[i], right = b.instructions[j];
        const references = left.references.map((reference, k) => referenceMatch(reference, right.references[k], aNames, bNames, forward, reverse));
        const changed = references.includes('changed');
        const sameTargets = left.references.every((reference, k) => reference.address === right.references[k].address);
        const kind = changed ? 'reference' : left.bytes === right.bytes && sameTargets ? 'identical' : 'address';
        push(kind, i, j, references);
        ai = i + 1;
        bi = j + 1;
    }
    gap(a.instructions.length, b.instructions.length);
    return { a, b, rows, counts };
}

export const NATIVE_DIFF_LABELS = {
    identical: 'Same bytes and addresses', address: 'Address adjustment', reference: 'Reference changed',
    modified: 'Modified encoding', removed: 'Only in A', added: 'Only in B'
};

export function nativeComparisonText(report) {
    const lines = ['BinaryLab native instruction comparison' + (report.a.architecture ? ' · ' + report.a.architecture : ''),
        'Heuristic alignment of bounded code analyses; address adjustments are not proof of behavioral equivalence.'];
    for (const [label, page, name] of [['A', report.a, report.files?.a], ['B', report.b, report.files?.b]]) {
        lines.push(label + ' ' + (name ? JSON.stringify(name) + ' · ' : '') + page.start + ' (' + page.mode + ', ' + page.reason + ')');
        if (page.extent) lines.push('  Declared body: ' + page.extent.length + ' B · ' + page.extent.source);
        for (const warning of page.warnings) lines.push('  Warning: ' + JSON.stringify(warning));
    }
    lines.push(...Object.entries(report.counts).map(([kind, count]) => NATIVE_DIFF_LABELS[kind] + ': ' + count));
    for (const row of report.rows) {
        lines.push('', NATIVE_DIFF_LABELS[row.kind] + (row.references.length ? ' · ' + row.references.join(', ') : ''));
        for (const [side, page, index] of [['A', report.a, row.a], ['B', report.b, row.b]]) {
            const instruction = index === null ? null : page.instructions[index];
            lines.push(side + ' ' + (instruction ? instruction.address + '  ' + instruction.bytes + '  ' + instruction.text : '—'));
            for (const reference of instruction?.references ?? []) lines.push('  ' + reference.kind + (reference.inferred ? ' (inferred)' : '') + ' ' + reference.address +
                (reference.symbols?.length ? ' ' + JSON.stringify(reference.symbols) : '') + (reference.preview ? ' ' + JSON.stringify(reference.preview.text) : ''));
        }
    }
    return lines.join('\n') + '\n';
}
