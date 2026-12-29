// Export the actual decoded report, including unresolved exits and annotations.
const quote = value => JSON.stringify(String(value));

function instructionText(instruction) {
    const annotations = [];
    if (instruction.symbols?.length) annotations.push(instruction.symbols.map(quote).join(', '));
    for (const reference of instruction.references) {
        let label = reference.kind + (reference.inferred ? ' (inferred)' : '') + ' ' + reference.address;
        if (reference.symbols?.length) label += ' ' + reference.symbols.map(quote).join(', ');
        if (reference.preview) label += ' ' + reference.preview.encoding + ' ' + quote(reference.preview.text);
        annotations.push(label);
    }
    return instruction.address + '  ' + instruction.bytes.padEnd(44) + '  ' + instruction.text +
        (annotations.length ? '  ; ' + annotations.join(' | ') : '');
}

function dotQuote(value) {
    return '"' + String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')
        .replace(/[\r\n]/g, '\\n').replace(/[\x00-\x09\x0b\x0c\x0e-\x1f\x7f]/g, ' ') + '"';
}

export function exportNative(page, format) {
    if (format === 'json') return JSON.stringify(page, null, 2) + '\n';
    if (format === 'asm') {
        return ['; BinaryLab ' + (page.architecture === 'arm64' ? 'ARM64' : 'x86-64') + ' · ' + page.mode + ' · ' + page.start,
            ...page.warnings.map(warning => '; ' + quote(warning)),
            ...page.instructions.map(instructionText)].join('\n') + '\n';
    }
    if (format !== 'dot') throw new Error('Unsupported native export format.');
    const lines = ['digraph BinaryLab {', '  node [shape=box];'];
    for (const [index, block] of page.blocks.entries()) {
        const instructions = page.instructions.slice(block.first, block.first + block.count);
        const label = ['B' + (index + 1), ...instructions.map(ins => (ins.symbols?.length ? ins.symbols.join(' / ') + '\n' : '') + ins.address + ' ' + ins.text)].join('\n');
        lines.push('  b' + index + ' [label=' + dotQuote(label) + '];');
        for (const [edgeIndex, edge] of block.edges.entries()) {
            let target = 'b' + edge.block;
            if (edge.block === null) {
                target = 'exit_' + index + '_' + edgeIndex;
                const label = (edge.symbols?.length ? edge.symbols.join(' / ') + '\n' : '') + (edge.target ?? 'Unresolved indirect target');
                lines.push('  ' + target + ' [shape=ellipse, label=' + dotQuote(label) + '];');
            }
            lines.push('  b' + index + ' -> ' + target + ' [label=' + dotQuote(edge.kind) + '];');
        }
    }
    lines.push('}');
    return lines.join('\n') + '\n';
}
