// A64 address immediates can occupy only part of a byte; x86 fields use
// whole bytes. Keep register, opcode and condition bits in both cases.
export function addressByteMask(instruction, index) {
    let mask = 0;
    for (const field of instruction.address_fields ?? []) {
        const relative = index - field.offset;
        if (relative >= 0 && relative < field.length) mask |= field.mask === undefined ? 255 : (field.mask >>> (8 * relative)) & 255;
    }
    return mask;
}
