"""Recover the guarded LLVM TypeSize diagnostic blocks removed by Ghidra."""

import argparse
import json
from pathlib import Path
import random
import re

import capstone as cs
import unicorn as uc
from unicorn import arm64_const as arm

from calls import branch_target
from corpus import scan_shard, verify_inputs
from recover import audit_light, checked_table
from shaders import digest, manifest, save


LLVM = '7AD78BA7-F522-38D8-A917-65C4FE3AC590'
REPORT = 0x2522620a0
MESSAGE = 0x2563df21f
# Incoming edges, first instruction, diagnostic call, join, input register,
# result register, result width. All PCs are bound to the image hash below.
BLOCKS = {
    2155: [(0x2505b7794, 0x2505ba4f8, 0x2505ba52c, 0x2505b77b4, 8, 19, 64),
           (0x2505c3c24, 0x2505c7c2c, 0x2505c7c60, 0x2505c3c44, 8, 19, 64)],
    4287: [(0x2506c0820, 0x2506c7884, 0x2506c78c8, 0x2506c0830, 24, 20, 32)],
    4713: [(0x2507317b0, 0x25073648c, 0x2507364c0, 0x2507317d0, 8, 23, 64),
           (0x250732d8c, 0x250738ef8, 0x250738f34, 0x250732d98, 8, 26, 32),
           (0x2507400c4, 0x25074507c, 0x2507450b0, 0x2507400e4, 8, 23, 64),
           (0x250741630, 0x250747d94, 0x250747dcc, 0x250741654, 8, 26, 32)],
}


def probe(code, base, record, first, stop):
    incoming, start, call, join, src, dst, bits = record
    last = call + (8 if call == 0x250738f34 else 4)
    if any(not first <= a < stop or a & 3 for a in (incoming, start, call, join, last)):
        raise ValueError('invalid TypeSize branch interval')
    word = lambda pc: int.from_bytes(code[pc-base:pc-base+4], 'little')
    md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_LITTLE_ENDIAN)
    _, _, op, operands = next(md.disasm_lite(code[incoming-base:incoming-base+4], incoming))
    if (op not in ('tbnz', 'cbnz', 'b.ne') or int(operands.split('#')[-1], 0) != start or
            word(call) >> 26 != 37 or branch_target(call, word(call)) != REPORT or
            word(last) >> 26 != 5 or branch_target(last, word(last)) != join):
        raise ValueError('unexpected TypeSize control flow')
    vm = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    page = min(start, join) & ~4095
    vm.mem_map(page, ((max(last, join)+4096) & ~4095) - page)
    vm.mem_write(start, code[start-base:last-base+4])
    seen = []

    def intercept(cpu, pc, size, data):
        seen.append(cpu.reg_read(arm.UC_ARM64_REG_X0))
        cpu.reg_write(arm.UC_ARM64_REG_X30, pc+4)
        cpu.reg_write(arm.UC_ARM64_REG_PC, pc+4)

    vm.hook_add(uc.UC_HOOK_CODE, intercept, begin=call, end=call)
    rng = random.Random(call)
    inputs = [((mask & 1) << 51) | ((mask >> 1) << 59) | flags | (k << 3) | (n << 19)
              for flags in (0, 2, 4, 6) for mask in range(4) for k, n in ((0, 0), (3, 7), (65535, 65535))]
    inputs += [rng.getrandbits(64) for _ in range(256)]
    for value in inputs:
        lo, hi = (value >> 3) & 65535, value >> 19
        vm.reg_write(arm.UC_ARM64_REG_X0 + src, value)
        vm.reg_write(arm.UC_ARM64_REG_X9, lo)
        vm.reg_write(arm.UC_ARM64_REG_X10, hi & 65535)
        vm.reg_write(arm.UC_ARM64_REG_X4, 0xdeadbeef)
        seen.clear()
        vm.emu_start(start, join, count=32)
        if bits == 32 and value & 2:
            hi &= 65535
        factor = hi if value & 4 or (call == 0x250738f34 and not value & 2) else lo
        result = (factor * lo) & ((1 << bits)-1)
        guard = (value >> (59 if value & 2 else 51)) & 1
        if (vm.reg_read(arm.UC_ARM64_REG_PC) != join or vm.reg_read(arm.UC_ARM64_REG_X0+dst) != result
                or seen != ([MESSAGE] if guard else []) or vm.reg_read(arm.UC_ARM64_REG_X4) != 0xdeadbeef):
            raise ValueError(f'{call:#x} failed differential check for {value:#x}')
    return len(inputs), f'{op} {operands}', last


def reconstruct(path, item, rows, n, code, cache_uuid):
    base = rows[0][0]
    a, z, *metadata = rows[n]
    file = path / 'bounded-light-signed' / f'{n:06}-{n+1:06}.c'
    output = path / 'bounded-typesize' / file.name
    if output.exists():
        [(addr, state, _, _, sha, _)] = scan_shard(output, rows)
        if addr != a or state != 'warning' or json.loads(output.with_suffix('.json').read_bytes())['body_sha256'] != sha.hex():
            raise ValueError('inconsistent saved TypeSize body')
        return
    [(addr, state, offset, size, sha, _)] = scan_shard(file, rows)
    body = file.read_bytes()[offset:offset+size].decode()
    missing = audit_light(body, memoryview(code).cast('I'), rows[n], base)
    if addr != a or state != 'partial' or missing != [b[2] for b in BLOCKS[n]]:
        raise ValueError('unexpected LLVM call audit')
    body, count = re.subn(r'^// WARNING: incomplete instruction flow, missing call sites .*\n', '', body, flags=re.M)
    if count != 1 or not body.endswith('}') or 'incomplete instruction flow' in body:
        raise ValueError('incomplete LLVM normal path')
    lines = [body.replace('// ARM64 call audit:', '// Before TypeSize block recovery:'), '',
             '// WARNING: Separate register-level reconstructions of omitted branches. Entry depends on the indicated',
             '// incoming edge. Reachability from the function entry is unproven. Scratch registers are omitted.']
    proofs = []
    for record in BLOCKS[n]:
        incoming, start, call, join, src, dst, bits = record
        checks, edge, last = probe(code, base, record, a, z)
        hi = 'v >> 19' if bits == 64 else '((v & 2) ? ((v >> 19) & 0xffff) : (v >> 19))'
        select = '((v & 4) || !(v & 2))' if call == 0x250738f34 else '(v & 4)'
        lines += [f'// From {incoming:#x} on {edge}', f'void block_{start:x}(Arm64State &state)', '{',
                  f'  uint64_t v = x{src}, lo = (v >> 3) & 0xffff, hi = {hi};']
        if src == 24:
            lines.append('  x26 = x19;')
        lines += [f'  x{dst} = u{bits}(lo * ({select} ? hi : lo));',
                  '  x8 = v & (1ULL << ((v & 2) ? 59 : 51));', '  if (x8 != 0) {', f'    x0 = {MESSAGE:#x};']
        if call == 0x250738f34:
            lines.append('    x19 = x4;')
        lines.append(f'    /* {call:#x} */ llvm::reportInvalidSizeRequest((const char *)x0);')
        if call == 0x250738f34:
            lines.append('    x4 = x19;')
        lines += ['  }', f'  resume_at({join:#x}, &state);', '}']
        proofs.append(dict(incoming=hex(incoming), start=hex(start), call=hex(call), join=hex(join), edge=edge,
                           last=hex(last), probes=checks, code_sha256=digest(code[start-base:last-base+4])))
    body = '\n'.join(lines).encode()
    proof = dict(sha256=item['sha256'], uuid=item['uuid'], cache_uuid=cache_uuid, ordinal=n, function=hex(a),
                 source=output.parent.name, body_sha256=digest(body), original_body_sha256=sha.hex(), blocks=proofs,
                 callee=hex(REPORT), diagnostic=hex(MESSAGE))
    manifest(output.with_suffix('.json'), proof)
    save(output, (f'// @function {a:x} {z:x} warning ' + ' '.join(metadata) + '\n').encode() + body + b'\n\n')
    [(addr, state, _, _, result, _)] = scan_shard(output, rows)
    if addr != a or state != 'warning' or result.hex() != proof['body_sha256']:
        raise ValueError('saved LLVM reconstruction failed validation')
    print(n, len(proofs), 'blocks', sum(p['probes'] for p in proofs), 'ARM64 comparisons')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    inventory = json.loads((args.root/'inventory.json').read_bytes())
    item, = [item for item in inventory['components'] if item['uuid'] == LLVM]
    path = args.root/item['directory']
    rows = verify_inputs(path, item)
    checked_table(path, item, 'calls-v2')
    code = (path/'text.bin').read_bytes()
    if (digest(code) != '3554c04795fe84fe9abc37c011946ab8adacbcadddd7c4b4c7087efca125d931' or
            not any(a == REPORT and 'reportInvalidSizeRequest' in name for a, _, name, *_ in rows)):
        raise ValueError('unexpected LLVM image')
    for n in BLOCKS:
        reconstruct(path, item, rows, n, code, inventory['cache_uuid'])


if __name__ == '__main__':
    main()
