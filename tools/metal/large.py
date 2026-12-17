"""Recover AGX exception cleanup and WGSL registration code at ARM64 register level."""

import argparse
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import re
import sys
import uuid

import capstone as cs
from capstone.arm64 import ARM64_EXT_UXTW, ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG, ARM64_SFT_LSL

from calls import branch_target, indirect_call
from corpus import scan_shard, verify_inputs
from extract import identifier
from landing import read_cleanup
from recover import audit_light, checked_table
from retry import call_prefix
from shaders import digest, manifest, save


# These large generated lookups and serializers have complete, independently
# recovered switch tables. Keep ordinal selection tied to each image UUID.
COMPILER_TARGETS = {
    '3C373EF8-4B88-3529-8E15-ADB5CB461F7F': (2308, 3247),
    '1F6ED916-3AA6-37CB-BDFE-C244F8F2AF9D': (16584, 16606),
}


def reg(name):
    return {'fp': 'x29', 'lr': 'x30'}.get(name, name)


def read(name):
    if name in ('wzr', 'xzr'):
        return '0'
    if name.startswith('w'):
        return f'u32(x{name[1:]})'
    if name.startswith('d'):
        return f'u64(q{name[1:]})'
    return name


def assign(name, expr):
    if name.startswith('w'):
        return f'x{name[1:]} = u32({expr});'
    if name.startswith('d'):
        return f'q{name[1:]} = zext128(u64({expr}));'
    return f'{name} = {expr};'


def operand(ins, op):
    if op.type == ARM64_OP_IMM:
        expr = hex(op.imm)
    elif op.type == ARM64_OP_REG:
        expr = read(reg(ins.reg_name(op.reg)))
    else:
        raise ValueError(f'unexpected operand at {ins.address:#x}')
    if op.ext or op.shift.type not in (0, ARM64_SFT_LSL):
        raise ValueError(f'unhandled register extension at {ins.address:#x}')
    if op.shift.value:
        return f'({expr} << {op.shift.value})'
    return expr


def memory(ins, ops):
    suffix = ''
    if ins.writeback and ins.mnemonic == 'ldp' and ops[-1].type == ARM64_OP_IMM:
        suffix = f' sp += {ops[-1].imm:#x};'
        ops = ops[:-1]
    op = ops[-1]
    if op.type != ARM64_OP_MEM or op.ext not in (0, ARM64_EXT_UXTW) or op.shift.type not in (0, ARM64_SFT_LSL):
        raise ValueError(f'unsupported memory operand at {ins.address:#x}')
    base = reg(ins.reg_name(op.mem.base))
    if suffix and base != 'sp':
        raise ValueError('expected stack post-index')
    address = base
    if op.mem.index:
        idx = read(reg(ins.reg_name(op.mem.index)))
        if op.ext == ARM64_EXT_UXTW:
            idx = f'u64({idx})'
        address += f' + ({idx} << {op.shift.value})'
    if op.mem.disp:
        address += f' {"-" if op.mem.disp < 0 else "+"} {abs(op.mem.disp):#x}'
    prefix = ''
    if ins.writeback and not suffix:
        if not ins.op_str.endswith('!'):
            raise ValueError('unsupported post-indexed load')
        prefix, address = f'{base} = {address}; ', base
    regs = [reg(ins.reg_name(o.reg)) for o in ops[:-1]]
    if ins.mnemonic == 'ldadd' and regs == ['w8', 'w8']:
        return assign('w8', f'atomic_fetch_add32_relaxed({address}, u32(x8))')
    if len(regs) != (2 if ins.mnemonic in ('ldp', 'stp') else 1):
        raise ValueError('unexpected register count')
    if len(regs) == 2 and base in regs:
        raise ValueError('paired access needs saved base')
    result = []
    for index, name in enumerate(regs):
        bits = {'w': 32, 'x': 64, 'q': 128, 'd': 64}[name[0]]
        if ins.mnemonic.endswith('b'):
            bits = 8
        if ins.mnemonic.endswith('h'):
            bits = 16
        if ins.mnemonic == 'ldrsw':
            bits = 32
        addr = address if index == 0 else f'{address} + {bits//8}'
        if ins.mnemonic.startswith('st'):
            result.append(f'store{bits}({addr}, {read(name)});')
        else:
            value = f'load{bits}({addr})'
            if ins.mnemonic in ('ldrsb', 'ldursb'):
                value = f'i8({value})'
            if ins.mnemonic == 'ldrsw':
                value = f'i32({value})'
            result.append(assign(name, value))
    return prefix + ' '.join(result) + suffix


def translate(ins, names, edges, calls, *, compiler=False):
    pc, m, ops = ins.address, ins.mnemonic, ins.operands
    word = int.from_bytes(ins.bytes, 'little')
    if m == 'autda':
        dst, modifier = [operand(ins, op) for op in ops]
        return assign(dst, f'authenticate_da({dst}, {modifier})')
    if m == 'blraa' and indirect_call(word):
        calls[pc] = None
        target, modifier = [operand(ins, op) for op in ops]
        return f'x30 = {pc+4:#x}; call_abi(authenticate_ia({target}, {modifier}), &state);'
    if m == 'bl':
        dest = ops[0].imm
        if word >> 26 != 37 or branch_target(pc, word) != dest:
            raise ValueError(f'inconsistent BL at {pc:#x}')
        calls[pc] = dest
        target = names.get(dest, identifier('', dest))
        return f'x30 = {pc+4:#x}; call_abi({target}, &state);'
    if m in ('b', 'b.ne', 'b.eq', 'b.hi', 'b.hs', 'b.ls', 'b.lo', 'b.ge', 'b.gt', 'b.lt', 'b.le',
             'cbz', 'cbnz', 'tbz', 'tbnz'):
        dest = ops[-1].imm
        width = 14 if m.startswith('t') else 19
        delta = (word >> 5) & ((1 << width)-1)
        check = pc + ((delta ^ (1 << (width-1))) - (1 << (width-1))) * 4
        if (branch_target(pc, word) if m == 'b' else check) != dest:
            raise ValueError(f'inconsistent branch at {pc:#x}')
        edges[pc] = dest
        jump = f'goto L_{dest:x};'
        if m == 'b':
            return jump
        if m.startswith('b.') and compiler:
            condition = f'condition_{m[2:]}(NZCV)'
        elif m in ('b.eq', 'b.ne'):
            condition = 'Z' if m == 'b.eq' else '!Z'
        else:
            test = operand(ins, ops[0])
            if m.startswith('t'):
                test = f'bit({test}, {ops[1].imm})'
            condition = f'{test} {"!=" if m.endswith("nz") else "=="} 0'
        return f'if ({condition}) {jump}'
    if m in ('ldr', 'ldur', 'ldp', 'ldrb', 'ldurb', 'ldrh', 'ldurh', 'ldrsw', 'ldrsb', 'ldursb',
             'str', 'strh', 'strb', 'stur', 'sturb', 'stp', 'ldadd'):
        return memory(ins, ops)
    if m == 'ret' and not ops:
        return 'return return_abi(x30, &state);'
    if m == 'pacibsp':
        return 'x30 = sign_ib(x30, sp);'
    if m == 'retab':
        return 'return authenticated_return_ib(x30, sp, &state);'
    if compiler and m in ('cmp', 'subs', 'ccmp'):
        left, right = ops[1:] if m == 'subs' else ops[:2]
        width = 32 if ins.reg_name(left.reg).startswith('w') else 64
        lhs, rhs = operand(ins, left), operand(ins, right)
        flags = f'sub_flags{width}({lhs}, {rhs})'
        if m == 'ccmp':
            flags = f'condition_{ins.op_str.split()[-1]}(NZCV) ? {flags} : {ops[2].imm:#x}'
        result = f'NZCV = {flags};'
        if m == 'subs':
            result += ' ' + assign(reg(ins.reg_name(ops[0].reg)), f'{lhs} - {rhs}')
        return result
    if m == 'autibsp':
        return 'x30 = authenticate_ib(x30, sp);'
    if m == 'brk':
        return f'trap({ops[0].imm:#x});'
    if m == 'cmp':
        return f'Z = ({operand(ins, ops[0])} == {operand(ins, ops[1])});'
    dst = reg(ins.reg_name(ops[0].reg))
    if m == 'paciza':
        return assign(dst, f'sign_ia({dst}, 0)')
    if m == 'movi' and ins.op_str == 'v0.2s, #1':
        return 'q0 = zext128(0x0000000100000001);'
    if m == 'cset' and compiler:
        return assign(dst, f'condition_{ins.op_str.split()[-1]}(NZCV)')
    if m == 'cset' and ins.op_str.endswith(', eq'):
        return assign(dst, 'Z')
    if m in ('mov', 'adrp', 'adr'):
        return assign(dst, operand(ins, ops[1]))
    if compiler and m in ('sxtb', 'neg', 'lsl', 'ror', 'eor', 'csel', 'cinc'):
        left = operand(ins, ops[1])
        cond = ins.op_str.split()[-1]
        if m == 'sxtb':
            return assign(dst, f'i8({left})')
        if m == 'neg':
            return assign(dst, f'-{left}')
        if m == 'cinc':
            return assign(dst, f'{left} + condition_{cond}(NZCV)')
        right = operand(ins, ops[2])
        if m == 'csel':
            return assign(dst, f'condition_{cond}(NZCV) ? {left} : {right}')
        if m == 'eor':
            return assign(dst, f'{left} ^ {right}')
        width = 32 if dst.startswith('w') else 64
        return assign(dst, f'{m}{width}({left}, {right} & {width-1})')
    if m == 'movk':
        return assign(dst, f'({dst} & ~{0xffff << ops[1].shift.value:#x}) | {operand(ins, ops[1])}')
    if m in ('add', 'sub', 'and', 'orr', 'umull', 'csel'):
        left, right = (operand(ins, op) for op in ops[1:])
        if m == 'umull':
            return assign(dst, f'u64({left}) * u64({right})')
        if m == 'csel' and ins.op_str.endswith(', eq'):
            return assign(dst, f'Z ? {left} : {right}')
        symbol = {'add': '+', 'sub': '-', 'and': '&', 'orr': '|'}[m]
        return assign(dst, f'{left} {symbol} {right}')
    raise ValueError(f'unsupported at {pc:#x}: {m} {ins.op_str}')


def lift(raw, start, entries, names, noreturn, strings, *, dispatch=None, literals=None):
    md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    stop = start + len(raw)
    edges, calls, statements, terminal, keys = {}, {}, [], set(), []
    compiler = dispatch is not None
    switches, tails = {}, {}
    string_page = None
    adrp = None
    for ins in md.disasm(raw, start):
        pc = ins.address
        if pc != start + len(statements)*4 or ins.size != 4:
            raise ValueError('noncontiguous ARM64 decode')
        if compiler and ins.mnemonic == 'br':
            if ins.op_str != 'x16' or pc not in dispatch:
                raise ValueError(f'unresolved computed branch at {pc:#x}')
            switches[pc] = set(dispatch[pc])
            cases = [f'case {dest:#x}: goto L_{dest:x};' for dest in sorted(switches[pc])]
            line = 'switch (x16) {\n    ' + '\n    '.join(cases) + '\n  }'
        else:
            line = translate(ins, names, edges, calls, compiler=compiler)
        if compiler and ins.mnemonic == 'b' and not start <= edges[pc] < stop:
            target = edges.pop(pc)
            if target not in names:
                raise ValueError(f'unknown external branch at {pc:#x}')
            tails[hex(pc)] = hex(target)
            line = f'return tail_call_abi({names[target]}, &state);'
        if ins.mnemonic in ('b', 'br', 'brk', 'ret', 'retab') or calls.get(pc) in noreturn:
            terminal.add(pc)
        if compiler and adrp and ins.mnemonic == 'add':
            parts = ins.operands
            if parts[1].type == ARM64_OP_REG and parts[1].reg == adrp[0] and parts[2].type == ARM64_OP_IMM:
                key = hex(adrp[1] + (parts[2].imm << parts[2].shift.value))
                if key in literals:
                    line += ' // literal ' + json.dumps(literals[key])
        if compiler:
            adrp = (ins.operands[0].reg, ins.operands[1].imm) if ins.mnemonic == 'adrp' else None
        if string_page is not None:
            if ins.mnemonic != 'add' or not ins.op_str.startswith('x0, x0, #'):
                raise ValueError('unexpected WGSL literal address')
            pointer = string_page + ins.operands[2].imm
            key = strings[hex(pointer)]
            keys.append(dict(site=hex(pc-4), pointer=hex(pointer), name=key))
            line += ' // WGSL ' + json.dumps(key)
            string_page = None
        if strings and ins.mnemonic == 'adrp' and ins.op_str.startswith('x0,'):
            string_page = ins.operands[1].imm
        statements.append(line)
    if compiler and switches.keys() != dispatch.keys():
        raise ValueError('incomplete switch coverage')
    if len(statements)*4 != len(raw) or string_page is not None:
        raise ValueError('incomplete register translation')
    expected = {start+4*i: (None if indirect_call(w) else branch_target(start+4*i, w))
                for i, w in enumerate(memoryview(raw).cast('I')) if w >> 26 == 37 or indirect_call(w)}
    if calls != expected:
        raise ValueError('incomplete direct call coverage')
    todo, visited = list(entries), set()
    while todo:
        pc = todo.pop()
        if pc in visited:
            continue
        if pc < start or pc >= stop or pc & 3:
            raise ValueError(f'control leaves the recorded range at {pc:#x}')
        visited.add(pc)
        if pc in edges:
            todo.append(edges[pc])
        if pc in switches:
            todo.extend(switches[pc])
        if pc not in terminal:
            todo.append(pc+4)
    if len(visited) != len(statements):
        raise ValueError(f'{len(statements)-len(visited)} instructions unreachable from recorded entries')
    labels = set(edges.values()) | set(entries)
    for dests in switches.values():
        labels.update(dests)
    lines = []
    for i, statement in enumerate(statements):
        pc = start + i*4
        if pc in labels:
            lines.append(f'L_{pc:x}:')
        lines.append(f'  /* {pc:x} */ {statement}')
    proof = dict(start=hex(start), stop=hex(stop), instructions=len(visited), branches=len(edges),
                 calls=len(calls), targets={hex(k) if k is not None else 'indirect': v for k, v in Counter(calls.values()).items()},
                 code_sha256=digest(raw), literals=keys)
    if compiler:
        proof.update(tail_calls=tails, dispatch={hex(k): list(map(hex, v)) for k, v in dispatch.items()})
    return lines, calls, proof


def recover(path, item, image, ordinal, row, rows, cache_uuid):
    a, z, name, *rest = row
    compiler = ordinal in COMPILER_TARGETS.get(item['uuid'], ())
    cleanup = not compiler and 'ShaderModule19initializeOverloa' not in name
    source = 'bounded-cleanup' if cleanup else 'bounded-registers'
    out = path / source / f'{ordinal:06}-{ordinal+1:06}.c'
    if out.is_file():
        [(addr, state, _, _, body_hash, _)] = scan_shard(out, rows)
        proof = json.loads(out.with_suffix('.json').read_bytes())
        if (addr, state, body_hash.hex(), item['sha256']) != (a, 'warning', proof['body_sha256'], proof['sha256']):
            raise ValueError(f'{out}: changed reconstruction')
        return proof
    prefix = call_prefix(path)
    table = checked_table(path, item, prefix)
    noreturn = {int(k, 16) for k in table['noreturn']}
    with (path / (prefix+'.tsv')).open(encoding='utf-8') as f:
        base = int(next(f), 16)
        names = {int(address, 16): label for address, _, label, *_ in (line.rstrip().split('\t') for line in f)}
    data = (path / 'text.bin').read_bytes()
    if base != rows[0][0] or image.read_vm(a, z-a) != data[a-base:z-base]:
        raise ValueError('cache bytes or function layout changed')
    proof = dict(uuid=item['uuid'], cache_uuid=cache_uuid, sha256=item['sha256'], function=hex(a),
                 ordinal=ordinal, table_sha256=table['table_sha256'], source=source)
    notice = ['// WARNING: Register-level pseudocode. Registers alias the incoming ARM64 state.',
              '// call_abi passes the register file, flags, SP and memory by reference. Callee types are inferred.',
              '// Arithmetic wraps at register width. Only the consumed condition flags are shown.']
    if cleanup:
        partial = path / 'bounded-light-signed' / out.name
        if not partial.is_file():
            return None
        [(addr, status, offset, size, sha, _)] = scan_shard(partial, rows)
        if addr != a or status != 'partial':
            raise ValueError('expected an audited partial body')
        body = partial.read_bytes()[offset:offset+size].decode()
        missing = audit_light(body, memoryview(data).cast('I'), row, base)
        handlers = set()
        lsda, raw, ranges = read_cleanup(image, a, z, handlers)
        pads = {pad for _, _, pad in ranges}
        first = min(pads)
        statements, calls, translation = lift(data[first-base:z-base], first, pads, names, noreturn, {})
        if set(missing) != set(calls) or not calls:
            raise ValueError(f'{name}: missing calls differ from cleanup sites')
        body, n = re.subn(r'^// WARNING: incomplete instruction flow, missing call sites .*\n', '', body, flags=re.M)
        if n != 1 or not body.endswith('}') or 'incomplete instruction flow' in body:
            raise ValueError('unresolved normal control flow')
        body = body.replace('// ARM64 call audit:', '// Normal entry before cleanup recovery:')
        proof.update(lsda=hex(lsda), lsda_hex=raw.hex(), lsda_sha256=digest(raw), original_body_sha256=sha.hex(),
                     ranges=[[hex(x) for x in r] for r in ranges], pads=len(pads), recovered_calls=len(missing))
        lines = [body, '', *notice, f'// {len(missing)} missing calls recovered below from {len(pads)} LSDA landing pads.',
                 f'void cleanup_{a:x}(Arm64State &state, uint64_t throwing_pc)', '{']
        if handlers:
            proof['catch_all'] = sorted(map(hex, handlers))
            lines.append('  // Exception personality supplies x0 and the selector in w1, including nested cleanups.')
        for lo, hi, pad in ranges:
            comment = ' // catch-all and cleanup' if lo in handlers else ''
            lines.append(f'  if ({lo:#x} <= throwing_pc && throwing_pc < {hi:#x}) goto L_{pad:x};{comment}')
        lines += ['  return; // No local cleanup for this PC.', *statements, '}']
    elif compiler:
        from switches import switches
        report = switches(path, item)
        if report != json.loads((path/'switches.json').read_bytes()):
            raise ValueError('stale compiler switch targets')
        dispatch = {int(u['branch'], 16): [int(v, 16) for v in u['targets']]
                    for t in report['tables'].values() for u in t['uses'] if u['ordinal'] == ordinal}
        refs = json.loads((path/'references.json').read_bytes())
        if (refs['uuid'], refs['sha256'], refs['cache_uuid']) != (item['uuid'], item['sha256'], cache_uuid):
            raise ValueError('stale compiler literals')
        statements, calls, translation = lift(data[a-base:z-base], a, {a}, names, noreturn, {},
                                             dispatch=dispatch, literals=refs['strings'])
        lines = [*notice, f'// {len(dispatch)} verified switch tables, {len(calls)} calls.',
                 f'void {name}(Arm64State &state)', '{', *statements, '}']
    else:
        refs = json.loads((path/'references.json').read_bytes())
        if (refs['uuid'], refs['sha256'], refs['cache_uuid']) != (item['uuid'], item['sha256'], cache_uuid):
            raise ValueError('wrong WGSL literal inventory')
        statements, calls, translation = lift(data[a-base:z-base], a, {a}, names, noreturn, refs['strings'])
        keys = translation['literals']
        if not keys or len({k['name'] for k in keys}) != len(keys):
            raise ValueError('unexpected WGSL registration sequence')
        for k in keys:
            text = k['name'].encode()
            if image.read_vm(int(k['pointer'], 16), len(text)+1) != text+b'\0':
                raise ValueError('WGSL literal does not match cache')
        lines = [*notice, f'// {len(keys)} WGSL names, {len(calls)} direct calls, all instruction addresses checked.',
                 f'void {name}(Arm64State &state)', '{', *statements, '}']
    body = '\n'.join(lines).encode()
    proof.update(translation=translation, body_sha256=digest(body))
    header = f'// @function {a:x} {z:x} warning {name} ' + ' '.join(rest) + '\n'
    manifest(out.with_suffix('.json'), proof)
    save(out, header.encode() + body + b'\n\n')
    [(addr, status, _, _, sha, _)] = scan_shard(out, rows)
    if addr != a or status != 'warning' or sha.hex() != proof['body_sha256']:
        raise ValueError(f'{out}: failed post-write verification')
    return proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--image', default='^(AGXMetal|WebGPU|GPUToolsReplay|MPSNDArray|MetalPerformanceShadersGraph|ParavirtualizedGraphics|libGPUCompilerImpl|libLLVMContainer)')
    args = parser.parse_args()
    sys.path.insert(0, str(args.tools.resolve()))
    from dyldcache import CacheSet
    inventory = json.loads((args.root/'inventory.json').read_bytes())
    names = []
    with closing(CacheSet(args.cache.parent, args.cache.name)) as cache:
        cache_uuid = str(uuid.UUID(bytes=cache.main.uuid))
        if cache_uuid != inventory['cache_uuid']:
            raise ValueError('wrong shared cache')
        images = {im.uuid: im for im in cache.images() if im.uuid}
        for item in inventory['components']:
            if not re.search(args.image, item['directory']):
                continue
            path = args.root / item['directory']
            rows = verify_inputs(path, item)
            selected = {i for i, row in enumerate(rows) if row[1]-row[0] >= 85000 and
                        re.search('bvhPrintDebugBufferContents|ShaderModule19initializeOverloa', row[2])}
            selected.update(COMPILER_TARGETS.get(item['uuid'], ()))
            if path.name.startswith(('GPUToolsReplay-', 'MPSNDArray-', 'MetalPerformanceShadersGraph-', 'ParavirtualizedGraphics-')):
                for file in (path/'bounded-light-signed').glob('*.c'):
                    [(addr, state, *_)] = scan_shard(file, rows)
                    if state == 'partial':
                        selected.add(int(file.stem.split('-')[0]))
            for i in sorted(selected):
                row = rows[i]
                info = recover(path, item, images[item['uuid']], i, row, rows, cache_uuid)
                if not info:
                    continue
                t = info['translation']
                print(path.name, i, t['instructions'], 'instructions', t['calls'], 'calls', len(t['literals']), 'keys', flush=True)
                if t['literals']:
                    names.append([k['name'] for k in t['literals']])
    if names and any(seq != names[0] for seq in names):
        raise ValueError('WGSL registration sequences differ')


if __name__ == '__main__':
    main()
