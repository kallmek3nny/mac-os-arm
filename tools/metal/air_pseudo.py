"""Translate verified AIR modules to typed pseudocode with block arguments for LLVM phi nodes."""

import argparse
from collections import Counter, defaultdict
import csv
import io
import json
from pathlib import Path
import re

from llvmlite import binding as llvm

from shaders import digest, manifest, save


BINARY = {'add': '+', 'sub': '-', 'mul': '*', 'and': '&', 'or': '|', 'xor': '^', 'shl': '<<',
          'fmul': '*', 'fadd': '+', 'fsub': '-', 'fdiv': '/'}
CASTS = {'zext', 'sext', 'fpext', 'trunc', 'fptrunc', 'ptrtoint', 'inttoptr', 'bitcast', 'addrspacecast'}
BUILTINS = {'lshr', 'ashr', 'udiv', 'sdiv', 'urem', 'srem', 'freeze', 'select', 'insertelement', 'extractelement'}
FLAGS = re.compile(r'^(?:(?:tail|musttail|notail) )?\w+ ((?:(?:fast|nnan|ninf|nsz|arcp|contract|afn|reassoc|'
                   r'nsw|nuw|nusw|nneg|disjoint|exact|inbounds|volatile|atomic) )*)')


def typename(t):
    return str(t).split(' = type ', 1)[0]


def symbol(name):
    return name if re.fullmatch(r'[a-zA-Z_$][a-zA-Z0-9_.$]*', name) else json.dumps(name)


def split_fields(text):
    # LLVM's C API omits shuffle masks, GEP source types and aggregate paths
    # from the operand list. Split only the top level of canonical LLVM text.
    fields, depth, start, quoted = [], 0, 0, False
    for i, ch in enumerate(text):
        if ch == '"':
            quoted = not quoted
        elif not quoted:
            if ch in '<[({':
                depth += 1
            elif ch in '>])}':
                depth -= 1
            elif ch == ',' and depth == 0:
                fields.append(text[start:i].strip())
                start = i+1
    if depth or quoted:
        raise ValueError(f'unbalanced expression {text[:150]}')
    fields.append(text[start:].strip())
    return fields


def reference(v, names):
    if v in names:
        return names[v]
    kind = v.value_kind.name
    if kind in ('function', 'global_variable', 'global_alias'):
        return ('&' if kind == 'global_variable' else '') + symbol(v.name)
    if kind in ('argument', 'instruction', 'basic_block'):
        raise ValueError('reference to unknown local')
    value = str(v).strip()
    if kind == 'constant_int':
        return value.split(' ', 1)[1]
    if kind == 'constant_pointer_null':
        return 'null'
    if kind in ('poison_value', 'undef_value', 'constant_aggregate_zero'):
        return {'poison_value': 'poison', 'undef_value': 'undef', 'constant_aggregate_zero': 'zero'}[kind] + '<' + typename(v.type) + '>()'
    return value


def expression(op, text, args, result, arg_types):
    match = FLAGS.match(text)
    modifiers = match[1].strip() if match else ''
    flags = f' /* {modifiers} */' if modifiers else ''
    values = ', '.join(args)
    if op in BINARY:
        expr = f'{args[0]} {BINARY[op]} {args[1]}'
    elif op in CASTS:
        expr = f'{op}<{arg_types[0]}, {result}>({values})'
    elif op in BUILTINS:
        expr = f'{op}({values})'
    elif op == 'fneg':
        expr = f'-({values})'
    elif op in ('icmp', 'fcmp'):
        predicate = text[match.end():].split()[0]
        expr = f'{op}_{predicate}<{arg_types[0]}>({values})'
    elif op == 'load':
        expr = f'load<{result}>({values})'
    elif op == 'store':
        expr = f'store<{arg_types[0]}>({args[1]}, {args[0]})'
    elif op == 'call':
        expr = f'{args[-1]}({", ".join(args[:-1])})'
    elif op in ('alloca', 'getelementptr'):
        ty = split_fields(text[match.end():])[0]
        expr = f'{"alloca" if op == "alloca" else "address_of"}<{ty}>({values})'
    elif op in ('insertvalue', 'extractvalue'):
        fields = split_fields(text)
        path = []
        for field in fields[len(args):]:
            if field.startswith('!'):
                break
            path.append(str(int(field)))
        if not path:
            raise ValueError('missing aggregate index')
        expr = f'{op}<{", ".join(path)}>({values})'
    elif op == 'shufflevector':
        mask = split_fields(text)[2]
        expr = f'shuffle({values}, {mask})'
    else:
        raise ValueError(f'unhandled operation {op}: {text[:120]}')
    return expr + ';' + flags


def render(fn):
    names, bodies, params = {}, {}, defaultdict(list)
    blocks = list(fn.blocks)
    args = list(fn.arguments)
    names.update((arg, f'arg{i}') for i, arg in enumerate(args))
    labels = {bb: f'B{n}' for n, bb in enumerate(blocks)}
    # LLVM numbers unnamed blocks, parameters and instruction results together.
    # Recover the printed block IDs independently to check true/false ordering.
    original = {}
    slot = sum(not arg.name for arg in args)
    count = 0
    for bb in blocks:
        original[bb] = bb.name or str(slot)
        slot += int(not bb.name)
        bodies[bb] = list(bb.instructions)
        for ins in bodies[bb]:
            if typename(ins.type) != 'void':
                names[ins] = f'v{count}'
                count += 1
                slot += int(not ins.name)
            if ins.opcode == 'phi':
                incoming = {}
                for pred, arg in zip(ins.incoming_blocks, ins.operands, strict=True):
                    if pred in incoming and incoming[pred] != arg:
                        raise ValueError('ambiguous phi incoming edge')
                    incoming[pred] = arg
                params[bb].append((ins, incoming))
    arguments = ', '.join(f'{typename(arg.type)} {names[arg]}' for arg in args)
    ret = typename(fn.global_value_type.get_function_return())
    lines = [f'{ret} {symbol(fn.name)}({arguments})', '{']
    predecessors = defaultdict(set)
    counts = Counter(blocks=len(blocks), functions=1)
    for bb in blocks:
        formal = ', '.join(f'{typename(ins.type)} {names[ins]}' for ins, _ in params[bb])
        lines.append(labels[bb] + (f'({formal})' if formal else '') + ':')

        def jump(dest):
            predecessors[dest].add(bb)
            counts['edges'] += 1
            actual = ', '.join(reference(incoming[bb], names) for _, incoming in params[dest])
            return f'goto {labels[dest]}' + (f'({actual})' if actual else '') + ';'

        for ins in bodies[bb]:
            op = ins.opcode
            counts['instructions'] += 1
            counts['op.' + op] += 1
            if op == 'phi':
                continue
            operands = list(ins.operands)
            if op in ('br', 'switch'):
                # LLVM 22's switch iterator exposes the condition and all
                # successors, with case constants stored separately.
                dests = (operands if len(operands) == 1 else operands[2:0:-1]) if op == 'br' else operands[1:]
                text = str(ins)
                printed = re.findall(r'label %((?:"[^"]*")|[-\w.$]+)', text)
                printed = [s.strip('"') for s in printed]
                if printed != [original[dest] for dest in dests]:
                    raise ValueError(f'{fn.name}: branch targets differ at {labels[bb]}')
                if op == 'switch':
                    lines.append(f'  switch ({reference(operands[0], names)}) {{')
                    cases = re.findall(r'^\s*i\d+ (-?\d+|true|false), label %', text, re.M)
                    for value, target in zip(cases, operands[2:], strict=True):
                        lines.append(f'    case {value}: {jump(target)}')
                    lines += [f'    default: {jump(operands[1])}', '  }']
                elif len(dests) == 1:
                    lines.append('  ' + jump(dests[0]))
                else:
                    cond = reference(operands[0], names)
                    lines.append(f'  if ({cond}) {jump(dests[0])} else {jump(dests[1])}')
                continue
            values = [reference(o, names) for o in operands]
            if op == 'ret':
                lines.append('  return' + (' ' + values[0] if values else '') + ';')
            elif op == 'unreachable':
                lines.append('  unreachable();')
            else:
                result = typename(ins.type)
                lhs = f'{result} {names[ins]} = ' if ins in names else ''
                text = str(ins).strip()
                if lhs:
                    text = text.split(' = ', 1)[1]
                expr = expression(op, text, values, result, [typename(v.type) for v in operands])
                lines.append('  ' + lhs + expr)
        if bodies[bb][-1].opcode not in ('br', 'switch', 'ret', 'unreachable'):
            raise ValueError('missing terminator')
    for bb, phis in params.items():
        for _, incoming in phis:
            if set(incoming) != predecessors[bb]:
                raise ValueError('phi predecessors differ from emitted control flow')
            counts['phi_inputs'] += len(incoming)
    lines += ['}', '']
    return lines, counts


def module(root, key, entry):
    source = (root/'air'/(key+'.ll')).read_bytes()
    if digest(source) != entry['ir_sha256']:
        raise ValueError(f'{key}: AIR IR digest mismatch')
    out = root/'pseudocode'/'air'/(key+'.c')
    proof = out.with_suffix('.json')
    if proof.exists():
        record = json.loads(proof.read_bytes())
        if (record['ir_sha256'] != entry['ir_sha256'] or record['body_sha256'] != digest(out.read_bytes()) or
                [f['name'] for f in record['functions']] != entry['definitions']):
            raise ValueError(f'{key}: changed saved translation')
        return record
    lines = [f'// AIR pseudocode from ../../air/{key}.ll',
             '// Block arguments are assigned simultaneously on each incoming edge.',
             '// LLVM vector, address-space, constant and intrinsic notation is retained.', '']
    total = Counter(modules=1)
    functions = []
    with llvm.create_context() as ctx, llvm.parse_assembly(source.decode(), context=ctx) as mod:
        mod.verify()
        if mod.triple != entry['triple']:
            raise ValueError('target triple mismatch')
        for ty in mod.struct_types:
            if ty.name:
                lines.append(str(ty))
        for global_value in mod.global_variables:
            lines.append(str(global_value))
            total['globals'] += 1
        for fn in mod.functions:
            if fn.is_declaration:
                continue
            code, counts = render(fn)
            functions.append(dict(name=fn.name, line=len(lines)+1, counts=counts))
            lines.extend(code)
            total.update(counts)
    if [f['name'] for f in functions] != entry['definitions']:
        raise ValueError('definition list mismatch')
    if not functions:
        total['data_only_modules'] += 1
    body = ('\n'.join(lines)+'\n').encode()
    record = dict(ir_sha256=entry['ir_sha256'], body_sha256=digest(body), functions=functions, counts=total)
    save(out, body)
    manifest(proof, record)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path, help='Published shader root with verified air.json and air/*.ll')
    args = parser.parse_args()
    index = json.loads((args.root/'air.json').read_bytes())
    if list(llvm.llvm_version_info) != index['llvm']:
        parser.error('use the same LLVM version as the original IR export')
    out = args.root/'pseudocode'
    table = io.StringIO()
    writer = csv.writer(table, delimiter='\t', lineterminator='\n')
    writer.writerow(('function', 'file', 'line', 'blocks', 'instructions', 'calls', 'edges', 'phi', 'sha256'))
    total, files = Counter(), {}
    for key, entry in index['modules'].items():
        result = module(args.root, key, entry)
        files[key] = result['body_sha256']
        total.update(result['counts'])
        for fn in result['functions']:
            counts = Counter(fn['counts'])
            writer.writerow((fn['name'], f'air/{key}.c', fn['line'], counts['blocks'], counts['instructions'],
                             counts['op.call'], counts['edges'], counts['op.phi'], result['body_sha256']))
    if total['functions'] != index['counts']['definitions'] or total['modules'] != index['counts']['verified_modules']:
        raise ValueError('incomplete AIR corpus')
    save(out/'functions.tsv', table.getvalue().encode())
    manifest(out/'coverage.json', dict(llvm=index['llvm'], counts=total, files=files))
    print(out, dict(total))


if __name__ == '__main__':
    main()
