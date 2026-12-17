"""Resolve and validate AGX3 PC-relative branches in the named shader corpus."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from shaders import digest, manifest, save


BRANCH = {b'b': 3, b'bl': 15, b'bn': 16}


def stream(raw, info, names):
    code = bytearray()
    starts, labels = {}, defaultdict(list)
    pending = []
    for line in raw.splitlines():
        if line.startswith(b'// '):
            continue
        pc = len(code)
        if line.endswith(b':'):
            labels[pc].append(line[:-1].decode())
            continue
        address, encoded, op, idx, aux, rest = line.split(maxsplit=5)
        if int(address, 16) != pc or names[int(idx[2:])] != op.decode():
            raise ValueError(f'{pc:#x}: invalid address or opcode name')
        starts[pc] = op.decode()
        code.extend(bytes.fromhex(encoded.decode()))
        if op in BRANCH:
            if int(idx[2:]) != BRANCH[op]:
                raise ValueError(f'{pc:#x}: wrong branch ID')
            fields = {int(k): int(v, 16) for k, v in (t.split(b'=') for t in rest.split())}
            offset = fields[0]
            if offset >= 1 << 48:
                raise ValueError(f'{pc:#x}: displacement exceeds 48 bits')
            delta = (offset ^ (1 << 47)) - (1 << 47)
            pending.append((pc, op.decode(), len(code), delta))
    if (digest(code) != info['sha256'] or sorted(labels) != info['labels'] or
            len(starts) != info['instructions'] or len(code) != info['decoded_bytes'] or
            not set(labels).issubset(starts)):
        raise ValueError('stream bytes, labels or instruction boundaries differ')
    lines = ['pc\topcode\tdisplacement\ttarget\ttarget_opcode\tsymbols\tnext_pc']
    counts = Counter()
    targets = Counter()
    for pc, op, after, delta in pending:
        dest = pc + delta
        if dest not in starts:
            raise ValueError(f'{pc:#x}: {op} lands outside decoded starts at {dest:#x}')
        counts[op] += 1
        counts['backward' if delta < 0 else 'forward' if delta else 'self'] += 1
        if dest in labels:
            counts[op + '_named'] += 1
        if after + delta in starts:
            counts['next_pc_also_aligned'] += 1
        if pc + delta*2 in starts:
            counts['scaled_by_two_also_aligned'] += 1
        targets[op + ' -> ' + starts[dest]] += 1
        symbols = ','.join(labels.get(dest, ()))
        lines.append(f'{pc:#x}\t{op}\t{delta}\t{dest:#x}\t{starts[dest]}\t{symbols}\t{after:#x}')
    return ('\n'.join(lines)+'\n').encode(), counts, targets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('shaders', type=Path)
    args = parser.parse_args()
    root = args.shaders
    named, output = root/'named', root/'flow'
    index = json.loads((root/'agx3.json').read_bytes())
    labels = json.loads((named/'coverage.json').read_bytes())
    table = json.loads((named/'opcodes.json').read_bytes())
    if not index['llvm'] == labels['llvm'] == table['llvm'] or set(index['payloads']) != set(labels['listings']):
        raise ValueError('inconsistent named listing inventory')
    profiles, targets, files = defaultdict(Counter), Counter(), {}
    listing = ['stream\tprofile\tnames\tinstructions\tb\tbl\tbn\tfile']
    for key, info in index['payloads'].items():
        raw = (named/'agx3'/(key+'.asm')).read_bytes()
        if digest(raw) != labels['listings'][key]:
            raise ValueError(f'{key}: listing digest mismatch')
        try:
            edges, counts, destinations = stream(raw, info, table['names'])
        except ValueError as exc:
            raise ValueError(f'{key}: {exc}') from exc
        profiles[info['profile']].update(counts)
        targets.update(destinations)
        relative = f'edges/{key}.tsv'
        save(output/relative, edges)
        files[key] = dict(sha256=digest(edges), listing_sha256=labels['listings'][key])
        fields = [key, info['profile'], ','.join(info['names']), info['instructions'],
                  counts['b'], counts['bl'], counts['bn'], relative]
        listing.append('\t'.join(map(str, fields)))
    total = sum(profiles.values(), Counter())
    for op, number in BRANCH.items():
        if total[op.decode()] != index['opcodes'][str(number)]:
            raise ValueError(f'incomplete {op} coverage')
    save(output/'streams.tsv', ('\n'.join(listing)+'\n').encode())
    report = dict(llvm=index['llvm'], streams=len(files), counts=total, profiles=profiles,
                  destinations=targets, files=files, target_rule='pc + sign_extend_48(field[0]) in bytes',
                  limits='Direct targets only. Branch predicates, lane masks, indirect transfers and returns remain unresolved.')
    manifest(output/'coverage.json', report)
    print(output, len(files), dict(total), targets.most_common(8))


if __name__ == '__main__':
    main()
