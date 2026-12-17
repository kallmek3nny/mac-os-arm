"""Identify arm64e relative switch tables from dispatch instructions and exact bounds."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from recover import read_table
from shaders import manifest


def dispatch(words, base, owner, i):
    pc = base + i * 4
    if pc - 28 < owner or words[i] != 0xd61f0200:
        return None
    cmp, select, hi, lo, load, adr, add = words[i - 7:i]
    if (select, hi & 0x9f00001f, lo & 0xffc003ff, load, adr, add) != (
            0x9a9f9210, 0x90000011, 0x91000231, 0xb8b07a30, 0x10000011, 0x8b100230):
        return None
    if cmp & 0xffc003ff == 0xf100021f:  # CMP X16,#last
        count = ((cmp >> 10) & 4095) + 1
    elif cmp == 0xeb11021f and pc - 32 >= owner and words[i - 8] & 0xffe0001f == 0xd2800011:
        count = ((words[i - 8] >> 5) & 65535) + 1  # MOVZ X17,#last; CMP X16,X17
    else:
        return None
    pages = ((hi >> 29) & 3) | (((hi >> 5) & 0x7ffff) << 2)
    table = ((pc - 20) & ~4095) + (((pages ^ 0x100000) - 0x100000) << 12) + ((lo >> 10) & 4095)
    return table, count


def switches(path, item):
    base, rows = read_table(path)
    data = (path / 'text.bin').read_bytes()
    if hashlib.sha256(data).hexdigest() != item['sha256'] or base != int(item['text'], 16):
        raise ValueError(f'{path}: stale inventory')
    words = memoryview(data).cast('I')
    signed = memoryview(data).cast('i')
    by_start = {a: (b, n, labels) for n, (a, b, _, _, labels) in enumerate(rows)}
    tables = {}
    for ordinal, (a, b, *_) in enumerate(rows):
        for i in range((a - base) // 4 + 7, (b - base) // 4):
            if words[i] != 0xd61f0200:  # BR X16
                continue
            pc = base + i * 4
            result = dispatch(words, base, a, i)
            if result is None:
                continue
            table, count = result
            end, index, labels = by_start.get(table, (None, None, None))
            if end != table + 4 * count or labels != '[]' or a <= table < b:
                continue
            offset = (table - base) // 4
            targets = [pc - 8 + delta for delta in signed[offset:offset + count]]
            if not all(a <= target < b and not target & 3 for target in targets):
                continue
            entry = tables.setdefault(hex(table), dict(ordinal=index, count=count, uses=[]))
            entry['uses'].append(dict(owner=hex(a), ordinal=ordinal, branch=hex(pc),
                                      targets=list(map(hex, targets))))
    candidates = []
    for a, (b, n, labels) in by_start.items():
        if hex(a) in tables or labels != '[]' or b - a < 12:
            continue
        if all(not v & 3 and abs(v) < len(data) for v in signed[(a-base)//4:(b-base)//4]):
            candidates.append(hex(a))
    return dict(uuid=item['uuid'], sha256=item['sha256'], tables=tables, review=candidates)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    total = Counter()
    for item in json.loads((args.root / 'inventory.json').read_bytes())['components']:
        if not item['functions']:
            continue
        path = args.root / item['directory']
        result = switches(path, item)
        manifest(path / 'switches.json', result)
        tables = result['tables']
        counts = dict(tables=len(tables), entries=sum(v['count'] for v in tables.values()),
                      dispatches=sum(len(v['uses']) for v in tables.values()), review=len(result['review']))
        total.update(counts)
        if counts['review'] or path.name.startswith('Metal-'):
            print(path.name, counts)
    print('switches', dict(total))


if __name__ == '__main__':
    main()
