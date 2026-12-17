"""Retry timed-out firmware routines using branch-verified inline tables."""

import argparse
from collections import Counter
from pathlib import Path
import json
import tempfile

from calls import branch_target
from corpus import scan_shard, verify_inputs
from firmware import infer_loops
from recover import checked_table, run_engine
from shaders import manifest, save
from switches import dispatch


def inline_tables(data, base, start, stop, known):
    words = memoryview(data).cast('I')
    offsets = memoryview(data).cast('i')
    entries = []
    for i in range((start-base)//4, (stop-base)//4):
        if words[i] != 0xd61f0200:
            continue
        decoded = dispatch(words, base, start, i)
        if not decoded:
            return []
        table, count = decoded
        pc = base+4*i
        if table <= pc or table & 3 or table + 4*count > stop:
            return []
        pos = (table-base)//4
        targets = [pc-8+delta for delta in offsets[pos:pos+count]]
        entries.append((table, pc, targets))
    if not entries:
        return []
    entries.sort()
    end = entries[0][0]
    bl = words[(end-base)//4-1]
    if bl >> 26 != 37 or branch_target(end-4, bl) not in known:
        return []
    cursor = end
    for table, pc, targets in entries:
        if pc >= end or cursor != table or not all(start <= x < end and not x & 3 for x in targets):
            return []
        cursor += 4*len(targets)
    return entries if cursor == stop else []


def retry(args, path, item, rows, n, known, data):
    base = rows[0][0]
    start, stop, *meta = rows[n]
    tables = inline_tables(data, base, start, stop, known)
    if not tables:
        return 'no verified tables'
    dest = path / 'bounded-switch' / f'{n:06}-{n+1:06}.c'
    if not dest.exists():
        code_end = tables[0][0]
        manifest(dest.with_suffix('.json'), dict(sha256=item['sha256'], start=hex(start), end=hex(code_end),
                 tables=[dict(table=hex(t), branch=hex(pc), targets=list(map(hex, targets)))
                         for t, pc, targets in tables]))
        with tempfile.TemporaryDirectory(dir=args.temp) as tmp:
            calls, overrides = Path(tmp)/'calls.tsv', Path(tmp)/'switches.tsv'
            lines = (path/'calls.tsv').read_text().splitlines()
            lines[n+1] = f'{start:x}\t{code_end:x}\t{meta[0]}'
            for i in range(1, len(lines)):
                if int(lines[i].split('\t', 1)[0], 16) in known and not lines[i].endswith('\tnoreturn'):
                    lines[i] += '\tnoreturn'
            calls.write_bytes(('\n'.join(lines)+'\n').encode())
            overrides.write_bytes(''.join(f'{start:x} {pc:x} {len(targets):x} ' +
                ' '.join(f'{x:x}' for x in targets)+'\n' for _, pc, targets in tables).encode())
            cmd = [args.engine, args.languages, path/'text.bin', calls, str(n), str(n+1), overrides]
            records = run_engine(cmd, [rows[n]], args.timeout, args.memory_mb)
            try:
                _, state, body = next(records)
                list(records)
            except StopIteration as exc:
                state, body = 'error', str(exc.value)
        if state == 'error':
            body = '// ' + ' '.join(body.splitlines())
        else:
            if state == 'ok':
                state = 'warning'
            if 'Could not recover jumptable' in body or body.count('switch(') < len(tables):
                state = 'partial'
            body = f'// WARNING: Verified inline switch data starts at {code_end:#x}.\n' + body
        save(dest, (f'// @function {start:x} {stop:x} {state} ' + ' '.join(meta)+'\n'+body+'\n').encode())
    [(_, status, *_)] = scan_shard(dest, rows)
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--languages', type=Path, required=True)
    parser.add_argument('--temp', type=Path)
    parser.add_argument('--timeout', type=int, default=240)
    parser.add_argument('--memory-mb', type=int, default=1250)
    args = parser.parse_args()
    counts = Counter()
    inventory = json.loads((args.root/'inventory.json').read_bytes())
    if inventory['kind'] != 'firmware':
        parser.error('expected firmware inventory')
    for item in inventory['components']:
        path = args.root/item['directory']
        shards = list((path/'bounded-flow').glob('*.c'))
        if not any(b' error ' in f.read_bytes() for f in shards):
            continue
        rows = verify_inputs(path, item)
        lookup = {r[0]: r for r in rows}
        failed = {a for file in shards for a, state, *_, reason in scan_shard(file, lookup, True)
                  if state == 'error' and reason.strip() in ('timeout', 'memory limit')}
        data = (path/'text.bin').read_bytes()
        info = checked_table(path, item, 'calls')
        known, _ = infer_loops(memoryview(data).cast('I'), rows[0][0], rows, info)
        for n, row in enumerate(rows):
            if row[0] in failed:
                state = retry(args, path, item, rows, n, known, data)
                counts[state] += 1
                print(path.name, n, state, flush=True)
    print('Inline switch retries', dict(counts))


if __name__ == '__main__':
    main()
