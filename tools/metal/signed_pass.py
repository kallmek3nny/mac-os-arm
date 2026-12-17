"""Revisit saved functions whose signed load to W had incorrect extension semantics."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
from types import SimpleNamespace

from corpus import scan_shard, verify_inputs
from recover import checked_table, decompile, identity, restore_pending
from retry import call_prefix, switch_overrides
from shaders import digest, save


def affected(words, high_only=False):
    for w in words:
        # Signed byte and halfword into W. Exclude atomics and vector loads.
        if w & 0xbfc00000 not in (0x38c00000, 0x39c00000):
            continue
        if w & 0x01000000 or not w & 0x00200000 or w & 0xc00 == 0x800:
            if not high_only or w & 0xffe00c00 in (0x38c00000, 0x38c00800):
                return True
    return False


def selected(path, rows, high_only):
    data = memoryview((path / 'text.bin').read_bytes()).cast('I')
    base = rows[0][0]
    saved = set()
    done = set()
    for source in ('bounded', 'bounded-v4', 'bounded-agx', 'bounded-llvm'):
        for file in (path / source).glob('*.c'):
            saved.update(range(*map(int, file.stem.split('-'))))
    for source in ('bounded-loads', 'bounded-cleanup', 'bounded-signed', 'bounded-registers',
                   'bounded-typesize', 'bounded-light-signed', 'bounded-switch', 'reconstructed'):
        for file in (path / source).glob('*.c'):
            for addr, status, *_ in scan_shard(file, rows):
                if status in ('ok', 'warning') or source == 'bounded-loads':
                    done.add(addr)
    report = json.loads((path / 'switches.json').read_bytes())
    done.update(int(a, 16) for a in (*report['tables'], *report['review']))
    return [n for n in sorted(saved) if rows[n][0] not in done and
            affected(data[(rows[n][0]-base)//4:(rows[n][1]-base)//4], high_only)]


def run(args, path, item):
    rows = verify_inputs(path, item)
    prefix = call_prefix(path)
    table = checked_table(path, item, prefix)
    folder = path / 'bounded-loads'
    # Compact ordinal batches retain all function names and noreturn metadata.
    # Setting end=0 makes a row a symbol only. The exact compact table hash
    # binds interrupted records to their local ordinal map.
    lines = (path / (prefix+'.tsv')).read_bytes().splitlines(keepends=True)
    if any([int(v, 16) for v in line.split(b'\t')[:2]] != list(row[:2])
           for line, row in zip(lines[1:], rows)) or len(lines) <= len(rows):
        raise ValueError(f'{path}: unexpected call table order')
    for batch in sorted((folder/'batches').glob('*/ordinals.json')):
        process(args, path, item, rows, table, lines, json.loads(batch.read_bytes()), batch.parent)
    pending = selected(path, rows, args.high_only)
    if not pending:
        return
    print(path.name, len(pending), 'selected', flush=True)
    indices = json.dumps(pending).encode()
    batch = folder / 'batches' / digest(indices)[:16]
    save(batch / 'ordinals.json', indices)
    process(args, path, item, rows, table, lines, pending, batch)


def process(args, path, item, rows, table, lines, pending, batch):
    folder = path / 'bounded-loads'
    output = lambda n: folder / f'{n:06}-{n+1:06}.c'
    if all(output(i).is_file() for i in pending):
        return
    if pending != sorted(set(pending)) or not 0 <= pending[0] <= pending[-1] < len(rows):
        raise ValueError('invalid signed-load ordinal map')
    active = set(pending)
    filtered = [lines[0]]
    for i, line in enumerate(lines[1:]):
        if i < len(rows) and i not in active:
            a, _, label = line.split(b'\t', 2)
            line = b'\t'.join((a, b'0', label))
        filtered.append(line)
    compact = b''.join(filtered)
    save(batch/'calls.tsv', compact)
    key = identity(item, dict(table, table_sha256=digest(compact)))
    subset = [rows[i] for i in pending]
    overrides = switch_overrides(path, item, active, batch)
    switches = None
    if overrides:
        switches = batch/'dispatch.tsv'
        save(switches, b''.join(file.read_bytes() for file in overrides.values()))
    opts = SimpleNamespace(engine=args.engine, languages=args.languages, timeout=args.timeout,
                           memory_mb=args.memory_mb, switches=switches, bounded=True, checkpoint_key=key,
                           prefix=str(batch/'calls'), source=str(batch/'records'))
    from recover import missing_intervals
    restore_pending(batch/'records', subset, key)
    from corpus import HEADER
    counts = Counter()

    def publish(file):
        raw = file.read_bytes()
        first = int(file.stem.split('-')[0])
        starts = [m.start() for m in HEADER.finditer(raw)] + [len(raw)]
        for j, (addr, status, *_) in enumerate(scan_shard(file, subset)):
            dest = output(pending[first+j])
            save(dest, raw[starts[j]:starts[j+1]])
            [(check, state, *_)] = scan_shard(dest, rows)
            if (check, state) != (addr, status):
                raise ValueError('failed to restore original ordinal')
            counts[state] += 1

    for file in sorted((batch/'records').glob('*.c')):
        publish(file)
    for first, stop in missing_intervals(batch, subset, ['records'], 64):
        decompile(opts, (path, subset, first, stop))
        publish(batch/'records'/f'{first:06}-{stop:06}.c')
    print(path.name, dict(counts), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('roots', type=Path, nargs='+')
    parser.add_argument('--image', default='.')
    parser.add_argument('--high-only', action='store_true', help='Only unscaled byte loads with incorrect sign in W')
    parser.add_argument('--engine', type=Path, default=Path('build-metal/metal-light.exe'))
    parser.add_argument('--languages', type=Path, default=Path('build-metal/languages-signed'))
    parser.add_argument('--timeout', type=int, default=120)
    parser.add_argument('--memory-mb', type=int, default=1100)
    args = parser.parse_args()
    if digest((args.languages/'AARCH64.sla').read_bytes()) != 'b970fb295b9f76701210a0c20bf32a06af8cd1eaa82ec86699a28c8b40de0062':
        parser.error('expected the verified signed-load language')
    for root in args.roots:
        for item in json.loads((root/'inventory.json').read_bytes())['components']:
            if item['functions'] and re.search(args.image, item['directory']):
                run(args, root.resolve()/item['directory'], item)


if __name__ == '__main__':
    main()
