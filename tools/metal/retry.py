"""Retry failed bounded records with fresh budgets and an independent output source."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
from types import SimpleNamespace

from corpus import SOURCES, scan_shard, verify_inputs
from recover import checked_table, decompile, identity, restore_pending
from shaders import save


def call_prefix(path):
    return next(name for name in ('calls-v4', 'calls-v2', 'calls') if (path / (name + '.json')).exists())


def switch_overrides(path, item, selected, folder):
    from switches import switches
    if not (path / 'switches.json').exists():
        return None
    report = json.loads((path / 'switches.json').read_bytes())
    if report != switches(path, item):
        raise ValueError(f'{path}: stale dispatch evidence')
    result = {}
    for table in report['tables'].values():
        for use in table['uses']:
            if use['ordinal'] in selected:
                numbers = [use['owner'], use['branch'], hex(len(use['targets'])), *use['targets']]
                result.setdefault(use['ordinal'], []).append(' '.join(numbers))
    if not result:
        return None
    # The native runner installs all supplied overrides before starting.
    files = {}
    for n, lines in result.items():
        files[n] = folder / f'{n:06}.switches'
        save(files[n], ('\n'.join(lines) + '\n').encode())
    return files


def targets(path, rows, diagnostic, source, include_partial):
    lookup = {row[0]: row for row in rows}
    ordinals = {row[0]: i for i, row in enumerate(rows)}
    pending = set()
    completed = set()
    for name in SOURCES:
        sparse = name.startswith('hexrays') or name == 'bounded-flow'
        for file in sorted((path / name).glob('*.c')):
            for addr, state, *_, reason in scan_shard(file, lookup if sparse else rows, sparse):
                if name == source or state in ('warning', 'ok'):
                    completed.add(addr)
                elif (state == 'error' and re.search(diagnostic, reason)) or (state == 'partial' and include_partial):
                    pending.add(addr)
    pending.difference_update(completed)
    if (path / 'switches.json').exists():
        report = json.loads((path / 'switches.json').read_bytes())
        pending.difference_update(int(a, 16) for a in (*report['tables'], *report['review']))
    if source not in SOURCES:
        for file in (path / source).glob('*.c'):
            pending.difference_update(record[0] for record in scan_shard(file, rows))
    return sorted((ordinals[a] for a in pending), key=lambda i: (rows[i][1] - rows[i][0], i))


def run(args):
    inventory = json.loads((args.root / 'inventory.json').read_bytes())
    counts = Counter()
    with ThreadPoolExecutor(args.jobs) as pool:
        for item in inventory['components']:
            path = args.root / item['directory']
            if not item['functions'] or not re.search(args.image, path.name):
                continue
            rows = verify_inputs(path, item)
            prefix = call_prefix(path)
            key = identity(item, checked_table(path, item, prefix))
            restore_pending(path / args.source, rows, key)
            pending = targets(path, rows, args.diagnostic, args.source, args.partial)
            if args.find:
                pending = [i for i in pending if re.search(args.find, rows[i][2])]
            if not pending:
                continue
            options = SimpleNamespace(**vars(args), prefix=prefix, bounded=True, checkpoint_key=key)
            if args.light:
                options.words = memoryview((path / 'text.bin').read_bytes()).cast('I')
            overrides = switch_overrides(path, item, set(pending), path / args.source) if args.switches else {}
            def process(job):
                opts = SimpleNamespace(**vars(options))
                opts.switches = (overrides or {}).get(job[2])
                decompile(opts, job)
            work = [(path, rows, i, i+1) for i in pending]
            current = Counter()
            for i, _ in zip(pending, pool.map(process, work)):
                file = path / args.source / f'{i:06}-{i+1:06}.c'
                [(addr, state, *_)] = scan_shard(file, rows)
                if addr != rows[i][0]:
                    raise ValueError(f'{file}: retry address changed')
                current[state] += 1
            print(path.name, dict(current), flush=True)
            counts.update(current)
    print(args.root, args.source, dict(counts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--languages', type=Path, required=True)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--source')
    parser.add_argument('--light', action='store_true', help='Disable stack variable analysis and audit ARM64 calls')
    parser.add_argument('--switches', action='store_true', help='Apply independently verified dispatch targets')
    parser.add_argument('--diagnostic', default='Unable to find unique hash for varnode')
    parser.add_argument('--image', default='.')
    parser.add_argument('--find', help='Only retry matching function identifiers')
    parser.add_argument('--partial', action='store_true')
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--timeout', type=int, default=40)
    parser.add_argument('--memory-mb', type=int, default=850)
    args = parser.parse_args()
    args.source = args.source or ('bounded-light' if args.light else 'bounded-local')
    if args.light != args.source.startswith('bounded-light'):
        parser.error('use a dedicated bounded-light* source with --light')
    if not re.fullmatch('bounded-[a-zA-Z0-9_-]+', args.source) or min(args.jobs, args.timeout, args.memory_mb) < 1:
        parser.error('specify a separate bounded-* source and positive limits')
    if not args.engine.is_file() or not (args.languages / 'AARCH64.sla').is_file():
        parser.error('missing engine or AARCH64.sla')
    run(args)


if __name__ == '__main__':
    main()
