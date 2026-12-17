"""Retry RTKit ranges with branch evidence and a ledger of the actual analysis spans."""

import argparse
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import tempfile

from calls import branch_target, terminator
from corpus import scan_shard, sql_address, verify_inputs
from recover import checked_table, run_engine
from shaders import manifest, save


def conditional(pc, word):
    if word & 0x7e000000 == 0x34000000 or word & 0xff000000 == 0x54000000:
        return pc + ((((word >> 5) & 0x7ffff) ^ 0x40000) - 0x40000) * 4
    if word & 0x7e000000 == 0x36000000:
        return pc + ((((word >> 5) & 0x3fff) ^ 0x2000) - 0x2000) * 4
    return None


def infer_loops(words, base, rows, calls):
    # Only traverse the recorded terminal callees and the named RTKit loop.
    # A reachable RET, escaping branch or fallthrough still rejects a candidate.
    known = {int(a, 16): proof for a, proof in calls['noreturn'].items()}
    pending = {int(a, 16) for a in calls['unresolved_last_calls']}
    bounds = {a: z for a, z, *_ in rows}
    for a, z, name, *_ in rows:
        if name.startswith('rtk_arch_dead_loop_') and z-a == 16:
            pending.add(a)
    added = {}
    while True:
        size = len(known)
        for a in sorted(pending):
            if a not in bounds or a in known:
                continue
            proof = terminator(words, a, bounds[a], base, known, closed_loops=True)
            if proof:
                known[a] = added[hex(a)] = proof
        if size == len(known):
            return known, added


def boot_sites(words, base, rows):
    # The boot routine materializes two named out-of-line targets then uses
    # BR, not BLR. Verify the address computations and both tail transfers.
    names = {a: name for a, _, name, *_ in rows}
    sites = {}
    for i in range(7, (rows[0][1] - base) // 4):
        if words[i] == 0xd61f0040:
            if tuple(words[i-4:i]) != (0xaa0103fe, 0xaa0003e2, 0xcb0d02e0, 0xaa1903e1):
                continue
            index, reg, name = i-7, 0, 'arm_arch_resume_uat_'
        elif words[i] == 0xd61f0200:
            index, reg, name = i-2, 16, 'rtk_arm_start_bootstrap_area_'
        else:
            continue
        hi, lo = words[index:index+2]
        if hi & 0x9f00001f != 0x90000000 | reg or lo & 0xffc003ff != 0x91000000 | reg << 5 | reg:
            continue
        pages = ((hi >> 29) & 3) | (((hi >> 5) & 0x7ffff) << 2)
        target = ((base + index*4) & ~4095) + (((pages ^ 0x100000) - 0x100000) << 12) + ((lo >> 10) & 4095)
        if names.get(target, '').startswith(name):
            sites[hex(base + i*4)] = hex(target)
    return sites


def plan(words, base, rows, evidence, n, reason, known):
    a, z, name, *_ = rows[n]
    begin, limit = a, z
    sites = {}
    details = {}
    if name.startswith('rtk_astris_island_'):
        # The symbol also covers a signed 64-bit datum before the vector handler.
        index = (a-base)//4
        if (tuple(words[index:index+3]) != (0xffffe204, 0xffffffff, 0xa9be7bfd) or
                words[0x2080//4] >> 26 != 5 or branch_target(base+0x2080, words[0x2080//4]) != a+8):
            return None
        begin = a+8
        details['vector'] = hex(base+0x2080)
        details['prefix'] = words[index:index+2].tobytes().hex()
    elif reason and reason.startswith('Could not find op'):
        last = words[(z-base)//4-1]
        if last >> 26 == 37:
            dest = branch_target(z-4, last)
            if dest not in known:
                return None
            details['terminal_call'] = hex(dest)
        else:
            edges = {pc: target for pc in range(a, z, 4)
                     if (target := conditional(pc, words[(pc-base)//4])) is not None and not a <= target < z}
            if not edges:
                return None
            if n == 0 and name.startswith('new_rtk_start_anywhere_'):
                reset, = [x for x, y, k, *_ in rows if k.startswith('rtk_unexpected_reset_') and
                          y == x+4 and words[(x-base)//4] == 0x14000000]
                sites = boot_sites(words, base, rows)
                if len(sites) != 2 or reset not in edges.values():
                    return None
                # The initial B skips vector slots and UUID bytes. Literal data
                # after the last outgoing BR can also resemble a branch.
                if words[0] >> 26 != 5:
                    return None
                first = branch_target(base, words[0])
                last_site = max(int(s, 16) for s in sites)
                edges = {pc: t for pc, t in edges.items() if first <= pc <= last_site}
                if set(edges.values()) != {reset}:
                    return None
                limit = reset+4
            elif n+1 < len(rows):
                _, limit, neighbor, *_ = rows[n+1]
                if not all(z <= t < limit for t in edges.values()):
                    return None
                if name.startswith('bzero_') and 'memset' in neighbor:
                    if words[(limit-base)//4-5] == 0xd65f0fff:
                        limit -= 16
                    if words[(limit-base)//4-1] != 0xd65f0fff or max(edges.values()) >= limit:
                        return None
                    details['shared_tail'] = neighbor
                elif z in edges.values() and evidence[hex(z)] == ['pac-after-transfer']:
                    details['conditional_prologue'] = hex(z)
                elif z in edges.values() and evidence[hex(z)] == ['bl'] and limit-z == 16:
                    if words[(limit-base)//4-1] != 0xd65f03c0:
                        return None
                    details['shared_tail'] = neighbor
                else:
                    return None
            else:
                return None
            details['conditional_targets'] = {hex(pc): hex(t) for pc, t in edges.items()}
    elif reason != 'timeout':
        ops = {w for w in words[(a-base)//4:(z-base)//4] if w == 0x201400 or w & 0xffffffe0 == 0x201420}
        if not ops:
            return None
        details['opaque_gxf'] = sorted(map(hex, ops))
    return dict(start=hex(begin), end=hex(limit), tail_sites=sites, **details)


def retry_section(args, item, db):
    path = args.root / item['directory']
    rows = verify_inputs(path, item)
    base = rows[0][0]
    words = memoryview((path / 'text.bin').read_bytes()).cast('I')
    evidence = json.loads((path / 'evidence.json').read_bytes())
    calls = checked_table(path, item, 'calls')
    known, proofs = infer_loops(words, base, rows, calls)
    jobs = {}
    for n, addr, stop, reason in db.execute('''SELECT ordinal,address,stop,diagnostic FROM code
            JOIN images ON id=image JOIN attempts USING(image,address,source)
            WHERE directory=? AND sha256=? AND code.status IN ('error','partial') ORDER BY ordinal''',
            (path.name, item['sha256'])):
        if tuple(map(sql_address, rows[n][:2])) != (addr, stop):
            raise ValueError('stale firmware snapshot')
        spec = plan(words, base, rows, evidence, n, reason, known)
        if spec:
            jobs[n] = spec
    counts = Counter()
    if not jobs:
        return counts
    manifest(path / 'flow.json', dict(sha256=item['sha256'], loops=proofs,
                                      spans={hex(rows[n][0]): spec for n, spec in jobs.items()}))
    # Sparse, non-overlapping analysis intervals. Keep every other entry as
    # a named callee, except the interior of a verified shared tail.
    groups = []
    for n, spec in jobs.items():
        if not groups or int(spec['start'], 16) < int(jobs[groups[-1][-1]]['end'], 16):
            groups.append([])
        groups[-1].append(n)
    for group in groups:
        file = path / 'bounded-flow' / f'{group[0]:06}-{group[-1]+1:06}.c'
        lookup = {rows[n][0]: rows[n] for n in group}
        if not file.exists():
            table = [f'{base:x}']
            analysis = []
            interior = set()
            for n in group:
                spec = jobs[n]
                a, z = int(spec['start'], 16), int(spec['end'], 16)
                if not base <= a < z <= base+words.nbytes or (a | z) & 3:
                    raise ValueError('invalid analysis bounds')
                flags = '\tnoreturn' if a in known else ''
                if spec['tail_sites']:
                    flags = '\ttail-br\t' + ' '.join(spec['tail_sites'])
                table.append(f'{a:x}\t{z:x}\t{rows[n][2]}{flags}')
                analysis.append((a, z))
                interior.add(rows[n][0])
                if 'shared_tail' in spec or 'conditional_prologue' in spec:
                    interior.add(rows[n][1])
            for line in (path / 'calls.tsv').read_text().splitlines()[1:]:
                x, _, name, *_ = line.split('\t')
                addr = int(x, 16)
                if addr not in interior:
                    table.append(f'{x}\t0\t{name}' + ('\tnoreturn' if addr in known else ''))
            rendered = []
            with tempfile.TemporaryDirectory(dir=args.temp) as tmp:
                temp = Path(tmp) / 'table.tsv'
                temp.write_bytes(('\n'.join(table)+'\n').encode())
                for pos, n in enumerate(group):
                    a, z, *meta = rows[n]
                    cmd = [args.engine, args.languages, path/'text.bin', temp, str(pos), str(pos+1)]
                    result = run_engine(cmd, [analysis[pos]], args.timeout, args.memory_mb)
                    try:
                        _, state, body = next(result)
                        list(result)
                    except StopIteration as exc:
                        state, body = 'error', str(exc.value)
                    if state == 'error':
                        body = '// ' + ' '.join(body.splitlines())
                    elif state == 'ok' or state == 'warning':
                        state = 'warning'
                    if state != 'error':
                        desc = json.dumps(jobs[n], sort_keys=True)
                        body = f'// WARNING: RTKit inferred range or opaque instruction. {desc}\n' + body
                    rendered.append(f'// @function {a:x} {z:x} {state} ' + ' '.join(meta) + '\n' + body + '\n\n')
            save(file, ''.join(rendered).encode())
        scanned = list(scan_shard(file, lookup, True))
        if [r[0] for r in scanned] != list(lookup):
            raise ValueError(f'wrong firmware addresses in {file}')
        counts.update(r[1] for r in scanned)
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('index', type=Path)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--languages', type=Path, required=True)
    parser.add_argument('--temp', type=Path)
    parser.add_argument('--image', default='.')
    parser.add_argument('--timeout', type=int, default=60)
    parser.add_argument('--memory-mb', type=int, default=700)
    args = parser.parse_args()
    args.root = args.index.resolve().parent
    inv = json.loads((args.root / 'inventory.json').read_bytes())
    if inv['kind'] != 'firmware' or not args.engine.is_file() or not (args.languages/'AARCH64.sla').is_file():
        parser.error('expected firmware inventory, analysis engine and AARCH64.sla')
    total = Counter()
    with closing(sqlite3.connect(args.index.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        for item in inv['components']:
            if re.search(args.image, item['directory']):
                counts = retry_section(args, item, db)
                if counts:
                    print(item['directory'], dict(counts), flush=True)
                total.update(counts)
    print('Firmware retries', dict(total))


if __name__ == '__main__':
    main()
