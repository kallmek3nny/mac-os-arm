"""Resolve direct calls and dyld ARM64e stubs and derive non-returning wrappers."""

import argparse
from bisect import bisect_right
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import uuid

from extract import identifier
from recover import read_table


NORETURN = {
    '___stack_chk_fail', '__Unwind_Resume', '_abort', '_abort_with_reason', '_abort_with_payload',
    '___cxa_throw', '___cxa_rethrow', '___cxa_bad_cast', '___cxa_bad_typeid', '__ZSt9terminatev',
    '___cxa_call_terminate', '_pthread_exit', '_exit', '__exit', '_objc_exception_throw',
    '_objc_exception_rethrow', '___assert_rtn', '_longjmp', '__longjmp', '_siglongjmp',
    '_swift_unexpectedError', '_swift_reportErrorAndAbort', '__ZNSt3__120__throw_system_errorEiPKc',
    '__ZNSt3__122__libcpp_verbose_abortEPKcz', '_objc_terminate', '_abort_report_np', '__Exit',
    '__Z20WTFCrashWithInfoImpliPKcS0_y',
    '_MTLReleaseAssertionFailure', '__ZN4llvm18report_fatal_errorEPKcb',
    '__ZN4llvm18report_fatal_errorERKNS_5TwineEb', '__ZN4llvm18report_fatal_errorENS_9StringRefEb',
    '__ZN4llvm18report_fatal_errorENS_5ErrorEb', '__ZN4llvm22report_bad_alloc_errorEPKcb',
    '__ZN4llvm18report_fatal_errorERKNSt3__112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb',
}


def branch_target(pc, instruction):
    return pc + (((instruction & 0x3ffffff) ^ 0x2000000) - 0x2000000) * 4


def stub_slot(addr, data):
    # ADRP x17,page; ADD x17,x17,#off; LDR x16,[x17]; BRAA x16,x17
    hi, lo, load, jump = struct.unpack('<4I', data)
    if (hi & 0x9f00001f, lo & 0xffc003ff, load, jump) != (
            0x90000011, 0x91000231, 0xf9400230, 0xd71f0a11):
        return None
    pages = ((hi >> 29) & 3) | (((hi >> 5) & 0x7ffff) << 2)
    return (addr & ~4095) + (((pages ^ 0x100000) - 0x100000) << 12) + ((lo >> 10) & 4095)


class Resolver:
    def __init__(self, cache):
        self.cache = cache
        self.ranges = []
        for image in cache.images():
            text = image.section('__text')
            if text and text.size:
                self.ranges.append((text.addr, text.addr + text.size, image))
        self.ranges.sort(key=lambda r: r[0])
        self.starts = [r[0] for r in self.ranges]
        self.names = {}
        self.resolved = {}

    def resolve(self, addr):
        if addr not in self.resolved:
            self.resolved[addr] = self._resolve(addr)
        return self.resolved[addr]

    def _resolve(self, addr):
        cache = self.cache
        mapping = cache.mapping_for(addr)
        if mapping is None:
            return None
        slot = None
        target = addr
        if addr + 16 <= mapping.end:
            slot = stub_slot(addr, cache.read(addr, 16))
            if slot is not None:
                if not cache.mapping_for(slot):
                    return None
                target = cache.decode_at(slot, int.from_bytes(cache.read(slot, 8), 'little'))
                if not target:
                    return None
        i = bisect_right(self.starts, target) - 1
        if i < 0 or target >= self.ranges[i][1]:
            return None
        image = self.ranges[i][2]
        if i not in self.names:
            self.names[i] = {a: n for n, a in image.symbols() if self.starts[i] <= a < self.ranges[i][1]}
        name = self.names[i].get(target)
        if not name:
            return None
        return dict(name=name, image=image.path, target=hex(target), slot=hex(slot) if slot else None)


def indirect_call(word):
    # BLR, BLRAAZ/BLRABZ and BLRAA/BLRAB all set the link register.
    return (word & 0xfffffc1f in (0xd63f0000, 0xd63f081f, 0xd63f0c1f) or
            word & 0xfffff800 == 0xd73f0800)


def terminator(words, start, end, base, known, *, closed_loops=False):
    """Prove every reachable path ends at a known non-returning call or tail branch."""
    todo = [start]
    seen = set()
    destinations = set()
    while todo:
        pc = todo.pop()
        while pc not in seen:
            if not start <= pc < end:
                return None
            seen.add(pc)
            word = words[(pc-base)//4]
            if word & 0x7c000000 == 0x14000000:
                dest = branch_target(pc, word)
                if dest in known:
                    destinations.add(dest)
                    break
                if word >> 26 == 5:
                    if closed_loops and start <= dest <= pc and dest in seen:
                        destinations.add(f'loop {pc:#x} -> {dest:#x}')
                    todo.append(dest)
                    break
            elif word & 0xff000000 == 0x54000000 or word & 0x7e000000 == 0x34000000:
                todo.append(pc + ((((word >> 5) & 0x7ffff) ^ 0x40000) - 0x40000) * 4)
            elif word & 0x7e000000 == 0x36000000:
                todo.append(pc + ((((word >> 5) & 0x3fff) ^ 0x2000) - 0x2000) * 4)
            elif word & 0xffe0001f == 0xd4200000:  # BRK terminates this machine-code path.
                destinations.add(f'brk #{(word >> 5) & 0xffff:#x}')
                break
            elif (word & 0xfe000000 == 0xd6000000 or word & 0xff000000 == 0xd4000000 or
                  word & 0xffe0001f == 0x5520001f or word & 0xffff0000 == 0 or word == 0x00201400):
                # Only calls have a fall-through path. A return or indirect jump
                # makes the wrapper inconclusive, even if another arm traps.
                if not indirect_call(word):
                    return None
            pc += 4
    return sorted(hex(x) if isinstance(x, int) else x for x in destinations) or None


def prepare(path, item, resolver, prefix, noreturn=NORETURN, extra_targets=()):
    base, rows = read_table(path)
    data = (path / 'text.bin').read_bytes()
    if len(rows) != item['functions'] or hashlib.sha256(data).hexdigest() != item['sha256']:
        raise ValueError(f'{path}: inventory mismatch')
    words = memoryview(data).cast('I')
    end = base + len(data)
    external = set()
    for i, w in enumerate(words):
        if w & 0x7c000000 == 0x14000000:
            dest = branch_target(base + i*4, w)
            if not base <= dest < end:
                external.add(dest)
    imports = {addr: rec for addr in sorted(external) if (rec := resolver.resolve(addr))}
    known = {addr: rec['name'] for addr, rec in imports.items() if rec['name'] in noreturn}
    # Seed with the last direct calls, then include any local tail-branch targets
    # needed to establish that an outlined helper cannot return.
    last = Counter()
    for start, stop, *_ in rows:
        word = words[(stop-base)//4-1]
        if word >> 26 == 37:
            last[branch_target(stop-4, word)] += 1
    ranges = {a: b for a, b, *_ in rows}
    candidates = {}
    todo = [*last, *extra_targets]
    while todo:
        addr = todo.pop()
        if addr not in ranges or addr in candidates:
            continue
        stop = candidates[addr] = ranges[addr]
        for pc in range(addr, stop, 4):
            word = words[(pc-base)//4]
            if word >> 26 == 5:
                todo.append(branch_target(pc, word))
    for a, _, _, _, aliases in rows:
        if a in candidates:
            for name in json.loads(aliases):
                if name in noreturn:
                    known[a] = name
                    break
    while True:
        previous = len(known)
        for a, b in candidates.items():
            if a not in known and (targets := terminator(words, a, b, base, known)):
                known[a] = targets
        if len(known) == previous:
            break
    unresolved = {hex(a): n for a, n in last.items() if a not in known}
    info = dict(uuid=item['uuid'], sha256=item['sha256'], imports={hex(k): v for k, v in imports.items()},
                noreturn={hex(k): v for k, v in known.items()}, unresolved_last_calls=unresolved,
                final_calls=sum(last.values()), unclassified=sum(unresolved.values()))
    table = [f'{base:x}\n']
    for a, b, name, *_ in rows:
        effect = '\tnoreturn' if a in known else ''
        table.append(f'{a:x}\t{b:x}\t{name}{effect}\n')
    for addr, rec in imports.items():
        effect = '\tnoreturn' if addr in known else ''
        table.append(f'{addr:x}\t0\t{identifier(rec["name"], addr)}{effect}\n')
    raw = ''.join(table).encode()
    info['table_sha256'] = hashlib.sha256(raw).hexdigest()
    for file, content in [(prefix + '.tsv', raw), (prefix + '.json', json.dumps(info, indent=2).encode())]:
        target = path / file
        if target.exists():
            if target.read_bytes() != content:
                raise ValueError(f'{target}: call data changed')
        else:
            with target.open('xb') as output:
                output.write(content)
    print(path.name, len(imports), 'imports,', len(known), 'non-returning,',
          info['unclassified'], 'of', info['final_calls'], 'final calls unclassified', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--image', default='.')
    parser.add_argument('--prefix', default='calls')
    args = parser.parse_args()
    sys.path.insert(0, str(args.tools.resolve()))
    from dyldcache import CacheSet
    inventory = json.loads((args.root / 'inventory.json').read_bytes())
    cache = CacheSet(args.cache.parent, args.cache.name)
    try:
        if str(uuid.UUID(bytes=cache.main.uuid)) != inventory['cache_uuid']:
            raise ValueError('Wrong cache UUID')
        resolver = Resolver(cache)
        for item in inventory['components']:
            if item['functions'] and re.search(args.image, Path(item['path']).name):
                prepare(args.root / item['directory'], item, resolver, args.prefix)
    finally:
        cache.close()


if __name__ == '__main__':
    main()
