"""Map dyld shared-cache message stubs to selector strings and calling functions."""

import argparse
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import struct
import sys
import uuid

from calls import branch_target
from corpus import verify_inputs
from shaders import manifest


def selector(cache, addr):
    mapping = cache.mapping_for(addr)
    if not mapping or addr + 16 > mapping.end:
        return None
    hi, lo, branch, brk = struct.unpack('<4I', cache.read(addr, 16))
    if (hi & 0x9f00001f, lo & 0xffc003ff, branch >> 26, brk) != (0x90000001, 0x91000021, 5, 0xd4200020):
        return None
    send = branch_target(addr + 8, branch)
    # Confirm the shared objc_msgSend entry (nil test followed by ISA load).
    if cache.read(send, 16) != bytes.fromhex('1f0000f1 ed030054 0e0040f9 d0cd7d92'):
        return None
    pages = ((hi >> 29) & 3) | (((hi >> 5) & 0x7ffff) << 2)
    ptr = (addr & ~4095) + (((pages ^ 0x100000) - 0x100000) << 12) + ((lo >> 10) & 4095)
    mapping = cache.mapping_for(ptr)
    if not mapping:
        return None
    text, sep, _ = cache.read(ptr, min(4096, mapping.end - ptr)).partition(b'\0')
    if not sep or not text:
        return None
    return dict(selector=text.decode('utf-8'), string=hex(ptr), dispatch=hex(send))


def capture(cache, root, resolved):
    inv = json.loads((root / 'inventory.json').read_bytes())
    if str(uuid.UUID(bytes=cache.main.uuid)) != inv['cache_uuid']:
        raise ValueError('wrong cache UUID')
    stats = Counter()
    unique = set()
    for item in inv['components']:
        if not item['functions']:
            continue
        path = root / item['directory']
        rows = verify_inputs(path, item)
        base = rows[0][0]
        end = rows[-1][1]
        words = memoryview((path / 'text.bin').read_bytes()).cast('I')
        switches = json.loads((path / 'switches.json').read_bytes())['tables']
        stubs, messages = {}, {}
        for start, stop, *_ in rows:
            if hex(start) in switches:
                continue
            for pc in range(start, stop, 4):
                word = words[(pc-base)//4]
                if word & 0x7c000000 != 0x14000000:
                    continue
                dest = branch_target(pc, word)
                if base <= dest < end:
                    continue
                if dest not in resolved:
                    resolved[dest] = selector(cache, dest)
                if resolved[dest]:
                    stubs[hex(dest)] = resolved[dest]
                    messages.setdefault(hex(start), {})[hex(pc)] = hex(dest)
                    unique.add(resolved[dest]['selector'])
                    stats['calls'] += 1
        stats['methods_and_functions'] += len(messages)
        stats['images'] += bool(messages)
        manifest(path / 'messages.json', dict(uuid=item['uuid'], sha256=item['sha256'], stubs=stubs, calls=messages))
    print(root, dict(stats), len(unique), 'unique selectors', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('roots', nargs='+', type=Path)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--cache', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.tools.resolve()))
    from dyldcache import CacheSet
    with closing(CacheSet(args.cache.parent, args.cache.name)) as cache:
        resolved = {}
        for root in args.roots:
            capture(cache, root, resolved)


if __name__ == '__main__':
    main()
