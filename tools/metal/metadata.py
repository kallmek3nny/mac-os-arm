"""Recover cache constants and full Objective-C encodings without changing saved decompiler inputs."""

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import json
from pathlib import Path
import struct
import sys
import uuid

from corpus import verify_inputs
from extract import objc_metadata
from shaders import digest, manifest


def compare(old, new, counts, field=''):
    if old == new:
        return
    if isinstance(old, dict) and old.keys() == new.keys():
        for k, v in old.items():
            compare(v, new[k], counts, k)
    elif isinstance(old, list) and len(old) == len(new):
        for a, b in zip(old, new):
            compare(a, b, counts, field)
    elif isinstance(old, str) and isinstance(new, str) and len(old) >= 256 and old[:256] == new[:256]:
        counts[field] += 1
    else:
        raise ValueError(f'changed {field} record beyond string repair: {str(old)[:60]} vs {str(new)[:60]}')


def literals(cache, image):
    result = {}
    for section in image.sections:
        if section.name not in ('__cstring', '__oslogstring') or not section.size:
            continue
        raw = cache.read(section.addr, section.size)
        pos = 0
        while pos < len(raw):
            end = raw.find(b'\0', pos)
            if end == -1:
                break
            if pos < end:
                try:
                    result[hex(section.addr + pos)] = raw[pos:end].decode('utf-8')
                except UnicodeDecodeError:
                    pass
            pos = end + 1
    cf = image.section('__cfstring')
    if cf and cf.size:
        if cf.size % 32:
            raise ValueError(f'{image.path}: unexpected CFString size')
        for off, (_, flags, raw, n) in enumerate(struct.iter_unpack('<4Q', cache.read(cf.addr, cf.size))):
            addr = cf.addr + 32*off
            ptr = cache.decode_at(addr + 16, raw)
            if flags not in (0x7c8, 0x7d0) or ptr is None:
                continue
            wide = flags == 0x7d0
            section = image.section('__ustring' if wide else '__cstring')
            length = n * (2 if wide else 1)
            if section is None or not section.addr <= ptr <= ptr+length <= section.addr+section.size:
                continue
            value = cache.read(ptr, length).decode('utf-16-le' if wide else 'utf-8')
            result[hex(addr)] = value
    return result


def capture(root, cache, images, dumper):
    inv = json.loads((root/'inventory.json').read_bytes())
    if str(uuid.UUID(bytes=cache.main.uuid)) != inv['cache_uuid']:
        raise ValueError('cache mismatch')
    totals = Counter()
    for item in inv['components']:
        if not item['functions']:
            continue
        path = root / item['directory']
        image = images[item['path']]
        rows = verify_inputs(path, item)
        if image.uuid != item['uuid'] or digest(cache.read(rows[0][0], item['text_bytes'])) != item['sha256']:
            raise ValueError(f'{path}: cache image changed')
        strings = literals(cache, image)
        corrections = Counter()
        encodings = {}
        repaired_aliases = defaultdict(dict)
        aliases = defaultdict(list)
        for name, addr in image.symbols():
            if name and addr:
                aliases[addr].append(name)
        if (path/'objc.json').is_file():
            old = json.loads((path/'objc.json').read_bytes())
            new = json.loads(json.dumps(objc_metadata(image, dumper)))
            compare({k: old[k] for k in old if k != 'extended_strings'},
                    {k: new[k] for k in new if k != 'extended_strings'}, corrections)
            for owner, previous in zip(new['classes'] + new['categories'], old['classes'] + old['categories']):
                for key, sign in [('methods','-'), ('class_methods','+')]:
                    for (sel, encoding, imp), before in zip(owner.get(key, []), previous.get(key, [])):
                        if imp:
                            label = f"{sign}[{owner.get('cls') or owner['name']} {sel}]"
                            if sel != before[0]:
                                prior = f"{sign}[{owner.get('cls') or owner['name']} {before[0]}]"
                                repaired_aliases[imp][prior] = label
                            if label not in aliases[imp]:
                                aliases[imp].append(label)
                            encodings[imp] = encoding
            manifest(path/'objc-full.json', new)
            totals['objc_images'] += 1
        fixed = {}
        for a, _, _, encoding, labels in rows:
            names = list(aliases.get(a, ()))
            if encoding != encodings.get(a, '') or names != json.loads(labels):
                compare(encoding, encodings.get(a, ''), Counter(), 'type')
                original = json.loads(labels)
                for before, after in repaired_aliases.get(a, {}).items():
                    if before in original:
                        if after in original:
                            original.remove(before)
                        else:
                            original[original.index(before)] = after
                compare(original, names, Counter(), 'aliases')
                fixed[hex(a)] = dict(encoding=encodings.get(a, ''), labels=names)
        refs = {hex(k): sorted(v) for k, v in aliases.items() if not rows[0][0] <= k < rows[-1][1]}
        manifest(path/'references.json', dict(uuid=item['uuid'], sha256=item['sha256'],
                 cache_uuid=inv['cache_uuid'], fixed=fixed, strings=strings, symbols=refs, repairs=corrections))
        totals.update(corrections)
        totals.update(images=1, fixed_rows=len(fixed), strings=len(strings), symbols=len(refs))
    print(root.name, dict(totals), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('roots', nargs='+', type=Path)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--cache', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.tools.resolve()))
    from dyldcache import CacheSet
    from objc_dump import ObjCDumper
    with closing(CacheSet(args.cache.parent, args.cache.name)) as cache:
        images = {im.path: im for im in cache.images()}
        for root in args.roots:
            capture(root, cache, images, ObjCDumper)


if __name__ == '__main__':
    main()
