"""Index Metal components and their client images in one ARM64 dyld cache."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import sys
import uuid


COMPONENT = re.compile(r'Metal|MTL|AGX|GPU|IOAccelerator|/MPS|IOSurface|QuartzCore|ShaderGraph', re.I)
METAL = '/System/Library/Frameworks/Metal.framework/Versions/A/Metal'


class MetadataReader:
    """Read complete Objective-C type strings, including those beyond the dumper's first chunk."""

    def __init__(self, cache):
        self.cache = cache
        self.extended = {}

    def __getattr__(self, name):
        return getattr(self.cache, name)

    def cstring(self, addr, limit=4096):
        raw = bytearray()
        while len(raw) < 65536:
            current = addr + len(raw)
            mapping = self.cache.mapping_for(current)
            if mapping is None:
                break
            size = min(4096 if raw else limit, mapping.end-current, 65536-len(raw))
            if size < 1:
                break
            part, nul, _ = self.cache.read(current, size).partition(b'\0')
            raw.extend(part)
            if nul:
                if len(raw) >= limit:
                    self.extended[hex(addr)] = len(raw)
                return raw.decode('utf-8', 'replace')
        raise ValueError(f'no terminated Objective-C string at {addr:#x}')


def objc_metadata(image, dumper):
    objc = dumper(image)
    reader = MetadataReader(objc.cache)
    objc.cache = reader
    return dict(classes=objc.all_classes(), protocols=objc.all_protocols(), categories=objc.all_categories(),
                stats=objc.stats, extended_strings=reader.extended)


def write_json(path, data):
    with path.open('x', encoding='utf-8') as out:
        json.dump(data, out, ensure_ascii=False, indent=2)
        out.write('\n')


def identifier(name, address):
    label = re.sub('[^a-zA-Z0-9_]', '_', name).strip('_')[:120]
    return f'{label or "sub"}_{address:x}' if not label[:1].isdigit() else f'fn_{label}_{address:x}'


def extract(image, directory, dumper):
    directory.mkdir()
    text = image.section('__text')
    starts = image.function_starts()
    data = image.read_vm(text.addr, text.size) if text and text.size else b''
    if bool(starts) != bool(data) or (starts and starts[0] != text.addr):
        raise ValueError(f'{image.path}: incomplete function starts')
    base = text.addr if text else 0
    stop = base + len(data)
    info = dict(path=image.path, uuid=image.uuid, base=hex(image.base), text=hex(base),
                text_bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                functions=len(starts), dependencies=image.dependencies, directory=directory.name)
    if data:
        with (directory / 'text.bin').open('xb') as output:
            output.write(data)
    names = defaultdict(list)
    with (directory / 'symbols.tsv').open('x', encoding='utf-8') as output:
        for name, addr in image.symbols():
            if addr:
                print(hex(addr), name, sep='\t', file=output)
                if base <= addr < stop:
                    names[addr].append(name)
    write_json(directory / 'indirect.json', {hex(k): v for k, v in image.indirect_symbols().items()})
    encodings = {}
    if any(image.section(s) for s in ('__objc_classlist', '__objc_protolist', '__objc_catlist')):
        metadata = objc_metadata(image, dumper)
        write_json(directory / 'objc.json', metadata)
        info['objc'] = metadata['stats']
        for cls in metadata['classes'] + metadata['categories']:
            for key, sign in [('methods', '-'), ('class_methods', '+')]:
                for selector, encoding, imp in cls.get(key, []):
                    if imp and base <= imp < stop:
                        label = f"{sign}[{cls.get('cls') or cls['name']} {selector}]"
                        if label not in names[imp]:
                            names[imp].append(label)
                        encodings[imp] = encoding
    with (directory / 'functions.tsv').open('x', encoding='utf-8', newline='\n') as output:
        print(f'{base:x}', file=output)
        for addr, end in zip(starts, starts[1:] + [stop]):
            if not base <= addr < end <= stop or (addr | end) & 3:
                raise ValueError(f'{image.path}: bad range {addr:x} to {end:x}')
            labels = names.get(addr, [])
            short = identifier(labels[0] if labels else '', addr)
            print(f'{addr:x}', f'{end:x}', short, encodings.get(addr, ''),
                  json.dumps(labels, ensure_ascii=False), sep='\t', file=output)
    info['named'] = sum(addr in names for addr in starts)
    info['typed'] = sum(addr in encodings for addr in starts)
    write_json(directory / 'image.json', info)
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tools', type=Path, required=True, help='metal-re/tools directory')
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--include', action='append', default=[], help='Additional install-name regex')
    parser.add_argument('--additional-only', action='store_true', help='Extract only extra matches outside the core set')
    args = parser.parse_args()
    if args.additional_only and not args.include:
        parser.error('--additional-only needs --include')
    sys.path.insert(0, str(args.tools.resolve()))
    from dyldcache import CacheSet
    from objc_dump import ObjCDumper

    cache = CacheSet(args.cache.parent, args.cache.name)
    args.out.mkdir(parents=True, exist_ok=False)
    try:
        images = cache.images()
        selected = [img for img in images if (not args.additional_only if COMPONENT.search(img.path) else
                    any(re.search(extra, img.path) for extra in args.include))]
        selected.sort(key=lambda img: (img.path != METAL, len(img.function_starts()), img.path))
        paths = {img.path for img in selected}
        clients = {img.path: sorted(set(img.dependencies) & paths) for img in images
                   if img.path not in paths and paths.intersection(img.dependencies)}
        write_json(args.out / 'clients.json', clients)
        inventory = dict(cache_uuid=str(uuid.UUID(bytes=cache.main.uuid)), cache=args.cache.name,
                         images_in_cache=len(images), clients=len(clients), components=[])
        for image in selected:
            directory = args.out / f'{Path(image.path).name}-{image.uuid}'
            record = extract(image, directory, ObjCDumper)
            inventory['components'].append(record)
            print(directory.name, record['functions'], record['named'], flush=True)
        write_json(args.out / 'inventory.json', inventory)
        print(len(selected), 'components,', sum(x['functions'] for x in inventory['components']), 'starts')
    finally:
        cache.close()


if __name__ == '__main__':
    main()
