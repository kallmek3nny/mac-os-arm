"""Extract bounded ARM64e driver and RTKit candidates from kernel collections and GFX payloads."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import mmap
from pathlib import Path
import re
import sys

from calls import NORETURN, branch_target, prepare, stub_slot
from extract import identifier
from shaders import digest, manifest, save


DRIVERS = re.compile(r'AGX|GPU|Graphics|IOSurface|IOAccelerator|Metal|Shader', re.I)


class Imports:
    def __init__(self, entries):
        self.resolve = entries.get


def emit(root, image, section, code, names, evidence, imports, origin, noreturn):
    base = section.addr
    end = base + section.size
    if len(code) != section.size or (base | end) & 3:
        raise ValueError(f'unaligned or truncated instruction section at {base:#x}')
    evidence[base].add('section')
    for addr in names:
        if base <= addr < end:
            evidence[addr].add('symbol')
    starts = sorted(a for a in evidence if base <= a < end)
    label = f'{image.path.rsplit("/", 1)[-1]}-{section.name.lstrip("_")}'
    sha = digest(code)
    directory = root / f'{label}-{origin["container_uuid"]}-{sha[:12]}'
    item = dict(path=image.path, uuid=image.uuid, directory=directory.name, section=section.name,
                base=hex(image.base), text=hex(base), sha256=sha, text_bytes=len(code),
                functions=len(starts), named=sum(bool(names.get(a)) for a in starts), typed=0, **origin)
    lines = [f'{base:x}\n']
    for addr, stop in zip(starts, starts[1:] + [end]):
        if (addr | stop) & 3 or addr >= stop:
            raise ValueError(f'misaligned start in {label} at {addr:#x}')
        labels = sorted(names.get(addr, ()))
        name = identifier(labels[0] if labels else '', addr)
        lines.append(f'{addr:x}\t{stop:x}\t{name}\t\t{json.dumps(labels, ensure_ascii=False)}\n')
    save(directory / 'text.bin', code)
    save(directory / 'functions.tsv', ''.join(lines).encode())
    manifest(directory / 'evidence.json', {hex(a): sorted(evidence[a]) for a in starts})
    manifest(directory / 'image.json', item)
    prepare(directory, item, Imports(imports), 'calls', noreturn)
    return item


def collection(ms, path, buf, root):
    kc = ms.kc
    top, records = kc.load_images(buf)
    reader = kc.PointerReader(buf, top, records)
    header = ms.CollectionImage(buf, dict(image=top, base=0, vmaddr=reader.base, id=path.name))
    origin = dict(container_uuid=header.uuid, source=path.name, container_sha256=hashlib.sha256(buf).hexdigest())
    todo, slots, targets = [], {}, set()
    for record in records:
        if not DRIVERS.search(record['id']):
            continue
        if record['error']:
            raise ValueError(record['error'])
        image = ms.CollectionImage(buf, record)
        if image.cputype != 0x0100000c or not image.uuid:
            raise ValueError(f'expected ARM64 image with UUID in {path}')
        text = image.section('__text')
        if not text or not text.size:
            continue
        layout = [(record['image']['segments'], record['base'])]
        symbols = kc.read_symbols(buf, record, layout, False, False)
        names = defaultdict(set)
        for sym in symbols:
            if sym['name'] and sym['section'] == ms.section_name(text):
                names[sym['value']].add(sym['name'])
        code = image.read(text.addr, text.size)
        stubs = image.section('__auth_stubs')
        if stubs:
            if stubs.reserved2 != 16 or stubs.size % 16:
                raise ValueError('unexpected kernel stub stride')
            for pc in range(stubs.addr, stubs.addr + stubs.size, 16):
                slot = stub_slot(pc, image.read(pc, 16))
                if slot is None:
                    continue
                ptr = reader.read(kc.vm_to_fileoff(slot, [(top['segments'], 0)]))
                if ptr and ptr['level'] in (0, None):
                    dest = reader.base + ptr['target']
                    targets.add(dest)
                    slots[pc] = (slot, dest)
        evidence = defaultdict(set)
        for i, word in enumerate(memoryview(code).cast('I')):
            if word & 0x7c000000 != 0x14000000:
                continue
            target = branch_target(text.addr + i * 4, word)
            if not text.addr <= target < text.addr + text.size:
                targets.add(target)
            elif word >> 26 == 37:
                evidence[target].add('bl')
        todo.append((image, text, code, names, evidence, stubs))
    found = kc.symbols_at(buf, records, targets)
    imports = {}
    for pc in targets | slots.keys():
        slot, dest = slots.get(pc, (None, pc))
        name, owner, _ = kc.best_symbol(found.get(dest, ()))
        if name:
            imports[pc] = dict(name=name, image=owner, target=hex(dest), slot=hex(slot) if slot else None)
    for image, text, code, names, evidence, stubs in todo:
        item = emit(root, image, text, code, names, evidence, imports, origin, NORETURN | {'_panic'})
        if stubs:
            folder = root / item['directory']
            save(folder / 'stubs.bin', image.read(stubs.addr, stubs.size))
            manifest(folder / 'stubs.json', {hex(pc): imports.get(pc) for pc in
                                              range(stubs.addr, stubs.addr + stubs.size, 16)})
        yield item


def firmware(ms, root, image, origin):
    sections = ms.executable_sections(image)
    names, evidence = defaultdict(set), defaultdict(set)
    for name, addr in image.symbols():
        if name and name not in ('_UUID', '_SH_DATA_SEGS', '_gxf_code_pad_sym'):
            names[addr].add(name)
    pieces = []
    for section in sections:
        code = image.read(section.addr, section.size)
        words = memoryview(code).cast('I')
        for i, word in enumerate(words):
            pc = section.addr + i * 4
            if word >> 26 == 37:
                dest = branch_target(pc, word)
                if any(s.addr <= dest < s.addr + s.size for s in sections):
                    evidence[dest].add('bl')
            elif word in (0xd503245f, 0xd50324df):
                evidence[pc].add('bti-c')
            elif word in (0xd503237f, 0xd503233f) and i:
                prev = words[i-1]
                if prev in (0xd65f03c0, 0xd65f0fff, 0xd65f0bff) or prev >> 26 == 5:
                    evidence[pc].add('pac-after-transfer')
        pieces.append((section, code))
    imports = {addr: dict(name=min(labels), target=hex(addr), image=image.path, slot=None)
               for addr, labels in names.items() if any(s.addr <= addr < s.addr+s.size for s in sections)}
    for section, code in pieces:
        yield emit(root, image, section, code, names, evidence, imports, origin, NORETURN | {'_RTK_abort'})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--kind', choices=['kernel', 'firmware'], required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.tools.resolve()))
    import metal_survey as ms

    items, origins, seen = [], [], {}
    if args.kind == 'kernel':
        for path in sorted(args.source.rglob('kernelcache.*')):
            if not path.is_file():
                continue
            with path.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
                sha = hashlib.sha256(buf).hexdigest()
                origins.append(dict(path=str(path), sha256=sha))
                if sha in seen:
                    continue
                seen[sha] = path.name
                items.extend(collection(ms, path, buf, args.out))
    else:
        info = json.loads((args.source / 'provenance.json').read_bytes())
        for rec in info['components'].values():
            path = args.source / rec['payload_path']
            data = path.read_bytes()
            if digest(data) != rec['payload_sha256']:
                raise ValueError(f'payload hash mismatch at {path}')
            for offset, size, tag in ms.rtkit_images(data):
                raw = data[offset:offset+size]
                name = f'{path.name}/{tag}'
                image = ms.FirmwareImage(raw, name, 'arm64e')
                origin = dict(container_uuid=image.uuid, source=name, offset=offset, size=size,
                              container_sha256=digest(raw), payload_sha256=rec['payload_sha256'])
                origins.append(origin)
                if digest(raw) in seen:
                    continue
                seen[digest(raw)] = name
                items.extend(firmware(ms, args.out, image, origin))
    if not items or len({i['directory'] for i in items}) != len(items):
        raise ValueError('missing or duplicate components')
    manifest(args.out / 'inventory.json', dict(cache_uuid=None, kind=args.kind, source=str(args.source),
                                               origins=origins, components=items))
    counts = Counter()
    for item in items:
        counts.update({key: item[key] for key in ('functions', 'named', 'text_bytes')})
    print(len(origins), 'records,', len(seen), 'unique inputs,', len(items), 'sections,', dict(counts))


if __name__ == '__main__':
    main()
