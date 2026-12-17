"""Publish an immutable, browsable pseudocode snapshot under mac-os-arm/build-metal."""

import argparse
from collections import Counter
from contextlib import closing
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sqlite3
import subprocess

from calls import branch_target
from corpus import display_row, indexed_metadata, verify_inputs
from shaders import manifest, save


PROJECT = Path(__file__).resolve().parents[2]
MASK = (1 << 64) - 1
REFERENCE = re.compile(rb'\b(?:0x|\w*Ram)([a-fA-F0-9]{9,16})\b')


def check_cache(inspector, cache, cache_uuid, item, rows):
    result = subprocess.run([inspector, '--shared-cache', cache, item['path'], '--function-starts'],
                            check=True, stdout=subprocess.PIPE, text=True)
    lines = result.stdout.splitlines()
    if (lines[:2] != ['cache_uuid=' + cache_uuid.upper(), 'uuid=' + item['uuid'].upper()] or
            [int(pc, 16) for pc in lines[2:]] != [row[0] for row in rows]):
        raise ValueError(f'{item["path"]}: shared-cache UUID or LC_FUNCTION_STARTS mismatch')


def message_sites(path, item, rows):
    file = path / 'messages.json'
    if not file.exists():
        return {}
    info = json.loads(file.read_bytes())
    if (info['uuid'], info['sha256']) != (item['uuid'], item['sha256']):
        raise ValueError(f'stale selectors for {path}')
    data = (path / 'text.bin').read_bytes()
    base = int(item['text'], 16)
    bounds = {a: z for a, z, *_ in rows}
    messages = {}
    for owner, calls in info['calls'].items():
        start = int(owner, 16)
        sites = messages[start] = []
        for address, stub in sorted(calls.items(), key=lambda x: int(x[0], 16)):
            pc = int(address, 16)
            word = int.from_bytes(data[pc-base:pc-base+4], 'little')
            if (not start <= pc < bounds[start] or pc & 3 or word & 0x7c000000 != 0x14000000 or
                    branch_target(pc, word) != int(stub, 16)):
                raise ValueError(f'{path}: invalid selector reference at {address}')
            sites.append((address, stub, info['stubs'][stub]['selector']))
    return messages


def export_image(db, root, target, item, cache_uuid, inspector, cache):
    directory = item['directory']
    path = root / directory
    output = target / directory
    image, uuid, container, sha, starts = db.execute(
        'SELECT id,uuid,cache_uuid,sha256,starts FROM images WHERE directory=?', (directory,)).fetchone()
    rows = verify_inputs(path, item)
    if (uuid, container, sha, starts) != (item['uuid'], item.get('container_uuid', cache_uuid),
                                          item['sha256'], len(rows)):
        raise ValueError(f'{directory}: inconsistent image identity')
    if cache and rows:
        check_cache(inspector, cache, cache_uuid, item, rows)
    messages = message_sites(path, item, rows)
    refs = indexed_metadata(db, image, path, item, cache_uuid, rows)
    tables = {a & MASK for a, in db.execute('SELECT address FROM switches WHERE image=?', (image,))}
    review = {a & MASK for a, in db.execute('SELECT address FROM review WHERE image=?', (image,))}
    index = io.StringIO()
    writer = csv.writer(index, delimiter='\t', lineterminator='\n')
    writer.writerow(('address', 'stop', 'status', 'source', 'file', 'line', 'name', 'encoding', 'aliases', 'sha256'))
    query = '''SELECT ordinal,address,stop,name,encoding,labels,f.status,source,file,offset,length,digest
               FROM functions f LEFT JOIN attempts USING(image,address,source)
               WHERE f.image=? ORDER BY ordinal'''
    counts = Counter()
    last_file = None
    for i, record in enumerate(db.execute(query, (image,))):
        ordinal, addr, stop, name, encoding, aliases, state, source, file, offset, size, digest = record
        addr, stop = addr & MASK, stop & MASK
        if ordinal != i or display_row(rows[i], refs) != (addr, stop, name, encoding, aliases):
            raise ValueError(f'{directory}: mismatched indexed range at {addr:x}')
        if i % 256 == 0:
            chunk = io.BytesIO()
            filename = f'{i:06}-{min(i+256, len(rows)):06}.c'
            line = 1
        if addr in tables:
            state = 'switch-data'
        elif addr in review:
            state = 'review'
        counts[state] += 1
        location = ('', '')
        if state in ('ok', 'warning', 'partial'):
            if not file or Path(file).parts[0] != directory:
                raise ValueError(f'{directory}: wrong source for {addr:x}')
            if file != last_file:
                blob = (root / file).read_bytes()
                last_file = file
            body = blob[offset:offset+size]
            if (len(body) != size or hashlib.sha256(body).digest() != digest or
                    (state != 'partial' and not body.endswith(b'}'))):
                raise ValueError(f'{file}: invalid body at {addr:x}')
            if source in ('bounded-cleanup', 'bounded-registers', 'bounded-typesize', 'bounded-cursor', 'bounded-quartz'):
                evidence = (root / file).with_suffix('.json')
                payload = evidence.read_bytes()
                proof = json.loads(payload)
                if (proof['uuid'], proof['cache_uuid'], proof['sha256'], proof['function'],
                        proof['source'], proof['ordinal'], proof['body_sha256']) != (
                        uuid, container, sha, hex(addr), source, ordinal, digest.hex()):
                    raise ValueError(f'{evidence}: mismatched recovery evidence')
                save(output / source / evidence.name, payload)
            header = [f'// {addr:#x}..{stop:#x} {name} [{source}, {state}]', f'// aliases {aliases}']
            if encoding:
                header.append(f'// Objective-C type {encoding}')
            if refs:
                for pointer in sorted({int(v, 16) for v in REFERENCE.findall(body)}):
                    key = hex(pointer)
                    if key in refs['strings']:
                        header.append(f'// {key} literal {json.dumps(refs["strings"][key])}')
                        counts['literal_refs'] += 1
                    elif key in refs['symbols']:
                        header.append(f'// {key} symbol {json.dumps(refs["symbols"][key])}')
                        counts['symbol_refs'] += 1
            for pc, stub, selector in messages.get(addr, ()):
                header.append(f'// {pc} -> {stub} objc_msgSend {json.dumps(selector, ensure_ascii=False)}')
                counts['message_sites'] += 1
            text = ('\n'.join(header) + '\n').encode() + body + b'\n\n'
            location = (filename, line)
            chunk.write(text)
            line += text.count(b'\n')
        writer.writerow((hex(addr), hex(stop), state, source, *location, name, encoding, aliases,
                         digest.hex() if digest else ''))
        if (i+1) % 256 == 0 or i+1 == len(rows):
            if chunk.tell():
                save(output / filename, chunk.getvalue())
    if sum(counts[k] for k in ('ok','warning','error','partial','missing','review','switch-data')) != starts:
        raise ValueError(f'{directory}: incomplete index')
    save(output / 'functions.tsv', index.getvalue().encode())
    if refs:
        save(output / 'references.json', (path / 'references.json').read_bytes())
        if 'objc' in item:
            save(output / 'objc.json', (path / 'objc-full.json').read_bytes())
    for filename in ('image.json', 'switches.json', 'inline-switch.json', 'evidence.json', 'flow.json'):
        if (path / filename).is_file():
            save(output / filename, (path / filename).read_bytes())
    for proof in (path / 'bounded-switch').glob('*.json'):
        data = proof.read_bytes()
        if json.loads(data)['sha256'] != item['sha256']:
            raise ValueError(f'{proof}: mismatched switch evidence')
        save(output / 'bounded-switch' / proof.name, data)
    return counts


def export_shaders(root, output):
    air = json.loads((root / 'air.json').read_bytes())
    native = json.loads((root / 'agx3.json').read_bytes())
    archives = json.loads((root / 'objects.json').read_bytes())
    table = io.StringIO()
    writer = csv.writer(table, delimiter='\t', lineterminator='\n')
    writer.writerow(('name', 'kind', 'file', 'subtype', 'entry_offset', 'library', 'source_offset'))
    seen = set()

    def publish(file, expected):
        if file in seen:
            return
        data = (root / file).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f'{file}: shader hash mismatch')
        save(output / file, data)
        seen.add(file)

    counts = Counter()
    for library, record in air['libraries'].items():
        if record['format'] == 'metadata':
            continue
        for entry in record['entries']:
            sha = entry['sha256']
            module = air['modules'][sha]
            file = f'air/{sha}.ll'
            publish(file, module['ir_sha256'])
            writer.writerow((entry['name'], 'AIR', file, '', '', library, hex(entry['offset'])))
            counts['air_references'] += 1
    for library, record in archives['libraries'].items():
        for obj in record['objects']:
            sub = obj['subtype']
            key = f'{obj["sha256"]}-{native["profiles"][sub]}'
            payload = native['payloads'][key]
            if (sub not in payload['subtypes'] or obj['name'] not in payload['names'] or
                    obj['size'] != payload['decoded_bytes'] or obj['symbols']['_agc.main'] not in payload['labels']):
                raise ValueError(f'{library}: incorrect mapping for {obj["name"]}')
            file = f'agx3/{key}.asm'
            publish(file, payload['asm_sha256'])
            writer.writerow((obj['name'], 'AGX3', file, sub, hex(obj['symbols']['_agc.main']), library, hex(obj['offset'])))
            counts['native_references'] += 1
    counts['modules'] = len(air['modules'])
    counts['streams'] = len(native['payloads'])
    if len(seen) != counts['modules'] + counts['streams']:
        raise ValueError('unreferenced shader modules or native streams')
    save(output / 'shaders.tsv', table.getvalue().encode())
    for filename in ('air.json', 'objects.json', 'agx3.json', 'agx3-listings-verified.json', 'agx3-verified.json'):
        save(output / filename, (root / filename).read_bytes())
    manifest(output / 'coverage.json', dict(counts=counts, source=str(root)))
    print(output, dict(counts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('index', type=Path, help='SQLite snapshot or directory containing air.json and agx3.json')
    parser.add_argument('--out', type=Path, default=PROJECT / 'build-metal/recovered')
    parser.add_argument('--cache', type=Path, help='Cross-check all dyld records with macho-inspect')
    parser.add_argument('--inspector', type=Path, default=PROJECT / 'build/macho-inspect')
    parser.add_argument('--image', default='.', help='Directory name regex')
    args = parser.parse_args()
    if args.index.is_dir():
        root = args.index.resolve()
        return export_shaders(root, args.out / root.parent.name / root.name)
    root = args.index.resolve().parent
    inventory = json.loads((root / 'inventory.json').read_bytes())
    if args.cache and not inventory['cache_uuid']:
        parser.error('--cache applies to dyld images only')
    output = args.out / root.name / args.index.stem
    images, total = {}, Counter()
    with closing(sqlite3.connect(args.index.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        for item in inventory['components']:
            directory = item['directory']
            if not re.search(args.image, directory):
                continue
            counts = export_image(db, root, output, item, inventory['cache_uuid'], args.inspector, args.cache)
            images[directory] = counts
            total.update(counts)
            print(directory, dict(counts), flush=True)
    if not images:
        parser.error('no matching images')
    if args.image == '.':
        manifest(output / 'coverage.json', dict(snapshot=args.index.name, counts=total, images=images,
                                                cache_uuid=inventory['cache_uuid'], cache_checked=bool(args.cache)))
    print(output, len(images), 'images', dict(total))


if __name__ == '__main__':
    main()
