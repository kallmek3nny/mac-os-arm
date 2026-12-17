"""Locate Metal-facing functions in shared-cache clients and recover their exact recorded ranges."""

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace
import uuid

from calls import NORETURN, Resolver, branch_target, stub_slot
from corpus import scan_shard
from extract import METAL, identifier
from messages import selector
from recover import decompile, identity, missing_intervals, restore_pending
from shaders import digest, manifest, save


SYMBOL = re.compile(r'Metal(?!lic|licity|lurg)|MTL(?:[A-Z0-9_]|$)|CAMetalLayer|metal_(?:context|device|buffer|texture|shader|pipeline|layer)|metallib')
METHOD = re.compile(r'^(?:new(?:CommandQueue|CommandBuffer|ComputePipeline|RenderPipeline|MeshRenderPipeline|'
                    r'BufferWith(?:Length|Bytes)|TextureWithDescriptor|TextureViewWith|LibraryWith(?:Source|Data|URL)|'
                    r'DefaultLibrary|AccelerationStructure|ArgumentEncoder|DepthStencilState|SamplerState)|'
                    r'(?:render|compute|blit|accelerationStructure|parallelRender)CommandEncoder|dispatchThread|'
                    r'draw(?:Indexed)?Primitives:|set(?:Compute|Render)PipelineState:|set(?:Vertex|Fragment)(?:Bytes|Buffer|Texture):|'
                    r'copyFrom(?:Texture|Buffer):|presentDrawable:|endEncoding$|commandBufferWithUnretainedReferences$)')
VERSION = 1


def external_target(cache, target):
    mapping = cache.mapping_for(target)
    if not mapping or target+16 > mapping.end:
        return target
    slot = stub_slot(target, cache.read(target, 16))
    if slot is None:
        return target
    mapping = cache.mapping_for(slot)
    if not mapping or slot+8 > mapping.end:
        return target
    return cache.decode_at(slot, int.from_bytes(cache.read(slot, 8), 'little')) or target


def branches(raw, base):
    import numpy as np
    words = np.frombuffer(raw, dtype='<u4')
    ix = np.flatnonzero((words & 0x7c000000) == 0x14000000)
    sites = base + ix * 4
    offsets = ((words[ix].astype(np.int64) & 0x3ffffff) ^ 0x2000000) - 0x2000000
    targets = sites + offsets*4
    external = (targets < base) | (targets >= base+len(raw))
    return sites[external].tolist(), targets[external].tolist()


def discover(resolver, image, metal, methods, resolved, output, cache_id):
    cache = resolver.cache
    section = image.section('__text')
    base, size = section.addr, section.size
    raw = image.read_vm(base, size)
    starts = image.function_starts()
    if (len(raw) != size or size % 4 or not starts or starts[0] != base or starts[-1] >= base+size or
            any(a >= b or (a | b) & 3 for a, b in zip(starts, starts[1:]))):
        raise ValueError(f'{image.path}: unexpected function boundaries')
    folder = output / (Path(image.path).name + '-' + image.uuid)
    header = dict(version=VERSION, cache_uuid=cache_id, uuid=image.uuid, path=image.path, text=hex(base),
                  text_bytes=size, sha256=digest(raw), starts=len(starts), directory=folder.name)
    if (folder/'selection.json').is_file():
        saved = json.loads((folder/'selection.json').read_bytes())
        if any(saved[k] != v for k, v in header.items()) or digest((folder/'text.bin').read_bytes()) != header['sha256']:
            raise ValueError(f'{folder}: changed selection inputs')
        return saved
    start_set = set(starts)
    names, reasons = defaultdict(list), defaultdict(list)
    for name, pc in image.symbols():
        if pc in start_set and name and name not in names[pc]:
            names[pc].append(name)
            if SYMBOL.search(name):
                reasons[pc].append(dict(kind='symbol', name=name))
    sites, targets = branches(raw, base)
    for target in set(targets):
        if target in resolved:
            continue
        resolved[target] = None
        entry = external_target(cache, target)
        if entry in metal:
            resolved[target] = dict(kind='Metal.framework', target=hex(entry), name=metal[entry])
        else:
            message = selector(cache, target)
            if message and message['selector'] in methods:
                resolved[target] = dict(kind='selector', name=message['selector'], string=message['string'])
    for pc, target in zip(sites, targets):
        hit = resolved[target]
        if hit:
            owner = starts[bisect_right(starts, pc)-1]
            reasons[owner].append(dict(site=hex(pc), branch_to=hex(target), **hit))
    stops = starts[1:] + [base+size]
    selected = []
    callees = set()
    words = memoryview(raw).cast('I')
    for ordinal, (a, z) in enumerate(zip(starts, stops)):
        if a not in reasons:
            continue
        aliases = names.get(a, [])
        selected.append(dict(ordinal=ordinal, start=hex(a), stop=hex(z), name=identifier(aliases[0] if aliases else '', a),
                             aliases=aliases, matches=reasons[a], code_sha256=digest(raw[a-base:z-base])))
        for pc in range(a, z, 4):
            w = words[(pc-base)//4]
            if w & 0x7c000000 == 0x14000000:
                callees.add(branch_target(pc, w))
    # Preserve symbols for calls outside the selected ordinal set. A zero
    # end address registers a callee without scheduling it for analysis.
    lines = [f'{base:x}\n']
    for record in selected:
        a = int(record['start'], 16)
        effect = '\tnoreturn' if NORETURN.intersection(record['aliases']) else ''
        lines.append(f"{a:x}\t{int(record['stop'],16):x}\t{record['name']}{effect}\n")
    for pc in sorted(callees - reasons.keys()):
        if base <= pc < base+size:
            if pc not in start_set:
                continue
            name = names[pc][0] if names.get(pc) else ''
        elif resolved.get(pc):
            hit = resolved[pc]
            name = ('objc_msgSend_' if hit['kind'] == 'selector' else '') + hit['name']
        else:
            record = resolver.resolve(pc)
            if not record:
                continue
            name = record['name']
        effect = '\tnoreturn' if name in NORETURN else ''
        lines.append(f'{pc:x}\t0\t{identifier(name, pc)}{effect}\n')
    table = ''.join(lines).encode()
    save(folder/'text.bin', raw)
    save(folder/'calls.tsv', table)
    result = dict(**header, table_sha256=digest(table), functions=selected)
    manifest(folder/'selection.json', result)
    return result


def scan(args):
    sys.path.insert(0, str(args.tools.resolve()))
    from dyldcache import CacheSet
    core, graphics = [json.loads((args.root.parent/group/'inventory.json').read_bytes())
                      for group in ('26A428-arm64e', '26A428-graphics')]
    known = {v['path'] for inv in (core, graphics) for v in inv['components']}
    image, = [v for v in core['components'] if v['path'] == METAL]
    meta = json.loads((args.root.parent/'26A428-arm64e'/image['directory']/'objc-full.json').read_bytes())
    methods = {m[0] for q in meta['protocols'] if q['name'].startswith('MTL')
               for k in ('required_instance', 'optional_instance') for m in q[k] if METHOD.search(m[0])}
    resolved, components, counts = {}, [], Counter()
    with closing(CacheSet(args.cache.parent, args.cache.name)) as cache:
        cache_id = str(uuid.UUID(bytes=cache.main.uuid))
        if not cache_id == core['cache_uuid'] == graphics['cache_uuid']:
            raise ValueError('unexpected client cache')
        cache_resolver = Resolver(cache)
        framework, = [i for i in cache.images() if i.path == METAL]
        text = framework.section('__text')
        if framework.uuid != image['uuid'] or digest(framework.read_vm(text.addr, text.size)) != image['sha256']:
            raise ValueError('Metal.framework identity mismatch')
        metal = {pc: f'sub_{pc:x}' for pc in framework.function_starts()}
        metal.update((pc, name) for name, pc in framework.symbols() if pc in metal and name)
        for im in cache.images():
            if im.path in known or (METAL not in im.dependencies and not im.path.endswith('/CoreGraphics')):
                continue
            sel = discover(cache_resolver, im, metal, methods, resolved, args.root, cache_id)
            records = sel['functions']
            components.append(dict(directory=sel['directory'], uuid=im.uuid, path=im.path, starts=sel['starts'],
                                   selected=len(records), selection_sha256=digest((args.root/sel['directory']/'selection.json').read_bytes())))
            counts.update(images=1, starts=sel['starts'], selected=len(records), text_bytes=sel['text_bytes'])
            for rec in records:
                counts.update({kind: 1 for kind in {x['kind'] for x in rec['matches']}})
            if len(components) % 32 == 0:
                print(len(components), 'images,', counts['selected'], 'matches', flush=True)
    manifest(args.root/'inventory.json', dict(version=VERSION, cache_uuid=cache_id, components=components,
             counts=counts, methods=sorted(methods), metal_uuid=image['uuid']))
    print('selection', dict(counts), flush=True)


def inputs(root, inv, component):
    path = root/component['directory']
    raw = (path/'selection.json').read_bytes()
    if digest(raw) != component['selection_sha256']:
        raise ValueError(f'{path}: changed selection')
    info = json.loads(raw)
    text = (path/'text.bin').read_bytes()
    base = int(info['text'], 16)
    if (info['uuid'] != component['uuid'] or info['cache_uuid'] != inv['cache_uuid'] or
            digest(text) != info['sha256'] or digest((path/'calls.tsv').read_bytes()) != info['table_sha256']):
        raise ValueError(f'{path}: changed inputs')
    rows = []
    for rec in info['functions']:
        a, z = int(rec['start'], 16), int(rec['stop'], 16)
        if (not base <= a < z <= base+len(text) or (a | z) & 3 or (rows and rows[-1][1] > a) or
                digest(text[a-base:z-base]) != rec['code_sha256']):
            raise ValueError(f'{path}: changed client range')
        for hit in rec['matches']:
            if hit['kind'] == 'symbol':
                continue
            pc = int(hit['site'], 16)
            word = int.from_bytes(text[pc-base:pc-base+4], 'little')
            if not a <= pc < z or pc & 3 or word & 0x7c000000 != 0x14000000 or branch_target(pc, word) != int(hit['branch_to'], 16):
                raise ValueError(f'{path}: changed branch at {pc:#x}')
        rows.append((a, z, rec['name'], '', json.dumps(rec['aliases'], ensure_ascii=False)))
    return path, info, rows


def recover(args):
    inv = json.loads((args.root/'inventory.json').read_bytes())
    sources = ['bounded', 'bounded-long', 'bounded-light']
    if args.source not in sources:
        raise ValueError('unrecognized analysis source')
    total = Counter()
    with ThreadPoolExecutor(args.jobs) as pool:
        for image in sorted(inv['components'], key=lambda it: (not it['directory'].startswith(('SkyLight-', 'CoreGraphics-', 'CoreDisplay-')), it['selected'])):
            if not image['selected'] or not re.search(args.image, image['directory']):
                continue
            path, info, rows = inputs(args.root, inv, image)
            key = identity(info, info)
            restore_pending(path/args.source, rows, key)
            opts = SimpleNamespace(**vars(args), checkpoint_key=key, prefix='calls', bounded=True,
                                   light=args.source=='bounded-light', text_base=int(info['text'],16))
            if opts.light:
                opts.words = memoryview((path/'text.bin').read_bytes()).cast('I')
            if args.source == 'bounded':
                intervals = list(missing_intervals(path, rows, [args.source], 64))
            else:
                done, gaps = set(), set()
                for source in sources:
                    for f in (path/source).glob('*.c'):
                        for a, state, *_ in scan_shard(f, rows):
                            (done if source == args.source or state in ('ok', 'warning') else gaps).add(a)
                pending = gaps-done
                intervals = [(n, n+1) for n, row in enumerate(rows) if row[0] in pending]
            work = [(path, rows, i, j) for i, j in intervals]
            for _ in pool.map(lambda job: decompile(opts, job), work):
                pass
            total.update(images=bool(work), attempted=sum(j-i for i, j in intervals))
            if work and total['images'] % 32 == 0:
                print(args.source, dict(total), flush=True)
    print(args.source, dict(total))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--cache', type=Path)
    parser.add_argument('--tools', type=Path)
    parser.add_argument('--scan', action='store_true')
    parser.add_argument('--source', choices=['bounded', 'bounded-long', 'bounded-light'])
    parser.add_argument('--engine', type=Path, default=Path('build-metal/metal-light.exe'))
    parser.add_argument('--languages', type=Path, default=Path('build-metal/languages-signed'))
    parser.add_argument('--jobs', type=int, default=3)
    parser.add_argument('--memory-mb', type=int, default=950)
    parser.add_argument('--timeout', type=int, default=90)
    parser.add_argument('--image', default='.')
    args = parser.parse_args()
    if args.scan:
        if not args.tools or not args.cache:
            parser.error('provide --tools and --cache for discovery')
        scan(args)
    if args.source:
        recover(args)


if __name__ == '__main__':
    main()
