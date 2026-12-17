"""Name the AGX3 decoder's numeric IDs from the matching cache's encoder dispatch tables."""

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import csv
import io
import json
from pathlib import Path
import re
import struct
import sys
import uuid

from agx3 import LLVM_UUID
from calls import branch_target
from corpus import verify_inputs
from shaders import digest, manifest, save


def address(pc, hi, lo, reg):
    if (hi & 0x9f00001f, lo & 0xffc003ff) != (0x90000000 | reg, 0x91000000 | reg << 5 | reg):
        raise ValueError(f'expected ADRP and ADD at {pc:#x}')
    pages = (hi >> 29 & 3) | (hi >> 5 & 0x7ffff) << 2
    return (pc & ~4095) + (((pages ^ 0x100000) - 0x100000) << 12) + (lo >> 10 & 4095)


def handlers(cache, table, count, starts):
    result = []
    for i, (raw,) in enumerate(struct.iter_unpack('<Q', cache.read(table, 8 * count))):
        dest = cache.decode_at(table + 8*i, raw)
        if dest not in starts:
            raise ValueError(f'invalid handler {i} in table {table:#x}')
        result.append(dest)
    return result


def driver_map(cache, image, rows):
    symbols = image.symbols()
    encode, = [pc for name, pc in symbols if name.startswith('__ZN4llvm4AGX36encodeENS')]
    routines = {}
    for name, pc in symbols:
        match = re.fullmatch(r'__ZN4llvm4AGX3L(\d+)mapInstrSpecFields_(\w+)ERKNS0_10USCInstr_uERNS0_21USCInstrFieldValueMapE', name)
        if match and len('mapInstrSpecFields_' + match[2]) == int(match[1]):
            routines[pc] = match[2]
    starts = {a: z for a, z, *_ in rows}
    # CMP W2,#bound, B.HS, ADRP/ADD X9, LDR X9,[X9,W2,UXTW #3], BLRAAZ X9.
    words = struct.unpack('<12I', cache.read(encode+0x38, 48))
    if (encode not in starts or encode + 0x68 > starts[encode] or words[0] & 0xffc003ff != 0x7100005f or
            words[1] & 0xff00001f != 0x54000002 or (words[8], words[11]) != (0xf8625929, 0xd63f093f)):
        raise ValueError(f'{image.path}: unexpected AGX3 dispatch')
    count = words[0] >> 10 & 4095
    table = address(encode+0x50, words[6], words[7], 9)
    if not any(s.segname == '__AUTH_CONST' and s.addr <= table and table+8*count <= s.addr+s.size
               for s in image.sections):
        raise ValueError(f'{image.path}: encoder table outside authenticated constants')
    targets = handlers(cache, table, count, starts)
    names = [routines[t] for t in targets]
    if not names or len(set(names)) != count:
        raise ValueError('ambiguous encoder names')
    checks = {}
    for pc, end, name, *_ in rows:
        if 'DebuggerSupport6Encode' not in name:
            continue
        routine = memoryview(cache.read(pc, end-pc)).cast('I')
        for i, word in enumerate(routine):
            if not i or word >> 26 != 37 or branch_target(pc + i*4, word) != encode:
                continue
            mov = routine[i-1]
            if mov & 0xffe0001f == 0x52800002:
                op = mov >> 5 & 65535
                if not re.search(r'Encode\d+' + re.escape(names[op]) + r'(?:_|EN)', name):
                    raise ValueError(f'{image.path}: wrapper mismatch at {pc:#x}')
                checks[hex(pc + i*4)] = op
    return names, dict(uuid=image.uuid, encode=hex(encode), table=hex(table),
                       handlers=list(map(hex, targets)), wrapper_calls=checks)


def collect(cache, root):
    inventory = json.loads((root/'inventory.json').read_bytes())
    if str(uuid.UUID(bytes=cache.main.uuid)) != inventory['cache_uuid']:
        raise ValueError('wrong shared cache')
    images = {im.path: im for im in cache.images()}
    drivers = {}
    names = None
    for item in inventory['components']:
        if not Path(item['path']).name.startswith('AGXMetalG'):
            continue
        im = images[item['path']]
        if not any(n.startswith('__ZN4llvm4AGX36encodeENS') for n, _ in im.symbols()):
            continue
        rows = verify_inputs(root / item['directory'], item)
        if im.uuid != item['uuid'] or digest(cache.read(rows[0][0], item['text_bytes'])) != item['sha256']:
            raise ValueError('driver bytes differ from inventory')
        current, evidence = driver_map(cache, im, rows)
        if names and names != current:
            raise ValueError(f'{im.path}: conflicting opcode table')
        names = current
        drivers[item['directory']] = evidence
    if len(drivers) < 2:
        raise ValueError('insufficient independent encoder tables')
    llvm, = [it for it in inventory['components'] if it['uuid'] == LLVM_UUID]
    rows = verify_inputs(root / llvm['directory'], llvm)
    bounds = {a: z for a, z, *_ in rows}
    if images[llvm['path']].uuid != LLVM_UUID or digest(cache.read(rows[0][0], llvm['text_bytes'])) != llvm['sha256']:
        raise ValueError('LLVM bytes differ from inventory')
    # The LLVM decoder returns an opcode through X21 and uses it to select
    # the field conversion function in the table adjacent to the encoders.
    call = 0x2509287f4
    words = struct.unpack('<10I', cache.read(call, 40))
    if words[0] >> 26 != 37 or branch_target(call, words[0]) != 0x250928054 or words[3] != 0xb94002a0 or \
            words[4] >> 26 != 37 or words[9] != 0xd63f091f:
        raise ValueError('unexpected LLVM decoder call sequence')
    decoder = branch_target(call+16, words[4])
    tables = {}
    for label, pc in [('encode', 0x25093033c), ('decode', decoder)]:
        hi, lo, load, ret = struct.unpack('<4I', cache.read(pc, 16))
        if (load, ret) != (0xf8605900, 0xd65f03c0):
            raise ValueError(f'unrecognized LLVM {label} lookup')
        table = address(pc, hi, lo, 8)
        targets = handlers(cache, table, len(names), bounds)
        tables[label] = dict(lookup=hex(pc), table=hex(table), handlers=list(map(hex, targets)))
    if int(tables['decode']['table'], 16) - int(tables['encode']['table'], 16) != 8*len(names):
        raise ValueError('unexpected LLVM table dimensions')
    matches = set()
    for evidence in drivers.values():
        for op, (driver, enc) in enumerate(zip(evidence['handlers'], tables['encode']['handlers'])):
            start = int(enc, 16)
            target = int(driver, 16)
            size = bounds[start] - start
            if cache.read(start, size) == cache.read(target, size):
                matches.add(op)
    if not matches or not any(e['wrapper_calls'] for e in drivers.values()):
        raise ValueError('no independent opcode cross-checks')
    return dict(cache_uuid=inventory['cache_uuid'], llvm=LLVM_UUID, names=names, drivers=drivers,
                llvm_tables=tables, matching_encoder_bytes=sorted(matches))


def publish(root, mapping):
    index = json.loads((root/'agx3.json').read_bytes())
    if index['llvm'] != mapping['llvm']:
        raise ValueError('listing and opcode tables have different LLVM identities')
    out = root / 'named'
    names = mapping['names']
    manifest(out / 'opcodes.json', mapping)
    counts = Counter()
    aliases = defaultdict(lambda: defaultdict(set))
    for lib in json.loads((root/'objects.json').read_bytes())['libraries'].values():
        for obj in lib['objects']:
            key = f'{obj["sha256"]}-{index["profiles"][obj["subtype"]]}'
            for name, offset in obj['symbols'].items():
                aliases[key][offset].add(name)
    results = {}
    for key, info in index['payloads'].items():
        src = (root / 'agx3' / (key+'.asm')).read_bytes()
        if digest(src) != info['asm_sha256'] or sorted(aliases[key]) != info['labels']:
            raise ValueError(f'{key}: listing or symbols changed')
        buf = io.BytesIO()
        buf.write(('// ' + ', '.join(info['names']) + '  profile ' + str(info['profile']) + '\n').encode())
        pc = 0
        code = bytearray()
        for line in src.splitlines():
            addr, raw, op, rest = line.split(maxsplit=3)
            if int(addr, 16) != pc or not op.startswith(b'op'):
                raise ValueError(f'{key}: unexpected instruction at {pc:#x}')
            for name in sorted(aliases[key].get(pc, ())):
                buf.write((name + ':\n').encode())
            k = int(op[2:])
            counts[k] += 1
            buf.write(b' '.join((addr, raw, names[k].encode('ascii'), op, rest)) + b'\n')
            code.extend(bytes.fromhex(raw.decode('ascii')))
            pc = len(code)
        if digest(code) != info['sha256'] or pc != info['decoded_bytes']:
            raise ValueError(f'{key}: incorrect bytes')
        listing = buf.getvalue()
        save(out / 'agx3' / (key+'.asm'), listing)
        results[key] = digest(listing)
    if {str(k): v for k, v in counts.items()} != index['opcodes']:
        raise ValueError('named opcode counts differ from input')
    table = io.StringIO()
    writer = csv.writer(table, delimiter='\t', lineterminator='\n')
    writer.writerow(('opcode', 'name', 'instructions', 'llvm_encode', 'llvm_decode'))
    for k, name in enumerate(names):
        writer.writerow((k, name, counts[k], *(mapping['llvm_tables'][s]['handlers'][k] for s in ('encode','decode'))))
    save(out / 'opcodes.tsv', table.getvalue().encode())
    with (root/'shaders.tsv').open(encoding='utf-8', newline='') as source:
        rows = csv.reader(source, delimiter='\t')
        table = io.StringIO()
        writer = csv.writer(table, delimiter='\t', lineterminator='\n')
        writer.writerow(next(rows))
        writer.writerows(row for row in rows if row[1] == 'AGX3')
    save(out / 'shaders.tsv', table.getvalue().encode())
    totals = dict(streams=len(results), instructions=sum(counts.values()), opcodes=len(counts),
                  names=len(names), drivers=len(mapping['drivers']),
                  wrapper_calls=sum(len(x['wrapper_calls']) for x in mapping['drivers'].values()),
                  matching_encoder_bytes=len(mapping['matching_encoder_bytes']))
    manifest(out / 'coverage.json', dict(counts=totals, listings=results, llvm=LLVM_UUID))
    print(out, totals)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path, help='Cache extraction containing the driver and LLVM images')
    parser.add_argument('shaders', type=Path, help='Exported directory containing shaders.tsv')
    parser.add_argument('--cache', required=True, type=Path)
    parser.add_argument('--tools', required=True, type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.tools.resolve()))
    from dyldcache import CacheSet
    with closing(CacheSet(args.cache.parent, args.cache.name)) as cache:
        mapping = collect(cache, args.root)
    publish(args.shaders, mapping)


if __name__ == '__main__':
    main()
