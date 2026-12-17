"""Recover selected starts from a corpus snapshot in a disposable IDA database."""

import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import tempfile

from calls import branch_target
from corpus import STATES, display_row, indexed_metadata, scan_shard, verify_inputs
from recover import checked_table
from retry import call_prefix


PROTOTYPES = {
    '_fprintf': 'int fprintf(void *stream, const char *format, ...);',
    '_snprintf': 'int snprintf(char *buf, unsigned long long size, const char *format, ...);',
    '__os_signpost_emit_with_name_impl': (
        'void os_signpost_emit_with_name_impl(void *dso, void *log, unsigned char type, '
        'unsigned long long ident, const char *name, const char *format, void *buf, unsigned int size);'),
    '__ZL17MPSKernel_LogInfoP9MPSKernelmPKcz': (
        'void MPSKernel_LogInfo(void *kernel, unsigned long long level, const char *format, ...);'),
}


def call_types(path, calls):
    import ida_typeinf as ti

    types = {}
    for name, decl in PROTOTYPES.items():
        tif = ti.tinfo_t()
        if ti.parse_decl(tif, None, decl, ti.PT_SIL) is None or not tif.is_func():
            raise ValueError(f'cannot parse {decl}')
        types[name] = tif
    names = {int(x, 16): entry['name'] for x, entry in calls['imports'].items()}
    with (path / 'functions.tsv').open(encoding='utf-8') as f:
        next(f)
        for line in f:
            addr, _, _, _, aliases = line.split('\t', 4)
            for name in json.loads(aliases):
                if name in types:
                    names[int(addr, 16)] = name
    return {addr: (name, types[name]) for addr, name in names.items() if name in types}


def recover_one(row, noreturn, prototypes, analyze=False):
    import ida_funcs
    import ida_hexrays as hx
    import ida_ua
    import idautils

    start, end = row[:2]
    for pc in range(start, end, 4):
        ida_ua.create_insn(pc)
        if pc in noreturn:
            ida_funcs.set_noret_insn(pc, True)
    if ida_funcs.get_func(start) is None:
        ida_funcs.add_func(start, end)
    func = ida_funcs.get_func(start)
    if func is None or func.start_ea != start:
        return 'error', '// No function at the requested start'
    chunks = list(idautils.Chunks(start))
    if chunks != [(start, end)]:
        return 'error', f'// Unexpected IDA ranges {chunks}'
    if analyze:
        import ida_auto
        if not ida_auto.plan_and_wait(start, end) or list(idautils.Chunks(start)) != chunks:
            return 'error', '// Changed IDA ranges during local analysis'
    applied = Counter()
    if prototypes:
        import ida_nalt
        import ida_typeinf as ti
        for pc, (name, tif) in prototypes.items():
            if start <= pc < end:
                if not ida_nalt.set_op_tinfo(pc, 0, tif):
                    return 'error', f'// Cannot set {name} type at {pc:x}'
                ti.apply_callee_tinfo(pc, tif)
                applied[name] += 1
    flags = hx.DECOMP_NO_CACHE | hx.DECOMP_NO_WAIT | hx.DECOMP_GXREFS_NOUPD
    failure = hx.hexrays_failure_t()
    try:
        code = hx.decompile(start, failure, flags)
    except hx.DecompilationFailure as exc:
        return 'error', '// ' + ' '.join(str(exc).splitlines())
    if not code:
        return 'error', '// ' + ' '.join(repr(failure).splitlines())
    body = str(code).strip()
    if code.entry_ea != start or list(idautils.Chunks(start)) != chunks:
        return 'error', '// Function range changed during decompilation'
    if '{' not in body or not body.endswith('}'):
        return 'error', '// Incomplete Hex-Rays output'
    warnings = [f'// WARNING {w.ea:x} {w.id} ' + ' '.join(w.text.splitlines()) for w in code.get_warnings()]
    if applied:
        warnings.insert(0, '// WARNING: Applied call prototypes ' + json.dumps(applied, sort_keys=True))
    status = 'warning' if warnings or 'WARNING' in body else 'ok'
    if 'JUMPOUT(' in body or '__asm {' in body or 'positive sp value' in body:
        status = 'partial'
    return status, '\n'.join([*warnings, body])


def selected(args, item, cache_uuid, rows):
    uri = args.index.resolve().as_uri() + '?mode=ro'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        result = db.execute('SELECT id,sha256,starts FROM images WHERE uuid=? AND cache_uuid=?',
                            (item['uuid'], cache_uuid)).fetchone()
        if not result or result[1:] != (item['sha256'], len(rows)):
            raise ValueError('Image does not match index')
        refs = indexed_metadata(db, result[0], args.root / item['directory'], item, cache_uuid, rows)
        switches = path.read_bytes() if (path := args.root / item['directory'] / 'switches.json').exists() else None
        excluded = set()
        if switches:
            report = json.loads(switches)
            if (report['uuid'], report['sha256']) != (item['uuid'], item['sha256']):
                raise ValueError('stale switch inventory')
            excluded = {int(a, 16) for a in (*report['tables'], *report['review'])}
        for n, address, end, name, encoding, labels, status in db.execute(
                'SELECT ordinal,address,stop,name,encoding,labels,status FROM functions WHERE image=? ORDER BY ordinal',
                (result[0],)):
            if display_row(rows[n], refs) != (address, end, name, encoding, labels):
                raise ValueError(f'Stale index at {address:x}')
            if address not in excluded and status in args.status and (not args.find or re.search(args.find, name)):
                yield rows[n]


def run(args, item, targets, output):
    sys.path[:0] = [str(args.ida), str(args.ida / 'idalib' / 'python')]
    import idapro
    import ida_bytes
    import ida_hexrays as hx

    counts = Counter()
    with tempfile.TemporaryDirectory(prefix='metal-ida-') as work:
        macho = Path(work) / args.macho.name
        shutil.copyfile(args.macho, macho)
        idapro.open_database(str(macho), False)
        try:
            data = ida_bytes.get_bytes(int(item['text'], 16), item['text_bytes'])
            if not data or hashlib.sha256(data).hexdigest() != item['sha256']:
                raise ValueError('Loaded __text differs from extracted image')
            if not hx.init_hexrays_plugin():
                raise RuntimeError('Could not initialize Hex-Rays')
            if args.max_kib and not hx.change_hexrays_config(f'MAX_FUNCSIZE = {args.max_kib}'):
                raise RuntimeError('Hex-Rays rejected the session function size limit')
            noreturn = set()
            prototypes = {}
            if args.typed:
                import ida_nalt
                path = args.root / item['directory']
                calls = checked_table(path, item, call_prefix(path))
                types = call_types(path, calls) if args.prototypes else {}
                base = int(item['text'], 16)
                words = memoryview(data).cast('I')
                for start, stop, *_ in targets:
                    for pc in range(start, stop, 4):
                        word = words[(pc - base) // 4]
                        if word >> 26 != 37:
                            continue
                        dest = branch_target(pc, word)
                        if dest in types:
                            prototypes[pc] = types[dest]
                        if hex(dest) in calls['noreturn']:
                            ida_nalt.set_noret(dest)
                            noreturn.add(pc)
                print('Verified noreturn call sites', len(noreturn), flush=True)
            print('Verified __text', item['uuid'], len(data), 'bytes,', len(targets), 'targets', flush=True)
            for i in range(0, len(targets), args.batch):
                batch = targets[i:i+args.batch]
                file = output / f'{batch[0][0]:x}-{batch[-1][0]:x}.c'
                with tempfile.NamedTemporaryFile(mode='w', dir=output, delete=False,
                                                 encoding='utf-8', newline='\n') as tmp:
                    for row in batch:
                        state, body = recover_one(row, noreturn, prototypes, args.analyze)
                        counts[state] += 1
                        print(f'// @function {row[0]:x} {row[1]:x} {state}', *row[2:], file=tmp)
                        print(body, file=tmp, end='\n\n')
                path = Path(tmp.name)
                check = {r[0]: r for r in batch}
                if [r[0] for r in scan_shard(path, check, True)] != list(check):
                    raise ValueError('Retry shard has inconsistent addresses')
                if file.exists():
                    raise FileExistsError(file)
                path.rename(file)
                print(file.name, dict(counts), flush=True)
        finally:
            idapro.close_database(False)


def retry(args, item, cache_uuid, image=None):
    path = args.root / item['directory']
    rows = verify_inputs(path, item)
    source = 'hexrays-typed' if args.typed else 'hexrays'
    if args.prototypes:
        source = 'hexrays-analyzed' if args.analyze else 'hexrays-abi'
    output = path / source
    lookup = {row[0]: row for row in rows}
    done = set()
    for file in output.glob('*.c'):
        for record in scan_shard(file, lookup, True):
            if record[0] in done:
                raise ValueError(f'Duplicate Hex-Rays record in {file}')
            done.add(record[0])
    # Recovery workers may have filled gaps after this snapshot was made.
    from corpus import SOURCES
    for name in SOURCES:
        if name == output.name:
            continue
        sparse = name.startswith('hexrays') or name == 'bounded-flow'
        for file in (path / name).glob('*.c'):
            for addr, state, *_ in scan_shard(file, lookup if sparse else rows, sparse):
                if state in ('ok', 'warning') and state not in args.status:
                    done.add(addr)
    targets = [row for row in selected(args, item, cache_uuid, rows) if row[0] not in done]
    if not targets:
        return
    if image:
        import macho_splice
        if image.path != item['path'] or image.uuid != item['uuid']:
            raise ValueError('cache image does not match inventory')
        args.macho = path / 'analysis.macho'
        if not args.macho.exists():
            with tempfile.TemporaryDirectory(dir=path) as tmp:
                file = Path(tmp) / args.macho.name
                macho_splice.splice(image, image.base, file, image.path, image.symbols(), compact_linkedit=True)
                file.rename(args.macho)
    output.mkdir(exist_ok=True)
    run(args, item, targets, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('index', type=Path)
    parser.add_argument('macho', type=Path, nargs='?')
    parser.add_argument('--image', help='Image UUID or unique basename')
    parser.add_argument('--cache', type=Path, help='Create missing analysis images directly from this cache')
    parser.add_argument('--tools', type=Path, help='metal-re/tools directory')
    parser.add_argument('--find', help='Regex on function identifier')
    parser.add_argument('--ida', type=Path, required=True)
    parser.add_argument('--status', nargs='+', choices=STATES, default=['error', 'partial'])
    parser.add_argument('--batch', type=int, default=32)
    parser.add_argument('--max-kib', type=int, help='Hex-Rays function size limit for this process only, in KiB')
    parser.add_argument('--typed', action='store_true', help='Apply verified non-returning call sites in IDA')
    parser.add_argument('--prototypes', action='store_true', help='Also apply known logging and format call types')
    parser.add_argument('--analyze', action='store_true', help='Analyze each exact target range before applying call types')
    args = parser.parse_args()
    args.prototypes |= args.analyze
    args.typed |= args.prototypes
    inv = json.loads((args.root / 'inventory.json').read_bytes())
    matches = [x for x in inv['components'] if not args.image or args.image in (x['uuid'], Path(x['path']).name)]
    if args.max_kib is not None and args.max_kib < 1:
        parser.error('provide a positive function size limit')
    if args.batch < 1 or not matches or bool(args.macho) == bool(args.cache):
        parser.error('supply an existing Mach-O or --cache, a valid image, and a positive batch size')
    if args.macho:
        if len(matches) != 1:
            parser.error('select one image for a standalone Mach-O')
        return retry(args, matches[0], inv['cache_uuid'])
    if not args.tools:
        parser.error('--cache requires --tools')
    import uuid
    sys.path.insert(0, str(args.tools.resolve()))
    from dyldcache import CacheSet
    with closing(CacheSet(args.cache.parent, args.cache.name)) as cache:
        if str(uuid.UUID(bytes=cache.main.uuid)) != inv['cache_uuid']:
            raise ValueError('wrong cache UUID')
        images = {img.path: img for img in cache.images()}
        with closing(sqlite3.connect(args.index.resolve().as_uri() + '?mode=ro', uri=True)) as db:
            pending = {row[0] for row in db.execute(
                'SELECT DISTINCT uuid FROM images JOIN functions ON id=image WHERE status IN (' +
                ','.join('?' for _ in args.status) + ')', args.status)}
        for item in matches:
            if item['uuid'] in pending:
                retry(args, item, inv['cache_uuid'], images[item['path']])


if __name__ == '__main__':
    main()
