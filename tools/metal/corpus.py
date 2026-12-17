"""Verify decompiler shards and build a searchable snapshot of the extracted cache."""

import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from recover import read_table


STATES = ('missing', 'error', 'partial', 'warning', 'ok')
SOURCES = ('bounded', 'bounded-v4', 'bounded-agx', 'bounded-llvm', 'bounded-long', 'bounded-switch',
           'bounded-local', 'bounded-tail', 'bounded-arm64', 'bounded-inline', 'bounded-retry',
           'bounded-flow', 'hexrays', 'hexrays-typed', 'hexrays-abi', 'hexrays-analyzed', 'reconstructed',
           'bounded-light', 'bounded-light-signed', 'bounded-signed', 'bounded-cleanup', 'bounded-registers',
           'bounded-typesize', 'bounded-loads', 'bounded-cursor', 'bounded-quartz')
HEADER = re.compile(rb'^// @function ([0-9a-f]+) ([0-9a-f]+) (ok|warning|partial|error) (.*)$', re.M)
SCHEMA = '''
CREATE TABLE images(id INTEGER PRIMARY KEY, uuid TEXT, path TEXT, directory TEXT UNIQUE,
                    cache_uuid TEXT, sha256 TEXT, starts INTEGER);
CREATE TABLE functions(image INTEGER, ordinal INTEGER, address INTEGER, stop INTEGER,
                       name TEXT, encoding TEXT, labels TEXT, status TEXT, source TEXT,
                       PRIMARY KEY(image, address)) WITHOUT ROWID;
CREATE TABLE attempts(image INTEGER, address INTEGER, source TEXT, status TEXT,
                      file TEXT, offset INTEGER, length INTEGER, digest BLOB, diagnostic TEXT,
                       PRIMARY KEY(image, address, source)) WITHOUT ROWID;
CREATE TABLE switches(image INTEGER, address INTEGER, owner INTEGER, branch INTEGER, targets TEXT,
                      PRIMARY KEY(image, address, branch)) WITHOUT ROWID;
CREATE TABLE review(image INTEGER, address INTEGER, reason TEXT, PRIMARY KEY(image, address)) WITHOUT ROWID;
CREATE TABLE metadata(image INTEGER PRIMARY KEY, refs_digest BLOB, objc_digest BLOB, corrected INTEGER);
CREATE VIEW code AS SELECT * FROM functions f WHERE NOT EXISTS
    (SELECT 1 FROM switches s WHERE f.image=s.image AND f.address=s.address) AND NOT EXISTS
    (SELECT 1 FROM review r WHERE f.image=r.image AND f.address=r.address);
CREATE VIEW code_coverage AS SELECT uuid, path, count(address) AS candidates,
    count(address) FILTER(WHERE status='ok') AS ok,
    count(address) FILTER(WHERE status='warning') AS warning,
    count(address) FILTER(WHERE status='partial') AS partial,
    count(address) FILTER(WHERE status='error') AS error,
    count(address) FILTER(WHERE status='missing') AS missing
    FROM images LEFT JOIN code ON images.id=code.image GROUP BY images.id;
CREATE VIEW coverage AS SELECT uuid, path, starts,
    count(address) FILTER(WHERE status='ok') AS ok,
    count(address) FILTER(WHERE status='warning') AS warning,
    count(address) FILTER(WHERE status='partial') AS partial,
    count(address) FILTER(WHERE status='error') AS error,
    count(address) FILTER(WHERE status='missing') AS missing
    FROM images LEFT JOIN functions ON images.id=functions.image GROUP BY images.id;
'''


def sql_address(addr):
    # SQLite integers are signed. Kernel and firmware PCs use the high half.
    return addr - (1 << 64) if addr >= (1 << 63) else addr


def verify_inputs(path, item):
    base, rows = read_table(path)
    if len(rows) != item['functions'] or base != int(item['text'], 16):
        raise ValueError(f'{path}: table disagrees with inventory')
    if rows:
        with (path / 'text.bin').open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != item['sha256']:
                raise ValueError(f'{path}: text hash mismatch')
    cursor = base
    named = typed = 0
    for addr, stop, name, encoding, labels in rows:
        if addr != cursor or addr >= stop or (addr | stop) & 3 or not name:
            raise ValueError(f'{path}: invalid range at {addr:x}')
        cursor = stop
        named += bool(json.loads(labels))
        typed += bool(encoding)
    if (cursor - base, named, typed) != (item['text_bytes'], item['named'], item['typed']):
        raise ValueError(f'{path}: text length or metadata counts disagree')
    return rows


def scan_shard(file, rows, sparse=False):
    yield from scan_records(file, file.read_bytes(), rows, sparse)


def metadata(path, item, cache_uuid, rows):
    """Derive presentation metadata separately from the raw shard headers."""
    file = path / 'references.json'
    if not file.exists():
        return None, None, None
    raw = file.read_bytes()
    refs = json.loads(raw)
    if (refs['uuid'], refs['sha256'], refs['cache_uuid']) != (item['uuid'], item['sha256'], cache_uuid):
        raise ValueError(f'{file}: metadata identity mismatch')
    objc_digest = None
    if 'objc' in item:
        with (path / 'objc-full.json').open('rb') as objc:
            objc_digest = hashlib.file_digest(objc, 'sha256').digest()
    if refs['fixed']:
        starts = {hex(row[0]) for row in rows}
        if not starts.issuperset(refs['fixed']):
            raise ValueError(f'{file}: unknown method implementation')
    return refs, hashlib.sha256(raw).digest(), objc_digest


def indexed_metadata(db, image, path, item, cache_uuid, rows):
    # Earlier snapshots retain their original aliases, including when a
    # corrected dump has since been generated in the same directory.
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='metadata'").fetchone():
        return None
    expected = db.execute('SELECT refs_digest,objc_digest FROM metadata WHERE image=?', (image,)).fetchone()
    if expected is None:
        return None
    refs, refs_sha, objc_sha = metadata(path, item, cache_uuid, rows)
    if (refs_sha, objc_sha) != expected:
        raise ValueError(f'{path}: metadata changed since snapshot')
    return refs


def display_row(row, refs):
    if refs and (fix := refs['fixed'].get(hex(row[0]))):
        return (*row[:3], fix['encoding'], json.dumps(fix['labels'], ensure_ascii=False))
    return row


def scan_records(file, blob, rows, sparse=False):
    """Use identical range and payload validation for saved and interrupted shards."""
    headers = list(HEADER.finditer(blob))
    if not headers or headers[0].start() or blob.count(b'// @function ') != len(headers):
        raise ValueError(f'{file}: malformed record headers')
    if not sparse:
        first, stop = map(int, file.stem.split('-'))
        if not 0 <= first < stop <= len(rows) or len(headers) != stop - first:
            raise ValueError(f'{file}: incomplete or invalid shard')
    for i, header in enumerate(headers):
        addr, end, status, metadata = header.groups()
        addr = int(addr, 16)
        row = rows[addr] if sparse else rows[first + i]
        if (addr, int(end, 16)) != row[:2] or metadata.decode() != ' '.join(row[2:]):
            raise ValueError(f'{file}: mismatched function at {addr:x}')
        start = header.end() + 1
        limit = headers[i+1].start() if i+1 < len(headers) else len(blob)
        body = blob[start:limit].rstrip()
        status = status.decode()
        if not body or (status == 'error' and not body.startswith(b'// ')):
            raise ValueError(f'{file}: invalid payload at {addr:x}')
        if status in ('ok', 'warning'):
            if file.parent.name.startswith('bounded-light'):
                audits = re.findall(rb'^// ARM64 call audit: \d+ direct, \d+ indirect, (\d+) missing$', body, re.M)
                if len(audits) != 1:
                    raise ValueError(f'{file}: missing or duplicate call audit at {addr:x}')
                status = 'partial' if int(audits[0]) else 'warning'
            if b'{' not in body or not body.endswith(b'}'):
                raise ValueError(f'{file}: truncated body at {addr:x}')
            if any(x in body for x in (b'halt_unimplemented', b'halt_bad', b'halt_missing',
                                       b'incomplete instruction flow', b'Function flows out of bounds',
                                       b'BADSPACEBASE', b'JUMPOUT(', b'control flows out of bounds')):
                status = 'partial'
            elif status != 'partial' and b'WARNING' in body:
                status = 'warning'
        diagnostic = body[3:].decode() if status == 'error' else None
        yield addr, status, start, len(body), hashlib.sha256(body).digest(), diagnostic


def index_image(db, root, item, image, sources):
    path = root / item['directory']
    rows = verify_inputs(path, item)
    lookup = {r[0]: r for r in rows}
    if (path/'references.json').exists():
        cache_uuid, = db.execute('SELECT cache_uuid FROM images WHERE id=?', (image,)).fetchone()
        refs, refs_sha, objc_sha = metadata(path, item, cache_uuid, rows)
        db.execute('INSERT INTO metadata VALUES(?,?,?,?)', (image, refs_sha, objc_sha, len(refs['fixed'])))
        refs = {'fixed': refs['fixed']}
    else:
        refs = None
    if (path / 'switches.json').exists():
        from switches import switches
        report = json.loads((path / 'switches.json').read_bytes())
        if report != switches(path, item):
            raise ValueError(f'{path}: stale switch data')
        for address, table in report['tables'].items():
            for use in table['uses']:
                db.execute('INSERT INTO switches VALUES(?,?,?,?,?)',
                           (image, sql_address(int(address, 16)), sql_address(int(use['owner'], 16)),
                            sql_address(int(use['branch'], 16)), json.dumps(use['targets'])))
        db.executemany('INSERT INTO review VALUES(?,?,?)',
                       ((image, sql_address(int(a, 16)), 'possible offset array') for a in report['review']))
    best = {}
    bounded = set()
    for source in sources:
        sparse = source.startswith('hexrays') or source == 'bounded-flow'
        for file in sorted((path / source).glob('*.c')):
            relative = file.relative_to(root).as_posix()
            pending = []
            for addr, state, start, size, digest, diagnostic in scan_shard(file, lookup if sparse else rows, sparse):
                pending.append((image, sql_address(addr), source, state, relative, start, size, digest, diagnostic))
                # The original unbounded run can include neighboring code. Keep it
                # for comparison but never let it hide a bounded failure.
                if source == 'ghidra' and addr in bounded:
                    continue
                if source.startswith('bounded'):
                    bounded.add(addr)
                    if best.get(addr, (None, None))[1] == 'ghidra':
                        del best[addr]
                if source == 'bounded-v4' and best.get(addr, (None, None))[1] == 'bounded':
                    del best[addr]
                if source == 'bounded' and best.get(addr, (None, None))[1] == 'bounded-v4':
                    continue
                # On a tie, prefer the version with a verified switch dispatch.
                if (addr not in best or STATES.index(state) > STATES.index(best[addr][0]) or
                        (source in ('bounded-signed', 'bounded-loads') and state in ('ok', 'warning') and
                         best[addr][1] not in ('bounded-switch', 'reconstructed', 'bounded-cleanup',
                                              'bounded-registers', 'bounded-typesize')) or
                        (source == 'bounded-switch' and state == best[addr][0] and state in ('ok', 'warning'))):
                    best[addr] = state, source
            db.executemany('INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?,?)', pending)
    counts = Counter()

    def functions():
        for n, row in enumerate(rows):
            state, source = best.get(row[0], ('missing', None))
            counts[state] += 1
            yield image, n, sql_address(row[0]), sql_address(row[1]), *display_row(row, refs)[2:], state, source

    db.executemany('INSERT INTO functions VALUES(?,?,?,?,?,?,?,?,?)', functions())
    return counts


def build(root, output, sources):
    inventory = json.loads((root / 'inventory.json').read_bytes())
    total = Counter()
    with output.open('xb'):
        pass
    with closing(sqlite3.connect(output)) as db, db:
        db.executescript(SCHEMA)
        for image, item in enumerate(inventory['components']):
            db.execute('INSERT INTO images VALUES(?,?,?,?,?,?,?)',
                       (image, item['uuid'], item['path'], item['directory'], item.get('container_uuid', inventory['cache_uuid']),
                        item['sha256'], item['functions']))
            counts = index_image(db, root, item, image, sources)
            if counts and counts['missing'] != item['functions']:
                print(item['directory'], dict(counts), flush=True)
            total.update(counts)
        db.execute('CREATE INDEX address_idx ON functions(address)')
        db.execute('CREATE INDEX name_idx ON functions(name)')
        print(output, sum(total.values()), dict(total))
        print('Code excluding switch data and records under review',
              dict(db.execute('SELECT status,count(*) FROM code GROUP BY status')))


def query(args):
    with closing(sqlite3.connect(args.index.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        sql = '''SELECT directory, address, name, encoding, labels, status, source, image
                 FROM functions JOIN images ON id=image WHERE directory LIKE ?'''
        has_switches = db.execute("SELECT 1 FROM sqlite_master WHERE name='switches'").fetchone()
        values = [args.image + '%']
        if args.address is not None:
            sql += ' AND address=?'
            values.append(sql_address(args.address))
        if args.find:
            sql += ' AND (instr(name,?) OR instr(labels,?))'
            values.extend([args.find, args.find])
        if args.status:
            sql += ' AND status=?'
            values.append(args.status)
        for directory, addr, name, encoding, labels, state, source, image in db.execute(
                sql + ' LIMIT ?', [*values, args.limit]):
            if has_switches:
                uses = list(db.execute('SELECT owner,branch,targets FROM switches WHERE image=? AND address=?',
                                       (image, addr)))
                if uses:
                    for owner, branch, targets in uses:
                        print(directory, hex(addr), 'switch data', 'owner', hex(owner), 'branch', hex(branch),
                              len(json.loads(targets)), 'entries')
                        if args.body:
                            print(targets)
                    continue
                review = db.execute('SELECT reason FROM review WHERE image=? AND address=?', (image, addr)).fetchone()
                if review:
                    print(directory, hex(addr % (1 << 64)), 'review', review[0])
                    continue
            print(directory, hex(addr % (1 << 64)), name, encoding, labels, state, source)
            if args.body:
                for engine, status, file, offset, length, digest in db.execute(
                        'SELECT source,status,file,offset,length,digest FROM attempts WHERE image=? AND address=?',
                        (image, addr)):
                    if engine != source and not args.compare:
                        continue
                    with (args.root / file).open('rb') as f:
                        f.seek(offset)
                        body = f.read(length)
                    if hashlib.sha256(body).digest() != digest:
                        raise ValueError(f'{file}: body has changed at {addr:x}')
                    print(engine, status, file, body.decode(), sep='\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('index', type=Path)
    parser.add_argument('--build', action='store_true', help='Create a new SQLite snapshot')
    parser.add_argument('--sources', nargs='+', default=SOURCES,
                        help='Analysis passes to include. Add ghidra explicitly for unbounded attempts.')
    parser.add_argument('--image', default='')
    parser.add_argument('--address', type=lambda s: int(s, 16))
    parser.add_argument('--find')
    parser.add_argument('--status', choices=STATES)
    parser.add_argument('--limit', type=int, default=10)
    parser.add_argument('--body', action='store_true')
    parser.add_argument('--compare', action='store_true')
    args = parser.parse_args()
    if args.build:
        build(args.root, args.index, args.sources)
    else:
        query(args)


if __name__ == '__main__':
    main()
