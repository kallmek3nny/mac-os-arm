"""Recover the incoming argument cursor in RTKit's variable-length record writers."""

import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from calls import branch_target
from corpus import scan_shard, sql_address, verify_inputs
from firmware import conditional
from shaders import save


CURSOR = (0xf94007e9, 0x9100212a, 0xf90007ea)  # x9 = cursor, cursor += 8
READ64 = (*CURSOR, 0xf9400129, 0xf8004109)    # ldr x9,[x9] ; stur x9,[x8,#4]
DECL = re.compile(r'^  (int4|xunknown4|xunknown8) ((?:in_stack_|[ix]Stack)([0-9a-f]+));$', re.M)


def check_paths(code, addr):
    words = memoryview(code).cast('I')
    # The saved frame pointer is at incoming SP-16. The cursor at [sp+8]
    # therefore starts at incoming SP, including paths that consume no words.
    if (tuple(words[:2]) != (0xd503237f, 0xd10183ff) or words[7] != 0x910143fd or
            tuple(words[77:79]) != (0x910043a9, 0xf90007e9)):
        raise ValueError('unexpected frame or cursor initialization')
    join, = [i for i in range(79, len(words)-5) if tuple(words[i:i+5]) == READ64 and
             words[i+5] != CURSOR[0]]
    branch, = [i for i, word in enumerate(words) if word >> 26 == 5 and branch_target(i*4, word) == join*4]
    consumed = {}
    for end in (branch, join):
        i = end
        while i >= 5 and tuple(words[i-5:i-1]) == (*CURSOR, 0xb9400129):
            i -= 5
        count = (end-i)//5
        if count not in (1, 4) or any(words[i+5*j+4] != 0xb9000d09 + (j << 10) for j in range(count)):
            raise ValueError('unverified 32-bit argument loads')
        consumed[count] = i
    if set(consumed) != {1, 4}:
        raise ValueError('missing incoming argument path')
    if 0xd61f0200 in words:
        i, = [j for j, v in enumerate(words) if v == 0xd61f0200]
        cmp, select, hi, lo, load, adr, add = words[i-7:i]
        if (words[79], cmp & 0xffc003ff, select, hi & 0x9f00001f, lo & 0xffc003ff, load, adr, add) != (
                0x51004670, 0xf100021f, 0x9a9f9210, 0x90000011, 0x91000231, 0xb8b07a30, 0x10000011, 0x8b100230):
            raise ValueError('unrecognized dispatch')
        pages = ((hi >> 29) & 3) | (((hi >> 5) & 0x7ffff) << 2)
        table = ((addr+i*4-20) & ~4095) + (((pages ^ 0x100000)-0x100000) << 12) + ((lo >> 10) & 4095)
        start = (table-addr)//4
        count = ((cmp >> 10) & 4095) + 1
        if not addr <= table < addr+len(code) or (table-addr) % 4 or start+count > len(words):
            raise ValueError('invalid inline table')
        targets = [i*4-8+v for v in memoryview(code).cast('i')[start:start+count]]
        if targets[:3] != [join*4, join*4, consumed[4]*4] or targets[9:12:2] != [consumed[1]*4]*2:
            raise ValueError('unexpected slot selection')
    elif (tuple(words[83:85]) != (0x51004669, 0x7100093f) or
          words[85] & 0xff00001f != 0x54000003 or conditional(85*4, words[85]) != join*4 or
          consumed[4] != 86 or consumed[1] != join-5):
        raise ValueError('unexpected comparison chain')
    return addr + join*4


def reconstruct(body, join):
    # Keep the complete control flow and the final publication of the record.
    # Express incoming stack slots explicitly, including split 64-bit values.
    if body.count('BADSPACEBASE') != 2 or body.count('register0x00000008') != 3:
        raise ValueError('unexpected stack cursor uses')
    declarations = DECL.findall(body)
    body = DECL.sub('', body)
    for typ, name, raw in declarations:
        offset = int(raw, 16)
        if offset > 0x68 or offset % 4 or (typ == 'xunknown8' and offset % 8):
            raise ValueError('invalid argument slot')
        value = f'args[{offset//8}]'
        if typ != 'xunknown8':
            value = f'({typ})({value} >> 32)' if offset % 8 else f'({typ}){value}'
        body = re.sub(r'\b' + name + r'\b', value, body)
    body, changed = re.subn(r'^(void \w+\(\w+ param_1)\)\n\n\{',
                            r'\1, const uint64_t *args)\n\n{\n  const uint64_t *cursor = args;', body)
    if changed != 1:
        raise ValueError('unrecognized record writer prototype')
    for offset in (8, 32):
        old = f'register0x00000008 = (BADSPACEBASE *)&stack0x{offset:08x};'
        if body.count(old) != 1:
            raise ValueError('unverified cursor offset')
        body = body.replace(old, f'cursor = args + {offset//8};')
    body = body.replace('*(xunknown8 *)register0x00000008', '*cursor')
    if re.search(r'BADSPACEBASE|register0x00000008|\b(?:in_stack_|[ix]Stack)[0-9a-f]+', body) or not body.endswith('}'):
        raise ValueError('unresolved argument reference')
    return (f'// WARNING: Manual ABI reconstruction. args denotes incoming SP, not a register argument.\n'
            f'// The 64-bit cursor read at {join+12:#x} consumes slot 0, 1 or 4.\n' + re.sub(r'\n{3,}', '\n\n', body))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('index', type=Path)
    args = parser.parse_args()
    root = args.index.resolve().parent
    inv = json.loads((root/'inventory.json').read_bytes())
    if inv['kind'] != 'firmware':
        parser.error('expected firmware snapshot')
    items = {it['directory']: it for it in inv['components']}
    counts = Counter()
    sql = '''SELECT directory,ordinal,address,stop,file,offset,length,digest FROM code
             JOIN images ON image=id JOIN attempts USING(image,address,source)
             WHERE code.status='partial' AND source='bounded' AND name LIKE 'sub_%' '''
    with closing(sqlite3.connect(args.index.resolve().as_uri()+'?mode=ro', uri=True)) as db:
        for directory, n, address, stop, file, offset, size, digest in db.execute(sql):
            raw = (root/file).read_bytes()[offset:offset+size]
            if b'BADSPACEBASE' not in raw:
                continue
            path = root/directory
            rows = verify_inputs(path, items[directory])
            a, z, *metadata = rows[n]
            if (sql_address(a), sql_address(z), hashlib.sha256(raw).digest()) != (address, stop, digest):
                raise ValueError('snapshot or body changed')
            base = rows[0][0]
            code = (path/'text.bin').read_bytes()[a-base:z-base]
            join = check_paths(code, a)
            body = reconstruct(raw.decode(), join)
            target = path / 'reconstructed' / f'{n:06}-{n+1:06}.c'
            header = f'// @function {a:x} {z:x} warning ' + ' '.join(metadata)
            save(target, (header + '\n' + body + '\n').encode())
            [(pc, state, *_)] = scan_shard(target, rows)
            if (pc, state) != (a, 'warning'):
                raise ValueError('invalid reconstructed body')
            counts[z-a] += 1
    print(sum(counts.values()), 'record writers', dict(counts))


if __name__ == '__main__':
    main()
