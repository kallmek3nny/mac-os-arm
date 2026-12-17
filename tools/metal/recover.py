"""Run the native Ghidra decompiler on cache function starts. Resume at record boundaries."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import subprocess
import struct
import tempfile
import threading
import time

from shaders import save


FRAME = struct.Struct('<I32s')


def identity(item, table):
    # Each output directory is one analysis pass. Bind its pending records
    # to that image's bytes and the exact function / noreturn table.
    key = [item['uuid'], item['sha256'], table['table_sha256']]
    return hashlib.sha256(json.dumps(key).encode()).hexdigest()


def checkpoint(stream, record):
    stream.write(FRAME.pack(len(record), hashlib.sha256(record).digest()))
    stream.write(record)
    stream.flush()


def committed(file, first, stop, rows):
    """A torn final frame is recoverable. Never accept a complete but corrupt frame."""
    from corpus import scan_records
    with file.open('rb') as stream:
        for ordinal in range(first, stop):
            header = stream.read(FRAME.size)
            if len(header) < FRAME.size:
                return
            size, expected = FRAME.unpack(header)
            if not 0 < size <= 129 * 1024**2:
                raise ValueError(f'{file}: invalid checkpoint size')
            record = stream.read(size)
            if len(record) < size:
                return
            if hashlib.sha256(record).digest() != expected:
                raise ValueError(f'{file}: damaged checkpoint at ordinal {ordinal}')
            label = file.with_name(f'{ordinal:06}-{ordinal+1:06}.c')
            list(scan_records(label, record, rows))
            yield ordinal, record
        if stream.read(1):
            raise ValueError(f'{file}: extra checkpoint data')


def restore_pending(folder, rows, key):
    """Publish verified prefixes once, preserving the interrupted journals for comparison."""
    from corpus import scan_shard
    pending = sorted(folder.glob(f'*.{key}.*.pending'))
    if not pending:
        return 0
    done = bytearray(len(rows))
    for file in folder.glob('*.c'):
        for _ in scan_shard(file, rows):
            pass
        start, stop = map(int, file.stem.split('-'))
        done[start:stop] = b'\1' * (stop-start)
    restored = 0
    for file in pending:
        first, stop = map(int, file.name.split('.', 1)[0].split('-'))
        if not 0 <= first < stop <= len(rows):
            raise ValueError(f'{file}: invalid checkpoint interval')
        if all(done[first:stop]):
            continue
        prefix = list(committed(file, first, stop, rows))
        i = 0
        while i < len(prefix):
            if done[first+i]:
                i += 1
                continue
            start = i
            while i < len(prefix) and not done[first+i]:
                i += 1
            output = folder / f'{first+start:06}-{first+i:06}.c'
            save(output, b''.join(raw for _, raw in prefix[start:i]))
            done[first+start:first+i] = b'\1' * (i-start)
            restored += i-start
    return restored


def records(blob, entries):
    cursor = 0
    for row in entries:
        pos = blob.find(b'\n', cursor)
        if pos < 0:
            break
        address, ok, length = blob[cursor:pos].split()
        cursor = pos + 1
        end = cursor + int(length)
        if end >= len(blob):
            break
        if int(address, 16) != row[0] or blob[end] != 10 or ok not in (b'0', b'1'):
            raise ValueError(f'bad native decompiler record for {row[0]:x}')
        body = blob[cursor:end].decode('utf-8', 'replace').strip()
        if ok == b'1' and 'AppleOpaqueD5940000(' in body:
            body = '// WARNING: Opaque 0xd5940000. Fallthrough assumed, hardware effects unknown.\n' + body
        if ok == b'0':
            status = 'error'
        elif '{' not in body or any(s in body for s in ('halt_bad', 'halt_unimplemented', 'halt_missing',
                                                        'incomplete instruction flow', 'Function flows out of bounds',
                                                        'BADSPACEBASE')):
            status = 'partial'
        else:
            status = 'warning' if 'WARNING' in body else 'ok'
        yield row[0], status, body
        cursor = end + 1


def read_table(path):
    with (path / 'functions.tsv').open(encoding='utf-8') as f:
        base = int(next(f), 16)
        rows = []
        for line in f:
            start, end, name, types, labels = line.rstrip('\n').split('\t', 4)
            rows.append((int(start, 16), int(end, 16), name, types, labels))
    return base, rows


def run_engine(command, rows, timeout, memory_mb):
    """Read complete records as they arrive. Reset the deadline after each function."""
    if memory_mb:
        import psutil
    with tempfile.TemporaryFile() as errors, subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors) as proc:
        deadline = time.monotonic() + timeout
        finished = threading.Event()
        reason = None

        def watchdog():
            nonlocal reason
            process = None
            if memory_mb:
                try:
                    process = psutil.Process(proc.pid)
                except psutil.NoSuchProcess:
                    return
            while not finished.wait(0.25):
                if time.monotonic() >= deadline:
                    reason = 'timeout'
                elif memory_mb:
                    try:
                        if process.memory_info().rss > memory_mb * 1024**2:
                            reason = 'memory limit'
                    except psutil.NoSuchProcess:
                        return
                if reason:
                    proc.kill()
                    return

        thread = threading.Thread(target=watchdog, daemon=True)
        thread.start()
        try:
            for row in rows:
                header = proc.stdout.readline(128)
                if not header.endswith(b'\n'):
                    break
                length = int(header.split()[2])
                if not 0 < length <= 128 * 1024**2:
                    raise ValueError('invalid payload length')
                data = proc.stdout.read(length + 1)
                if len(data) != length + 1:
                    break
                deadline = time.monotonic() + timeout
                yield from records(header + data, [row])
            else:
                if proc.stdout.read(1):
                    raise ValueError('unexpected extra record')
            code = proc.wait()
        finally:
            finished.set()
            thread.join()
            if proc.poll() is None:
                proc.kill()
        if reason is None:
            errors.seek(0)
            reason = f'engine exit {code} {errors.read(1024).decode(errors="replace")}'
            if code in (1, 2):
                raise RuntimeError(reason)
        return reason


def audit_light(body, words, row, base):
    from calls import indirect_call
    start, stop = row[:2]
    instructions = words[(start-base)//4:(stop-base)//4]
    expected = (sum(w >> 26 == 37 for w in instructions), sum(indirect_call(w) for w in instructions))
    matches = re.findall(r'^// ARM64 call audit: (\d+) direct, (\d+) indirect, (\d+) missing$', body, re.M)
    if len(instructions) * 4 != stop-start or len(matches) != 1 or tuple(map(int, matches[0][:2])) != expected:
        raise ValueError(f'{start:#x}: missing or inconsistent call audit')
    missing = int(matches[0][2])
    sites = re.findall(r'^// WARNING: incomplete instruction flow, missing call sites (.*)$', body, re.M)
    if len(sites) != bool(missing):
        raise ValueError(f'{start:#x}: inconsistent missing call report')
    addresses = [int(x, 16) for line in sites for x in line.split()]
    if len(set(addresses)) != missing or len(addresses) != missing:
        raise ValueError(f'{start:#x}: duplicate or missing call addresses')
    for pc in addresses:
        if not start <= pc < stop or pc & 3:
            raise ValueError(f'{pc:#x}: invalid call address')
        w = words[(pc-base)//4]
        if w >> 26 != 37 and not indirect_call(w):
            raise ValueError(f'{pc:#x}: expected a call instruction')
    return addresses


def decompile(args, work):
    path, rows, start, stop = work
    output = path / args.source / f'{start:06}-{stop:06}.c'
    if output.exists():
        return
    output.parent.mkdir(exist_ok=True)
    table = path / (args.prefix + '.tsv' if args.bounded else 'functions.tsv')
    command = [args.engine, args.languages, path / 'text.bin', table]
    if getattr(args, 'light', False):
        command.insert(1, '--light')
    index = start
    key = args.checkpoint_key
    with tempfile.NamedTemporaryFile(dir=output.parent, prefix=f'{output.stem}.{key}.',
                                     suffix='.pending', delete=False) as tmp:
        def emit(state, body):
            addr, end, name, types, labels = rows[index]
            if getattr(args, 'light', False) and state != 'error':
                # Client selections can start well inside the image's text.
                missing = audit_light(body, args.words, rows[index], getattr(args, 'text_base', rows[0][0]))
                state = 'partial' if missing or state == 'partial' else 'warning'
            if state == 'error':
                body = '// ' + ' '.join(body.splitlines())
            header = f'// @function {addr:x} {end:x} {state} {name} {types} {labels}\n'
            checkpoint(tmp, (header + body + ' \n\n').encode())

        while index < stop:
            cmd = [*command, str(index), str(stop)]
            if getattr(args, 'switches', None):
                cmd.append(args.switches)
            results = run_engine(cmd, rows[index:stop], args.timeout, args.memory_mb)
            while True:
                try:
                    _, status, body = next(results)
                except StopIteration as complete:
                    reason = complete.value
                    break
                emit(status, body)
                index += 1
            if index < stop:
                if reason.startswith('engine exit 0 '):
                    raise RuntimeError(reason)
                emit('error', reason)
                index += 1
    journal = Path(tmp.name)
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as shard:
        count = 0
        for _, raw in committed(journal, start, stop, rows):
            shard.write(raw)
            count += 1
    if count != stop - start:
        raise ValueError(f'{journal}: incomplete batch')
    Path(shard.name).rename(output)
    journal.unlink()


def checked_table(path, item, prefix):
    info = json.loads((path / (prefix + '.json')).read_bytes())
    if (info['uuid'] != item['uuid'] or info['sha256'] != item['sha256'] or
            info['table_sha256'] != hashlib.sha256((path / (prefix + '.tsv')).read_bytes()).hexdigest()):
        raise ValueError(f'changed call table in {path}')
    return info


def changed_callers(path, rows, old, new):
    from calls import branch_target
    changed = {int(x, 16) for x in old['noreturn'].keys() ^ new['noreturn'].keys()}
    if not changed:
        return
    base = rows[0][0]
    words = memoryview((path / 'text.bin').read_bytes()).cast('I')
    for n, (a, b, *_) in enumerate(rows):
        for pc in range(a, b, 4):
            word = words[(pc - base) // 4]
            if word & 0x7c000000 == 0x14000000 and branch_target(pc, word) in changed:
                yield n
                break


def missing_intervals(path, rows, sources, shard):
    """Take the complement of validated intervals, including recovered shard prefixes."""
    from corpus import scan_shard
    done = bytearray(len(rows))
    for source in sources:
        for file in sorted((path / source).glob('*.c')):
            start, stop = map(int, file.stem.split('-'))
            for _ in scan_shard(file, rows):
                pass
            done[start:stop] = b'\1' * (stop-start)
    pos = 0
    while (pos := done.find(b'\0', pos)) >= 0:
        stop = min(len(rows), (pos // shard + 1) * shard)
        boundary = done.find(b'\1', pos, stop)
        if boundary >= 0:
            stop = boundary
        yield pos, stop
        pos = stop


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--languages', type=Path, required=True)
    parser.add_argument('--image', default='.', help='Regex on the final filename')
    parser.add_argument('--jobs', type=int, default=1)
    parser.add_argument('--timeout', type=int, default=120)
    parser.add_argument('--shard', type=int, default=256)
    parser.add_argument('--bounded', action='store_true', help='Use resolved calls and separate bounded output')
    parser.add_argument('--prefix', default='calls', help='Resolved table basename')
    parser.add_argument('--source', help='Separate output directory for a new analysis pass')
    parser.add_argument('--reuse', action='append', default=[], help='Also skip verified ranges in this bounded pass')
    parser.add_argument('--changed-since', help='Only reprocess direct callers of changed noreturn entries')
    parser.add_argument('--memory-mb', type=int, default=0, help='Per-worker resident memory limit (needs psutil)')
    args = parser.parse_args()
    if args.changed_since and (not args.bounded or not args.source or args.source in ('bounded', 'ghidra')):
        parser.error('changed callers need --bounded and a separate --source')
    args.source = args.source or ('bounded' if args.bounded else 'ghidra')
    if not re.fullmatch('[a-zA-Z0-9_-]+', args.source):
        parser.error('invalid output directory')
    if args.reuse and (not args.bounded or args.changed_since or
                       any(not re.fullmatch('bounded(?:-[a-zA-Z0-9_-]+)?', s) or s == 'bounded-flow'
                           for s in args.reuse)):
        parser.error('--reuse needs a bounded pass with contiguous ordinal shards')
    if min(args.shard, args.jobs, args.timeout) < 1:
        parser.error('jobs, timeout, and shard must be positive')
    if not args.engine.is_file() or not (args.languages / 'AARCH64.sla').is_file():
        parser.error('missing engine or AARCH64.sla')
    inventory = json.loads((args.root / 'inventory.json').read_text(encoding='utf-8'))
    with ThreadPoolExecutor(args.jobs) as pool:
        for item in inventory['components']:
            if not item['functions'] or not re.search(args.image, Path(item['path']).name):
                continue
            path = args.root / item['directory']
            if hashlib.sha256((path / 'text.bin').read_bytes()).hexdigest() != item['sha256']:
                raise ValueError(f'changed code in {path}')
            _, rows = read_table(path)
            if args.bounded:
                info = checked_table(path, item, args.prefix)
            else:
                info = dict(table_sha256=hashlib.sha256((path/'functions.tsv').read_bytes()).hexdigest())
            if len(rows) != item['functions']:
                raise ValueError(f'changed function table in {path}')
            start = time.monotonic()
            args.checkpoint_key = identity(item, info)
            restored = restore_pending(path / args.source, rows, args.checkpoint_key)
            if restored:
                print(path.name, restored, 'interrupted records restored', flush=True)
            if args.changed_since:
                old = checked_table(path, item, args.changed_since)
                jobs = [(path, rows, n, n + 1) for n in changed_callers(path, rows, old, info)]
            else:
                ranges = missing_intervals(path, rows, [args.source, *args.reuse], args.shard)
                jobs = [(path, rows, first, stop) for first, stop in ranges]
            for _ in pool.map(lambda work: decompile(args, work), jobs):
                pass
            print(path.name, sum(b - a for _, _, a, b in jobs), round(time.monotonic() - start, 1), 'seconds', flush=True)


if __name__ == '__main__':
    main()
