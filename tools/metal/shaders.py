"""Recover AIR and native AGX code with byte offsets back to each input library."""

import argparse
from collections import Counter
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def save(path, data):
    if path.exists():
        if path.read_bytes() != data:
            raise ValueError(f'changed output at {path}')
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        output.write(data)
    Path(output.name).rename(path)


def manifest(path, result):
    save(path, (json.dumps(result, indent=2, sort_keys=True) + '\n').encode())


def indexed_modules(data):
    count, = struct.unpack_from('<I', data)
    if not 0 < count <= (len(data) - 4) // 6:
        raise ValueError('invalid AIR directory count')
    pos = 4
    entries = []
    for _ in range(count):
        end = data.index(b'\0', pos)
        name = data[pos:end].decode('utf-8')
        offset, = struct.unpack_from('<I', data, end + 1)
        entries.append((name, offset))
        pos = end + 5
    for name, offset in entries:
        if not name or offset != pos:
            raise ValueError(f'bad AIR directory record at {offset:#x}')
        size, magic, version, inner, length, _ = struct.unpack_from('<6I', data, offset)
        pos = offset + 4 + size
        if (magic != 0x0b17c0de or version or pos > len(data) or not 20 <= inner <= size - length):
            raise ValueError(f'invalid AIR wrapper at {offset:#x}')
        start = offset + 4 + inner
        payload = data[start:start + length]
        if not payload.startswith(b'BC\xc0\xde'):
            raise ValueError(f'invalid bitcode at {start:#x}')
        yield name, None, start, payload
    if pos != len(data):
        raise ValueError('trailing bytes after indexed modules')


def export_ir(llvm, payload, file):
    with llvm.create_context() as ctx, llvm.parse_bitcode(payload, context=ctx) as mod:
        mod.verify()
        ir = str(mod)
        result = dict(triple=mod.triple, definitions=[f.name for f in mod.functions if not f.is_declaration],
                      ir_sha256=digest(ir.encode()))
    with llvm.create_context() as ctx, llvm.parse_assembly(ir, context=ctx) as check:
        check.verify()
        if check.triple != result['triple'] or [f.name for f in check.functions if not f.is_declaration] != result['definitions']:
            raise ValueError('IR round trip changed the target or defined functions')
    save(file, ir.encode())
    return result


def air_pass(args, air):
    from llvmlite import binding as llvm

    files, modules, counts = {}, {}, Counter()
    for path, data in libraries(args.root):
        if data.startswith(b'\xca\xfe\xba\xbe'):
            continue
        key = path.relative_to(args.root).as_posix()
        record = files[key] = dict(sha256=digest(data), size=len(data), entries=[])
        if data.startswith(b'MTLB'):
            if not air.HEADER.unpack_from(data)[-1]:
                record['format'] = 'metadata'
                record['entries'] = metadata(data, air)
                counts['metadata_libraries'] += 1
                continue
            record['format'] = 'MTLB'
            stream = air.modules(data)
        else:
            record['format'] = 'indexed'
            stream = indexed_modules(data)
        counts[record['format'] + '_libraries'] += 1
        for name, kind, offset, payload in stream:
            sha = digest(payload)
            record['entries'].append(dict(name=name, kind=kind, offset=offset, size=len(payload), sha256=sha))
            counts[record['format'] + '_records'] += 1
            if sha in modules:
                continue
            save(args.out / 'air' / (sha + '.bc'), payload)
            try:
                modules[sha] = export_ir(llvm, payload, args.out / 'air' / (sha + '.ll'))
                counts['verified_modules'] += 1
                counts['definitions'] += len(modules[sha]['definitions'])
            except RuntimeError as exc:
                modules[sha] = dict(error=str(exc))
                counts['llvm_errors'] += 1
    manifest(args.out / 'air.json', dict(source=str(args.root), libraries=files, modules=modules,
                                         llvm=llvm.llvm_version_info, counts=counts))
    print('AIR', dict(counts), flush=True)
    return counts['llvm_errors']


def metadata(data, air):
    return [dict(name=name, hash=tags[b'HASH'].hex(), kind=tags[b'TYPE'][0])
            for name, tags, _, _ in air.function_records(data)]


def native_objects(data, air, native):
    slices = list(native.universal_slices(data))
    meta, = [image for cpu, _, _, image in slices if cpu != native.AGX_CPU]
    names = metadata(meta, air)
    # The archive record order differs from the object order. Match the
    # length-prefixed name in the object's linker metadata, including its NUL.
    strings = {row['name']: struct.pack('<I', len(b)) + b + b'\0'
               for row in names for b in [row['name'].encode()]}
    if len(strings) != len(names) or len(slices) < 2:
        raise ValueError('ambiguous archive name table or missing GPU slice')
    for cpu, subtype, start, image in slices:
        if cpu != native.AGX_CPU:
            continue
        found = set()
        for obj, text, code, symbols in native.compute_objects(image):
            offset, size = native.object_sections(memoryview(image)[obj:])['__GPU_LD_MD,__compute']
            ld = image[obj + offset:obj + offset + size]
            name, = [name for name, key in strings.items() if key in ld]
            if name in found:
                raise ValueError(f'duplicate native kernel {name}')
            found.add(name)
            entry = dict(name=name, subtype=hex(subtype), slice_offset=start, object_offset=start + obj,
                         name_offset=start + obj + offset + ld.index(strings[name]) + 4,
                         offset=start + obj + text, size=len(code), sha256=digest(code), symbols=symbols)
            yield entry, code
        if found != strings.keys():
            raise ValueError(f'incomplete mapping for GPU subtype {subtype:#x}')


def export_asm(path, native, gpu, candidates, symbols):
    code = path.read_bytes()
    if digest(code) != path.stem:
        raise ValueError(f'changed code at {path}')
    with redirect_stdout(io.StringIO()) as messages:
        asm, counts = native.disassemble(code, symbols, gpu, candidates)
    cursor = 0
    for line in asm.splitlines():
        if line.endswith(':') and line[:-1] in symbols:
            if symbols[line[:-1]] != cursor:
                raise ValueError('misplaced GPU label')
            continue
        address, raw, _ = line.split(maxsplit=2)
        chunk = bytes.fromhex(raw)
        if int(address, 16) != cursor or code[cursor:cursor + len(chunk)] != chunk:
            raise ValueError(f'AGX disassembly differs at {cursor:#x}')
        cursor += len(chunk)
    if cursor != len(code):
        raise ValueError(f'truncated AGX disassembly at {cursor:#x}')
    warnings = messages.getvalue().splitlines()
    asm += ''.join(f'// Decoder: {line}\n' for line in warnings)
    save(path.with_suffix('.asm'), asm.encode())
    return dict(asm_sha256=digest(asm.encode()), size=len(code), decoder_messages=len(warnings), **counts)


def native_pass(args, air):
    import metallib_native as native
    sys.path.insert(0, str(args.tools.parent / 'sources' / 'applegpu'))
    import applegpu as gpu

    candidates = [tuple(d for d in gpu.instruction_descriptors if byte & d.mask & 255 == d.bits & 255)
                  for byte in range(256)]
    files, labels, counts, subtypes = {}, {}, Counter(), Counter()
    for path, data in libraries(args.root):
        if not data.startswith(b'\xca\xfe\xba\xbe'):
            continue
        key = path.relative_to(args.root).as_posix()
        record = files[key] = dict(size=len(data), sha256=digest(data), objects=[])
        for entry, code in native_objects(data, air, native):
            record['objects'].append(entry)
            sha = entry['sha256']
            subtypes[entry['subtype']] += 1
            if sha not in labels:
                save(args.out / 'agx' / (sha + '.bin'), code)
                labels[sha] = {}
            for name, offset in entry['symbols'].items():
                if labels[sha].setdefault(name, offset) != offset:
                    raise ValueError(f'inconsistent symbol {name} in {sha}')
    counts.update(archives=len(files), objects=sum(subtypes.values()), unique=len(labels))
    manifest(args.out / 'objects.json', dict(source=str(args.root), libraries=files, subtypes=subtypes))
    decoded = {}
    for sha, symbols in labels.items():
        path = args.out / 'agx' / (sha + '.bin')
        info = export_asm(path, native, gpu, candidates, symbols)
        decoded[sha] = info
        counts.update({k: v for k, v in info.items() if isinstance(v, int)})
    manifest(args.out / 'agx.json', dict(counts=counts, payloads=decoded,
                                         decoder_sha256=digest(Path(gpu.__file__).read_bytes())))
    print('AGX', dict(counts), flush=True)


def libraries(root):
    for path in sorted(root.rglob('*.metallib')):
        if path.is_file():
            yield path, path.read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--tools', type=Path, required=True, help='metal-re/tools directory')
    parser.add_argument('--mode', choices=['air', 'native', 'both'], default='both')
    args = parser.parse_args()
    if not args.root.is_dir():
        parser.error('missing library directory')
    sys.path.insert(0, str(args.tools.resolve()))
    import metallib_air as air
    errors = air_pass(args, air) if args.mode != 'native' else 0
    if args.mode != 'air':
        native_pass(args, air)
    return int(bool(errors))


if __name__ == '__main__':
    sys.exit(main())
