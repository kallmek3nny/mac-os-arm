"""Recover the AGX3 field-to-instruction layout using the original LLVM conversion routines."""

import argparse
from collections import Counter
import csv
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import unicorn as uc
from unicorn import arm64_const as arm

from agx3 import LLVM_UUID
from corpus import verify_inputs
from shaders import digest, manifest, save


LOW, HIGH = 0x250986000, 0x250a25000
CODE_HASH = '451e725e918f6e1f89a95b8403c48aff6b845750d999e715dcda093f9251e443'
INPUT, OUTPUT = 0x101000, 0x102000


class Handlers:
    def __init__(self, path, table):
        item = json.loads((path/'image.json').read_bytes())
        rows = verify_inputs(path, item)
        base = rows[0][0]
        code = (path/'text.bin').read_bytes()[LOW-base:HIGH-base]
        if item['uuid'] != LLVM_UUID or table['llvm'] != LLVM_UUID or digest(code) != CODE_HASH:
            raise ValueError('expected the 26A428 AGX3 conversion handlers')
        bounds = {a: z for a, z, *_ in rows}
        self.handlers = []
        for value in table['llvm_tables']['decode']['handlers']:
            a = int(value, 16)
            if not LOW <= a < bounds[a] <= HIGH:
                raise ValueError('invalid handler bounds')
            # Both RET and RETAB are exits. Inspect the result before the return.
            ret, = [pc for pc in range(a, bounds[a], 4) if code[pc-LOW:pc-LOW+4] in
                    (b'\xff\x0f\x5f\xd6', b'\xc0\x03\x5f\xd6')]
            self.handlers.append((a, ret))
        self.vm = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        self.vm.mem_map(LOW, HIGH-LOW)
        self.vm.mem_write(LOW, code)
        self.vm.mem_map(0x100000, 0x8000)
        self.regs = (arm.UC_ARM64_REG_X0, arm.UC_ARM64_REG_X1, arm.UC_ARM64_REG_X2,
                     arm.UC_ARM64_REG_LR, arm.UC_ARM64_REG_SP)

    def run(self, opcode, mask, values, fill=0):
        if len(values) != 160*8 or not 0 <= mask < 1 << 160:
            raise ValueError('invalid AGX3 field map')
        a, ret = self.handlers[opcode]
        self.vm.mem_write(INPUT, values + mask.to_bytes(24, 'little'))
        self.vm.mem_write(OUTPUT, bytes([fill])*512)
        self.vm.reg_write_batch(list(zip(self.regs, (opcode, INPUT, OUTPUT, 0x106000, 0x107000))))
        self.vm.emu_start(a, ret, count=4096)
        if self.vm.reg_read(arm.UC_ARM64_REG_PC) != ret:
            raise ValueError(f'opcode {opcode}: unexpected exit')
        return self.vm.reg_read(arm.UC_ARM64_REG_X0), bytes(self.vm.mem_read(OUTPUT, 512))


def convert(value, spec):
    width = spec['bits']
    if spec['kind'] == 'flag':
        return int(value != 0)
    value &= (1 << width)-1
    if spec['kind'] == 'signed' and value >> (width-1):
        value -= 1 << width
    return value & ((1 << (8*spec['size']))-1)


def layout(vm, opcode):
    count, _ = vm.run(opcode, (1 << 160)-1, bytes(1280))
    if not 1 <= count <= 160:
        raise ValueError('invalid field capacity')
    result = []
    # Bytes written independently of the old destination have the same value
    # under both fills. This includes zero padding in masked 64-bit writes.
    for field in range(160):
        n, data = vm.run(opcode, 1 << field, b'\xff'*1280)
        other, control = vm.run(opcode, 1 << field, b'\xff'*1280, 0xff)
        written = [i for i in range(4, len(data)) if data[i] == control[i]]
        if n != int(field < count) or other != n or bool(written) != bool(n):
            raise ValueError(f'{opcode}/{field}: non-contiguous or ambiguous mapping')
        if not n:
            continue
        offset, size = written[0], len(written)
        if size not in (1, 2, 4, 8) or written[-1] != offset+size-1:
            raise ValueError(f'{opcode}/{field}: unexpected storage span {written}')
        maximum = int.from_bytes(data[offset:offset+size], 'little')
        width = maximum.bit_length()
        if not width or maximum != (1 << width)-1:
            raise ValueError(f'{opcode}/{field}: unsupported mask {maximum:#x}')
        result.append(dict(offset=offset, size=size, bits=width, kind='unsigned'))
    for field, spec in enumerate(result):
        start, size = spec['offset'], spec['size']
        # Test candidate sign bits. High bits distinguish flags from masked bits.
        for value in (0, 2, 0x80000000, 0x400, 0x2000, 0x8000, 0x0123456789abcdef, 1 << 63):
            n, raw = vm.run(opcode, 1 << field, struct.pack('<Q', value)*160, 0xa5)
            actual = int.from_bytes(raw[start:start+size], 'little')
            if value == 2 and spec['bits'] == 1 and actual == 1:
                spec['kind'] = 'flag'
            if value in (0x400, 0x2000, 0x8000) and actual > value and actual == (1 << (8*size))-value:
                spec.update(kind='signed', bits=value.bit_length())
            if n != 1 or actual != convert(value, spec):
                raise ValueError(f'{opcode}/{field}: {spec} input {value:#x}, actual {actual:#x}')
    return result


def write_record(opcode, fields, specs):
    record = bytearray(512)
    struct.pack_into('<I', record, 0, opcode)
    occupied = set()
    for idx, value in fields.items():
        if not 0 <= idx < len(specs) or not 0 <= value < 1 << 64:
            raise ValueError(f'opcode {opcode}: invalid field {idx}')
        spec = specs[idx]
        start, size = spec['offset'], spec['size']
        span = range(start, start+size)
        if not occupied.isdisjoint(span):
            raise ValueError(f'opcode {opcode} overlaps field storage at {start}')
        occupied.update(span)
        record[start:start+size] = convert(value, spec).to_bytes(size, 'little')
    return bytes(record)


def check_samples(root, vm, layouts):
    index = json.loads((root/'agx3.json').read_bytes())
    checked, seen = Counter(), set()
    for key, info in index['payloads'].items():
        listing = (root/'agx3'/(key+'.asm')).read_bytes()
        if digest(listing) != info['asm_sha256']:
            raise ValueError('changed numeric AGX3 listing')
        for line in listing.splitlines():
            addr, raw, op, aux, rest = line.split(maxsplit=4)
            pc, opcode = int(addr, 16), int(op[2:])
            tag = info['profile'], opcode, aux, len(raw)
            if tag in seen and pc not in info['labels'] and pc + len(raw)//2 != info['decoded_bytes']:
                continue
            fields = {int(k): int(v, 16) for k, v in (x.split(b'=') for x in rest.split())}
            values = bytearray(1280)
            for field, v in fields.items():
                struct.pack_into('<Q', values, field*8, v)
            n, result = vm.run(opcode, sum(1 << i for i in fields), bytes(values))
            if n != len(fields) or write_record(opcode, fields, layouts[opcode]) != result:
                raise ValueError(f'{key} {pc:#x}: handler mismatch for {tag}')
            checked[info['profile']] += 1
            seen.add(tag)
    if {str(t[1]) for t in seen} != set(index['opcodes']):
        raise ValueError('incomplete shader opcode coverage')
    return dict(samples=sum(checked.values()), by_profile=checked, variants=len(seen),
                opcodes=len(set(t[1] for t in seen)))


def handler_path(output, op, name):
    return output/'handlers'/f'{op:03}-{name}.json'


def generate(args, table, output):
    # Keep the native translation cache bounded. On Windows long-lived
    # Unicorn instances crashed after about 100 distinct handlers. Commit
    # each verified handler independently and isolate short runs by process.
    missing = [i for i, name in enumerate(table['names']) if not handler_path(output, i, name).exists()]
    if args.batch is not None:
        vm = Handlers(args.llvm, table)
        for op in args.batch:
            if op not in missing:
                continue
            name = table['names'][op]
            fields = layout(vm, op)
            manifest(handler_path(output, op, name), dict(opcode=op, name=name, code_hash=CODE_HASH,
                     handler=hex(vm.handlers[op][0]), fields=fields))
        return
    for start in range(0, len(missing), 16):
        batch = missing[start:start+16]
        subprocess.run([sys.executable, '-B', __file__, args.llvm, args.shaders, '--batch', *map(str, batch)], check=True)
        print('Saved handler maps', batch[0], 'through', batch[-1], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('llvm', type=Path)
    parser.add_argument('shaders', type=Path)
    parser.add_argument('--batch', nargs='+', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    raw = (args.shaders/'named/opcodes.json').read_bytes()
    if digest(raw) != '9f0810770ed1db934504a527bd80c36afaabce9b2a6cfd181231bd0f8ea61270':
        raise ValueError('unexpected AGX3 opcode table')
    table = json.loads(raw)
    output = args.shaders/'fields'
    generate(args, table, output)
    if args.batch is not None:
        return
    vm = Handlers(args.llvm, table)
    slots, kinds = [], Counter()
    stream = io.StringIO()
    writer = csv.writer(stream, delimiter='\t', lineterminator='\n')
    writer.writerow(('opcode', 'name', 'field', 'byte_offset', 'storage_bytes', 'conversion', 'input_bits', 'handler'))
    for op, name in enumerate(table['names']):
        path = handler_path(output, op, name)
        handler = hex(vm.handlers[op][0])
        saved = json.loads(path.read_bytes())
        if (saved['code_hash'], saved['opcode'], saved['handler'], saved['name']) != (CODE_HASH, op, handler, name):
            raise ValueError(f'{path}: stale handler evidence')
        fields = saved['fields']
        if not 1 <= len(fields) <= 160:
            raise ValueError(f'{path}: invalid field count')
        slots.append(fields)
        for i, spec in enumerate(fields):
            if (spec['kind'] not in ('unsigned', 'signed', 'flag') or spec['size'] not in (1, 2, 4, 8) or
                    not 1 <= spec['bits'] <= spec['size']*8 or not 4 <= spec['offset'] <= 512-spec['size']):
                raise ValueError(f'{path}: invalid field {i}')
            kinds[spec['kind']] += 1
            writer.writerow((op, name, i, spec['offset'], spec['size'], spec['kind'], spec['bits'], handler))
    data = stream.getvalue().encode()
    report = dict(handlers=len(slots), fields=sum(kinds.values()), conversions=kinds, llvm=LLVM_UUID,
                  code_hash=CODE_HASH, opcode_hash=digest(raw), layout_sha256=digest(data),
                  **check_samples(args.shaders, vm, slots))
    save(output/'layout.tsv', data)
    manifest(output/'coverage.json', report)
    print(output, report)


if __name__ == '__main__':
    main()
