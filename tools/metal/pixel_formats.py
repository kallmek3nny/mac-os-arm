"""Measure the 26A428 Metal pixel-format query and texture descriptor factories in ARM64 emulation."""

import argparse
from collections import Counter
from contextlib import closing
import csv
import io
import json
from pathlib import Path
import struct
import sys
import uuid

from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0

from corpus import verify_inputs
from extract import METAL
from shaders import digest, manifest, save
from switches import switches


BASE = 0x18d543828
IMAGE_HASH = 'd62d55ced3e9c400509d17e228ca58c5a012293875541a10a0936097ef38de2c'
INFO, NAME, QUERY = 0x18d605258, 0x18d605218, 0x18d54b900
STACK, RESULT, RETURN, OBJECT = 0x11f000, 0x101000, 0x110000, 0x102000
FACTORIES = {0x18d55786c: '2D', 0x18d657928: 'cube', 0x18d6579c0: 'buffer'}
MASK = (1 << 64) - 1


class Probe:
    def __init__(self, raw, path, rows):
        if digest(raw) != IMAGE_HASH:
            raise ValueError('unsupported Metal code or constant pool')
        self.raw = raw
        cpu = self.cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        cpu.mem_map(BASE & ~4095, 0x27b000, UC_PROT_EXEC | UC_PROT_READ)
        cpu.mem_write(BASE, raw)
        cpu.mem_map(0x100000, 0x20000)
        cpu.mem_map(0x190010000, 0x63000, UC_PROT_EXEC | UC_PROT_READ)
        self.messages = json.loads((path/'messages.json').read_bytes())['stubs']
        self.calls = json.loads((path/'calls.json').read_bytes())['imports']
        self.capabilities = Counter()
        self.events = []
        self.receiver = OBJECT
        cpu.hook_add(UC_HOOK_CODE, self.external, begin=0x190010000, end=0x190072fff)
        # Intercept only the authenticated returns in this specific cache build.
        # The control transfer uses LR. Authentication itself is outside this probe.
        for pc in (0x18d54b8e0, 0x18d55565c, 0x18d605254, *(z-4 for a,z,*_ in rows if a in FACTORIES)):
            if raw[pc-BASE:pc-BASE+4] != bytes.fromhex('ff0f5fd6'):
                raise ValueError(f'expected RETAB at {pc:#x}')
            cpu.hook_add(UC_HOOK_CODE, self.ret, begin=pc, end=pc)

    @staticmethod
    def ret(cpu, pc, size, user):
        cpu.reg_write(UC_ARM64_REG_PC, cpu.reg_read(UC_ARM64_REG_LR))

    def external(self, cpu, pc, size, user):
        x0 = cpu.reg_read(UC_ARM64_REG_X0)
        method = self.messages.get(hex(pc), {}).get('selector')
        symbol = self.calls.get(hex(pc), {}).get('name')
        if symbol == '__platform_bzero' and cpu.reg_read(UC_ARM64_REG_X0+1) == 56:
            cpu.mem_write(x0, bytes(56))
        elif symbol == '_objc_alloc_init' and x0 == 0x1e6478f08:
            cpu.reg_write(UC_ARM64_REG_X0, self.receiver)
        elif symbol == '_objc_autorelease' and x0 == self.receiver:
            pass
        elif method and x0 == OBJECT and method.startswith('set'):
            self.events.append((method, cpu.reg_read(UC_ARM64_REG_X0+2)))
        elif method and x0 == 0 and method in ('supportsASTCTextureCompression', 'isMsaa32bSupported',
                'supportsBCTextureCompression', 'isDepth24Stencil8PixelFormatSupported', 'isFloat32FilteringSupported'):
            self.capabilities[method] += 1
            cpu.reg_write(UC_ARM64_REG_X0, 0)
        else:
            raise ValueError(f'unexpected external call {pc:#x} with x0={x0:#x}')
        self.ret(cpu, pc, size, user)

    def run(self, entry, *args):
        cpu = self.cpu
        self.events.clear()
        cpu.reg_write(UC_ARM64_REG_SP, STACK)
        cpu.reg_write(UC_ARM64_REG_LR, RETURN)
        for i, value in enumerate(args):
            cpu.reg_write(UC_ARM64_REG_X0+i, value)
        cpu.reg_write(UC_ARM64_REG_X0+8, RESULT)
        cpu.emu_start(entry, RETURN, count=50000)
        if cpu.reg_read(UC_ARM64_REG_PC) != RETURN or cpu.reg_read(UC_ARM64_REG_SP) != STACK:
            raise ValueError(f'call at {entry:#x} did not return with balanced stack')
        return cpu.reg_read(UC_ARM64_REG_X0)

    def pixel(self, value):
        self.cpu.mem_write(RESULT-8, b'\xa5'*72)
        self.run(INFO, value)
        record = bytes(self.cpu.mem_read(RESULT-8, 72))
        if record[:8] + record[-8:] != b'\xa5'*16:
            raise ValueError('unexpected pixel-format result size')
        info = record[8:-8]
        address, = struct.unpack_from('<Q', info)
        if not 0x18d75d9a4 <= address < 0x18d781c43 or address != self.run(NAME, value):
            raise ValueError(f'inconsistent name pointer for pixel format {value}')
        name = self.raw[address-BASE:self.raw.index(b'\0', address-BASE)].decode('ascii')
        if not name.startswith('MTLPixelFormat'):
            raise ValueError(f'unrecognized format name {name}')
        return name, info

    def textures(self):
        cases = []
        for address, kind in FACTORIES.items():
            for self.receiver in (0, OBJECT):
                for width, height in [(0, 0), (1, 1), (3, 8), (1024, 3), (1023, 1025), (1 << 63, MASK)]:
                    for mip in (0, 1):
                        expected = [('setTextureType:', {'2D':2, 'cube':5, 'buffer':9}[kind]),
                                    ('setPixelFormat:', 70), ('setWidth:', width)]
                        if kind == 'buffer':
                            extra = (height, mip)
                            expected.extend([('setResourceOptions:', height), ('setUsage:', mip)])
                        else:
                            extra = (height, mip) if kind == '2D' else (mip,)
                            h = height if kind == '2D' else width
                            expected.extend([('setHeight:', h), ('setMipmapLevelCount:', max(width,h).bit_length() if mip else 1)])
                        result = self.run(address, 0, 0, 70, width, *extra)
                        if result != self.receiver or self.events != (expected if result else []):
                            raise ValueError(f'unexpected {kind} setter trace {self.events}')
                        cases.append(dict(factory=kind, address=hex(address), arguments=[70,width,*extra],
                                          allocation_succeeds=bool(result), setters=self.events.copy()))
        return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.tools.resolve()))
    from dyldcache import CacheSet
    inv = json.loads((args.root/'inventory.json').read_bytes())
    item, = [it for it in inv['components'] if it['path'] == METAL]
    path = args.root/item['directory']
    rows = verify_inputs(path, item)
    with closing(CacheSet(args.cache.parent, args.cache.name)) as cache:
        if str(uuid.UUID(bytes=cache.main.uuid)) != inv['cache_uuid']:
            raise ValueError('wrong cache UUID')
        raw = cache.read(BASE, 0x279108)
    probe = Probe(raw, path, rows)
    dispatch, = [use for tab in switches(path, item)['tables'].values() for use in tab['uses']
                 if int(use['owner'], 16) == QUERY]
    targets = dispatch['targets']
    buf = io.StringIO()
    table = csv.writer(buf, delimiter='\t', lineterminator='\n')
    table.writerow(('value','name','case_pc','name_address','record_hex'))
    names = Counter()
    for value in [*range(len(targets)+2), MASK]:
        name, record = probe.pixel(value)
        if not 1 <= value <= len(targets) and name != 'MTLPixelFormatInvalid':
            raise ValueError(f'out-of-range format {value} was accepted')
        table.writerow((value, name, targets[value-1] if 1 <= value <= len(targets) else '',
                        hex(int.from_bytes(record[:8], 'little')), record.hex()))
        names[name] += 1
    traces = probe.textures()
    save(args.out/'pixel-formats.tsv', buf.getvalue().encode())
    manifest(args.out/'texture-factories.json', traces)
    counts = dict(queries=sum(names.values()), distinct_names=len(names), invalid=names['MTLPixelFormatInvalid'],
                  switch_entries=len(targets), texture_probes=len(traces))
    manifest(args.out/'coverage.json', dict(counts=counts, cache_uuid=inv['cache_uuid'], uuid=item['uuid'],
             region_sha256=IMAGE_HASH, null_device=True, nil_messages=probe.capabilities,
             info=hex(INFO), name=hex(NAME), query=hex(QUERY), branch=dispatch['branch']))
    print(args.out, counts)


if __name__ == '__main__':
    main()
