"""Compare the reconstructed field decoder against the original LLVM ARM64 routine."""

import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_LR

from agx3 import CONST, Decoder, choose_profiles, variants
from shaders import digest, manifest


START, END = 0x250928054, 0x2509287a0


def grow_vector(cpu, pc, size, user):
    obj, local, requested, width = [cpu.reg_read(UC_ARM64_REG_X0 + i) for i in range(4)]
    ptr, count, capacity = struct.unpack('<QII', cpu.mem_read(obj, 16))
    if ptr != local or width != 4 or requested > 1024 or count != capacity:
        raise ValueError('unexpected LLVM small-vector allocation')
    new = 0x106000 if obj == cpu.reg_read(UC_ARM64_REG_SP) + 0x28 else 0x107000
    cpu.mem_write(new, bytes(cpu.mem_read(ptr, count * width)))
    cpu.mem_write(obj, struct.pack('<QII', new, count, 1024))
    cpu.reg_write(UC_ARM64_REG_PC, cpu.reg_read(UC_ARM64_REG_LR))


def emulator(llvm, decoder):
    base = 0x250406550
    code = (llvm / 'text.bin').read_bytes()[START - base:0x2509287b0 - base]
    if digest(code) != '13747de766ce4f61a5cb286124298b3d1fc1c31a58f23661569057d411ef92a5':
        raise ValueError('unexpected LLVM decode routine')
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(START & ~4095, 4096)
    cpu.mem_write(START, code)
    cpu.mem_map(CONST & ~4095, 0x4000000)
    cpu.mem_write(CONST, decoder.data)
    cpu.mem_map(0x270117000, 4096)
    cpu.mem_map(0x100000, 0x20000)
    cpu.mem_write(0x270117998, struct.pack('<Q', 0x100000))
    cpu.mem_map(0x25802c000, 0x3000)
    cpu.hook_add(UC_HOOK_CODE, grow_vector, begin=0x25802c5c0, end=0x25802c5c0)
    cpu.mem_write(0x25802e460, bytes.fromhex('c0035fd6'))  # free of per-call scratch storage
    return cpu


def original(cpu, profile, raw):
    cpu.mem_write(0x101000, raw)
    cpu.mem_write(0x102000, bytes(0x800))
    cpu.reg_write(UC_ARM64_REG_SP, 0x11f000)
    args = [profile, 0x101000, len(raw), 0x102000, 0x102600, 0x102608, 0x10260c]
    for i, value in enumerate(args):
        cpu.reg_write(UC_ARM64_REG_X0+i, value)
    cpu.emu_start(START, END, count=100000)
    if cpu.reg_read(UC_ARM64_REG_PC) != END:
        raise ValueError('reference decoder did not reach its return')
    if not cpu.reg_read(UC_ARM64_REG_X0):
        return None
    length, op, aux = struct.unpack('<QII', cpu.mem_read(0x102600, 16))
    values = struct.unpack('<163Q', cpu.mem_read(0x102000, 163 * 8))
    fields = {i: values[i] for i in range(160) if values[160 + i//64] >> (i%64) & 1}
    return length, op, aux, fields


def check_listings(root, cpu):
    index = json.loads((root / 'agx3.json').read_bytes())
    refs = json.loads((root / 'objects.json').read_bytes())
    covered, counts, checked = set(), Counter(), Counter()
    inputs = {(x['sha256'], x['subtype']) for lib in refs['libraries'].values() for x in lib['objects']}
    recovered = set()
    for key, entry in index['payloads'].items():
        profile = entry['profile']
        sha = entry['sha256']
        data = (root / 'agx' / (sha + '.bin')).read_bytes()
        listing = (root / 'agx3' / (key + '.asm')).read_bytes()
        if digest(data) != sha or digest(listing) != entry['asm_sha256']:
            raise ValueError(f'changed listing or input {key}')
        cursor = 0
        for line in listing.splitlines():
            addr, raw, op, aux, fields = line.split(maxsplit=4)
            chunk = bytes.fromhex(raw.decode())
            if cursor != int(addr, 16) or chunk != data[cursor:cursor+len(chunk)]:
                raise ValueError(f'{key} at {cursor:#x}: bad bytes')
            tag = (profile, int(op[2:]), int(aux[3:]), len(chunk))
            if tag not in covered or cursor in entry['labels'] or cursor + len(chunk) == len(data):
                expected = original(cpu, profile, data[cursor:cursor+64])
                values = {int(k): int(v, 16) for k, v in (t.split(b'=') for t in fields.split())}
                if expected != (len(chunk), tag[1], tag[2], values):
                    raise ValueError(f'{key} at {cursor:#x}: reference mismatch for {tag}')
                covered.add(tag)
                checked[profile] += 1
            counts[tag[1]] += 1
            cursor += len(chunk)
        if cursor != len(data):
            raise ValueError(f'truncated listing {key}')
        recovered.update((sha, sub) for sub in entry['subtypes'])
    if recovered != inputs or {str(k): v for k, v in counts.items()} != index['opcodes']:
        raise ValueError('incomplete archive or opcode coverage')
    report = dict(checked=checked, variants=len(covered), opcodes=len(counts), streams=len(index['payloads']),
                  instructions=sum(counts.values()), sha256_subtype_pairs=len(inputs))
    manifest(root / 'agx3-listings-verified.json', report)
    print(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('llvm', type=Path)
    parser.add_argument('shaders', type=Path)
    parser.add_argument('--listings', action='store_true')
    args = parser.parse_args()
    decoder = Decoder(args.llvm)
    cpu = emulator(args.llvm, decoder)
    if args.listings:
        return check_listings(args.shaders, cpu)
    profiles = choose_profiles(args.shaders, 256)
    checked = Counter()
    covered = set()
    for sha, data, rec, profile in variants(args.shaders, profiles):
        words = memoryview(data).cast('H')
        for start in rec['labels']:
            pc = start // 2
            for i in range(8):
                if pc >= len(words):
                    break
                expected = original(cpu, profile, data[2*pc:2*pc+64])
                actual = decoder.decode(profile, words, pc, min(len(words), pc + 32))
                if actual != expected:
                    raise ValueError(f'{sha}/{profile} at {pc*2:#x}: {actual} != {expected}')
                checked[profile] += 1
                if actual is None:
                    break
                covered.add(actual[1])
                pc += actual[0] // 2
    print('Matched', dict(checked), len(covered), 'opcodes')
    manifest(args.shaders / 'agx3-verified.json', dict(reference=hex(START), checked=checked, opcodes=sorted(covered)))


if __name__ == '__main__':
    main()
