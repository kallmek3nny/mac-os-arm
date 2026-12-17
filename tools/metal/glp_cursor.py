"""Recover glpMakeMutableValue's Apple ARM64 variadic cursor and check its conversion loops."""

import argparse
import json
from pathlib import Path
import struct

import unicorn as uc
from unicorn import arm64_const as arm

from calls import branch_target
from corpus import scan_shard, verify_inputs
from recover import audit_light, checked_table
from shaders import digest, manifest, save


FUNCTIONS = {
    0x20e76cee4: ('060aa1a5c2927082131343d858915f61d720358dbd392479ce376d0cba5d5569', 0x20e7f1001, 0x279308d08),
    0x2b3be932c: ('09059e319f0624cf78e081793472d79e03140259d37b2b16f3d343d08e9812b5', 0x2b3c6cbe8, 0x2d04c5f50),
}


def check_loop(code, addr):
    vm = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    vm.mem_map(addr & ~4095, 8192)
    vm.mem_write(addr, code)
    vm.mem_map(0x100000, 0x4000)
    pointer, frame, dest = 0x101000, 0x100f00, 0x102000
    sentinel = b'\xa5' * 64
    probes = 0
    for kind in [1, 5, 9, 36, 62, 0, 10, 63]:
        for n in range(5):
            floats = (-0.0, 3.25, 1/3, -1234.125)
            integers = (0, 1, 0xffffffff, 0x80000000)
            incoming = (struct.pack('<4d', *floats) if kind in (1, 62) else
                        b''.join(struct.pack('<II', v, 0xcdcdcdcd) for v in integers))
            vm.mem_write(pointer, incoming)
            vm.mem_write(dest, sentinel)
            vm.reg_write(arm.UC_ARM64_REG_X29, frame)
            vm.reg_write(arm.UC_ARM64_REG_X21, n)
            vm.reg_write(arm.UC_ARM64_REG_X22, kind)
            vm.reg_write(arm.UC_ARM64_REG_X26, dest)
            vm.mem_write(frame-0x50, struct.pack('<Q', pointer))
            known = kind in (1, 5, 9, 36, 62)
            end = addr + (0x240 if known else 0x28c)
            vm.emu_start(addr+0x118, end, count=128)
            if kind in (1, 62):
                expected = struct.pack('<' + ('f' if kind == 1 else 'd')*n, *floats[:n])
            elif known:
                expected = b''.join(struct.pack('<I', int(bool(v)) if kind == 9 else v) for v in integers[:n])
            else:
                expected = b''
            cursor, = struct.unpack('<Q', vm.mem_read(frame-0x50, 8))
            if (vm.reg_read(arm.UC_ARM64_REG_PC) != end or cursor != pointer + (n*8 if known else 0) or
                    vm.mem_read(dest, 64) != expected + sentinel[len(expected):]):
                raise ValueError(f'conversion mismatch for kind {kind}, count {n}')
            probes += 1
    return probes


def reconstruct(root, item, cache_uuid):
    path = root/item['directory']
    rows = verify_inputs(path, item)
    n, = [i for i, row in enumerate(rows) if row[0] in FUNCTIONS]
    a, z, name, *rest = rows[n]
    output = path/'bounded-cursor'/f'{n:06}-{n+1:06}.c'
    if output.is_file():
        [(address, state, _, _, sha, _)] = scan_shard(output, rows)
        if address != a or state != 'warning' or sha.hex() != json.loads(output.with_suffix('.json').read_bytes())['body_sha256']:
            raise ValueError('invalid prior cursor output')
        return
    expected, tag, helper = FUNCTIONS[a]
    text = (path/'text.bin').read_bytes()
    base = rows[0][0]
    code = text[a-base:z-base]
    if digest(code) != expected:
        raise ValueError('changed GLP implementation')
    table = checked_table(path, item, 'calls')
    source = path/'bounded-light-signed'/output.name
    [(address, state, offset, size, original, _)] = scan_shard(source, rows)
    raw = source.read_bytes()[offset:offset+size].decode()
    if (address != a or state != 'partial' or raw.count('BADSPACEBASE') != 1 or
            audit_light(raw, memoryview(text).cast('I'), rows[n], base)):
        raise ValueError('unexpected cursor or call coverage')
    calls = {hex(a+i*4): hex(branch_target(a+i*4, word)) for i, word in enumerate(memoryview(code).cast('I'))
             if word >> 26 == 37}
    if table['noreturn'][calls[hex(z-4)]] != '___stack_chk_fail' or table['noreturn'][calls[hex(z-8)]] != '_abort':
        raise ValueError('unexpected terminal calls')
    probes = check_loop(code, a)
    body = f'''// WARNING: Manual reconstruction. incoming_sp represents variadic slots at entry.
// Allocator and dynamic stack helper signatures inferred. Type IDs follow the recorded switch.
// The five loops were checked against the original ARM64 instructions at {a+0x118:#x}.
uint8_t *{name}(Allocator *allocator, Type *type, uint32_t initialize, const uint8_t *incoming_sp)
{{
  uint64_t guard = read_stack_guard();
  uint32_t count = glpTypeSizeGetSize(glpABIGetTypeSize(0, type, 0));
  uint8_t *result = authenticated_call(allocator->allocate, allocator->context, 16ULL * count, {tag:#x});
  platform_bzero(result, 16ULL * count);
  if (initialize) {{
    uint64_t bytes = 4ULL * count;
    authenticated_stack_helper({helper:#x}, &bytes);  // x1 on return supplies the allocation length
    uint32_t *types = stack_alloc((bytes + 15) & 0x7fffffff0ULL);
    platform_bzero(types, bytes);
    glpTypeGetAppleVec4Types(type, types, 1, 0, 0, 0, 0, 0, 0);
    const uint8_t *cursor = incoming_sp;
    for (uint32_t i = 0; i < count; i++) {{
      uint32_t kind = glpPrimitiveTypeGetScalarType(types[i]);
      uint32_t components = glpPrimitiveTypeGetScalarCount(types[i]);
      glpPrimitiveTypeGetBytesPerComponent(types[i]);
      uint8_t *dst = result + 16ULL * i;
      if (kind != 1 && kind != 5 && kind != 9 && kind != 36 && kind != 62) abort();
      for (uint32_t j = 0; j < components; j++, cursor += 8) {{
        switch (kind) {{
          case 1:  ((float *)dst)[j] = (float)*(const double *)cursor; break;
          case 5: case 36: ((uint32_t *)dst)[j] = *(const uint32_t *)cursor; break;
          case 9:  ((uint32_t *)dst)[j] = *(const uint32_t *)cursor != 0; break;
          case 62: ((double *)dst)[j] = *(const double *)cursor; break;
        }}
      }}
    }}
    restore_stack();
  }}
  if (read_stack_guard() != guard) stack_chk_fail();
  return result;
}}'''.encode()
    proof = dict(uuid=item['uuid'], cache_uuid=cache_uuid, sha256=item['sha256'], ordinal=n, function=hex(a),
                 code_sha256=expected, original_body_sha256=original.hex(), body_sha256=digest(body),
                 source=output.parent.name, calls=calls, indirect_calls=[hex(a+0x68), hex(a+0x98)],
                 conversions=probes, cursor_increments=[hex(a+x) for x in (0x148, 0x190, 0x1c0, 0x1f0, 0x220)])
    manifest(output.with_suffix('.json'), proof)
    save(output, (f'// @function {a:x} {z:x} warning {name} ' + ' '.join(rest) + '\n').encode()+body+b'\n\n')
    print(path.name, n, probes, 'ARM64 loop probes')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    inventory = json.loads((args.root/'inventory.json').read_bytes())
    for item in inventory['components']:
        if item['directory'].startswith('libGLProgrammability.dylib-'):
            reconstruct(args.root, item, inventory['cache_uuid'])


if __name__ == '__main__':
    main()
