"""Recover QuartzCore's mixed vector/stack SDF highlight emitter and probe both rendering paths."""

import argparse
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import struct
import sys
import uuid

import unicorn as uc
from unicorn import arm64_const as arm

from calls import branch_target
from corpus import scan_shard, verify_inputs
from recover import checked_table
from shaders import digest, manifest, save


IMAGE = '216F70F6-AEF9-3D60-942B-F64C636DEF69'
START = 0x18b2e8358
HASH = 'a4ab14dc6f4babcaff0fb81f116c73c02f56eb70f308e4bbe210f3b0ba112b7c'
LIMITS = 0x18b3eed80
GUARD = 0x1e02205c0
CALLS = {0x108: 'emit_sdf_bounds', 0x118: 'bind_filter_surface', 0x144: 'ClippedArray5start',
         0x178: 'next_rect', 0x1c4: 'array_flush', 0x20c: 'array_rect', 0x25c: 'unbind_surface',
         0x2a8: 'stack_chk_fail'}


def check_calls(path, code):
    labels = {}
    with (path/'calls-v2.tsv').open(encoding='utf-8') as f:
        next(f)
        for line in f:
            address, _, name, *_ = line.rstrip().split('\t')
            labels[int(address, 16)] = name
    result = {}
    for i, word in enumerate(memoryview(code).cast('I')):
        if word >> 26 != 37 and i*4 != 0x108:
            continue
        pc = START + 4*i
        target = branch_target(pc, word)
        if word >> 26 != (5 if i*4 == 0x108 else 37) or CALLS[i*4] not in labels[target]:
            raise ValueError(f'unexpected QuartzCore call at {pc:#x}')
        result[hex(pc)] = dict(target=hex(target), name=labels[target])
    if len(result) != len(CALLS):
        raise ValueError('incomplete QuartzCore call map')
    return result


def probes(code, limits):
    # The original code executes up to each authenticated exit. Intercept
    # external calls, observing their arguments and modeling only their outputs.
    vm = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    for pc, payload in [(START, code), (LIMITS, limits), (GUARD, struct.pack('<Q', 0x100000))]:
        vm.mem_map(pc & ~4095, 4096)
        vm.mem_write(pc, payload)
    vm.mem_map(0x100000, 0x10000)
    ctx, surface, state, vertices, sp = 0x101000, 0x102000, 0x103000, 0x104000, 0x10e000
    x = lambda n: vm.reg_read(arm.UC_ARM64_REG_X0+n)
    s = lambda n: struct.unpack('<f', struct.pack('<I', vm.reg_read(arm.UC_ARM64_REG_S0+n)))[0]
    read = lambda addr, fmt: struct.unpack('<'+fmt, vm.mem_read(addr, struct.calcsize('<'+fmt)))
    def write(addr, fmt, *values):
        vm.mem_write(addr, struct.pack('<'+fmt, *values))

    def require(value, what):
        if not value:
            raise ValueError(f'QuartzCore probe mismatch: {what}')

    def intercept(cpu, pc, size, events):
        offset = pc-START
        if offset in (0xf8, 0x2a4, 0x2a8):
            events.append(offset)
            cpu.emu_stop()
            return
        if offset not in CALLS:
            return
        events.append(offset)
        if offset == 0x178:
            cpu.reg_write(arm.UC_ARM64_REG_W0, int(events.count(offset) <= rects))
        elif offset == 0x118:
            require((x(0), x(1), x(2), s(0)) == (ctx, surface, 0, scale), 'bind arguments')
        elif offset == 0x20c:
            require(tuple(s(i) for i in range(4)) == tuple(v*scale for v in (-2, 3, 5, 14)), 'rectangle')
            write(ctx+0x98, 'Q', 4)
        elif offset == 0x25c:
            require((x(0), x(1), x(2)) == (ctx, surface, 0), 'unbind arguments')
        cpu.reg_write(arm.UC_ARM64_REG_LR, pc+4)
        cpu.reg_write(arm.UC_ARM64_REG_PC, pc+4)

    events = []
    vm.hook_add(uc.UC_HOOK_CODE, intercept, events, begin=START, end=START+len(code)-4)
    counts = Counter()
    for scale in (0.5, 1.0, 2.0):
        for layer, rects in ((1, 0), (0, 0), (0, 1)):
            for mode, used, capacity, count, maximum in ((0, 0, 0, 0, 4), (0, 3, 7, 0, 4),
                    (1, 3, 7, 0, 4), (1, 3, 9, 0, 4), (0, 0, 0, 1, 4)):
                for bound in (False, True):
                    events.clear()
                    vm.mem_write(ctx, bytes(0x4000))
                    write(ctx+0x10, 'Q', state)
                    write(ctx+0x74, 'I', mode)
                    write(ctx+0x80, '5Q', used, capacity, vertices, count, maximum)
                    write(ctx+0x2d8, 'Q', state)
                    write(ctx+0x2e8, 'Q', surface if bound else 0)
                    write(surface+0x38, '4i', -2, 3, 7, 11)
                    write(sp, '16f', *range(6, 19), scale, 20, 21)
                    for n, value in enumerate((ctx, surface, layer, int(bound))):
                        vm.reg_write(arm.UC_ARM64_REG_X0+n, value)
                    for n in range(5):
                        vm.reg_write(arm.UC_ARM64_REG_S0+n, int.from_bytes(struct.pack('<f', n+1), 'little'))
                    vm.reg_write(arm.UC_ARM64_REG_SP, sp)
                    vm.emu_start(START, START+len(code), count=512)
                    require(read(ctx+0xb0, '16f') == (*range(1, 6), *range(10, 15), 21, 20, int(bound), 0, 0, 0), 'parameters')
                    require(read(ctx+0x100, '4f') == (6, 7, 8, 9) and read(ctx+0x150, '4f') == (15, 16, 17, 18), 'vectors')
                    require(vm.reg_read(arm.UC_ARM64_REG_SP) == sp, 'stack restoration')
                    if layer:
                        require(events == [0xf8] and (x(0), x(1), x(2), x(3)) == (ctx, layer, 0, 1), 'layer path')
                        require([s(n) for n in range(8)] == [4096, 1, 0, 0, 0, 0, 0, 0], 'bounds arguments')
                        counts['layer'] += 1
                    else:
                        flush = count+4 > maximum or (capacity and used+(4 if mode == 0 else 6) > capacity)
                        expected = [0x118, 0x144, 0x178]
                        if rects:
                            expected += ([0x1c4] if flush else []) + [0x20c, 0x178]
                            require(read(vertices+0x40, '2f') == (7, 0) and read(vertices+0x70, '2f') == (7, 11)
                                    and read(vertices+0xa0, '2f') == (0, 11), 'vertex coordinates')
                            if flush:
                                require(read(ctx+0x78, '3Q') == (ctx+0x678, 0, 512), 'array reset')
                                counts['flush'] += 1
                        expected += ([] if bound else [0x25c]) + [0x2a4]
                        require(events == expected and read(state+0x10, 'B') == (0,), 'surface call order')
                        counts['surface'] += 1
    return dict(counts)


BODY = '''// WARNING: Manual reconstruction. Stack offsets are relative to incoming SP.
// External render helpers were intercepted in the probes. Context fields use byte offsets.
void emit_sdf_key_fill_highlight_simple(Context *c, Surface *surface, const Layer *layer,
    uint32_t enabled, float s0, float s1, float s2, float s3, float s4, const uint8_t *args)
{
  uint64_t guard = read_stack_guard();
  store8(load64(c+0x10)+0x10, 0x43);
  store_floats(c+0xb0, s0, s1, s2, s3, s4);
  copy_bytes(c+0xc4, args+0x10, 16);
  store_floats(c+0xd4, f32_at(args+0x20), f32_at(args+0x3c), f32_at(args+0x38), float(enabled));
  zero_bytes(c+0xe4, 12);
  copy_bytes(c+0x100, args, 16);
  copy_bytes(c+0x150, args+0x24, 16);
  if (layer) {
    if (read_stack_guard() != guard) stack_chk_fail();
    return emit_sdf_bounds(c, layer, 4096.0f, 1.0f, NULL, 0, 0, vec2(0), true, 0, vec2(0));
  }
  float scale = f32_at(args+0x34);
  bind_filter_surface(c, surface, scale, 0);
  ClippedArray clips = {c, load64(load64(c+0x2d8)+8)};
  store16(&clips+0x20, 0x100);
  clips.start();
  Bounds bounds = {};
  while (clips.next_rect(bounds)) {
    uint64_t required = load32(c+0x74) ? 6 : 4;
    uint64_t capacity = load64(c+0x88);
    if (load64(c+0x98)+4 > load64(c+0xa0) || (capacity && load64(c+0x80)+required > capacity)) {
      store16(c+0x631, load16(c+0x631) | 0x20);
      c->array_flush();
      store64(c+0x98, 0);
      store64(c+0x78, c+0x678);
      store64(c+0x80, 0);
      store64(c+0x88, 512);
    }
    int32_t x = i32_at(surface+0x38), y = i32_at(surface+0x3c);
    int32_t w = i32_at(surface+0x40), h = i32_at(surface+0x44);
    c->array_rect(scale*x, scale*y, scale*i32(x+w), scale*i32(y+h));
    uint8_t *quad = load64(c+0x90) + 48*(load64(c+0x98)-4);
    w = i32_at(surface+0x40); h = i32_at(surface+0x44);
    store_floats(quad+0x10, 0, 0);
    store_floats(quad+0x40, float(w), 0);
    store_floats(quad+0x70, float(w), float(h));
    store_floats(quad+0xa0, 0, float(h));
  }
  if (load64(c+0x2e8) != surface) c->unbind_surface(surface, 0);
  store8(load64(c+0x10)+0x10, 0);
  store8(load64(c+0x10)+0x13, 0);
  if (read_stack_guard() != guard) stack_chk_fail();
}'''.encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--tools', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.tools.resolve()))
    from dyldcache import CacheSet
    inventory = json.loads((args.root/'inventory.json').read_bytes())
    item, = [v for v in inventory['components'] if v['uuid'] == IMAGE]
    path = args.root/item['directory']
    rows = verify_inputs(path, item)
    n, = [i for i, row in enumerate(rows) if row[0] == START]
    a, z, *meta = rows[n]
    output = path/'bounded-quartz'/f'{n:06}-{n+1:06}.c'
    table = checked_table(path, item, 'calls-v2')
    with closing(CacheSet(args.cache.parent, args.cache.name)) as cache:
        image, = [x for x in cache.images() if x.uuid == IMAGE]
        code = image.read_vm(a, z-a)
        limits = image.read_vm(LIMITS, 16)
        if (str(uuid.UUID(bytes=cache.main.uuid)) != inventory['cache_uuid'] or digest(code) != HASH or
                code != (path/'text.bin').read_bytes()[a-rows[0][0]:z-rows[0][0]] or
                struct.unpack('<QQ', limits) != (0, 512)):
            raise ValueError('unexpected QuartzCore bytes')
    calls = check_calls(path, code)
    checks = probes(code, limits)
    proof = dict(uuid=IMAGE, cache_uuid=inventory['cache_uuid'], sha256=item['sha256'], ordinal=n,
                 function=hex(a), source=output.parent.name, code_sha256=HASH, body_sha256=digest(BODY),
                 table_sha256=table['table_sha256'], calls=calls, probes=checks,
                 constants={hex(LIMITS): limits.hex()}, intercepted_exits=['autibsp', 'retab'])
    manifest(output.with_suffix('.json'), proof)
    save(output, (f'// @function {a:x} {z:x} warning ' + ' '.join(meta) + '\n').encode()+BODY+b'\n\n')
    [(addr, state, _, _, sha, _)] = scan_shard(output, rows)
    if (addr, state, sha.hex()) != (a, 'warning', proof['body_sha256']):
        raise ValueError('saved QuartzCore body mismatch')
    print(output, checks)


if __name__ == '__main__':
    main()
