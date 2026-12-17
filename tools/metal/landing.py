"""Read cleanup ranges from the Mach-O compact unwind index and the Itanium LSDA."""

import struct


def lsda_offsets(unwind):
    if len(unwind) < 28:
        raise ValueError('truncated compact unwind header')
    version, _, _, _, _, offset, count = struct.unpack_from('<7I', unwind)
    end = offset + count * 12
    if version != 1 or count < 2 or offset < 28 or end > len(unwind):
        raise ValueError('invalid compact unwind index')
    pages = list(struct.iter_unpack('<III', unwind[offset:end]))
    result = {}
    for (start, _, lo), (stop, _, hi) in zip(pages, pages[1:]):
        if not start < stop or not end <= lo <= hi <= len(unwind) or (hi-lo) % 8:
            raise ValueError('invalid LSDA bounds')
        for addr, lsda in struct.iter_unpack('<II', unwind[lo:hi]):
            if not start <= addr < stop or addr in result:
                raise ValueError('invalid LSDA owner')
            result[addr] = lsda
    return result


def cleanup_ranges(raw, first, stop, handlers=None):
    # No LPStart. Protected ranges and landing pads are relative to the function.
    if raw[:2] not in (b'\xff\xff', b'\xff\x9b'):
        raise ValueError('unsupported LSDA encodings')
    cursor = 2
    limit = len(raw)

    def uleb():
        nonlocal cursor
        value = 0
        for shift in range(0, 32, 7):
            if cursor >= limit:
                raise ValueError('truncated LSDA integer')
            byte = raw[cursor]
            cursor += 1
            value |= (byte & 127) << shift
            if byte < 128 and value < 1 << 32:
                return value
        raise ValueError('oversized LSDA integer')

    types = None
    if raw[1] == 0x9b:
        distance = uleb()
        types = cursor + distance
        if types > len(raw) or handlers is None:
            raise ValueError('missing exception type table')
    if raw[cursor:cursor+1] != b'\x01':
        raise ValueError('expected unsigned LEB128 call sites')
    cursor += 1
    size = uleb()
    if size > limit - cursor:
        raise ValueError('truncated LSDA call-site table')
    limit = cursor + size
    if types and (types-limit < 10 or raw[limit:limit+6] != b'\0\0\0\x7d\x01\x7d' or
                  any(raw[limit+6:types])):
        raise ValueError('expected catch-all with cleanup chain and null type')
    previous = first
    ranges = []
    while cursor < limit:
        start = first + uleb()
        end = start + uleb()
        pad, action = uleb(), uleb()
        if (not previous <= start < end <= stop or (start | end | pad) & 3 or
                first + pad >= stop or (action and (not types or action != 5 or not pad))):
            raise ValueError('invalid cleanup range, pad, or action')
        if action:
            handlers.add(start)
        if pad:
            ranges.append((start, end, first + pad))
        previous = end
    if not ranges:
        raise ValueError('no cleanup landing pads')
    return ranges, types or limit


def read_cleanup(image, first, stop, handlers=None):
    unwind = image.section('__unwind_info')
    exceptions = image.section('__gcc_except_tab')
    if not unwind or not exceptions:
        raise ValueError('no compact unwind or exception section')
    offsets = lsda_offsets(image.read_vm(unwind.addr, unwind.size))
    address = image.base + offsets[first-image.base]
    end = min((image.base + v for v in offsets.values() if image.base + v > address),
              default=exceptions.addr + exceptions.size)
    if not exceptions.addr <= address < end <= exceptions.addr + exceptions.size:
        raise ValueError('LSDA outside exception section')
    raw = image.read_vm(address, end-address)
    ranges, size = cleanup_ranges(raw, first, stop, handlers)
    return address, raw[:size], ranges
