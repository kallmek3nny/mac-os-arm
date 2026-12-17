"""Decode native AGX3 fields using the five profile tables in 26A428 GPUCompiler LLVM."""

import argparse
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import struct

from shaders import digest, manifest, save


LLVM_UUID = '7AD78BA7-F522-38D8-A917-65C4FE3AC590'
CONST_HASH = 'c1147f11424127dd77f5b056ff97ece386f006cc6597516f18d270f1b1250b11'
CONST = 0x252330920


class Decoder:
    """Reconstruction of libLLVM 0x250928054. The outputs precede MCInst conversion."""

    def __init__(self, llvm):
        self.data = (llvm / 'agx-tables/__const.bin').read_bytes()
        if digest(self.data) != CONST_HASH or json.loads((llvm / 'image.json').read_bytes())['uuid'] != LLVM_UUID:
            raise ValueError('wrong LLVM profile tables')
        self.words = memoryview(self.data).cast('I')
        self.halves = memoryview(self.data).cast('H')

    def vector(self, table, pool, bits, index, profile, array):
        mask = (1 << bits) - 1
        offset = self.words[(table - CONST) // 4 + index] & mask
        if offset == mask:
            return ()
        start = (pool - CONST) // array.itemsize + offset
        offset, length = array[start + profile * 2:start + profile * 2 + 2]
        start += 10 + offset
        return array[start:start + length]

    @lru_cache(None)
    def edge(self, profile, key):
        code = self.words[(0x254b3f958 - CONST) // 4 + key]
        start = 0x254b3dae8 - CONST + (code & 0x1fff)
        end = start + (code >> 13) if code & 0x1fff != 0x1fff else start
        parts = []
        constant = 0
        while start < end:
            mode, shift, low, width = self.data[start:start+4]
            if mode == 0:
                parts.append((self.data[start+4], low, (1 << width) - 1, shift))
                start += 5
            elif mode == 1:
                constant |= width << shift
                start += 4
            else:
                raise ValueError(f'unknown selector operation {mode}')
        entries = self.vector(0x2550f4cb8, 0x254b84c54, 21, key, profile, self.words)
        mapping = {}
        i = 0
        while i < len(entries):
            count = entries[i]
            for k, v in enumerate(entries[i+1:i+1+count]):
                if v:
                    mapping[k] = v
            i += count + 1
        if i != len(entries) or start != end:
            raise ValueError('misaligned edge program')
        return parts, constant, mapping

    @lru_cache(None)
    def node(self, profile, index):
        edges = [self.edge(profile, key) for key in self.vector(
            0x2548d3050, 0x254748c60, 19, index, profile, self.words)]
        outputs = self.vector(0x255145b64, 0x255139fb4, 15, index, profile, self.halves)
        constants = self.vector(0x25557cb80, 0x2553b05fc, 20, index, profile, self.halves)
        fields = self.vector(0x255800200, 0x2557e7618, 17, index, profile, memoryview(self.data))
        if len(outputs) % 3 or len(constants) % 3:
            raise ValueError('incomplete result tuple')
        actions = []
        for i in range(0, len(constants), 3):
            field, low, high = constants[i:i+3]
            actions.append((field, -1, low | high << 32, 0, (1 << 64) - 1))
        i = 0
        while i < len(fields):
            field, mode, shift, low, width = fields[i:i+5]
            if mode == 0:
                actions.append((field, fields[i+5], low, shift, (1 << width) - 1))
                i += 6
            elif mode == 1:
                actions.append((field, -1, width, shift, (1 << low) - 1))
                i += 5
            else:
                raise ValueError(f'unknown field operation {mode}')
        return edges, list(zip(outputs[::3], outputs[1::3], outputs[2::3])), actions

    def decode(self, profile, words, pc, end):
        if not 0 <= profile < 5:
            raise ValueError('invalid decoder profile')
        pending = [1]
        fields, masks = {}, {}
        size = opcode = aux = 0
        while pending:
            edges, outputs, actions = self.node(profile, pending.pop())
            for parts, key, choices in reversed(edges):
                for pos, low, mask, shift in parts:
                    if pc + pos >= end:
                        return None
                    key |= ((words[pc + pos] >> low) & mask) << shift
                child = choices.get(key)
                if not child:
                    return None
                pending.append(child)
            for kind, lo, hi in outputs:
                if kind == 2:
                    size = lo | hi << 32
                elif kind == 3:
                    aux = lo
                else:
                    opcode = lo
            for field, pos, low, shift, mask in actions:
                if pos < 0:
                    value = low << shift
                else:
                    if pc + pos >= end:
                        return None
                    value = ((words[pc + pos] >> low) & mask) << shift
                old = fields.get(field, 0)
                mask <<= shift
                if (old ^ value) & masks.get(field, 0) & mask:
                    return None
                fields[field] = old | value
                masks[field] = mask | masks.get(field, 0)
        if not size or size % 2 or pc + size // 2 > end:
            return None
        return size, opcode, aux, fields


def corpus(root):
    objects = json.loads((root / 'objects.json').read_bytes())
    unique = {}
    for lib in objects['libraries'].values():
        for obj in lib['objects']:
            sha = obj['sha256']
            record = unique.setdefault(sha, dict(names=set(), subtypes=set(), labels=set()))
            record['names'].add(obj['name'])
            record['subtypes'].add(obj['subtype'])
            record['labels'].update(obj['symbols'].values())
    for sha, rec in unique.items():
        data = (root / 'agx' / (sha + '.bin')).read_bytes()
        if digest(data) != sha or len(data) % 2 or any(x % 2 for x in rec['labels']):
            raise ValueError(f'invalid AGX stream {sha}')
        yield sha, data, {k: sorted(v) for k, v in rec.items()}


def profile_scan(decoder, data, labels, sample):
    words = memoryview(data).cast('H')
    result = []
    for profile in range(5):
        score = Counter()
        for start, stop in zip(labels, labels[1:] + [len(data)]):
            pc = start // 2
            end = stop // 2
            while pc < end and pc * 2 - start < sample:
                row = decoder.decode(profile, words, pc, end)
                if row is None:
                    score['failures'] += 1
                    break
                size, opcode, aux, fields = row
                score['bytes'] += size
                score['instructions'] += 1
                pc += size // 2
        result.append(dict(score))
    return result


def choose_profiles(root, sample):
    report = json.loads((root / f'profiles-{sample}.json').read_bytes())
    if report['llvm'] != LLVM_UUID:
        raise ValueError('wrong LLVM decoder for profile scores')
    profiles = {}
    for sub, scores in report['subtypes'].items():
        profiles[sub], = [i for i, s in enumerate(scores) if s.get('bytes') and not s.get('failures')]
    return profiles


def variants(root, profiles):
    for sha, data, record in corpus(root):
        for profile in sorted({profiles[sub] for sub in record['subtypes']}):
            subs = [s for s in record['subtypes'] if profiles[s] == profile]
            yield sha, data, dict(record, subtypes=subs), profile


def export(decoder, root, sample):
    profiles = choose_profiles(root, sample)
    results, totals, opcodes = {}, Counter(), Counter()
    for sha, data, record, profile in variants(root, profiles):
        words = memoryview(data).cast('H')
        lines = []
        counts = Counter()
        labels = record['labels']
        if labels[0] != 0:
            raise ValueError('unlabelled prefix')
        for start, stop in zip(labels, labels[1:] + [len(data)]):
            pc, end = start // 2, stop // 2
            while pc < end:
                decoded = decoder.decode(profile, words, pc, end)
                if decoded is None:
                    size, text = 2, '.short'
                    counts['unresolved_words'] += 1
                else:
                    size, op, aux, fields = decoded
                    opcodes[op] += 1
                    counts['instructions'] += 1
                    counts['decoded_bytes'] += size
                    values = ' '.join(f'{k}={v:x}' for k, v in sorted(fields.items()))
                    text = f'op{op} aux{aux} {values}'
                offset = 2 * pc
                lines.append(f'{offset:06x} {data[offset:offset+size].hex()} {text}\n')
                pc += size // 2
        if counts['decoded_bytes'] + 2 * counts['unresolved_words'] != len(data):
            raise ValueError(f'incomplete output for {sha}')
        raw = ''.join(lines).encode()
        key = f'{sha}-{profile}'
        save(root / 'agx3' / (key + '.asm'), raw)
        results[key] = dict(**record, **counts, profile=profile, sha256=sha, asm_sha256=digest(raw))
        totals.update(counts)
        totals['complete_streams'] += not counts['unresolved_words']
    manifest(root / 'agx3.json', dict(llvm=LLVM_UUID, table_sha256=CONST_HASH, profiles=profiles,
                                     counts=totals, opcodes=opcodes, payloads=results))
    print('AGX3', len(results), dict(totals), len(opcodes), 'opcodes')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('llvm', type=Path)
    parser.add_argument('shaders', type=Path)
    parser.add_argument('--sample', type=int, default=256)
    parser.add_argument('--export', action='store_true')
    args = parser.parse_args()
    decoder = Decoder(args.llvm)
    if args.export:
        return export(decoder, args.shaders, args.sample)
    by_subtype, records = {}, {}
    for sha, data, record in corpus(args.shaders):
        scores = profile_scan(decoder, data, record['labels'], args.sample)
        records[sha] = dict(**record, scores=scores)
        for sub in record['subtypes']:
            totals = by_subtype.setdefault(sub, [Counter() for _ in range(5)])
            for i, score in enumerate(scores):
                totals[i].update(score)
    manifest(args.shaders / f'profiles-{args.sample}.json', dict(llvm=LLVM_UUID, subtypes=by_subtype, records=records))
    for sub, scores in sorted(by_subtype.items()):
        print(sub, [(s['bytes'], s['failures']) for s in scores])


if __name__ == '__main__':
    main()
