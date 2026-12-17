"""Exercise restart boundaries using the same journal and shard reader as the batch runner."""

import io
import struct
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools' / 'metal'))
import corpus
import landing
import recover
import signed_pass


class RestartTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.folder = self.path / 'bounded'
        self.folder.mkdir()
        self.rows = [(a, a + 4, f'fn_{a:x}', '', '[]') for a in range(0x1000, 0x1010, 4)]
        self.item = {'uuid': 'fixture', 'sha256': 'code'}
        self.table = {'table_sha256': 'calls'}
        self.key = recover.identity(self.item, self.table)
        self.args = SimpleNamespace(source='bounded', engine='fake', languages='fixture', prefix='calls',
                                    bounded=True, timeout=1, memory_mb=0, checkpoint_key=self.key)

    def frame(self, i):
        a, z, name, *_ = self.rows[i]
        record = f'// @function {a:x} {z:x} ok {name}  []\nvoid {name}() {{ if (1) {{}} return; }} \n\n'
        stream = io.BytesIO()
        recover.checkpoint(stream, record.encode())
        return stream.getvalue()

    def journal(self, data):
        journal = self.folder / f'000000-000004.{self.key}.test.pending'
        journal.write_bytes(data)
        return journal

    def test_interrupted_decompiler(self):
        def interrupted(*args):
            yield 0x1000, 'ok', 'void fn_1000() { return; }'
            yield 0x1004, 'error', 'decompiler error'
            raise InterruptedError

        with patch.object(recover, 'run_engine', interrupted), self.assertRaises(InterruptedError):
            recover.decompile(self.args, (self.path, self.rows, 0, 4))
        journal, = self.folder.glob('*.pending')
        # The inner closing brace must not be mistaken for a complete function.
        frame = self.frame(2)
        with journal.open('ab') as stream:
            stream.write(frame[:frame.index(b'} return')+1])
        saved = journal.read_bytes()
        self.assertEqual(recover.restore_pending(self.folder, self.rows, self.key), 2)
        self.assertEqual(recover.restore_pending(self.folder, self.rows, self.key), 0)
        jobs = list(recover.missing_intervals(self.path, self.rows, ['bounded'], 3))
        self.assertEqual(jobs, [(2, 3), (3, 4)])
        requested = []

        def resume(command, rows, *args):
            requested.append(command[-2:])
            for addr, _, name, *_ in rows:
                yield addr, 'ok', f'void {name}() {{ return; }}'

        with patch.object(recover, 'run_engine', resume):
            for first, stop in jobs:
                recover.decompile(self.args, (self.path, self.rows, first, stop))
        self.assertEqual(requested, [['2', '3'], ['3', '4']])
        records = [(a, s) for f in sorted(self.folder.glob('*.c')) for a, s, *_ in corpus.scan_shard(f, self.rows)]
        self.assertEqual(records, [(0x1000, 'ok'), (0x1004, 'error'), (0x1008, 'ok'), (0x100c, 'ok')])
        self.assertEqual(journal.read_bytes(), saved)
        self.assertEqual(list(recover.missing_intervals(self.path, self.rows, ['bounded'], 4)), [])

    def test_wrong_image_or_call_table(self):
        self.journal(self.frame(0) + self.frame(1)[:17])
        for item, table in [(dict(self.item, uuid='other'), self.table),
                            (dict(self.item, sha256='changed'), self.table),
                            (self.item, {'table_sha256': 'other'})]:
            self.assertEqual(recover.restore_pending(self.folder, self.rows, recover.identity(item, table)), 0)
        self.assertFalse(list(self.folder.glob('*.c')))
        self.assertEqual(recover.restore_pending(self.folder, self.rows, self.key), 1)

    def test_damaged_or_misplaced_record(self):
        for frame in [self.frame(1).replace(b'return', b'broken'), self.frame(2)]:
            with self.subTest(frame=frame):
                self.journal(self.frame(0) + frame)
                with self.assertRaises(ValueError):
                    recover.restore_pending(self.folder, self.rows, self.key)
                self.assertFalse(list(self.folder.glob('*.c')))

    def test_hole_inside_saved_prefix(self):
        self.journal(b''.join(self.frame(i) for i in range(4)))
        existing = self.folder / '000001-000003.c'
        original = b''.join(self.frame(i)[recover.FRAME.size:] for i in (1, 2))
        existing.write_bytes(original)
        self.assertEqual(recover.restore_pending(self.folder, self.rows, self.key), 2)
        self.assertEqual(existing.read_bytes(), original)
        self.assertEqual([f.name for f in sorted(self.folder.glob('*.c'))],
                         ['000000-000001.c', '000001-000003.c', '000003-000004.c'])

    def test_light_call_audit_is_bound_to_instruction_addresses(self):
        words = [0x94000001, 0xd503201f, 0xd73f0910, 0xd63f0000]
        head = '// WARNING: incomplete instruction flow, missing call sites 0x1008\n'
        report = '// ARM64 call audit: 1 direct, 2 indirect, 1 missing\n'
        row = (0x1000, 0x1010, 'test', '', '[]')
        self.assertEqual(recover.audit_light(head + report, words, row, 0x1000), [0x1008])
        for bad in [report, head + report * 2, head.replace('1008', '1004') + report,
                    head.replace('1008', '1010') + report, head + report.replace('2 indirect', '1 indirect')]:
            with self.assertRaises(ValueError):
                recover.audit_light(bad, words, row, 0x1000)
        file = self.path / 'bounded-light-signed' / '000000-000001.c'
        raw = b'// @function 1000 1010 ok test  []\n' + report.encode() + b'void test() { return; }\n'
        self.assertEqual(next(corpus.scan_records(file, raw, [row]))[1], 'partial')
        with self.assertRaises(ValueError):
            list(corpus.scan_records(file, raw.replace(report.encode(), b''), [row]))

    def test_sparse_client_audit_uses_image_base(self):
        self.args.source = 'bounded-light'
        self.args.light = True
        self.args.text_base = 0x1000
        self.args.words = [0xd503201f, 0xd503201f, 0x94000001, 0xd65f03c0]
        rows = [(0x1008, 0x1010, 'client', '', '[]')]
        body = '// ARM64 call audit: 1 direct, 0 indirect, 0 missing\nvoid client() { call(); }'
        with patch.object(recover, 'run_engine', return_value=iter([(0x1008, 'warning', body)])):
            recover.decompile(self.args, (self.path, rows, 0, 1))
        shard = self.path / self.args.source / '000000-000001.c'
        self.assertEqual(next(corpus.scan_shard(shard, rows))[:2], (0x1008, 'warning'))

    def test_cleanup_landing_pads(self):
        # Two different protected ranges may unwind to a shared landing pad.
        table = bytes.fromhex('ffff0108 00041000 08081000')
        self.assertEqual(landing.cleanup_ranges(table, 0x1000, 0x1020),
                         ([(0x1000, 0x1004, 0x1010), (0x1008, 0x1010, 0x1010)], len(table)))
        for bad in [table[:-1], table[:6]+b'\x20'+table[7:], table[:8]+b'\0'+table[9:],
                    table[:-1]+b'\x80', bytes.fromhex('ffff01808080808000')]:
            with self.assertRaises(ValueError):
                landing.cleanup_ranges(bad, 0x1000, 0x1020)
        handlers = set()
        typed = bytes.fromhex('ff9b10 0104 00041005 0000007d017d 00000000')
        self.assertEqual(landing.cleanup_ranges(typed, 0x1000, 0x1020, handlers)[0], [(0x1000, 0x1004, 0x1010)])
        self.assertEqual(handlers, {0x1000})
        with self.assertRaises(ValueError):
            landing.cleanup_ranges(typed[:-1]+b'\x01', 0x1000, 0x1020, set())

    def test_compact_unwind_index_does_not_cross_pages(self):
        header = struct.pack('<7I', 1, 0, 0, 0, 0, 28, 2)
        pages = struct.pack('<6I', 0x100, 0, 52, 0x200, 0, 60)
        self.assertEqual(landing.lsda_offsets(header + pages + struct.pack('<II', 0x180, 0x400)), {0x180: 0x400})
        with self.assertRaises(ValueError):
            landing.lsda_offsets(header + pages + struct.pack('<II', 0x200, 0x400))

    def test_signed_load_target_selection(self):
        # Actual LDURSB W8,[X21,#-33] followed by unsigned, X, vector and unrelated loads.
        self.assertTrue(signed_pass.affected([0x38ddf2a8], True))
        self.assertFalse(signed_pass.affected([0x385df2a8, 0x389df2a8, 0x3cdf02a8, 0xf9400021]))
        self.assertTrue(signed_pass.affected([0x79c00001]))
        self.assertFalse(signed_pass.affected([0x79c00001], True))


if __name__ == '__main__':
    unittest.main()
