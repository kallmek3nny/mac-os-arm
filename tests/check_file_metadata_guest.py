"""Check native access probes, file timestamps and retained metadata handles."""

import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time


def stamp(record, offset):
    seconds, nanos = struct.unpack_from("<qq", record, offset)
    if not 0 <= nanos < 1_000_000_000:
        raise AssertionError("invalid Darwin stat64 nanoseconds")
    return seconds * 1_000_000_000 + nanos


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    args = parser.parse_args()
    initial = (1_500_000_222_123456000, 1_600_000_111_456789000)
    directory_initial = (1_450_000_111_234567000, 1_550_000_222_345678000)
    retained = (1_111_111_111_222333000, 2_222_222_222_333444000)
    replacement = (1_333_333_333_444555000, 2_333_333_333_555666000)
    directory_final = (1_222_222_222_666777000, 2_444_444_444_777888000)
    with tempfile.TemporaryDirectory(prefix="file metadata guest ", dir=args.image.parent) as directory:
        workspace = Path(directory)
        for mode in ("read", "write", "now"):
            root = workspace / mode
            (root / "bin").mkdir(parents=True)
            work = root / "work"
            (work / "dir").mkdir(parents=True)
            data = work / "dir/data"
            data.write_bytes(b"original")
            data.chmod(0o755)
            os.link(data, work / "alias")
            locked = work / "locked"
            locked.write_bytes(b"locked")
            locked.chmod(0o444)
            shutil.copyfile(args.image, root / "bin/file-metadata.arm64")
            outside = workspace / f"outside-{mode}"
            outside.write_bytes(b"outside")
            links = True
            try:
                (work / "link").symlink_to("dir/data")
            except OSError as error:
                if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                    raise
                links = False
            if links:
                (work / "dangling").symlink_to("missing")
                (work / "cycle").symlink_to("cycle")
                (work / "dir-link").symlink_to("dir", target_is_directory=True)
                (work / "outside").symlink_to(outside.resolve())
            os.utime(data, ns=initial)
            os.utime(work / "dir", ns=directory_initial)
            initial_stat = data.stat()
            birth = getattr(initial_stat, "st_birthtime_ns", None)
            birth_tolerance = 0
            if birth is None:
                birth = round(getattr(initial_stat, "st_birthtime", 0) * 1_000_000_000)
                birth_tolerance = 1000 if hasattr(initial_stat, "st_birthtime") else 0
            flags = ["--writable-files"] if mode != "read" else []
            before = time.time_ns()
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "1000000", *flags,
                 "/bin/file-metadata.arm64", "/work/dir/data", mode, "1" if os.access(locked, os.W_OK) else "0",
                 "links" if links else "basic", "windows" if os.name == "nt" else "posix"],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            after = time.time_ns()
            expected_size = 432 if mode == "write" else 288
            if result.returncode != 0 or result.stderr or len(result.stdout) != expected_size:
                raise AssertionError(f"file metadata failed ({mode}, links={links}): rc={result.returncode}, "
                                     f"stdout={len(result.stdout)}, stderr={result.stderr!r}")
            records = [result.stdout[i:i + 144] for i in range(0, expected_size, 144)]
            for record in records:
                for offset in (32, 48, 64, 80):
                    stamp(record, offset)
                if stamp(record, 64) == 0:
                    raise AssertionError("native change time was replaced by synthetic zero metadata")
            if abs(stamp(records[0], 80) - birth) > birth_tolerance:
                raise AssertionError("timestamp update changed file birth time")
            if mode == "now":
                for record in records:
                    if not all(before - 1_000_000_000 <= stamp(record, offset) <= after + 1_000_000_000 for offset in (32, 48)):
                        raise AssertionError("null timeval request did not use current native time")
            else:
                expected = (retained, replacement, directory_final) if mode == "write" else (initial, directory_initial)
                for record, times in zip(records, expected):
                    if (stamp(record, 32), stamp(record, 48)) != times:
                        raise AssertionError("Darwin stat64 did not preserve exact native access/modification times")
            final_file = work / "moved/data" if mode == "write" else data
            actual = final_file.stat()
            actual_dir = final_file.parent.stat()
            file_record = records[1] if mode == "write" else records[0]
            if (actual.st_atime_ns, actual.st_mtime_ns) != (stamp(file_record, 32), stamp(file_record, 48)):
                raise AssertionError("native file timestamps differ from guest metadata")
            if (actual_dir.st_atime_ns, actual_dir.st_mtime_ns) != (stamp(records[-1], 32), stamp(records[-1], 48)):
                raise AssertionError("native directory timestamps differ from guest metadata")
            if final_file.read_bytes() != (b"replacement" if mode == "write" else b"original") or outside.read_bytes() != b"outside":
                raise AssertionError("metadata operations changed file bytes")
            if mode == "write" and ((work / "dir").exists() or (work / "alias").exists()):
                raise AssertionError("retained timestamp update recreated a retired pathname")
            locked.chmod(0o600)
    print("compiled file metadata: access, native timestamps, readonly descriptors and retained-handle cases passed")


if __name__ == "__main__":
    main()
