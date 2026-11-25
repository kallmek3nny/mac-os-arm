"""Verify read-only guest opens and descriptor behavior through compiled ARM64 code."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="file guest ", dir=args.image.parent) as directory:
        root = Path(directory) / "root"
        (root / "bin").mkdir(parents=True)
        (root / "data").mkdir()
        shutil.copyfile(args.image, root / "bin/file-read.arm64")
        source = root / "data/input.bin"

        def check(path, expected_exit, expected_stdout):
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "200000",
                 "/bin/file-read.arm64", path],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if result.returncode != expected_exit or result.stdout != expected_stdout or result.stderr:
                raise AssertionError(f"file guest {path}: {result.returncode}, "
                                     f"stdout bytes={len(result.stdout)}, stderr={result.stderr!r}")

        payload = bytes(range(256)) * 70 + b"\r\n\x1a\x00tail"
        source.write_bytes(payload)
        check("/data/../data/input.bin", 0, payload)
        if source.read_bytes() != payload:
            raise AssertionError("read-only guest changed source data")
        source.write_bytes(b"")
        check("data/input.bin", 0, b"")
        check("/data/missing", 2, b"")
        (Path(directory) / "outside.bin").write_bytes(b"outside")
        check("../outside.bin", 2, b"")
        if os.name != "nt":
            (root / "data/link").symlink_to((Path(directory) / "outside.bin").resolve())
            check("/data/link", 13, b"")
    print("compiled guest file read: passed")


if __name__ == "__main__":
    main()
