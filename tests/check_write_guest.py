"""Verify opt-in guest file creation, editing, append and durability operations."""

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
    with tempfile.TemporaryDirectory(prefix="write guest ", dir=args.image.parent) as directory:
        workspace = Path(directory)
        root = workspace / "root"
        (root / "bin").mkdir(parents=True)
        (root / "data").mkdir()
        shutil.copyfile(args.image, root / "bin/file-write.arm64")
        output = root / "data/output.bin"

        def run(expected_exit, expected_stdout=b"", *, writable=True, path="/data/output.bin", extra=()):
            options = ["--writable-files"] if writable else []
            result = subprocess.run(
                [str(args.runner.resolve()), "--budget", "200000", "--sysroot", str(root.resolve()),
                 *options, "/bin/file-write.arm64", path, *extra],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if result.returncode != expected_exit or result.stdout != expected_stdout or result.stderr:
                raise AssertionError(f"writer failed: exit={result.returncode}, stdout={result.stdout!r}, "
                                     f"stderr={result.stderr!r}")

        run(30, writable=False)
        if output.exists():
            raise AssertionError("read-only mode created a file")
        expected = b"ZQ\x00\xffYf++?"
        run(0, expected)
        if output.read_bytes() != expected:
            raise AssertionError("host file does not match the guest's edits")
        run(17)  # O_EXCL must fail without truncating an existing file.
        if output.read_bytes() != expected:
            raise AssertionError("failed exclusive open modified existing bytes")
        run(0, extra=("truncate",))
        if output.read_bytes() != b"new":
            raise AssertionError("truncate/write did not replace the file")
        run(0, extra=("readonly-truncate",))
        if output.read_bytes() != b"":
            raise AssertionError("read-only descriptor with O_TRUNC did not truncate")
        if os.name != "nt":
            outside = workspace / "outside"
            outside.mkdir()
            (root / "data/link").symlink_to(outside.resolve(), target_is_directory=True)
            run(13, path="/data/link/escape.bin")
            if (outside / "escape.bin").exists():
                raise AssertionError("guest created a file outside the sysroot")
        no_root = subprocess.run(
            [str(args.runner.resolve()), "--writable-files", str(args.image.resolve()), "/output"],
            input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
        )
        if no_root.returncode != 2 or b"requires --sysroot" not in no_root.stderr:
            raise AssertionError("writable mode without a sysroot was not rejected")
    print("compiled guest file write: passed")


if __name__ == "__main__":
    main()
