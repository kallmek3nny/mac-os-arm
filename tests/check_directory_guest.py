"""Verify compiled Darwin directory iteration, shared cookies and rewind refresh."""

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
    with tempfile.TemporaryDirectory(prefix="dir guest ", dir=args.image.parent) as directory:
        root = Path(directory)
        (root / "bin").mkdir()
        scan = root / "scan"
        scan.mkdir()
        shutil.copyfile(args.image, root / "bin/directory.arm64")
        names = [f"item-{i:02d}" for i in range(40)] + ["space name.txt", "long_" + "x" * 100]
        for name in names:
            (scan / name).write_bytes(b"data")
        (scan / "sub").mkdir()
        names.append("sub")
        if os.name != "nt":
            (scan / "link").symlink_to("item-00")
            names.append("link")

        def lines(values):
            return "".join(name + "\n" for name in sorted(values)).encode()

        initial = lines(names)
        for writable in (False, True):
            flags = ["--writable-files"] if writable else []
            extra = [] if writable else ["readonly"]
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "200000",
                 *flags, "/bin/directory.arm64", "/scan", *extra],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            expected = initial + (b"--refresh--\n" + lines([*names, "zz_created"]) if writable else b"")
            if result.returncode != 0 or result.stdout != expected or result.stderr:
                raise AssertionError(f"directory guest failed: exit={result.returncode}, "
                                     f"stdout={result.stdout!r}, stderr={result.stderr!r}")
        if (scan / "zz_created").read_bytes() != b"new":
            raise AssertionError("rewind refresh did not observe the created file")
    print("compiled guest directory enumeration: passed")


if __name__ == "__main__":
    main()
