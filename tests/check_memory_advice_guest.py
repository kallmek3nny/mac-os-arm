"""Run compiler-produced Darwin page-advice and residency probes."""

import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    args = parser.parse_args()
    page = 16384
    data = bytes((i * 7 + 3) & 255 for i in range(2 * page + 19))
    with tempfile.TemporaryDirectory(prefix="memory advice guest ", dir=args.image.parent) as directory:
        root = Path(directory)
        (root / "bin").mkdir()
        (root / "data").write_bytes(data)
        shutil.copyfile(args.image, root / "bin/memory-advice.arm64")
        for mode in ("anonymous", "file", "file-write"):
            flags = ["--writable-files"] if mode == "file-write" else []
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "1000000", *flags,
                 "/bin/memory-advice.arm64", "/data", mode],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            expected = bytes(6 * page) if mode == "anonymous" else data
            if result.returncode != 0 or result.stdout != expected or result.stderr:
                raise AssertionError(f"memory advice failed ({mode}): rc={result.returncode}, "
                                     f"stdout={len(result.stdout)} bytes, stderr={result.stderr!r}")
            if (root / "data").read_bytes() != data:
                raise AssertionError("page advice changed the backing file")
    print("compiled memory advice: reclaim, sparse zeroing, residency, file isolation and validation passed")


if __name__ == "__main__":
    main()
