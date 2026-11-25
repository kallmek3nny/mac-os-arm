"""Verify private file-backed memory, mapping lifetime and translated VM faults."""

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
    data = bytes((i * 13 + 7) & 255 for i in range(2 * 16384 + 37))
    expected = bytearray(data)
    expected[0] ^= 0x80
    expected[-1] ^= 0x40
    faults = {"eof": "backing_unavailable", "empty": "backing_unavailable", "fixed-eof": "backing_unavailable",
              "protect": "protection", "unmap": "unmapped"}
    with tempfile.TemporaryDirectory(prefix="file map guest ", dir=args.image.parent) as directory:
        for mode in ("readonly", "write", *faults):
            root = Path(directory) / mode
            (root / "bin").mkdir(parents=True)
            (root / "data").mkdir()
            (root / "data/blob").write_bytes(data)
            (root / "data/empty").write_bytes(b"")
            shutil.copyfile(args.image, root / "bin/file-map.arm64")
            flags = ["--writable-files"] if mode == "write" else []
            guest_file = "/data/empty" if mode == "empty" else "/data/blob"
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "500000", *flags,
                 "/bin/file-map.arm64", guest_file, mode],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if mode in faults:
                if result.returncode != 1 or result.stdout or b"stop=memory_fault" not in result.stderr or f"vm={faults[mode]}".encode() not in result.stderr:
                    raise AssertionError(f"expected translated {mode} fault: {result}")
            elif result.returncode != 0 or result.stdout != expected or result.stderr:
                raise AssertionError(f"private file mapping failed ({mode}): rc={result.returncode}, stdout={len(result.stdout)} bytes, stderr={result.stderr!r}")
            final = b"replacement" if mode == "write" else data
            if (root / "data/blob").read_bytes() != final or (root / "data/empty").read_bytes():
                raise AssertionError("private memory writes changed host file bytes")
    print("compiled private-file mmap: lifetime, isolation, EOF and protection faults passed")


if __name__ == "__main__":
    main()
