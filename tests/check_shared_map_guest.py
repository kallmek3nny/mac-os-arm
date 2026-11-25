"""Check live shared-file views, msync, file lifetime and resize faults."""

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
    page = 16384
    data = bytes((i * 7 + 3) & 255 for i in range(2 * page + 37))
    changed = bytearray(data)
    for offset, value in ((0, 0x5a), (21, 0x77), (30, 0x5a), (page + 17, 0x66), (2 * page + 5, 0x88), (page + 1, 0x44)):
        changed[offset] = value
    resized = bytearray(len(data))
    resized[0], resized[page + 1], resized[page + 5] = b"RST"
    replaced_old = bytearray(data)
    replaced_old[0], replaced_old[page + 7] = ord("O"), 0x71
    replaced_new = bytearray(page + 7)
    replaced_new[:3] = b"New"
    expected_outputs = {"readonly": data, "write": changed, "grow": b"shared grow ok\n",
                        "resize": resized, "replace": replaced_old + replaced_new}
    faults = {"shrink": "backing_unavailable", "truncate-open": "backing_unavailable",
              "eof": "backing_unavailable", "protect": "protection", "unmap": "unmapped"}
    with tempfile.TemporaryDirectory(prefix="shared map guest ", dir=args.image.parent) as directory:
        for mode in (*expected_outputs, *faults):
            root = Path(directory) / mode
            (root / "bin").mkdir(parents=True)
            (root / "work/sub").mkdir(parents=True)
            original = root / "work/sub/data"
            original.write_bytes(b"" if mode == "grow" else data)
            os.link(original, root / "work/alias")
            shutil.copyfile(args.image, root / "bin/shared-map.arm64")
            flags = ["--writable-files"] if mode in ("write", "grow", "resize", "replace", "shrink", "truncate-open") else []
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "600000", *flags,
                 "/bin/shared-map.arm64", "/work/sub/data", mode],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if mode in faults:
                if result.returncode != 1 or result.stdout or b"stop=memory_fault" not in result.stderr or f"vm={faults[mode]}".encode() not in result.stderr:
                    raise AssertionError(f"expected shared {mode} fault: {result}")
            else:
                expected = expected_outputs[mode]
                if result.returncode != 0 or result.stdout != expected or result.stderr:
                    raise AssertionError(f"shared mmap failed ({mode}): rc={result.returncode}, stdout={len(result.stdout)}, stderr={result.stderr!r}")
            if mode == "write":
                if (root / "work/alias").read_bytes() != b"replacement" or list((root / "work/moved").iterdir()) or (root / "work/sub").exists():
                    raise AssertionError("mapping-only file descriptions did not survive rename/unlink correctly")
            elif mode == "replace":
                if (root / "work/moved/data").read_bytes() != b"third" or (root / "work/alias").exists() or (root / "work/sub").exists():
                    raise AssertionError("replacement mappings lost their original backing object or namespace")
            else:
                if mode == "grow":
                    expected_file = bytearray(page + 5)
                    expected_file[0] = ord('G')
                    expected_file[-1] = ord('Z')
                elif mode == "shrink":
                    expected_file = data[:page]
                elif mode == "truncate-open":
                    expected_file = b""
                elif mode == "resize":
                    expected_file = resized
                else:
                    expected_file = data
                if original.read_bytes() != expected_file or not os.path.samefile(original, root / "work/alias"):
                    raise AssertionError("shared writes, tail padding or resize changed incorrect host bytes")
    print("compiled shared-file mmap/msync: coherence, lifetime, growth and fault cases passed")


if __name__ == "__main__":
    main()
