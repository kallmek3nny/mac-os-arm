"""Run a compiler-linked executable/dylib pair through a temporary image sysroot."""

import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--library", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="guest sysroot ", dir=args.image.parent) as directory:
        root = Path(directory)
        (root / "bin").mkdir()
        (root / "usr/lib").mkdir(parents=True)
        shutil.copyfile(args.image, root / "bin/dependent.arm64")
        library = root / "usr/lib/libguest.dylib"
        shutil.copyfile(args.library, library)

        def run(budget):
            return subprocess.run(
                [str(args.runner.resolve()), "--trace-syscalls", "--sysroot", str(root.resolve()),
                 "--budget", str(budget), "/bin/../bin/dependent.arm64", "one", "two"],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )

        result = run(200000)
        if result.returncode != 43 or result.stdout != b"compiled dylib\n":
            raise AssertionError(f"compiled dylib did not initialize/bind/execute: {result}")
        trace = result.stderr.decode("utf-8")
        if ("syscall=20 " not in trace or "syscall=4 " not in trace or "exit=43" not in trace
                or trace.index("syscall=20 ") > trace.index("syscall=4 ")):
            raise AssertionError(f"initializer and main trace is incomplete: {trace}")

        # Exercise selection, relocation, fixups and constructors together for
        # an unchanged compiled dylib embedded in a universal container.
        thin_library = args.library.read_bytes()
        subtype = struct.unpack_from("<I", thin_library, 8)[0]
        header = struct.pack(">IIIIIII", 0xcafebabe, 1, 0x0100000c, subtype, 0x4000, len(thin_library), 14)
        library.write_bytes(header + bytes(0x4000 - len(header)) + thin_library)
        universal = run(200000)
        if universal.returncode != 43 or universal.stdout != b"compiled dylib\n":
            raise AssertionError(f"universal dylib failed to relocate and initialize: {universal}")

        limited = run(1)
        if (limited.returncode != 1 or limited.stdout or b"instructions=1" not in limited.stderr
                or b"total_instruction_budget" not in limited.stderr):
            raise AssertionError(f"initializer exceeded the shared instruction budget: {limited}")

        relative = subprocess.run(
            [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "bin/dependent.arm64"],
            input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
        )
        if relative.returncode != 2 or b"absolute POSIX guest image path" not in relative.stderr:
            raise AssertionError(f"relative sysroot path did not report a usage error: {relative}")

        library.unlink()
        missing = run(200000)
        if missing.returncode != 1 or missing.stdout or b"dependency_not_found" not in missing.stderr:
            raise AssertionError(f"missing dylib did not stop before main: {missing}")
    print("compiled guest dylib: passed")


if __name__ == "__main__":
    main()
