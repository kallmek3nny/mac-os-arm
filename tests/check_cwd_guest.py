"""Exercise virtual CWDs using the same syscall path as Apple's libc getcwd."""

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
    runner = str(args.runner.resolve())
    with tempfile.TemporaryDirectory(prefix="cwd guest ", dir=args.image.parent) as directory:
        workspace = Path(directory).resolve()
        root = workspace / "root"
        (root / "bin").mkdir(parents=True)
        (root / "work/sub").mkdir(parents=True)
        shutil.copyfile(args.image, root / "bin/cwd.arm64")
        (root / "work/input.bin").write_bytes(b"input")

        def run(path, readonly=False, expected=0):
            flags = [] if readonly else ["--writable-files"]
            extra = ["readonly"] if readonly else []
            # A relative host sysroot detects accidental host chdir calls:
            # every later guest open/stat still has to resolve from workspace.
            result = subprocess.run(
                [runner, "--sysroot", "root", "--budget", "200000", *flags, "/bin/cwd.arm64", path, *extra],
                cwd=workspace, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if result.returncode != expected or result.stdout != (b"cwd ok\n" if expected == 0 else b"") or result.stderr:
                raise AssertionError(f"CWD guest failed: {result}")

        run("work")
        if (root / "work/sub/result.bin").read_bytes() != b"cwd ok\n":
            raise AssertionError("relative write missed the guest working directory")
        run("/work", readonly=True)
        if (root / "work/sub/result.bin").read_bytes() != b"cwd ok\n":
            raise AssertionError("read-only navigation modified guest data")
        if os.name != "nt":
            (root / "deep").symlink_to("work/sub", target_is_directory=True)
            run("deep/..")
            outside = workspace / "outside"
            outside.mkdir()
            (root / "outside").symlink_to(outside, target_is_directory=True)
            run("outside", expected=13)
    print("compiled guest CWD: passed")


if __name__ == "__main__":
    main()
