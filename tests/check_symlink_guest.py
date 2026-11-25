"""Inspect real symlinks through compiler-produced Darwin lstat/readlink calls."""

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
    with tempfile.TemporaryDirectory(prefix="symlink guest ", dir=args.image.parent) as directory:
        workspace = Path(directory)
        root = workspace / "root"
        (root / "bin").mkdir(parents=True)
        work = root / "work"
        (work / "dir").mkdir(parents=True)
        (work / "sub").mkdir()
        (work / "regular").write_bytes(b"contents")
        shutil.copyfile(args.image, root / "bin/symlinks.arm64")

        def run(mode):
            flags = ["--writable-files"] if mode == "write" else []
            extra = [mode] if mode else []
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "300000",
                 *flags, "/bin/symlinks.arm64", "/work", *extra],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if result.returncode != 0 or result.stdout != b"symlinks ok\n" or result.stderr:
                raise AssertionError(f"compiled symlink probe failed ({mode}): {result}")

        try:
            (work / "file-link").symlink_to("regular")
        except OSError as error:
            if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                raise
            run("basic")
            print("compiled symlink probe: basic cases passed (symlink creation unavailable)")
            return
        (work / "dangling").symlink_to("missing/target")
        (work / "dir-link").symlink_to("dir", target_is_directory=True)
        (work / "chain").symlink_to("file-link")
        (work / "sub/parent-link").symlink_to("../regular")
        (work / "absolute").symlink_to((work / "regular").resolve())
        (work / "absolute-dangling").symlink_to(work.resolve() / "absent")
        (work / "long-link").symlink_to("part/" * 220 + "end")
        outside = workspace / "outside"
        outside.write_bytes(b"outside")
        (work / "outside").symlink_to(outside.resolve())
        run("")
        if not (work / "file-link").is_symlink():
            raise AssertionError("read-only symlink queries changed the namespace")
        run("write")
        expected = {"regular", "dir", "sub", "dangling", "dir-link", "chain", "absolute", "absolute-dangling", "long-link", "outside"}
        if {p.name for p in work.iterdir()} != expected or (work / "regular").read_bytes() != b"contents":
            raise AssertionError("symlink lifecycle changed a target or left stale names")
        if outside.read_bytes() != b"outside" or not (work / "dir").is_dir():
            raise AssertionError("symlink queries changed a target")
    print("compiled symlink lstat/readlink probe: passed")


if __name__ == "__main__":
    main()
