"""Verify directory mutation, error preservation and deleted-handle isolation."""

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
    with tempfile.TemporaryDirectory(prefix="namespace guest ", dir=args.image.parent) as directory:
        workspace = Path(directory)
        root = workspace / "root"
        (root / "bin").mkdir(parents=True)
        work = root / "work"
        (work / "empty").mkdir(parents=True)
        (work / "full").mkdir()
        (work / "file").write_bytes(b"keep")
        (work / "full/keep").write_bytes(b"keep")
        shutil.copyfile(args.image, root / "bin/namespace.arm64")

        def run(mode):
            flags = [] if mode == "readonly" else ["--writable-files"]
            extra = [mode] if mode else []
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "200000",
                 *flags, "/bin/namespace.arm64", "/work", *extra],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if result.returncode != 0 or result.stdout != b"namespace ok\n" or result.stderr:
                raise AssertionError(f"directory lifecycle failed: {result}")

        run("readonly")
        run("")
        expected = {"empty", "full", "file"}
        if {p.name for p in work.iterdir()} != expected:
            raise AssertionError("directory mutation left unexpected names")
        try:
            (work / "dir-link").symlink_to("empty", target_is_directory=True)
        except OSError as error:
            if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                raise
            symlinks_checked = False
        else:
            outside = workspace / "outside"
            outside.mkdir()
            (work / "dangling-link").symlink_to("missing-target", target_is_directory=True)
            (work / "file-link").symlink_to("file")
            (work / "outside").symlink_to(outside.resolve(), target_is_directory=True)
            run("links")
            expected |= {"dir-link", "dangling-link", "file-link", "outside"}
            if any(not (work / name).is_symlink() for name in ("dir-link", "dangling-link", "file-link", "outside")):
                raise AssertionError("directory mutation removed a symlink")
            if list(outside.iterdir()):
                raise AssertionError("directory mutation escaped the sysroot")
            symlinks_checked = True
        if {p.name for p in work.iterdir()} != expected or not (work / "empty").is_dir():
            raise AssertionError("existing directory entries were modified")
        if (work / "file").read_bytes() != b"keep" or (work / "full/keep").read_bytes() != b"keep":
            raise AssertionError("rmdir modified file contents")
    detail = "including symlinks" if symlinks_checked else "symlink creation unavailable"
    print(f"compiled guest directory lifecycle: passed ({detail})")


if __name__ == "__main__":
    main()
