"""Verify unlink with live file descriptions, recreated names and symlink targets."""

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
    with tempfile.TemporaryDirectory(prefix="unlink guest ", dir=args.image.parent) as directory:
        workspace = Path(directory)
        root = workspace / "root"
        (root / "bin").mkdir(parents=True)
        work = root / "work"
        (work / "dir").mkdir(parents=True)
        (work / "target").write_bytes(b"target")
        shutil.copyfile(args.image, root / "bin/unlink.arm64")

        def reset_files():
            (work / "victim").write_bytes(b"original")
            (work / "readonly").write_bytes(b"read-only file")
            (work / "readonly").chmod(0o400)

        def run(mode):
            flags = [] if mode == "readonly" else ["--writable-files"]
            extra = [mode] if mode else []
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "200000",
                 *flags, "/bin/unlink.arm64", "/work", *extra],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if result.returncode != 0 or result.stdout != b"unlink ok\n" or result.stderr:
                raise AssertionError(f"compiled unlink guest failed: {result}")

        def check_result():
            if {p.name for p in work.iterdir()} != {"victim", "target", "dir"}:
                raise AssertionError("unlink left an unexpected namespace")
            if (work / "victim").read_bytes() != b"new" or (work / "target").read_bytes() != b"target":
                raise AssertionError("unlink or old-handle writes modified a replacement or symlink target")
            if not (work / "dir").is_dir():
                raise AssertionError("unlink removed a directory")

        reset_files()
        run("readonly")
        if (work / "victim").read_bytes() != b"original" or (work / "readonly").read_bytes() != b"read-only file":
            raise AssertionError("read-only sysroot was modified")
        run("")
        check_result()
        try:
            (work / "target-link").symlink_to("target")
        except OSError as error:
            if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                raise
            symlinks_checked = False
        else:
            outside = workspace / "outside"
            outside.mkdir()
            (outside / "keep").write_bytes(b"outside")
            (work / "dir-link").symlink_to("dir", target_is_directory=True)
            (work / "dangling-link").symlink_to("missing")
            (work / "outside-link").symlink_to((outside / "keep").resolve())
            (work / "outside-dir").symlink_to(outside.resolve(), target_is_directory=True)
            reset_files()
            run("links")
            check_result()
            if (outside / "keep").read_bytes() != b"outside":
                raise AssertionError("unlink escaped the sysroot")
            symlinks_checked = True
    detail = "including symlinks" if symlinks_checked else "symlink creation unavailable"
    print(f"compiled guest unlink lifecycle: passed ({detail})")


if __name__ == "__main__":
    main()
