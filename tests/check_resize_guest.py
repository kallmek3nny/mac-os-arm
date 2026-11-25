"""Verify file resize semantics, buffered readers, moved files and unlinked handles."""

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
    complete_links = True
    with tempfile.TemporaryDirectory(prefix="resize guest ", dir=args.image.parent) as directory:
        workspace = Path(directory)
        for mode in ("readonly", "write"):
            root = workspace / mode
            (root / "bin").mkdir(parents=True)
            sub = root / "work/sub"
            (sub / "directory").mkdir(parents=True)
            (sub / "file").write_bytes(b"abcdefghij")
            shutil.copyfile(args.image, root / "bin/resize.arm64")
            outside = workspace / f"outside-{mode}"
            outside.mkdir()
            (outside / "secret").write_bytes(b"outside")
            symlinks = True
            try:
                (sub / "link").symlink_to("file")
            except OSError as error:
                if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                    raise
                symlinks = complete_links = False
            else:
                (sub / "outside").symlink_to(outside.resolve(), target_is_directory=True)
            flags = ["--writable-files"] if mode == "write" else []
            extra = [] if symlinks else ["no-links"]
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "300000", *flags,
                 "/bin/resize.arm64", "/work/sub", mode, *extra],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if result.returncode != 0 or result.stdout != b"resize ok\n" or result.stderr:
                raise AssertionError(f"compiled resize probe failed ({mode}): {result}")
            final = root / "work" / ("moved" if mode == "write" else "sub")
            expected = (b"newf" if symlinks else b"newfile") if mode == "write" else b"abcdefghij"
            if (final / "file").read_bytes() != expected or (outside / "secret").read_bytes() != b"outside":
                raise AssertionError("resize changed the wrong object or left incorrect bytes")
            if {p.name for p in (root / "work").iterdir()} != {final.name} or not (final / "directory").is_dir():
                raise AssertionError("resize/rename left an incorrect namespace")
    detail = "including symlinks" if complete_links else "symlink creation unavailable"
    print(f"compiled file resize probe: passed ({detail})")


if __name__ == "__main__":
    main()
