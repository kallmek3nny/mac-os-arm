"""Verify native hard-link identity and the guest-created alias lifecycle."""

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
    with tempfile.TemporaryDirectory(prefix="hardlink guest ", dir=args.image.parent) as directory:
        workspace = Path(directory)
        for mode in ("readonly", "write"):
            root = workspace / mode
            (root / "bin").mkdir(parents=True)
            a, b = root / "work/a", root / "work/b"
            a.mkdir(parents=True)
            b.mkdir()
            (a / "original").write_bytes(b"original")
            os.link(a / "original", b / "existing")
            outside = workspace / f"outside-{mode}"
            outside.write_bytes(b"outside")
            shutil.copyfile(args.image, root / "bin/hardlinks.arm64")
            symlinks = True
            try:
                (a / "link").symlink_to("original")
            except OSError as error:
                if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                    raise
                symlinks = complete_links = False
            else:
                (a / "outside").symlink_to(outside.resolve())
                (a / "dir-link").symlink_to(".", target_is_directory=True)
                (b / "dangling").symlink_to("missing")
            flags = ["--writable-files"] if mode == "write" else []
            extra = [] if symlinks else ["no-symlinks"]
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "350000", *flags,
                 "/bin/hardlinks.arm64", "/work", mode, *extra],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if result.returncode != 0 or result.stdout != b"hardlinks ok\n" or result.stderr:
                raise AssertionError(f"compiled hard-link probe failed ({mode}): {result}")
            if mode == "readonly":
                if not os.path.samefile(a / "original", b / "existing") or (a / "original").stat().st_nlink != 2:
                    raise AssertionError("read-only hard links were changed")
                if (a / "original").read_bytes() != b"original":
                    raise AssertionError("read-only contents were changed")
            else:
                a = root / "work/moved-a"
                expected_a = {"original"} | ({"link", "outside", "dir-link"} if symlinks else set())
                expected_b = {"existing"} | ({"from-link", "follow", "dangling"} if symlinks else set())
                if {p.name for p in (root / "work").iterdir()} != {"moved-a", "b"} or {p.name for p in a.iterdir()} != expected_a or {p.name for p in b.iterdir()} != expected_b:
                    raise AssertionError("hard-link lifecycle left unexpected names")
                if (a / "original").read_bytes() != b"new" or (b / "existing").read_bytes() != b"newB":
                    raise AssertionError("retired hard-link writes modified replacement objects")
                if (a / "original").stat().st_nlink != (3 if symlinks else 1):
                    raise AssertionError("native link count disagrees with guest operations")
                if symlinks and any(not os.path.samefile(a / "original", b / name) for name in ("from-link", "follow")):
                    raise AssertionError("guest-created names do not identify the same native file")
            if outside.read_bytes() != b"outside":
                raise AssertionError("link creation escaped the sysroot")
    detail = "including symlink sources" if complete_links else "symlink creation unavailable"
    print(f"compiled hard-link lifecycle: passed ({detail})")


if __name__ == "__main__":
    main()
