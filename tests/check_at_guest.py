"""Exercise directory-relative operations across cwd changes, rename and removal."""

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
    with tempfile.TemporaryDirectory(prefix="at guest ", dir=args.image.parent) as directory:
        workspace = Path(directory).resolve()
        for mode in ("readonly", "write"):
            root = workspace / mode
            (root / "bin").mkdir(parents=True)
            (root / "work/a/sub").mkdir(parents=True)
            (root / "work/b").mkdir()
            (root / "work/cwd").mkdir()
            (root / "work/a/input").write_bytes(b"alpha")
            (root / "work/b/input").write_bytes(b"beta")
            (root / "work/b/replaced").write_bytes(b"prior")
            shutil.copyfile(args.image, root / "bin/at.arm64")
            outside = workspace / f"outside-{mode}"
            outside.mkdir()
            (outside / "secret").write_bytes(b"outside")
            symlinks = True
            try:
                (root / "work/a/link").symlink_to("input")
            except OSError as error:
                if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                    raise
                symlinks = complete_links = False
            else:
                (root / "work/a/dirlink").symlink_to("sub", target_is_directory=True)
                (root / "work/a/dangling").symlink_to("missing")
                (root / "work/a/outside").symlink_to(outside, target_is_directory=True)
            flags = ["--writable-files"] if mode == "write" else []
            extra = [] if symlinks else ["no-links"]
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", mode, "--budget", "300000", *flags,
                 "/bin/at.arm64", "/work/cwd", mode, *extra],
                cwd=workspace, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if result.returncode != 0 or result.stdout != b"at filesystem ok\n" or result.stderr:
                raise AssertionError(f"compiled *at probe failed ({mode}): {result}")
            source_name = "moved-a" if mode == "write" else "a"
            source = root / "work" / source_name
            expected_source = {"input", "sub"}
            if symlinks:
                expected_source |= {"dirlink", "dangling"}
                if mode == "readonly":
                    expected_source |= {"link", "outside"}
            if {p.name for p in source.iterdir()} != expected_source:
                raise AssertionError("directory-relative operations left unexpected source entries")
            if {p.name for p in (root / "work").iterdir()} != {source_name, "b", "cwd"}:
                raise AssertionError("directory rename did not update the expected namespace")
            if (source / "input").read_bytes() != b"alpha" or (root / "work/b/input").read_bytes() != b"beta":
                raise AssertionError("directory binding selected the wrong file")
            expected = b"new" if mode == "write" else b"prior"
            if (root / "work/b/replaced").read_bytes() != expected or {p.name for p in (root / "work/b").iterdir()} != {"input", "replaced"}:
                raise AssertionError("renameat/unlinkat replacement semantics failed")
            if list((root / "work/cwd").iterdir()) or (outside / "secret").read_bytes() != b"outside":
                raise AssertionError("an *at operation used cwd or escaped its root")
    detail = "including symlinks" if complete_links else "symlink creation unavailable"
    print(f"compiled directory-relative filesystem probe: passed ({detail})")


if __name__ == "__main__":
    main()
