"""Check rename replacement, relocated live paths and terminal symlink handling."""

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
    symlinks_checked = False
    with tempfile.TemporaryDirectory(prefix="rename guest ", dir=args.image.parent) as directory:
        workspace = Path(directory)
        for mode in ("readonly", "plain", "links"):
            root = workspace / mode
            (root / "bin").mkdir(parents=True)
            work = root / "work"
            for name in ("tree/sub", "container", "empty-source", "empty-target", "nonempty"):
                (work / name).mkdir(parents=True)
            initial = {"source": b"source", "target": b"target", "tree/sub/item": b"nested", "tree/sub/remove": b"orphan",
                       "nonempty/keep": b"keep", "Case": b"case", "hard-a": b"hard"}
            for name, data in initial.items():
                (work / name).write_bytes(data)
            (work / "target").chmod(0o400)
            os.link(work / "hard-a", work / "hard-b")
            shutil.copyfile(args.image, root / "bin/rename.arm64")
            if mode == "links":
                try:
                    (work / "link-source").symlink_to("symlink-target")
                except OSError as error:
                    if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                        raise
                    continue
                (work / "symlink-target").write_bytes(b"linked")
                (work / "untouched").write_bytes(b"safe")
                (work / "link-target").symlink_to("untouched")
                (work / "dangling").symlink_to("absent")
                (work / "replace-link").symlink_to("nonempty", target_is_directory=True)
                outside = workspace / "outside"
                outside.mkdir()
                (outside / "keep").write_bytes(b"outside")
                (work / "outside").symlink_to(outside.resolve(), target_is_directory=True)
            flags = [] if mode == "readonly" else ["--writable-files"]
            extra = [] if mode == "plain" else [mode]
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "300000",
                 *flags, "/bin/rename.arm64", "/work", *extra],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if result.returncode != 0 or result.stdout != b"rename ok\n" or result.stderr:
                raise AssertionError(f"compiled rename guest failed ({mode}): {result}")
            if mode == "readonly":
                if any((work / name).read_bytes() != data for name, data in initial.items()):
                    raise AssertionError("read-only rename changed the filesystem")
                continue
            expected = {"source", "target", "container", "empty-target", "nonempty", "case", "hard-a", "hard-b"}
            if mode == "links":
                expected.remove("source")
                expected |= {"symlink-target", "untouched", "link-target", "moved-link", "outside-moved", "replace-link"}
                if os.readlink(work / "link-target") != "symlink-target" or os.readlink(work / "moved-link") != "absent":
                    raise AssertionError("renaming symlinks changed their targets")
                if not (work / "outside-moved").is_symlink() or (outside / "keep").read_bytes() != b"outside":
                    raise AssertionError("rename modified an out-of-root target")
                if (work / "symlink-target").read_bytes() != b"linked" or (work / "untouched").read_bytes() != b"safe":
                    raise AssertionError("rename followed a terminal symlink")
                if (work / "replace-link").is_symlink() or (work / "replace-link").read_bytes() != b"fresh":
                    raise AssertionError("rename did not replace the destination symlink")
                symlinks_checked = True
            elif (work / "source").read_bytes() != b"fresh":
                raise AssertionError("recreated source has wrong contents")
            if {p.name for p in work.iterdir()} != expected or (work / "target").read_bytes() != b"NEWrce":
                raise AssertionError("rename left an incorrect namespace or replacement")
            if (work / "container/moved/sub/item").read_bytes() != b"newleaf" or not (work / "empty-target").is_dir():
                raise AssertionError("directory rename failed")
            if {p.name for p in (work / "container/moved/sub").iterdir()} != {"item"}:
                raise AssertionError("post-move replacement or unlink left stale names")
            if (work / "nonempty/keep").read_bytes() != b"keep" or not os.path.samefile(work / "hard-a", work / "hard-b"):
                raise AssertionError("failed rename or hard-link no-op changed the filesystem")
    detail = "including symlinks" if symlinks_checked else "symlink creation unavailable"
    print(f"compiled guest rename lifecycle: passed ({detail})")


if __name__ == "__main__":
    main()
