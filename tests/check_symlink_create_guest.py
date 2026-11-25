"""Create guest symlinks, resolve dangling targets, and enforce bounded link walks."""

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
    with tempfile.TemporaryDirectory(prefix="symlink create ", dir=args.image.parent) as directory:
        workspace = Path(directory)
        supported = True
        try:
            (workspace / "probe").symlink_to("absent")
            (workspace / "probe").unlink()
        except OSError as error:
            if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                raise
            supported = False
        for mode in ("readonly", "write" if supported else "denied"):
            root = workspace / mode
            (root / "bin").mkdir(parents=True)
            work = root / "work"
            (work / "a").mkdir(parents=True)
            (work / "b").mkdir()
            (work / "target").write_bytes(b"payload")
            (work / "b/target").write_bytes(b"other")
            (work / "caf\u00e9").write_bytes(b"unicode")
            (workspace / "outside").write_bytes(b"outside")
            shutil.copyfile(args.image, root / "bin/symlink-create.arm64")
            flags = [] if mode == "readonly" else ["--writable-files"]
            result = subprocess.run(
                [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "--budget", "700000", *flags,
                 "/bin/symlink-create.arm64", "/work", mode],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if result.returncode != 0 or result.stdout != b"symlink creation ok\n" or result.stderr:
                raise AssertionError(f"compiled symlink creation failed ({mode}): {result}")
            if mode != "write":
                if {p.name for p in work.iterdir()} != {"a", "b", "target", "caf\u00e9"}:
                    raise AssertionError("rejected symlink creation changed the namespace")
                continue
            expected = {"a", "b", "target", "caf\u00e9", "absolute-at", "dangling-file", "made-file", "dangling-dir", "future-dir",
                        "mkdir-link", "dot-link", "verbatim", "unicode-link", "cycle", "long-link", "hard-from-link", "escape"}
            expected |= {f"chain{i:02}" for i in range(33)}
            if {p.name for p in work.iterdir()} != expected:
                raise AssertionError("symlink creation left unexpected names")
            if (work / "made-file").read_bytes() != b"made" or (work / "future-dir/child").read_bytes() != b"child":
                raise AssertionError("dangling-link target creation failed")
            if not os.path.samefile(work / "hard-from-link", work / "target") or (work / "target").read_bytes() != b"payload":
                raise AssertionError("absolute symlink mapping or hard-link following failed")
            if not (work / "dangling-dir").is_symlink() or not (work / "mkdir-link").is_symlink():
                raise AssertionError("target creation replaced a symlink")
            if (work / "b/file-link").read_bytes() != b"other" or (workspace / "outside").read_bytes() != b"outside":
                raise AssertionError("moved relative link or root confinement failed")
    print("compiled symlink creation and bounded resolution: passed" if supported else "compiled symlink permission failures: passed")


if __name__ == "__main__":
    main()
