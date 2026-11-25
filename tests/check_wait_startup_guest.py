"""Verify one native wait budget spans compiled constructors and main."""

import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="wait startup ", dir=args.image.parent) as directory:
        root = Path(directory)
        (root / "bin").mkdir()
        shutil.copyfile(args.image, root / "bin/wait-startup.arm64")

        def run(budget):
            return subprocess.run(
                [str(args.runner.resolve()), "--budget", "100000", "--wait-budget-ms", str(budget),
                 "--sysroot", str(root.resolve()), "/bin/wait-startup.arm64"],
                input=b"", capture_output=True, timeout=20, check=False,
            )

        allowed = run(1000)
        if allowed.returncode or allowed.stderr or allowed.stdout != b"init\nmain\ndone\n":
            raise AssertionError(f"compiled constructor/main waits did not complete: {allowed}")
        cumulative = run(150)
        if (cumulative.returncode != 1 or cumulative.stdout != b"init\nmain\n"
                or b"stop=mach_trap_error" not in cumulative.stderr
                or b"mach_trap=wait_budget_exhausted" not in cumulative.stderr):
            raise AssertionError(f"main did not inherit the constructor's depleted wait allowance: {cumulative}")
        early = run(50)
        if (early.returncode != 1 or early.stdout or b"initializer=mach_trap_error" not in early.stderr
                or b"mach_trap=wait_budget_exhausted" not in early.stderr):
            raise AssertionError(f"constructor wait limit was lost or hidden by bootstrap diagnostics: {early}")
    print("compiled startup waits: shared allowance and initializer/main failure diagnostics passed")


if __name__ == "__main__":
    main()
