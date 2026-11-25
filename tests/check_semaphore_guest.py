"""Exercise compiled Mach semaphore and libc-style sleep clients through Dynarmic."""

import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from check_time_guest import active_nanoseconds


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--mode", choices=("mach", "bsd", "startup"), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="semaphore guest ", dir=args.image.parent) as directory:
        root = Path(directory)
        (root / "bin").mkdir()
        shutil.copyfile(args.image, root / "bin/semwait.arm64")

        def run(budget=1000, scenario=None):
            command = [str(args.runner.resolve()), "--budget", "2000000", "--wait-budget-ms", str(budget)]
            if args.mode == "startup":
                command += ["--sysroot", str(root.resolve()), "/bin/semwait.arm64"]
            else:
                command.append(str(args.image.resolve()))
            if scenario:
                command.append(scenario)
            return subprocess.run(command, input=b"", capture_output=True, timeout=20, check=False)

        lower = active_nanoseconds()
        result = run()
        upper = active_nanoseconds()
        prefix = b"init\nmain\n" if args.mode == "startup" else b""
        if result.returncode or result.stderr or not result.stdout.startswith(prefix) or len(result.stdout) != len(prefix) + 32:
            raise AssertionError(f"compiled semaphore {args.mode} probe failed: {result}")
        before, after, duration, api, reserved = struct.unpack("<QQQII", result.stdout[len(prefix):])
        expected = (20000000, 1) if args.mode == "mach" else (40000000, 2)
        if (duration, api) != expected or reserved or not lower <= before < after <= upper or after - before < duration:
            raise AssertionError("compiled semaphore sleep did not match native clock bounds and timeout duration")
        if args.mode == "startup":
            early = run(5)
            if (early.returncode != 1 or early.stdout or b"initializer=syscall_error" not in early.stderr
                    or b"syscall=wait_budget_exhausted" not in early.stderr):
                raise AssertionError(f"initializer semaphore timeout lost its budget diagnostic: {early}")
            limited = run(45)
            if (limited.returncode != 1 or limited.stdout != prefix or b"stop=syscall_error" not in limited.stderr
                    or b"syscall=wait_budget_exhausted" not in limited.stderr):
                raise AssertionError(f"main did not retain initializer semaphore state and wait allowance: {limited}")
        else:
            limited = run(25, "budget")
            detail = b"mach_trap=wait_budget_exhausted" if args.mode == "mach" else b"syscall=wait_budget_exhausted"
            if limited.returncode != 1 or limited.stdout or detail not in limited.stderr:
                raise AssertionError(f"semaphore native timeout did not respect the wait allowance: {limited}")
    print(f"compiled semaphore {args.mode}: rights/counts, timed waits, native clock and budget checks passed")


if __name__ == "__main__":
    main()
