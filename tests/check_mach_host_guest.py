"""Validate compiled MIG host queries against the guest model and native RAM."""

import argparse
from pathlib import Path
import struct
import subprocess

from check_sysctl_guest import native_memory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    args = parser.parse_args()
    result = subprocess.run(
        [str(args.runner.resolve()), "--budget", "1000000", str(args.image.resolve())],
        input=b"", capture_output=True, timeout=20, check=False,
    )
    if result.returncode or result.stderr or len(result.stdout) != 32:
        raise AssertionError(f"compiled Mach host probe failed: rc={result.returncode}, "
                             f"stdout={len(result.stdout)} bytes, stderr={result.stderr!r}")
    physical, page, cpus, cpu_type, legacy, reserved = struct.unpack("<QQIIII", result.stdout)
    if not physical or physical != native_memory() or legacy != min(physical, 0x80000000):
        raise AssertionError("Mach memory sizes do not match the native backing and documented legacy ceiling")
    if (page, cpus, cpu_type, reserved) != (16384, 1, 0x0100000c, 0):
        raise AssertionError("Mach host model does not match the guest architecture")
    print("compiled Mach host: packed MIG replies, native RAM, sysctl consistency, rights, errors and receive retries passed")


if __name__ == "__main__":
    main()
