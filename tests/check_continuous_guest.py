"""Compare compiled continuous/commpage clocks with native clock domains."""

import argparse
import ctypes
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time

from check_time_guest import active_nanoseconds


def continuous_nanoseconds():
    if os.name == "nt":
        query = ctypes.WinDLL("kernelbase").QueryInterruptTimePrecise
        query.argtypes = [ctypes.POINTER(ctypes.c_ulonglong)]
        query.restype = None
        ticks = ctypes.c_ulonglong()
        query(ctypes.byref(ticks))
        return ticks.value * 100
    if sys.platform == "darwin":
        class Timebase(ctypes.Structure):
            _fields_ = [("numerator", ctypes.c_uint32), ("denominator", ctypes.c_uint32)]

        library = ctypes.CDLL(None)
        query = library.mach_continuous_time
        query.argtypes = []
        query.restype = ctypes.c_uint64
        scale = Timebase()
        get_scale = library.mach_timebase_info
        get_scale.argtypes = [ctypes.POINTER(Timebase)]
        get_scale.restype = ctypes.c_int
        if get_scale(ctypes.byref(scale)) or not scale.denominator:
            raise AssertionError("native timebase unavailable")
        return query() * scale.numerator // scale.denominator
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def check_run(command, records):
    active_low, continuous_low = active_nanoseconds(), continuous_nanoseconds()
    result = subprocess.run(command, input=b"", capture_output=True, timeout=20, check=False)
    continuous_high, active_high = continuous_nanoseconds(), active_nanoseconds()
    if result.returncode or result.stderr or len(result.stdout) != 80 * records:
        raise AssertionError(f"continuous probe failed: rc={result.returncode}, stdout={len(result.stdout)}, stderr={result.stderr!r}")
    previous = 0
    for offset in range(0, len(result.stdout), 80):
        a0, a1, c0, c1, user_c, approx, cont_approx, base, retries, flags, copyin = struct.unpack_from("<8QIIQ", result.stdout, offset)
        if not active_low <= a0 <= approx <= a1 <= copyin <= active_high or a0 < previous:
            raise AssertionError("active/approximate clocks differ from the native epoch or regress across startup")
        if not continuous_low <= c0 <= c1 <= continuous_high:
            raise AssertionError("kernel continuous time differs from the native suspend-inclusive epoch")
        if not a0 <= user_c <= c1 or not approx <= cont_approx <= c1 or base > c1 - a0:
            raise AssertionError("software continuous clocks have inconsistent active/offset components")
        if flags != 0x10001 or retries > 10000:
            raise AssertionError("unexpected ARM64 timebase flags or unstable offset retries")
        previous = copyin
    print(f"{records} compiled clock stage(s): native continuous/active bounds, commpage paths and copyin passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--startup", action="store_true")
    args = parser.parse_args()
    command = [str(args.runner.resolve()), "--budget", "2000000"]
    if not args.startup:
        check_run(command + [str(args.image.resolve())], 1)
        return
    with tempfile.TemporaryDirectory(prefix="continuous startup ", dir=args.image.parent) as directory:
        root = Path(directory)
        (root / "bin").mkdir()
        shutil.copyfile(args.image, root / "bin/clocks.arm64")
        check_run(command + ["--sysroot", str(root.resolve()), "/bin/clocks.arm64"], 2)


if __name__ == "__main__":
    main()
