"""Cross-check translated Darwin clocks against native active and wall time."""

import argparse
import ctypes
import os
from pathlib import Path
import struct
import subprocess
import sys
import time


def active_nanoseconds():
    if os.name == "nt":
        # This API is imported through mincore.lib by the C++ adapter.
        library = ctypes.WinDLL("kernelbase")
        query = library.QueryUnbiasedInterruptTimePrecise
        query.argtypes = [ctypes.POINTER(ctypes.c_ulonglong)]
        query.restype = None
        ticks = ctypes.c_ulonglong()
        query(ctypes.byref(ticks))
        return ticks.value * 100
    if sys.platform == "darwin":
        class Timebase(ctypes.Structure):
            _fields_ = [("numerator", ctypes.c_uint32), ("denominator", ctypes.c_uint32)]

        library = ctypes.CDLL(None)
        query = library.mach_absolute_time
        query.argtypes = []
        query.restype = ctypes.c_uint64
        get_scale = library.mach_timebase_info
        get_scale.argtypes = [ctypes.POINTER(Timebase)]
        get_scale.restype = ctypes.c_int
        scale = Timebase()
        if get_scale(ctypes.byref(scale)) or not scale.denominator:
            raise AssertionError("native timebase unavailable")
        return query() * scale.numerator // scale.denominator
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--mode", choices=("counter", "services"), required=True)
    args = parser.parse_args()
    lower, wall_lower = active_nanoseconds(), time.time_ns() // 1000
    result = subprocess.run(
        [str(args.runner.resolve()), "--budget", "2000000", str(args.image.resolve())],
        input=b"", capture_output=True, timeout=20, check=False,
    )
    upper, wall_upper = active_nanoseconds(), time.time_ns() // 1000
    expected_size = 48 if args.mode == "counter" else 32
    if result.returncode or result.stderr or len(result.stdout) != expected_size:
        raise AssertionError(f"compiled clock probe failed: mode={args.mode}, rc={result.returncode}, "
                             f"stdout={len(result.stdout)} bytes, stderr={result.stderr!r}")
    if args.mode == "counter":
        first, last, paired, wall, frequency, numerator, denominator, reserved = struct.unpack("<QQQQIIII", result.stdout)
        if (frequency, numerator, denominator, reserved) != (1000000000, 1, 1, 0) or not first <= paired <= last:
            raise AssertionError("counter frequency, timebase or paired sample are inconsistent")
    else:
        first, last, wall, descriptor_size, reserved = struct.unpack("<QQQII", result.stdout)
        if (descriptor_size, reserved) != (12, 0):
            raise AssertionError("clock-service wire descriptor is inconsistent")
    if not lower <= first < last <= upper:
        raise AssertionError(f"guest counter epoch or progress differs from native active time: {lower}, {first}, {last}, {upper}")
    if not wall_lower <= wall <= wall_upper:
        raise AssertionError("guest calendar observation lies outside the native wall-clock interval")
    print(f"compiled {args.mode} clocks: ABI, native clock bounds, ordered copyout and retry checks passed")


if __name__ == "__main__":
    main()
