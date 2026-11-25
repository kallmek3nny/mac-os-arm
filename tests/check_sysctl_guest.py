"""Compare compiled Darwin system queries with the guest model and native RAM."""

import argparse
import ctypes
import os
from pathlib import Path
import struct
import subprocess
import sys


def native_memory():
    if os.name == "nt":
        class MemoryStatus(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong),
                        ("physical", ctypes.c_ulonglong), ("available", ctypes.c_ulonglong),
                        ("pagefile", ctypes.c_ulonglong), ("pagefile_available", ctypes.c_ulonglong),
                        ("virtual", ctypes.c_ulonglong), ("virtual_available", ctypes.c_ulonglong),
                        ("extended_available", ctypes.c_ulonglong)]

        status = MemoryStatus()
        status.length = ctypes.sizeof(status)
        query = ctypes.WinDLL("kernel32", use_last_error=True).GlobalMemoryStatusEx
        query.argtypes = [ctypes.POINTER(MemoryStatus)]
        query.restype = ctypes.c_int
        if not query(ctypes.byref(status)):
            raise ctypes.WinError(ctypes.get_last_error())
        return status.physical
    if sys.platform == "darwin":
        value, size = ctypes.c_uint64(), ctypes.c_size_t(8)
        query = ctypes.CDLL(None, use_errno=True).sysctlbyname
        query.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
        query.restype = ctypes.c_int
        if query(b"hw.memsize", ctypes.byref(value), ctypes.byref(size), None, 0) or size.value != 8:
            raise OSError(ctypes.get_errno(), "native memory query failed")
        return value.value
    return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")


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
        raise AssertionError(f"compiled sysctl probe failed: rc={result.returncode}, "
                             f"stdout={len(result.stdout)} bytes, stderr={result.stderr!r}")
    physical, page, cpus, cpu_type, discovered, reserved = struct.unpack("<QQIIII", result.stdout)
    if physical != native_memory() or physical == 0:
        raise AssertionError("guest hw.memsize does not match native physical backing capacity")
    if (page, cpus, cpu_type, reserved) != (16384, 1, 0x0100000c, 0) or discovered < 12:
        raise AssertionError("guest architecture or registry discovery does not match the runtime model")
    print(f"compiled sysctl: numeric/named queries, metadata walk, allocator geometry and native RAM passed ({discovered} data nodes)")


if __name__ == "__main__":
    main()
