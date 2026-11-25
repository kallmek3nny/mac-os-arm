"""Validate compiled Darwin filesystem and packed-attribute queries."""

import argparse
import ctypes
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def allocation(path):
    if os.name != "nt":
        return path.stat().st_blocks * 512
    import msvcrt

    class StandardInfo(ctypes.Structure):
        _fields_ = [("allocation", ctypes.c_longlong), ("size", ctypes.c_longlong), ("links", ctypes.c_ulong),
                    ("deleted", ctypes.c_ubyte), ("directory", ctypes.c_ubyte)]

    query = ctypes.WinDLL("kernel32", use_last_error=True).GetFileInformationByHandleEx
    query.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
    query.restype = ctypes.c_int
    with path.open("rb") as file:
        info = StandardInfo()
        if not query(msvcrt.get_osfhandle(file.fileno()), 1, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
    return ((info.allocation + 511) // 512) * 512


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    args = parser.parse_args()
    runner = str(args.runner.resolve())
    with tempfile.TemporaryDirectory(prefix="filesystem info guest ", dir=args.image.parent) as directory:
        raw_image = Path(directory) / "raw \u96ea \U0001f680.arm64"
        shutil.copyfile(args.image, raw_image)
        no_root = subprocess.run([runner, str(raw_image.resolve()), "no-root"], input=b"", capture_output=True, timeout=20, check=False)
        if no_root.returncode or no_root.stdout or no_root.stderr:
            raise AssertionError(f"unconfigured virtual mount query failed: {no_root}")
        for mode in ("read", "write"):
            root = Path(directory) / ("r\u00f8\u00f8t-" + mode)
            (root / "bin").mkdir(parents=True)
            (root / "work").mkdir()
            name = "caf\u00e9.bin"
            data = bytes((i * 7 + 3) & 255 for i in range(32787))
            original = root / "work" / name
            original.write_bytes(data)
            os.link(original, root / "work/alias")
            os.utime(original, ns=(1_500_000_000_123456000, 1_600_000_000_654321000))
            native_allocation = allocation(original)
            links = True
            try:
                (root / "work/link").symlink_to(name)
            except OSError as error:
                if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                    raise
                links = False
            if links:
                (root / "work/dangling").symlink_to("missing")
            guest_image = "/bin/filesystem-\u96ea.arm64"
            shutil.copyfile(args.image, root / guest_image.lstrip("/"))
            total = shutil.disk_usage(root).total
            flags = ["--writable-files"] if mode == "write" else []
            result = subprocess.run(
                [runner, "--sysroot", str(root.resolve()), "--budget", "1000000", *flags,
                 guest_image, "/work/" + name, mode, "links" if links else "basic", name],
                input=b"", capture_output=True, timeout=20, check=False,
            )
            if result.returncode or result.stderr or len(result.stdout) < 2168:
                raise AssertionError(f"filesystem discovery failed ({mode}): rc={result.returncode}, "
                                     f"stdout={len(result.stdout)}, stderr={result.stderr!r}")
            fs = result.stdout[:2168]
            block_size, io_size, blocks = struct.unpack_from("<IiQ", fs)
            if block_size <= 0 or io_size <= 0 or not 0 <= total - blocks * block_size < block_size:
                raise AssertionError("guest mount capacity does not match native backing storage")
            if fs[72:88].split(b"\0")[0] != b"macosarm" or fs[88:1112].split(b"\0")[0] != b"/" or fs[1112:2136].split(b"\0")[0] != b"sysroot":
                raise AssertionError("guest mount names exposed an incorrect namespace")
            records = []
            offset = 2168
            for _ in range(3):
                length, = struct.unpack_from("<I", result.stdout, offset)
                if length < 24 or length > 2048 or offset + length > len(result.stdout):
                    raise AssertionError("invalid packed attribute length")
                records.append(result.stdout[offset:offset + length])
                offset += length
            if offset != len(result.stdout):
                raise AssertionError("unexpected packed attribute tail")
            file, volume, folder = records
            if struct.unpack_from("<Q", file, 88)[0] != len(data) or struct.unpack_from("<Q", file, 96)[0] != native_allocation:
                raise AssertionError("packed file size or allocated storage differs from native metadata")
            if struct.unpack_from("<qq", file, 52) != (1_600_000_000, 654321000):
                raise AssertionError("unaligned timestamp fields were packed incorrectly")
            if struct.unpack_from("<I", volume, 116)[0] & 1 != (mode == "read") or struct.unpack_from("<I", folder, 32)[0] != 2:
                raise AssertionError("volume flags or directory object type mismatch")
            if mode == "write":
                if (root / "work/renamed").read_bytes() != b"new object" or original.exists() or (root / "work/alias").exists():
                    raise AssertionError("descriptor attribute queries lost their retained file identity")
            elif original.read_bytes() != data:
                raise AssertionError("read-only filesystem discovery changed file data")
    print("compiled filesystem discovery: native capacity, packed attributes, short buffers and retained objects passed")


if __name__ == "__main__":
    main()
