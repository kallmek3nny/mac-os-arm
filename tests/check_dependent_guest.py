"""Run a compiler-linked executable/dylib pair through a temporary image sysroot."""

import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def check_legacy_dyld_info(data, required_streams):
    offset = 32  # mach_header_64 size
    if len(data) < offset or struct.unpack_from("<I", data)[0] != 0xfeedfacf:
        raise AssertionError("legacy fixture must be a thin little-endian 64-bit Mach-O")
    count, commands_size = struct.unpack_from("<II", data, 16)
    commands_end = offset + commands_size
    if commands_end > len(data):
        raise AssertionError("legacy fixture load commands extend past the file")

    found_legacy_info = False
    for _ in range(count):
        if offset + 8 > commands_end:
            raise AssertionError("truncated legacy fixture load command header")
        command, size = struct.unpack_from("<II", data, offset)
        if size < 8 or offset + size > commands_end:
            raise AssertionError("invalid legacy fixture load command size")
        if command in (0x22, 0x80000022):  # LC_DYLD_INFO / LC_DYLD_INFO_ONLY
            if size != 48:
                raise AssertionError("invalid legacy fixture dyld info command size")
            if any(struct.unpack_from("<I", data, offset + field)[0] for field in (28, 36)):
                raise AssertionError("legacy fixture has a weak or lazy bind stream")
            for name, field in required_streams:
                stream_offset, stream_size = struct.unpack_from("<II", data, offset + field)
                if (not stream_size or stream_offset < commands_end
                        or stream_offset + stream_size > len(data)):
                    raise AssertionError(f"legacy fixture must have a nonempty in-file dyld info {name} stream")
            found_legacy_info = True
        elif command == 0x80000033:  # LC_DYLD_EXPORTS_TRIE
            if size != 16:
                raise AssertionError("invalid legacy fixture export trie command size")
            if struct.unpack_from("<I", data, offset + 12)[0]:
                raise AssertionError("legacy fixture has a standalone export trie payload")
        elif command == 0x80000034:  # LC_DYLD_CHAINED_FIXUPS
            raise AssertionError("legacy fixture has a chained fixups command")
        offset += size
    if offset != commands_end:
        raise AssertionError("legacy fixture load commands do not fill the declared range")
    if not found_legacy_info:
        raise AssertionError("legacy fixture is missing LC_DYLD_INFO or LC_DYLD_INFO_ONLY")


def make_split_cache(library, path):
    page_size = 0x4000
    cache_base = 0x180000000
    image_base = cache_base + page_size
    linkedit_base = cache_base + 3 * page_size
    slide_info = 0x500
    member_uuid = bytes(range(1, 17))
    dylib = bytearray(library.read_bytes())
    count = struct.unpack_from("<I", dylib, 16)[0]
    flags = struct.unpack_from("<I", dylib, 24)[0]
    struct.pack_into("<I", dylib, 24, flags | 0x80000000)  # MH_DYLIB_IN_CACHE
    offset = 32
    for _ in range(count):
        command, size = struct.unpack_from("<II", dylib, offset)
        if command == 0x19:  # LC_SEGMENT_64
            name = dylib[offset + 8:offset + 24].rstrip(b"\0")
            vm_address = struct.unpack_from("<Q", dylib, offset + 24)[0]
            displacement = image_base + (0x1000 if name == b"__LINKEDIT" else 0)
            struct.pack_into("<Q", dylib, offset + 24, vm_address + displacement)
            for section in range(offset + 72, offset + size, 80):
                address = struct.unpack_from("<Q", dylib, section + 32)[0]
                struct.pack_into("<Q", dylib, section + 32, address + displacement)
        elif command in (0x22, 0x80000022):  # LC_DYLD_INFO[_ONLY]
            rebase_offset, rebase_size = struct.unpack_from("<II", dylib, offset + 8)
            if dylib[rebase_offset:rebase_offset + rebase_size].rstrip(b"\0") != b"\x11\x21\x00\x51":
                raise AssertionError("cache fixture expects one pointer rebase at the start of __DATA")
            struct.pack_into("<II", dylib, offset + 8, 0, 0)
        offset += size

    target = struct.unpack_from("<Q", dylib, page_size)[0]
    if target >= page_size:
        raise AssertionError("cache fixture expects the rebased pointer to reference __TEXT")
    struct.pack_into("<Q", dylib, page_size, image_base + target - cache_base)

    main = bytearray(3 * page_size)
    member = bytearray(page_size)
    for cache, uuid, count in ((main, bytes(16), 2), (member, member_uuid, 1)):
        cache[:16] = b"dyld_v1  arm64e\0"
        struct.pack_into("<II", cache, 0x10, 0x200, count)
        struct.pack_into("<16s", cache, 0x58, uuid)
        struct.pack_into("<QQ", cache, 0xe0, cache_base, 5 * page_size)
    struct.pack_into("<QQ", main, 0x1f0, 4 * page_size, page_size)  # DynamicRegion

    text = (cache_base, 2 * page_size, 0, 5, 5)
    data = (cache_base + 2 * page_size, page_size, 2 * page_size, 3, 3)
    struct.pack_into("<QQQII", main, 0x200, *text)
    struct.pack_into("<QQQII", main, 0x220, *data)
    struct.pack_into("<II", main, 0x138, 0x380, 2)
    struct.pack_into("<QQQQQQII", main, 0x380, *text[:3], 0, 0, 0, *text[3:])
    struct.pack_into("<QQQQQQII", main, 0x3b8, *data[:3], slide_info, 26, 0, *data[3:])
    struct.pack_into("<III4xQH", main, slide_info, 5, page_size, 1, cache_base, 0)
    struct.pack_into("<II", main, 0x188, 0x340, 1)
    struct.pack_into("<16sQ32s", main, 0x340, member_uuid, linkedit_base - cache_base, b".01")
    struct.pack_into("<II", main, 0x1c0, 0x260, 1)
    struct.pack_into("<QQQII", main, 0x260, image_base, 0, 0, 0x300, 0)
    install_name = b"/usr/lib/libguest.dylib\0"
    main[0x300:0x300 + len(install_name)] = install_name
    main[page_size:] = dylib[:2 * page_size]
    struct.pack_into("<QQQII", member, 0x200, linkedit_base, page_size, 0, 1, 1)
    linkedit = dylib[2 * page_size:]
    member[0x1000:0x1000 + len(linkedit)] = linkedit
    path.write_bytes(main)
    path.with_suffix(".01").write_bytes(member)


def make_dylinker(path):
    """Build an MH_DYLINKER that checks the kernel entry ABI before exiting."""
    page = 0x4000
    entry = 0x400
    image = bytearray(page + 8)
    struct.pack_into("<8I", image, 0, 0xfeedfacf, 0x0100000c, 0, 7, 4, 72 + 72 + 288 + 16, 0, 0)
    for offset, name, base, size, prot in ((32, b"__TEXT", 0, page, 5), (104, b"__LINKEDIT", page, 8, 1)):
        struct.pack_into("<II16sQQQQIIII", image, offset, 0x19, 72, name, base, page, base, size, prot, prot, 0, 0)
    struct.pack_into("<4I", image, 176, 5, 288, 6, 68)  # LC_UNIXTHREAD, ARM_THREAD_STATE64
    struct.pack_into("<Q", image, 176 + 272, entry)
    struct.pack_into("<4I", image, 464, 0x26, 16, page, 8)  # LC_FUNCTION_STARTS
    instructions = (
        0xf94003e1, 0xb9400021, 0x529f59e2, 0x72bfdda2, 0x6b02003f, 0x540002a1,  # **sp == MH_MAGIC_64
        0xf94007e1, 0xf1000c3f, 0x54000241,  # argc at sp+8 == 3
        0xf94013e1, 0x39400021, 0x7101d03f, 0x540001c1,  # argv[2][0] == 't'
        0xd10043ff, 0x910003e0, 0xd28024d0, 0xd4001001, 0x54000122,  # shared_region_check_np(sp - 16)
        0xf94003e1, 0xf940f822, 0x8b010042,  # dynamic data = cache + *(cache + 0x1f0)
        0x39403843, 0x7100cc7f, 0x54000061,  # last byte of the v3 magic is '3'
        0xd28005e0, 0x14000002, 0xd2800c60, 0xd2800030, 0xd4001001,  # exit(47) or exit(99) on failure
    )
    struct.pack_into(f"<{len(instructions)}I", image, entry, *instructions)
    path.write_bytes(image)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--library", required=True, type=Path)
    parser.add_argument("--legacy-library", type=Path)
    parser.add_argument("--legacy-image", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="guest sysroot ", dir=args.image.parent) as directory:
        root = Path(directory)
        (root / "bin").mkdir()
        (root / "usr/lib").mkdir(parents=True)
        executable = root / "bin/dependent.arm64"
        shutil.copyfile(args.image, executable)
        library = root / "usr/lib/libguest.dylib"
        shutil.copyfile(args.library, library)

        def run(budget, *options):
            return subprocess.run(
                [str(args.runner.resolve()), "--trace-syscalls", "--sysroot", str(root.resolve()),
                 "--budget", str(budget), *options, "/bin/../bin/dependent.arm64", "one", "two"],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )

        result = run(200000)
        if result.returncode != 43 or result.stdout != b"compiled dylib\n":
            raise AssertionError(f"compiled dylib did not initialize/bind/execute: {result}")
        trace = result.stderr.decode("utf-8")
        if ("syscall=20 " not in trace or "syscall=4 " not in trace or "exit=43" not in trace
                or trace.index("syscall=20 ") > trace.index("syscall=4 ")):
            raise AssertionError(f"initializer and main trace is incomplete: {trace}")

        if args.legacy_library:
            shutil.copyfile(args.legacy_library, library)
            check_legacy_dyld_info(library.read_bytes(), (("rebase", 8), ("export", 40)))
            legacy = run(200000)
            if legacy.returncode != 43 or legacy.stdout != b"compiled dylib\n":
                raise AssertionError(f"dylib with legacy rebases and exports failed: {legacy}")

        if args.legacy_image:
            check_legacy_dyld_info(args.legacy_image.read_bytes(), (("bind", 16),))
            shutil.copyfile(args.legacy_image, executable)
            legacy = run(200000)
            if legacy.returncode != 43 or legacy.stdout != b"compiled dylib\n":
                raise AssertionError(f"executable with legacy binds failed: {legacy}")
            shutil.copyfile(args.image, executable)

        # Exercise selection, relocation, fixups and constructors together for
        # an unchanged compiled dylib embedded in a universal container.
        thin_library = args.library.read_bytes()
        subtype = struct.unpack_from("<I", thin_library, 8)[0]
        header = struct.pack(">IIIIIII", 0xcafebabe, 1, 0x0100000c, subtype, 0x4000, len(thin_library), 14)
        library.write_bytes(header + bytes(0x4000 - len(header)) + thin_library)
        universal = run(200000)
        if universal.returncode != 43 or universal.stdout != b"compiled dylib\n":
            raise AssertionError(f"universal dylib failed to relocate and initialize: {universal}")

        limited = run(1)
        if (limited.returncode != 1 or limited.stdout or b"instructions=1" not in limited.stderr
                or b"total_instruction_budget" not in limited.stderr):
            raise AssertionError(f"initializer exceeded the shared instruction budget: {limited}")

        relative = subprocess.run(
            [str(args.runner.resolve()), "--sysroot", str(root.resolve()), "bin/dependent.arm64"],
            input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
        )
        if relative.returncode != 2 or b"absolute POSIX guest image path" not in relative.stderr:
            raise AssertionError(f"relative sysroot path did not report a usage error: {relative}")

        library.unlink()
        missing = run(200000)
        if missing.returncode != 1 or missing.stdout or b"dependency_not_found" not in missing.stderr:
            raise AssertionError(f"missing dylib did not stop before main: {missing}")

        if args.legacy_library:
            cache = root / "dyld_shared_cache_arm64e"
            make_split_cache(args.legacy_library, cache)
            cache_option = ("--shared-cache", str(cache))
            cached = run(200000, *cache_option)
            if cached.returncode != 43 or cached.stdout != b"compiled dylib\n":
                raise AssertionError(f"split cache initializer, binding or slide fixups failed: {cached}")
            if (b"syscall=20 " not in cached.stderr or b"syscall=4 " not in cached.stderr
                    or cached.stderr.index(b"syscall=20 ") > cached.stderr.index(b"syscall=4 ")):
                raise AssertionError(f"split cache initializer did not run before main: {cached}")

            cache_only = subprocess.run(
                [str(args.runner.resolve()), *cache_option, str(executable.resolve()), "one", "two"],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if cache_only.returncode != 43 or cache_only.stdout != b"compiled dylib\n":
                raise AssertionError(f"cache-only resolution failed: {cache_only}")

            native = (*cache_option, "--native-dyld")
            missing_loader = run(100, *native)
            if missing_loader.returncode != 1 or b"dylinker_failure" not in missing_loader.stderr:
                raise AssertionError(f"missing native loader did not fail at startup: {missing_loader}")
            make_dylinker(root / "usr/lib/dyld")
            limited = run(1, *native)
            if limited.returncode != 1 or b"stop=instruction_budget instructions=1 " not in limited.stderr:
                raise AssertionError(f"native loader did not honor the instruction budget: {limited}")
            loaded = run(100, *native)
            if (loaded.returncode != 47 or loaded.stdout or b"syscall=294 " not in loaded.stderr
                    or b"exit=47" not in loaded.stderr or b"syscall=20 " in loaded.stderr):
                raise AssertionError(f"native loader entry, stack or cache discovery failed: {loaded}")

            member = cache.with_suffix(".01")
            wrong_uuid = bytearray(member.read_bytes())
            wrong_uuid[0x58] ^= 0xff
            member.write_bytes(wrong_uuid)
            invalid = run(200000, *cache_option)
            if invalid.returncode != 1 or invalid.stdout or b"shared_cache_failure" not in invalid.stderr:
                raise AssertionError(f"split cache member identity mismatch went undetected: {invalid}")
            member.unlink()
            missing = run(200000, *cache_option)
            if missing.returncode != 2 or missing.stdout or b"unable to map shared-cache file" not in missing.stderr:
                raise AssertionError(f"missing split member went undetected: {missing}")
    print("compiled guest dylib: passed")


if __name__ == "__main__":
    main()
