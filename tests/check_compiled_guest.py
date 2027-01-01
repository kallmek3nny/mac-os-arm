"""Execute an untouched, independently linked ARM64 CLI and verify host-visible behavior."""

import argparse
from pathlib import Path
import subprocess
import struct
import tempfile


def check_universal(args):
    thin = args.image.read_bytes()
    subtype = struct.unpack_from("<I", thin, 8)[0]
    with tempfile.TemporaryDirectory(prefix="universal-", dir=args.image.parent) as directory:
        path = Path(directory) / "universal cli"
        for wide in (False, True):
            image = bytearray(0x8000 + len(thin))
            struct.pack_into(">II", image, 0, 0xcafebabf if wide else 0xcafebabe, 2)
            for index, (cpu, sub, offset, size) in enumerate((
                (0x01000007, 3, 0x4000, 32), (0x0100000c, subtype, 0x8000, len(thin)),
            )):
                if wide:
                    struct.pack_into(">IIQQII", image, 8 + index * 32, cpu, sub, offset, size, 14, 0)
                else:
                    struct.pack_into(">IIIII", image, 8 + index * 20, cpu, sub, offset, size, 14)
            struct.pack_into("<IIIIIIII", image, 0x4000, 0xfeedfacf, 0x01000007, 3, 2, 0, 0, 0, 0)
            image[0x8000:] = thin
            path.write_bytes(image)
            run = subprocess.run(
                [str(args.runner.resolve()), "--budget", "200000", "--", str(path.resolve()),
                 "args", "universal", "two words"],
                input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if run.returncode != 2 or run.stdout != b"universal\ntwo words\n" or run.stderr:
                raise AssertionError(f"FAT{'64' if wide else '32'} execution failed: {run}")
            inspected = subprocess.run(
                [str(args.inspector.resolve()), str(path.resolve())],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
            )
            if (inspected.returncode != 0 or b"container=fat slice_offset=0x8000 " not in inspected.stdout
                    or b"cpu=arm64" not in inspected.stdout or inspected.stderr):
                raise AssertionError(f"universal inspection failed: {inspected}")
        # A bad FAT64 size must be rejected before the program can write.
        struct.pack_into(">Q", image, 8 + 32 + 16, len(thin) + 1)
        path.write_bytes(image)
        rejected = subprocess.run(
            [str(args.runner.resolve()), str(path.resolve()), "args", "must not run"],
            input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
        )
        if rejected.returncode != 1 or rejected.stdout or b"slice=invalid_range" not in rejected.stderr:
            raise AssertionError(f"corrupt universal image was not rejected: {rejected}")
    print("compiled guest universal: passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--inspector", required=True, type=Path)
    parser.add_argument("--case", required=True, choices=("args", "env", "echo", "enosys", "budget", "universal", "spawn-actions"))
    args = parser.parse_args()
    if args.case == "universal":
        check_universal(args)
        return
    if args.case == "spawn-actions":
        with tempfile.TemporaryDirectory(prefix="spawn-") as directory:
            root = Path(directory)
            (root / "spawn").write_bytes(args.image.read_bytes())
            (root / "payload").mkdir()
            (root / "payload/in").write_bytes(b"ok")
            run = subprocess.run([str(args.runner.resolve()), "--budget", "200000", "--sysroot", str(root), "/spawn"],
                                 input=b"", capture_output=True, timeout=20, check=False)
            if run.returncode != 43 or run.stdout != b"dup\nok\nok\n" or run.stderr:
                raise AssertionError(f"compiled spawn actions failed: {run}")
        print("compiled guest spawn actions: passed")
        return
    options = ["--budget", "200000"]
    stdin = b""
    expected_stdout = b""
    if args.case == "args":
        # A partial numeric conversion must never enqueue a different event
        # or start the guest. These cases also cover malformed key options.
        invalid = (("--inject-click", "1px,2"), ("--inject-click", "1,2,3"),
                   ("--inject-drag", "0,0,1,2x"), ("--inject-drag", "0,,1,2"),
                   ("--inject-right-click", "1,2x"), ("--inject-right-drag", "-2,3,4"),
                   ("--inject-scroll", "0,1,2147483648"), ("--inject-scroll", "0,1,-3.5"),
                   ("--inject-text", "A\u00e9"), ("--inject-cmd-key", "ab"))
        for flag, value in invalid:
            rejected = subprocess.run([str(args.runner.resolve()), flag, value, str(args.image.resolve()), "args", "ran"],
                                      input=b"", capture_output=True, timeout=20, check=False)
            if rejected.returncode != 2 or rejected.stdout or flag.encode() not in rejected.stderr:
                raise AssertionError(f"malformed input option accepted: {rejected}")
        options.extend(["--inject-click", "-2,3", "--inject-drag", "-2147483648,2147483647,2147483647,-2147483648",
                        "--inject-right-click", "5,-6", "--inject-right-drag", "600,260,160,260",
                        "--inject-scroll", "1,2,-2147483648", "--inject-text", "Hi!+_?7", "--inject-cmd-key", ","])
        guest_args = ["args", "first", "", "two words", "arm64", "caf\u00e9 \u96ea \U0001f680"]
        expected_stdout = "first\n\ntwo words\narm64\ncaf\u00e9 \u96ea \U0001f680\n".encode("utf-8")
        expected_exit = 5
    elif args.case == "env":
        for invalid in ("no_separator", "=empty_name"):
            rejected = subprocess.run([str(args.runner.resolve()), "--env", invalid, str(args.image.resolve()), "env"],
                                      input=b"", capture_output=True, timeout=20, check=False)
            if rejected.returncode != 2 or rejected.stdout or b"NAME=VALUE" not in rejected.stderr:
                raise AssertionError(f"malformed environment assignment accepted: {rejected}")
        options.extend(["--env", "A=first", "--env", "AB=", "--env", "A=snow \u96ea=x"])
        guest_args = ["env"]
        expected_stdout = "A=snow \u96ea=x\nAB=\n".encode("utf-8")
        expected_exit = 0
    elif args.case == "echo":
        guest_args = ["echo"]
        # Includes NUL, Windows text-mode EOF (0x1a), CRLF and every other byte;
        # crosses the guest's 4 KiB buffer and requires repeated reads/writes.
        stdin = b"A" * 9000 + bytes(range(256)) * 40 + b"\r\nlast line\n"
        expected_stdout = stdin
        expected_exit = 0
    elif args.case == "enosys":
        options.append("--trace-syscalls")
        guest_args = ["enosys"]
        expected_exit = 78
    else:
        options = ["--budget", "20000"]
        guest_args = ["spin"]
        expected_exit = 1

    result = subprocess.run(
        [str(args.runner.resolve()), *options, str(args.image.resolve()), *guest_args],
        input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
    )
    if result.returncode != expected_exit or result.stdout != expected_stdout:
        raise AssertionError(
            f"{args.case}: exit={result.returncode}, expected={expected_exit}; "
            f"stdout bytes={len(result.stdout)}, expected={len(expected_stdout)}; "
            f"stderr={result.stderr!r}"
        )
    if args.case == "enosys":
        lines = result.stderr.decode("utf-8").splitlines()
        if not any("syscall=65535" in line and "errno=78" in line and "pc=0x" in line for line in lines):
            raise AssertionError(f"missing unsupported-call diagnostic: {result.stderr!r}")
        if not any("syscall=1 " in line and "exit=78" in line for line in lines):
            raise AssertionError(f"missing main-return exit trace: {result.stderr!r}")
        capped = subprocess.run(
            [str(args.runner.resolve()), "--trace-syscalls", "--budget", "200000",
             str(args.image.resolve()), "trace"],
            input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False,
        )
        capped_lines = capped.stderr.decode("utf-8").splitlines()
        if (capped.returncode != 78 or capped.stdout or len(capped_lines) != 1025
                or sum("syscall=65535" in line and "errno=78" in line for line in capped_lines) != 1024
                or capped_lines[-1] != "macho-run: syscall trace truncated after 1024 events"):
            raise AssertionError(f"trace cap or continued execution failed: exit={capped.returncode}, "
                                 f"lines={len(capped_lines)}")
    elif args.case == "budget":
        if b"stop=instruction_budget" not in result.stderr or b"instructions=20000 " not in result.stderr:
            raise AssertionError(f"missing bounded-execution diagnostic: {result.stderr!r}")
    elif result.stderr:
        raise AssertionError(f"unexpected diagnostics: {result.stderr!r}")
    print(f"compiled guest {args.case}: passed")


if __name__ == "__main__":
    main()
