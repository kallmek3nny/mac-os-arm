"""Run the independently compiled Mach port lifecycle and request/reply probe."""

import argparse
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    args = parser.parse_args()
    result = subprocess.run([str(args.runner.resolve()), "--budget", "200000", str(args.image.resolve())],
                            input=b"", capture_output=True, timeout=20, check=False)
    if result.returncode or result.stderr or result.stdout != b"mach ports ok\n":
        raise AssertionError(f"Mach port guest failed: rc={result.returncode}, stdout={result.stdout!r}, stderr={result.stderr!r}")
    print("compiled Mach port lifecycle, name and port-set enumeration, and send-once request/reply passed")


if __name__ == "__main__":
    main()
