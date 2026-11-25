"""Validate compiled Darwin waits, real elapsed time and cumulative wait bounds."""

import argparse
from pathlib import Path
import struct
import subprocess

from check_time_guest import active_nanoseconds


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--mode", choices=("wait", "sleep"), required=True)
    args = parser.parse_args()
    runner, image = str(args.runner.resolve()), str(args.image.resolve())

    def run(scenario=None, wait_budget=None):
        options = [runner, "--budget", "100000"]
        if wait_budget is not None:
            options += ["--wait-budget-ms", str(wait_budget)]
        options += [image, args.mode]
        if scenario:
            options.append(scenario)
        return subprocess.run(options, input=b"", capture_output=True, timeout=20, check=False)

    lower = active_nanoseconds()
    result = run()
    upper = active_nanoseconds()
    if result.returncode or result.stderr or len(result.stdout) != 40:
        raise AssertionError(f"compiled {args.mode} probe failed: rc={result.returncode}, stdout={result.stdout!r}, stderr={result.stderr!r}")
    start, deadline, wakeup, end, duration, operation = struct.unpack("<QQQQII", result.stdout)
    if (duration, operation) != (20000000, 2 if args.mode == "sleep" else 1):
        raise AssertionError("wait probe report has an unexpected operation or duration")
    if not lower <= start < deadline <= wakeup <= end <= upper or deadline - start != duration:
        raise AssertionError("guest wait completed before its deadline or used a different native clock epoch")

    past = run("past", 0)
    if past.returncode or past.stdout or past.stderr:
        raise AssertionError(f"already-passed waits must succeed with no wait allowance: {past}")
    for scenario, budget, prefix in [("huge", 25, b""), ("cumulative", 150, b"one\n")]:
        bounded = run(scenario, budget)
        if bounded.returncode != 1 or bounded.stdout != prefix or b"mach_trap=wait_budget_exhausted" not in bounded.stderr:
            raise AssertionError(f"{scenario} wait did not stop at the runner bound: {bounded}")
    allowed = run("cumulative", 1000)
    if allowed.returncode or allowed.stderr or allowed.stdout != b"one\ntwo\n":
        raise AssertionError(f"two waits within the configured allowance should complete: {allowed}")
    if args.mode == "wait":
        indefinite = run("zero", 1000)
        if indefinite.returncode != 1 or indefinite.stdout or b"mach_trap=wait_budget_exhausted" not in indefinite.stderr:
            raise AssertionError("an indefinite zero-deadline wait must not be treated as immediate success")
        for invalid in ["-1", "1x", "18446744073710", "18446744073709551616"]:
            parsed = run("past", invalid)
            if parsed.returncode != 2 or parsed.stdout or b"invalid wait budget" not in parsed.stderr:
                raise AssertionError(f"invalid wait allowance accepted: {invalid!r}")
    print(f"compiled {args.mode}: native deadline, Mach return/copyout and cumulative wait-budget checks passed")


if __name__ == "__main__":
    main()
