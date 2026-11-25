# Phase 115: BSD semaphore waits and a libc-style sleep caller

`__semwait_signal` (**334**) and `__semwait_signal_nocancel` (**423**) now share the [Mach semaphore model](SEMAPHORE_MILESTONE.md), enabling a compiled caller to execute the semaphore-backed sleep sequence used by libc. Relative and absolute timeouts, error translation and constructor-to-main state have independent guest coverage.

## Source-grounded translation

The syscall contract follows [`syscalls.master`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/syscalls.master), [`__semwait_signal_nocancel` and `__posix_sem_syscall_return`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_sig.c), and [`sync_sema.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/sync_sema.c), at XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`.

- The first four arguments are 32-bit semaphore names and timeout/relative flags. Seconds are signed 64-bit; nanoseconds are signed 32-bit. Nonzero flag values are true.
- With timeout disabled, the relative flag and both time fields are ignored. A zero mutex semaphore selects an ordinary wait; otherwise the paired wait/signal path is used.
- Timed seconds with any upper-32-bit data, including negative values, clamp to UINT32_MAX and clear nanoseconds. Immediate token acquisition after that truncation consumes the token but reports EINTR. A queued/self-awakened continuation follows the ordinary continuation result mapping.
- Absolute timeouts first subtract a host wall-clock snapshot, including a nanosecond borrow. Already-expired deadlines become zero-duration polls before semaphore timeout validation. The native wall adapter has microsecond precision.
- Mach success maps to BSD success, KERN_ABORTED to EINTR (4), timeout to ETIMEDOUT (60), and other kernel results to EINVAL (22). BSD carry reflects that result.
- Host clock/wait failures and `wait_budget_exhausted` remain runtime stops, preserving committed signal effects. No guest error is fabricated for an exhausted runner allowance.

Both syscall aliases use the same implementation because guest pthread cancellation is not yet modeled. BSD dispatch now receives a mutable shared Mach context, keeping semaphore state continuous across Mach calls, constructors and `main`.

[Phase 116](COOPERATIVE_SEMAPHORE_MILESTONE.md) adds cooperative dispatch for host-managed contexts. Parked BSD calls retain their arguments and apply the continuation result mapping once, when the context resumes.

## Compiled libc-style sequence

The independent [C caller](../tests/guest/semwait_probe.c) adapts the UNIX03 sequence from Apple's [`gen/nanosleep.c`](https://github.com/apple-oss-distributions/Libc/blob/71bbe350ab79eef58113991d817ccc6165061a64/gen/nanosleep.c):

1. Obtain SYSTEM_CLOCK and create a zero-count semaphore.
2. Optionally read the clock for a remaining-time calculation.
3. Call the appropriate `__semwait_signal` alias with a relative timeout.
4. Treat ETIMEDOUT as successful sleep; update remaining time only on EINTR.

The probe exercises both aliases, normal remaining-buffer preservation, absolute deadlines, paired signaling and the truncated-timeout EINTR path. It is an adapted freestanding caller, not an unmodified stock libSystem binary or a complete pthread cancellation implementation.

A second build runs the sequence in a constructor, then reuses its clock and semaphore in `main`. A small wait allowance stops inside initialization; a larger-but-insufficient allowance stops in `main`; a sufficient allowance completes. Initializer diagnostics now expose specific BSD dispatch errors as well as Mach errors.

## Evidence and artifacts

```sh
ctest --test-dir build-jit -C Release -R 'darwin-semwait-signal|macho-run-compiled-semwait' --output-on-failure --timeout 30
python -m unittest discover -s tests -p test_measure_coverage.py -v
```

[Core tests](../tests/test_darwin_semwait.cpp) verify field widths, flag interpretation, error precedence, wall-clock subtraction, truncation and host failures. The [guest checker](../tests/check_semaphore_guest.py) independently brackets active time, checks real timeout durations and verifies shared startup state and allowance exhaustion. Reference-derived coverage includes the two task-service semaphore routines by subsystem and message number.

Local verification on **2026-11-15** passed **42/42 core suites**, **104/104 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release. See [PROGRESS.md](PROGRESS.md).

Clang/LLD 22.1.3 produced both `arm64-apple-macos13` artifacts with chained fixups and no post-link patching:

| Artifact | SHA-256 |
| --- | --- |
| `semwait.arm64` | `1da85e9a0b8e33da18061e67f178bb8b0065f60267bc799d4fac5da9bbf92baf` |
| `semwait-startup.arm64` | `5d5e49fe8a3ef096290a9e5364cac40e2fed8d9e31c1e9f105c67b74f672600b` |
