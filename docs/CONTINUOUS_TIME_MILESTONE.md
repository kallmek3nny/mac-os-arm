# Phase 122: suspend-inclusive Mach time

ARM64 fast trap **-4** now returns host-backed continuous time in the same nanosecond units as Mach absolute time. Continuous time includes system suspend; the active clock used for guest deadlines excludes it.

## Source contract

The ABI follows XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`:

- [`mach/arm/traps.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/arm/traps.h) defines `MACH_ARM_TRAP_CONTTIME` as -4.
- [`handle_mach_continuous_time_trap`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/arm64/sleh.c) writes the full 64-bit value to x0.
- [`mach_time.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/mach_time.h) specifies that continuous time advances during sleep.

The dispatcher accepts signed w16 trap encoding, preserves NZCV and other argument registers, and returns all uint64 values including zero. The scalar ABI has no errno channel: missing or failed host observations produce `host_clock_failure` without replacing x0 with fabricated time.

## Native domains

| Host | Active time | Continuous time |
| --- | --- | --- |
| Windows | `QueryUnbiasedInterruptTimePrecise` | `QueryInterruptTimePrecise` |
| macOS | `clock_gettime(CLOCK_UPTIME_RAW)` | `clock_gettime(CLOCK_MONOTONIC_RAW)` |
| Linux | `clock_gettime(CLOCK_MONOTONIC)` | `clock_gettime(CLOCK_BOOTTIME)` |

Conversions validate ranges before producing nanoseconds. Windows observations have 100 ns units; the POSIX paths validate seconds and nanoseconds and check multiplication/addition for overflow. The virtual counter frequency remains 1 GHz, independently of native measurement precision or oscillator discipline.

The [native macOS clock definitions](https://keith.github.io/xcode-man-pages/clock_gettime.3.html) distinguish sleep-inclusive raw monotonic time from uptime raw time. Linux's active and continuous sources share its native monotonic clock discipline.

`DarwinHostServices::continuous_time` is separate from `monotonic_time`. Mach waits, clock sleeps, semaphore deadlines and native wait-budget accounting continue to use the active domain. A core regression increases only the suspend offset and confirms that an active-time wait remains pending until its own deadline is reached.

## Software timebase sampling

The [commpage software path](COMMPAGE_CLOCK_MILESTONE.md) needs a stable offset between continuous and active time. Adapters with an exact paired source can override `continuous_time_base`. The default implementation brackets one continuous observation `C` with active observations `A0` and `A1`:

```text
lower = max(0, C - A1)
upper = C - A0
published offset = max(previous published offset, lower)
```

This retains the strongest observed lower bound instead of turning normal query-latency variation into backwards timebase changes. Backwards active samples, continuous time below the first active sample, or an upper bound below an already-published offset fail explicitly. Invalid samples leave the previous bound intact.

The offset is a bracketed estimate, not a hardware-atomic measurement. With a stable suspend offset, its uncertainty follows the observation interval and native clock precision. The kernel fast trap uses its direct continuous observation; it does not reconstruct time from this estimate.

## Evidence

```sh
ctest --test-dir build-jit -C Release -R 'continuous-time-services|continuous-clock' --output-on-failure --timeout 30
```

[Core tests](../tests/test_continuous_time.cpp) cover full-width returns, flags, failures, domain isolation, offset bounds, jitter, simulated suspend and recovery. The [compiled guest](../tests/guest/continuous_clock.c) compares direct continuous returns with the software paths. Its [native checker](../tests/check_continuous_guest.py) brackets output with independent host active/continuous observations; a [deterministic Dynarmic test](../tests/test_continuous_guest.cpp) injects a suspend-offset change during the guest's read/retry sequence.

Local verification on **2026-11-15** passed **46/46 core suites**, **116/116 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release, with guest Clang/LLD 22.1.3. Actual machine suspend was not induced by the tests; suspend transitions are covered by the deterministic adapter. Artifact hashes are in [phase 123](COMMPAGE_CLOCK_MILESTONE.md), and complete working-tree provenance is in [PROGRESS.md](PROGRESS.md).
