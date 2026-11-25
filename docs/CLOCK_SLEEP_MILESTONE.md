# Phase 113: clock sleep and timed startup

`clock_sleep_trap` (**-62**) now supports relative and absolute SYSTEM_CLOCK sleeps, with source-grounded parameter ordering, legacy timespec arithmetic and wakeup copyout. It uses the [bounded native deadline waiter](MACH_WAIT_MILESTONE.md).

## ABI and error ordering

The contract follows [`clock_sleep_trap`, `clock_sleep_internal`, `check_time` and `alarm_expire`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/clock_oldops.c), [`mach/clock_types.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/clock_types.h), and the [`clock_sleep` wrapper](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libsyscall/mach/clock_sleep.c) at XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`.

Arguments are the low 32-bit clock name, sleep type, seconds and nanoseconds in w0–w3, followed by a full-width output pointer in x4. The output is an eight-byte `mach_timespec_t`: uint32 seconds and int32 nanoseconds.

| Condition | Result and output |
| --- | --- |
| Null clock name | Selects SYSTEM_CLOCK without requiring a port reference |
| Unknown or unowned clock name | KERN_INVALID_ARGUMENT; no clock observation or output |
| Owned CALENDAR_CLOCK | KERN_FAILURE; no clock observation or output |
| Invalid sleep type or nanoseconds | Clock is observed first; KERN_INVALID_VALUE (18), with the original input timespec copied out |
| Past/equal absolute target or zero relative interval | KERN_SUCCESS; current clock time copied out; no blocking call |
| Finite future target reached | KERN_SUCCESS; observed wake time copied out |
| Wait interrupted | KERN_ABORTED (14); converted target time copied out |
| Runtime clock/wait failure or exhausted bound | Runtime stop; no wakeup record published |

Type zero is absolute and type one is relative. Other bits are invalid. Nanoseconds must be in `[0, 1000000000)`. Seconds use their uint32 Mach representation; the sign bit is not independently rejected. Relative addition carries nanoseconds and wraps seconds at 32 bits before comparison, following `ADD_MACH_TIMESPEC`.

Future targets are converted to a checked deadline in the current full-width active-time epoch. At an extreme counter value, a deadline that cannot fit uint64 stops at the runtime wait bound instead of wrapping. The native waiter validates successful wake times; a sample earlier than the initial observation is a host contract violation.

XNU deliberately ignores wakeup copyout errors, including the copyout accompanying KERN_INVALID_VALUE. A bad pointer therefore does not prevent a valid future sleep or replace its return code. The runtime preflights the entire eight-byte record, preserving a writable prefix when a later fragment is inaccessible. Mach return values preserve NZCV.

## Initializer clock integration

The compiled startup probe found that the separate initializer executor had not been passing its host to Mach dispatch or CPU counter reads. It now calls `run_with_counter` and supplies the same host adapter to Mach dispatch as normal process execution.

An independently compiled [constructor](../tests/guest/wait_startup.c) reads CNTVCT, calls Mach absolute time, waits 100 ms and writes `init`. Its `main` writes `main`, performs a 100 ms clock sleep and writes `done`:

- A 1,000 ms allowance completes both stages.
- A 150 ms allowance completes the constructor but stops the main sleep.
- A 50 ms allowance stops inside the constructor before either stage marker.

The [checker](../tests/check_wait_startup_guest.py) loads the image through `--sysroot`, exercising real chained-fixup/initializer bootstrap. Initializer diagnostics now retain the specific Mach failure, including `wait_budget_exhausted`, without requiring syscall tracing.

These are serialized native waits. Cooperative scheduler blocking, guest signal handlers/cancellation and the semaphore-backed stock POSIX nanosleep path remain pending.

[Phase 115](SEMWAIT_MILESTONE.md) adds the semaphore-backed ABI and an adapted, independently compiled libc-style sleep caller. Full stock-library execution and cancellation remain separate acceptance targets.

[Phase 121](COOPERATIVE_CLOCK_SLEEP_MILESTONE.md) adds cooperative clock sleeps and deferred wakeup copyout through the host-managed scheduler.

## Evidence and provenance

```sh
ctest --test-dir build-jit -C Release -R 'mach-deadline-waits|macho-run-compiled-sleep|macho-run-compiled-wait-startup' --output-on-failure --timeout 30
```

[Core tests](../tests/test_mach_wait.cpp) cover rights, widths, error ordering, modulo arithmetic, interruptions, malformed adapter responses and protected copyout. The [C sleep probe](../tests/guest/wait_probe.c) verifies native elapsed time, named/null clocks, released rights, ignored output faults and cumulative limits. Its `wait.arm64` artifact hash is recorded in [phase 112](MACH_WAIT_MILESTONE.md).

Verification on **2026-11-15** passed **40/40 core suites**, **99/99 full JIT suites** and all five reference-coverage tests locally on Windows x86_64, GCC 16.1 Release. See [PROGRESS.md](PROGRESS.md). Clang/LLD 22.1.3 produced `wait-startup.arm64` for `arm64-apple-macos13`, linked with `-fixup_chains` and no post-link patching. SHA-256:

```text
7eec6d2f6adb37d246b81b022453e99c64571e440bf635dc8ae7554d6e40ef97
```
