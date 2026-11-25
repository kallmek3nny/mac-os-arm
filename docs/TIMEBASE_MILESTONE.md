# Phase 110: Mach absolute time and ARM64 counters

The runtime now supplies one host-backed active-time clock to ARM64 counter reads, the Mach absolute-time trap and paired `gettimeofday` results. Guest ticks are nanoseconds: `mach_timebase_info` reports numerator/denominator **1/1**, and `CNTFRQ_EL0` reports **1,000,000,000** ticks per second. This is a virtual timebase, not an Apple CPU frequency.

## ABI sources and dispatch

The implementation follows XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`:

- [`mach/arm/traps.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/arm/traps.h) and [`arm64/sleh.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/arm64/sleh.c) define the special absolute-time trap **-3** and its scalar return.
- [`mach/syscall_sw.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/syscall_sw.h) and [`kern/clock.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/clock.c) define timebase-info trap **-89**, its two 32-bit output fields, and its intentional disregard of copyout errors.
- [`libsyscall/wrappers/mach_absolute_time.s`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libsyscall/wrappers/mach_absolute_time.s) uses `mov w16, #-3` for the kernel fallback and `CNTVCT_EL0` for ordinary user counter reads.
- [`bsd/kern/kern_time.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_time.c) defines `gettimeofday`'s ordered timeval, timezone and absolute-time outputs.

Trap selection now interprets the signed low 32 bits of x16, including negative values written through w16. BSD dispatch likewise uses the low word. Trace events report the normalized trap number. Mach clock returns preserve NZCV; BSD errors use carry and errno.

The timebase trap writes eight bytes and returns KERN_SUCCESS even if the destination faults, matching XNU. Runtime memory preflight preserves a valid prefix when a later fragment is inaccessible. The absolute-time trap returns all 64 counter bits; an absent or failed host clock stops the process with `host_clock_failure` because this scalar ABI has no errno result channel.

## Native clock and CPU integration

| Host | Active-time source |
| --- | --- |
| Windows | `QueryUnbiasedInterruptTimePrecise`, with checked conversion from 100 ns units; linked through `mincore` |
| macOS | `clock_gettime(CLOCK_UPTIME_RAW)` |
| Linux | `clock_gettime(CLOCK_MONOTONIC)` |

These sources exclude host suspend time. Linux retains its native monotonic clock discipline; this does not emulate an unslewed Apple hardware oscillator. Nanosecond representation is not a promise of nanosecond measurement accuracy.

`ExecutionBackend::run_with_counter` receives a per-call `CpuCounterSource`. Process execution supplies its host adapter, and Dynarmic clears the pointer when the call returns. `CNTPCT_EL0` uses Dynarmic's callback. The pinned frontend lacks `CNTVCT_EL0`, so the runtime executes that one MRS at the existing instruction boundary, honoring all GPR destinations and XZR without changing guest code. Both paths consume the normal instruction budget and fail explicitly if no counter is available. `CNTFRQ_EL0` is configured from the same timebase constant.

`hw.tbfrequency` and numeric `HW_TB_FREQ` / `hw.tbfrequency_compat` expose eight-byte and four-byte frequency values through [sysctl discovery](SYSCTL_MILESTONE.md). The named value retains the existing four-byte narrowing rules.

## Paired wall and absolute time

`gettimeofday` now supports its third output pointer. A new host pair observation supplies both wall time and the absolute counter; wall-only calls retain their own observation path. The native adapter brackets the wall-clock read with active-time samples and returns the midpoint using overflow-safe arithmetic. This pair is bounded by those samples, not hardware-atomic.

The dispatcher validates the initial timeval destination before sampling, then copies timeval, UTC timezone and absolute time in order. An error in a later output retains completed earlier records. Aliased outputs follow the same order. Host failures or invalid microseconds publish neither half of a pair. Wall seconds retain the runtime's existing signed 64-bit policy, which extends XNU's current gettimeofday uint32-second cast; the older Mach clock wire ABI separately follows its 32-bit seconds rule.

The commpage still selects the kernel absolute-time fallback. Suspend offsets, continuous/approximate clocks, boottime fields, timer scheduling, sleep/wait calls and stock libSystem startup remain outside this milestone.

[Phases 112–113](CLOCK_SLEEP_MILESTONE.md) add bounded waits and fix host clock/counter forwarding in the separate initializer executor, with compiled constructor-to-main evidence.

[Phases 122–123](CONTINUOUS_TIME_MILESTONE.md) add continuous time and live commpage fields, enabling the user counter and approximate-time paths described in [the commpage milestone](COMMPAGE_CLOCK_MILESTONE.md).

## Evidence and provenance

```sh
ctest --test-dir build-jit -C Release -R 'darwin-time|dynarmic-clock-counter|macho-run-compiled-time' --output-on-failure --timeout 30
```

[Core tests](../tests/test_darwin_time.cpp) verify scalar/record widths, signed trap decoding, paired observation selection, aliasing, ordered copyout, ignored timebase faults and error contracts. [Dynarmic tests](../tests/test_dynarmic_time.cpp) exercise both counter instructions, every virtual-counter destination, exact budgets, source replacement, code invalidation and process tracing.

The independently compiled [C probe](../tests/guest/time_probe.c) uses compiler-generated MRS instructions, the published commpage fallback and direct [Darwin veneers](../tests/guest/time_syscalls.S). Its [checker](../tests/check_time_guest.py) brackets execution with native active/wall clocks, verifies a common epoch and checks positive time progress.

Local verification on **2026-11-15** passed **39/39 core suites**, **95/95 full JIT suites**, and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release. Clang/LLD 22.1.3 produced `time_probe.arm64` for `arm64-apple-macos11` without post-link patching. SHA-256:

```text
0bff58a667fad6af9aae8027f77e33ef893ba86b911959fc1a382cf7139fad8e
```
