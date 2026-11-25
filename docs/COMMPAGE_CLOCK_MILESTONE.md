# Phase 123: live ARM64 commpage clocks

The data commpage now supplies the clock fields used by ARM64 libsyscall's absolute, continuous and approximate-time paths. Clock values come from a read-only runtime-owned backing bound to the current execution's counter adapter.

## Published fields

Offsets are relative to **0x0000000fffffc000**, following [`arm/cpu_capabilities.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/arm/cpu_capabilities.h) at XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`.

| Offset | Field | Runtime value |
| --- | --- | --- |
| `0x088` | `_COMM_PAGE_TIMEBASE_OFFSET` | Zero: the virtual counter already reports absolute active time |
| `0x090` | `_COMM_PAGE_USER_TIMEBASE` | `USER_TIMEBASE_SPEC` (1), selecting ISB plus CNTVCT_EL0 |
| `0x091` | `_COMM_PAGE_CONT_HWCLOCK` | Zero, selecting the software continuous-time path |
| `0x098` | `_COMM_PAGE_CONT_TIMEBASE` | Live suspend offset from the current adapter |
| `0x0c0` | `_COMM_PAGE_APPROX_TIME` | An active-time observation taken for the read |
| `0x0c8` | `_COMM_PAGE_APPROX_TIME_SUPPORTED` | One |

The legacy data-page page-shift bytes and the corresponding read-only-page bytes both report 16 KiB pages. Commpage mappings have read-only maximum protection, so guest mprotect cannot make them writable or executable.

The wrapper contracts come from XNU's [`mach_absolute_time.s`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libsyscall/wrappers/mach_absolute_time.s), [`mach_continuous_time.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libsyscall/wrappers/mach_continuous_time.c), and [`mach_approximate_time.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libsyscall/wrappers/mach_approximate_time.c). The continuous wrapper reads the offset before and after its absolute sample and retries if it changed. The approximate wrapper reads the supported byte and then the cached-value location; this runtime supplies a fresh read-time snapshot rather than emulating XNU's context-switch cache cadence.

## Binding and memory behavior

`DarwinCommpageClockScope` binds the original commpage backing for a process call, initializer execution or direct Dynarmic invocation. Nested execution restores the outer source; adapter-free execution cannot borrow a previous source. Scope teardown clears the binding even if a caller retains the old backing after unmapping it.

The process and initializer scopes include syscall dispatch, so a guest `write` using an approximate-time address can perform kernel-style copyin after the CPU has returned at SVC. Static discovery reads require no clock adapter. Dynamic reads without a source, failed samples or throwing adapters report `backing_unavailable` rather than publishing stale zero values.

Broad reads stage all required samples before modifying their destination. Partial reads preserve little-endian byte semantics. Permission checks run before callbacks. Guest replacement mappings at the same virtual address remain ordinary guest memory and never acquire a clock binding. Dynamic observations do not alter executable bytes or invalidate translations.

The continuous offset's [native sampling contract](CONTINUOUS_TIME_MILESTONE.md) is a nondecreasing bracketed lower bound unless an adapter supplies an exact value. Boottime/time-of-day commpage records, always-on hardware-counter selection and stock libSystem startup remain separate compatibility targets.

## Compiled and core evidence

```sh
ctest --test-dir build-jit -C Release -R 'continuous-time-services|continuous-clock' --output-on-failure --timeout 30
```

- [Core regressions](../tests/test_continuous_time.cpp) cover static flags, live values, nested/absent adapters, staged failures, partial reads, read-only maximum protections and replacement/backing lifetimes.
- [The independently compiled guest](../tests/guest/continuous_clock.c) executes source-derived load/barrier/MRS/retry paths and direct [fast-trap veneers](../tests/guest/continuous_clock_syscalls.S).
- [The deterministic Dynarmic harness](../tests/test_continuous_guest.cpp) changes the suspend offset between two guest reads, checks exactly one retry, verifies continued active-time progression, checks copyin outside the CPU call and exercises standalone-backend binding cleanup.
- [The native checker](../tests/check_continuous_guest.py) validates active/continuous epoch bounds. A constructor-enabled build repeats the same paths before `main` through `--sysroot`, covering the separate initializer executor and its nested CPU calls.

Clang/LLD 22.1.3 produced both artifacts for `arm64-apple-macos13`, with chained fixups and no post-link patching:

| Artifact | SHA-256 |
| --- | --- |
| `continuous-clock.arm64` | `b0f5007dda2ab7ff9c282db1c7c02eceaaeba8ef2041cd3e6addbcf69a5c905b` |
| `continuous-clock-startup.arm64` | `d7d33dfb5777e119b361ade35ee6c9f17f6dedcdfd1173dba5aef18c4544f301` |

Local verification on **2026-11-15** passed **46/46 core suites**, **116/116 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release. See [PROGRESS.md](PROGRESS.md) for the full inventory and working-tree provenance.
