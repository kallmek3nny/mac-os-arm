# Phase 112: bounded Mach deadline waits

`mach_wait_until` (trap **-90**) now waits against the same host-backed nanosecond epoch used by [Mach absolute time](TIMEBASE_MILESTONE.md). The runner exposes a separate cumulative wait allowance through `--wait-budget-ms`, defaulting to **5,000 ms**.

## Source-grounded contract

The implementation follows XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`: [`mach/syscall_sw.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/syscall_sw.h), [`mach_wait_until_trap` and its continuation](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/clock.c), and [`waitq_assert_wait64_locked`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/waitq.c).

- The deadline occupies all 64 bits of x0. It is an absolute counter value, not a relative duration or Unix time.
- A completed finite wait returns KERN_SUCCESS. An interrupted wait returns KERN_ABORTED (14). NZCV is preserved.
- A **zero deadline is indefinite**: XNU arms no timeout for that value. The native runner declines it at its finite wait bound instead of returning fake immediate success. An embedding adapter may support interrupting such a wait.
- A nonzero deadline already passed completes without blocking.
- An adapter claiming successful completion before the deadline, or claiming expiry of an indefinite wait, triggers `host_contract_violation`.
- Missing/failed wait services produce `host_wait_failure`. An exhausted allowance produces `wait_budget_exhausted`. These are runtime stops, distinct from guest KERN_ABORTED.

## Native waiting and budget

The Windows adapter uses `Sleep`; POSIX adapters use `nanosleep`. Individual native sleeps are at most one second, and the active clock is checked after every wake. Early native wakes are retried until the finite deadline is reached. POSIX EINTR is reported as interruption after obtaining a wake-time sample. No guest counter is advanced artificially.

Each future wait first reserves its requested remaining interval. A request larger than the remaining allowance is declined before blocking. Completed or interrupted calls are charged the greater of that reservation and observed active-time elapsed during the wait, so timer rounding and scheduler oversleep also deplete the allowance. Interrupted reservations are not refunded. Native oversleep may exhaust the allowance, but does not retroactively turn a completed wait into an error.

The allowance belongs to the process host and spans constructors and `main`. `--wait-budget-ms 0` permits already-passed deadlines and immediate clock sleeps while admitting no future blocking interval. Values that cannot convert safely to uint64 nanoseconds are usage errors. The instruction budget remains independent.

```sh
./build-jit/macho-run --budget 100000 --wait-budget-ms 1000 ./build-jit/compiled-guest/wait.arm64 wait
```

Waiting occupies the serialized host execution thread. This does not add scheduler-aware cooperative waits, guest signal delivery, pthread cancellation, timers or stock POSIX nanosleep initialization. Native scheduling/suspend behavior and precision follow the host.

[Phase 120](COOPERATIVE_DEADLINE_MILESTONE.md) adds scheduler-aware deadline continuations for explicitly host-managed contexts, alongside this native execution mode.

## Evidence and provenance

```sh
ctest --test-dir build-jit -C Release -R 'mach-deadline-waits|macho-run-compiled-wait' --output-on-failure --timeout 30
```

[Core tests](../tests/test_mach_wait.cpp) verify full-width deadlines, interruptions, indefinite waits, invalid adapter outcomes and distinct runtime stop reasons. The independently compiled [C probe](../tests/guest/wait_probe.c) and [Mach veneers](../tests/guest/wait_syscalls.S) exercise real native delays through Dynarmic. Its [checker](../tests/check_wait_guest.py) brackets the reported times with native observations, verifies cumulative exhaustion, permits two waits with a larger allowance and rejects invalid CLI budgets. The [startup probe](../tests/check_wait_startup_guest.py) verifies the shared allowance across initialization and `main`; details are in [phase 113](CLOCK_SLEEP_MILESTONE.md).

Verification on **2026-11-15** passed **40/40 core suites**, **99/99 full JIT suites** and all five reference-coverage tests locally on Windows x86_64, GCC 16.1 Release. Clang/LLD 22.1.3 produced unchanged `wait.arm64` linker output for `arm64-apple-macos11`. SHA-256:

```text
6d7ca2611d40a2281f01ad3d4ebe521cab095415a0b1c9e31eefc98202b99f13
```
