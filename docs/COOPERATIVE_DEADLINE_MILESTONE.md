# Phase 120: cooperative Mach deadline waits

`mach_wait_until` now parks an explicitly host-managed guest context. Other runnable contexts continue through the [automatic scheduler](GUEST_SCHEDULER_MILESTONE.md), and the deadline uses its existing bounded idle-wait path.

## ABI and continuation

The return contract follows XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`: [`mach_wait_until_trap` and its continuation](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/clock.c) and [`waitq_assert_wait64_locked`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/waitq.c).

- Trap **-90** consumes the full 64-bit absolute deadline in x0. A reached finite deadline returns KERN_SUCCESS; an explicitly interrupted wait returns KERN_ABORTED (14). Mach returns preserve NZCV.
- A nonzero deadline already reached completes immediately. A future deadline creates a saved continuation and returns a blocked process result to the host.
- Deadline **zero** is indefinite. Cooperative registration needs no clock or native wait adapter for that form; an idle group reports `waiting` until an external event completes it.
- Parking preserves the original argument registers. The saved PC is already past SVC, so resumption publishes the selected result without executing the trap again.

The [shared continuation implementation](../src/mach_continuation.cpp) stores an explicit wait kind: semaphore, absolute deadline or clock sleep. The same **64-slot table**, with at most one live wait per exact thread identity, serves all kinds. Existing semaphore continuation API names remain aliases to the generalized operations.

Expiration selects KERN_SUCCESS for clock/deadline waits and KERN_OPERATION_TIMED_OUT for semaphore waits. Signals, broadcasts and semaphore destruction select only semaphore records. A selected completion cannot be overwritten by later expiry or interruption. Context retirement and process/group teardown discard pending and unconsumed completions.

## Scheduling and accounting

The scheduler polls the combined deadline set and calls the host waiter only when no admitted context can run. Nonblocking scheduling reports the earliest deadline to an embedding event loop. Clock and idle-adapter failures retain the continuations for retry through the scheduler's `host_error` result.

Instruction charges cover the original trap once and the instructions actually executed after resumption. Polling a pending call adds no guest instructions. A zero execution budget, mismatched saved PC or attempt to resume through native mode cannot consume a saved return. Completed syscall tracing uses the original arguments and SVC address and is published once.

This mode is selected by the host-managed group API. CLI execution and constructors use the [native bounded wait interface](MACH_WAIT_MILESTONE.md). Guest pthread startup and signal-handler delivery remain separate compatibility targets.

## Evidence

```sh
ctest --test-dir build-jit -C Release -R 'cooperative-clock-waits|dynarmic-(scheduled|interrupted)-clock-threads' --output-on-failure --timeout 30
```

[Core tests](../tests/test_cooperative_time.cpp) cover future, reached, zero and maximum-uint64 deadlines; explicit interruption; deferred tracing; all 64 mixed-kind wait slots; semaphore wake isolation; and identity retirement. Existing semaphore and scheduling suites exercise the generalized table through their original public API names.

The independently compiled [ARM64 guest](../tests/guest/scheduled_clock.c) runs five contexts with **seven-instruction quanta**. Its first deadline wakes a semaphore peer while independent clock and BSD timeout waits remain parked. A second mode interrupts indefinite Mach/semaphore waits and a finite clock sleep. [The harness](../tests/test_scheduled_clock_guest.cpp) verifies results, native-idle boundaries, retry after adapter failure, trace counts and aggregate/per-thread instruction accounting. The artifact hash and detailed clock-output evidence are recorded in [phase 121](COOPERATIVE_CLOCK_SLEEP_MILESTONE.md).

## Verification

Local verification on **2026-11-15** passed **45/45 core suites**, **112/112 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release. Guest artifacts were compiled with Clang/LLD 22.1.3. See [PROGRESS.md](PROGRESS.md) for the complete inventory and working-tree provenance.
