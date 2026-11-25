# Phase 117: semaphore wakeups, deadlines and lifetime

Cooperative semaphore continuations now support targeted wakeups, timeout ordering, host-requested interruption and safe semaphore/thread teardown. Completion is one-shot and survives the destruction of the object that produced it.

## Targeted signaling

`semaphore_signal_thread` (trap **-35**) follows the [XNU trap and signal implementation](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/sync_sema.c): a nonzero thread port is validated before the semaphore. A matching pending waiter receives KERN_SUCCESS. A live thread that is not waiting receives KERN_NOT_WAITING (48).

A zero thread argument selects any pending waiter according to FIFO/LIFO policy. It does not prepost a token when no waiter exists. Target ports refer to the runtime's existing main/worker identities; this does not introduce arbitrary host-thread access.

## Deadline ordering and resumption

Timed wait records carry absolute deadlines in the shared guest counter epoch. Expired records are completed before a subsequent semaphore signal or destruction selects its recipients. At equality, expiry wins. A signal already committed before expiry remains successful when a later clock check runs.

`GuestThreadGroup::next_wait_deadline` reports the earliest pending deadline owned by the group. `poll_waits` advances expiry from the host clock and refreshes runnable/blocked states. Scheduling boundaries also refresh timers. These are cooperative observation points, not instruction-level timer preemption or an automatic idle loop.

[Phase 119](IDLE_YIELD_MILESTONE.md) adds a bounded automatic idle loop using these same deadline and completion contracts.

`interrupt_wait` is an explicit embedding hook that completes a pending wait with KERN_ABORTED. It cannot overwrite a completion already selected by a signal, timeout or destruction. This hook is not POSIX signal delivery or pthread cancellation.

On resumption, Mach callers receive their kernel code without changing NZCV. BSD callers receive the existing mapping: timeout to ETIMEDOUT, interruption to EINTR and a destroyed object to EINVAL. Return delivery itself consumes no additional guest instruction and never replays the original signal side effect.

## Object and thread lifetime

The implementation follows the distinctions in XNU's [`semaphore_destroy_internal`, `semaphore_free` and wait-result conversion](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/sync_sema.c):

- Explicit semaphore destruction completes pending waiters with KERN_TERMINATED (37). Already-completed results retain their earlier outcome.
- Last-send-right deallocation removes the usable name but retains an orphaned object while a wait is pending. Its timeout or interruption can still complete. Once the last pending wait resolves, the object capacity is reclaimed; saved return values remain available independently.
- Worker identity retirement discards its wait record. Group destruction and whole-process exit remove the group's registrations, so stale contexts cannot consume later signals.
- A blocked owned worker remains live and cannot be reaped. Its stack is reclaimed only after termination through the existing allocation-identity checks.

The existing 4,096-object and 64-thread bounds apply. A capacity regression verifies that an orphan occupies a slot while waiting and releases it on completion, even before its saved return is consumed.

## Evidence

```sh
ctest --test-dir build-jit -C Release -R 'cooperative-semaphore-waits|dynarmic-compiled-semaphore-threads' --output-on-failure --timeout 30
```

[Core tests](../tests/test_cooperative_semaphore.cpp) cover FIFO/LIFO, broadcast/targeted signaling, deadline equality, signal/timeout races at cooperative boundaries, destruction, orphan retention, interruptions, retired identities, deferred tracing and fatal-exit cleanup. The [compiled ARM64 harness](../tests/test_cooperative_guest.cpp) verifies targeted Mach wakeups, BSD timeout resumption and blocked-stack retention using the [phase 116 artifact](COOPERATIVE_SEMAPHORE_MILESTONE.md).

General Mach right duplication/transfer, concurrent host-side mutation, automatic pthread creation, real cancellation and stock-library synchronization remain pending. The native single-context wait path continues to use its bounded host wait allowance.

Local verification on **2026-11-15** passed **43/43 core suites**, **106/106 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release, with guest Clang/LLD 22.1.3. The complete run and working-tree provenance are recorded in [PROGRESS.md](PROGRESS.md).
