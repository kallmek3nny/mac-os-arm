# Phase 116: cooperative semaphore continuations

Host-managed guest thread groups can now park on semaphores while other ARM64 contexts continue running. A suspended Mach or BSD wait retains its syscall state and receives exactly one return value when it is resumed.

## Execution contract

`GuestThreadGroup::run_slice` enables cooperative semaphore dispatch. An empty blocking wait returns `ProcessStopReason::blocked` after charging the SVC instruction. The thread becomes blocked; another slice can run a different context against the same memory and Mach namespace.

Rescheduling a still-blocked thread executes zero guest instructions and does not repeat its wait or paired signal. Once its completion is ready, execution resumes at the saved PC after the SVC. Mach results preserve NZCV; BSD continuations translate the Mach result and update carry using the [semwait contract](SEMWAIT_MILESTONE.md).

A wait record stores the exact thread identity, semaphore, deadline, return PC, syscall number and argument registers. It retains no host CPU-state pointer. Tracing is deferred until completion, when one event reports the original call site and arguments with the final result. A changed return PC or an attempted native-mode bypass is rejected. A zero instruction budget leaves the completion unconsumed.

The context has **64 fixed wait-record slots**, at most one per live main/worker identity. Registration allocates no per-wait heap storage. Duplicate registrations and capacity exhaustion fail before a paired signal changes state. Sequence numbers establish wake order without recycling thread or semaphore identities.

## Queue ordering and handoff

Ordering follows [`semaphore_wait_internal` and signaling](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/sync_sema.c) and [`sync_policy.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/sync_policy.h) at XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`.

- FIFO wakes the oldest pending registration; LIFO wakes the newest.
- A normal signal transfers its token directly to a waiter. It preposts only if no waiter is pending.
- Signal-all completes all pending waiters without adding an extra token.
- Wait-and-signal registers the wait before posting the second semaphore. With identical arguments, FIFO may wake an older thread and leave the caller blocked; LIFO may wake the caller immediately.
- A zero-duration timed poll remains nonblocking. Its paired signal still occurs after checking the wait token.

The existing native dispatch mode remains available to the CLI and initializer executor. Cooperative parking does not invoke the host's blocking wait function or consume its native wait allowance.

## Independently compiled evidence

The [C guest](../tests/guest/cooperative_semaphore.c) is linked unchanged into `cooperative-semaphore.arm64`, with one entry function used by three host-created contexts:

1. A BSD waiter publishes its thread port and blocks on the first semaphore.
2. A second context targets that thread, then blocks on another semaphore.
3. The first context resumes, updates shared state, signals the second and terminates; the second resumes and terminates independently.
4. A third context parks through the nocancel BSD timed-wait entry and resumes with ETIMEDOUT when the fixture advances its deterministic clock.

The [Dynarmic harness](../tests/test_cooperative_guest.cpp) loads the Mach-O through the normal loader, creates the contexts/stacks explicitly, checks shared-state results and verifies one completed trace per suspended call. Its host wait callback must never run. [Core tests](../tests/test_cooperative_semaphore.cpp) additionally cover queue ordering, all 64 wait slots, zero budgets, PC validation and cleanup.

```sh
ctest --test-dir build-jit -C Release -R 'cooperative-semaphore-waits|dynarmic-compiled-semaphore-threads' --output-on-failure --timeout 30
```

Clang/LLD 22.1.3 produced the `arm64-apple-macos13` image with chained fixups and no post-link patching. SHA-256:

```text
816929a9077f702dcce39ecbae94e9abbfe0b8fb2a9cb5f1663398758cde6ac3
```

This is explicit host-managed cooperative scheduling. It does not create threads through stock libpthread, provide automatic idle scheduling, or execute host-parallel guest contexts. Deadline, targeted-wake and object-lifetime details are recorded in [phase 117](SEMAPHORE_WAKE_MILESTONE.md).

[Phases 118–119](GUEST_SCHEDULER_MILESTONE.md) add automatic runnable-context selection, idle deadline handling and YIELD support on top of this continuation mechanism.

## Verification

Local verification on **2026-11-15** passed **43/43 core suites**, **106/106 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release. The guest toolchain was Clang/LLD 22.1.3. See [PROGRESS.md](PROGRESS.md) for the recorded working-tree provenance and complete inventory.
