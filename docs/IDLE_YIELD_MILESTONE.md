# Phase 119: idle deadlines and ARM64 yield hints

The automatic guest scheduler can now wait for the earliest finite deadline when no context is runnable. ARM64 `YIELD` also has an explicit execution outcome, allowing a running context to give the scheduler control without becoming blocked or faulted.

## Idle deadline handling

The driver checks pending expirations at scheduling boundaries, then rechecks the active clock immediately before an idle wait. Already-expired deadlines need no native wait. With a future deadline and no runnable context, it calls the host's existing [bounded wait interface](MACH_WAIT_MILESTONE.md).

- A reached result must report a wake time at or after the requested deadline. All expirations covered by that sample are completed together, so one oversleep can wake multiple contexts.
- Clock failures, unavailable waits, malformed wake samples and exhausted wait allowances return `host_error` with a specific runtime error. They do not consume saved syscall results or mark the guest group permanently stopped.
- An interrupted host idle wait is not an interruption of every guest syscall. Actual semaphore signals or expirations delivered during that wait are processed. If no guest became runnable, the driver returns `interrupted` and preserves the blocked calls.
- The instruction budget is checked before idle waiting. The driver does not spend host time on a deadline whose continuation could not execute under the remaining CPU allowance.

The host adapter owns the native wait allowance. The scheduler adds no synthetic guest instructions or artificial counter advancement; the compiled fixture supplies a deterministic adapter that advances its clock only at the selected idle deadline.

## Architectural YIELD

The pinned Dynarmic A64 frontend reports `YIELD` through its [exception callback](https://github.com/azahar-emu/dynarmic/blob/a46601580d5512d324104f985b5f0209dc980ddc/src/dynarmic/frontend/A64/translate/impl/system.cpp). The runtime previously treated that callback as a fatal guest exception. It now distinguishes the Yield event from real exceptions.

The backend returns `StopReason::yielded` after retiring the hint and advancing the PC once. General registers, stack, NZCV and floating-point control are preserved. Cooperative process execution returns a yielded result to the scheduler; the context remains runnable and the next ready identity gets its turn. Ordinary process execution and the initializer executor continue after the hint while charging it against their instruction budgets.

Yield hints are not SVC calls and produce no fabricated syscall-trace events. Breakpoints remain exceptions. WFE/WFI and event-register signaling semantics remain outside this change.

## Evidence and artifact

```sh
ctest --test-dir build-jit -C Release -R 'guest-thread-scheduler|dynarmic-yield-hint|dynarmic-scheduled-semaphore-threads' --output-on-failure --timeout 30
```

[Core scheduler tests](../tests/test_guest_scheduler.cpp) cover earliest-deadline selection, oversleep, nonblocking idle returns, indefinite cohorts, host errors, interruption and recovery. [Direct Dynarmic tests](../tests/test_dynarmic_yield.cpp) cover PC/register preservation, ordinary and cooperative process execution, initializer completion/budgeting and real breakpoint rejection.

The independently compiled [scheduled guest](../tests/guest/scheduled_semaphore.c) uses YIELD while coordinating two semaphore handoffs, plus a third timed-wait context. Its [harness](../tests/test_cooperative_guest.cpp) runs the cohort automatically, with exactly one idle callback for the deterministic timeout and one completion event for each suspended call.

Clang/LLD 22.1.3 produced `scheduled-semaphore.arm64` for `arm64-apple-macos13`, with chained fixups and no post-link patching. SHA-256:

```text
c064e100e2b482fdbc194ad6a11aae9a3dc0215411ff2aa7d168cead269c1fc9
```

Automatic execution is currently a host-managed group API. It does not add stock pthread creation, a Darwin priority scheduler, native-parallel guest execution or guest POSIX signal/cancellation delivery.

Local verification on **2026-11-15** passed **44/44 core suites**, **109/109 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release, with guest Clang/LLD 22.1.3. The complete run and working-tree provenance are recorded in [PROGRESS.md](PROGRESS.md).
