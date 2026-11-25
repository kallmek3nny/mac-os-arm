# Phase 118: automatic cooperative guest scheduling

`GuestThreadGroup::run_scheduled` now selects and runs ready contexts automatically. It builds on the existing [semaphore continuations](COOPERATIVE_SEMAPHORE_MILESTONE.md), preserves the group's lifetime instruction budget, and returns explicit resumable outcomes when host control is needed.

## Selection and bounds

`GuestScheduleConfig` defaults to a **10,000-instruction quantum**, **4,096 dispatches per invocation**, and enabled idle deadline waiting. Zero quantum or dispatch limits are rejected before CPU execution.

Ready contexts are selected round-robin. The cursor stores the last dispatched thread identity rather than a vector index, so removing a stopped worker or adding another does not skip its neighbors. Manual `run_slice` calls also advance the cursor when they execute instructions.

Each quantum is clipped to the remaining lifetime instruction budget. Blocked and stopped contexts are skipped. A blocked call resumes through its saved continuation once; selecting another thread never repeats the old wait or paired signal. A backend reporting a zero-progress instruction-budget stop is treated as a backend failure rather than spun repeatedly.

This round-robin policy belongs to the runtime. It is not an implementation of Darwin's native priority scheduler or host-parallel execution.

## Driver outcomes

| Outcome | Meaning |
| --- | --- |
| `complete` | All currently admitted contexts have ended; the host may still add a worker if budget remains |
| `process_stopped` | Guest process exit or a fatal execution failure stopped the group; the original cause is retained |
| `instruction_budget` | The group's lifetime CPU allowance is exhausted |
| `dispatch_limit` | This invocation used its dispatch allowance; the cursor and contexts remain resumable |
| `waiting` | No context is runnable, and no finite deadline is available or idle waiting is disabled |
| `interrupted` | The shared host idle wait was interrupted without producing a runnable guest |
| `host_error` | Clock, host wait or wait-allowance failure; guest continuations remain available for retry |
| `no_threads` / `invalid_config` | No work was admitted, or the configuration is invalid |

`GuestScheduleResult` reports per-invocation retired instructions, dispatches, attempted idle waits, the last selected identity and the next deadline. Its process result carries the last slice or retained terminal cause; it is not an additional instruction charge.

When `wait_for_deadlines` is false, the driver stops at an idle boundary and reports the deadline for an embedding event loop. Indefinitely blocked cohorts return `waiting` without a native indefinite wait or busy polling. An external signal or interruption hook can make the same cohort runnable again.

[Phases 120–121](COOPERATIVE_DEADLINE_MILESTONE.md) extend the same driver to Mach deadline waits and clock sleeps, with a shared typed deadline set and deferred clock-output publication.

## Evidence

```sh
ctest --test-dir build-jit -C Release -R 'guest-thread-scheduler|dynarmic-scheduled-semaphore-threads' --output-on-failure --timeout 30
```

[Core tests](../tests/test_guest_scheduler.cpp) verify round-robin progress across calls, manual/automatic interleaving, reaping and new admissions, exact budget clipping, empty and completed groups, retained process exits and zero-progress rejection. They also exercise idle behavior and recovery described in [phase 119](IDLE_YIELD_MILESTONE.md).

The [compiled guest](../tests/guest/scheduled_semaphore.c) runs three ARM64 contexts under **eight-instruction quanta**, including a signaler that retries until its target has parked. The [Dynarmic harness](../tests/test_cooperative_guest.cpp) checks automatic completion, shared-memory results, one return per suspended call and aggregate instruction accounting. The contexts and initial semaphores are still admitted by the host; this does not establish stock libpthread thread creation.

## Verification

Local verification on **2026-11-15** passed **44/44 core suites**, **109/109 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release. Guest artifacts were compiled with Clang/LLD 22.1.3. See [PROGRESS.md](PROGRESS.md) for the full inventory and working-tree provenance.
