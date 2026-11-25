# Phase 121: cooperative clock sleep and deferred wakeup copyout

`clock_sleep_trap` (**-62**) now uses the [typed cooperative continuation table](COOPERATIVE_DEADLINE_MILESTONE.md). Relative and absolute SYSTEM_CLOCK sleeps can park alongside semaphore and Mach deadline waits, with wakeup output published when the owning context resumes.

## Source-grounded output rules

The implementation follows [`clock_sleep_trap`, `clock_sleep_internal` and `alarm_expire`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/clock_oldops.c) and [`mach/clock_types.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/clock_types.h) at XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`.

| Completion | Mach result | Eight-byte wakeup record |
| --- | --- | --- |
| Future target expires | KERN_SUCCESS | First observed expiry time |
| Explicit wait interruption | KERN_ABORTED (14) | Converted absolute target time |
| Past/equal target or zero relative duration | KERN_SUCCESS | Immediate current-time sample |
| Invalid type/nanoseconds | KERN_INVALID_VALUE (18) | Original input timespec, immediately |
| Unknown/unowned clock or unsupported clock kind | KERN_INVALID_ARGUMENT / KERN_FAILURE | No output |

The first four arguments retain their low-32-bit Darwin representations; x4 is the full-width output address. Relative arithmetic carries nanoseconds and wraps legacy uint32 seconds before comparison. Reconstruction into the full active-time epoch is checked for overflow. These rules are shared with the [native clock-sleep implementation](CLOCK_SLEEP_MILESTONE.md).

Normal expiry records one timestamp without writing guest memory. Later polls and delayed scheduling cannot change that sample. Interruption keeps the converted target even if the host clock subsequently passes it. The original output address is captured with the continuation; live argument-register changes cannot redirect the write.

Copyout resolves the current guest mapping at syscall return. A buffer may have been unmapped, protected or replaced while its owner slept. As in XNU, output errors are ignored and preserve the selected Mach result. Runtime record preflight prevents a failed cross-fragment write from modifying a writable prefix. Group teardown or process exit discards unconsumed output without a late write.

Named SYSTEM_CLOCK rights are validated on entry. Releasing the send name after acceptance does not cancel that sleep; subsequent calls through the released name are rejected. A null clock name still selects SYSTEM_CLOCK directly.

## Mixed compiled execution

Clang/LLD compile [the guest](../tests/guest/scheduled_clock.c) and its [syscall veneers](../tests/guest/cooperative_semaphore_syscalls.S) independently of the host implementation. The [native harness](../tests/test_scheduled_clock_guest.cpp) admits five contexts at a deterministic epoch, then schedules them with seven-instruction quanta:

| Context | Wait | Expected completion |
| --- | --- | --- |
| 0 | Mach absolute deadline at +10,000 ns | Success, then signals context 2 |
| 1 | Relative clock sleep for 20,000 ns | Success with the observed +20,017 ns wake time |
| 2 | BSD semaphore wait with a 50,000 ns timeout | Signal success after context 0 wakes |
| 3 | BSD nocancel semaphore wait for 30,000 ns | ETIMEDOUT (60) |
| 4 | Named absolute clock sleep at +40,000 ns | Success with the observed +40,017 ns wake time |

The adapter reports 17 ns of deterministic overshoot at each successful idle wait. The test first parks every context in nonblocking mode, rejects one idle request with a wait-budget error, and then completes the same saved calls. Four successful idle waits suffice; the signaled context never reaches its later timeout. Releasing the named clock while context 4 is parked preserves its accepted operation.

The interruption mode parks three contexts, verifies retry after a clock-service failure, and explicitly interrupts the Mach deadline, clock sleep and BSD semaphore wait. Resumption at a later counter value returns 14, 14 and EINTR (4), respectively. The clock output still contains its +20,000 ns target. Both modes verify untouched pending outputs, exactly one completed trace per call, worker reaping and consistent instruction totals.

## Core regressions and artifact

```sh
ctest --test-dir build-jit -C Release -R 'cooperative-clock-waits|dynarmic-(scheduled|interrupted)-clock-threads' --output-on-failure --timeout 30
```

[Core tests](../tests/test_cooperative_time.cpp) additionally cover seconds wrapping beyond the legacy epoch, checked deadline overflow, output address capture, zero-budget and wrong-PC guards, protected/unmapped/replaced output buffers, completed-but-unresumed teardown and process-exit cleanup.

Clang/LLD 22.1.3 produced `scheduled-clock.arm64` for `arm64-apple-macos13`, with chained fixups and no post-link patching. SHA-256:

```text
28fdebf443395d695dd085a6b349d6b7731b286457782ae38af87553c0ea708e
```

The execution model is cooperative and host-managed. This evidence covers the wait ABI and scheduler integration; stock pthread initialization, guest signal/cancellation delivery and native-parallel execution are tracked separately in [STATUS.md](STATUS.md).

Local verification on **2026-11-15** passed **45/45 core suites**, **112/112 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release, with guest Clang/LLD 22.1.3. The complete run and working-tree provenance are recorded in [PROGRESS.md](PROGRESS.md).
