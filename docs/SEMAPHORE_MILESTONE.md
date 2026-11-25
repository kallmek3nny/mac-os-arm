# Phase 114: Mach semaphore objects and token operations

The task service now implements `semaphore_create` (MIG **3418**) and canonical MOVE_SEND `semaphore_destroy` (**3419**). Created objects support the signal, signal-all, wait, wait-signal, timed-wait and timed-wait-signal traps. This is a bounded, serialized semaphore model: it handles tokens and timed waits without claiming a concurrent Darwin scheduler.

## Sources and wire contracts

The implementation follows XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`: [`task.defs`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/task.defs), [`mach_types.defs`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/mach_types.defs), [`sync_policy.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/sync_policy.h), and [`sync_sema.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/sync_sema.c).

- A create request is 40 bytes: header, NDR, signed 32-bit policy and initial count. Negative counts and policy bits outside the current user mask `0x6` return KERN_INVALID_ARGUMENT. The mask accepts FIFO/LIFO and the obsolete PREPOST bit; fixed-priority policy is rejected.
- Success is a 40-byte complex reply containing one 12-byte PORT_SEND descriptor. As with clock-service grants, the right becomes usable only after successful receive copyout.
- The supported destroy request is a 40-byte complex message containing one owned semaphore MOVE_SEND descriptor, with cleared padding. Its acknowledgment is a 36-byte scalar MIG reply.
- Invalid headers, descriptors and reply-capacity failures are rejected before object mutation. A valid destroy commits after acknowledgment enqueue, even when the subsequent receive needs retrying.

Creation uses reserved, queued and delivered phases. Failed publication reclaims the reserved object; failed receives retain the queued grant. Message bytes alone cannot create grant metadata. Last-right `mach_port_deallocate` retires the usable name; outstanding cooperative waits retain an orphan as described in [phase 117](SEMAPHORE_WAKE_MILESTONE.md).

There are at most **4,096 live or reserved semaphores**. Names start at `0x40000000`, never recycle, and occupy a namespace separate from worker and reply ports. Counter values are bounded by INT_MAX; a post that would exceed that bound returns KERN_RESOURCE_SHORTAGE. Paired operations preflight that bound before changing either count.

## Trap behavior

| Trap | Number | Modeled behavior |
| --- | --- | --- |
| `semaphore_signal` | -33 | Wakes one queued waiter, or preposts one token |
| `semaphore_signal_all` | -34 | Wakes all queued waiters without depositing an extra token |
| `semaphore_wait` | -36 | Consumes a token; otherwise parks in cooperative mode or enters the bounded native wait |
| `semaphore_wait_signal` | -37 | Checks/consumes the wait before signaling the second object |
| `semaphore_timedwait` | -38 | Relative timeout; `{0,0}` polls without reading a clock |
| `semaphore_timedwait_signal` | -39 | Timed wait followed by a signal, including after a failed zero-duration poll |

Timed calls validate nanoseconds before looking up either port. Paired calls validate the signal right before the wait right. Port names, seconds and nanoseconds use their declared 32-bit register widths. Nonzero timeouts compute a deadline before token acquisition; XNU's overflow-to-UINT64_MAX rule is preserved.

With no earlier waiter, a blocking wait/signaling pair naming the same empty object wakes itself without leaving a token. A zero-duration pair instead times out and then posts its signal. Already-committed signal effects survive later host wait failures or allowance exhaustion. [Phase 116](COOPERATIVE_SEMAPHORE_MILESTONE.md) defines ordering when multiple cooperative waiters are queued.

An empty timed wait uses the [native deadline waiter](MACH_WAIT_MILESTONE.md), returning KERN_OPERATION_TIMED_OUT (49) on expiry or KERN_ABORTED on interruption. Runtime clock/wait failures and allowance exhaustion remain explicit process stops. NZCV is preserved.

[Phases 116–117](SEMAPHORE_WAKE_MILESTONE.md) add cooperative wait queues, targeted signaling and explicit completion lifetimes. Arbitrary send-right duplication/transfer, generalized semaphore MIG operations and concurrent host mutation remain outside the model. Semaphore creation is not pthread registration.

## Evidence and artifact

```sh
ctest --test-dir build-jit -C Release -R 'mach-semaphore-services|macho-run-compiled-semaphore' --output-on-failure --timeout 30
```

[Core tests](../tests/test_mach_semaphore.cpp) cover in-transit rights, protected receives, token ordering, timeout/interrupt outcomes, overflow, destruction, full queues, capacity reclamation and stale-name rejection. The independently compiled [C probe](../tests/guest/semaphore_probe.c) declares the [wire ABI](../tests/guest/semaphore_client.h) itself and exercises these calls through Dynarmic, including native elapsed-time checks.

Local verification on **2026-11-15** passed **42/42 core suites**, **104/104 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release. See [PROGRESS.md](PROGRESS.md).

Clang/LLD 22.1.3 produced `semaphore.arm64` for `arm64-apple-macos13` with chained fixups and no post-link patching. SHA-256:

```text
1f2f0981286611a86b869150687293ec9d961e5643443e43284032275b3ad16c
```
