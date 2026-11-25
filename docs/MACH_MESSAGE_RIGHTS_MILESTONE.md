# Phase 125: Mach message header-right transfer

The local inline-message transport now validates sender rights, applies move/copy effects and publishes reply rights only after successful receive copyout. A received send-once reply right gets a distinct one-use name that routes to its underlying receive endpoint.

## Header and copyin rules

The contracts are grounded in XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`: [`mach/message.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/message.h), [`ipc_object.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/ipc_object.c), [`ipc_right.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/ipc_right.c) and [`ipc_kmsg.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/ipc_kmsg.c).

| Send disposition | Required local right | Effect after successful enqueue | Received type |
| --- | --- | --- | --- |
| MOVE_SEND (17) | Send reference | Consumes one unpegged reference | PORT_SEND (17) |
| MOVE_SEND_ONCE (18) | Send-once name | Consumes the name | PORT_SEND_ONCE (18) |
| COPY_SEND (19) | Send reference | Retains sender reference | PORT_SEND (17) |
| MAKE_SEND (20) | Receive right | Creates an in-message send right | PORT_SEND (17) |
| MAKE_SEND_ONCE (21) | Receive right | Creates an in-message send-once right | PORT_SEND_ONCE (18) |

Remote and local header fields are checked before queue mutation. Two MOVE_SEND slots naming the same endpoint require two references. A bad reply right, invalid header, unsupported voucher or full queue cannot consume the remote move reference. Queue insertion completes before reference changes commit.

The old loopback fixture relied on COPY_SEND with only a receive queue. It now explicitly creates its send reference; the raw JIT fixture uses MAKE_SEND. Both verify canonical delivered types rather than merely swapping the original disposition numbers into received headers.

## Receive publication and death

A transferred send reply right coalesces with the receiver's existing endpoint name and gains one reference after successful copyout. A send-once reply instead reserves a fresh name. The name is unavailable while reserved and becomes usable only when the complete receive record has been copied out.

Short buffers, inaccessible destinations, late backing-write failures and send-once namespace exhaustion retain the queued message and its grant under the runtime's existing retry policy. Failed alias publication rolls back the reservation. A namespace shortage reports MACH_RCV_HEADER_ERROR with MACH_MSG_IPC_SPACE. Raw host queue popping cannot bypass header-right publication.

An in-flight reply right whose receive endpoint has died is copied out as MACH_PORT_DEAD. A previously published send-once name becomes a dead name when its endpoint is destroyed. Successful MOVE_SEND_ONCE delivery routes to the original receive queue and removes the alias; a second use fails.

## Queue and scheduling scope

Zero-timeout sends to a full configured queue report MACH_SEND_TIMED_OUT. Send-once replies bypass that configured limit while remaining subject to the 64-message runtime hard cap. Other full-queue sends return the bounded transport's resource failure.

Inline payloads remain capped at **1 MiB**. Receive failure retention is a runtime retry contract; full native dequeue/trailer semantics are not implemented. Receives remain nonblocking in this model. The cooperative fixture explicitly polls with zero-timeout receives and uses ARM64 YIELD between attempts. Scheduler-backed IPC parking, general complex/OOL descriptors, receive-right transfer, notification messages and external host services remain separate targets.

## Compiled evidence and artifact

```sh
ctest --test-dir build-jit -C Release -R 'mach-port-rights|macho-run-compiled-mach-ports|dynarmic-compiled-mach-port-threads' --output-on-failure --timeout 30
```

The independently compiled [C guest](../tests/guest/mach_ports.c) uses [Darwin veneers](../tests/guest/mach_ports_syscalls.S) and hand-packed MIG requests. The [CLI checker](../tests/check_mach_ports_guest.py) verifies allocation, type/get-refs queries, normal and send-once transfers, queue-full behavior, dead-name reference saturation and teardown.

The same unchanged Mach-O also runs in the [two-context Dynarmic harness](../tests/test_mach_ports_guest.cpp), with **11-instruction quanta**. The guest creates the request endpoint, reply endpoint and service-reply port itself. One context sends a request, the other replies through the delivered send-once name, and the client destroys the endpoints. Shared results, guest trap counts, exact aggregate/per-thread instruction accounting and stack reaping are checked.

[Core tests](../tests/test_mach_ports.cpp) additionally exercise delayed publication, receive retries, late copyout faults, alias-name capacity exhaustion, in-transit receiver death, multiple moves from the same name and send-once delivery to a zero-limit queue.

Clang/LLD 22.1.3 produced `mach-ports.arm64` for `arm64-apple-macos13`, with chained fixups and no post-link patching. SHA-256:

```text
dac984b3e8b3432055bcef7d279d146f41ff744534f3839c5940fb3b45bc03f2
```

Local verification on **2026-11-15** passed **47/47 core suites**, **119/119 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release. The complete inventory and working-tree provenance are recorded in [PROGRESS.md](PROGRESS.md).
