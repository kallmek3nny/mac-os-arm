# Phase 124: local Mach port rights and lifecycle

Local Mach endpoints now have explicit receive, send, send-once and dead-name state. Guest code can allocate ports, create counted send references, query their rights and destroy endpoints through the published Darwin interfaces.

## Source-grounded interfaces

The implementation follows XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`: [`mach_kernelrpc.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/mach_kernelrpc.c), [`mach_port.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/mach_port.c), [`ipc_right.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/ipc_right.c), and [`mach_port.defs`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/mach_port.defs).

| Interface | Entry | Supported local behavior |
| --- | --- | --- |
| `mach_port_allocate` | Trap -16 | Receive rights, empty port sets and dead names |
| `mach_port_deallocate` | Trap -18 | One send/send-once/dead-name reference; empty port-set deletion |
| `mach_port_mod_refs` | Trap -19 | Typed signed reference changes and receive-right removal |
| `mach_port_insert_right` | Trap -21 | Same-name MAKE_SEND, COPY_SEND and MOVE_SEND |
| `mach_port_construct` | Trap -24 | Zero-context ordinary ports, optional inserted send right and bounded queue limit; legacy reply-port shape |
| `mach_port_type` | Trap -76 or MIG 3201 | Published right-type masks |
| `mach_port_get_refs` | MIG 3207 | Typed reference counts |
| `mach_port_destroy` | MIG 3205 | All local rights at a name and receive-queue cleanup |

The pinned XNU table leaves trap -17 unassigned; port destruction uses MIG. New fast traps use low-32-bit task/name/right fields and a signed low-32-bit delta. Pointers remain full width. Results preserve NZCV, and an unsupported task target returns MACH_SEND_INVALID_DEST for the libsyscall fallback convention.

## Reference and object lifetime

A new receive right has no implicit send reference. MAKE_SEND creates one; COPY_SEND requires and adds a send reference. Removing the final send reference leaves the receive endpoint alive. Removing receive with surviving send references converts them to dead-name references. Full destruction erases the name's own rights.

User references use XNU's 16-bit limit of **65,535**. Overflow pegs a send/dead-name count at that maximum. Ordinary decrements leave a pegged count unchanged; a single delta removing all 65,535 references can clear it. Underflow and out-of-range deltas fail before mutation. Receive, send-once and port-set references accept only zero or minus one.

Null and MACH_PORT_DEAD pseudo-names retain their operation-specific contracts. Type queries report MACH_PORT_DEAD as a dead name; null type lookup is invalid. Deallocating either pseudo-name succeeds, and send/send-once get-refs queries return one for them.

Destroying a receive endpoint drops its queued messages and undelivered grants. In-flight clock reservations are released, and queued semaphore objects are discarded before becoming guest-visible. Published send-once aliases to that receiver become one-reference dead names. [Message-side transfer rules](MACH_MESSAGE_RIGHTS_MILESTONE.md) describe rights still inside messages.

## Bounds and publication policy

The local namespace has at most **4,096 live names**, including dead names, empty sets and send-once aliases. Published names advance through `0x2000`–`0xffff` without recycling, keeping stale names disjoint from the worker-thread namespace. Exhaustion returns a resource failure rather than reusing an old identity.

Guest-created receive ports default to a **five-message queue**. Ordinary construction accepts MPO_INSERT_SEND_RIGHT and MPO_QLIMIT, with a runtime hard depth limit of **64**. The older host-managed `allocate_reply_port` helper uses that hard limit directly. The legacy MPO_REPLY_PORT option is accepted separately; guarded and strict reply-port policies remain outside this model.

Allocation preflights the four-byte output and rolls back an unpublished name if later copyout fails. This is a runtime staging policy, stronger than XNU's allocation-before-copyout ordering. MIG destruction commits after its reply is staged; a later receive fault retains the reply but does not undo the destruction. Type and get-refs replies retain the observation made during the send half.

Reference mutation and generic header transfers currently target local endpoints. Host/clock/semaphore capabilities retain their dedicated service handling. General cross-name insertion, port-set membership, notifications and guard exception delivery remain compatibility gaps.

## Evidence

```sh
ctest --test-dir build-jit -C Release -R 'mach-port-rights|macho-run-compiled-mach-ports|dynarmic-compiled-mach-port-threads' --output-on-failure --timeout 30
```

[Core regressions](../tests/test_mach_ports.cpp) cover ABI widths, failed copyout, same-name insertion, pegged references, typed removal, dead names, queue limits, MIG query snapshots, staged destruction, abandoned grants and exhaustion up to the worker-name boundary. The [compiled C caller](../tests/guest/mach_ports.c) creates its own endpoints and validates these operations through real ARM64 traps and MIG messages. Its artifact and two-context request/reply evidence are recorded in [phase 125](MACH_MESSAGE_RIGHTS_MILESTONE.md).

Local verification on **2026-11-15** passed **47/47 core suites**, **119/119 full JIT suites** and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release, with guest Clang/LLD 22.1.3. The reference classifier now includes the three source-identified Mach port MIG routines. Complete working-tree provenance is in [PROGRESS.md](PROGRESS.md).
