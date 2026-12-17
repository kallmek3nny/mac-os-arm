# Phase 124: local Mach port rights and lifecycle

Local Mach endpoints now have explicit receive, send, send-once and dead-name state. Guest code can allocate ports, create counted send references, query their rights and destroy endpoints through the published Darwin interfaces.

## Source-grounded interfaces

The trap and MIG layouts follow XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`. [Trap entry points](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/mach_kernelrpc.c) · [Port operations](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/mach_port.c) · [Right lifecycle](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/ipc_right.c) · [MIG definitions](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/mach_port.defs)

| Interface | Entry | Supported local behavior |
| --- | --- | --- |
| `mach_port_names` | MIG 3200 | Snapshot of published task port names and their type masks |
| `mach_port_allocate` | Trap -16 or MIG 3204 | Receive rights, empty port sets and dead names |
| `mach_port_deallocate` | Trap -18 or MIG 3206 | Release one send, send-once or dead-name reference, or delete a port set |
| `mach_port_mod_refs` | Trap -19 or MIG 3208 | Typed signed reference changes and receive-right removal |
| `mach_port_insert_right` | Trap -21 | Same-name MAKE_SEND, COPY_SEND and MOVE_SEND |
| `mach_port_construct` | Trap -24 | Unguarded ports with a 64-bit context, optional inserted send right and bounded queue limit, plus the legacy reply-port shape |
| `mach_port_destruct` | Trap -25 or MIG 3232 | Apply a nonpositive send-reference delta and remove an unguarded receive right |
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

The allocation trap preflights the four-byte output and rolls back the name if copyout fails. MIG destruction commits after its reply is staged, and a later receive fault leaves the queued reply available for retry. Type and get-refs replies retain the observation made during the send half.

`mach_port_names` captures the modeled task namespace during the send half. The reply contains two separate guest-owned OOL mappings with parallel arrays of 32-bit names and type masks. Entries are sorted by name and include published task, thread, service and local rights. Reserved aliases and unpublished service rights are excluded. Short receives keep the snapshot queued. A failed final copyout rolls back both mappings. The compiled ARM64 fixture reads and deallocates both arrays.

The task-self lifecycle RPCs use little-endian NDR and share their trap implementations. A full reply queue prevents allocation, deallocation, reference changes and destruction from taking effect. `mach_port_destruct` validates the send delta before removing the receive right. Surviving send references become dead-name references. The modeled ports are unguarded, so the guard argument is ignored. Removing the receive right of the reply port also discards the staged reply. [Core tests](../tests/test_mach_ports.cpp) · [Compiled ARM64 guest](../tests/guest/mach_ports.c)

Reference mutation and generic header transfers currently target local endpoints. Host/clock/semaphore capabilities retain their dedicated service handling. The subsequent [port-set extension](MACH_PORT_SET_MILESTONE.md) adds multiple memberships and set receives. General cross-name insertion, notifications and guard exception delivery remain compatibility gaps.

## Queue-limit attributes

`mach_port_get_attributes` and `mach_port_set_attributes` (MIG 3217 and 3218) support `MACH_PORT_LIMITS_INFO`. A successful query returns the one-word queue limit captured when the request was sent. Null and dead pseudo-names return an empty successful query result. A limit change commits after the reply is staged. Lowering a limit preserves queued messages and prevents new ordinary sends until the queue drains below the new limit. The runtime accepts limits from zero through 64. Higher values within Darwin's range return `KERN_RESOURCE_SHORTAGE`, and values above 1,024 return `KERN_INVALID_VALUE`. [XNU port attributes](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/mach_port.c) · [XNU port limits](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/port.h)

## Receive status and make-send count

`mach_port_get_attributes` with `MACH_PORT_RECEIVE_STATUS` returns a ten-word snapshot. It reports whether the port belongs to a set, the next receive sequence, make-send count, queue limit, queued message count, send-once right count, and whether any send rights exist. Rights carried in queued destinations and reply headers count alongside published rights. A reserved queue head counts until successful copyout, consistent with cooperative receive. Notification fields and port flags are zero for the modeled unguarded ports. [XNU status fields](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/mach_port.c) · [Cooperative receive](COOPERATIVE_MACH_RECEIVE_MILESTONE.md)

`MACH_PORT_INFO_EXT` returns the same receive status in a seventeen-word record. The modeled local ports have zero importance boosts, and the six reserved words are zero. The caller must provide capacity for the complete record. [XNU port attributes](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/port.h)

`mach_port_set_mscount` (MIG 3210) sets the 32-bit count. A constructed port with an inserted send right starts at one. Successful `MAKE_SEND` insertion and message sends advance the count, including when a message makes a send right for its reply. The ARM64 guest verifies the returned status layout and the runtime tests follow rights through queueing, publication, and disposal. [Compiled guest](../tests/guest/mach_ports.c) · [Core tests](../tests/test_mach_ports.cpp)

## Evidence

```sh
ctest --test-dir build-jit -C Release -R 'mach-port-rights|macho-run-compiled-mach-ports|dynarmic-compiled-mach-port-threads' --output-on-failure --timeout 30
```

[Core regressions](../tests/test_mach_ports.cpp) cover ABI widths, failed copyout, same-name insertion, pegged references, typed removal, dead names, queue limits, MIG query snapshots, staged destruction, abandoned grants and exhaustion up to the worker-name boundary. The [compiled C caller](../tests/guest/mach_ports.c) creates its own endpoints and validates these operations through real ARM64 traps and MIG messages. Its artifact and two-context request/reply evidence are recorded in [phase 125](MACH_MESSAGE_RIGHTS_MILESTONE.md).

The reference classifier checks each modeled MIG routine against the SDK inventory. The current test counts and working-tree provenance are recorded in the progress report. [Progress and evidence](PROGRESS.md)
