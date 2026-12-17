# Local Mach port-set membership and receive

Guest-created port sets can now contain receive endpoints. A zero-timeout `mach_msg` receive on a set selects a queued message from one of its current members, using the same copyout and right-publication path as a direct port receive.

## Source-grounded interfaces

The contracts follow XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`: [`syscall_sw.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/syscall_sw.c), [`mach_port.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/mach_port.c), [`ipc_object.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/ipc_object.c), [`ipc_mqueue.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/ipc_mqueue.c), and [`waitq.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/waitq.c).

| Interface | Trap | MIG request ID | Local behavior |
| --- | --- | --- | --- |
| `mach_port_move_member` | -20 | 3212 | Replace all memberships with the requested set, or detach all when the set name is null |
| `mach_port_insert_member` | -22 | 3226 | Add one membership, preserving other sets |
| `mach_port_extract_member` | -23 | 3227 | Remove only the requested membership |
| `mach_port_get_set_status` | | 3211 | Return a sorted snapshot of the set's member names |
| `mach_msg` receive | -31 | | Receive from a current member of a named set |

A receive endpoint can belong to multiple sets. Duplicate insertion returns KERN_ALREADY_IN_SET (11). Extracting an absent membership, or moving an unattached port to null, returns KERN_NOT_IN_SET (12). Moving to an existing membership succeeds and removes the other memberships.

The task, member and set arguments use their declared low 32 bits. A foreign task target returns MACH_SEND_INVALID_DEST for the existing libsyscall fallback convention. Null/dead member names and inappropriate right types return KERN_INVALID_RIGHT. Unknown names return KERN_INVALID_NAME; for operations with two ordinary names, both names resolve before their right types are checked. Null is a valid destination only for move. Calls preserve NZCV.

The task-self MIG path accepts 40-byte little-endian requests carrying the member and set names. It returns a 36-byte reply with the operation status and a message ID 100 above the request ID. The runtime stages the reply before changing membership. A full reply queue leaves membership intact, and a receive retry delivers the staged status without reapplying the operation. The request layouts and IDs follow the Mach port subsystem definition. [XNU `mach_port.defs`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/mach_port.defs)

## Member enumeration

`mach_port_get_set_status` takes a 36-byte request and returns a 56-byte LP64 reply with one out-of-line descriptor, an NDR record, and the member count. The array contains ascending 32-bit port names captured when the request is sent. Empty sets return a zero address and count. Unknown names and names of other right types return simple MIG error replies. [XNU set-status implementation](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/ipc/mach_port.c) · [Generated SDK layout](https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX11.3.sdk/usr/include/mach/mach_port.h)

The array receives a writable, page-aligned guest mapping when the reply is delivered. Short receives leave the queued snapshot in place. If inline copyout fails after allocation, the runtime removes the temporary mapping so the caller can retry. The caller releases a delivered array with `mach_vm_deallocate` using the descriptor address and byte length.

## Queue selection and lifetime

Membership does not move or copy messages. Inserting a port immediately exposes its already-queued messages to the set. Direct receives remain available, and a message consumed directly or through one set cannot be delivered again through another set. The received header's local port is the actual member endpoint, not the set name.

The runtime rotates among ready members in ascending name order, wrapping after the last successful member. Each endpoint retains its own FIFO. This is a deterministic fairness policy; it does not promise a global FIFO across different ports. An empty set or a set whose members have no queued messages returns MACH_RCV_TIMED_OUT.

Short buffers, invalid destinations, late backing-write failures and reply-name exhaustion keep the selected message queued under the existing [receive retry policy](MACH_MESSAGE_RIGHTS_MILESTONE.md). Failed receives do not advance the set's selection cursor. Clock, semaphore and header reply rights become usable only after successful copyout, just as with direct receives.

Destroying, deallocating or removing the final reference to a set detaches its memberships while preserving the member endpoints, queued messages and rights. Destroying a receive endpoint or removing its receive right detaches it from every set, including when its remaining send references become dead names. Destroyed set names never recycle.

There are at most **4,096 live membership links** per `MachContext`, independent of the existing 4,096-name bound. Insertion at the link limit returns KERN_RESOURCE_SHORTAGE before mutation. Move reuses an existing link slot when replacing memberships, so it can succeed at capacity. Removal and endpoint/set destruction reclaim link capacity.

## Evidence and limits

```sh
ctest --test-dir build-jit -C Release -R 'mach-port-rights|macho-run-compiled-mach-ports|dynarmic-compiled-mach-port-threads' --output-on-failure --timeout 30
```

Core tests cover membership errors and ABI widths, ready-member rotation, direct and set receives, send-once replies, server-issued grants, lifecycle cleanup and link-capacity recovery. They also check MIG wire validation, full reply queues and short-buffer retries. [Core tests](../tests/test_mach_ports.cpp)

The compiled ARM64 C guest exercises the membership traps and MIG calls, set receives, and enumeration of empty and populated sets. It reads the returned array and deallocates it through a Mach VM trap. The two-context harness receives a one-use reply through a guest-created set and checks trap counts and instruction accounting. [ARM64 guest](../tests/guest/mach_ports.c) · [Two-context harness](../tests/test_mach_ports_guest.cpp)

The guest is built with Clang/LLD for `arm64-apple-macos13`. The same binary also exercises receive trailers and port context. [Mach receive reporting](MACH_RECEIVE_REPORTING_MILESTONE.md)

Host-managed guest groups also support parked receives on port sets and parked sends to local endpoints. General out-of-line messaging, notifications, guards and external host services remain pending. [Cooperative Mach IPC](COOPERATIVE_MACH_RECEIVE_MILESTONE.md)
