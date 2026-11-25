# Phase 111: Mach clock services and delivered port rights

`host_get_clock_service` (MIG message **206**) now returns usable service ports for `SYSTEM_CLOCK` (0) and `CALENDAR_CLOCK` (1). `clock_get_time` (message **1000**) returns their times through the published Mach clock ABI. These local services use the same host clocks as [Mach absolute time and gettimeofday](TIMEBASE_MILESTONE.md).

## Source and wire layout

The implementation follows XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`: [`mach_host.defs`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/mach_host.defs), [`clock.defs`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/clock.defs), [`clock_types.defs`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/clock_types.defs), [`clock_types.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/clock_types.h), [`message.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/message.h), and [`clock_oldops.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/clock_oldops.c).

| Message | Layout |
| --- | --- |
| Clock-service request | 36 bytes: 24-byte header, eight-byte NDR, signed 32-bit clock ID |
| Clock-service success | 40 bytes: complex header, descriptor count one, 12-byte port descriptor at offset 28; no NDR or RetCode |
| Clock-time request | Header-only, 24 bytes |
| Clock-time success | 44 bytes: header, NDR, RetCode, then uint32 seconds and int32 nanoseconds |
| RPC error | 36-byte `mig_reply_error_t` with canonical NDR and RetCode |

The received port descriptor has `MACH_MSG_TYPE_PORT_SEND` disposition 17, descriptor type zero and cleared padding. Reply IDs are request IDs plus 100. Requests use the existing simple little-endian COPY_SEND / MAKE_SEND_ONCE convention.

SYSTEM_CLOCK divides the shared active-time nanosecond count into seconds and a normalized remainder. CALENDAR_CLOCK uses Unix wall time, represented at the adapter's microsecond precision. Both follow XNU's explicit uint32 seconds cast, including pre-epoch and post-2106 wraparound; this is not the wider BSD timeval layout.

## Rights and transactional delivery

Each process context owns two stable clock-service names and separate send-reference counts. Knowing a name is insufficient to query it. Repeated successful discovery grants independently deallocatable references; `mach_port_deallocate` removes one at a time.

A queued clock-service reply reserves its reference **in transit**. The queue carries grant metadata separately from message bytes. Only a successful receive copyout activates that reference. Short buffers, protected fragments, invalid receive destinations and failed enqueues cannot grant access early. Copying forged descriptor bytes through an ordinary queue cannot manufacture the metadata.

The existing 64-message queue bound applies. A full queue preserves earlier replies and adds no extra reference. A queued grant survives release of the host-self reference used to request it. A queued time response retains its original sample across receive-only retries.

Invalid clock IDs return KERN_INVALID_ARGUMENT. Malformed recognized requests return MIG_BAD_ARGUMENTS; unsupported routines return MIG_BAD_ID. Native sampling failures produce KERN_FAILURE or KERN_RESOURCE_SHORTAGE for ENOMEM. Invalid successful wall samples stop with `host_contract_violation` before enqueueing a response.

This models server-issued clock send rights only. General incoming complex descriptors, arbitrary port transfer/destruction, full Mach right accounting, trailers, clock attributes, alarms, waits, signal interruption and host-kernel IPC integration remain pending. Capability B10 retains its broader pending status.

[Phase 113](CLOCK_SLEEP_MILESTONE.md) adds bounded SYSTEM_CLOCK sleeps using the delivered clock rights. General scheduler and guest-signal integration remain outside that extension.

## Evidence and provenance

```sh
ctest --test-dir build-jit -C Release -R 'mach-clock-services|macho-run-compiled-mach-clock' --output-on-failure --timeout 30
python -m unittest discover -s tests -p test_measure_coverage.py -v
```

[Core tests](../tests/test_mach_clock.cpp) cover descriptors, in-transit authority, protected receives, full queues, duplicate references, forged byte payloads, host failures, seconds wraparound and sample-preserving retries. The independently compiled [C client](../tests/guest/mach_clock.c) declares its own MIG layouts with static assertions, checks rights through actual guest traps, and compares clock replies with absolute-time/gettimeofday observations. The [native checker](../tests/check_time_guest.py) independently bounds the reported times with host observations. Reference-derived coverage now recognizes both clock-service routines by subsystem and message number while leaving alarms unmodeled.

Local verification on **2026-11-15** passed **39/39 core suites**, **95/95 full JIT suites**, and all five reference-coverage tests on Windows x86_64, GCC 16.1 Release. See [PROGRESS.md](PROGRESS.md). Clang/LLD 22.1.3 produced `mach_clock.arm64` for `arm64-apple-macos11` without post-link patching. SHA-256:

```text
2701e4addd69bbffa2c64b0d2728cffb21b1fa9ee040d965cc5e0f1653c3b193
```
