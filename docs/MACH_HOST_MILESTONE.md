# Phase 109: Mach host discovery RPCs

The local Mach host service now answers `host_info` (message ID 200) for basic machine information, existing startup priorities and preferred user architecture. The legacy `_host_page_size` RPC (202) reports guest page geometry. These are modeled guest services, not connections to a host macOS kernel.

## Source-grounded wire contracts

The ABI follows XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`: [`mach_host.defs`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/mach_host.defs), [`mach_types.defs`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/mach_types.defs), [`machine_types.defs`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/machine/machine_types.defs), [`host_info.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/host_info.h), [`mig_errors.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/mig_errors.h), and [`host_info`/`host_page_size`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/kern/host.c).

MIG's CountInOut ceiling follows [`WriteInitializeCount`](https://github.com/apple-oss-distributions/bootstrap_cmds/blob/c71d2d72f48995baaea76148f61002e5299841de/migcom.tproj/server.c) and the 68-element `host_info_t` wire type.

The simple message header is 24 bytes. `host_info` requests add an eight-byte little-endian NDR record, a 32-bit flavor and a 32-bit count, for 40 bytes. Successful replies contain header/NDR/return code/count followed by exactly the returned integer slots. Counts larger than 68 are clamped before service dispatch; allocation never scales with an untrusted count.

| Request | Successful output |
| --- | --- |
| `HOST_BASIC_INFO` (1), capacity 5–11 | Complete old five-word record; reply is 60 bytes and count is five |
| `HOST_BASIC_INFO` (1), capacity at least 12 | Four-byte-packed 48-byte modern record; reply is 88 bytes and count is 12 |
| `HOST_PRIORITY_INFO` (5), capacity at least eight | Existing eight priorities in XNU order; 72-byte reply |
| `HOST_PREFERRED_USER_ARCH` (12), capacity at least two | Base ARM64 CPU type and subtype zero; 48-byte reply |
| `_host_page_size` (202), header-only request | 16 KiB page size as an eight-byte LP64 `vm_size_t` at offset 36; 44-byte reply |

Basic information uses the same one-CPU guest model and native physical-memory adapter as [sysctl discovery](SYSCTL_MILESTONE.md). `max_mem` preserves the full native byte count. The legacy `memory_size` field deliberately saturates at the header's documented 2 GiB compatibility ceiling; it is not a sampled Apple boot-memory carveout or a guest heap limit. Host topology and ISA do not leak into the ARM64 fields.

## Errors, rights and publication

- Too-small result arrays return KERN_FAILURE. Unsupported flavors return KERN_INVALID_ARGUMENT. Both use a 36-byte `mig_reply_error_t`, not a failed Mach send.
- Unknown routine IDs receive MIG_BAD_ID; malformed recognized payloads receive MIG_BAD_ARGUMENTS. Reply IDs are request IDs plus 100, with 32-bit arithmetic. NDR is always the canonical guest representation.
- Native memory observation failure becomes KERN_FAILURE, or KERN_RESOURCE_SHORTAGE for ENOMEM. An invalid successful adapter snapshot is a `host_contract_violation` process stop, with no published reply. Queries without an adapter fail closed.
- The service accepts only simple, canonical little-endian COPY_SEND / MAKE_SEND_ONCE RPCs with a live local reply queue and an acquired host-self send reference. Unsupported dispositions, vouchers and complex messages remain explicit transport errors.
- Replies are fully staged before enqueueing. Existing 64-message queue bounds apply. A small receive or protected destination retains the whole queued response; a failed cross-fragment copy writes no valid prefix. Receive-only retry needs no new host query.
- Releasing the final host-self send reference blocks new requests, but does not destroy already queued responses. Copy-send requests do not consume that reference. Mach return values preserve NZCV rather than applying BSD carry/errno conventions.

Process dispatch now passes its host adapter into Mach dispatch without retaining a pointer beyond the call. Existing adapter-free trap callers and the priority-info constructor path continue to work.

## Evidence and limits

```sh
ctest --test-dir build-jit -C Release -R 'mach-host-discovery|macho-run-compiled-mach-host|raw-macho-dynarmic-session-program-vars' --output-on-failure --timeout 30
python -m unittest discover -s tests -p test_measure_coverage.py -v
```

[Core tests](../tests/test_mach_host.cpp) cover record widths, legacy thresholds, huge counts, host errors/contract failures, NDR, transport validation, queue limits and receive retries. The independently compiled [C client](../tests/guest/mach_host.c) declares packed MIG structures with static assertions, implements CountInOut copyout, compares fields against `sysctl`, releases/reacquires host rights, and retries a protected receive through Dynarmic. Its [checker](../tests/check_mach_host_guest.py) independently compares native RAM. Reference-derived coverage tests recognize both public page-size routine spellings by subsystem and message number.

This does not add host statistics, scheduler accounting, semaphore support, foreign-endian conversion, general complex descriptors, Mach trailers, a full port-right model or arbitrary host RPC forwarding. [Phase 111](MACH_CLOCK_MILESTONE.md) extends the local service with system/calendar clocks and server-issued clock-port descriptors. Broad host-service capability B10 and stock libSystem bootstrap remain pending.

[Phase 114](SEMAPHORE_MILESTONE.md) adds bounded task-service semaphore creation/destruction and selected token operations.

Verification on **2026-11-15** passed **37/37 core suites** and **90/90 full JIT suites** locally on Windows x86_64, GCC 16.1 Release. See [PROGRESS.md](PROGRESS.md). Clang/LLD 22.1.3 produced the unchanged `mach-host.arm64` linker output for `arm64-apple-macos11`, with SHA-256:

```text
52762d5b6c5b61c18026349f95325d3539e9cf5fedb3e58db17390fd3a2d8f95
```
