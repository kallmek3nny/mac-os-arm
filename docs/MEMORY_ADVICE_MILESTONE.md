# Phase 102: page advice, reclamation and sparse zeroing

Darwin `madvise` (75) now supports allocator-style release/reuse sequences, access-pattern hints and sparse zeroing. `msync` also supports `MS_KILLPAGES` and `MS_DEACTIVATE`. Reclamation releases resident anonymous page storage while preserving virtual mappings, permissions and allocation ownership.

## Source-grounded ABI

The implementation follows XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`, inspected on 2026-11-15: [`madvise`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_mman.c), [`vm_map_behavior_set` and its helpers](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/vm/vm_map.c), [`vm_object_zero`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/vm/vm_object.c) and [`vm_sanitize_addr_size`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/vm/vm_sanitize.c).

| Advice | Value | Runtime behavior |
| --- | --- | --- |
| `MADV_NORMAL`, `MADV_RANDOM`, `MADV_SEQUENTIAL` | 0, 1, 2 | Record the access pattern on the rounded range with transactional metadata splits. |
| `MADV_WILLNEED` | 3 | Validate coverage and accept the nonbinding hint; local snapshots are already populated and live views use synchronous native I/O. |
| `MADV_DONTNEED` | 4 | Make resident pages cold by clearing modeled reference state, preserving their bytes. |
| `MADV_FREE` | 5 | Eagerly reclaim owned anonymous pages. Later reads synthesize zeros and writes allocate fresh pages. Guest write permission is not required. |
| `MADV_FREE_REUSABLE` | 7 | Require writable coverage, then reclaim owned anonymous pages. |
| `MADV_FREE_REUSE`, `MADV_CAN_REUSE` | 8, 9 | Validate coverage for reuse; this model has no malloc VM tags or deferred reusable-page queue. |
| `MADV_ZERO` | 11 | Zero resident writable, non-executable anonymous pages in place, without allocating absent pages. |

Behavior consumes the low 32-bit integer. Start rounds down and end rounds up to 16 KiB boundaries. Supported zero-length advice succeeds without checking memory permissions; unknown advice remains EINVAL. Overflow and unmapped holes return EINVAL. ARM64's explicit rejection of nonempty `FREE`/`FREE_REUSABLE` requests starting in page zero is preserved.

Reusable advice requires write permission and returns EPERM otherwise. Zeroing also returns EPERM for executable or external shared backing and ENOTSUP for private file snapshots, following the external-object and copy/shadow restrictions. Wired-zero advice (6) and debug-only pageout (10) remain ENOTSUP.

## Memory and backing contracts

The complete range is preflighted before mutation. Permission or coverage failure on a later fragment cannot discard or zero an earlier fragment. Access-pattern splits preserve source metadata, live backing offsets and allocation IDs through later protection, unmap and fixed-replacement operations.

Reclamation visits retained page records rather than every page in a sparse virtual range. Private file snapshots retain their copied contents, and live shared views retain their native backing; release hints perform no file I/O. These file behaviors fit the existing [private snapshot](FILE_MMAP_MILESTONE.md) and [shared write-through](SHARED_MMAP_MILESTONE.md) models.

Freeing executable anonymous pages advances the code-generation epoch. A translated regression runs cached code, reclaims its page, compares subsequent execution with an uncached zero page, and then repopulates and executes new code.

`MS_KILLPAGES` (`0x4`) and `MS_DEACTIVATE` (`0x8`) select reclamation and cold-page behavior through the same VM implementation. Like XNU, these modes take precedence over ordinary sync/invalidate processing. `msync` keeps its own aligned-start, nonzero-length and ENOMEM-for-holes contract; conflicting sync/async modes remain EINVAL.

## Reproduce and evidence

```sh
ctest --test-dir build-jit -C Release -R 'darwin-memory-advice|macho-run-compiled-memory-advice|dynarmic-arm64-jit' --output-on-failure --timeout 30
```

[Core tests](../tests/test_darwin_memory_advice.cpp) verify page release, ownership, rounded hints, metadata preservation, permission failures, zeroing without allocation, file isolation and distinct advice/msync errors. [Translated tests](../tests/test_dynarmic_code_generation.inc) verify code-cache invalidation. The independently compiled [guest](../tests/guest/memory_advice.c) runs anonymous and read-only/writable file-view cases; its [host checker](../tests/check_memory_advice_guest.py) compares complete zeroed output and unchanged file bytes. [Phase 103](MINCORE_MILESTONE.md) adds observable residency evidence.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64, GCC 16.1 Release. The full record is in [PROGRESS.md](PROGRESS.md). Clang/LLD 22.1.3 compiled the guest for `arm64-apple-macos11`. The unchanged `memory-advice.arm64` linker output has SHA-256:

```text
c1dd92aca2c52e19628cc4df2e546dbdc61424684b01d65085dfe768e30f6ab0
```
