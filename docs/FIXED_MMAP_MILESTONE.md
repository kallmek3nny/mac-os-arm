# Phase 99: transactional fixed mapping replacement

Private anonymous and file-backed `mmap` requests can use `MAP_FIXED` to replace a guest range. New mappings and populated pages are prepared separately, so a failed file read cannot destroy the old mapping.

## Commit behavior

- `GuestAddressSpace::install_range` validates a complete staged range, prepares split metadata and new allocation identities, and reserves page-table capacity before publication. Prepared page nodes are transferred without another payload copy.
- Successful replacement preserves outside fragments, their resident bytes, protections and allocation identities. Replacement pages receive fresh identities, so an old allocation owner cannot reclaim them accidentally.
- A non-overwrite installation rejects collisions without consuming its prepared data. Failed fixed population preserves old pages and metadata; successful anonymous replacement starts with fresh zero-fill state.
- EOF-backed file reservations remain faulting when installed over previously writable memory. `mprotect` does not turn them into anonymous memory.
- Fixed addresses must have the same page remainder as legacy file offsets; UNIX03 requests require page-aligned addresses and offsets. Overflowing ranges fail before descriptor lookup.
- Resource limits apply to the final mapping count after replacement. Replacing a page at the mapping-record limit is permitted when the final count stays within the cap.
- Replacing executable bytes or revoking execution advances the address-space generation, forcing Dynarmic to discard stale translations.

This implements the all-or-nothing replacement contract described by [XNU's `VM_FLAGS_OVERWRITE` mmap path](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_mman.c) within the runtime's serialized guest-memory model. [Phase 100](SHARED_MMAP_MILESTONE.md) extends the same installation path to retained shared backing. JIT and executable mmap policies remain outside these milestones.

## Reproduce

```sh
ctest --test-dir build-jit -C Release -R 'darwin-file-mmap|dynarmic-arm64-jit|macho-run-compiled-file-map' --output-on-failure --timeout 30
```

[Core mapping tests](../tests/test_darwin_file_mmap.cpp) inject failures after partial file reads and verify preservation, neighbor fragments, ownership and the mapping-count boundary. [Dynarmic tests](../tests/test_dynarmic_code_generation.inc) execute cached code before and after transactional replacement and then verify execute-revocation faults. The [compiled guest](../tests/guest/file_map.c) replaces anonymous pages with file data and back again, retaining neighbors and producing an EOF fault after fixed replacement.

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64. The compiler-built artifact and its SHA-256 are recorded in the [private file-mapping milestone](FILE_MMAP_MILESTONE.md#artifact-provenance).
