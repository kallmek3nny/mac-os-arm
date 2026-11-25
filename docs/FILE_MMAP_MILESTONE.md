# Phase 98: private file-backed guest mappings

`mmap` can populate private guest mappings from regular-file descriptors. File contents are copied into guest-owned pages through bounded positional reads, preserving the descriptor offset and retaining mapped bytes after the descriptor is closed or the file is unlinked.

## Mapping contract

- Private, non-executable regular-file mappings use the existing 16 KiB guest page size. A read-capable descriptor is required; private writable mappings are allowed on a read-only descriptor and read-only sysroot because guest stores do not write the file.
- Each mapping is limited to 256 MiB, with at most 4,096 mapping records. Population uses at most 64 KiB per host read and handles short positive reads. Adapter errors, premature EOF, malformed counts and allocation failures discard the prepared mapping.
- File bytes through the last partial page are readable; the remainder of that page is zero-filled. Whole pages beyond EOF retain an explicit unavailable-backing state and fault on access. Protection changes and partial unmaps preserve that state.
- `MAP_UNIX03` requires a page-aligned file offset. The legacy form can return an adjusted pointer for an unaligned offset. Offset and range arithmetic are checked before allocation.
- Read/write maximum protections allow later `mprotect` changes while executable mappings remain unsupported. Darwin's write-implies-read rule applies when creating the mapping.
- The host mapping-status hook requires an accurate backing length. The CLI restricts file mappings to opened guest files rather than using synthetic standard-stream stat sizes.

The ABI follows [XNU `mmap_sanitize` and `mmap`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_mman.c). [Phase 99](FIXED_MMAP_MILESTONE.md) adds transactional `MAP_FIXED` replacement.

These private mappings are eager snapshots. [Phase 100](SHARED_MMAP_MILESTONE.md) adds separate live, write-through shared mappings, and [phase 101](MSYNC_MILESTONE.md) adds synchronization. Demand-paged private backing, live private-snapshot truncation and Darwin signal delivery remain separate work. A translated access beyond the backed file pages stops with `vm=backing_unavailable`.

## Reproduce

```sh
ctest --test-dir build-jit -C Release -R 'darwin-file-mmap|macho-run-compiled-file-map' --output-on-failure --timeout 30
```

The [compiled guest](../tests/guest/file_map.c) checks exact file bytes, zero tail padding, independent private stores, descriptor offsets, mapping lifetime, protection changes and partial unmapping. Its [host checker](../tests/check_file_map_guest.py) compares binary output and verifies real translated EOF, write-protection and unmapped-page faults. [Core tests](../tests/test_darwin_file_mmap.cpp) cover chunking, short reads, rollback, malformed adapters, allocation failures and backing-state preservation across fragments.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64, including the fixed/shared-mapping extensions and all translated fault cases.

Clang/LLD 22.1.3 produced the unmodified `file-map.arm64` image for `arm64-apple-macos11`, with SHA-256:

```text
8d6acf7306f2d7555046b944c5762293c98c7dc23d1a3846a122c2ff7d66d44b
```
