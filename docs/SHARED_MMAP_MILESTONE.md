# Phase 100: coherent shared file mappings

Regular-file `MAP_SHARED` mappings now retain live file backing. Guest stores are visible through overlapping mappings, hard-link aliases and descriptor reads; descriptor writes are visible on the next mapped read. Mappings continue to reference the same native file after close, rename, unlink and pathname reuse.

## Mapping contract

- Mappings use 16 KiB guest pages, the existing 256 MiB per-request bound and the 4,096 final mapping-record limit. Mapping creation acquires backing without copying file contents or allocating resident guest pages. Each native read/write is bounded to 16 KiB.
- A read-capable regular-file descriptor is required. Writable shared mappings require a read/write descriptor, hence `--writable-files` in the CLI. Read-only descriptors restrict maximum mapping protection to read; both protection APIs enforce that ceiling.
- `MAP_UNIX03` requires an aligned file offset and at least one sharing flag. The legacy form supports adjusted pointers for unaligned offsets and defaults to private mapping when neither flag is present. Like XNU, `MAP_SHARED` takes precedence when both sharing flags are supplied.
- Shared backing is data-only. Executable mappings need a separate external-write/code-invalidation policy and remain unsupported.
- Every protection, maximum-protection, unmap and fixed-replacement split preserves the backing owner and advances its file offset with its virtual base. Transactional fixed installation acquires new backing before replacing old mappings and gives replacements fresh allocation identities.
- Each address-space access checks its complete range before copying bytes or performing guest stores. An inaccessible later fragment cannot cause a prefix of that access to be written to the file. Native I/O failures can still occur after a successful preflight.

The flag, offset and descriptor-rights rules follow [XNU `mmap`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_mman.c) and [`sys/mman.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/mman.h), at the published revision inspected on 2026-11-15.

## Backing lifetime and EOF

The CLI uses bounded positional native descriptor I/O, preserving each open description's offset and ignoring `O_APPEND` for mapped stores. File data is read live rather than held in a separate guest page cache. Private mappings retain their [snapshot behavior](FILE_MMAP_MILESTONE.md).

An owner retained by a mapping keeps its native file handle alive. A weak registry includes descriptions retained solely by mappings, so Windows file-ID/named-handle transitions and guest path updates also cover these descriptions. Closing or reusing a guest descriptor number cannot retarget a mapping. Replacing a pathname preserves old mapped objects independently of new objects at that name.

Access checks use the current native file size. The last partial page has zero-filled padding; writes to that padding are shared between aliases in this process but do not extend the file. Whole pages past EOF fault with `vm=backing_unavailable`. Growth can make previously unavailable pages accessible. Shrink, growth and truncating opens invalidate modeled tail padding, including shrink/regrow sequences without intervening mapped reads.

This is a serialized, write-through backing model. Deferred dirty-page writeback, a resident demand-paged cache, concurrent external resize races, cross-process shared-memory objects and Darwin signal delivery remain future work. Synchronization is covered by [phase 101](MSYNC_MILESTONE.md).

## Reproduce and evidence

Build with `MACOSARM_ENABLE_DYNARMIC=ON` and `MACOSARM_ENABLE_COMPILED_GUEST_TESTS=ON`, then:

```sh
ctest --test-dir build-jit -C Release -R 'darwin-shared-mmap|macho-run-compiled-shared-map' --output-on-failure --timeout 30
```

[Core tests](../tests/test_darwin_shared_mmap.cpp) cover alias offsets, sparse large mappings, transactional acquisition failures, replacement ownership, protection and EOF preflight, maximum-rights splits and final-owner release.

The independently compiled [C guest](../tests/guest/shared_map.c) and its [host checker](../tests/check_shared_map_guest.py) exercise ten modes:

| Modes | Evidence |
| --- | --- |
| `readonly`, `write` | Exact binary contents, overlapping views, hard links, private isolation, descriptor coherence, syscall copyout, offsets, tail padding and partial replacement. |
| `grow`, `resize` | Empty-file growth, partial-page shrink/grow, append descriptors, legacy offsets, path truncation, truncating opens and synchronization after writable views close. |
| `replace` | Mapping-only owners survive file replacement, ancestor moves, unlink and recreation while old/new file data remains separate. |
| `shrink`, `truncate-open`, `eof`, `protect`, `unmap` | Real translated backing, protection and unmapped-memory faults, including accesses to previously readable pages. |

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64, GCC 16.1 Release. The full record is in [PROGRESS.md](PROGRESS.md). Clang/LLD 22.1.3 compiled the freestanding guest for `arm64-apple-macos11`; the unchanged `shared-map.arm64` linker output has SHA-256:

```text
7218a9b19d835b086d3ae32d657899aa7d022222e5a58e54058ff397e579623a
```
