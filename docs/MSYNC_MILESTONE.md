# Phase 101: mapped-file synchronization

Darwin `msync` (65) and `msync_nocancel` (405) synchronize retained shared file backing, including through a read-only alias after all guest descriptors and writable mappings have closed.

## ABI and validation

The implementation follows [XNU `msync_sanitize` and `msync_nocancel`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_mman.c), the [published flag values](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/mman.h) and [`vm_map_msync`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/vm/vm_map.c).

- The address must be page-aligned and length nonzero. Length rounds up to the 16 KiB guest page size; overflow and invalid alignment return EINVAL.
- Flags consume the low 32 bits. `MS_ASYNC` is `0x1`, `MS_INVALIDATE` is `0x2`, and `MS_SYNC` is `0x10`. Supplying both sync modes returns EINVAL. As in current XNU source, unknown bits are ignored and omitting both modes selects synchronous operation.
- `MS_ASYNC | MS_INVALIDATE` is accepted. This follows the kernel implementation rather than the older man-page wording that prohibits combining async with any flag.
- Complete mapped coverage is required, with ENOMEM for holes. The runtime validates coverage before flushing any backing. `PROT_NONE` pages and mapped pages beyond EOF still count as mapped; guest read/write permission is not required.
- Native synchronization failure returns EIO. [Phase 102](MEMORY_ADVICE_MILESTONE.md) adds `MS_KILLPAGES` and `MS_DEACTIVATE` for local page reclamation and reference-state clearing; these modes take precedence over ordinary writeback.

## Write-through implementation

[Shared mappings](SHARED_MMAP_MILESTONE.md) write file bytes through native positional descriptor I/O. `MS_SYNC`, including the default mode, flushes the retained writable file handle with `_commit` on Windows or `fsync` on POSIX hosts. The flush covers the native file and may therefore include bytes outside the requested guest range. A per-file owner retains a writable handle for synchronization through read-only aliases after close/unmap.

`MS_ASYNC` needs no additional writeback submission because mapped stores have already reached the host file cache. `MS_INVALIDATE` discards modeled tail padding when the synchronized range overlaps the final partial page. Subsequent file-backed reads already fetch native data directly. Anonymous mappings and private snapshots have no shared dirty backing to flush, matching XNU's exclusion of internal/private VM objects.

This milestone adds the synchronization ABI to the serialized backing model. Deferred writeback scheduling, memory locking and process-shared anonymous memory remain outside its scope; local page reclamation is covered by [phase 102](MEMORY_ADVICE_MILESTONE.md).

## Reproduce

```sh
ctest --test-dir build-jit -C Release -R 'darwin-shared-mmap|macho-run-compiled-shared-map' --output-on-failure --timeout 30
```

[Core tests](../tests/test_darwin_shared_mmap.cpp) check rounded offset/length forwarding, default/async/invalidate modes, ignored bits, contradictory flags, range overflow, protection-independent synchronization, holes and injected native failure. The [compiled guest](../tests/guest/shared_map.c) checks exact host-visible bytes, padding invalidation, both syscall entries and retained-handle synchronization after close, replacement, unlink and resizing. Artifact provenance is recorded in the [shared-mapping milestone](SHARED_MMAP_MILESTONE.md#artifact-provenance).
