# Phase 103: guest page residency queries

Darwin `mincore` (78) reports retained runtime page state through the published one-byte-per-page ABI. The observation step does not materialize queried pages, access file backing or mark queried pages referenced. Normal output copyout can allocate and modify destination pages, including destinations overlapping the queried range.

## ABI and bounds

The implementation follows [`mincore` and its sanitizer](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_mman.c), [`vm_map_page_range_info_internal`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/vm/vm_map.c) and [`sys/mman.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/mman.h) at the same published XNU revision as [phase 102](MEMORY_ADVICE_MILESTONE.md).

- Start rounds down and end rounds up to the 16 KiB guest page size, including unaligned requests spanning two pages. Arithmetic overflow returns EINVAL.
- Zero length succeeds even with invalid query/output pointers. Nonempty output requires writable guest memory and reports EFAULT on invalid copyout.
- The output is staged after destination preflight and before copyout. Queried `PROT_NONE` pages need no guest read permission.
- Current XNU emits an empty disposition for unmapped pages and then sets `MINCORE_ANONYMOUS` because the external bit is absent. The implementation preserves this behavior rather than returning a hole error.
- Each call is bounded to 65,536 output bytes/pages, representing 1 GiB at the guest page size. Larger requests return ENOMEM, bounding work even across unmapped virtual space.

## Modeled page state

| Flag | Value | Evidence represented |
| --- | --- | --- |
| `MINCORE_INCORE` | `0x01` | A local resident page record retains its bytes. |
| `MINCORE_REFERENCED` | `0x02` | A retained page has been read, fetched or written through guest memory access since reference-state clearing. |
| `MINCORE_MODIFIED` | `0x04` | Guest stores/copyout or advised zeroing modified the page. Initial host population is clean. |
| `MINCORE_COPIED` | `0x40` | A resident page belongs to an eager private file snapshot. |
| `MINCORE_ANONYMOUS` | `0x80` | The queried disposition has no live external backing. |

Untouched or reclaimed anonymous pages have no retained byte storage. Zero reads are synthesized without allocating that storage, so these pages can remain nonresident after reads. Private file snapshots report their resident copied pages as anonymous; unavailable EOF reservations have no resident pages. Live shared-file views report external, unretained state because they use positional native I/O rather than a resident guest page cache. Host file-cache/physical-RAM metrics, swap residency and other-process reference bits are outside this model.

Page reference/modified metadata travels with resident storage through transactional installation. Mapping-source metadata survives every mapping split. Reclamation removes the corresponding resident state; sparse zeroing retains resident records and allocates none for missing pages.

## Reproduce

```sh
ctest --test-dir build-jit -C Release -R 'darwin-memory-advice|macho-run-compiled-memory-advice' --output-on-failure --timeout 30
```

[Core tests](../tests/test_darwin_memory_advice.cpp) cover clean/referenced/modified state, partial-page ranges, sentinels beyond copyout, inaccessible output, holes, overflow, query bounds and backing-free inspection. The [compiled guest](../tests/guest/memory_advice.c) observes state before and after free/reuse, deactivation and zeroing, including copied/private and live/shared file views. Artifact provenance and full-run evidence are linked from the [page-advice milestone](MEMORY_ADVICE_MILESTONE.md#artifact-provenance).
