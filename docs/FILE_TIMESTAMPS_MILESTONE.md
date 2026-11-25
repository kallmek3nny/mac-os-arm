# Phase 105: native timestamps and utimes/futimes

Guest file metadata now includes native access, modification and change timestamps, plus birth time where the host exposes it. Darwin `utimes` (138) and `futimes` (139) update access/modification times through writable sysroots, including read-only regular-file descriptions retained across rename, unlink and pathname reuse.

## Wire format and error ordering

The implementation follows [`utimes`, `futimes`, `getutimes` and `setutimes`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/vfs/vfs_syscalls.c), [`user64_timeval`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/_types/_user64_timeval.h) and the [`timeval` conversion macros](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/time.h) at XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`.

- An explicit buffer contains two 16-byte LP64 timevals: signed 64-bit seconds, signed 32-bit microseconds and four ignored padding bytes. Both records are copied before mutation.
- This bounded adapter accepts normalized microseconds in `[0, 1000000)` and rejects other values with EINVAL. Seconds retain their full signed width for host representation checks; pre-1970 and post-2038 values are exercised.
- A null buffer requests native current time and its associated authorization semantics. The native host clock determines current-time precision.
- `utimes` copies and resolves the pathname before accessing the time buffer, so a missing path wins over a bad time pointer. `futimes` reads the time buffer before descriptor validation, including for a negative descriptor.
- Explicit-time authorization failures convert EACCES to EPERM, matching `setutimes`. The default read-only sysroot returns EROFS before native mutation. Standard-stream descriptions do not expose this metadata-mutation interface.

The existing stat64 codec continues to serialize the 144-byte Darwin layout: four 16-byte seconds/nanoseconds pairs at offsets 32, 48, 64 and 80. Native stat structures are never copied directly into guest memory.

## Native backing and lifetime

POSIX hosts use native `stat`/`fstat`/`lstat` timestamps and `utimes`/`futimes`. macOS supplies birth time; the portable Linux stat path reports zero when birth time is unavailable, rather than substituting change time.

Windows reads `FILE_BASIC_INFO`, converts signed 100 ns ticks from the 1601 epoch to normalized Unix timespecs, and updates times with `SetFileTime`. Supplied microsecond precision is exactly representable. Values outside the signed native range, including the reserved zero FILETIME sentinel, return EINVAL before either timestamp changes.

Descriptor updates use `ReOpenFile` to acquire attribute-write access to the same native file object. This permits updates through read-only descriptions without changing their data-access flags or offsets, and avoids resolving a pathname that may now name a replacement. Tests cover both file-ID handles after ancestor moves and unlinked files with all names removed.

Regular-file metadata follows native objects across hard links and replacement. Directory metadata uses its live modeled path; retired directory descriptions retain their last observed timestamps and reject updates with ENOENT. Full directory vnode lifetimes and concurrent external namespace changes remain outside this model. `utimes` follows symlinks; `lstat64` reports the link's own native timestamps.

## Reproduce and evidence

```sh
ctest --test-dir build-jit -C Release -R 'darwin-file-metadata|macho-run-compiled-file-metadata' --output-on-failure --timeout 30
```

[Core tests](../tests/test_darwin_file_metadata.cpp) cover cross-fragment timeval copyin, padding, signed widths, error precedence, null buffers and adapter errors. The [compiled C guest](../tests/guest/file_metadata.c) runs read-only, explicit-update and current-time cases. The [host checker](../tests/check_file_metadata_guest.py) compares binary stat records with exact native timestamps, verifies birth-time preservation and file contents, and checks isolation of renamed/unlinked/recreated objects. The same artifact covers [access probes](ACCESS_MILESTONE.md).

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64, GCC 16.1 Release. The full record is in [PROGRESS.md](PROGRESS.md). Clang/LLD 22.1.3 produced the unmodified `file-metadata.arm64` image for `arm64-apple-macos11`, with SHA-256:

```text
f0dc0df100ae3c20d01d1a6c7a36fb9da1bce5f3389bf724ee6b28e364d08d20
```
