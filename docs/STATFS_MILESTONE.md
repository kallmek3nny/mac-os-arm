# Phase 106: filesystem statistics and virtual mount discovery

Darwin `statfs64` (345), `fstatfs64` (346) and `getfsstat64` (347) now expose the guest sysroot's filesystem view. Capacity and allocation units come from native storage queries; mount identity and names describe the runtime's virtual namespace.

## Wire contract

The implementation follows [`statfs64`, `fstatfs64`, `getfsstat64` and its callback](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/vfs/vfs_syscalls.c) and [`__DARWIN_STRUCT_STATFS64`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/mount.h) at XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`.

- The ARM64 record is 2,168 bytes. Block size and I/O size occupy offsets 0 and 4; five 64-bit counters begin at 8; fsid, owner, type, flags and subtype follow at 48–71.
- Filesystem type, mountpoint and source strings start at offsets 72, 88 and 1,112, with capacities 16, 1,024 and 1,024 bytes. Extended flags are at 2,136; the remaining 28 reserved bytes are zero.
- Pathname or descriptor lookup precedes output validation. Descriptors consume the signed low 32-bit word. A complete record is staged and its destination preflighted before copyout.
- `getfsstat64(NULL, ...)` returns the mount count. A non-null buffer receives only complete records fitting the low signed 32-bit buffer size; a capacity below one record returns zero without touching the pointer. Negative non-null capacities return EINVAL in this bounded implementation.
- Enumeration is bounded to 64 adapter-supplied records. Invalid host geometry/strings or a malformed later record are rejected before any staged output is copied. Flag words are passed as refresh hints; the CLI always queries fresh capacity.

## Guest mount model

A configured sysroot presents one mount: fsid `{1, 0}`, mountpoint `/`, source/volume name `sysroot`, filesystem name `macosarm`, synthetic guest owner and type/subtype zero. The read-only flag reflects both the default runtime policy and native read-only storage. Without a sysroot, mount enumeration returns zero.

Windows uses `GetVolumePathNameW`, `GetDiskFreeSpaceW`, `GetDiskFreeSpaceExW` and volume flags. POSIX hosts use `statvfs`, including its allocation unit, free/available counts and file-node counts. Windows reports zero for unavailable file-node totals. Free-space values are observations and can change between calls.

Every object in this virtual mount reports the configured root's backing capacity, including retained file/directory descriptions after unlink. Nested host mounts are not separately enumerated. Guest mount records contain virtual names rather than native drive or host-directory names. Standard-stream descriptions do not expose this filesystem interface.

## Reproduce and evidence

```sh
ctest --test-dir build-jit -C Release -R 'darwin-filesystem-info|macho-run-compiled-filesystem-info' --output-on-failure --timeout 30
```

[Core tests](../tests/test_darwin_filesystem_info.cpp) exercise the entire wire layout, 64-bit counters, count-only/truncated enumeration, invalid adapters, bounded work, error ordering and transactional cross-fragment copyout. The [compiled guest](../tests/guest/filesystem_info.c) uses independently declared Darwin structures with compile-time size/offset assertions. Its [host checker](../tests/check_filesystem_info_guest.py) compares native storage capacity, virtual mount names, readonly policy and retained-object behavior. [Phase 107](ATTRLIST_MILESTONE.md) records the shared artifact and packed attribute-query evidence.
