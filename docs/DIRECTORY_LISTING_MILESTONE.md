# Phase 89: Darwin directory enumeration

Guest programs can use `getdirentries64` (Darwin syscall 344) to enumerate a sysroot directory. A compiled ARM64 probe reads multiple batches, follows opaque directory cookies, shares a cursor through `dup`, and rewinds to observe a newly created file.

## ABI and cursor contracts

- The dispatcher encodes Darwin records explicitly: 64-bit inode and seek cookie, 16-bit record and name lengths, an 8-bit `DT_*` type, then the NUL-terminated name at byte 21. Record lengths follow XNU's 8-byte-aligned `DIRENT64_LEN` layout; padding is zeroed.
- Buffers of at least 1,024 bytes reserve their final four bytes for the extended flags word. Bit 0 reports EOF. The trailer stays at the caller's original buffer end even when the record payload is capped to the runtime's 64 KiB staging limit.
- The `position` output receives the directory cookie from before the read. The return value counts record bytes only. EOF returns zero, and a buffer too small for the next complete record returns EINVAL.
- Output ranges are validated before the stateful host read. Invalid output memory cannot consume directory entries. Bad descriptors, descriptors without read access, non-directory vnodes and malformed adapter records have explicit error coverage.
- A directory lazily takes a snapshot of at most 4,096 entries, including `.` and `..`. Names are sorted for deterministic fixture behavior. Duplicates share the snapshot and cursor; separate opens are independent. `lseek(..., 0, SEEK_SET)` refreshes the snapshot on the next read. Other valid returned cookies can resume within the current snapshot.

The ABI follows [XNU `getdirentries64` and `vnode_readdir64`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c), [`dirent.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/dirent.h), and the [extended-buffer flags](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/dirent_private.h). Non-directory vnodes return XNU's EINVAL. Inode values are guest identities: regular files share [native-backed hard-link identities](HARDLINK_MILESTONE.md), while directories and symlinks use the name model. [Phase 93](SYMLINK_MILESTONE.md) exposes matching symlink identities through `lstat64`.

## Reproduce

Build the full JIT profile with `MACOSARM_ENABLE_COMPILED_GUEST_TESTS=ON`, then:

```sh
ctest --test-dir build-jit -C Release -R 'darwin-directory-entries|macho-run-compiled-directory' --output-on-failure --timeout 30
```

The [compiled probe](../tests/guest/directory_list.c) verifies record bounds, padding, inode/stat consistency, EOF trailers, shared versus independent cursors, seeking, and refresh after creation. Its [host-side checker](../tests/check_directory_guest.py) compares exact listings of files, a directory, names containing spaces and a longer name; POSIX runs also include a symlink. [Core tests](../tests/test_darwin_directory_entries.cpp) cover the wire layout, large buffers, output faults, error ordering and invalid host results.

Directory handles remain canonical-name based. [Phase 90](DIRECTORY_LIFECYCLE_MILESTONE.md) adds directory creation/removal and isolates removed handles from replacement objects. [Phase 96](HARDLINK_MILESTONE.md) gives regular-file entries native-backed identities shared across hard links. Full native vnode lifetime semantics and external namespace tracking remain separate compatibility work.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64.

The guest is compiled with Clang/LLD 22.1.3 targeting `arm64-apple-macos11`. The unchanged `directory.arm64` linker output has SHA-256:

```text
768d6ea1a1fdd24695cd8e4848328d2c66ec3299b1031e1616b13413a99b31a6
```
