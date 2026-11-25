# Phase 95: file resizing and coherent raw I/O

Guest programs can shrink or extend regular files through Darwin `truncate` (200) and `ftruncate` (201). Native resizing preserves open-description offsets. Guest regular files now use native descriptor I/O so independent descriptions observe writes and size changes immediately through their next syscall. This complements the [directory-relative filesystem batch](AT_FILESYSTEM_MILESTONE.md).

## Contracts

- Both calls consume a full signed 64-bit `off_t`. Negative lengths report EINVAL before pathname or descriptor lookup. Zero length is supported.
- `truncate` follows the pathname, including symlinks, and requires writable-file access to the sysroot. Missing files report ENOENT and directory targets report EISDIR.
- `ftruncate` uses an existing writable regular-file description. Bad descriptors report EBADF; descriptors without write access and unsupported standard-stream descriptions report EINVAL, following the modeled XNU descriptor checks.
- Shrinking discards bytes beyond the new end. Extending exposes zero-filled bytes. Neither operation moves the guest's current offset, even when it is beyond the new end.
- Independent readers and duplicates retain their positions without hidden host read-ahead. Native descriptor reads/writes avoid residual buffering even in an ostensibly unbuffered C stream. This fixes stale reads after another description performs `pwrite` or opens the same file with `O_TRUNC`.
- `O_APPEND` continues to affect later ordinary writes, not the resize length. An unlinked description can be resized without changing a replacement file at the former path.
- Native failures are returned as Darwin errors, including EFBIG and ENOSPC. The runtime does not yet model `RLIMIT_FSIZE` signal delivery or filesystem immutable/append-only attributes.

The ABI and validation order follow [`truncate_validate_common`, `truncate` and `ftruncate` in XNU](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c). POSIX hosts use `ftruncate`; Windows uses `_chsize_s` and restores the descriptor position.

## Reproduce

```sh
ctest --test-dir build-jit -C Release -R 'darwin-truncate-dispatch|macho-run-compiled-resize' --output-on-failure --timeout 30
```

The [compiled guest](../tests/guest/file_resize.c) reads through independent descriptions before writes, truncating opens and resizing, checks zero-filled extensions and holes, preserves offsets beyond EOF, resizes append descriptions, and resizes moved and unlinked objects. Its [host checker](../tests/check_resize_guest.py) verifies exact surviving bytes and symlink target confinement. [Core tests](../tests/test_darwin_truncate.cpp) cover full-width lengths, negative-length ordering, pathname faults and adapter errors without creating large host files.

[Phase 96](HARDLINK_MILESTONE.md) gives regular files native-backed identities shared across hard links. External namespace tracking and complete directory/symlink vnode identity remain separate work.

[Phase 100](SHARED_MMAP_MILESTONE.md) applies live size checks and tail-padding invalidation to shared mappings, including truncating opens and rapid shrink/regrow sequences. Private mappings remain eager snapshots.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64. The resize probe passed its complete read-only, writable and symlink cases.

The guest is compiled with Clang/LLD 22.1.3 targeting `arm64-apple-macos11`. The unchanged `resize.arm64` linker output has SHA-256:

```text
d29cb74fe1ec6bc50903b2b29dabec3635cfb9dfabfae512ac16c408b342819a
```
