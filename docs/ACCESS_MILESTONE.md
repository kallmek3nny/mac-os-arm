# Phase 104: native file access probes

Darwin `access` (33) and `faccessat` (466) now check guest paths through the sysroot resolver and native host authorization. Probes cover existence, read, write and execute/search access without reading, writing, creating or truncating file contents.

## ABI and pathname behavior

The implementation follows XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`: [`access`, `faccessat_internal` and `access1`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/vfs/vfs_syscalls.c), the [`AT_*` flags](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/fcntl.h) and [`F_OK`/`R_OK`/`W_OK`/`X_OK`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/unistd.h).

- Mode and flags consume their low 32-bit words; directory descriptors use the signed low word. Path copyin retains the 1,024-byte Darwin limit.
- `F_OK=0`, `X_OK=1`, `W_OK=2` and `R_OK=4` are supported, including combinations. As in `access1`, unused mode bits are ignored when no extended authorization bit is present. Extended `_READ_OK`/ACL-style actions return ENOTSUP after path lookup.
- Absolute paths ignore `dirfd`; relative paths use a live directory description or `AT_FDCWD`. Moves update the directory base, while retired directory descriptions cannot resolve replacement objects.
- `AT_EACCESS` selects effective-ID authorization on POSIX hosts. `AT_SYMLINK_NOFOLLOW` checks a terminal link itself, including dangling links. `AT_SYMLINK_NOFOLLOW_ANY` rejects a symlink in any resolved guest component with ELOOP.
- Unknown flag bits return EINVAL before pathname access. The recognized but unimplemented `AT_RESOLVE_BENEATH` policy returns ENOTSUP.
- Normal lookup preserves ENOENT, ENOTDIR, EBADF and bounded-link ELOOP behavior. Followed targets outside the configured root remain inaccessible; no-follow existence checks can inspect the link itself.

## Native authorization and scope

POSIX hosts use `faccessat` on the resolved native path. Windows probes open the existing object with the requested data, add-file/add-directory, execute or traverse rights, then close that handle. Windows regular-file read-only attributes also prevent `W_OK` success. No data transfer is performed.

The default read-only sysroot reports EROFS for write probes after successful lookup. `--writable-files` permits native write-authorization checks. Host credentials perform authorization; synthesized guest ownership and mode fields are not a complete Darwin credential/ACL model. Permission/ownership mutation, extended authorization actions and directory-relative beneath-root policy remain future work.

## Reproduce and evidence

```sh
ctest --test-dir build-jit -C Release -R 'darwin-file-metadata|macho-run-compiled-file-metadata' --output-on-failure --timeout 30
```

[Core tests](../tests/test_darwin_file_metadata.cpp) cover integer widths, flag ordering, invalid/oversized paths, adapter failures and CWD-only fallbacks. The independently compiled [guest](../tests/guest/file_metadata.c) checks native access, read-only-root policy, directory-relative and absolute-path cases, CWDs, moved/removed directory handles, dangling/cyclic/outside links and both no-follow policies. Its [checker](../tests/check_file_metadata_guest.py) verifies unchanged file contents and compares native permission expectations. [Phase 105](FILE_TIMESTAMPS_MILESTONE.md) records the shared artifact and timestamp evidence.
