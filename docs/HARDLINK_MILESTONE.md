# Phase 96: regular-file hard links and native-backed identities

Guest `link` and `linkat` can create regular-file aliases inside a writable sysroot. Regular-file inode identities now follow native file objects, so already-existing host hard links and guest-created aliases agree in `stat64`, `lstat64`, `fstat64` and directory records.

## ABI and lifetime behavior

- Darwin `link` is syscall 9 and follows a symbolic source. `linkat` is syscall 471; its default source lookup is no-follow, and `AT_SYMLINK_FOLLOW` (`0x40`) requests target lookup. Source/destination directory arguments follow the existing `*at` binding rules.
- Both pathnames are copied before host mutation. Descriptor and flag arguments consume their signed/unsigned low words; unsupported flags report EINVAL.
- The destination must be absent, including absence of a dangling symlink. Existing names report EEXIST, directory sources report EPERM, and native cross-device or link-limit failures retain EXDEV or EMLINK.
- This milestone creates links to regular files. `linkat` with an unfollowed symbolic source reports ENOTSUP; directory and special-file hard links are outside this implementation.
- Windows identities use the native volume serial and 128-bit file ID. POSIX identities use device/inode pairs. These keys select synthetic guest inode values without exposing native identifiers.
- Regular-file sizes and link counts come from the native file or open descriptor. Removing one name preserves the remaining count; an open description remains usable after the final name is removed.
- `F_GETPATH` retains the description's modeled name. If that name is removed it reports ENOENT, even when another hard link still names the same object. It does not silently select a different alias.
- Directory and symlink identities retain their existing name-based model. Native identifier reuse after an object's lifetime follows host filesystem behavior.

The ABI follows [XNU's syscall table](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/syscalls.master), [`linkat_internal`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c), and [Darwin `fcntl.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/fcntl.h). Native link creation uses `CreateHardLinkW` on Windows and `link` on POSIX.

## Reproduce

```sh
ctest --test-dir build-jit -C Release -R 'darwin-hardlink-dispatch|macho-run-compiled-hardlinks' --output-on-failure --timeout 30
```

The [compiled guest](../tests/guest/hardlink_lifecycle.c) starts with an existing host alias, creates additional links, checks shared metadata and directory identities, moves a parent directory, exercises same-object rename, removes aliases individually, and reads/resizes the open object after its link count reaches zero. It also checks source-symlink following and replacement-file isolation. The [host checker](../tests/check_hardlink_guest.py) verifies native same-file relationships, link counts and exact surviving bytes. [Core tests](../tests/test_darwin_hardlinks.cpp) cover path staging, register widths, follow flags, adapter fallback and errno propagation.

[Phase 97](SYMLINK_CREATION_MILESTONE.md) adds guest symlink creation. Complete directory/symlink vnode identities, external namespace tracking and full filesystem compatibility remain separate work. B7 remains partial.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64, including all hard-link and symbolic-source cases.

Clang/LLD 22.1.3 produced the unmodified `hardlinks.arm64` image for `arm64-apple-macos11`, with SHA-256:

```text
a12d5cce6c719f76acf132c211686161b30dd9e955fe8eb1d197678b244bd080
```
