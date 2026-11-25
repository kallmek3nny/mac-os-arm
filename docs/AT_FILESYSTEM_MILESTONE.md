# Phase 94: directory-relative filesystem operations

The runtime supports Darwin's directory-descriptor variants of file access, metadata queries and namespace mutation. Operations bind relative paths to a live directory description without changing the process working directory.

| Syscall | Number | Supported contract |
| --- | --- | --- |
| `openat` / `openat_nocancel` | 463 / 464 | Existing open flags, modes and descriptor lifecycle |
| `renameat` | 465 | Independent source and destination directory descriptors |
| `fstatat64` | 470 | Shared ARM64 stat layout; `AT_SYMLINK_NOFOLLOW` and `AT_FDONLY` |
| `linkat` | 471 | Regular-file aliases; [phase 96](HARDLINK_MILESTONE.md) |
| `unlinkat` | 472 | File unlink or directory removal with `AT_REMOVEDIR` |
| `readlinkat` | 473 | Bounded link contents with a full-width `size_t` count |
| `symlinkat` | 474 | Guest symbolic-link creation; [phase 97](SYMLINK_CREATION_MILESTONE.md) |
| `mkdirat` | 475 | Existing directory-creation and permission policy |

## Binding and ABI behavior

- Darwin `AT_FDCWD` is **-2**. Absolute paths ignore the supplied directory descriptor, including invalid, non-directory and unlinked descriptors.
- A relative path uses the selected directory's current guest path. Unknown descriptors report EBADF, ordinary-file descriptors report ENOTDIR, and removed directory descriptions report ENOENT.
- Guest rename updates the path held by each live directory description, so subsequent relative operations follow the moved directory. Duplicated descriptors preserve the shared description. Recreating a removed name does not reactivate old descriptors.
- `fstatat64(..., AT_FDONLY)` ignores the pathname pointer and describes the open descriptor directly, including unlinked regular files. The flag and descriptor arguments consume their low 32-bit words.
- `readlinkat` consumes all 64 bits of its buffer size; XNU's shared readlink implementation rejects sizes above `INT32_MAX`. It preserves the existing zero-count, truncation and no-NUL contracts.
- The supported `fstatat64` and `unlinkat` flag subsets are validated before copying a path. Other flags report EINVAL. The existing sysroot, read-only policy, path component resolution and native-operation constraints apply.
- Host adapters that only implement CWD operations inherit working absolute-path and `AT_FDCWD` fallbacks. Arbitrary directory descriptors require the corresponding host override.

The numbers and layouts follow [XNU's syscall table](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/syscalls.master), [Darwin `fcntl.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/fcntl.h), and the [VFS implementations](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c). Copied names are staged before host binding, as in the existing pathname dispatcher; combined-invalid-operand ordering is a partial namei model.

## Reproduce

```sh
ctest --test-dir build-jit -C Release -R 'darwin-at-dispatch|macho-run-compiled-at-filesystem' --output-on-failure --timeout 30
```

The [compiled guest](../tests/guest/at_filesystem.c) tests two-directory access, both open aliases, metadata flags, readlink sizes, rename replacement, directory removal/recreation, moved directory handles, live unlinked files and absolute-path exceptions. The [host checker](../tests/check_at_guest.py) uses a relative host sysroot and verifies exact final names and bytes in read-only and writable modes. [Core tests](../tests/test_darwin_at.cpp) cover register widths, independent pathname faults, flag ordering, adapter fallback and stat encoding.

Directory descriptions remain canonical-name based. External namespace changes, unsupported `*at` flags and complete native vnode lifetimes remain separate compatibility work.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64. The directory-relative probe passed its complete read-only, writable and symlink cases.

The guest is compiled with Clang/LLD 22.1.3 targeting `arm64-apple-macos11`. The unchanged `at.arm64` linker output has SHA-256:

```text
293bdb06c33e653b367f4b15e6261fae14d05a5e440fd5586c43eb852cb28f25
```
