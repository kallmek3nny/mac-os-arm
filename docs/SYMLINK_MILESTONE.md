# Phase 93: symlink metadata and contents

Guest programs can inspect symlinks with `lstat64` and `readlink`, including dangling links. These queries work with the default read-only sysroot and preserve the link's identity across guest rename operations.

## Darwin ABI

- `lstat64` is syscall 340. It uses the existing 144-byte ARM64 stat encoding while selecting the no-follow metadata adapter. Symlink records use `S_IFLNK`, a synthetic inode distinct from the target, and the link-text length.
- `readlink` is syscall 58. Its count is a signed 32-bit `int`, so upper register bits are ignored. A negative count reports EINVAL before pathname access.
- A valid zero count still performs link lookup and type validation, then returns zero without touching the output pointer. This follows XNU rather than Linux's zero-count behavior.
- Successful reads copy at most the requested count, without a trailing NUL. Only the actual copy range must be writable, and failed copyout leaves that range unchanged. Link staging is capped at 64 KiB, independently of the 1,024-byte pathname bound.
- Reading link text from an ordinary file or directory reports EINVAL. A trailing slash follows the final symlink and requires a directory: `lstat64("dir-link/")` describes the directory, while `readlink("dir-link/")` reports EINVAL.

The ABI follows [XNU's syscall table](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/syscalls.master), [`lstat64` and `readlinkat_internal`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c), and the shared [name-lookup rules](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_lookup.c).

## Host link representation

POSIX hosts use their native `read_symlink` result. Windows reads `FSCTL_GET_REPARSE_POINT` directly because some MinGW standard libraries do not implement `read_symlink`. The decoder handles symbolic links and directory junctions, validates the returned lengths and offsets, and presents UTF-16 target text as UTF-8 with forward slashes. It follows Microsoft's [reparse-buffer layout](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_reparse_data_buffer).

Relative target text is preserved. Host-absolute targets beneath the canonical sysroot are exposed as guest-absolute paths, including missing targets. `readlink` reports EACCES for host-absolute targets outside that namespace. `lstat64` still describes those links; their modeled size is the normalized host-target text length. Other symlink ownership, permissions and link counts remain synthetic.

## Reproduce

Build the full JIT profile with `MACOSARM_ENABLE_COMPILED_GUEST_TESTS=ON`, then:

```sh
ctest --test-dir build-jit -C Release -R 'darwin-symlink-dispatch|macho-run-compiled-symlinks' --output-on-failure --timeout 30
```

The [compiler-built probe](../tests/guest/symlink_query.c) checks metadata, directory-entry inode agreement, truncation, absent terminators, zero/negative counts, dangling links, chains, parent-relative and absolute targets, and a 1,103-byte link target. It also checks link identity through rename and removal. The [host checker](../tests/check_symlink_guest.py) runs read-only and writable modes against real symlinks. Hosts without symlink-creation permission run the ordinary-file query cases. [Core tests](../tests/test_darwin_symlinks.cpp) cover copy-in/out boundaries, signed argument width, error ordering, malformed adapter data and the stat wire layout.

[Phase 96](HARDLINK_MILESTONE.md) adds regular-file hard-link identity, and [phase 97](SYMLINK_CREATION_MILESTONE.md) adds guest symlink creation and bounded target expansion. External namespace changes and full filesystem compatibility remain separate work. Capability B7 remains partial.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64. The compiled symlink probe passed its complete read-only and writable cases.

The guest is compiled with Clang/LLD 22.1.3 targeting `arm64-apple-macos11`. The unchanged `symlinks.arm64` linker output has SHA-256:

```text
62d4a45a8de02fdf08f120da90bd6f3e5faf9d58489070de26aec751327ad750
```
