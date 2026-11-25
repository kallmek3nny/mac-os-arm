# Phase 90: directory creation and removal

Guest programs can create and remove sysroot directories with `mkdir` and `rmdir` when `--writable-files` is enabled. Removing a directory retires its synthetic identity, so open handles and a working directory referring to the removed object cannot silently switch to a replacement at the same path.

## ABI and filesystem behavior

- Darwin syscall 136 (`mkdir`) consumes a pathname and the low 32-bit mode argument; syscall 137 (`rmdir`) consumes a pathname. Both return zero on success and a Darwin errno with carry set on failure. Path copy-in is bounded by the existing 1,024-byte `MAXPATHLEN` contract and completes before any host mutation.
- A read-only sysroot reports EROFS. An unconfigured filesystem reports ENOSYS. Creation requires an existing parent and reports EEXIST for an existing final entry, including a symlink without a trailing slash.
- Removal uses directory-only host operations. Regular files and terminal symlinks without a trailing slash report ENOTDIR, non-empty directories report ENOTEMPTY, a final `.` reports EINVAL, and the guest root reports EBUSY.
- As in XNU, a trailing slash requires a directory and follows a terminal symlink: `rmdir("link/")` removes the directory target while retaining the link. Targets must still resolve below the sysroot. [Phase 97](SYMLINK_CREATION_MILESTONE.md) also resolves missing directory targets when creating through a trailing-slash link.
- Windows path checks use native resolved-handle paths and reparse-point tags, including directory junctions. This avoids MinGW standard-library implementations that neither resolve nor identify directory symlinks correctly. POSIX hosts use their standard filesystem resolution.
- POSIX creation applies `mode & 0777` and the host umask. Windows directories inherit their parent ACLs. Guest stat ownership and permission bits remain synthetic.
- Rewinding a parent directory refreshes its listing after creation or removal. Handles to a removed directory retain their old inode and report a zero link count through `fstat64`; `F_GETPATH`, `fchdir` and enumeration report ENOENT. Relative path operations from a removed working directory report ENOENT until an absolute `chdir` or a valid `fchdir` establishes a new location.

The syscall numbers and argument types come from [XNU's syscall table](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/syscalls.master). Error and path behavior follow [`mkdir1at` and `rmdirat_internal`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c), [`vn_authorize_rmdir`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_subr.c), and the [`NAMEI_TRAILINGSLASH` handling](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_lookup.c).

## Reproduce

Build the full JIT profile with `MACOSARM_ENABLE_COMPILED_GUEST_TESTS=ON`, then:

```sh
ctest --test-dir build-jit -C Release -R 'darwin-namespace-mutation|macho-run-compiled-namespace' --output-on-failure --timeout 30
```

The [Clang/LLD-built guest](../tests/guest/directory_lifecycle.c) checks creation, removal, directory-list refresh, read-only errors, duplicates, and removal/recreation while an old descriptor and CWD remain live. The [host-side checker](../tests/check_namespace_guest.py) verifies the final namespace and preserved file contents. It also exercises symlink paths wherever the host permits symlink creation. [Core tests](../tests/test_darwin_namespace.cpp) cover cross-page path copy-in, memory faults, length bounds, mode-width handling and error propagation.

Directory tracking remains canonical-name based. Guest-issued removal is tracked explicitly; [phase 91](UNLINK_MILESTONE.md) adds file and symlink unlink, and [phase 92](RENAME_MILESTONE.md) updates live paths after rename. Regular-file hard-link identity is covered by [phase 96](HARDLINK_MILESTONE.md). External host rename/removal, full directory/symlink vnode lifetimes and a guest umask remain separate work. This is partial filesystem evidence for capability B7.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64. The lifecycle probe passed with its symlink cases enabled.

The guest is compiled with Clang/LLD 22.1.3 targeting `arm64-apple-macos11`. The unchanged `namespace.arm64` linker output has SHA-256:

```text
6c80c31b180d06ee4abddecb3f59c2eada87a10536bcc89b5bcca1862bf723cb
```
