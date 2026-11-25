# Phase 91: unlink and live file descriptions

Guest `unlink` removes file and symlink names from a writable sysroot. Existing file descriptions keep their original data and offsets after removal, and a new file can immediately reuse the removed name with a different synthetic identity.

## ABI and lifetime contracts

- Darwin syscall 10 consumes the pathname in `x0`. The shared namespace dispatcher copies at most 1,024 bytes before calling the host adapter. Success returns zero with carry clear; failure returns a Darwin errno with carry set.
- A read-only sysroot reports EROFS; an unconfigured filesystem reports ENOSYS. Missing or empty paths report ENOENT. Ordinary directories report EPERM, and the guest filesystem root reports EBUSY.
- The final symlink is removed without following its target. Directory prefixes still resolve below the sysroot. Darwin's trailing-slash rule requires a directory, so a regular file followed by `/` reports ENOTDIR and a directory symlink followed by `/` reports EPERM.
- All descriptions opened through the removed canonical name retain their old inode. `fstat64` reports the remaining native link count, reaching zero after the last name is removed. `F_GETPATH` reports ENOENT for the removed name. Reads, writes, seeking, synchronization, [timestamp updates](FILE_TIMESTAMPS_MILESTONE.md) and shared-offset duplication continue to use the original file.
- Recreating the removed name allocates a fresh identity. Writes through an old description cannot change the replacement. Removing a symlink leaves descriptions opened through its target linked to that target.
- Rewinding a directory refreshes its listing after unlink and recreation, including the replacement's new inode.

The syscall and directory errors follow [XNU's syscall table](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/syscalls.master), [`unlinkat_internal`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c), and [`vn_authorize_unlink`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_subr.c).

## Host implementation

POSIX hosts use native `unlink`. Windows file opens share deletion and wrap native handles in CRT descriptors for direct I/O. Unlink uses `FileDispositionInfoEx` with POSIX semantics: closing the deletion handle removes the name while other handles retain the old file. The read-only attribute is ignored for removal, while host delete permissions still apply.

The Windows behavior follows Microsoft's [extended file-disposition contract](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_file_disposition_information_ex). Filesystems or Windows versions without the required extended disposition support report ENOTSUP.

## Reproduce

Build the full JIT profile with `MACOSARM_ENABLE_COMPILED_GUEST_TESTS=ON`, then:

```sh
ctest --test-dir build-jit -C Release -R 'darwin-namespace-mutation|macho-run-compiled-unlink' --output-on-failure --timeout 30
```

The [compiler-built guest](../tests/guest/file_unlink.c) exercises independent and duplicated descriptions, unlink/recreation, shared offsets, positioned writes, sync, stat identities, directory-list refresh, read-only file removal, and symlink preservation rules. The [host checker](../tests/check_unlink_guest.py) verifies exact replacement bytes and surviving targets, including targets outside the sysroot. Symlink cases run wherever the host permits their creation. The existing [namespace dispatcher suite](../tests/test_darwin_namespace.cpp) also covers unlink pathname faults, length bounds, adapter errors and unsupported adapters.

[Phase 92](RENAME_MILESTONE.md) adds rename and live-path updates; [phase 96](HARDLINK_MILESTONE.md) gives regular files native-backed shared identities and real link counts. Directory/symlink identity, external host namespace changes and broader native vnode lifetime semantics remain separate compatibility work. Capability B7 remains partial.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64. The unlink probe passed with its symlink cases enabled.

The guest is compiled with Clang/LLD 22.1.3 targeting `arm64-apple-macos11`. The unchanged `unlink.arm64` linker output has SHA-256:

```text
b7dc8756f69cfa3e97c0006cd247c4ff97b4a1c4a8b75b6fc2d53daba32fd00d
```
