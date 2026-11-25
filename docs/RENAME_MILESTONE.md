# Phase 92: rename and live path identities

Guest `rename` uses native host rename operations within a writable sysroot. Moving a file or directory preserves its synthetic identity and updates the paths associated with live descriptions and the guest working directory.

## ABI and namespace contracts

- Darwin syscall 128 consumes the source pathname in `x0` and destination pathname in `x1`. Both strings are copied with the existing 1,024-byte bound before host mutation. Success returns zero with carry clear; errors use Darwin errno values.
- A read-only sysroot reports EROFS. Parent components resolve in order beneath the sysroot; terminal symlinks name the links themselves unless a trailing slash requires directory resolution.
- File/directory type mismatches report EISDIR or ENOTDIR. Non-empty destination directories report ENOTEMPTY. Moving a directory into its own subtree or using `.`/`..` as directory rename leaves reports EINVAL. The configured guest root remains fixed, and cross-filesystem failures report EXDEV.
- Identical names and distinct hard links to the same native object are no-ops. Case-only changes can update the stored name on a case-preserving host.
- Source descriptions keep their inode, data and shared offsets. Live paths beneath a moved directory, including the current working directory, are rebased to the new location. Directory snapshots refresh on rewind.
- Descriptions for a replaced destination retain the old inode. Regular files report their remaining native link count, reaching zero after the last name is replaced. Replaced files remain accessible through open descriptions; their `F_GETPATH` fails with ENOENT for the old name. A replaced working directory becomes unlinked instead of switching to the moved object.
- Already-unlinked descriptions are never rebound by a later rename into the same path.

The ABI and validation rules follow [XNU's syscall table](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/syscalls.master), [`renameat_internal`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c), and [`vn_authorize_renamex_with_paths`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_subr.c). Both guest strings are staged before host path resolution; combined-invalid-operand error ordering is not a full XNU namei model.

## Native operations

POSIX hosts use `rename`. Windows uses `FileRenameInfoEx` with replacement and POSIX semantics so open descriptions of replaced files stay valid. Read-only replacement attributes are handled through the extended rename flags. See Microsoft's [extended rename contract](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information).

Before a Windows directory move, live descendant descriptions switch to native file-ID handles so they do not pin ancestor names. Before a later unlink or replacement, affected descriptions switch back to named handles, which Windows requires for POSIX removal. Each replacement handle is verified against the full volume/file identity and positioned at the old offset before the previous descriptor closes; duplicates keep sharing the same description. See [`OpenFileById`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-openfilebyid) and the [Windows open-descendant rule](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/133840e4-778e-44ca-9b41-da2323615075). An unsupported or failed handle conversion stops the operation before namespace mutation.

Host errors leave the runtime's path bookkeeping unchanged. Namespace changes use one native rename operation, without separately deleting the destination first.

## Reproduce

Build the full JIT profile with `MACOSARM_ENABLE_COMPILED_GUEST_TESTS=ON`, then:

```sh
ctest --test-dir build-jit -C Release -R 'darwin-namespace-mutation|macho-run-compiled-rename' --output-on-failure --timeout 30
```

The [compiled guest](../tests/guest/file_rename.c) covers file replacement, live descriptions, subtree movement, shared offsets across handle changes, post-move replacement and unlink, working-directory rebasing, same-name/hard-link no-ops, case-only renames and symlink handling. Its [host checker](../tests/check_rename_guest.py) compares final names and contents and verifies surviving symlink targets. The [namespace dispatcher tests](../tests/test_darwin_namespace.cpp) cover independent source/destination memory faults and length bounds, plus adapter errors.

[Phase 96](HARDLINK_MILESTONE.md) gives regular files native-backed shared identities. Directory/symlink identities, external namespace changes and full native vnode lifetimes remain separate compatibility work; B7 remains partial.

[Phase 100](SHARED_MMAP_MILESTONE.md) extends live-description tracking to files retained solely by shared mappings, including Windows handle transitions during ancestor moves and subsequent unlink/replacement.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64. The rename probe passed with its symlink cases enabled.

The guest is compiled with Clang/LLD 22.1.3 targeting `arm64-apple-macos11`. The unchanged `rename.arm64` linker output has SHA-256:

```text
44174ab9b83318a00609c9eb53ddc3dcf588fec94d290719ba1e7c1b06a93173
```
