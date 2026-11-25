# Phase 97: guest-created symbolic links and bounded target resolution

Guest `symlink` (57) and `symlinkat` (474) create native host links under `--writable-files`. The link pathname is resolved in the guest namespace; its target remains relative to the link's parent, or absolute within the configured guest root.

## Creation and lookup contracts

- Both target text and link pathname use bounded pathname copy-in. `symlinkat` binds only the link pathname to its directory descriptor; it does not prepend that directory to the stored relative target text.
- Existing destination entries, including dangling links, report EEXIST. Invalid directory descriptors, missing parents and read-only roots retain their existing errors. Absolute link pathnames ignore `dirfd`.
- Guest-absolute target text is stored as a host-absolute path beneath the sysroot and translated back by `readlink`. Relative target spelling, including `.` and repeated separators, is preserved. UTF-8 guest components are converted explicitly for native path lookup.
- Resolution reads link targets component by component instead of relying on the host's final-link behavior. This allows a dangling Windows link to resolve to a future directory regardless of the file/directory hint required when the native link was created.
- `open(O_CREAT)` follows a dangling link and creates its missing target. `O_CREAT | O_EXCL` rejects the existing link without creating a target. Directory creation through a trailing-slash link also resolves the missing directory target.
- A lookup follows at most 32 symlinks, matching XNU's `MAXSYMLINKS`, and bounds expanded target-plus-remainder text by `MAXPATHLEN`. Cycles and overlong expansions return ELOOP and ENAMETOOLONG.
- Target traversal remains within the configured root. A link target that climbs above it reports EACCES; ordinary guest pathname parents still clamp at the root.

The ABI follows [XNU's syscall table](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/syscalls.master), [`symlinkat_internal`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c), and the [path limits](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/param.h). Windows uses `CreateSymbolicLinkW`; missing host creation privilege reports EPERM.

## Reproduce

```sh
ctest --test-dir build-jit -C Release -R 'darwin-symlink-dispatch|macho-run-compiled-symlink-create' --output-on-failure --timeout 30
```

The [compiler-built guest](../tests/guest/symlink_create.c) creates file and directory links, resolves future targets, checks exclusive creation, exercises UTF-8 and literal target text, verifies 32/33-link chain boundaries, detects cycles, and follows moved absolute/relative links. It also links through a guest-created symlink using `link`. The [host checker](../tests/check_symlink_create_guest.py) verifies native names, target contents and hard-link identity; hosts without symlink privilege exercise the explicit failure path. [Core tests](../tests/test_darwin_symlinks.cpp) cover the creation ABI and independent copy-in failures.

Ownership and permissions remain modeled. Complete directory/symlink vnode identity, external namespace tracking and unrestricted application-level filesystem compatibility remain separate work.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64. The full creation probe ran with native symlink permission enabled.

Clang/LLD 22.1.3 produced the unmodified `symlink-create.arm64` image for `arm64-apple-macos11`, with SHA-256:

```text
8456e4eb0fbef8c3d2b96c99b63af6b8e82a68ae6d2b00e011368354c5131968
```
