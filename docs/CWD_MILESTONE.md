# Phase 88: directory handles and virtual working directories

Guest processes can navigate a sysroot with `chdir` and `fchdir`, open existing directories, query `F_GETPATH`, and compare `stat64` with `fstat64`. Relative file reads and writes use the process's virtual working directory, initially `/`.

## Source-grounded getcwd path

Darwin has no `__getcwd` syscall at slot 326; that slot remains `nosys` in [XNU's syscall table](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/syscalls.master). Apple's [libc getcwd implementation](https://github.com/apple-oss-distributions/Libc/blob/main/gen/FreeBSD/getcwd.c) instead has a fast path that:

1. Opens `.` and obtains `fstat` metadata.
2. Requests the descriptor's absolute path with `fcntl(F_GETPATH)`.
3. Stats that path and checks that its nonzero device/inode identity matches the open directory.

The [compiled guest probe](../tests/guest/cwd.c) exercises that sequence directly using Darwin syscalls. The implementation uses the existing 144-byte ARM64 stat encoding and returns only guest namespace paths. `F_GETPATH` copies the path and terminating NUL with the bounded copyout behavior in [XNU's fcntl implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_descrip.c).

## Implemented behavior

- Existing directories open read-only, with optional `O_DIRECTORY` and `O_CLOEXEC`. `O_DIRECTORY` on a regular file returns ENOTDIR.
- Directory descriptors can be duplicated, closed and used by `fchdir`. Reading their contents through `read` reports EISDIR; [phase 89](DIRECTORY_LISTING_MILESTONE.md) supplies enumeration through `getdirentries64`.
- `chdir` validates the destination before publishing a new CWD. Failed navigation preserves the old CWD. Regular-file and closed-descriptor `fchdir` calls report ENOTDIR and EBADF respectively.
- Path resolution walks components in order, resolving a symlink before a following `..`, checking directory prefixes, and clamping parents at the guest root.
- `stat64` and sysroot descriptor `fstat64` share stable guest identities. Directories use canonical guest names; [regular files](HARDLINK_MILESTONE.md) use native-backed identities shared by hard links. Regular-file sizes and link counts come from the host; [native timestamps](FILE_TIMESTAMPS_MILESTONE.md) are available for live files and directories. Ownership and permissions remain modeled.

Directory handles currently retain canonical guest names rather than native vnode identities. [Phase 90](DIRECTORY_LIFECYCLE_MILESTONE.md) tracks guest directory removal and isolates stale handles and CWDs, while [phase 96](HARDLINK_MILESTONE.md) shares regular-file identities across hard links. External rename/deletion and full vnode lifetime semantics require further work. This milestone does not establish full stock-libSystem startup.

## Reproduce

Build the full JIT profile with `MACOSARM_ENABLE_COMPILED_GUEST_TESTS=ON`, then run:

```sh
ctest --test-dir build-jit -C Release -R 'darwin-directory-dispatch|macho-run-compiled-cwd' --output-on-failure --timeout 30
```

The [end-to-end checker](../tests/check_cwd_guest.py) uses a relative host sysroot so an accidental host `chdir` would break subsequent operations. It verifies navigation and relative I/O in writable and read-only modes. POSIX runs also cover symlink-before-parent resolution and out-of-root directory rejection. [Dispatcher tests](../tests/test_darwin_directory.cpp) cover pathname faults, signed descriptor arguments, stat layout, exact `F_GETPATH` copyout boundaries and invalid adapter results.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64.

The guest is compiled with Clang/LLD 22.1.3 targeting `arm64-apple-macos11`. The unchanged `cwd.arm64` linker output has SHA-256:

```text
8367eea9cc85eefbfb7eec2ccd1e6d58db6bc17990d30e44b4e8e90d3f9cbb91
```
