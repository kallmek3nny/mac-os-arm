# Phase 86: read-only guest file access

Compiled ARM64 programs can use Darwin `open(2)` and `open_nocancel` to read regular files below a configured `--sysroot`. The guest receives real descriptor-table entries that work with scalar/vectored reads, positional reads, seek, fstat64, duplication, descriptor flags and close. This describes the default read-only mode; [phase 87](WRITABLE_FILES_MILESTONE.md) adds opt-in writable regular files.

## Implemented contract

- The dispatcher copies a NUL-terminated guest pathname with XNU's 1,024-byte `MAXPATHLEN` bound. Invalid guest memory returns EFAULT; a path without a terminator in that bound returns ENAMETOOLONG. The host receives a copied string and Darwin flag values.
- In read-only mode, `O_RDONLY`, optionally combined with `O_CLOEXEC`, opens a regular file. Write, create and truncate requests return EROFS. Unsupported flags and non-regular files return ENOTSUP.
- Absolute paths are relative to the guest sysroot; relative paths use the guest working directory, initially `/`. [Phase 88](CWD_MILESTONE.md) adds navigation and component-by-component resolution. Host-canonical symlink targets must stay below the configured root; [phase 90](DIRECTORY_LIFECYCLE_MILESTONE.md) supplies native Windows symlink resolution.
- Each open owns a separate file position. Duplicates share that position and the open file description, but have independent close-on-exec flags. Closing the last duplicate releases the host file.
- `pread` preserves the shared position. Reads preserve all byte values. `fstat64` reports actual size, native link counts and [native timestamps](FILE_TIMESTAMPS_MILESTONE.md), with the runtime's synthetic ownership metadata.
- Without a sysroot, file opens return ENOSYS. [Phase 89](DIRECTORY_LISTING_MILESTONE.md) adds directory enumeration, [phase 90](DIRECTORY_LIFECYCLE_MILESTONE.md) adds directory creation/removal, and [phase 98](FILE_MMAP_MILESTONE.md) adds private file-backed mappings. Shared pagers and writeback remain future work.

## Reproduce

Build the full JIT profile with `MACOSARM_ENABLE_COMPILED_GUEST_TESTS=ON`, then:

```sh
ctest --test-dir build-jit -C Release -R 'darwin-open-dispatch|macho-run-compiled-file-read' --output-on-failure --timeout 30
mkdir -p build-jit/guest-root/bin build-jit/guest-root/data
cp build-jit/compiled-guest/file-read.arm64 build-jit/guest-root/bin/
cp /path/to/input.bin build-jit/guest-root/data/input.bin
./build-jit/macho-run --sysroot build-jit/guest-root /bin/file-read.arm64 /data/input.bin
```

The [compiled C program](../tests/guest/file_read.c) checks close-on-exec flags, shared versus independent positions, positioned reads, descriptor reuse, stat size and rejected writes, then copies the file to stdout. Its [end-to-end test](../tests/check_file_guest.py) checks binary data, empty files, missing paths and parent-path confinement; POSIX CI also checks an out-of-root symlink. The [dispatcher tests](../tests/test_darwin_open.cpp) exercise both syscall aliases, guest page boundaries, maximum path length, memory permissions and invalid host results.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64, including the subsequent writable-file, namespace and mapping milestones.

The local Windows x86_64 run used GCC 16.1 Release for the runtime and Clang/LLD 22.1.3 targeting `arm64-apple-macos11` for the guest. The unchanged `file-read.arm64` linker output has SHA-256:

```text
68bb1e32f4dc16fa98a3aeadb77a6eece5d968e9adcd856d932c5456a88919a7
```

See the [progress snapshot](PROGRESS.md) for the latest complete test run. This is a read-only file-access milestone, not the full writable guest-filesystem acceptance target.
