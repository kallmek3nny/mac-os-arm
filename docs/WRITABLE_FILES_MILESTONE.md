# Phase 87: writable guest regular files

`macho-run --sysroot DIRECTORY --writable-files /guest/program` enables writes to regular files in the configured guest root. The default sysroot remains read-only.

## Implemented behavior

- `O_WRONLY` and `O_RDWR` grant the corresponding guest descriptor access. Reads on write-only descriptors and writes on read-only descriptors return EBADF.
- `O_CREAT`, `O_TRUNC` and `O_CREAT | O_EXCL` use host descriptor-open operations. Exclusive creation returns Darwin EEXIST (17) without truncating an existing file.
- `O_APPEND` applies to ordinary guest writes and is shared by duplicated descriptors. `F_SETFL` can change this flag. `pwrite` uses its explicit offset and preserves the shared file position, including on an append-enabled descriptor.
- Regular-file reads and writes use native descriptors, avoiding hidden host read-ahead while preserving the guest-visible position. `fsync` and `fdatasync` provide explicit host synchronization.
- Existing paths resolve beneath the canonical sysroot. Creation resolves and checks the parent directory before opening the new leaf. Host creation permissions and umask apply; guest stat ownership and permission reporting remain modeled.

Append behavior is verified for serialized guest calls. [Phase 88](CWD_MILESTONE.md) adds working-directory changes and directory handles, [phase 89](DIRECTORY_LISTING_MILESTONE.md) adds enumeration, [phase 90](DIRECTORY_LIFECYCLE_MILESTONE.md) adds directory creation/removal, [phase 91](UNLINK_MILESTONE.md) adds file unlink with live descriptions, and [phase 92](RENAME_MILESTONE.md) adds rename. Broader filesystem compatibility remains future work.

## Reproduce

Build with `MACOSARM_ENABLE_DYNARMIC=ON` and `MACOSARM_ENABLE_COMPILED_GUEST_TESTS=ON`, then:

```sh
ctest --test-dir build-jit -C Release -R '^macho-run-compiled-file-write$' --output-on-failure --timeout 30
mkdir -p build-jit/guest-root/bin build-jit/guest-root/data
cp build-jit/compiled-guest/file-write.arm64 build-jit/guest-root/bin/
./build-jit/macho-run --sysroot build-jit/guest-root --writable-files /bin/file-write.arm64 /data/output.bin > build-jit/writer.stdout
```

Use a new output path for the first run because the [compiled writer](../tests/guest/file_write.c) starts with exclusive creation. It exercises mixed reads/writes, binary positioned writes, append flags through a duplicate, synchronization, write-only reopening and read-only reopening. Its final bytes are `5a 51 00 ff 59 66 2b 2b 3f`. A `truncate` argument exercises replacement of an existing file with `new`.

The [end-to-end check](../tests/check_write_guest.py) also checks the default read-only mode, exclusive-open preservation, missing-sysroot configuration errors and, on POSIX, creation through an out-of-root directory symlink. See the [progress snapshot](PROGRESS.md) for complete verification results.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64.

The guest is compiled with Clang/LLD 22.1.3 targeting `arm64-apple-macos11`. The unchanged `file-write.arm64` linker output has SHA-256:

```text
b8c117c5e67cfd0389e28b2970ad6ef5263a734393ab67ddada4134a385edfdc
```
