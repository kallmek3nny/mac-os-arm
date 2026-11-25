# Phases 83–84: compiler-produced and universal ARM64 inputs

The milestone is a self-contained C program compiled and linked independently of the runtime, then passed unchanged to `macho-run`. Sources are [`tests/guest/cli.c`](../tests/guest/cli.c) and its [Darwin syscall veneers](../tests/guest/darwin_syscalls.S). The executable uses normal `main(int, char**)`, compiler-generated calls and branches, constants, and zero-fill data.

## Runtime milestones

- **Linker output loads:** segment VM addresses stay page-aligned; byte-sized `vmsize` values round up for mapping. File-size and entry validation still use the declared size. Overflow, mapping collisions, permissions and rollback have regression coverage.
- **C entry and return work:** `x0`–`x3` receive argc, argv, envp and apple, following Apple's [`dyldMain.cpp` call to `appMain`](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp). An RX guest stub in `x30` calls Darwin exit with `main`'s result. Its instructions consume the same execution budget. Initializers cannot leave stale entry registers behind.
- **Guest failures are observable:** `--trace-syscalls` streams BSD/Mach trap numbers, SVC PCs, eight argument registers and return/error values. Output stops after 1,024 events. Parse and load failures preserve their diagnostic details. Windows stdio uses binary mode to preserve CRLF, NUL and `0x1a`.
- **LINKEDIT validation is integrated:** required LINKEDIT ranges/content and the older parser/loader/JIT fixture layouts agree, including the metadata tests that previously lacked a LINKEDIT segment.

## Reproduce

Install the normal JIT prerequisites plus Clang, LLD and Python 3.10+. On Ubuntu the extra packages are `clang lld`. No Apple SDK is required for this freestanding program.

```sh
cmake -S . -B build-jit -DCMAKE_BUILD_TYPE=Release -DMACOSARM_ENABLE_DYNARMIC=ON -DMACOSARM_ENABLE_COMPILED_GUEST_TESTS=ON
cmake --build build-jit --config Release --parallel 2
ctest --test-dir build-jit -C Release -R '^macho-run-compiled-' --output-on-failure --timeout 30
./build-jit/macho-run --budget 200000 ./build-jit/compiled-guest/cli.arm64 args one "two words"
./build-jit/macho-run --trace-syscalls ./build-jit/compiled-guest/cli.arm64 enosys
```

Set `MACOSARM_GUEST_CLANG` and `MACOSARM_GUEST_LINKER` to absolute tool paths if they are outside PATH. The linker can be `ld64.lld` or the unified `lld` executable. The CMake build targets `arm64-apple-macos11`, links `_main`, and performs no post-link rewriting.

| CTest suite | Acceptance |
| --- | --- |
| `macho-run-compiled-args` | Exact argument output, including an empty argument, spaces, UTF-8 and supplementary-plane characters; `main` returns 5. |
| `macho-run-compiled-echo` | Over 10 KiB of all byte values survives repeated stdin reads and stdout writes exactly; EOF returns 0. |
| `macho-run-compiled-enosys` | Unknown syscall 65535 reports Darwin ENOSYS (78); trace records its PC, errno, and subsequent exit. |
| `macho-run-compiled-budget` | A nonterminating C loop stops at exactly 20,000 instructions with a failing host status. |
| `macho-run-compiled-universal` | The same unchanged ARM64 binary executes inside FAT32 and FAT64 containers after an x86_64 slice; inspection reports the selected offset and corrupt ranges are rejected. |

The full JIT verification profile enables these suites alongside the existing core, translated execution and CLI tests. The [progress snapshot](PROGRESS.md) records the complete local run and source provenance.

[Phase 107](ATTRLIST_MILESTONE.md) adds Windows wide-command-line decoding and explicit UTF-8 host-path conversion. Its probe covers Unicode raw executable paths, sysroots, guest image names and file arguments.

### Local verification, 2026-11-15

Windows x86_64, GCC 16.1 Release: **35/35 core suites** and **86/86 full JIT suites** passed, including the subsequent dylib and filesystem milestones. The independent guest toolchain was Clang/LLD 22.1.3. The tested `build-jit/compiled-guest/cli.arm64` had SHA-256:

```text
4aab462007bfa7d23b31e806b762e83e0c9078e69d4358f55bc4fec20a35024d
```

## Phase 84: universal Mach-O selection

`macho-run`, `macho-inspect` and the dependency-graph loader accept FAT/FAT64 inputs. [`macho_container.cpp`](../src/macho_container.cpp) decodes the layouts from Apple's [`mach-o/fat.h`](https://github.com/apple-oss-distributions/cctools/blob/main/include/mach-o/fat.h), including byte-swapped tables. Selection prefers ARM64_ALL, then ARM64_V8, then ARM64E. The selected inner header must match the table's CPU/subtype, including capability bits.

The selector borrows the exact slice bytes and bounds work to 64 architecture records. Every slice must fit the container, lie beyond the complete table, meet its declared alignment and avoid other slices. Nested containers are rejected. Mach-O parsing, initializers, exports, fixups and segment copies all use slice-relative offsets. `macho-universal-selection`, `macho-session-bootstrap` and `dyld-loaded-image-graph` cover malformed inputs, root execution, universal dylib exports and rollback after a later dependency failure.

Universal selection is a container feature; the selected ARM64 program still needs the runtime features its code and dependencies use.

## Scope and next step

This demonstrates compiler-produced **freestanding** ARM64 code. Its syscall veneers use Darwin's ABI directly; it does not initialize stock libSystem, run atexit/C++ termination handlers, or load a shared-cache dependency closure. The subsequent [phase 85 milestone](DYLIB_MILESTONE.md) adds compiler-built dylib startup; selected stock libSystem dependencies remain the next target.
