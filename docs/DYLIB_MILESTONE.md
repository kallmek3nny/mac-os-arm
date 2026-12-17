# Phase 85: compiler-built dylib dependency closure

`macho-run --sysroot DIRECTORY /absolute/guest/image` connects the existing dependency graph to a host directory of guest images. Guest image paths and dyld runpaths use POSIX syntax on every host. The sysroot supplies executable and dylib bytes; [phase 86](FILESYSTEM_MILESTONE.md) also uses it for read-only guest `open(2)` access.

The compiler-built acceptance program consists of [`dependent.c`](../tests/guest/dependent.c), [`library.c`](../tests/guest/library.c), and small Darwin syscall veneers. Clang/LLD produces an executable with imported functions and a zero-based dylib containing a constructor, mutable data, a string and exported functions. Both images use chained fixups and run without binary patching.

## Runtime contracts

- Colliding preferred dylib addresses can be relocated into a bounded free guest interval. The default allocation interval is `0x200000000`–`0x600000000`. Already occupied mappings are skipped and failures roll back newly loaded images.
- Runtime segment and initializer addresses follow the slide. Chained absolute rebases add the slide, and image-relative rebases add the mapped image base. The graph transaction also applies legacy ARM64 pointer rebases and regular bind streams in writable data. Legacy binds support dependency, self, and main-executable ordinals, checked signed addends, and missing weak imports with a zero addend. Flat and weak lookup, weak-bind and lazy-bind streams, threaded binds, and text relocations remain pending.
- A dependency can supply exports through `LC_DYLD_EXPORTS_TRIE` or the export stream in `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY`. Both use the same trie validation and address resolution. The standalone trie takes precedence when it is nonempty.
- Modern `S_INIT_FUNC_OFFSETS` tables contain unsigned 32-bit offsets from the mapped Mach-O header. Both initializer planners decode these read-only tables alongside legacy 64-bit pointer tables, with bounded reads, overflow checks and aligned executable targets.
- The CLI shares its instruction budget across constructors and `main`. `--trace-syscalls` includes constructor calls, and initializer BSD calls share the session's Mach/process identity.
- Missing libraries stop before guest execution and identify the dependency-graph failure in CLI diagnostics.

## Reproduce

Use the full compiled-guest build described in [the earlier milestones](COMPILED_GUEST.md), then:

```sh
ctest --test-dir build-jit -C Release -R '^macho-run-compiled-dylib$' --output-on-failure --timeout 30
mkdir -p build-jit/guest-root/bin build-jit/guest-root/usr/lib
cp build-jit/compiled-guest/dependent.arm64 build-jit/guest-root/bin/
cp build-jit/compiled-guest/libguest.dylib build-jit/guest-root/usr/lib/
./build-jit/macho-run --sysroot build-jit/guest-root --trace-syscalls /bin/dependent.arm64 one two
```

The program prints `compiled dylib` and returns 43: the constructor installs 40 and the imported function adds argc (3). The trace contains the constructor's getpid call before the program's write and exit. The CTest case repeats execution with a universal dylib container, then checks a one-instruction constructor budget, an invalid guest path and a missing dylib.

The same test runs the executable against an unmodified LLD-built dylib with a pointer rebase and an export trie in `LC_DYLD_INFO_ONLY`. It then runs a second executable whose classic bind stream populates the imported function pointers. The output uses the rebased string pointer, and the exit status confirms that the constructor ran.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites**, including the compiled dylib test and its thin/universal, constructor, budget and missing-dependency checks, plus the later filesystem milestones.

The Windows x86_64 verification used GCC 16.1 Release for the runtime and Clang/LLD 22.1.3 targeting `arm64-apple-macos13` for the guest pair. SHA-256 of the unmodified linker outputs:

```text
dependent.arm64  500c377a465e80f89267bcd7df2a5256ce31cd6fcac14ed7beb9075f35dadf00
libguest.dylib   21ecbbcf7f902cf4cff62cd50370c0e4d54091f0461a57faa52230d7a1deed8d
```

The [progress snapshot](PROGRESS.md) records the complete test run and working-tree provenance. This closure uses the project's freestanding test dylib. Stock libSystem/shared-cache startup remains the next compatibility target.
