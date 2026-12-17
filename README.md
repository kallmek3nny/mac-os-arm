# mac-os-arm

Experimental ARM64/ARM64e macOS 27 userspace rehosting and translation runtime (`macho-run` + Dynarmic ARM64 JIT + Darwin/XNU/Mach/dyld/IOKit/Metal/SkyLight/CoreAnimation runtime) for x86_64 hosts. This project is separate from [`kallmek3nny/mac-os`](https://github.com/kallmek3nny/mac-os), which handles GPU/driver research.

## Status

[![Capability checklist and full test-suite status](docs/assets/status.svg)](docs/PROGRESS.md)

The graphic tracks explicitly defined capability checks and a dated full test run (**50/50 verified** on the project checklist; **58/58** core suites, **132/132** CI JIT suites, and **171/171** local JIT + stock macOS 27 suites passing). Its checklist percentage measures the [listed runtime capability milestones](docs/PROGRESS.md), not complete compatibility with every commercial macOS app.

## current state

- **ARM64/ARM64e execution & dyld**: Cycle-counted block-mode Dynarmic ARM64 JIT (`jit->Run()`), 4-key software PAC policy (`PointerAuthAbi::arm64` / `arm64e`), ARMv8.3 `FJCVTZS`, ARMv8.2-A scalar `FEAT_FP16`, `MAP_JIT` dynamic codegen, on-disk `dlopen`/`dlsym`/`dlclose`, virtual shared-cache `.framework` directory & symlink resolution, and stock macOS 27 `dyld_shared_cache_arm64e` + `/usr/lib/dyld` + `libSystem` bootstrap.
- **Darwin BSD, Mach IPC, PTYs, networking, threads & signals**: Full POSIX filesystem semantics (`stat64`, `statfs64`, `getattrlist`/`fgetattrlist`/`getattrlistbulk`, `setattrlist`/`fsetattrlist`, `renameatx_np` `RENAME_SWAP`/`RENAME_EXCL`, `exchangedata`, `fsgetpath`, `chmod`/`chown`/`chflags`, hardlinks/symlinks, `*at`, `mmap`/`msync`/`madvise`, guarded fds & `change_fdguard_np`, POSIX/OFD `fcntl` locks, `*xattr`), pipes/`poll`/`select`/`kqueue` (`EVFILT_SOCK` with `NOTE_CONNECTED`/`SOCKEV_CONNECTED` across `kqueue` and workloops)/loopback-gated `AF_UNIX`/`AF_INET`/`AF_INET6` sockets (`connectx`/`disconnectx`, `necp_open`/`necp_client_action`, `SO_NECP_*`/`SO_NECP_LISTENUUID`/`SO_NOAPNFALLBK`/`IP_BOUND_IF`/`IPV6_BOUND_IF`, `sysctl` `CTL_NET`/`PF_ROUTE`/`NET_RT_IFLIST[2]` `lo0` synthesis), Darwin PTYs (`/dev/ptmx`, `/dev/ttysNNN`, `/dev/tty`, virtual `/dev` + `null`/`zero`/`urandom`, mutable `termios`/`winsize`, canonical line editing & `ONLCR`, `FIODTYPE`, `setsid`/`setpgid`/`TIOCSCTTY`/`TIOCSPGRP`), `fork()`/`vfork()`/`execve()`/`posix_spawn()`/`wait4()`, XNU `psynch` + `ulock` + `EVFILT_WORKLOOP` (`NOTE_WL_SYNC_WAIT`/`NOTE_WL_SYNC_WAKE`), POSIX signal delivery & synchronous hardware fault recovery (`SIGSEGV`/`SIGBUS`/`SIGTRAP` on `__sigtramp`), and thread-to-thread Mach exception delivery (`EXC_BAD_ACCESS` with `ARM_THREAD_STATE64` recovery).
- **Stock macOS 27 frameworks & CLI**: Verified locally against unmodified macOS 27 (26A428) binaries & frameworks — all 18 stock utilities (`ls`, `sort`, `plutil`, `sw_vers`, `uname`, `wc`, etc.), `libsqlite3` on-disk DB persistence, `libarchive` (`ustar`) + `libbz2`, `libcompression` (LZ4 / LZFSE / ZLIB), `libcommonCrypto` (SHA-256 / HMAC-SHA256 / PBKDF2 / AES-256-CBC), `libxml2` (DOM + XPath), `libcurl` HTTP/1.1 GET & POST, **`CFNetwork` (`NSURLSession`)** and **`Network.framework` (`nw_listener` + `nw_connection`)** over loopback TCP, `JavaScriptCore` **Baseline + DFG ARM64 JIT + WebAssembly**, `Foundation` (including ICU `NSRegularExpression` & `NSKeyedArchiver`), `CoreFoundation`, `CoreGraphics`, `CoreText`, `CoreImage`, `ImageIO`, `Accelerate`, `Security` (P-256 ECDSA keygen/sign/verify + `SecRandomCopyBytes`), `AudioToolboxCore` (`AudioConverterNew`/`ConvertBuffer` + host `com.apple.macosarm.audio` RIFF/WAVE `--save-wav` & Win32 `waveOut` `--play-audio`), `libswiftCore`, `QuartzCore`, `IOKit`, `IOSurface`, `Metal`, `SkyLight`, `HIToolbox`, and `AppKit`.
- **Metal GPU translation (`HostGpuDevice` + Direct3D 11 + MSL & Apple `MTLB`/AIR bitcode)**: Unmodified `MTLCreateSystemDefaultDevice()` discovers `MacOSArmMetal.bundle` via virtual IOKit `IOAccelerator`. Both MSL source (`src/msl_translator.cpp`) and zero-dependency Apple `.metallib` (`MTLB`) + LLVM/AIR bitcode (`src/air_metallib.cpp`, `[MTLDevice newLibraryWithFile:/URL:/Data:]`) compile **Compute, Vertex, and Fragment** shaders — including native `<4 x float>` SIMD vectors, **2D texture sampling (`air.sample_texture_2d`)**, and math intrinsics (`dot`/`clamp`/`saturate`/`fract`/`rsqrt`/`exp2`/`log2`/`pow`) — to HLSL SM 5.0 DXBC (`cs_5_0`/`vs_5_0`/`ps_5_0`, hardware Direct3D 11 on Windows verified on NVIDIA GeForce RTX 4060) and 128-register portable IR + software rasterizer fallback, supporting Compute, Blit, zero-copy `IOSurface`-backed `MTLTexture`, 2D texture sampling (`MTLSamplerState`), alpha blending, Z-buffer depth testing, and `drawIndexedPrimitives`.
- **Unmodified AppKit GUI (`[NSApp run]` + SkyLight + `CARenderServer` + `CAMetalLayer`)**: Dedicated `com.apple.windowserver.active` + `com.apple.CARenderServer` (`src/host_windowserver.cpp`) with 1280×800 `CGSDisplaySystemState`, per-window `CAContext` binding (`0x7638`), `kCGSWindowTitle` (`0x7560`), `SLSTransaction` origin decoding (`0x76de` op `0x42`), multi-window z-order desktop compositing with click-to-focus & screen-coordinate hit-testing, `mach_make_memory_entry_64` `CABackingStore` and zero-copy `IOSurface` / `CAMetalLayer` (`nextDrawable`, `presentDrawable:`) compositing, clean-room virtual US-ANSI `AppleKeyboardLayouts.bundle` (`AppleKeyboardLayouts-L.dat` + `uchr`) powering unmodified `HIToolbox`/`CarbonCore` `UCKeyTranslate` & `NSMenu` `Cmd+key` shortcuts, `TokenizedCoding` v2 mouse/right-click/drag/scroll/keyboard delivery into `HIToolbox`/`NSEvent`, PNG capture (`--save-png`), scripted input (`--inject-click`/`--inject-text`/`--inject-cmd-key`/`--inject-scroll`/`--inject-close`), and live Win32 display window (`--present`) with Win32-to-macOS ADB keycode and wheel translation. Verified end-to-end with unmodified stock macOS 27 AppKit apps entering `[NSApp run]` (single-window, multi-window side-by-side desktop with `NSMenu` `Cmd+1`/`Cmd+Q` + `NSTimer`, and live RTX 4060 `.metallib` AIR 3D scenes via unmodified `CAMetalLayer` inside `NSWindow`).

The earlier milestone notes below record the step-by-step phase progression through Phase 125:

### earlier milestone archive (phases 62–125)

Phases 108–109 add [numeric/named sysctl discovery](docs/SYSCTL_MILESTONE.md) and [Mach host discovery RPCs](docs/MACH_HOST_MILESTONE.md), with a consistent virtual ARM64 CPU model, 16 KiB pages, native physical RAM and bounded ABI/error handling.

Phases 110–111 add [Mach timebase and ARM64 counter support](docs/TIMEBASE_MILESTONE.md), paired wall/absolute-time sampling, and [system/calendar clock RPCs](docs/MACH_CLOCK_MILESTONE.md) with send rights activated on successful delivery.

Phases 112–113 add [bounded Mach deadline waits](docs/MACH_WAIT_MILESTONE.md), [clock sleep](docs/CLOCK_SLEEP_MILESTONE.md), and clock-adapter integration throughout constructors and `main`.

Phases 114–115 add [Mach semaphore objects and token operations](docs/SEMAPHORE_MILESTONE.md), [BSD semaphore waits](docs/SEMWAIT_MILESTONE.md), and a compiled libc-style sleep sequence sharing its state across constructors and `main`.

Phases 116–117 add [cooperative semaphore parking and handoff](docs/COOPERATIVE_SEMAPHORE_MILESTONE.md), plus [targeted wakeups, deadlines and wait lifetimes](docs/SEMAPHORE_WAKE_MILESTONE.md) for explicitly host-managed guest contexts.

Phases 118–119 add an [automatic round-robin driver](docs/GUEST_SCHEDULER_MILESTONE.md), with [idle deadline handling and ARM64 YIELD support](docs/IDLE_YIELD_MILESTONE.md), while retaining instruction and host-wait bounds.

Phases 120–121 add [cooperative Mach deadline waits](docs/COOPERATIVE_DEADLINE_MILESTONE.md) and [clock sleeps with deferred wakeup copyout](docs/COOPERATIVE_CLOCK_SLEEP_MILESTONE.md), sharing the scheduler with semaphore waits and preserving one-shot interruption and completion results.

Phases 122–123 add [suspend-inclusive continuous time](docs/CONTINUOUS_TIME_MILESTONE.md) and [live ARM64 commpage clocks](docs/COMMPAGE_CLOCK_MILESTONE.md), including absolute/approximate software paths, execution-scoped clock adapters and compiled constructor-to-main coverage.

Phases 124–125 add [local Mach port rights and lifecycle](docs/MACH_PORT_LIFECYCLE_MILESTONE.md), plus [validated message-header transfers and one-use reply rights](docs/MACH_MESSAGE_RIGHTS_MILESTONE.md), with compiled guest-created request/reply endpoints.

Local port sets support move, insert and extract through traps and task-self MIG calls. A compiled ARM64 caller also enumerates set members and task port names and types, then frees the returned arrays. [Mach port-set milestone](docs/MACH_PORT_SET_MILESTONE.md) · [Mach port lifecycle](docs/MACH_PORT_LIFECYCLE_MILESTONE.md)

Host-managed guest threads can park on a full send queue or wait to receive on a local port or set. A combined message call can park in each phase and completes once. The runtime supports legacy `mach_msg_overwrite` and scalar or vector `mach_msg2`, including auxiliary data on local queues. [Cooperative Mach IPC](docs/COOPERATIVE_MACH_RECEIVE_MILESTONE.md)

Mach receives can report the size and selected endpoint of an oversized message. Guests can peek at a receive queue or request sequence, sender, audit, and context trailers on delivery. [Mach receive reporting](docs/MACH_RECEIVE_REPORTING_MILESTONE.md)

Local Mach queues accept bounded inline port, OOL, OOL-volatile memory, and OOL port-array descriptors. OOL data and port names are snapshotted on send and copied into receiver-owned mappings; copied, moved, and created port rights publish only after successful receive copyout. Sender-side OOL deallocation is supported for local sends. Guarded-port and receive-right descriptors remain unsupported. [Mach message rights](docs/MACH_MESSAGE_RIGHTS_MILESTONE.md#inline-port-descriptors)

See [runtime status and limitations](docs/STATUS.md) for the implementation map and next compatibility gaps.

## core build

Requires CMake 3.20+ and a C++20 compiler.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel 2
ctest --test-dir build -C Release --output-on-failure --timeout 30
```

The default build does not fetch or enable Dynarmic. `macho-inspect` parses and prints ARM64 Mach-O metadata, selecting an ARM64 slice from universal inputs; it does not execute guest code.

## optional dynarmic build and runner

The JIT is exercised by Linux x86_64 CI. It requires Boost headers (Ubuntu package: `libboost-dev`). Dynarmic is fetched at the commit pinned in `CMakeLists.txt`.

```sh
cmake -S . -B build-jit -DCMAKE_BUILD_TYPE=Release -DMACOSARM_ENABLE_DYNARMIC=ON
cmake --build build-jit --config Release --parallel 2
ctest --test-dir build-jit -C Release --output-on-failure --timeout 30
```

A JIT-enabled build also produces `macho-run`, a bounded command-line runner for **supported thin or universal ARM64 Mach-O images**:

```sh
./build-jit/macho-run --budget 200000 ./guest-image.arm64 argument1
```

Native waits share a separate `--wait-budget-ms` allowance (default 5,000 ms) across startup and `main`. Zero admits only immediate waits; exhausted or indefinite waits stop with `wait_budget_exhausted`. See the [wait budget contract](docs/MACH_WAIT_MILESTONE.md) for reservation and native oversleep accounting.

The CLI exposes limited guest stdin/stdout/stderr and exit semantics. Existing end-to-end tests cover purpose-built hello, argument-count, and stdin-echo fixtures. A successful fixture is **not** evidence of arbitrary macOS app execution.

### compiler-produced guest milestone

The full verification build also needs Clang, LLD (with the Mach-O linker), and Python 3.10+:

```sh
cmake -S . -B build-jit -DCMAKE_BUILD_TYPE=Release -DMACOSARM_ENABLE_DYNARMIC=ON -DMACOSARM_ENABLE_COMPILED_GUEST_TESTS=ON
cmake --build build-jit --config Release --parallel 2
ctest --test-dir build-jit -C Release --output-on-failure --timeout 30
./build-jit/macho-run --budget 200000 ./build-jit/compiled-guest/cli.arm64 args one "two words"
./build-jit/macho-run --trace-syscalls ./build-jit/compiled-guest/cli.arm64 enosys
```

The linked ARM64 image runs unchanged. Its freestanding C program uses direct Darwin syscall veneers and has no libSystem dependency. `--trace-syscalls` writes syscall/trap numbers, PCs, argument registers and results to stderr, capped at 1,024 events.

### loading guest dylibs

`--sysroot` loads an absolute guest executable path and its dylib dependencies from a host directory. It enables bounded relocation of colliding dylib addresses, chained fixups and constructors. The instruction budget and syscall trace cover constructors and `main` together:

```sh
./build-jit/macho-run --sysroot ./guest-root --budget 200000 --trace-syscalls /bin/program.arm64 argument1
```

See the [compiler-built dylib milestone](docs/DYLIB_MILESTONE.md) for a reproducible executable/library pair.

The same sysroot supplies read-only regular files to guest `open`/`open_nocancel`. Guest paths resolve below the root, and opened descriptors support reads, seek, stat and duplication. See the [read-only filesystem milestone](docs/FILESYSTEM_MILESTONE.md).

Add `--writable-files` to enable regular-file creation, editing, truncation and append within that root. Positional writes preserve the file offset and ignore append mode. See the [writable-file milestone](docs/WRITABLE_FILES_MILESTONE.md).

Guest `chdir`/`fchdir` change a process-local working directory, initially `/`. Directory opens, `F_GETPATH`, `stat64` and `fstat64` support the path/identity sequence used by libc's `getcwd` fast path. See the [working-directory milestone](docs/CWD_MILESTONE.md).

`getdirentries64` returns bounded Darwin directory records with cursor and EOF information. Duplicated descriptors share a cursor; rewinding refreshes the directory snapshot. See the [directory-listing milestone](docs/DIRECTORY_LISTING_MILESTONE.md).

With `--writable-files`, guest `mkdir` and `rmdir` create and remove directories. Removed directory handles retain their old identity across recreation of the same path. See the [directory-lifecycle milestone](docs/DIRECTORY_LIFECYCLE_MILESTONE.md).

Guest `unlink` removes file and symlink names while open file descriptions retain their data and offsets. A recreated path receives a new identity. See the [unlink milestone](docs/UNLINK_MILESTONE.md).

Guest `rename` preserves source identities and updates live paths and working directories when names move. See the [rename milestone](docs/RENAME_MILESTONE.md) for replacement behavior and host scope.

`lstat64` and `readlink` expose symlink metadata and target text, including dangling links and truncated reads. See the [symlink-inspection milestone](docs/SYMLINK_MILESTONE.md).

`openat`, `fstatat64`, `readlinkat`, `mkdirat`, `unlinkat` and `renameat` bind relative paths to live directory descriptions, including after directory moves. See the [directory-relative milestone](docs/AT_FILESYSTEM_MILESTONE.md).

`truncate` and `ftruncate` resize regular files while preserving offsets and exposing zero-filled extensions. Guest regular-file I/O uses native descriptors so independent readers observe writes and size changes without stale host read-ahead. See the [file-resizing milestone](docs/FILE_RESIZE_MILESTONE.md).

`link` and `linkat` create regular-file aliases with native-backed shared inode identities and real link counts. See the [hard-link milestone](docs/HARDLINK_MILESTONE.md).

`symlink` and `symlinkat` create guest links. Bounded target expansion supports dangling targets, UTF-8 components and directory links whose targets are created later. See the [symbolic-link creation milestone](docs/SYMLINK_CREATION_MILESTONE.md).

Private file-backed `mmap` snapshots retain data after close/unlink and preserve EOF backing faults. `MAP_FIXED` prepares replacement data before committing, preserving old mappings on failure. See the [private mapping](docs/FILE_MMAP_MILESTONE.md) and [transactional replacement](docs/FIXED_MMAP_MILESTONE.md) milestones.

Shared file mappings provide live coherence between overlapping views and descriptors, retaining native file objects across close, rename and unlink. Stores use bounded write-through I/O; `msync` flushes retained backing and supports tail-padding invalidation. See the [shared mapping](docs/SHARED_MMAP_MILESTONE.md) and [synchronization](docs/MSYNC_MILESTONE.md) milestones.

`madvise` supports access hints, anonymous page release/reuse and zeroing without allocating missing pages. `mincore` reports bounded runtime residency and reference/modified state. See the [page-advice](docs/MEMORY_ADVICE_MILESTONE.md) and [residency-query](docs/MINCORE_MILESTONE.md) milestones.

`access` and `faccessat` probe native path authorization. Stat records include native timestamps, and `utimes`/`futimes` update file times through writable sysroots, including read-only descriptors retained after unlink. See the [access](docs/ACCESS_MILESTONE.md) and [timestamp](docs/FILE_TIMESTAMPS_MILESTONE.md) milestones.

`statfs64`, `fstatfs64` and `getfsstat64` expose the virtual sysroot mount with native storage capacity. `getattrlist`/`fgetattrlist` provide selected packed file, directory and volume attributes. See the [filesystem discovery](docs/STATFS_MILESTONE.md) and [attribute-list](docs/ATTRLIST_MILESTONE.md) milestones.

`sysctl`/`sysctlbyname` expose selected machine values and a discoverable read-only registry. Mach `host_info` and `_host_page_size` return matching guest architecture, topology, RAM and page geometry, with packed MIG success/error replies. These remain local guest models, not evidence of full host-kernel or stock libSystem integration.

## direction

Extend the real guest execution path, Darwin/libSystem/pthread behavior, shared-cache/dyld loading, Objective-C runtime, Foundation/AppKit and eventually graphics. Keep strict compiler warnings and CI coverage across Ubuntu, macOS, and the Dynarmic JIT.
