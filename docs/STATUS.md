# runtime architecture and compatibility status

This handoff covers the implementation through phase 125. This is an experimental ARM64 userspace translation runtime, **not** a complete macOS 27 virtual machine, dyld, kernel or Rosetta replacement.

See the [progress graphic and evidence checklist](PROGRESS.md) for a dated capability inventory and full test results. Checklist coverage is not an overall macOS compatibility percentage.

## execution path

| subsystem | entry points | current scope |
| --- | --- | --- |
| mach-o | `src/macho.cpp`, `src/macho_container.cpp`, `src/image_loader.cpp`, `src/macho_inspect.cpp` | bounded ARM64 Mach-O parsing, FAT/FAT64 ARM64 selection, validated LC_SYMTAB/LC_DYSYMTAB/LC_UUID/LC_BUILD_VERSION/LC_VERSION_MIN_*/LC_SOURCE_VERSION/LC_DYLD_INFO/LC_DYLD_INFO_ONLY/LC_ENCRYPTION_INFO_64/LC_SEGMENT_SPLIT_INFO/LC_DYLIB_CODE_SIGN_DRS/LC_LINKER_OPTIMIZATION_HINT/LC_ATOM_INFO and linkedit-range metadata, `macho-inspect` reporting and page-rounded segment loading |
| guest memory | `src/address_space.cpp` | guest mappings, permissions, splits, guarded stacks, retained shared backing, synchronization, reclamation, residency queries, backing faults, transactional replacement and cross-fragment reads/writes |
| dyld | `src/dyld_*.cpp`, `include/macosarm/dyld_*.hpp` | dependency plans, relocated images, symbols, selected chained fixups, pointer/offset initializers and startup state |
| cpu | `src/dynarmic_backend.cpp`, `include/macosarm/execution.hpp` | optional translated ARM64 execution, memory callbacks and code invalidation |
| commpage clocks | `src/darwin_commpage.cpp`, `src/darwin_time.cpp` | read-only discovery, live absolute/continuous/approximate-time fields and execution-scoped clock binding |
| process | `src/session.cpp`, `src/process.cpp`, `src/guest_scheduler.cpp` | session bootstrap, ARM64 LC_MAIN argument/return ABI, bounded cooperative scheduling, observable BSD syscall and Mach trap dispatch |
| darwin bridge | `src/darwin_syscall.cpp`, `src/darwin_sysctl.cpp`, `src/mach_trap.cpp`, `src/mach_port.cpp`, `src/mach_wait.cpp`, `src/mach_semaphore.cpp`, `src/mach_continuation.cpp` | selected synthetic or host-delegated BSD services, local port rights, bounded discovery/waits, typed cooperative continuations, semaphore tokens and modeled Mach messages |
| cli | `src/macho_run.cpp` | run supported thin/universal ARM64 Mach-O programs with guest arguments, limited binary stdio and optional syscall tracing |

## demonstrated capabilities

- CPU-backed execution exists in optional Dynarmic tests, including ARM64 guest instructions and bounded raw Mach-O fixtures.
- A `macho-run` tool accepts raw ARM64 Mach-O images. Fixture tests validate stdout, return codes, argument handling and stdin echo/EOF.
- A self-contained Clang/LLD-produced C CLI runs without binary patching. The loader maps partial final pages, `main` receives argc/argv/envp/apple in registers, and returning from `main` executes a budgeted RX exit stub. Compiled tests cover arguments, binary echo, ENOSYS diagnostics and budget exhaustion; see [milestone details](COMPILED_GUEST.md).
- Universal executable and dependency inputs select ARM64 slices before parsing. All architecture ranges, table bounds, alignments and overlaps are checked; Mach-O offsets remain relative to the selected slice. Failed dependency loads also release rounded partial-page mappings.
- `--sysroot` runs a compiler-linked executable and custom dylib unchanged: the zero-based dylib relocates around existing mappings, `S_INIT_FUNC_OFFSETS` constructors run before imported calls, and a single instruction budget and trace span startup and main. See [dylib milestone details](DYLIB_MILESTONE.md).
- Guest `open`/`open_nocancel` can read regular files from that sysroot. Opened descriptors support shared-offset duplication, independent opens, fstat64 size, pread, seek and close-on-exec flags. See [read-only filesystem milestone details](FILESYSTEM_MILESTONE.md).
- `--writable-files` enables regular-file creation, truncation, exclusive open, read/write transitions, append, positional writes and synchronization. [Compiled writer tests](WRITABLE_FILES_MILESTONE.md) verify host-visible bytes and errors.
- Process-local `chdir`/`fchdir`, directory handles, `F_GETPATH` and path-based `stat64` support a [compiled libc-style getcwd probe](CWD_MILESTONE.md). Directory identities remain synthetic and canonical-name based.
- `getdirentries64` supplies [Darwin directory records](DIRECTORY_LISTING_MILESTONE.md), EOF trailers and shared cursors, with snapshot refresh on rewind.
- `mkdir` and `rmdir` support [directory creation and removal](DIRECTORY_LIFECYCLE_MILESTONE.md) under `--writable-files`. Guest-removed directory handles and working directories are isolated from replacement objects.
- `unlink` supports [file and symlink removal](UNLINK_MILESTONE.md), preserving live file descriptions across path recreation.
- `rename` supports [native moves and replacement](RENAME_MILESTONE.md), preserving source identities and updating live descriptor and working-directory paths. External namespace changes and broader directory/symlink vnode lifetime semantics remain pending.
- `lstat64` and `readlink` provide [symlink metadata and contents](SYMLINK_MILESTONE.md), with dangling-link handling, bounded copyout and native Windows reparse decoding.
- `openat` and its nocancel alias, `fstatat64`, `readlinkat`, `mkdirat`, `unlinkat` and `renameat` provide [directory-relative operations](AT_FILESYSTEM_MILESTONE.md), with absolute-path exceptions, `AT_FDCWD`, selected `AT_*` flags and live directory-path updates.
- `truncate` and `ftruncate` provide [file resizing](FILE_RESIZE_MILESTONE.md), preserving offsets across shrink/grow operations and unlinked descriptions. Native descriptor I/O prevents stale reads after writes, resizing and truncating opens.
- `link` and `linkat` create [regular-file hard links](HARDLINK_MILESTONE.md). Regular-file identities now follow native file objects across aliases, with real link counts even after names are removed.
- `symlink` and `symlinkat` create [symbolic links](SYMLINK_CREATION_MILESTONE.md). Explicit bounded target expansion supports UTF-8 names, dangling-target creation, `O_EXCL` rejection and cycle limits independently of Windows link-type hints.
- Private file-backed `mmap` creates [guest-owned snapshots](FILE_MMAP_MILESTONE.md), preserving offsets, private-write isolation and lifetime after close/unlink. Full pages beyond EOF retain an unavailable-backing fault state.
- `MAP_FIXED` performs [transactional replacement](FIXED_MMAP_MILESTONE.md), preserving old bytes on failed population, retaining outside fragments and renewing allocation ownership. Replacing executable mappings invalidates Dynarmic translations.
- `MAP_SHARED` provides [coherent regular-file views](SHARED_MMAP_MILESTONE.md) through bounded native I/O. Mapping-only handles survive rename, replacement and unlink; live size checks and tail-padding invalidation handle guest resizing and truncating opens.
- `msync` and `msync_nocancel` provide [mapped-file synchronization](MSYNC_MILESTONE.md), with source-grounded flags, coverage checks and retained writable handles for synchronous flushes through read-only aliases.
- `madvise` provides [allocator-style page release/reuse and sparse zeroing](MEMORY_ADVICE_MILESTONE.md), with transactional preflight, preserved file views and code invalidation after executable-page reclamation. `msync` also supports kill/deactivate modes.
- `mincore` provides [bounded page-state queries](MINCORE_MILESTONE.md), reporting retained runtime residency and reference/modified/copied state without faulting in pages or reading native backing.
- `access` and `faccessat` provide [native authorization probes](ACCESS_MILESTONE.md), including CWD/directory-relative paths, effective-ID and no-follow flags, with the read-only-root policy applied to write checks.
- Stat records expose [native file timestamps](FILE_TIMESTAMPS_MILESTONE.md). `utimes` and `futimes` update access/modification times through writable sysroots, preserving regular-file identity and offsets after rename/unlink.
- `statfs64`, `fstatfs64` and `getfsstat64` provide [native-backed capacity and virtual mount discovery](STATFS_MILESTONE.md), with bounded, staged Darwin record encoding.
- `getattrlist` and `fgetattrlist` provide [packed object and volume attributes](ATTRLIST_MILESTONE.md), including returned masks, relative UTF-8 strings, native allocation sizes and source-grounded short-buffer behavior. The CLI now preserves Unicode Windows arguments and image/sysroot paths.
- `sysctl` and `sysctlbyname` provide [bounded system discovery](SYSCTL_MILESTONE.md), with numeric/named values, OID conversion/enumeration, metadata and chunk-level copyout semantics. ARM64 geometry/topology describe the guest; physical RAM comes from the native host.
- Mach `host_info` and `_host_page_size` provide [matching machine information and packed MIG replies](MACH_HOST_MILESTONE.md), including legacy basic-info records, native full-width RAM, preferred ARM64 architecture and receive retries after short buffers or protection faults.
- Mach absolute time, timebase info, `CNTPCT_EL0`/`CNTVCT_EL0` and paired `gettimeofday` outputs share a [host-backed nanosecond timebase](TIMEBASE_MILESTONE.md). Trap decoding accepts the signed w16 convention, and sysctl exposes the matching counter frequency.
- `host_get_clock_service` and `clock_get_time` provide [system/calendar clock RPCs](MACH_CLOCK_MILESTONE.md). Server-issued clock send rights become usable only after successful receive copyout, with bounded queues and sample-preserving retries.
- `mach_wait_until` provides [bounded native deadline waits](MACH_WAIT_MILESTONE.md). `clock_sleep` adds [relative/absolute SYSTEM_CLOCK sleeps](CLOCK_SLEEP_MILESTONE.md), interruption return contracts and legacy wakeup copyout. The shared `--wait-budget-ms` allowance spans constructors and `main`; initializer execution now receives the host clock/counter adapter too.
- `semaphore_create`/`semaphore_destroy` and selected semaphore traps provide [bounded object lifetimes and token operations](SEMAPHORE_MILESTONE.md), with rights published on receive, count/timeout ordering and stale-name rejection.
- `__semwait_signal` and its nocancel alias provide [BSD semaphore waits](SEMWAIT_MILESTONE.md), including absolute/relative deadlines and error translation. A compiled libc-style sleep caller runs through both aliases and reuses constructor-created semaphore state in `main`.
- Host-managed thread groups support [cooperative semaphore waits](COOPERATIVE_SEMAPHORE_MILESTONE.md): one context parks while another signals it, then resumes its saved Mach/BSD return exactly once. FIFO/LIFO ordering, delayed tracing and instruction accounting have compiled ARM64 coverage.
- `semaphore_signal_thread`, timeout/interrupt completion and semaphore teardown have [explicit wakeup/lifetime rules](SEMAPHORE_WAKE_MILESTONE.md), including orphan retention after last-right close and cleanup when contexts terminate.
- Host-managed groups have an [automatic round-robin scheduler](GUEST_SCHEDULER_MILESTONE.md), preserving fairness across slices and worker reaping. [Idle deadline handling and architectural YIELD](IDLE_YIELD_MILESTONE.md) support timed wakeups and voluntary scheduling points with explicit resumable outcomes.
- [Cooperative Mach deadline waits](COOPERATIVE_DEADLINE_MILESTONE.md) and [clock sleeps](COOPERATIVE_CLOCK_SLEEP_MILESTONE.md) share the bounded continuation table with semaphore waits. Wakeup buffers are written only when their owner resumes, using a stable expiry sample or the converted interruption target; compiled mixed-context probes verify idle-error recovery and exact completion accounting.
- [Continuous time](CONTINUOUS_TIME_MILESTONE.md) includes native system suspend independently of active-time deadlines. [Live ARM64 commpage fields](COMMPAGE_CLOCK_MILESTONE.md) support the absolute, continuous and approximate software paths, with scoped source lifetimes, read-only maximum protections and compiled startup/retry coverage.
- [Local Mach port lifecycle](MACH_PORT_LIFECYCLE_MILESTONE.md) covers receive/send references, empty sets, dead names, typed queries and destruction. [Message-header right transfer](MACH_MESSAGE_RIGHTS_MILESTONE.md) validates copy/move/make dispositions and publishes one-use reply names after receive copyout; compiled contexts create and tear down their own request/reply endpoints.
- The BSD bridge includes limited read/write, `read_nocancel`/`write_nocancel`, time and entropy, close/dup/dup2, fstat64, ioctl terminal and descriptor flags, vectored/positional I/O, fcntl flags and fd duplication, resource limits and file sync, process identity/credentials (some values deliberately synthetic), guest-memory mmap/mprotect/munmap and thread-related bootstrap paths.
- Guest thread contexts, worker TLS/errno isolation and code-generation invalidation have explicit tests. This is not equivalent to native Darwin pthread support.
- Both core and JIT configurations have CI suites. The Dynarmic suites execute real translated fixture code rather than merely mocking a CPU.

## still missing or constrained

- No evidence of arbitrary unmodified macOS applications launching, or stock macOS 27 libSystem, dyld shared-cache, Foundation, AppKit, Objective-C or WindowServer compatibility.
- Darwin BSD calls and Mach IPC are partial models. Guest Mach messages do not imply integration with host macOS services. Most unknown calls remain unsupported.
- System discovery intentionally omits unsupported version, cache/core/bus frequency, process-table and host-statistics claims. One virtual CPU and the `macosarm` machine model do not describe Apple hardware or establish stock allocator/libSystem startup.
- Boottime/time-of-day commpage records and clock alarms remain unmodeled. Mach IPC still lacks general complex/OOL transfer, port-set membership, notification delivery, guard/strict-reply policies and scheduler-backed blocking receive. Native CLI waits occupy serialized host execution. Stock pthread creation, host-parallel guest execution, guest signal delivery/cancellation and stock libSystem startup remain pending. The counter frequency is virtual; native sampling precision and clock discipline follow the host. Software continuous-time offsets use the documented bracketed sampling bound.
- Memory mappings and dyld relocation/export formats are intentionally limited; writable/executable mapping policy and real-world library bootstrap need further work.
- Shared file mappings use serialized write-through I/O. Resident demand-paged caches, deferred writeback, concurrent external resize races and full vnode/signal semantics remain pending; private file mappings remain eager snapshots.
- Access authorization uses host credentials and permissions; guest ownership/mode metadata, full Darwin ACLs, chmod/ownership mutation and directory vnode lifetimes remain constrained.
- The software pointer-authentication policy is not hardware PAC or a guarantee of compatibility with Apple ARM64e security semantics.
- Running a CLI fixture is an important milestone but does not demonstrate a real application dependency closure.

## next concrete milestones

1. Extend the compiler-produced dependency-closure milestone to selected stock libSystem dependencies, using the startup syscall trace to identify unsupported contracts.
2. Expand concrete libSystem/pthread functionality and relocation formats required by that closure with source-grounded ABI layout and translated regression tests.
3. Bring up selected real shared-cache/dyld/Objective-C paths, then Foundation/AppKit, before claiming graphical application execution.

Never confuse the separate `kallmek3nny/mac-os` GPU-driver project with ARM64 userspace translation work in this repository.
