# Phase 108: Darwin system discovery

BSD `sysctl` (202) and `sysctlbyname` (274) now expose a bounded read-only machine registry, including the lookup and metadata operations used by sysctl clients. Values describe the translated guest, not the native host CPU or an invented Apple machine.

## ABI and sources

The implementation follows XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`: [`syscalls.master`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/syscalls.master), [`sysctl.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/sysctl.h), [`kern_newsysctl.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_newsysctl.c) and [`kern_mib.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_mib.c).

- Numeric names contain 2–12 signed 32-bit components; the count uses the syscall argument's low 32 bits. Named requests use a full-width counted length below 1,024 bytes, not an unbounded C-string scan.
- The complete counted name is copied before interpretation. An embedded NUL ends the name; one trailing dot is tolerated. Matching is case-sensitive.
- `size_t` and pointers use the ARM64 LP64 ABI. Integer results use four bytes, quads eight bytes, and strings include a NUL.
- In current XNU, numeric `HW_PAGESIZE` is the hidden 32-bit `hw.pagesize_compat` entry. Named `hw.pagesize` is a distinct 64-bit entry. Both report the runtime's 16 KiB pages.
- A quad accepts an exactly four-byte result buffer when its value fits a signed 32-bit integer. Otherwise it returns ERANGE without rewriting the supplied length. A null output pointer still sizes the full eight-byte value.

Public numeric IDs follow XNU. Dynamically assigned entries use stable local IDs above `OID_AUTO_START`; they are not Apple's boot-dependent IDs. Clients discover those IDs with `sysctl.name2oid`. A compile-time registry check enforces unique names, sorted OIDs, bounded records and consistent parents.

## Modeled values

| Entries | Result |
| --- | --- |
| `kern.ostype`, `hw.machine`, `hw.model` | `Darwin`, `arm64`, `macosarm` |
| `kern.maxfilesperproc` | INT_MAX, matching the existing descriptor ceiling |
| `hw.ncpu`, `hw.activecpu`, `hw.physicalcpu[_max]`, `hw.logicalcpu[_max]` | One serialized virtual CPU, not the native CPU count |
| `hw.cputype`, `hw.cpusubtype`, `hw.cpu64bit_capable` | ARM64, base subtype zero, 64-bit capable |
| `hw.byteorder` | 1234, little-endian |
| `hw.pagesize`, `hw.pagesize_compat` | 16,384 bytes, with their distinct wire widths |
| `hw.memsize` | Native physical backing bytes, with all 64 bits preserved |
| `hw.optional.arm64`, `hw.optional.floatingpoint` | One, for the modeled execution capabilities |

Physical RAM comes from `GlobalMemoryStatusEx` on Windows, native `CTL_HW/HW_MEMSIZE` on macOS, or checked `_SC_PHYS_PAGES * _SC_PAGESIZE` on other supported POSIX hosts. Successful adapters must return a positive signed-64-bit-representable value. Violations stop dispatch; errors never produce fabricated capacity. This is physical backing capacity, not available memory, a container allowance or a guaranteed guest allocation limit.

[Phase 110](TIMEBASE_MILESTONE.md) adds named `hw.tbfrequency` and the 32-bit `HW_TB_FREQ` / `hw.tbfrequency_compat` entry. Both describe the runtime's nanosecond counter, at 1,000,000,000 ticks per second.

## Discovery and copyout

`sysctl.name`, `sysctl.next`, `sysctl.name2oid`, `sysctl.oidfmt` and `sysctl.oiddescr` provide dotted-name conversion, ordered callable-node enumeration, name-to-OID resolution, modeled type/read/mask flags, wire formats and descriptions. Metadata queries do not read physical memory. Branches can be resolved or described but are not data values.

Copyout follows XNU's individual `SYSCTL_OUT` chunks. A chunk that does not fit returns ENOMEM without copying a partial chunk. On success or ENOMEM, the final length reports completed output bytes, not the missing full result size. Earlier metadata chunks remain visible: a three-byte `sysctl.name` buffer can contain `hw.` even when the next component does not fit. Each chunk is preflighted across guest mapping fragments before writing.

Other errors leave the length unchanged. Data is copied before the final length scalar, including when those destinations alias. XNU's `fuulong` treatment of an unreadable length pointer is preserved: it supplies an all-ones capacity, and the final failing length copyout can follow a successful data copy.

All data nodes reject nonempty writes with EPERM before dereferencing the new data or querying the host. Zero new length or a null new pointer is a read request. `name2oid` separately consumes its counted input. Unknown names return ENOENT; extra numeric components after an ordinary leaf return EISDIR.

## Evidence and limits

```sh
ctest --test-dir build-jit -C Release -R 'darwin-sysctl|macho-run-compiled-sysctl' --output-on-failure --timeout 30
```

[Core tests](../tests/test_darwin_sysctl.cpp) exercise widths, high argument bits, narrowing, names, registry enumeration, metadata chunk boundaries, host failures, aliasing, protected fragments and error precedence. The independently compiled [C probe](../tests/guest/sysctl_probe.c) walks the exposed tree, round-trips every returned name/OID, compares numeric and named data, and checks allocator geometry through Dynarmic. Its [native checker](../tests/check_sysctl_guest.py) independently compares physical RAM.

Unmodeled release/version strings, CPU cache/core/bus frequency properties, arbitrary optional ISA features, process-table queries and writable kernel settings remain unavailable. The model does not claim a particular Darwin release or establish stock libSystem/allocator startup.

Verification on **2026-11-15** passed **37/37 core suites** and **90/90 full JIT suites** locally on Windows x86_64, GCC 16.1 Release. See [PROGRESS.md](PROGRESS.md). Clang/LLD 22.1.3 produced the unchanged `sysctl.arm64` linker output for `arm64-apple-macos11`, with SHA-256:

```text
2b049b3b2a5bd38b84cc6e4b9ba87337827133ba8769a59a2292b66eecf7bdd3
```
