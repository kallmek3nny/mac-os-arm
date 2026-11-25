# Phase 107: packed Darwin attribute queries

`getattrlist` (220) and `fgetattrlist` (228) now return selected file, directory and volume attributes using Darwin's packed-buffer ABI. This adds native allocation accounting to regular-file stat records and attribute queries, alongside the existing native sizes, link counts and timestamps.

## Request and result layouts

The implementation follows [`attrlist`, `attribute_set_t`, `attrreference_t` and attribute bits](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/attr.h), plus [`getattrlist_internal`, `vfs_attr_pack_internal` and `getvolattrlist`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/vfs/vfs_attrlist.c) at XNU revision `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`.

- The request is 24 bytes: a 16-bit bitmap count of five, two ignored reserved bytes, and five 32-bit attribute masks.
- Results begin with a 32-bit length. `ATTR_CMN_RETURNED_ATTRS` adds a 20-byte returned-mask set immediately after it. Error status, when requested, precedes the ordinary common fields.
- Fixed fields use four-byte packing, including 64-bit values and 16-byte timestamps. `ATTR_VOL_SPACEUSED` is packed beside the other space counts, before minimum allocation, despite its later numeric bit value.
- Strings use eight-byte signed-relative-offset/unsigned-length references. Offsets are relative to the reference itself; lengths include the NUL. UTF-8 string storage follows fixed fields and rounds to four bytes.
- Unavailable optional names are omitted with their returned bit clear. `FSOPT_PACK_INVAL_ATTRS` instead reserves a zeroed reference and requires a returned-mask set. Without that set, an unavailable required name returns EINVAL.
- Both directory and file groups can be requested; only the group applicable to the object's vnode type is packed. Volume requests cannot mix object groups.

## Supported attributes

| Group | Supported fields |
| --- | --- |
| Common object | Name, device/fsid, vnode type, 32-bit object ID with zero generation, 64-bit file ID, birth/modification/change/access times, owner/group, mode including file type, flags, zero error status and returned masks. |
| File | Link count, total/data lengths, total/data allocation sizes, I/O block size and device type. Sizes cover the modeled data fork. |
| Directory | Link count and I/O block size from the existing guest stat view. |
| Volume | Type, total/free/available/used bytes, minimum allocation/clump, I/O size, mountpoint/name/source/type-name strings, flags, subtype and owner. `ATTR_VOL_INFO` is a zero-width selector and is not marked as a returned data field. |

Regular-file allocation counts use native `st_blocks` on POSIX or `FILE_STANDARD_INFO.AllocationSize` on Windows, represented in 512-byte units for stat64. Attribute sizes convert those units to bytes. Overflowing signed byte counts and object IDs that do not fit the legacy 32-bit form return EOVERFLOW rather than truncating.

Unsupported security, UUID, resource-fork, extended-fork and other attributes return explicit errors. Ownership, permission and directory-link metadata follow the existing guest model; Linux birth time remains zero when unavailable through the portable stat path. Volume fields use the [virtual mount view](STATFS_MILESTONE.md).

## Lookup, options and truncation

Path queries copy the attribute request before pathname lookup, then validate the result layout. Descriptor queries resolve the vnode description before copying the request. Buffers below four bytes return ERANGE after lookup. Packing is bounded to 8 KiB, with staged/preflighted copyout.

Current XNU's file packer reports its full packed length even when only a short prefix is copied. Its volume packer reports the copied length unless `FSOPT_REPORT_FULLSIZE` requests the full length. Both behaviors have explicit tests; references in a truncated result must be interpreted against the supplied capacity.

No-follow and no-follow-any options use the existing resolver, including dangling-link metadata and ELOOP. Unknown option bits are ignored; real-device and beneath-resolution requests remain unsupported. Basenames can outlive unlink through retained descriptions, and a recreated pathname receives independent object metadata.

The UTF-8 probe exposed and fixed Windows ANSI argument loss: `macho-run` now uses `wmain`, converts arguments to UTF-8 and converts host/sysroot/image/dependency paths from UTF-8 explicitly. Coverage includes non-ASCII and supplementary-plane characters in raw executable paths, sysroots, guest image paths, filenames and arguments.

## Reproduce and evidence

```sh
ctest --test-dir build-jit -C Release -R 'darwin-filesystem-info|macho-run-compiled-filesystem-info|macho-run-compiled-args' --output-on-failure --timeout 30
```

[Core tests](../tests/test_darwin_filesystem_info.cpp) verify byte offsets, masks, relative references, signed timestamps, missing attributes, short buffers, overflow and error precedence. The independently compiled [C probe](../tests/guest/filesystem_info.c) declares packed structures with static assertions and checks them through real translated execution. Its [checker](../tests/check_filesystem_info_guest.py) compares native capacity, allocation counts, timestamps and file identity across rename/unlink/recreation. The [CLI argument probe](../tests/check_compiled_guest.py) verifies exact UTF-8 output along with empty arguments and spaces.

## Artifact provenance

Verification on **2026-11-15** passed **35/35 core suites** and **86/86 full JIT suites** locally on Windows x86_64, GCC 16.1 Release. The full record is in [PROGRESS.md](PROGRESS.md). Clang/LLD 22.1.3 produced the unchanged `filesystem-info.arm64` linker output for `arm64-apple-macos11`, with SHA-256:

```text
c3657c425229a5235737b072408fe002a7e3cebe51657d853d8752cd98feecd9
```
