#include "macosarm/darwin_syscall.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>

namespace {
int failures = 0;
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : macosarm::DarwinHostServices {
    macosarm::HostFilesystemStatus fs;
    macosarm::HostAttributesResult attributes;
    unsigned fs_calls{}, attr_calls{}, list_calls{};
    std::uint32_t error{}, flags{};
    std::int32_t fd{};
    bool nofollow{}, nofollow_any{}, bad_second{};
    std::size_t mount_count{1};
    Host() {
        fs.block_size = 4096; fs.io_size = 65536; fs.blocks = (1ULL << 40) + 7;
        fs.blocks_free = 9; fs.blocks_available = 7; fs.files = 19; fs.files_free = 11;
        fs.id = {0x123, -7}; fs.owner = 501; fs.type = 99; fs.flags = 1; fs.subtype = 3; fs.extended_flags = 8;
        fs.type_name = "fakefs"; fs.mount_path = "/"; fs.source = "root"; fs.volume_name = "data";
        auto& s = attributes.status;
        s.mode = macosarm::kDarwinModeRegular | 0640; s.inode = (1ULL << 40) + 55; s.device = 0x123;
        s.link_count = 2; s.size = (1LL << 32) + 17; s.blocks = 257; s.block_size = 4096;
        s.user_id = 501; s.access_time = {-5, 123456000}; s.modification_time = {4294967301LL, 999999999};
        attributes.name = "caf\xc3\xa9.bin"; attributes.filesystem_id = fs.id;
    }
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostFilesystemResult filesystem_status_path(std::string_view) override { ++fs_calls; return {fs, error}; }
    macosarm::HostFilesystemResult filesystem_status_fd(std::int32_t d) override { fd = d; return filesystem_status_path(""); }
    macosarm::HostFilesystemsResult filesystems(std::uint32_t f) override {
        ++list_calls; flags = f;
        macosarm::HostFilesystemsResult result{{}, error};
        result.filesystems.assign(mount_count, fs);
        if (bad_second && mount_count > 1) result.filesystems[1].type_name.assign(16, 'x');
        return result;
    }
    macosarm::HostAttributesResult attributes_path(std::string_view, bool follow, bool any) override {
        ++attr_calls; nofollow = follow; nofollow_any = any;
        auto result = attributes; result.error = error; return result;
    }
    macosarm::HostAttributesResult attributes_fd(std::int32_t d) override { fd = d; return attributes_path("", false, false); }
};
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t base = 0x100000000ULL, high = 1ULL << 40;
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto name = base + 32, request = base + 128, output = base + page - 32, end = base + 2 * page;
    GuestAddressSpace memory;
    expect(static_cast<bool>(memory.map(base, 2 * page, Protection::read | Protection::write)), "filesystem query memory maps");
    const std::array<std::byte, 5> path{std::byte{'f'}, std::byte{'i'}, std::byte{'l'}, std::byte{'e'}, std::byte{0}};
    expect(static_cast<bool>(memory.write(name, path)), "query path loads");
    Host host;
    CpuState state;
    const auto invoke = [&](std::uint64_t number, std::uint64_t a, std::uint64_t b, std::uint64_t c = 0,
                            std::uint64_t d = 0, std::uint64_t e = 0) {
        state = {}; state.x[16] = number;
        state.x[0] = a; state.x[1] = b; state.x[2] = c; state.x[3] = d; state.x[4] = e;
        return dispatch_darwin_syscall(state, memory,
            {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, host);
    };
    const auto ok = [&]() { return state.x[0] == 0 && (state.pstate & kA64PstateCarry) == 0; };
    const auto error = [&](std::uint32_t value) { return state.x[0] == value && (state.pstate & kA64PstateCarry) != 0; };
    std::array<std::byte, kDarwinStatfs64Size + 16> bytes{};
    const auto read = [&]() { return static_cast<bool>(memory.read(output, bytes)); };
    const auto word = [&](std::size_t at, unsigned width = 4) {
        std::uint64_t value = 0;
        for (unsigned i = 0; i < width; ++i) value |= std::to_integer<std::uint64_t>(bytes[at + i]) << (8 * i);
        return value;
    };
    const auto fill = [&]() { bytes.fill(std::byte{0xa5}); return static_cast<bool>(memory.write(output, bytes)); };
    expect(fill() && invoke(kDarwinSysStatfs64, name, output) && ok() && read() &&
               word(0) == 4096 && word(4) == 65536 && word(8, 8) == host.fs.blocks && word(32, 8) == 19 &&
               word(48) == 0x123 && word(52) == 0xfffffff9U && word(56) == 501 && word(64) == 1 && word(68) == 3 &&
               word(2136) == 8 && bytes[72] == std::byte{'f'} && bytes[78] == std::byte{0} &&
               bytes[88] == std::byte{'/'} && bytes[1112] == std::byte{'r'} && bytes[2168] == std::byte{0xa5} &&
               std::all_of(bytes.begin() + 2140, bytes.begin() + 2168, [](auto b) { return b == std::byte{0}; }),
           "statfs64 encodes its complete 2168-byte ABI, wide counters and zeroed reserved fields");
    expect(invoke(kDarwinSysFstatfs64, high | 7, output) && ok() && host.fd == 7,
           "fstatfs64 consumes a low signed descriptor");
    host.error = kDarwinErrnoEnoent;
    expect(invoke(kDarwinSysStatfs64, name, end) && error(kDarwinErrnoEnoent), "filesystem lookup errors precede copyout faults");
    host.error = 0;
    expect(invoke(kDarwinSysStatfs64, end, output) && error(kDarwinErrnoEfault) &&
               invoke(kDarwinSysFstatfs64, -1ULL, end) && error(kDarwinErrnoEbadf), "bad path and descriptor errors remain distinct");
    expect(fill() && memory.protect_range(base + page, page, Protection::read) &&
               invoke(kDarwinSysStatfs64, name, output) && error(kDarwinErrnoEfault) && read() && bytes[0] == std::byte{0xa5} &&
               memory.protect_range(base + page, page, Protection::read | Protection::write),
           "filesystem copyout validates the complete cross-fragment record before storing a prefix");
    host.fs.block_size = 0;
    expect(invoke(kDarwinSysStatfs64, name, output).error == SyscallDispatchError::host_contract_violation,
           "zero native allocation units are rejected");
    host.fs.block_size = 4096;
    host.mount_count = 3;
    expect(invoke(kDarwinSysGetfsstat64, 0, -1ULL, high | 2) && state.x[0] == 3 && host.flags == 2 &&
               (state.pstate & kA64PstateCarry) == 0, "getfsstat count-only queries ignore buffer capacity and consume low flags");
    expect(invoke(kDarwinSysGetfsstat64, 1, kDarwinStatfs64Size - 1, 0) && ok(), "undersized mount buffers return zero without touching memory");
    expect(fill() && invoke(kDarwinSysGetfsstat64, output, high | kDarwinStatfs64Size, 0x80000000U) &&
               state.x[0] == 1 && read() && bytes[2168] == std::byte{0xa5}, "mount enumeration returns only complete records that fit the low buffer-size word");
    expect(invoke(kDarwinSysGetfsstat64, output, 0xffffffffU, 0) && error(kDarwinErrnoEinval), "negative mount buffer sizes are rejected");
    host.bad_second = true;
    expect(fill() && invoke(kDarwinSysGetfsstat64, output, 2 * kDarwinStatfs64Size, 0).error == SyscallDispatchError::host_contract_violation &&
               read() && bytes[0] == std::byte{0xa5}, "a malformed later mount record cannot leave a copied prefix");
    host.bad_second = false; host.mount_count = kDarwinMaxFilesystems + 1;
    expect(invoke(kDarwinSysGetfsstat64, 0, 0).error == SyscallDispatchError::host_contract_violation, "mount enumeration is bounded");
    host.mount_count = 1;

    const auto attributes = [&](std::uint32_t common, std::uint32_t volume = 0, std::uint32_t directory = 0,
                                std::uint32_t file = 0, std::uint32_t fork = 0, std::uint16_t count = 5) {
        std::array<std::byte, kDarwinAttrlistSize> list{};
        list[0] = std::byte(count & 255); list[1] = std::byte(count >> 8);
        list[2] = list[3] = std::byte{0xfe}; // reserved input bytes are ignored
        const std::array<std::uint32_t, 5> groups{common, volume, directory, file, fork};
        for (std::size_t i = 0; i < groups.size(); ++i)
            for (unsigned b = 0; b < 4; ++b) list[4 + i * 4 + b] = std::byte((groups[i] >> (8 * b)) & 255);
        return static_cast<bool>(memory.write(request, list));
    };
    const auto get = [&](std::uint64_t capacity = kDarwinStatfs64Size + 16, std::uint64_t options = 0) {
        return invoke(kDarwinSysGetattrlist, name, request, output, capacity, options);
    };
    constexpr auto common = kDarwinAttrCmnReturned | kDarwinAttrCmnError | kDarwinAttrCmnName | kDarwinAttrCmnDevid |
        kDarwinAttrCmnFsid | kDarwinAttrCmnObjtype | kDarwinAttrCmnModtime | kDarwinAttrCmnOwnerid |
        kDarwinAttrCmnAccessmask | kDarwinAttrCmnFileid;
    constexpr auto file = kDarwinAttrFileLinkcount | kDarwinAttrFileTotalsize | kDarwinAttrFileAllocsize |
        kDarwinAttrFileIoblocksize | kDarwinAttrFileDatalength | kDarwinAttrFileDataallocsize;
    expect(attributes(common, 0, 0xffffffffU, file) && fill() && get(bytes.size(), high) && ok() && read() &&
               word(0) == 136 && word(4) == common && word(12) == 0 && word(16) == file && word(24) == 0 &&
               word(28) == 96 && word(32) == 10 && word(36) == 0x123 && word(40) == 0x123 &&
               word(48) == 1 && word(52, 8) == 4294967301ULL && word(60, 8) == 999999999 &&
               word(72) == (kDarwinModeRegular | 0640) && word(76, 8) == host.attributes.status.inode &&
               word(84) == 2 && word(88, 8) == (1ULL << 32) + 17 && word(96, 8) == 257 * 512 &&
               word(104) == 4096 && word(108, 8) == (1ULL << 32) + 17 && word(116, 8) == 257 * 512 &&
               bytes[124] == std::byte{'c'} && bytes[127] == std::byte{0xc3} && bytes[133] == std::byte{0} &&
               bytes[134] == std::byte{0} && bytes[136] == std::byte{0xa5},
           "attribute records use four-byte packing, relative UTF-8 references, signed timestamps and active type-specific masks");
    expect(attributes(kDarwinAttrCmnCrtime | kDarwinAttrCmnModtime | kDarwinAttrCmnChgtime | kDarwinAttrCmnAcctime) &&
               get() && ok() && read() && word(0) == 68 && word(20, 8) == 4294967301ULL &&
               word(52, 8) == static_cast<std::uint64_t>(-5LL) && word(60, 8) == 123456000,
           "all four packed timestamps preserve signed seconds without implicit eight-byte alignment");
    expect(attributes(common, 0, 0xffffffffU, file) && fill() && get(4) && ok() && read() && word(0) == 136 && bytes[4] == std::byte{0xa5},
           "short file-attribute copies report the full packed size without overrunning the caller");
    expect(get(3) && error(kDarwinErrnoErange), "attribute output smaller than its length word returns ERANGE");
    expect(get(bytes.size(), kDarwinFsoptNofollow | kDarwinFsoptNofollowAny) && ok() && host.nofollow && host.nofollow_any,
           "attribute no-follow policy reaches the pathname adapter");
    host.attributes.name.reset();
    expect(attributes(kDarwinAttrCmnReturned | kDarwinAttrCmnName | kDarwinAttrCmnFileid) && get() && ok() && read() &&
               word(0) == 32 && word(4) == (kDarwinAttrCmnReturned | kDarwinAttrCmnFileid) && word(24, 8) == host.attributes.status.inode,
           "returned masks omit unavailable names and compact the fixed fields");
    expect(get(bytes.size(), kDarwinFsoptPackInvalid) && ok() && read() && word(0) == 40 && word(24, 8) == 0 &&
               word(32, 8) == host.attributes.status.inode, "PACK_INVAL_ATTRS reserves a zeroed reference while clearing its validity bit");
    expect(attributes(kDarwinAttrCmnName) && get() && error(kDarwinErrnoEinval), "missing required attributes without a returned mask fail");
    host.attributes.name = "data";
    expect(attributes(kDarwinAttrCmnFileid) && get(bytes.size(), kDarwinFsoptPackInvalid) && error(kDarwinErrnoEinval),
           "packing invalid attributes requires a returned attribute set");
    expect(attributes(kDarwinAttrCmnObjid) && get() && error(kDarwinErrnoEoverflow), "legacy object IDs cannot silently truncate a 64-bit guest inode");
    expect(attributes(0x00800000U) && get() && error(kDarwinErrnoEnotsup), "unimplemented security/UUID attributes fail explicitly");
    host.attributes.status.mode = kDarwinModeDirectory | 0700;
    expect(attributes(kDarwinAttrCmnReturned | kDarwinAttrCmnObjtype, 0, kDarwinAttrDirLinkcount | kDarwinAttrDirIoblocksize, 0xffffffffU) &&
               get() && ok() && read() && word(0) == 36 && word(12) == 0x11 && word(16) == 0 && word(24) == 2,
           "directory requests omit the inapplicable file group, even in a combined query");
    host.attributes.status.mode = kDarwinModeRegular | 0640;
    constexpr auto volume = kDarwinAttrVolInfo | kDarwinAttrVolFstype | kDarwinAttrVolSize | kDarwinAttrVolSpacefree |
        kDarwinAttrVolSpaceavail | kDarwinAttrVolSpaceused | kDarwinAttrVolMinallocation | kDarwinAttrVolIoblocksize |
        kDarwinAttrVolMountpoint | kDarwinAttrVolName | kDarwinAttrVolMountflags | kDarwinAttrVolMounteddevice |
        kDarwinAttrVolFstypename | kDarwinAttrVolFssubtype | kDarwinAttrVolOwner;
    expect(attributes(kDarwinAttrCmnReturned | kDarwinAttrCmnName | kDarwinAttrCmnDevid | kDarwinAttrCmnFsid, volume) &&
               get() && ok() && read() && word(0) == 172 && word(8) == (volume & ~kDarwinAttrVolInfo) &&
               word(44) == 99 && word(48, 8) == host.fs.blocks * 4096 && word(56, 8) == 9 * 4096 &&
               word(64, 8) == 7 * 4096 && word(72, 8) == (host.fs.blocks - 9) * 4096 && word(80, 8) == 4096 &&
               word(88) == 65536 && word(108) == 1 && word(128) == 3 && word(132) == 501 &&
               bytes[136] == std::byte{'d'} && bytes[144] == std::byte{'/'},
           "volume packing follows XNU's SPACEUSED exception and returns guest mount references");
    expect(fill() && get(4) && ok() && read() && word(0) == 4 && bytes[4] == std::byte{0xa5} &&
               get(4, kDarwinFsoptReportFullsize) && ok() && read() && word(0) == 172,
           "volume short copies distinguish compatibility length from REPORT_FULLSIZE");
    host.fs.blocks = std::numeric_limits<std::uint64_t>::max();
    expect(get() && error(kDarwinErrnoEoverflow), "volume byte-size conversion is checked before packing");
    host.fs.blocks = (1ULL << 40) + 7;
    expect(attributes(0, kDarwinAttrVolInfo, 0, kDarwinAttrFileTotalsize) && get() && error(kDarwinErrnoEinval),
           "volume and object attribute groups cannot be mixed");
    expect(attributes(0, 0, 0, 0, 0, 4) && get() && error(kDarwinErrnoEinval), "attribute bitmap count must be five");
    host.error = kDarwinErrnoEnoent;
    expect(get(0) && error(kDarwinErrnoEnoent) &&
               invoke(kDarwinSysFgetattrlist, 7, end, output, 64) && error(kDarwinErrnoEnoent),
           "pathname lookup precedes layout validation, while descriptor lookup precedes request copyin");
    host.error = 0;
    expect(invoke(kDarwinSysGetattrlist, end, end, output, 64) && error(kDarwinErrnoEfault) &&
               invoke(kDarwinSysFgetattrlist, -1ULL, end, output, 64) && error(kDarwinErrnoEbadf),
           "getattrlist and fgetattrlist preserve their distinct invalid-input precedence");
    expect(attributes(kDarwinAttrCmnFileid) && invoke(kDarwinSysFgetattrlist, high | 7, request, output, 64) && ok() && host.fd == 7 &&
               invoke(kDarwinSysFgetattrlist, 7, request, end - 4, 64) && error(kDarwinErrnoEfault),
           "descriptor attribute queries consume the low fd word and preflight full result copyout");
    host.attributes.status.access_time.nanoseconds = 1000000000;
    expect(get().error == SyscallDispatchError::host_contract_violation, "malformed native timestamps cannot enter packed records");
    host.attributes.status.access_time.nanoseconds = 0;
    host.attributes.full_path = "/System/Library/Fonts/SFNS.ttf";
    expect(attributes(kDarwinAttrCmnFullpath | kDarwinAttrCmnObjtag | kDarwinAttrCmnUseraccess | kDarwinAttrCmnFndrinfo) &&
               get() && ok() && read() && word(0) > 52 && word(4) == 16U && word(40) == 6U &&
               word(44) == 8U && word(48) == host.attributes.full_path->size() + 1U &&
               bytes[52] == std::byte{'/'},
           "getattrlist supports ATTR_CMN_FULLPATH, OBJTAG, FNDRINFO, and USERACCESS");
    expect(attributes(0, kDarwinAttrVolInfo | kDarwinAttrVolCapabilities | kDarwinAttrVolUuid | kDarwinAttrVolAttributes) &&
               get() && ok() && read() && word(0) == 4 + 32 + 16 + 40 && word(4) != 0 && word(36) == 0x4d41434fU,
           "getattrlist supports ATTR_VOL_CAPABILITIES, ATTR_VOL_UUID, and ATTR_VOL_ATTRIBUTES");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
