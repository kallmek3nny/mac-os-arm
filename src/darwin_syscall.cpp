#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"
#include "darwin_sysctl.hpp"
#include "mach_semaphore.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <optional>
#include <string>
#include <utility>

namespace macosarm {
namespace {

constexpr std::size_t kIoChunkSize = 64 * 1024;

void set_success(CpuState& state, std::uint64_t value) noexcept {
    state.x[0] = value;
    state.pstate &= ~kA64PstateCarry;
}

void set_error(CpuState& state, std::uint32_t error) noexcept {
    state.x[0] = error;
    state.pstate |= kA64PstateCarry;
}

struct GuestPathResult {
    std::string path;
    std::uint32_t error{};
};

[[nodiscard]] GuestPathResult copy_guest_path(const GuestAddressSpace& address_space, std::uint64_t address) {
    GuestPathResult result;
    for (std::size_t index = 0; index < kDarwinMaxPathLength; ++index) {
        std::array<std::byte, 1> byte{};
        if (!address_space.read(address, byte)) {
            return {{}, kDarwinErrnoEfault};
        }
        if (byte[0] == std::byte{0}) {
            return result;
        }
        result.path.push_back(static_cast<char>(std::to_integer<unsigned char>(byte[0])));
        if (address == std::numeric_limits<std::uint64_t>::max()) {
            return {{}, kDarwinErrnoEfault};
        }
        ++address;
    }
    return {{}, kDarwinErrnoEnametoolong};
}

[[nodiscard]] SyscallDispatchResult dispatch_open(
    CpuState& state,
    const GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {
    const bool at = syscall_number == kDarwinSysOpenat || syscall_number == kDarwinSysOpenatNocancel;
    const auto copied = copy_guest_path(address_space, state.x[at ? 1 : 0]);
    if (copied.error != 0) {
        set_error(state, copied.error);
    } else {
        const auto flags = static_cast<std::uint32_t>(state.x[at ? 2 : 1]);
        const auto mode = static_cast<std::uint32_t>(state.x[at ? 3 : 2]);
        const auto opened = at ? host.open_file_at(
            static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])), copied.path, flags, mode)
            : host.open_file(copied.path, flags, mode);
        if (!opened) set_error(state, opened.error);
        else if (opened.descriptor < 0) {
            return {SyscallDispatchError::host_contract_violation, SyscallAction::resume, syscall_number, 0};
        } else set_success(state, static_cast<std::uint64_t>(opened.descriptor));
    }
    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
}

[[nodiscard]] SyscallDispatchResult dispatch_access(
    CpuState& state, const GuestAddressSpace& address_space, DarwinHostServices& host, std::uint64_t number) {
    const bool at = number == kDarwinSysFaccessat;
    const auto flags = at ? static_cast<std::uint32_t>(state.x[3]) : 0U;
    constexpr auto known_flags = kDarwinAtEaccess | kDarwinAtSymlinkNofollow | kDarwinAtSymlinkNofollowAny | kDarwinAtResolveBeneath;
    HostPathOperationResult result;
    if ((flags & ~known_flags) != 0) result.error = kDarwinErrnoEinval;
    else {
        const auto path = copy_guest_path(address_space, state.x[at ? 1 : 0]);
        if (path.error != 0) result.error = path.error;
        else {
            const auto mode = static_cast<std::uint32_t>(state.x[at ? 2 : 1]);
            result = at ? host.check_access_at(static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])), path.path, mode, flags)
                        : host.check_access(path.path, mode, 0);
        }
    }
    if (result) set_success(state, 0);
    else set_error(state, result.error);
    return {SyscallDispatchError::none, SyscallAction::resume, number, 0};
}

[[nodiscard]] SyscallDispatchResult dispatch_file_times(
    CpuState& state, const GuestAddressSpace& address_space, DarwinHostServices& host, std::uint64_t number) {
    const auto finish = [&](std::uint32_t error) {
        if (error != 0) set_error(state, error);
        else set_success(state, 0);
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    const bool by_path = number == kDarwinSysUtimes;
    std::string path;
    if (by_path) {
        const auto copied = copy_guest_path(address_space, state.x[0]);
        if (copied.error != 0) return finish(copied.error);
        path = copied.path;
        // XNU utimes does namei before getutimes. Futimes does getutimes first,
        // even before rejecting a bad fd. Keep both error orders observable.
        const auto status = host.path_status(path);
        if (!status) return finish(status.error);
    }
    HostFileTimeUpdate update;
    update.use_current_time = state.x[1] == 0;
    if (!update.use_current_time) {
        std::array<std::byte, 32> bytes{};
        if (!address_space.read(state.x[1], bytes)) return finish(kDarwinErrnoEfault);
        const auto word = [&](std::size_t offset, std::size_t width) {
            std::uint64_t value = 0;
            for (std::size_t i = 0; i < width; ++i) value |= std::to_integer<std::uint64_t>(bytes[offset + i]) << (8 * i);
            return value;
        };
        std::array<DarwinTimespec, 2> times{};
        for (std::size_t i = 0; i < times.size(); ++i) {
            const auto micros = static_cast<std::int32_t>(static_cast<std::uint32_t>(word(i * 16 + 8, 4)));
            // This bounded adapter accepts normalized timevals. Padding is
            // deliberately ignored, and seconds retain their full signed width.
            if (micros < 0 || micros >= 1000000) return finish(kDarwinErrnoEinval);
            times[i] = {static_cast<std::int64_t>(word(i * 16, 8)), static_cast<std::int64_t>(micros) * 1000};
        }
        update.access_time = times[0];
        update.modification_time = times[1];
    }
    if (by_path) return finish(host.set_path_times(path, update).error);
    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    return finish(fd < 0 ? kDarwinErrnoEbadf : host.set_file_times(fd, update).error);
}

void store_guest_word(std::span<std::byte> bytes, std::size_t at, std::uint64_t value, std::size_t width) {
    for (std::size_t i = 0; i < width; ++i) bytes[at + i] = static_cast<std::byte>((value >> (i * 8)) & 255);
}

[[nodiscard]] bool valid_wire_string(std::string_view value, std::size_t capacity) {
    return value.size() < capacity && value.find('\0') == std::string_view::npos;
}

[[nodiscard]] bool valid_filesystem(const HostFilesystemStatus& status) {
    return status.block_size != 0 && status.io_size > 0 && !status.type_name.empty() && !status.source.empty() &&
           status.mount_path.starts_with('/') && valid_wire_string(status.type_name, 16) &&
           valid_wire_string(status.mount_path, kDarwinMaxPathLength) && valid_wire_string(status.source, kDarwinMaxPathLength) &&
           valid_wire_string(status.volume_name, kDarwinMaxPathLength);
}

[[nodiscard]] bool encode_filesystem(const HostFilesystemStatus& status, std::span<std::byte> bytes) {
    if (!valid_filesystem(status)) return false;
    std::fill(bytes.begin(), bytes.end(), std::byte{0});
    store_guest_word(bytes, 0, status.block_size, 4);
    store_guest_word(bytes, 4, static_cast<std::uint32_t>(status.io_size), 4);
    store_guest_word(bytes, 8, status.blocks, 8);
    store_guest_word(bytes, 16, status.blocks_free, 8);
    store_guest_word(bytes, 24, status.blocks_available, 8);
    store_guest_word(bytes, 32, status.files, 8);
    store_guest_word(bytes, 40, status.files_free, 8);
    store_guest_word(bytes, 48, static_cast<std::uint32_t>(status.id[0]), 4);
    store_guest_word(bytes, 52, static_cast<std::uint32_t>(status.id[1]), 4);
    store_guest_word(bytes, 56, status.owner, 4);
    store_guest_word(bytes, 60, status.type, 4);
    store_guest_word(bytes, 64, status.flags, 4);
    store_guest_word(bytes, 68, status.subtype, 4);
    const auto text = [&](std::size_t at, std::string_view value) {
        for (std::size_t i = 0; i < value.size(); ++i) bytes[at + i] = static_cast<std::byte>(static_cast<unsigned char>(value[i]));
    };
    text(72, status.type_name);
    text(88, status.mount_path);
    text(1112, status.source);
    store_guest_word(bytes, 2136, status.extended_flags, 4);
    return true;
}

[[nodiscard]] SyscallDispatchResult dispatch_filesystem(
    CpuState& state, GuestAddressSpace& memory, DarwinHostServices& host, std::uint64_t number) {
    const auto finish = [&](std::uint32_t error, std::uint64_t value = 0) {
        if (error != 0) set_error(state, error);
        else set_success(state, value);
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    const auto bad_host = [&]() {
        return SyscallDispatchResult{SyscallDispatchError::host_contract_violation, SyscallAction::resume, number, 0};
    };
    try {
        if (number == kDarwinSysGetfsstat64) {
            const auto address = state.x[0];
            const auto size = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
            if (address != 0 && size < 0) return finish(kDarwinErrnoEinval);
            const auto result = host.filesystems(static_cast<std::uint32_t>(state.x[2]));
            if (!result) return finish(result.error);
            if (result.filesystems.size() > kDarwinMaxFilesystems) return bad_host();
            if (address == 0) return finish(0, result.filesystems.size());
            const auto count = std::min(result.filesystems.size(), static_cast<std::size_t>(size) / kDarwinStatfs64Size);
            if (count == 0) return finish(0, 0);
            std::vector<std::byte> bytes(count * kDarwinStatfs64Size);
            for (std::size_t i = 0; i < count; ++i) {
                if (!encode_filesystem(result.filesystems[i], std::span{bytes}.subspan(i * kDarwinStatfs64Size, kDarwinStatfs64Size))) return bad_host();
            }
            if (!memory.probe_write(address, bytes.size()) || !memory.write(address, bytes)) return finish(kDarwinErrnoEfault);
            return finish(0, count);
        }
        const auto output = state.x[1];
        HostFilesystemResult result;
        if (number == kDarwinSysStatfs64) {
            const auto path = copy_guest_path(memory, state.x[0]);
            if (path.error != 0) return finish(path.error);
            result = host.filesystem_status_path(path.path);
        } else {
            const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            if (fd < 0) return finish(kDarwinErrnoEbadf);
            result = host.filesystem_status_fd(fd);
        }
        if (!result) return finish(result.error);
        std::array<std::byte, kDarwinStatfs64Size> bytes{};
        if (!encode_filesystem(result.status, bytes)) return bad_host();
        return finish(memory.probe_write(output, bytes.size()) && memory.write(output, bytes) ? 0U : kDarwinErrnoEfault);
    } catch (const std::bad_alloc&) {
        return finish(kDarwinErrnoEnomem);
    }
}

struct AttributeWriter {
    struct Variable { std::size_t reference; std::string_view value; };
    std::vector<std::byte> bytes;
    std::vector<Variable> variables;

    explicit AttributeWriter(bool returned) : bytes(returned ? 24 : 4) {}
    void number(std::uint64_t value, std::size_t width = 4) {
        const auto at = bytes.size();
        bytes.resize(at + width);
        store_guest_word(bytes, at, value, width);
    }
    void time(const DarwinTimespec& stamp) {
        number(static_cast<std::uint64_t>(stamp.seconds), 8);
        number(static_cast<std::uint64_t>(stamp.nanoseconds), 8);
    }
    void text(std::optional<std::string_view> value) {
        if (value) variables.push_back({bytes.size(), *value});
        number(0, 8);
    }
    void finish() {
        for (const auto& variable : variables) {
            store_guest_word(bytes, variable.reference, bytes.size() - variable.reference, 4);
            store_guest_word(bytes, variable.reference + 4, variable.value.size() + 1, 4);
            for (const unsigned char byte : variable.value) bytes.push_back(static_cast<std::byte>(byte));
            bytes.push_back(std::byte{0});
            while (bytes.size() % 4 != 0) bytes.push_back(std::byte{0});
        }
    }
};

[[nodiscard]] std::uint32_t attribute_vtype(std::uint16_t mode) {
    switch (mode & kDarwinModeTypeMask) {
    case kDarwinModeRegular: return 1;
    case kDarwinModeDirectory: return 2;
    case kDarwinModeBlockDevice: return 3;
    case kDarwinModeCharDevice: return 4;
    case kDarwinModeSymlink: return 5;
    case kDarwinModeSocket: return 6;
    case kDarwinModeFifo: return 7;
    default: return 0;
    }
}

[[nodiscard]] SyscallDispatchResult dispatch_attributes(
    CpuState& state, GuestAddressSpace& memory, DarwinHostServices& host, std::uint64_t number) {
    const auto finish = [&](std::uint32_t error) {
        if (error != 0) set_error(state, error);
        else set_success(state, 0);
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    const auto bad_host = [&]() {
        return SyscallDispatchResult{SyscallDispatchError::host_contract_violation, SyscallAction::resume, number, 0};
    };
    constexpr auto common_mask = kDarwinAttrCmnName | kDarwinAttrCmnDevid | kDarwinAttrCmnFsid | kDarwinAttrCmnObjtype |
        kDarwinAttrCmnObjid | kDarwinAttrCmnCrtime | kDarwinAttrCmnModtime | kDarwinAttrCmnChgtime | kDarwinAttrCmnAcctime |
        kDarwinAttrCmnOwnerid | kDarwinAttrCmnGrpid | kDarwinAttrCmnAccessmask | kDarwinAttrCmnFlags |
        kDarwinAttrCmnFileid | kDarwinAttrCmnError | kDarwinAttrCmnReturned;
    constexpr auto file_mask = kDarwinAttrFileLinkcount | kDarwinAttrFileTotalsize | kDarwinAttrFileAllocsize |
        kDarwinAttrFileIoblocksize | kDarwinAttrFileDevtype | kDarwinAttrFileDatalength | kDarwinAttrFileDataallocsize;
    constexpr auto volume_mask = kDarwinAttrVolFstype | kDarwinAttrVolSize | kDarwinAttrVolSpacefree | kDarwinAttrVolSpaceavail |
        kDarwinAttrVolMinallocation | kDarwinAttrVolAllocationclump | kDarwinAttrVolIoblocksize | kDarwinAttrVolMountpoint |
        kDarwinAttrVolName | kDarwinAttrVolMountflags | kDarwinAttrVolMounteddevice | kDarwinAttrVolFstypename |
        kDarwinAttrVolFssubtype | kDarwinAttrVolOwner | kDarwinAttrVolSpaceused | kDarwinAttrVolInfo;
    constexpr auto volume_common_mask = kDarwinAttrCmnName | kDarwinAttrCmnDevid | kDarwinAttrCmnFsid |
        kDarwinAttrCmnError | kDarwinAttrCmnReturned;
    const bool by_fd = number == kDarwinSysFgetattrlist;
    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    const auto output = state.x[2], capacity = state.x[3], options = state.x[4];
    try {
        HostAttributesResult info;
        // fgetattrlist resolves its vnode before copyin; getattrlist copies the
        // request first, then resolves its path before validating the layout.
        if (by_fd) {
            if (fd < 0) return finish(kDarwinErrnoEbadf);
            info = host.attributes_fd(fd);
            if (!info) return finish(info.error);
        }
        std::array<std::byte, kDarwinAttrlistSize> request{};
        if (!memory.read(state.x[1], request)) return finish(kDarwinErrnoEfault);
        const auto word = [&](std::size_t at, std::size_t width = 4) {
            std::uint32_t value = 0;
            for (std::size_t i = 0; i < width; ++i) value |= std::to_integer<std::uint32_t>(request[at + i]) << (8 * i);
            return value;
        };
        std::string path;
        if (!by_fd) {
            const auto copied = copy_guest_path(memory, state.x[0]);
            if (copied.error != 0) return finish(copied.error);
            path = copied.path;
            if ((options & kDarwinFsoptResolveBeneath) != 0) return finish(kDarwinErrnoEnotsup);
            info = host.attributes_path(path, (options & kDarwinFsoptNofollow) != 0, (options & kDarwinFsoptNofollowAny) != 0);
            if (!info) return finish(info.error);
        }
        if (capacity < 4) return finish(kDarwinErrnoErange);
        if (capacity > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) || word(0, 2) != 5) return finish(kDarwinErrnoEinval);
        if ((options & (kDarwinFsoptRealdev | kDarwinFsoptResolveBeneath)) != 0) return finish(kDarwinErrnoEnotsup);
        auto common = word(4);
        const auto volume = word(8), directory = word(12), file = word(16), fork = word(20);
        const bool returned = (common & kDarwinAttrCmnReturned) != 0, pack_invalid = (options & kDarwinFsoptPackInvalid) != 0;
        if (pack_invalid && !returned) return finish(kDarwinErrnoEinval);
        if (volume != 0 && (directory != 0 || file != 0 || fork != 0)) return finish(kDarwinErrnoEinval);
        if (fork != 0) return finish((options & kDarwinFsoptExtended) != 0 ? kDarwinErrnoEnotsup : kDarwinErrnoEinval);
        const auto& status = info.status;
        const auto vtype = attribute_vtype(status.mode);
        const auto valid_time = [](const DarwinTimespec& time) { return time.nanoseconds >= 0 && time.nanoseconds < 1000000000; };
        if (vtype == 0 || status.size < 0 || status.blocks < 0 || status.block_size < 0 ||
            !valid_time(status.birth_time) || !valid_time(status.modification_time) ||
            !valid_time(status.change_time) || !valid_time(status.access_time) ||
            (info.name && !valid_wire_string(*info.name, kDarwinMaxPathLength))) return bad_host();
        const bool is_dir = vtype == 2;
        const auto active_dir = volume == 0 && is_dir ? directory : 0U;
        const auto active_file = volume == 0 && !is_dir ? file : 0U;
        if ((common & ~(volume != 0 ? volume_common_mask : common_mask)) != 0 ||
            (active_dir & ~(kDarwinAttrDirLinkcount | kDarwinAttrDirIoblocksize)) != 0 ||
            (active_file & ~file_mask) != 0 || (volume & ~volume_mask) != 0) return finish(kDarwinErrnoEnotsup);
        HostFilesystemResult filesystem;
        if (volume != 0) {
            filesystem = by_fd ? host.filesystem_status_fd(fd) : host.filesystem_status_path(path);
            if (!filesystem) return finish(filesystem.error);
            if (!valid_filesystem(filesystem.status)) return bad_host();
        }
        std::optional<std::string_view> name;
        if (volume != 0) name = filesystem.status.volume_name;
        else if (info.name) name = *info.name;
        auto actual_common = common;
        if ((common & kDarwinAttrCmnName) != 0 && !name) {
            if (!returned) return finish(kDarwinErrnoEinval);
            actual_common &= ~kDarwinAttrCmnName;
            if (!pack_invalid) common &= ~kDarwinAttrCmnName;
        }
        if ((common & kDarwinAttrCmnObjid) != 0 && status.inode > std::numeric_limits<std::uint32_t>::max()) return finish(kDarwinErrnoEoverflow);
        std::uint64_t allocated = 0;
        if ((active_file & (kDarwinAttrFileAllocsize | kDarwinAttrFileDataallocsize)) != 0) {
            if (status.blocks > std::numeric_limits<std::int64_t>::max() / 512) return finish(kDarwinErrnoEoverflow);
            allocated = static_cast<std::uint64_t>(status.blocks) * 512;
        }
        AttributeWriter packed(returned);
        if ((common & kDarwinAttrCmnError) != 0) packed.number(0);
        if ((common & kDarwinAttrCmnName) != 0) packed.text(name);
        if ((common & kDarwinAttrCmnDevid) != 0) packed.number(static_cast<std::uint32_t>(volume != 0 ? filesystem.status.id[0] : status.device));
        if ((common & kDarwinAttrCmnFsid) != 0) {
            const auto id = volume != 0 ? filesystem.status.id : info.filesystem_id;
            packed.number(static_cast<std::uint32_t>(id[0])); packed.number(static_cast<std::uint32_t>(id[1]));
        }
        if ((common & kDarwinAttrCmnObjtype) != 0) packed.number(vtype);
        if ((common & kDarwinAttrCmnObjid) != 0) { packed.number(status.inode); packed.number(0); }
        if ((common & kDarwinAttrCmnCrtime) != 0) packed.time(status.birth_time);
        if ((common & kDarwinAttrCmnModtime) != 0) packed.time(status.modification_time);
        if ((common & kDarwinAttrCmnChgtime) != 0) packed.time(status.change_time);
        if ((common & kDarwinAttrCmnAcctime) != 0) packed.time(status.access_time);
        if ((common & kDarwinAttrCmnOwnerid) != 0) packed.number(status.user_id);
        if ((common & kDarwinAttrCmnGrpid) != 0) packed.number(status.group_id);
        if ((common & kDarwinAttrCmnAccessmask) != 0) packed.number(status.mode);
        if ((common & kDarwinAttrCmnFlags) != 0) packed.number(status.flags);
        if ((common & kDarwinAttrCmnFileid) != 0) packed.number(status.inode, 8);
        if ((active_dir & kDarwinAttrDirLinkcount) != 0) packed.number(status.link_count);
        if ((active_dir & kDarwinAttrDirIoblocksize) != 0) packed.number(static_cast<std::uint32_t>(status.block_size));
        if ((active_file & kDarwinAttrFileLinkcount) != 0) packed.number(status.link_count);
        if ((active_file & kDarwinAttrFileTotalsize) != 0) packed.number(static_cast<std::uint64_t>(status.size), 8);
        if ((active_file & kDarwinAttrFileAllocsize) != 0) packed.number(allocated, 8);
        if ((active_file & kDarwinAttrFileIoblocksize) != 0) packed.number(static_cast<std::uint32_t>(status.block_size));
        if ((active_file & kDarwinAttrFileDevtype) != 0) packed.number(static_cast<std::uint32_t>(status.special_device));
        if ((active_file & kDarwinAttrFileDatalength) != 0) packed.number(static_cast<std::uint64_t>(status.size), 8);
        if ((active_file & kDarwinAttrFileDataallocsize) != 0) packed.number(allocated, 8);
        if (volume != 0) {
            const auto& fs = filesystem.status;
            const auto capacity_field = [&](std::uint32_t bit, std::uint64_t blocks) {
                if ((volume & bit) == 0) return true;
                if (blocks > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) / fs.block_size) return false;
                packed.number(blocks * fs.block_size, 8);
                return true;
            };
            if ((volume & kDarwinAttrVolFstype) != 0) packed.number(fs.type);
            if (!capacity_field(kDarwinAttrVolSize, fs.blocks) || !capacity_field(kDarwinAttrVolSpacefree, fs.blocks_free) ||
                !capacity_field(kDarwinAttrVolSpaceavail, fs.blocks_available)) return finish(kDarwinErrnoEoverflow);
            // SPACEUSED was added later but is packed beside the other space
            // counts, before MINALLOCATION rather than in numeric-bit order.
            if ((volume & kDarwinAttrVolSpaceused) != 0 &&
                (fs.blocks_free > fs.blocks || !capacity_field(kDarwinAttrVolSpaceused, fs.blocks - fs.blocks_free))) return finish(kDarwinErrnoEoverflow);
            if ((volume & kDarwinAttrVolMinallocation) != 0) packed.number(fs.block_size, 8);
            if ((volume & kDarwinAttrVolAllocationclump) != 0) packed.number(fs.block_size, 8);
            if ((volume & kDarwinAttrVolIoblocksize) != 0) packed.number(static_cast<std::uint32_t>(fs.io_size));
            if ((volume & kDarwinAttrVolMountpoint) != 0) packed.text(fs.mount_path);
            if ((volume & kDarwinAttrVolName) != 0) packed.text(fs.volume_name);
            if ((volume & kDarwinAttrVolMountflags) != 0) packed.number(fs.flags);
            if ((volume & kDarwinAttrVolMounteddevice) != 0) packed.text(fs.source);
            if ((volume & kDarwinAttrVolFstypename) != 0) packed.text(fs.type_name);
            if ((volume & kDarwinAttrVolFssubtype) != 0) packed.number(fs.subtype);
            if ((volume & kDarwinAttrVolOwner) != 0) packed.number(fs.owner);
        }
        packed.finish();
        if (packed.bytes.size() > kDarwinAttrMaxBuffer) return finish(kDarwinErrnoEnomem);
        const auto copied = static_cast<std::size_t>(std::min<std::uint64_t>(capacity, packed.bytes.size()));
        // Current XNU's file packer reports the full packed length even for a
        // short copy. Its volume packer clamps unless REPORT_FULLSIZE is set.
        const auto reported = volume != 0 && (options & kDarwinFsoptReportFullsize) == 0 ? copied : packed.bytes.size();
        store_guest_word(packed.bytes, 0, reported, 4);
        if (returned) {
            store_guest_word(packed.bytes, 4, actual_common, 4);
            store_guest_word(packed.bytes, 8, volume & ~kDarwinAttrVolInfo, 4);
            store_guest_word(packed.bytes, 12, active_dir, 4);
            store_guest_word(packed.bytes, 16, active_file, 4);
            store_guest_word(packed.bytes, 20, 0, 4);
        }
        if (!memory.probe_write(output, copied) || !memory.write(output, std::span{packed.bytes}.first(copied))) return finish(kDarwinErrnoEfault);
        return finish(0);
    } catch (const std::bad_alloc&) {
        return finish(kDarwinErrnoEnomem);
    }
}

[[nodiscard]] SyscallDispatchResult dispatch_chdir(
    CpuState& state, const GuestAddressSpace& address_space,
    DarwinHostServices& host, std::uint64_t syscall_number) {
    HostDirectoryChangeResult changed;
    if (syscall_number == kDarwinSysChdir) {
        const auto copied = copy_guest_path(address_space, state.x[0]);
        changed = copied.error != 0 ? HostDirectoryChangeResult{copied.error} : host.change_directory(copied.path);
    } else {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        changed = fd < 0 ? HostDirectoryChangeResult{kDarwinErrnoEbadf} : host.change_directory_fd(fd);
    }
    if (!changed) set_error(state, changed.error);
    else set_success(state, 0);
    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
}

[[nodiscard]] SyscallDispatchResult dispatch_path_mutation(
    CpuState& state, const GuestAddressSpace& address_space, DarwinHostServices& host, std::uint64_t number) {
    const bool at = number == kDarwinSysMkdirat || number == kDarwinSysUnlinkat;
    const auto flags = static_cast<std::uint32_t>(state.x[2]);
    if (number == kDarwinSysUnlinkat && (flags & ~kDarwinAtRemovedir) != 0) {
        set_error(state, kDarwinErrnoEinval);
        return {SyscallDispatchError::none, SyscallAction::resume, number, 0};
    }
    const auto path = copy_guest_path(address_space, state.x[at ? 1 : 0]);
    if (path.error != 0) {
        set_error(state, path.error);
    } else {
        HostPathOperationResult changed;
        if (at) {
            const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            changed = number == kDarwinSysMkdirat ? host.make_directory_at(fd, path.path, flags)
                                                : host.remove_file_at(fd, path.path, flags);
        } else {
            changed = number == kDarwinSysMkdir
                ? host.make_directory(path.path, static_cast<std::uint32_t>(state.x[1]))
                : number == kDarwinSysRmdir ? host.remove_directory(path.path) : host.remove_file(path.path);
        }
        if (!changed) set_error(state, changed.error);
        else set_success(state, 0);
    }
    return {SyscallDispatchError::none, SyscallAction::resume, number, 0};
}

[[nodiscard]] SyscallDispatchResult dispatch_rename(
    CpuState& state, const GuestAddressSpace& address_space, DarwinHostServices& host, std::uint64_t number) {
    const bool at = number == kDarwinSysRenameat;
    const auto from = copy_guest_path(address_space, state.x[at ? 1 : 0]);
    if (from.error != 0) {
        set_error(state, from.error);
    } else {
        const auto to = copy_guest_path(address_space, state.x[at ? 3 : 1]);
        if (to.error != 0) set_error(state, to.error);
        else {
            const auto changed = at ? host.rename_path_at(
                static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])), from.path,
                static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2])), to.path)
                : host.rename_path(from.path, to.path);
            if (!changed) set_error(state, changed.error);
            else set_success(state, 0);
        }
    }
    return {SyscallDispatchError::none, SyscallAction::resume, number, 0};
}

[[nodiscard]] SyscallDispatchResult dispatch_link(
    CpuState& state, const GuestAddressSpace& address_space, DarwinHostServices& host, std::uint64_t number) {
    const auto finish = [&]() {
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    const bool at = number == kDarwinSysLinkat;
    const auto flags = at ? static_cast<std::uint32_t>(state.x[4]) : kDarwinAtSymlinkFollow;
    if ((flags & ~kDarwinAtSymlinkFollow) != 0) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    const auto from = copy_guest_path(address_space, state.x[at ? 1 : 0]);
    if (from.error != 0) {
        set_error(state, from.error);
        return finish();
    }
    const auto to = copy_guest_path(address_space, state.x[at ? 3 : 1]);
    if (to.error != 0) {
        set_error(state, to.error);
        return finish();
    }
    const auto result = at ? host.link_path_at(
        static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])), from.path,
        static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2])), to.path, flags)
        : host.link_path(from.path, to.path, true);
    if (result) set_success(state, 0);
    else set_error(state, result.error);
    return finish();
}

[[nodiscard]] SyscallDispatchResult dispatch_symlink(
    CpuState& state, const GuestAddressSpace& address_space, DarwinHostServices& host, std::uint64_t number) {
    const auto target = copy_guest_path(address_space, state.x[0]);
    HostPathOperationResult result;
    if (target.error != 0) result.error = target.error;
    else {
        const bool at = number == kDarwinSysSymlinkat;
        const auto path = copy_guest_path(address_space, state.x[at ? 2 : 1]);
        if (path.error != 0) result.error = path.error;
        else result = at ? host.make_symlink_at(target.path,
            static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1])), path.path)
            : host.make_symlink(target.path, path.path);
    }
    if (result) set_success(state, 0);
    else set_error(state, result.error);
    return {SyscallDispatchError::none, SyscallAction::resume, number, 0};
}

[[nodiscard]] SyscallDispatchResult dispatch_readlink(
    CpuState& state, GuestAddressSpace& address_space, DarwinHostServices& host, std::uint64_t number) {
    const auto finish = [&]() {
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    // readlink consumes a signed low word; readlinkat consumes all of size_t.
    // The shared XNU implementation rejects either count above INT32_MAX.
    const bool at = number == kDarwinSysReadlinkat;
    const std::uint64_t count = at ? state.x[3] : static_cast<std::uint32_t>(state.x[2]);
    if (count > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    const auto path = copy_guest_path(address_space, state.x[at ? 1 : 0]);
    if (path.error != 0) {
        set_error(state, path.error);
        return finish();
    }
    const auto link = at ? host.read_link_at(
        static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])), path.path) : host.read_link(path.path);
    if (!link) {
        set_error(state, link.error);
        return finish();
    }
    if (link.target.size() > kDarwinSymlinkReadLimit || link.target.find('\0') != std::string::npos) {
        return {SyscallDispatchError::host_contract_violation, SyscallAction::resume, number, 0};
    }
    const auto size = std::min(link.target.size(), static_cast<std::size_t>(count));
    const auto output = state.x[at ? 2 : 1];
    if (size != 0 && (!address_space.probe_write(output, size) ||
        !address_space.write(output, std::as_bytes(std::span{link.target.data(), size})))) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }
    set_success(state, size);
    return finish();
}

[[nodiscard]] SyscallDispatchResult dispatch_truncate(
    CpuState& state, const GuestAddressSpace& address_space, DarwinHostServices& host, std::uint64_t number) {
    const auto length = static_cast<std::int64_t>(state.x[1]);
    HostPathOperationResult resized;
    if (length < 0) resized.error = kDarwinErrnoEinval;
    else if (number == kDarwinSysTruncate) {
        const auto path = copy_guest_path(address_space, state.x[0]);
        resized = path.error != 0 ? HostPathOperationResult{path.error} : host.resize_path(path.path, length);
    } else {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        resized = fd < 0 ? HostPathOperationResult{kDarwinErrnoEbadf} : host.resize_file(fd, length);
    }
    if (resized) set_success(state, 0);
    else set_error(state, resized.error);
    return {SyscallDispatchError::none, SyscallAction::resume, number, 0};
}

[[nodiscard]] SyscallDispatchResult dispatch_getdirentries64(
    CpuState& state, GuestAddressSpace& address_space, DarwinHostServices& host, std::uint64_t number) {
    const auto finish = [&]() {
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    const auto contract_error = [&]() {
        return SyscallDispatchResult{SyscallDispatchError::host_contract_violation, SyscallAction::resume, number, 0};
    };
    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    if (fd < 0) {
        set_error(state, kDarwinErrnoEbadf);
        return finish();
    }
    const auto descriptor = host.descriptor_flags(fd);
    if (!descriptor) {
        set_error(state, descriptor.error);
        return finish();
    }
    const auto access = descriptor.status_flags & kDarwinOpenAccessMode;
    if (access == kDarwinOpenAccessMode) return contract_error();
    if (access == kDarwinOpenWriteOnly) {
        set_error(state, kDarwinErrnoEbadf);
        return finish();
    }
    const auto status = host.file_status(fd);
    if (!status || (status.status.mode & kDarwinModeTypeMask) != kDarwinModeDirectory) {
        // XNU getdirentries_common returns EINVAL for a non-directory vnode.
        set_error(state, status ? kDarwinErrnoEinval : status.error);
        return finish();
    }
    const std::uint64_t buffer = state.x[1];
    const std::uint64_t requested = state.x[2];
    const std::uint64_t position = state.x[3];
    const bool extended = requested >= kDarwinDirectoryExtendedBufferSize;
    const std::uint64_t data_size = extended ? requested - 4 : requested;
    const auto capacity = static_cast<std::size_t>(std::min<std::uint64_t>(data_size, kDarwinDirectoryReadLimit));
    if ((capacity != 0 && !address_space.probe_write(buffer, capacity)) ||
        !address_space.probe_write(position, 8) ||
        (extended && (data_size > std::numeric_limits<std::uint64_t>::max() - buffer ||
                      !address_space.probe_write(buffer + data_size, 4)))) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }
    const auto read = host.directory_entries(fd, capacity);
    if (!read) {
        set_error(state, read.error);
        return finish();
    }
    if (read.base_offset < 0 || read.entries.size() > capacity / 32 ||
        (read.entries.empty() && !read.end_of_directory)) return contract_error();

    std::array<std::byte, kDarwinDirectoryReadLimit> records{};
    std::size_t used = 0;
    const auto put = [](std::span<std::byte> output, std::size_t at, std::uint64_t value, std::size_t width) {
        for (std::size_t index = 0; index < width; ++index) {
            output[at + index] = static_cast<std::byte>((value >> (8 * index)) & 0xff);
        }
    };
    for (const auto& entry : read.entries) {
        const auto size = darwin_dirent64_record_size(entry.name.size());
        const bool valid_type = entry.type == 0 || entry.type == 1 || entry.type == 2 || entry.type == 4 ||
                                entry.type == 6 || entry.type == 8 || entry.type == 10 || entry.type == 12 || entry.type == 14;
        if (entry.name.empty() || size == 0 || size > capacity - used || !valid_type ||
            entry.name.find('\0') != std::string::npos || entry.name.find('/') != std::string::npos) {
            return contract_error();
        }
        put(records, used, entry.inode, 8);
        put(records, used + 8, entry.seek_offset, 8);
        put(records, used + 16, size, 2);
        put(records, used + 18, entry.name.size(), 2);
        records[used + 20] = static_cast<std::byte>(entry.type);
        for (std::size_t index = 0; index < entry.name.size(); ++index) {
            records[used + kDarwinDirentNameOffset + index] = static_cast<std::byte>(
                static_cast<unsigned char>(entry.name[index]));
        }
        used += size;
    }
    std::array<std::byte, 8> offset_bytes{};
    put(offset_bytes, 0, static_cast<std::uint64_t>(read.base_offset), 8);
    std::array<std::byte, 4> flags{};
    flags[0] = read.end_of_directory ? std::byte{1} : std::byte{0};
    if ((used != 0 && !address_space.write(buffer, std::span<const std::byte>(records).first(used))) ||
        !address_space.write(position, offset_bytes) ||
        (extended && !address_space.write(buffer + data_size, flags))) {
        set_error(state, kDarwinErrnoEfault);
    } else set_success(state, used);
    return finish();
}

[[nodiscard]] SyscallDispatchResult dispatch_write(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    std::uint64_t guest_address = state.x[1];
    std::uint64_t remaining = state.x[2];
    std::uint64_t total_written = 0;
    std::array<std::byte, kIoChunkSize> chunk{};

    while (remaining != 0) {
        const auto requested = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining, chunk.size()));
        const auto read_result = address_space.read(
            guest_address,
            std::span<std::byte>(chunk.data(), requested));
        if (!read_result) {
            if (total_written == 0) {
                set_error(state, kDarwinErrnoEfault);
            } else {
                set_success(state, total_written);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        const HostWriteResult host_result = host.write(
            fd,
            std::span<const std::byte>(chunk.data(), requested));
        if (!host_result) {
            if (total_written == 0) {
                set_error(state, host_result.error);
            } else {
                set_success(state, total_written);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (host_result.bytes_written > requested) {
            return {
                SyscallDispatchError::host_contract_violation,
                SyscallAction::resume,
                syscall_number,
                0,
            };
        }

        total_written += host_result.bytes_written;
        if (host_result.bytes_written != requested) {
            set_success(state, total_written);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        if (guest_address > std::numeric_limits<std::uint64_t>::max() - requested) {
            set_success(state, total_written);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        guest_address += requested;
        remaining -= requested;
    }

    set_success(state, total_written);
    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
}

// XNU bsd/kern/sys_generic.c: writev_nocancel rejects iovcnt outside
// [1, UIO_MAXIOV] (EINVAL) and copies the whole iovec array in (EFAULT),
// then uio_calculateresid_user rejects any iov_len or running total above
// SSIZE_MAX (EINVAL), all before fp_lookup resolves the descriptor (EBADF).
// A zero-length host write resolves it without emitting bytes, so a bad
// descriptor wins over a bad iov_base even when every vector is empty. The
// vectors are then written in order and empty ones are skipped without
// touching their bases. Like this dispatcher's write(2), a short host write
// ends the call, and a later fault or host error reports the bytes already
// written; an error is reported only when none were.
[[nodiscard]] SyscallDispatchResult dispatch_writev(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    static_assert(kDarwinIovecSize == 16U, "LP64 struct iovec is 16 bytes");
    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto fail = [&](std::uint32_t error) {
        set_error(state, error);
        return finish();
    };
    const auto contract_violation = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::host_contract_violation,
            SyscallAction::resume, syscall_number, 0};
    };

    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    const std::uint64_t vector_address = state.x[1];
    const auto count = static_cast<std::uint32_t>(state.x[2]);
    if (count == 0U || count > kDarwinIovMax) {
        return fail(kDarwinErrnoEinval);
    }

    std::array<std::byte, kDarwinIovMax * kDarwinIovecSize> vectors{};
    const std::size_t vector_bytes = static_cast<std::size_t>(count) * kDarwinIovecSize;
    if (!address_space.read(vector_address, std::span<std::byte>(vectors.data(), vector_bytes))) {
        return fail(kDarwinErrnoEfault);
    }
    // Little-endian { iov_base, iov_len } fields of the vector at index.
    const auto field = [&](std::size_t index, std::size_t offset) {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
            value |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(
                         vectors[index * kDarwinIovecSize + offset + i]))
                     << (8U * i);
        }
        return value;
    };

    constexpr auto ssize_max =
        static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    std::uint64_t total = 0;
    for (std::size_t index = 0; index < count; ++index) {
        const std::uint64_t length = field(index, 8U);
        if (length > ssize_max - total) {
            return fail(kDarwinErrnoEinval);
        }
        total += length;
    }

    if (fd < 0) {
        return fail(kDarwinErrnoEbadf);
    }
    const HostWriteResult probe = host.write(fd, std::span<const std::byte>{});
    if (probe.bytes_written != 0U) {
        return contract_violation();
    }
    if (!probe) {
        return fail(probe.error);
    }

    std::uint64_t total_written = 0;
    const auto stop = [&](std::uint32_t error) {
        if (total_written == 0U) {
            set_error(state, error);
        } else {
            set_success(state, total_written);
        }
        return finish();
    };
    std::array<std::byte, kIoChunkSize> chunk{};
    for (std::size_t index = 0; index < count; ++index) {
        std::uint64_t guest_address = field(index, 0U);
        std::uint64_t remaining = field(index, 8U);
        while (remaining != 0U) {
            const auto requested = static_cast<std::size_t>(
                std::min<std::uint64_t>(remaining, chunk.size()));
            if (!address_space.read(guest_address, std::span<std::byte>(chunk.data(), requested))) {
                return stop(kDarwinErrnoEfault);
            }
            const HostWriteResult written = host.write(
                fd, std::span<const std::byte>(chunk.data(), requested));
            if (!written) {
                return stop(written.error);
            }
            if (written.bytes_written > requested) {
                return contract_violation();
            }
            total_written += written.bytes_written;
            if (written.bytes_written != requested) {
                set_success(state, total_written);
                return finish();
            }
            remaining -= requested;
            if (remaining != 0U &&
                guest_address > std::numeric_limits<std::uint64_t>::max() - requested) {
                return stop(kDarwinErrnoEfault);
            }
            guest_address += requested;
        }
    }
    set_success(state, total_written);
    return finish();
}

// XNU bsd/kern/sys_generic.c: readv_nocancel rejects iovcnt outside
// [1, UIO_MAXIOV] (EINVAL), copies the whole iovec array in (EFAULT) and
// rejects any iov_len or running total above SSIZE_MAX (EINVAL), all before
// rd_uio resolves the descriptor (EBADF) through a zero-length host read.
// As in this dispatcher's read(2), exactly one bounded host read then fills
// the vectors in order and never blocks again to fill them all. Empty
// vectors are skipped without touching their bases. Destinations are probed
// first and the read is limited to the leading vectors that can receive it,
// so host input is never consumed and then dropped; EFAULT is reported only
// when the first nonempty vector cannot receive a byte.
[[nodiscard]] SyscallDispatchResult dispatch_readv(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    static_assert(kDarwinIovecSize == 16U, "LP64 struct iovec is 16 bytes");
    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto fail = [&](std::uint32_t error) {
        set_error(state, error);
        return finish();
    };
    const auto contract_violation = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::host_contract_violation,
            SyscallAction::resume, syscall_number, 0};
    };

    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    const std::uint64_t vector_address = state.x[1];
    const auto count = static_cast<std::uint32_t>(state.x[2]);
    if (count == 0U || count > kDarwinIovMax) {
        return fail(kDarwinErrnoEinval);
    }

    std::array<std::byte, kDarwinIovMax * kDarwinIovecSize> vectors{};
    const std::size_t vector_bytes = static_cast<std::size_t>(count) * kDarwinIovecSize;
    if (!address_space.read(vector_address, std::span<std::byte>(vectors.data(), vector_bytes))) {
        return fail(kDarwinErrnoEfault);
    }
    // Little-endian { iov_base, iov_len } fields of the vector at index.
    const auto field = [&](std::size_t index, std::size_t offset) {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
            value |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(
                         vectors[index * kDarwinIovecSize + offset + i]))
                     << (8U * i);
        }
        return value;
    };

    constexpr auto ssize_max =
        static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
    std::uint64_t total = 0;
    for (std::size_t index = 0; index < count; ++index) {
        const std::uint64_t length = field(index, 8U);
        if (length > ssize_max - total) {
            return fail(kDarwinErrnoEinval);
        }
        total += length;
    }

    if (fd < 0) {
        return fail(kDarwinErrnoEbadf);
    }
    const HostReadResult probe = host.read(fd, std::span<std::byte>{});
    if (probe.bytes_read != 0U) {
        return contract_violation();
    }
    if (!probe) {
        return fail(probe.error);
    }

    // Bound the single host read by the chunk size and by the leading
    // nonempty vectors whose destinations can receive it.
    std::size_t requested = 0;
    for (std::size_t index = 0; index < count && requested < kIoChunkSize; ++index) {
        const std::uint64_t length = field(index, 8U);
        if (length == 0U) {
            continue;
        }
        const auto piece = static_cast<std::size_t>(
            std::min<std::uint64_t>(length, kIoChunkSize - requested));
        if (!address_space.probe_write(field(index, 0U), piece)) {
            break;
        }
        requested += piece;
    }
    if (requested == 0U) {
        if (total != 0U) {
            return fail(kDarwinErrnoEfault);
        }
        set_success(state, 0U);
        return finish();
    }

    std::array<std::byte, kIoChunkSize> chunk{};
    const HostReadResult host_result = host.read(
        fd, std::span<std::byte>(chunk.data(), requested));
    if (!host_result) {
        return fail(host_result.error);
    }
    if (host_result.bytes_read > requested) {
        return contract_violation();
    }
    const auto received = static_cast<std::size_t>(host_result.bytes_read);
    std::size_t delivered = 0;
    for (std::size_t index = 0; index < count && delivered < received; ++index) {
        const auto piece = static_cast<std::size_t>(
            std::min<std::uint64_t>(field(index, 8U), received - delivered));
        if (piece != 0U &&
            !address_space.write(field(index, 0U),
                                 std::span<const std::byte>(chunk.data() + delivered, piece))) {
            return fail(kDarwinErrnoEfault);
        }
        delivered += piece;
    }
    set_success(state, host_result.bytes_read);
    return finish();
}

// XNU bsd/kern/sys_generic.c: read_nocancel resolves the descriptor (EBADF)
// before dofileread rejects nbyte > INT_MAX (EINVAL) or copyout faults
// (EFAULT). A read may legally return fewer bytes than requested, so issue
// exactly one bounded host read and never block again to fill the buffer.
// The destination is probed first, so host input is never consumed and then
// dropped because the guest buffer cannot receive it.
[[nodiscard]] SyscallDispatchResult dispatch_read(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto contract_violation = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::host_contract_violation,
            SyscallAction::resume, syscall_number, 0};
    };

    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    const std::uint64_t guest_address = state.x[1];
    const std::uint64_t nbyte = state.x[2];

    // A zero-length host read validates the descriptor without consuming
    // input; a bad descriptor wins over any later argument error.
    const auto check_descriptor =
        [&](std::uint32_t fallback_error) -> SyscallDispatchResult {
        const HostReadResult probe = host.read(fd, std::span<std::byte>{});
        if (probe.bytes_read != 0U) {
            return contract_violation();
        }
        if (!probe) {
            set_error(state, probe.error);
        } else if (fallback_error != 0U) {
            set_error(state, fallback_error);
        } else {
            set_success(state, 0U);
        }
        return finish();
    };

    if (nbyte == 0U) {
        return check_descriptor(0U);
    }
    if (nbyte > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) {
        return check_descriptor(kDarwinErrnoEinval);
    }
    const auto requested = static_cast<std::size_t>(
        std::min<std::uint64_t>(nbyte, kIoChunkSize));
    if (!address_space.probe_write(guest_address, requested)) {
        return check_descriptor(kDarwinErrnoEfault);
    }

    std::array<std::byte, kIoChunkSize> chunk{};
    const HostReadResult host_result = host.read(
        fd, std::span<std::byte>(chunk.data(), requested));
    if (!host_result) {
        set_error(state, host_result.error);
        return finish();
    }
    if (host_result.bytes_read > requested) {
        return contract_violation();
    }
    const auto received = static_cast<std::size_t>(host_result.bytes_read);
    if (received != 0U &&
        !address_space.write(guest_address,
                             std::span<const std::byte>(chunk.data(), received))) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }
    set_success(state, host_result.bytes_read);
    return finish();
}

// XNU bsd/kern/sys_generic.c: pread_nocancel enters read_internal, which
// rejects nbyte > INT_MAX (EINVAL) before preparefileread resolves the
// descriptor (EBADF, also when it is not open for reading) and
// valid_for_random_access rejects a pipe, socket or FIFO (ESPIPE) or a
// terminal (ENXIO). vn_read_common in bsd/vfs/vfs_vnops.c then rejects a
// negative offset except on a character device (EINVAL) and shortens a read
// that would pass INT64_MAX, so at INT64_MAX itself nothing is transferred.
// These checks run even for a zero-length read. As in this dispatcher's
// read(2), one bounded host read fills a destination that was probed first,
// so device input is never consumed and then dropped. The descriptor's file
// offset never moves.
[[nodiscard]] SyscallDispatchResult dispatch_pread(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto contract_violation = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::host_contract_violation,
            SyscallAction::resume, syscall_number, 0};
    };

    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    const std::uint64_t guest_address = state.x[1];
    const std::uint64_t nbyte = state.x[2];
    const auto offset = static_cast<std::int64_t>(state.x[3]);

    if (nbyte > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    const HostRandomAccessResult descriptor = host.random_access_status(fd, false);
    if (!descriptor) {
        set_error(state, descriptor.error);
        return finish();
    }
    if (offset < 0 && !descriptor.character_device) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }

    // Clip the transfer so it never passes INT64_MAX. A negative offset is
    // only reachable on a character device, where no clipping applies.
    std::uint64_t length = nbyte;
    if (offset >= 0) {
        const auto room = static_cast<std::uint64_t>(
            std::numeric_limits<std::int64_t>::max() - offset);
        length = std::min(length, room);
    }
    if (length == 0U) {
        set_success(state, 0U);
        return finish();
    }

    const auto requested = static_cast<std::size_t>(
        std::min<std::uint64_t>(length, kIoChunkSize));
    if (!address_space.probe_write(guest_address, requested)) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }

    std::array<std::byte, kIoChunkSize> chunk{};
    const HostReadResult host_result = host.read_at(
        fd, std::span<std::byte>(chunk.data(), requested), offset);
    if (!host_result) {
        set_error(state, host_result.error);
        return finish();
    }
    if (host_result.bytes_read > requested) {
        return contract_violation();
    }
    const auto received = static_cast<std::size_t>(host_result.bytes_read);
    if (received != 0U &&
        !address_space.write(guest_address,
                             std::span<const std::byte>(chunk.data(), received))) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }
    set_success(state, host_result.bytes_read);
    return finish();
}

// XNU bsd/kern/sys_generic.c: pwrite_nocancel rejects an offset of exactly
// -1 (EINVAL) before write_internal rejects nbyte > INT_MAX (EINVAL),
// preparefilewrite resolves the descriptor (EBADF, also when it is not open
// for writing) and valid_for_random_access rejects a pipe, socket or FIFO
// (ESPIPE) or a terminal (ENXIO). vn_write in bsd/vfs/vfs_vnops.c then
// ignores O_APPEND, rejects a negative offset except on a character device
// (EINVAL), fails outright at INT64_MAX (EFBIG) and shortens a write that
// would pass INT64_MAX. These checks run even for a zero-length write. As in
// this dispatcher's write(2), bounded chunks reach the host in order, a
// short host write ends the call, and a later fault or host error reports
// the bytes already written; an error is reported only when none were. The
// descriptor's file offset never moves.
[[nodiscard]] SyscallDispatchResult dispatch_pwrite(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto contract_violation = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::host_contract_violation,
            SyscallAction::resume, syscall_number, 0};
    };

    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    std::uint64_t guest_address = state.x[1];
    const std::uint64_t nbyte = state.x[2];
    const auto offset = static_cast<std::int64_t>(state.x[3]);
    constexpr std::int64_t kMaxOffset = std::numeric_limits<std::int64_t>::max();

    if (offset == -1) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    if (nbyte > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    const HostRandomAccessResult descriptor = host.random_access_status(fd, true);
    if (!descriptor) {
        set_error(state, descriptor.error);
        return finish();
    }
    if (offset < 0 && !descriptor.character_device) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    if (offset == kMaxOffset) {
        set_error(state, kDarwinErrnoEfbig);
        return finish();
    }

    // Clip the transfer so it never passes INT64_MAX. A negative offset is
    // only reachable on a character device, where nbyte <= INT_MAX keeps
    // every chunk's offset representable.
    std::uint64_t remaining = nbyte;
    if (offset >= 0) {
        remaining = std::min(remaining, static_cast<std::uint64_t>(kMaxOffset - offset));
    }

    std::int64_t position = offset;
    std::uint64_t total_written = 0;
    std::array<std::byte, kIoChunkSize> chunk{};
    const auto finish_partial = [&](std::uint32_t error) {
        if (total_written == 0U) {
            set_error(state, error);
        } else {
            set_success(state, total_written);
        }
        return finish();
    };

    while (remaining != 0U) {
        const auto requested = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining, chunk.size()));
        if (!address_space.read(guest_address,
                                std::span<std::byte>(chunk.data(), requested))) {
            return finish_partial(kDarwinErrnoEfault);
        }
        const HostWriteResult host_result = host.write_at(
            fd, std::span<const std::byte>(chunk.data(), requested), position);
        if (!host_result) {
            return finish_partial(host_result.error);
        }
        if (host_result.bytes_written > requested) {
            return contract_violation();
        }
        total_written += host_result.bytes_written;
        if (host_result.bytes_written != requested ||
            guest_address > std::numeric_limits<std::uint64_t>::max() - requested) {
            break;
        }
        guest_address += requested;
        position += static_cast<std::int64_t>(requested);
        remaining -= requested;
    }

    set_success(state, total_written);
    return finish();
}

// Bounded anonymous mappings, private file snapshots and retained shared data.
// XNU treats non-fixed addr as a start hint. A prepared address space makes
// fixed replacement atomic. Shared backing is supplied by the host adapter;
// executable/code-signing policy remains separate.
[[nodiscard]] SyscallDispatchResult dispatch_mmap(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    const auto reject = [&](std::uint32_t error) {
        set_error(state, error);
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto contract_violation = [&]() {
        return SyscallDispatchResult{SyscallDispatchError::host_contract_violation, SyscallAction::resume, syscall_number, 0};
    };

    constexpr std::uint64_t page_size = GuestAddressSpace::kPageSize;
    constexpr std::uint64_t allocation_base = 0x2000000000ULL;
    constexpr std::uint64_t max_allocation_size = 256ULL * 1024ULL * 1024ULL;
    constexpr std::size_t max_mappings = 4096;
    constexpr std::uint32_t prot_mask = 7U;
    constexpr std::uint32_t valid_flags =
        kDarwinMapPrivate | kDarwinMapFixed | kDarwinMapJit |
        kDarwinMapAnonymous | kDarwinMapUnix03 | kDarwinMapShared;

    const std::uint64_t length = state.x[1];
    const std::uint32_t prot = static_cast<std::uint32_t>(state.x[2]);
    const std::uint32_t flags = static_cast<std::uint32_t>(state.x[3]);
    const std::int32_t fd = static_cast<std::int32_t>(
        static_cast<std::uint32_t>(state.x[4]));
    const std::uint64_t position = state.x[5];
    const bool anonymous = (flags & kDarwinMapAnonymous) != 0;
    const bool fixed = (flags & kDarwinMapFixed) != 0;
    const bool shared = (flags & kDarwinMapShared) != 0;

    if (length == 0 || (flags & ~valid_flags) != 0 || (prot & ~prot_mask) != 0 ||
        ((flags & kDarwinMapUnix03) != 0 && (flags & (kDarwinMapPrivate | kDarwinMapShared)) == 0)) {
        return reject(kDarwinErrnoEinval);
    }
    if (!anonymous && (position > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
        length > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) - position ||
        ((flags & kDarwinMapUnix03) != 0 && position % page_size != 0))) {
        return reject(kDarwinErrnoEinval);
    }
    const std::uint64_t page_offset = anonymous ? 0 : position % page_size;
    if (length > std::numeric_limits<std::uint64_t>::max() - page_offset ||
        length + page_offset > std::numeric_limits<std::uint64_t>::max() - (page_size - 1U)) {
        return reject(kDarwinErrnoEinval);
    }
    const std::uint64_t rounded_size =
        (length + page_offset + page_size - 1U) & ~(page_size - 1U);
    if (rounded_size > max_allocation_size) {
        return reject(kDarwinErrnoEnomem);
    }
    const auto hint = state.x[0];
    if (fixed && (hint < page_offset || (hint - page_offset) % page_size != 0 ||
                  hint - page_offset > std::numeric_limits<std::uint64_t>::max() - rounded_size)) {
        return reject(kDarwinErrnoEinval);
    }

    // XNU chooses sharing whenever MAP_SHARED is set, even with MAP_PRIVATE.
    // Without MAP_UNIX03 a missing sharing flag defaults to a private map.
    if ((flags & kDarwinMapJit) != 0 || (prot & 4U) != 0U ||
        (anonymous && (shared || fd != -1 || position != 0U))) {
        return reject(kDarwinErrnoEnosys);
    }
    const std::uint64_t file_base = position - page_offset;
    std::uint64_t data_size = 0;
    std::uint64_t backed_size = rounded_size;
    Protection maximum_protection = Protection::read | Protection::write;
    if (!anonymous) {
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        const auto descriptor = host.descriptor_flags(fd);
        if (!descriptor) return reject(descriptor.error);
        const auto status = host.file_mapping_status(fd);
        if (!status) return reject(status.error);
        const auto kind = status.status.mode & kDarwinModeTypeMask;
        if (kind == kDarwinModeCharDevice) return reject(19); // XNU ENODEV for unsupported device mappings.
        if (kind != kDarwinModeRegular) return reject(kDarwinErrnoEinval);
        const auto access = descriptor.status_flags & kDarwinOpenAccessMode;
        if (access == kDarwinOpenAccessMode || status.status.size < 0) return contract_violation();
        if (access == kDarwinOpenWriteOnly) return reject(kDarwinErrnoEacces);
        if (shared && access != kDarwinOpenReadWrite) {
            if ((prot & 2U) != 0) return reject(kDarwinErrnoEacces);
            maximum_protection = Protection::read;
        }
        const auto random = host.random_access_status(fd, false);
        if (!random) return reject(random.error);
        if (random.character_device) return contract_violation();
        if (!shared) {
            const auto file_size = static_cast<std::uint64_t>(status.status.size);
            data_size = file_size <= file_base ? 0 : std::min(rounded_size, file_size - file_base);
            backed_size = data_size == 0 ? 0 : (data_size + page_size - 1U) & ~(page_size - 1U);
        }
    }
    const auto mappings = address_space.mappings();
    const std::size_t regions = (backed_size != 0 ? 1U : 0U) + (backed_size < rounded_size ? 1U : 0U);

    // Scan a finite snapshot of existing mappings to find a full hole.
    // Preserve caller-owned images and PAGEZERO without touching host VM.
    const auto free_region = [&](std::uint64_t start) -> std::optional<std::uint64_t> {
        std::uint64_t candidate = start;
        for (const Mapping& mapped : mappings) {
            const std::uint64_t end = mapped.base + mapped.size;
            if (end <= candidate) {
                continue;
            }
            if (mapped.base > candidate &&
                mapped.base - candidate >= rounded_size) {
                return candidate;
            }
            candidate = end;
            if (candidate > std::numeric_limits<std::uint64_t>::max() - rounded_size) {
                return std::nullopt;
            }
        }
        if (candidate > std::numeric_limits<std::uint64_t>::max() - rounded_size) {
            return std::nullopt;
        }
        return candidate;
    };

    std::optional<std::uint64_t> address;
    if (fixed) {
        address = hint - page_offset;
    } else {
        const std::uint64_t start =
            hint == 0U || hint > std::numeric_limits<std::uint64_t>::max() - (page_size - 1U)
                ? allocation_base : (hint + page_size - 1U) & ~(page_size - 1U);
        address = free_region(start);
        if (!address.has_value() && start != allocation_base) address = free_region(allocation_base);
    }
    if (!address.has_value()) {
        return reject(kDarwinErrnoEnomem);
    }
    std::size_t retained = mappings.size();
    if (fixed) {
        retained = 0;
        const auto end = *address + rounded_size;
        for (const auto& mapping : mappings) {
            const auto last = mapping.base + mapping.size;
            if (last <= *address || mapping.base >= end) ++retained;
            else {
                if (mapping.base < *address) ++retained;
                if (last > end) ++retained;
            }
        }
    }
    if (retained > max_mappings - regions) return reject(kDarwinErrnoEnomem);

    Protection protection = Protection::none;
    // ARM64 Darwin implies read permission for writable mappings.
    if ((prot & 3U) != 0U) {
        protection = protection | Protection::read;
    }
    if ((prot & 2U) != 0U) {
        protection = protection | Protection::write;
    }
    try {
        GuestAddressSpace prepared;
        const auto map_region = [&](std::uint64_t base, std::uint64_t size, bool available) {
            return size == 0 || static_cast<bool>(prepared.map(
                base, size, protection, maximum_protection, available,
                anonymous ? MappingSource::anonymous : MappingSource::file_snapshot));
        };
        if (shared) {
            auto backing = host.shared_file_mapping(fd);
            if (!backing) return reject(backing.error);
            if (!backing.backing) return contract_violation();
            if (!prepared.map_backed(*address, rounded_size, protection, maximum_protection,
                                     std::move(backing.backing), file_base)) return reject(kDarwinErrnoEnomem);
        } else {
            if (!map_region(*address, backed_size, true) ||
                !map_region(*address + backed_size, rounded_size - backed_size, false)) {
                return reject(kDarwinErrnoEnomem);
            }
        }
        if (data_size != 0) {
            std::array<std::byte, kIoChunkSize> chunk{};
            std::uint64_t copied = 0;
            while (copied < data_size) {
                const auto requested = static_cast<std::size_t>(std::min<std::uint64_t>(data_size - copied, chunk.size()));
                const auto read = host.read_at(fd, std::span{chunk}.first(requested), static_cast<std::int64_t>(file_base + copied));
                if (!read) {
                    return reject(read.error);
                }
                if (read.bytes_read > requested) {
                    return contract_violation();
                }
                if (read.bytes_read == 0) {
                    return reject(kDarwinErrnoEio);
                }
                if (!prepared.load_bytes(*address + copied, std::span{chunk}.first(static_cast<std::size_t>(read.bytes_read)))) {
                    return reject(kDarwinErrnoEio);
                }
                copied += read.bytes_read;
            }
        }
        if (!address_space.install_range(*address, rounded_size, std::move(prepared), fixed)) {
            return reject(kDarwinErrnoEnomem);
        }
    } catch (const std::bad_alloc&) {
        return reject(kDarwinErrnoEnomem);
    }

    set_success(state, *address + page_offset);
    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
}

[[nodiscard]] SyscallDispatchResult dispatch_msync(
    CpuState& state, GuestAddressSpace& address_space, std::uint64_t number) {
    // XNU msync_sanitize / msync_nocancel: an aligned nonempty range,
    // implicit synchronous mode, unknown flag bits ignored, and ENOMEM
    // for mapped-range holes. No read/write permission is required.
    const auto finish = [&](std::uint32_t error) {
        if (error != 0) set_error(state, error);
        else set_success(state, 0);
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    constexpr auto page = GuestAddressSpace::kPageSize;
    const auto address = state.x[0], length = state.x[1];
    const auto flags = static_cast<std::uint32_t>(state.x[2]);
    if (length == 0 || address % page != 0 || length > std::numeric_limits<std::uint64_t>::max() - (page - 1)) {
        return finish(kDarwinErrnoEinval);
    }
    const auto size = (length + page - 1) & ~(page - 1);
    if (size > std::numeric_limits<std::uint64_t>::max() - address) return finish(kDarwinErrnoEinval);
    if ((flags & (kDarwinMsAsync | kDarwinMsSync)) == (kDarwinMsAsync | kDarwinMsSync)) {
        return finish(kDarwinErrnoEinval);
    }
    // XNU's discard/deactivate modes take precedence over ordinary writeback.
    const auto result = (flags & (kDarwinMsKillPages | kDarwinMsDeactivate)) != 0
        ? address_space.advise_range(address, size,
            (flags & kDarwinMsKillPages) != 0 ? MemoryAdvice::free : MemoryAdvice::dont_need)
        : address_space.sync_range(address, size, (flags & kDarwinMsAsync) == 0,
                                    (flags & kDarwinMsInvalidate) != 0);
    return finish(result ? 0U : result.error == VmError::unmapped ? kDarwinErrnoEnomem : kDarwinErrnoEio);
}

struct RoundedMemoryRange {
    std::uint64_t base{}, size{};
};

// XNU advice/query sanitizers round the start down and the end up. Unlike
// mprotect/msync, these entry points accept an unaligned start and zero size.
[[nodiscard]] std::optional<RoundedMemoryRange> memory_page_range(std::uint64_t address, std::uint64_t length) {
    constexpr auto mask = GuestAddressSpace::kPageSize - 1;
    const auto base = address & ~mask;
    if (length == 0) return RoundedMemoryRange{base, 0};
    if (length > std::numeric_limits<std::uint64_t>::max() - address) return std::nullopt;
    const auto end = address + length;
    if (end > std::numeric_limits<std::uint64_t>::max() - mask) return std::nullopt;
    return RoundedMemoryRange{base, ((end + mask) & ~mask) - base};
}

[[nodiscard]] SyscallDispatchResult dispatch_madvise(
    CpuState& state, GuestAddressSpace& address_space, std::uint64_t number) {
    const auto finish = [&](std::uint32_t error) {
        if (error != 0) set_error(state, error);
        else set_success(state, 0);
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    const auto range = memory_page_range(state.x[0], state.x[1]);
    if (!range) return finish(kDarwinErrnoEinval);
    MemoryAdvice advice;
    switch (static_cast<std::uint32_t>(state.x[2])) {
    case kDarwinMadvNormal: advice = MemoryAdvice::normal; break;
    case kDarwinMadvRandom: advice = MemoryAdvice::random; break;
    case kDarwinMadvSequential: advice = MemoryAdvice::sequential; break;
    case kDarwinMadvWillNeed: advice = MemoryAdvice::will_need; break;
    case kDarwinMadvDontNeed: advice = MemoryAdvice::dont_need; break;
    case kDarwinMadvFree: advice = MemoryAdvice::free; break;
    case kDarwinMadvFreeReusable: advice = MemoryAdvice::reusable; break;
    case kDarwinMadvFreeReuse: advice = MemoryAdvice::reuse; break;
    case kDarwinMadvCanReuse: advice = MemoryAdvice::can_reuse; break;
    case kDarwinMadvZero: advice = MemoryAdvice::zero; break;
    case kDarwinMadvZeroWiredPages:
    case kDarwinMadvPageout: return finish(kDarwinErrnoEnotsup);
    default: return finish(kDarwinErrnoEinval);
    }
    // ARM64 XNU explicitly rejects freeing a nonempty range in page zero.
    if (range->base == 0 && range->size != 0 &&
        (advice == MemoryAdvice::free || advice == MemoryAdvice::reusable)) return finish(kDarwinErrnoEinval);
    try {
        const auto result = address_space.advise_range(range->base, range->size, advice);
        return finish(result ? 0U : result.error == VmError::protection ? kDarwinErrnoEperm :
                      result.error == VmError::not_supported ? kDarwinErrnoEnotsup :
                      result.error == VmError::resource_exhausted ? kDarwinErrnoEnomem : kDarwinErrnoEinval);
    } catch (const std::bad_alloc&) {
        return finish(kDarwinErrnoEnomem);
    }
}

[[nodiscard]] SyscallDispatchResult dispatch_mincore(
    CpuState& state, GuestAddressSpace& address_space, std::uint64_t number) {
    const auto finish = [&](std::uint32_t error) {
        if (error != 0) set_error(state, error);
        else set_success(state, 0);
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    const auto range = memory_page_range(state.x[0], state.x[1]);
    if (!range) return finish(kDarwinErrnoEinval);
    if (range->size == 0) return finish(0);
    const auto count = range->size / GuestAddressSpace::kPageSize;
    if (count > kDarwinMincoreMaxPages) return finish(kDarwinErrnoEnomem);
    const auto output = state.x[2];
    if (!address_space.probe_write(output, static_cast<std::size_t>(count))) return finish(kDarwinErrnoEfault);
    std::array<std::byte, kDarwinMincoreMaxPages> bytes{};
    for (std::size_t i = 0; i < count; ++i) {
        const auto page = address_space.page_status(range->base + i * GuestAddressSpace::kPageSize);
        // vm_map_page_range_info_internal returns an empty disposition for
        // holes. XNU mincore reports that as ANONYMOUS, not an ENOMEM error.
        const auto flags = (page.resident ? kDarwinMincoreIncore : 0) |
                           (page.referenced ? kDarwinMincoreReferenced : 0) |
                           (page.modified ? kDarwinMincoreModified : 0) |
                           (page.copied ? kDarwinMincoreCopied : 0) |
                           (page.external ? 0 : kDarwinMincoreAnonymous);
        bytes[i] = static_cast<std::byte>(flags);
    }
    return finish(address_space.write(output, std::span{bytes}.first(static_cast<std::size_t>(count)))
                      ? 0U : kDarwinErrnoEfault);
}

[[nodiscard]] SyscallDispatchResult dispatch_mprotect(
    CpuState& state,
    GuestAddressSpace& address_space,
    std::uint64_t syscall_number) {

    // XNU bsd/kern/kern_mman.c: mprotect_sanitize checks alignment and
    // rounded range; mach_vm_protect returns ENOMEM for unmapped gaps and
    // EACCES when requested permissions exceed maximum map protections.
    const auto reject = [&](std::uint32_t error) {
        set_error(state, error);
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    constexpr std::uint64_t page_size = GuestAddressSpace::kPageSize;
    const std::uint64_t address = state.x[0];
    const std::uint64_t length = state.x[1];
    // XNU's BSD protection sanitizer masks unknown bits.
    const std::uint32_t bits = static_cast<std::uint32_t>(state.x[2]) & 7U;
    if ((address % page_size) != 0U ||
        length > std::numeric_limits<std::uint64_t>::max() - (page_size - 1U)) {
        return reject(kDarwinErrnoEinval);
    }
    if (length == 0) {
        // XNU explicitly allows SIZE_ZERO_FALLTHROUGH.
        set_success(state, 0);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    const std::uint64_t rounded_size =
        (length + page_size - 1U) & ~(page_size - 1U);
    if (rounded_size > std::numeric_limits<std::uint64_t>::max() - address) {
        return reject(kDarwinErrnoEinval);
    }

    Protection protection = Protection::none;
    if ((bits & 1U) != 0U) {
        protection = protection | Protection::read;
    }
    if ((bits & 2U) != 0U) {
        protection = protection | Protection::write;
    }
    if ((bits & 4U) != 0U) {
        protection = protection | Protection::execute;
    }

    const VmResult result = address_space.protect_range(
        address, rounded_size, protection);
    if (!result) {
        return reject(result.error == VmError::unmapped ? kDarwinErrnoEnomem :
                      result.error == VmError::protection ? kDarwinErrnoEacces :
                      kDarwinErrnoEinval);
    }
    set_success(state, 0);
    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
}

[[nodiscard]] SyscallDispatchResult dispatch_munmap(
    CpuState& state,
    GuestAddressSpace& address_space,
    std::uint64_t syscall_number) {

    // XNU bsd/kern/kern_mman.c: munmap validates page alignment, nonzero
    // length and arithmetic range before calling mach_vm_deallocate().
    // mach_vm_deallocate rounds the length to the task's page size.
    const std::uint64_t base = state.x[0];
    const std::uint64_t size = state.x[1];
    constexpr std::uint64_t page_size = GuestAddressSpace::kPageSize;
    const std::uint64_t remainder = size % page_size;

    if ((base % page_size) != 0 || size == 0 ||
        size > std::numeric_limits<std::uint64_t>::max() - base) {
        set_error(state, kDarwinErrnoEinval);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }

    const std::uint64_t padding = remainder == 0 ? 0 : page_size - remainder;
    if (size > std::numeric_limits<std::uint64_t>::max() - padding) {
        set_error(state, kDarwinErrnoEinval);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    const std::uint64_t rounded_size = size + padding;
    if (rounded_size > std::numeric_limits<std::uint64_t>::max() - base ||
        !address_space.unmap_range(base, rounded_size)) {
        set_error(state, kDarwinErrnoEinval);
    } else {
        set_success(state, 0);
    }
    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
}

// Apple libpthread/kern/kern_internal.h: fixed, packed 56-byte record.
// Extract little-endian input fields after the copyin and size-version check.
[[nodiscard]] std::uint64_t pthread_record_u64(
    const std::array<std::byte, 56>& bytes, std::size_t offset) noexcept {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        value |= static_cast<std::uint64_t>(
            std::to_integer<unsigned char>(bytes[offset + i])) << (i * 8U);
    }
    return value;
}

[[nodiscard]] std::uint32_t pthread_record_u32(
    const std::array<std::byte, 56>& bytes, std::size_t offset) noexcept {
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4U; ++i) {
        value |= static_cast<std::uint32_t>(
            std::to_integer<unsigned char>(bytes[offset + i])) << (i * 8U);
    }
    return value;
}

// Preflight *never* commits registration or edits guest bytes. A valid
// request still returns ENOSYS instead of pretending support for pthread
// creation, registration copyout, workqueue scheduling, or QoS policies.
[[nodiscard]] SyscallDispatchResult dispatch_bsdthread_register_preflight(
    CpuState& state,
    GuestAddressSpace& address_space,
    const MachContext& context,
    std::uint64_t syscall_number) {
    const auto reject = [&](std::uint32_t error) {
        set_error(state, error);
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto pthread_size = static_cast<std::int32_t>(
        static_cast<std::uint32_t>(state.x[2]));
    if (pthread_size < 0 || pthread_size > 64 * 1024) {
        return reject(kDarwinErrnoEinval);
    }
    PthreadRegistrationPreflight candidate{};
    candidate.threadstart = state.x[0];
    candidate.wqthread = state.x[1];
    candidate.pthread_size = static_cast<std::uint32_t>(pthread_size);
    const std::uint64_t data_address = state.x[3];
    const std::uint64_t data_size = state.x[4];
    if (data_address != 0U) {
        if (data_size < sizeof(std::uint64_t)) {
            return reject(kDarwinErrnoEinval);
        }
        std::array<std::byte, 56> record{};
        const std::size_t copied = static_cast<std::size_t>(
            std::min<std::uint64_t>(data_size, record.size()));
        if (!address_space.read(data_address, std::span<std::byte>(record).first(copied))) {
            return reject(kDarwinErrnoEfault);
        }
        if (pthread_record_u64(record, 0U) != data_size) {
            return reject(kDarwinErrnoEinval);
        }
        candidate.record_size = data_size;
        candidate.record_address = data_address;
        candidate.copyout_size = static_cast<std::uint32_t>(copied);
        candidate.dispatch_queue_offset = pthread_record_u64(record, 8U);
        candidate.tsd_offset = pthread_record_u32(record, 24U);
        candidate.return_to_kernel_offset = pthread_record_u32(record, 28U);
        candidate.mach_thread_self_offset = pthread_record_u32(record, 32U);
        candidate.joinable_offset_bits = pthread_record_u32(record, 48U);
        candidate.wq_quantum_expiry_offset = pthread_record_u32(record, 52U);
        candidate.copyout_writable =
            static_cast<bool>(address_space.probe_write(data_address, copied));
    } else {
        candidate.dispatch_queue_offset = state.x[5];
    }
    // Match libpthread's source-observed per-process offsets. Values outside
    // the pthread structure's 64-bit TSD slot are ignored, not accepted.
    constexpr std::uint32_t slot_size = sizeof(std::uint64_t);
    std::uint32_t maximum_offset = 0U;
    if (candidate.pthread_size >= slot_size &&
        candidate.tsd_offset <= candidate.pthread_size - slot_size) {
        maximum_offset = candidate.pthread_size - candidate.tsd_offset - slot_size;
    } else {
        candidate.tsd_offset = 0U;
    }
    if (candidate.dispatch_queue_offset > maximum_offset) {
        candidate.dispatch_queue_offset = 0U;
    }
    if (candidate.return_to_kernel_offset > maximum_offset) {
        candidate.return_to_kernel_offset = 0U;
    }
    if (candidate.mach_thread_self_offset > maximum_offset) {
        candidate.mach_thread_self_offset = 0U;
    }
    if (candidate.wq_quantum_expiry_offset > maximum_offset) {
        candidate.wq_quantum_expiry_offset = 0U;
    }
    // ARM64 bsdthread_create eventually jumps through the registered
    // libpthread startup veneers. Observe whether both targets are aligned
    // and executable in the guest VM, without changing XNU's register-time
    // error ordering or claiming that their instructions are valid.
    // In particular, never dereference a guest entrypoint as host memory.
    const auto executable_entry = [&](std::uint64_t address) {
        if (address == 0U || (address & 3U) != 0U) {
            return false;
        }
        std::array<std::byte, 4> instruction{};
        return static_cast<bool>(address_space.fetch_code(address, instruction));
    };
    candidate.threadstart_executable = executable_entry(candidate.threadstart);
    candidate.wqthread_executable = executable_entry(candidate.wqthread);

    context.observe_pthread_registration_preflight(candidate);
    return reject(kDarwinErrnoEnosys);
}

// XNU bsd/kern/kern_descrip.c: fstat64(fd, ub) resolves the descriptor
// (EBADF) before vn_stat fills the kernel stat and copyout writes the
// 144-byte arm64 struct stat64 (EFAULT); success returns 0 in x0. The host
// reports only guest-visible metadata and the dispatcher encodes the layout
// itself, so no host stat structure reaches the guest. A malformed status is
// a host contract violation and is never copied out. A negative descriptor
// never reaches the host, and the destination is probed before any write.
// stat64(path, ub) shares this encoding after pathname lookup instead.
[[nodiscard]] SyscallDispatchResult dispatch_stat64(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    static_assert(kDarwinStat64Size == 144U, "arm64 struct stat64 is 144 bytes");
    constexpr std::int64_t nanoseconds_per_second = 1000000000;
    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };

    const bool at = syscall_number == kDarwinSysFstatat64;
    const auto at_flags = at ? static_cast<std::uint32_t>(state.x[3]) : 0U;
    if ((at_flags & ~(kDarwinAtSymlinkNofollow | kDarwinAtFdonly)) != 0) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    const std::uint64_t guest_address = state.x[at ? 2 : 1];
    HostStatResult described;
    if (at && (at_flags & kDarwinAtFdonly) != 0) {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        described = fd < 0 ? HostStatResult{{}, kDarwinErrnoEbadf} : host.file_status(fd);
    } else if (at || syscall_number == kDarwinSysStat64 || syscall_number == kDarwinSysLstat64) {
        const auto copied = copy_guest_path(address_space, state.x[at ? 1 : 0]);
        if (copied.error != 0) {
            set_error(state, copied.error);
            return finish();
        }
        described = at ? host.path_status_at(
            static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])), copied.path, at_flags)
            : syscall_number == kDarwinSysLstat64 ? host.link_status(copied.path) : host.path_status(copied.path);
    } else {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
            return finish();
        }
        described = host.file_status(fd);
    }
    if (!described) {
        set_error(state, described.error);
        return finish();
    }

    const HostFileStatus& status = described.status;
    const auto file_type = static_cast<std::uint16_t>(status.mode & kDarwinModeTypeMask);
    const bool known_type =
        file_type == kDarwinModeFifo || file_type == kDarwinModeCharDevice ||
        file_type == kDarwinModeDirectory || file_type == kDarwinModeBlockDevice ||
        file_type == kDarwinModeRegular || file_type == kDarwinModeSymlink ||
        file_type == kDarwinModeSocket;
    const auto valid_time = [&](const DarwinTimespec& stamp) {
        return stamp.nanoseconds >= 0 && stamp.nanoseconds < nanoseconds_per_second;
    };
    if (!known_type || !valid_time(status.access_time) ||
        !valid_time(status.modification_time) || !valid_time(status.change_time) ||
        !valid_time(status.birth_time)) {
        return SyscallDispatchResult{
            SyscallDispatchError::host_contract_violation,
            SyscallAction::resume, syscall_number, 0};
    }

    // Little-endian arm64 layout; unset bytes, including the padding at
    // offset 28, stay zero so no stale staging data reaches the guest.
    std::array<std::byte, kDarwinStat64Size> record{};
    const auto put = [&](std::size_t offset, std::uint64_t value, std::size_t width) {
        for (std::size_t i = 0; i < width; ++i) {
            record[offset + i] = static_cast<std::byte>((value >> (8U * i)) & 0xffU);
        }
    };
    const auto put_time = [&](std::size_t offset, const DarwinTimespec& stamp) {
        put(offset, static_cast<std::uint64_t>(stamp.seconds), 8U);
        put(offset + 8U, static_cast<std::uint64_t>(stamp.nanoseconds), 8U);
    };
    put(0U, static_cast<std::uint32_t>(status.device), 4U);
    put(4U, status.mode, 2U);
    put(6U, status.link_count, 2U);
    put(8U, status.inode, 8U);
    put(16U, status.user_id, 4U);
    put(20U, status.group_id, 4U);
    put(24U, static_cast<std::uint32_t>(status.special_device), 4U);
    put_time(32U, status.access_time);
    put_time(48U, status.modification_time);
    put_time(64U, status.change_time);
    put_time(80U, status.birth_time);
    put(96U, static_cast<std::uint64_t>(status.size), 8U);
    put(104U, static_cast<std::uint64_t>(status.blocks), 8U);
    put(112U, static_cast<std::uint32_t>(status.block_size), 4U);
    put(116U, status.flags, 4U);
    // st_gen (120), st_lspare (124) and st_qspare (128-143) stay zero: XNU's
    // vn_stat withholds st_gen from non-root callers, and the synthetic guest
    // user is never root.

    if (!address_space.probe_write(guest_address, record.size()) ||
        !address_space.write(guest_address, std::span<const std::byte>(record))) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }
    set_success(state, 0U);
    return finish();
}

// XNU bsd/vfs/vfs_syscalls.c: lseek(fd, offset, whence) resolves the
// descriptor first (EBADF), refuses a pipe, socket, FIFO or terminal
// (ESPIPE), and only then checks whence (EINVAL). The new offset uses
// XNU's wrapping off_t arithmetic: a positive request whose result wraps
// negative is EOVERFLOW, and any other negative result is EINVAL except
// on a character device. The host commits nothing until every check
// passes, so a failed lseek never moves the descriptor's offset.
[[nodiscard]] SyscallDispatchResult dispatch_lseek(
    CpuState& state,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    // off_t addition as XNU performs it: two's-complement wrap, never UB.
    const auto wrapping_add = [](std::int64_t lhs, std::int64_t rhs) {
        return static_cast<std::int64_t>(
            static_cast<std::uint64_t>(lhs) + static_cast<std::uint64_t>(rhs));
    };

    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    const auto requested = static_cast<std::int64_t>(state.x[1]);
    const auto whence = static_cast<std::uint32_t>(state.x[2]);
    if (fd < 0) {
        set_error(state, kDarwinErrnoEbadf);
        return finish();
    }
    const HostSeekResult described = host.seek_status(fd);
    if (!described) {
        set_error(state, described.error);
        return finish();
    }
    // A known size is never negative, and only a character device may
    // already sit at a negative offset.
    if ((described.size_error == 0 && described.size < 0) ||
        (described.offset < 0 && !described.character_device)) {
        return SyscallDispatchResult{
            SyscallDispatchError::host_contract_violation,
            SyscallAction::resume, syscall_number, 0};
    }

    std::int64_t offset = requested;
    std::uint32_t error = 0;
    switch (whence) {
    case kDarwinSeekCur:
        offset = wrapping_add(offset, described.offset);
        break;
    case kDarwinSeekEnd:
        if (described.size_error != 0) {
            error = described.size_error;
            break;
        }
        offset = wrapping_add(offset, described.size);
        break;
    case kDarwinSeekSet:
        break;
    case kDarwinSeekHole:
    case kDarwinSeekData:
        // XNU asks the filesystem through VNOP_IOCTL(FSIOC_FIOSEEKHOLE or
        // FSIOC_FIOSEEKDATA). Hole maps are not modeled, so, like a vnode
        // whose filesystem lacks those requests, the query fails with
        // ENOTTY rather than reporting a fabricated hole layout.
        error = kDarwinErrnoEnotty;
        break;
    default:
        error = kDarwinErrnoEinval;
        break;
    }
    if (error == 0) {
        if (requested > 0 && offset < 0) {
            error = kDarwinErrnoEoverflow;
        } else if (offset < 0 && !described.character_device) {
            error = kDarwinErrnoEinval;
        }
    }
    if (error != 0) {
        set_error(state, error);
        return finish();
    }
    const HostSetOffsetResult committed = host.set_offset(fd, offset);
    if (!committed) {
        set_error(state, committed.error);
        return finish();
    }
    set_success(state, static_cast<std::uint64_t>(offset));
    return finish();
}

// XNU bsd/kern/kern_descrip.c: sys_fcntl_nocancel(fd, cmd, arg) resolves fd
// through fp_lookup before it looks at cmd, so a negative or unknown
// descriptor reports EBADF for every command. Only F_DUPFD, F_GETFD,
// F_SETFD, F_GETFL, F_SETFL, F_DUPFD_CLOEXEC, F_SETNOSIGPIPE and
// F_GETNOSIGPIPE are modeled; any other command reports ENOSYS once the
// descriptor resolves, never a fabricated success. The host supplies only
// the descriptor's close-on-exec flag, OFLAGS(f_flag), the open file
// description's FG_NOSIGPIPE flag and the soft RLIMIT_NOFILE limit, applies
// the changes F_SETFD, F_SETFL and F_SETNOSIGPIPE ask for and allocates the
// duplicate F_DUPFD and F_DUPFD_CLOEXEC ask for; the dispatcher validates
// the flags, the limit
// and the duplicate, computes every new flag word and encodes every result
// itself.
[[nodiscard]] SyscallDispatchResult dispatch_fcntl(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    constexpr std::uint32_t reportable_status_flags =
        kDarwinOpenAccessMode | kDarwinOpenNonblock | kDarwinOpenAppend |
        kDarwinOpenAsync | kDarwinOpenFsync | kDarwinOpenDsync;
    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };

    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    const auto command = static_cast<std::uint32_t>(state.x[1]);
    const std::uint64_t argument = state.x[2];
    if (fd < 0) {
        set_error(state, kDarwinErrnoEbadf);
        return finish();
    }
    const HostDescriptorFlagsResult described = host.descriptor_flags(fd);
    if (!described) {
        set_error(state, described.error);
        return finish();
    }
    // OFLAGS(f_flag) always holds exactly one access mode and only FMASK
    // bits; anything else is a host contract violation, never guest data.
    if ((described.status_flags & ~reportable_status_flags) != 0 ||
        (described.status_flags & kDarwinOpenAccessMode) == kDarwinOpenAccessMode) {
        return SyscallDispatchResult{
            SyscallDispatchError::host_contract_violation,
            SyscallAction::resume, syscall_number, 0};
    }

    switch (command) {
    case kDarwinFcntlGetpath: {
        const auto path = host.descriptor_path(fd);
        if (!path) {
            set_error(state, path.error);
            return finish();
        }
        if (path.path.empty() || path.path.front() != '/' || path.path.size() >= kDarwinMaxPathLength ||
            path.path.find('\0') != std::string::npos) {
            return {SyscallDispatchError::host_contract_violation, SyscallAction::resume, syscall_number, 0};
        }
        std::array<std::byte, kDarwinMaxPathLength> encoded{};
        for (std::size_t index = 0; index < path.path.size(); ++index) {
            encoded[index] = static_cast<std::byte>(static_cast<unsigned char>(path.path[index]));
        }
        if (!address_space.write(argument, std::span<const std::byte>(encoded).first(path.path.size() + 1))) {
            set_error(state, kDarwinErrnoEfault);
        } else set_success(state, 0);
        return finish();
    }
    case kDarwinFcntlGetfd:
        set_success(state, described.close_on_exec ? kDarwinFdCloexec : 0U);
        return finish();
    case kDarwinFcntlSetfd: {
        // Only bit 0 of arg (FD_CLOEXEC) is consulted; other bits are ignored.
        const HostSetCloseOnExecResult updated =
            host.set_close_on_exec(fd, (argument & kDarwinFdCloexec) != 0);
        if (!updated) {
            set_error(state, updated.error);
            return finish();
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlGetfl:
        set_success(state, described.status_flags);
        return finish();
    case kDarwinFcntlSetfl: {
        // fp->f_flag &= ~FCNTLFLAGS; fp->f_flag |= FFLAGS((int)arg) & FCNTLFLAGS.
        // Only the int low half of arg is read. FFLAGS adds one, which can
        // carry O_ACCMODE into O_NONBLOCK, unless O_EXEC is set, in which case
        // it clears the access mode bits instead. FCNTLFLAGS bits share their
        // open(2) positions, so the result stays in OFLAGS form and keeps the
        // access mode descriptor_flags reported.
        const auto requested = static_cast<std::uint32_t>(argument);
        const std::uint32_t kernel_flags = (requested & kDarwinOpenExec) != 0
                                               ? (requested & ~kDarwinOpenAccessMode)
                                               : (requested + 1U);
        const std::uint32_t status_flags =
            (described.status_flags & ~kDarwinFcntlSettableFlags) |
            (kernel_flags & kDarwinFcntlSettableFlags);
        const HostSetStatusFlagsResult committed = host.set_status_flags(fd, status_flags);
        if (!committed) {
            set_error(state, committed.error);
            return finish();
        }
        // fo_ioctl(FIONBIO): a failure is reported with f_flag already changed.
        const HostFileModeResult nonblocking =
            host.set_nonblocking_io(fd, (status_flags & kDarwinOpenNonblock) != 0);
        if (!nonblocking) {
            set_error(state, nonblocking.error);
            return finish();
        }
        // fo_ioctl(FIOASYNC): on failure XNU clears FNONBLOCK, returns the file
        // to blocking I/O and reports the FIOASYNC error. Both undo steps
        // ignore their own errors, as XNU's (void)fo_ioctl does.
        const HostFileModeResult asynchronous =
            host.set_async_io(fd, (status_flags & kDarwinOpenAsync) != 0);
        if (!asynchronous) {
            static_cast<void>(host.set_status_flags(fd, status_flags & ~kDarwinOpenNonblock));
            static_cast<void>(host.set_nonblocking_io(fd, false));
            set_error(state, asynchronous.error);
            return finish();
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlDupfd:
    case kDarwinFcntlDupfdCloexec: {
        // newmin = CAST_DOWN_EXPLICIT(int, arg): only the int low half of arg
        // is read. A newmin that is negative, or at or above
        // proc_limitgetcur_nofile(p), is EINVAL; a negative one is rejected
        // before the limit is consulted, as XNU's || short-circuits. The
        // limit is the soft RLIMIT_NOFILE limit capped at the int
        // maxfilesperproc, held to the getrlimit contract exactly as
        // getdtablesize(2) holds it. The modeled maxfilesperproc ceiling is
        // INT_MAX. Guarded descriptors are not
        // modeled, so GUARD_DUP never applies.
        const auto minimum = static_cast<std::int32_t>(static_cast<std::uint32_t>(argument));
        if (minimum < 0) {
            set_error(state, kDarwinErrnoEinval);
            return finish();
        }
        const HostResourceLimitResult current = host.resource_limit(kDarwinRlimitNofile);
        if (!current) {
            set_error(state, current.error);
            return finish();
        }
        if (current.soft_limit > current.hard_limit ||
            current.hard_limit > kDarwinRlimInfinity) {
            return SyscallDispatchResult{
                SyscallDispatchError::host_contract_violation,
                SyscallAction::resume, syscall_number, 0};
        }
        constexpr std::uint64_t kIntMax = 0x7fffffffU;
        const std::uint64_t limit = current.soft_limit < kIntMax ? current.soft_limit : kIntMax;
        if (static_cast<std::uint64_t>(minimum) >= limit) {
            set_error(state, kDarwinErrnoEinval);
            return finish();
        }
        // fdalloc + finishdup: the lowest free descriptor at or above newmin,
        // with its own close-on-exec flag set only for F_DUPFD_CLOEXEC.
        const HostDuplicateResult duplicated =
            host.duplicate_at_least(fd, minimum, command == kDarwinFcntlDupfdCloexec);
        if (!duplicated) {
            set_error(state, duplicated.error);
            return finish();
        }
        // fdalloc never hands out fd itself, a descriptor below newmin or one
        // at or above the limit, so a host success naming one is a host
        // contract violation and never reaches the guest.
        if (duplicated.descriptor < minimum || duplicated.descriptor == fd ||
            static_cast<std::uint64_t>(duplicated.descriptor) >= limit) {
            return SyscallDispatchResult{
                SyscallDispatchError::host_contract_violation,
                SyscallAction::resume, syscall_number, 0};
        }
        set_success(state, static_cast<std::uint64_t>(duplicated.descriptor));
        return finish();
    }
    case kDarwinFcntlSetnosigpipe: {
        // tmp = CAST_DOWN_EXPLICIT(int, arg): only the int low half of arg
        // is read, and any nonzero value sets FG_NOSIGPIPE. Sockets, which
        // keep SO_NOSIGPIPE instead, are not modeled, so the flag always
        // belongs to the open file description and every descriptor naming
        // it sees the change.
        const HostSetNoSigpipeResult updated =
            host.set_no_sigpipe(fd, static_cast<std::uint32_t>(argument) != 0U);
        if (!updated) {
            set_error(state, updated.error);
            return finish();
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlGetnosigpipe: {
        // *retval = (fg_lflags & FG_NOSIGPIPE) ? 1 : 0; arg is ignored.
        const HostNoSigpipeResult current = host.no_sigpipe(fd);
        if (!current) {
            set_error(state, current.error);
            return finish();
        }
        set_success(state, current.no_sigpipe ? 1U : 0U);
        return finish();
    }
    default:
        // Every other command needs descriptor-table or file-description
        // state that is not modeled yet.
        set_error(state, kDarwinErrnoEnosys);
        return finish();
    }
}

// XNU bsd/dev/random/randomdev.c: getentropy(buffer, size) rejects sizes
// above its 256-byte kernel buffer with EINVAL (OpenBSD compatibility),
// fills that buffer from the kernel CSPRNG, then copies it out (EFAULT).
// There is no short count: success returns 0 with every byte written.
// The guest destination is probed first so host entropy is never drawn for
// a buffer that cannot receive it, and the staging copy is scrubbed after.
[[nodiscard]] SyscallDispatchResult dispatch_getentropy(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    constexpr std::size_t max_entropy_size = 256;
    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };

    const std::uint64_t guest_address = state.x[0];
    const std::uint64_t size = state.x[1];
    if (size > max_entropy_size) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    if (size == 0U) {
        // XNU copyout returns success for zero bytes before validating the
        // user address, so even a null buffer succeeds without host entropy.
        set_success(state, 0U);
        return finish();
    }
    const auto requested = static_cast<std::size_t>(size);
    if (!address_space.probe_write(guest_address, requested)) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }

    std::array<std::byte, max_entropy_size> staging{};
    const std::span<std::byte> filled(staging.data(), requested);
    const HostEntropyResult host_result = host.fill_entropy(filled);
    if (!host_result) {
        set_error(state, host_result.error);
    } else if (!address_space.write(guest_address, std::span<const std::byte>(filled))) {
        set_error(state, kDarwinErrnoEfault);
    } else {
        set_success(state, 0U);
    }
    // Volatile stores keep the scrub from being elided as a dead write.
    volatile std::byte* const scrub = staging.data();
    for (std::size_t i = 0; i < staging.size(); ++i) {
        scrub[i] = std::byte{0};
    }
    return finish();
}

// XNU bsd/kern/kern_resource.c: getrlimit(which, rlp) strips
// _RLIMIT_POSIX_FLAG from the u_int which (only w0 counts), reports EINVAL
// for a resource at or above RLIM_NLIMITS, then copies proc_limitget's soft
// and hard limits out as the 16-byte LP64 struct rlimit { rlim_t rlim_cur;
// rlim_t rlim_max; }, or EFAULT. proc_limitget has no side effects, so the
// destination is probed before the host is asked and a bad pointer never
// costs a host query. A host error is reported as is; a soft limit above the
// hard limit, or a hard limit above RLIM_INFINITY, is a host contract
// violation and nothing reaches the guest. Success returns 0 in x0, never a
// limit in registers.
[[nodiscard]] SyscallDispatchResult dispatch_getrlimit(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };

    const std::uint32_t resource =
        static_cast<std::uint32_t>(state.x[0]) & ~kDarwinRlimitPosixFlag;
    const std::uint64_t limit_address = state.x[1];
    if (resource >= kDarwinRlimNlimits) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    if (!address_space.probe_write(limit_address, kDarwinRlimitSize)) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }

    const HostResourceLimitResult limits = host.resource_limit(resource);
    if (!limits) {
        set_error(state, limits.error);
        return finish();
    }
    if (limits.soft_limit > limits.hard_limit ||
        limits.hard_limit > kDarwinRlimInfinity) {
        return SyscallDispatchResult{
            SyscallDispatchError::host_contract_violation,
            SyscallAction::resume, syscall_number, 0};
    }

    // { rlim_t rlim_cur; rlim_t rlim_max; }, each a little-endian uint64.
    std::array<std::byte, kDarwinRlimitSize> limit_record{};
    for (std::size_t i = 0; i < 8U; ++i) {
        limit_record[i] =
            static_cast<std::byte>((limits.soft_limit >> (8U * i)) & 0xffU);
        limit_record[8U + i] =
            static_cast<std::byte>((limits.hard_limit >> (8U * i)) & 0xffU);
    }
    if (!address_space.write(limit_address,
                             std::span<const std::byte>(limit_record))) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }
    set_success(state, 0U);
    return finish();
}

// XNU bsd/kern/kern_resource.c: setrlimit(which, rlp) copies the 16-byte
// LP64 struct rlimit { rlim_t rlim_cur; rlim_t rlim_max; } in first, so a bad
// rlp is EFAULT whatever which is. dosetrlimit then strips
// _RLIMIT_POSIX_FLAG from the u_int which (only w0 counts) and reports
// EINVAL for a resource at or above RLIM_NLIMITS before it snapshots the
// current limits. A new soft limit above the new hard limit is EINVAL;
// otherwise raising either limit above the snapshot's hard limit needs
// suser(), which the synthetic non-root user never passes, so it is EPERM.
// The snapshot comes from the host's resource_limit and is held to the
// getrlimit contract: a host error is reported as is, and an inverted or
// out-of-range snapshot is a host contract violation. Only a request that
// passes every check reaches set_resource_limit, whose error is reported as
// is. Success returns 0 in x0 and nothing is copied back out.
[[nodiscard]] SyscallDispatchResult dispatch_setrlimit(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto fail = [&](std::uint32_t error) {
        set_error(state, error);
        return finish();
    };

    // { rlim_t rlim_cur; rlim_t rlim_max; }, each a little-endian uint64.
    std::array<std::byte, kDarwinRlimitSize> limit_record{};
    if (!address_space.read(state.x[1], std::span<std::byte>(limit_record))) {
        return fail(kDarwinErrnoEfault);
    }
    std::uint64_t new_soft = 0;
    std::uint64_t new_hard = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        new_soft |= static_cast<std::uint64_t>(
                        std::to_integer<unsigned char>(limit_record[i]))
                    << (8U * i);
        new_hard |= static_cast<std::uint64_t>(
                        std::to_integer<unsigned char>(limit_record[8U + i]))
                    << (8U * i);
    }

    const std::uint32_t resource =
        static_cast<std::uint32_t>(state.x[0]) & ~kDarwinRlimitPosixFlag;
    if (resource >= kDarwinRlimNlimits) {
        return fail(kDarwinErrnoEinval);
    }

    const HostResourceLimitResult current = host.resource_limit(resource);
    if (!current) {
        return fail(current.error);
    }
    if (current.soft_limit > current.hard_limit ||
        current.hard_limit > kDarwinRlimInfinity) {
        return SyscallDispatchResult{
            SyscallDispatchError::host_contract_violation,
            SyscallAction::resume, syscall_number, 0};
    }

    if (new_soft > new_hard) {
        return fail(kDarwinErrnoEinval);
    }
    if (new_soft > current.hard_limit || new_hard > current.hard_limit) {
        return fail(kDarwinErrnoEperm);
    }

    const HostSetResourceLimitResult committed =
        host.set_resource_limit(resource, new_soft, new_hard);
    if (!committed) {
        return fail(committed.error);
    }
    set_success(state, 0U);
    return finish();
}

// XNU bsd/kern/kern_descrip.c: sys_getdtablesize(p, uap, retval) always
// succeeds with *retval = proc_limitgetcur_nofile(p), which kern_resource.c
// defines as (int)MIN(proc_limitgetcur(p, RLIMIT_NOFILE), maxfilesperproc):
// the soft RLIMIT_NOFILE limit capped at the int maxfilesperproc. The soft
// limit comes only from the host's resource_limit and is held to the
// getrlimit contract: a host error is reported as is, and an inverted or
// out-of-range snapshot is a host contract violation. The modeled
// kern.maxfilesperproc ceiling is INT_MAX; a soft limit of RLIM_INFINITY
// therefore reports INT_MAX. The result
// is never negative, so its zero and sign extensions into x0 agree. Nothing
// touches guest memory.
[[nodiscard]] SyscallDispatchResult dispatch_getdtablesize(
    CpuState& state,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };

    const HostResourceLimitResult current = host.resource_limit(kDarwinRlimitNofile);
    if (!current) {
        set_error(state, current.error);
        return finish();
    }
    if (current.soft_limit > current.hard_limit ||
        current.hard_limit > kDarwinRlimInfinity) {
        return SyscallDispatchResult{
            SyscallDispatchError::host_contract_violation,
            SyscallAction::resume, syscall_number, 0};
    }

    constexpr std::uint64_t kIntMax = 0x7fffffffU;
    set_success(state, current.soft_limit < kIntMax ? current.soft_limit : kIntMax);
    return finish();
}

// XNU bsd/kern/kern_time.c: gettimeofday(tp, tzp, mach_absolute_time)
// samples the clock only when tp or mach_absolute_time is requested, then
// copies out a 64-bit timeval, timezone and Mach absolute time, in that order.
// A failing copyout returns EFAULT at once while earlier copyouts
// stay visible; success returns 0 in x0, never the time in registers.
// The runtime preserves signed 64-bit wall seconds. Each destination
// is probed before it is written (the timeval before the host clock is even
// read), and the timezone is always UTC without DST, never the host's zone.
[[nodiscard]] SyscallDispatchResult dispatch_gettimeofday(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    constexpr std::size_t timeval_size = 16; // struct user64_timeval
    constexpr std::size_t timezone_size = 8; // struct timezone
    constexpr std::uint32_t microseconds_per_second = 1000000U;
    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto fault = [&]() {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    };

    const std::uint64_t timeval_address = state.x[0];
    const std::uint64_t timezone_address = state.x[1];
    const std::uint64_t absolute_time_address = state.x[2];
    HostWallClockResult now{};
    std::uint64_t absolute_time = 0;
    if (timeval_address != 0U || absolute_time_address != 0U) {
        if (timeval_address != 0U && !address_space.probe_write(timeval_address, timeval_size)) {
            return fault();
        }
        if (absolute_time_address != 0U) {
            const auto sample = host.wall_clock_with_absolute_time();
            now = sample.wall;
            absolute_time = sample.absolute_nanoseconds;
        } else now = host.wall_clock();
        if (!now) {
            set_error(state, now.error);
            return finish();
        }
        if (now.microseconds >= microseconds_per_second) {
            return SyscallDispatchResult{
                SyscallDispatchError::host_contract_violation,
                SyscallAction::resume, syscall_number, 0};
        }
    }
    if (timeval_address != 0U) {
        // { int64 tv_sec; int32 tv_usec; } plus four zeroed padding bytes.
        // Keep all 64 signed tv_sec bits: a uint32 cast would wrap pre-epoch
        // clocks into the far future and truncate times past 2106.
        const auto seconds = static_cast<std::uint64_t>(now.seconds);
        std::array<std::byte, timeval_size> time_record{};
        for (std::size_t i = 0; i < 8U; ++i) {
            time_record[i] = static_cast<std::byte>((seconds >> (8U * i)) & 0xffU);
        }
        for (std::size_t i = 0; i < 4U; ++i) {
            time_record[8U + i] =
                static_cast<std::byte>((now.microseconds >> (8U * i)) & 0xffU);
        }
        if (!address_space.write(timeval_address,
                                 std::span<const std::byte>(time_record))) {
            return fault();
        }
    }

    if (timezone_address != 0U) {
        // { int tz_minuteswest; int tz_dsttime; } is all zero for UTC.
        const std::array<std::byte, timezone_size> zone_record{};
        if (!address_space.probe_write(timezone_address, zone_record.size()) ||
            !address_space.write(timezone_address,
                                 std::span<const std::byte>(zone_record))) {
            return fault();
        }
    }

    if (absolute_time_address != 0U) {
        std::array<std::byte, 8> record{};
        for (std::size_t i = 0; i < record.size(); ++i) record[i] = static_cast<std::byte>((absolute_time >> (8U * i)) & 0xffU);
        if (!address_space.write(absolute_time_address, record)) return fault();
    }

    set_success(state, 0U);
    return finish();
}

// The guest-visible struct termios for ioctl(2) TIOCGETA: XNU
// bsd/sys/ttydefaults.h TTYDEF_IFLAG, TTYDEF_OFLAG, TTYDEF_CFLAG,
// TTYDEF_LFLAG, ttydefchars and TTYDEF_SPEED (B9600), the canonical, echoing
// mode of a freshly opened terminal. It is synthetic: no host terminal
// settings reach the guest. Little-endian LP64 layout; the c_cc padding at
// offsets 52-55 stays zero.
[[nodiscard]] std::array<std::byte, kDarwinTermiosSize> synthetic_termios() noexcept {
    static_assert(kDarwinTermiosSize == 72U, "LP64 struct termios is 72 bytes");
    static_assert(kDarwinTermiosControlCharCount == 20U, "Darwin NCCS is 20");
    // bsd/sys/termios.h flag bits.
    constexpr std::uint64_t input_flags = 0x2b02;   // BRKINT|ICRNL|IXON|IXANY|IMAXBEL
    constexpr std::uint64_t output_flags = 0x0003;  // OPOST|ONLCR
    constexpr std::uint64_t control_flags = 0x4b00; // CS8|CREAD|HUPCL
    constexpr std::uint64_t local_flags = 0x05cb;   // ECHOKE|ECHOE|ECHO|ECHOCTL|ISIG|ICANON|IEXTEN
    constexpr std::uint64_t speed = 9600;           // B9600
    // ttydefchars in V* index order; 0xff is _POSIX_VDISABLE.
    constexpr std::array<std::uint8_t, kDarwinTermiosControlCharCount> control_chars{
        0x04, 0xff, 0xff, 0x7f, 0x17, 0x15, 0x12, 0xff, 0x03, 0x1c, // VEOF..VQUIT
        0x1a, 0x19, 0x11, 0x13, 0x16, 0x0f, 0x01, 0x00, 0x14, 0xff, // VSUSP..spare
    };

    std::array<std::byte, kDarwinTermiosSize> record{};
    const auto put = [&](std::size_t offset, std::uint64_t value) {
        for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
            record[offset + i] = static_cast<std::byte>((value >> (8U * i)) & 0xffU);
        }
    };
    put(0U, input_flags);    // c_iflag
    put(8U, output_flags);   // c_oflag
    put(16U, control_flags); // c_cflag
    put(24U, local_flags);   // c_lflag
    for (std::size_t i = 0; i < control_chars.size(); ++i) {
        record[32U + i] = static_cast<std::byte>(control_chars[i]);
    }
    put(56U, speed); // c_ispeed
    put(64U, speed); // c_ospeed
    return record;
}

// XNU bsd/kern/sys_generic.c: ioctl(fd, com, data) sizes the argument from
// bits 16-28 of com and copies an IOC_IN argument in (EFAULT) before it
// resolves the descriptor (EBADF). FIOCLEX, FIONCLEX, FIONBIO, FIOASYNC,
// FIOSETOWN and FIOGETOWN act on the file table entry itself. FIOCLEX and
// FIONCLEX set and clear the descriptor's own close-on-exec flag through the
// host, as fcntl(2) F_SETFD does. FIONBIO and FIOASYNC read the int they
// copied in: XNU sets FNONBLOCK (FASYNC) in f_flag when it is nonzero and
// clears it otherwise, then hands the file the new mode through fo_ioctl.
// The dispatcher likewise commits the new OFLAGS(f_flag) through
// set_status_flags and then calls set_nonblocking_io (set_async_io); a mode
// failure is reported with the status flags already changed, exactly as XNU
// leaves f_flag, and nothing is undone. Ownership is not modeled for ioctl
// yet, so FIOSETOWN and FIOGETOWN report ENOSYS and are never acknowledged.
// XNU's FREAD | FWRITE check cannot fail here, since every OFLAGS(f_flag) a
// host may report holds O_RDONLY, O_WRONLY or O_RDWR. Every other request
// reaches the device, which reports ENOTTY for a request it does not
// recognize, and an IOC_OUT result is copied out only on success (EFAULT).
// Only TIOCGETA and TIOCGWINSZ on a host terminal are recognized; the host
// reports just that fd is a terminal and its window size, and the dispatcher
// encodes both records itself. A negative descriptor never reaches the host.
[[nodiscard]] SyscallDispatchResult dispatch_ioctl(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    std::uint64_t syscall_number) {

    const auto finish = [&]() {
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };

    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    const std::uint64_t command = state.x[1];
    const std::uint64_t guest_address = state.x[2];
    const auto size = static_cast<std::size_t>((command >> 16U) & kDarwinIocParmMask);

    // XNU copies an IOC_IN argument into its kernel buffer before it resolves
    // the descriptor, so a fault is EFAULT even for a bad descriptor. Only
    // FIONBIO and FIOASYNC consume what was copied in.
    std::array<std::byte, kDarwinIocParmMask + 1U> argument{};
    if ((command & kDarwinIocIn) != 0U && size != 0U) {
        if (!address_space.read(guest_address, std::span<std::byte>(argument.data(), size))) {
            set_error(state, kDarwinErrnoEfault);
            return finish();
        }
    }
    if (fd < 0) {
        set_error(state, kDarwinErrnoEbadf);
        return finish();
    }
    // The terminal query doubles as descriptor resolution: EBADF names no
    // guest descriptor, ENOTTY an open descriptor that is not a terminal.
    const HostTerminalResult terminal = host.terminal_status(fd);
    if (terminal.error == kDarwinErrnoEbadf) {
        set_error(state, kDarwinErrnoEbadf);
        return finish();
    }

    const auto copy_out = [&](std::span<const std::byte> record) {
        if (!address_space.probe_write(guest_address, record.size()) ||
            !address_space.write(guest_address, record)) {
            set_error(state, kDarwinErrnoEfault);
        } else {
            set_success(state, 0U);
        }
        return finish();
    };

    switch (command) {
    case kDarwinIoctlFioclex:
    case kDarwinIoctlFionclex: {
        // Like fcntl(2) F_SETFD, these change only the descriptor's own
        // close-on-exec flag. Neither the open file description nor the
        // device sees them, so an open non-terminal accepts them too, and as
        // _IO requests they read no argument and copy nothing out.
        const HostSetCloseOnExecResult updated =
            host.set_close_on_exec(fd, command == kDarwinIoctlFioclex);
        if (!updated) {
            set_error(state, updated.error);
            return finish();
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinIoctlFionbio:
    case kDarwinIoctlFioasync: {
        // tmp = *(int *)datap: only the int copied in is read, and any
        // nonzero value turns the mode on. The flag changes in f_flag first,
        // whether or not the descriptor is a terminal, and fo_ioctl then
        // hands the file its new mode; a mode failure is reported with
        // f_flag already changed and nothing is undone.
        std::uint32_t requested = 0U;
        for (std::size_t i = 0; i < sizeof(requested); ++i) {
            requested |= static_cast<std::uint32_t>(argument[i]) << (8U * i);
        }
        const bool enable = requested != 0U;
        const HostDescriptorFlagsResult described = host.descriptor_flags(fd);
        if (!described) {
            set_error(state, described.error);
            return finish();
        }
        // OFLAGS(f_flag) always holds exactly one access mode and only FMASK
        // bits; anything else is a host contract violation, never guest data.
        constexpr std::uint32_t reportable_status_flags =
            kDarwinOpenAccessMode | kDarwinOpenNonblock | kDarwinOpenAppend |
            kDarwinOpenAsync | kDarwinOpenFsync | kDarwinOpenDsync;
        if ((described.status_flags & ~reportable_status_flags) != 0U ||
            (described.status_flags & kDarwinOpenAccessMode) == kDarwinOpenAccessMode) {
            return SyscallDispatchResult{
                SyscallDispatchError::host_contract_violation,
                SyscallAction::resume, syscall_number, 0};
        }
        const bool nonblocking_request = command == kDarwinIoctlFionbio;
        const std::uint32_t flag = nonblocking_request ? kDarwinOpenNonblock : kDarwinOpenAsync;
        const std::uint32_t status_flags =
            enable ? (described.status_flags | flag) : (described.status_flags & ~flag);
        const HostSetStatusFlagsResult committed = host.set_status_flags(fd, status_flags);
        if (!committed) {
            set_error(state, committed.error);
            return finish();
        }
        const HostFileModeResult mode = nonblocking_request
                                            ? host.set_nonblocking_io(fd, enable)
                                            : host.set_async_io(fd, enable);
        if (!mode) {
            set_error(state, mode.error);
            return finish();
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinIoctlFiogetown:
    case kDarwinIoctlFiosetown:
        set_error(state, kDarwinErrnoEnosys);
        return finish();
    case kDarwinIoctlTiocgeta: {
        if (!terminal) {
            set_error(state, terminal.error);
            return finish();
        }
        const std::array<std::byte, kDarwinTermiosSize> record = synthetic_termios();
        return copy_out(record);
    }
    case kDarwinIoctlTiocgwinsz: {
        if (!terminal) {
            set_error(state, terminal.error);
            return finish();
        }
        static_assert(kDarwinWinsizeSize == 8U, "struct winsize is four unsigned shorts");
        const std::array<std::uint16_t, 4> fields{
            terminal.rows, terminal.columns, terminal.x_pixels, terminal.y_pixels};
        std::array<std::byte, kDarwinWinsizeSize> record{};
        for (std::size_t i = 0; i < fields.size(); ++i) {
            record[2U * i] = static_cast<std::byte>(fields[i] & 0xffU);
            record[2U * i + 1U] = static_cast<std::byte>(fields[i] >> 8U);
        }
        return copy_out(record);
    }
    default:
        set_error(state, terminal ? kDarwinErrnoEnotty : terminal.error);
        return finish();
    }
}

} // namespace

SyscallDispatchResult dispatch_darwin_syscall(
    CpuState& state,
    GuestAddressSpace& address_space,
    const ExecutionResult& execution,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    bool cooperative) {

    if (execution.reason != StopReason::supervisor_call) {
        return {SyscallDispatchError::not_supervisor_call, SyscallAction::resume, 0, 0};
    }
    if (execution.supervisor_call != kDarwinSvcImmediate) {
        return {SyscallDispatchError::unsupported_svc, SyscallAction::resume, 0, 0};
    }

    const std::uint64_t syscall_number = static_cast<std::uint32_t>(state.x[16]);
    if (cooperative && current_thread == nullptr) return {SyscallDispatchError::host_contract_violation, SyscallAction::resume, syscall_number, 0};
    switch (syscall_number) {
    case kDarwinSysSemwaitSignal:
    case kDarwinSysSemwaitSignalNocancel:
        return dispatch_darwin_semwait(state, context, host, syscall_number, cooperative ? current_thread : nullptr);
    case kDarwinSysSysctl:
    case kDarwinSysSysctlbyname:
        return dispatch_darwin_sysctl(state, address_space, host, syscall_number);
    case kDarwinSysOpen:
    case kDarwinSysOpenNocancel:
    case kDarwinSysOpenat:
    case kDarwinSysOpenatNocancel:
        return dispatch_open(state, address_space, host, syscall_number);
    case kDarwinSysAccess:
    case kDarwinSysFaccessat:
        return dispatch_access(state, address_space, host, syscall_number);
    case kDarwinSysUtimes:
    case kDarwinSysFutimes:
        return dispatch_file_times(state, address_space, host, syscall_number);
    case kDarwinSysStatfs64:
    case kDarwinSysFstatfs64:
    case kDarwinSysGetfsstat64:
        return dispatch_filesystem(state, address_space, host, syscall_number);
    case kDarwinSysGetattrlist:
    case kDarwinSysFgetattrlist:
        return dispatch_attributes(state, address_space, host, syscall_number);
    case kDarwinSysChdir:
    case kDarwinSysFchdir:
        return dispatch_chdir(state, address_space, host, syscall_number);
    case kDarwinSysMkdir:
    case kDarwinSysRmdir:
    case kDarwinSysUnlink:
    case kDarwinSysMkdirat:
    case kDarwinSysUnlinkat:
        return dispatch_path_mutation(state, address_space, host, syscall_number);
    case kDarwinSysRename:
    case kDarwinSysRenameat:
        return dispatch_rename(state, address_space, host, syscall_number);
    case kDarwinSysLink:
    case kDarwinSysLinkat:
        return dispatch_link(state, address_space, host, syscall_number);
    case kDarwinSysSymlink:
    case kDarwinSysSymlinkat:
        return dispatch_symlink(state, address_space, host, syscall_number);
    case kDarwinSysReadlink:
    case kDarwinSysReadlinkat:
        return dispatch_readlink(state, address_space, host, syscall_number);
    case kDarwinSysTruncate:
    case kDarwinSysFtruncate:
        return dispatch_truncate(state, address_space, host, syscall_number);
    case kDarwinSysGetdirentries64:
        return dispatch_getdirentries64(state, address_space, host, syscall_number);
    case kDarwinSysExit:
        return {
            SyscallDispatchError::none,
            SyscallAction::exit_process,
            syscall_number,
            static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])),
        };
    case kDarwinSysRead:
    case kDarwinSysReadNocancel:
        // XNU syscalls.master #396 read_nocancel shares read's argument and
        // error contract; only the pthread cancellation point differs, and
        // no guest pthread can be cancelled yet.
        return dispatch_read(state, address_space, host, syscall_number);
    case kDarwinSysReadv:
    case kDarwinSysReadvNocancel:
        // XNU syscalls.master #120 readv / #411 readv_nocancel scatter one
        // bounded host read across the guest's iovec array, in order. No
        // guest pthread can be cancelled yet, so both entry points share one
        // handler.
        return dispatch_readv(state, address_space, host, syscall_number);
    case kDarwinSysWrite:
    case kDarwinSysWriteNocancel:
        // XNU syscalls.master #397 write_nocancel likewise aliases write.
        return dispatch_write(state, address_space, host, syscall_number);
    case kDarwinSysWritev:
    case kDarwinSysWritevNocancel:
        // XNU syscalls.master #121 writev / #412 writev_nocancel gather the
        // guest's iovec array; each vector reaches the host only through the
        // same bounded write path, in order. No guest pthread can be
        // cancelled yet, so both entry points share one handler.
        return dispatch_writev(state, address_space, host, syscall_number);
    case kDarwinSysMmap:
        return dispatch_mmap(state, address_space, host, syscall_number);
    case kDarwinSysMsync:
    case kDarwinSysMsyncNocancel:
        return dispatch_msync(state, address_space, syscall_number);
    case kDarwinSysMadvise:
        return dispatch_madvise(state, address_space, syscall_number);
    case kDarwinSysMincore:
        return dispatch_mincore(state, address_space, syscall_number);
    case kDarwinSysMprotect:
        return dispatch_mprotect(state, address_space, syscall_number);
    case kDarwinSysMunmap:
        return dispatch_munmap(state, address_space, syscall_number);
    case kDarwinSysFstat64:
    case kDarwinSysStat64:
    case kDarwinSysLstat64:
    case kDarwinSysFstatat64:
        // XNU syscalls.master #339: int fstat64(int fd, user_addr_t ub). On
        // arm64, libSystem's fstat(3) traps here. Metadata comes only from the
        // host's guest-descriptor view and the dispatcher encodes the layout.
        return dispatch_stat64(state, address_space, host, syscall_number);
    case kDarwinSysIoctl:
        // XNU syscalls.master #54: int ioctl(int fd, u_long com, caddr_t data).
        // libSystem's isatty(3) and stdio's line-buffering probe issue
        // TIOCGETA; terminal state comes only from the host's view of the
        // guest descriptor and the dispatcher encodes every record itself.
        return dispatch_ioctl(state, address_space, host, syscall_number);
    case kDarwinSysFcntl:
    case kDarwinSysFcntlNocancel:
        // XNU syscalls.master #92 fcntl / #406 fcntl_nocancel: int fcntl(int
        // fd, int cmd, long arg). libSystem's fcntl(3) traps here. Descriptor
        // flags come only from the host's view of the guest descriptor; the
        // dispatcher validates them and encodes every result itself. No guest
        // pthread can be cancelled yet, so both entry points share one
        // handler.
        return dispatch_fcntl(state, address_space, host, syscall_number);
    case kDarwinSysPread:
    case kDarwinSysPreadNocancel:
        // XNU syscalls.master #153 pread / #414 pread_nocancel: user_ssize_t
        // pread(int fd, user_addr_t buf, user_size_t nbyte, off_t offset).
        // The read happens at an explicit offset and never moves the
        // descriptor's file offset. No guest pthread can be cancelled yet, so
        // both entry points share one handler.
        return dispatch_pread(state, address_space, host, syscall_number);
    case kDarwinSysPwrite:
    case kDarwinSysPwriteNocancel:
        // XNU syscalls.master #154 pwrite / #415 pwrite_nocancel: user_ssize_t
        // pwrite(int fd, user_addr_t buf, user_size_t nbyte, off_t offset).
        // The write happens at an explicit offset, ignores O_APPEND and never
        // moves the descriptor's file offset. Both entry points share one
        // handler.
        return dispatch_pwrite(state, address_space, host, syscall_number);
    case kDarwinSysLseek:
        // XNU syscalls.master #199: off_t lseek(int fd, off_t offset, int whence).
        // libSystem's lseek(3) traps here, and stdio's fseeko(3), ftello(3) and
        // rewind(3) reach it through __sseek. arm64 passes the whole off_t in
        // x1 and returns the new offset in x0. The current offset and size
        // come only from the host's view of the guest descriptor; the
        // dispatcher applies XNU's whence arithmetic and range checks itself.
        return dispatch_lseek(state, host, syscall_number);
    case kDarwinSysGetentropy:
        // XNU syscalls.master #500: int getentropy(void *buffer, size_t size).
        // libSystem seeds arc4random and malloc/stack guards from it; bytes
        // come only from the host's secure source, never a fabricated seed.
        return dispatch_getentropy(state, address_space, host, syscall_number);
    case kDarwinSysGettimeofday:
        // XNU syscalls.master #116: int gettimeofday(struct timeval *tp,
        // struct timezone *tzp, uint64_t *mach_absolute_time). Time comes
        // only from the host wall clock; the zone is always synthetic UTC.
        return dispatch_gettimeofday(state, address_space, host, syscall_number);
    case kDarwinSysGetrlimit:
        // XNU syscalls.master #194: int getrlimit(u_int which, struct rlimit
        // *rlp). libSystem sizes the main-thread stack and descriptor tables
        // from it; limits come only from the host's view of the translated
        // process, and the dispatcher encodes the LP64 struct rlimit itself.
        return dispatch_getrlimit(state, address_space, host, syscall_number);
    case kDarwinSysSetrlimit:
        // XNU syscalls.master #195: int setrlimit(u_int which, struct rlimit
        // *rlp). libSystem's setrlimit(3) traps here; programs commonly lower
        // RLIMIT_CORE or raise the soft RLIMIT_NOFILE through it. The
        // dispatcher copies the LP64 struct rlimit in and applies XNU's
        // EINVAL and EPERM checks against the host's current limits; only a
        // request that passes them reaches the host.
        return dispatch_setrlimit(state, address_space, host, syscall_number);
    case kDarwinSysGetdtablesize:
        // XNU syscalls.master #89: int sys_getdtablesize(void). libSystem's
        // getdtablesize(3) traps here and programs size descriptor loops
        // from it. The result is the host's soft RLIMIT_NOFILE limit capped
        // at INT_MAX, and no argument register is read.
        return dispatch_getdtablesize(state, host, syscall_number);
    case kDarwinSysClose:
    case kDarwinSysCloseNocancel: {
        // XNU bsd/kern/kern_descrip.c: close_nocancel rejects a descriptor
        // outside the file table with EBADF before releasing anything. A
        // negative fd can never name a guest descriptor, so it never reaches
        // the host. Any other host error is reported once and the descriptor
        // is never closed a second time.
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const HostCloseResult closed = host.close(fd);
        if (!closed) {
            set_error(state, closed.error);
        } else {
            set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysDup: {
        // XNU syscalls.master #41: int dup(u_int fd). sys_dup looks fd up with
        // fp_lookup, which rejects a descriptor outside the file table with
        // EBADF, then fdalloc takes the lowest free descriptor at or above 0
        // (EMFILE when the table is full) and finishdup points it at fd's
        // open file description with close-on-exec clear. A u_int that is
        // negative as an int can never name a guest descriptor, so it never
        // reaches the host. A host success that is negative or fd itself is a
        // host contract violation and never reaches the guest.
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const HostDuplicateResult duplicated = host.duplicate(fd);
        if (!duplicated) {
            set_error(state, duplicated.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (duplicated.descriptor < 0 || duplicated.descriptor == fd) {
            return {SyscallDispatchError::host_contract_violation,
                    SyscallAction::resume, syscall_number, 0};
        }
        set_success(state, static_cast<std::uint64_t>(duplicated.descriptor));
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysDup2: {
        // XNU syscalls.master #90: int dup2(u_int from, u_int to). dup2 looks
        // from up with fp_lookup (EBADF), then rejects a to that is negative
        // or at or above the soft RLIMIT_NOFILE limit (EBADF). A to equal to
        // from returns to and changes nothing; otherwise any descriptor open
        // at to is closed and to is pointed at from's open file description
        // with close-on-exec clear. A u_int that is negative as an int is
        // EBADF whichever check XNU reaches first, so it never reaches the
        // host. A host success that names any descriptor but to is a host
        // contract violation and never reaches the guest.
        const auto from = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto to = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        if (from < 0 || to < 0) {
            set_error(state, kDarwinErrnoEbadf);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const HostDuplicateResult duplicated = host.duplicate_to(from, to);
        if (!duplicated) {
            set_error(state, duplicated.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (duplicated.descriptor != to) {
            return {SyscallDispatchError::host_contract_violation,
                    SyscallAction::resume, syscall_number, 0};
        }
        set_success(state, static_cast<std::uint64_t>(to));
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysFsync:
    case kDarwinSysFsyncNocancel:
    case kDarwinSysFdatasync: {
        // XNU syscalls.master #95 fsync / #408 fsync_nocancel / #187
        // fdatasync, each taking only int fd. fsync and fsync_nocancel call
        // fsync_common with MNT_WAIT and fdatasync with MNT_DWAIT; no guest
        // pthread can be cancelled yet, so all three share one handler.
        // fp_getfvp resolves fd before anything else, so a negative
        // descriptor, which can never name a guest file, is EBADF without
        // asking the host. The host then reports EBADF for an unknown
        // descriptor, ENOTSUP for one that names no vnode, or the outcome of
        // VNOP_FSYNC. Success always returns 0.
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const HostSyncResult synced =
            host.synchronize_file(fd, syscall_number == kDarwinSysFdatasync);
        if (!synced) {
            set_error(state, synced.error);
        } else {
            set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetpid:
        // XNU bsd/kern/syscalls.master: BSD #20, int getpid(void).
        // Process identity belongs to the shared context, never to the host.
        set_success(state, context.process_id());
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysGetppid:
        // XNU syscalls.master #39: int getppid(void). A translated process is
        // reported as a child of launchd, never of the host parent process.
        set_success(state, kDarwinSyntheticParentProcessId);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysGetuid:
    case kDarwinSysGeteuid:
        // XNU syscalls.master #24 getuid / #25 geteuid: both always succeed.
        // Real and effective ids are the same synthetic non-root login user;
        // host credentials are never consulted or exposed.
        set_success(state, kDarwinSyntheticUserId);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysGetgid:
    case kDarwinSysGetegid:
        // XNU syscalls.master #47 getgid / #43 getegid: synthetic "staff".
        set_success(state, kDarwinSyntheticGroupId);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysIssetugid:
        // XNU syscalls.master #327: int issetugid(void). The synthetic
        // credentials never change and no image is launched set-id, so the
        // process is not tainted; libSystem may then honor environment vars.
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysBsdthreadRegister:
        return dispatch_bsdthread_register_preflight(
            state, address_space, context, syscall_number);
    case kDarwinSysBsdthreadTerminate:
        // XNU syscalls.master #361: (stackaddr, freesize, port, sema_or_ulock).
        // A registered pthread can also request stack deallocation, Mach
        // right release and semaphore signaling. We cannot perform those
        // kernel lifetime operations yet, so never acknowledge such a call.
        // For manually constructed, resource-free guest execution contexts
        // only, terminate the caller without killing sibling contexts.
        if (current_thread == nullptr || state.x[0] != 0 ||
            state.x[1] != 0 || state.x[2] != 0 || state.x[3] != 0) {
            set_error(state, kDarwinErrnoEnosys);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        return {SyscallDispatchError::none, SyscallAction::exit_thread, syscall_number, 0};
    case kDarwinSysBsdthreadCreate:
        // libpthread/kern/kern_support.c: _bsdthread_create rejects a
        // process before allocating a thread when proc_get_register(p) == 0.
        // Our bsdthread_register cannot succeed yet; remain unregistered and
        // reject creation with XNU's EINVAL, without claiming thread support.
        // A validated preflight is not a successful registration.
        set_error(state, context.pthread_registered()
                             ? kDarwinErrnoEnosys : kDarwinErrnoEinval);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysThreadSelfid:
        // _thread_selfid reports a 64-bit thread ID, not the Mach port name.
        // The current thread is the process main thread in the legacy path.
        set_success(state, current_thread != nullptr
                               ? current_thread->thread_id : context.thread_id());
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    default:
        set_error(state, kDarwinErrnoEnosys);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
}

SyscallDispatchResult dispatch_darwin_syscall(
    CpuState& state,
    GuestAddressSpace& address_space,
    const ExecutionResult& execution,
    DarwinHostServices& host,
    MachContext& context) {
    return dispatch_darwin_syscall(state, address_space, execution, host, context, nullptr);
}

SyscallDispatchResult dispatch_darwin_syscall(
    CpuState& state,
    GuestAddressSpace& address_space,
    const ExecutionResult& execution,
    DarwinHostServices& host) {
    MachContext context;
    return dispatch_darwin_syscall(state, address_space, execution, host, context);
}

std::string_view syscall_dispatch_error_name(SyscallDispatchError error) noexcept {
    switch (error) {
    case SyscallDispatchError::none: return "none";
    case SyscallDispatchError::not_supervisor_call: return "not_supervisor_call";
    case SyscallDispatchError::unsupported_svc: return "unsupported_svc";
    case SyscallDispatchError::host_contract_violation: return "host_contract_violation";
    case SyscallDispatchError::host_clock_failure: return "host_clock_failure";
    case SyscallDispatchError::host_wait_failure: return "host_wait_failure";
    case SyscallDispatchError::wait_budget_exhausted: return "wait_budget_exhausted";
    }
    return "unknown";
}

} // namespace macosarm
