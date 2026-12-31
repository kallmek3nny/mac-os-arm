#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"
#include "macosarm/pointer_auth.hpp"
#include "macosarm/sysv_ipc.hpp"
#include "darwin_io_syscalls.hpp"
#include "darwin_psynch.hpp"
#include "darwin_signal.hpp"
#include "darwin_sysctl.hpp"
#include "darwin_machine.hpp"
#include "mach_port.hpp"
#include "mach_semaphore.hpp"
#include "mach_wait.hpp"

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

[[nodiscard]] bool encode_filesystem_legacy(const HostFilesystemStatus& status, std::span<std::byte> bytes) {
    if (!valid_filesystem(status) || bytes.size() < kDarwinStatfsLegacySize) return false;
    std::fill(bytes.begin(), bytes.end(), std::byte{0});
    store_guest_word(bytes, 0, static_cast<std::uint16_t>(status.type), 2);
    store_guest_word(bytes, 2, static_cast<std::uint16_t>(status.flags), 2);
    store_guest_word(bytes, 8, status.block_size, 8);
    store_guest_word(bytes, 16, static_cast<std::uint64_t>(status.io_size), 8);
    store_guest_word(bytes, 24, status.blocks, 8);
    store_guest_word(bytes, 32, status.blocks_free, 8);
    store_guest_word(bytes, 40, status.blocks_available, 8);
    store_guest_word(bytes, 48, status.files, 8);
    store_guest_word(bytes, 56, status.files_free, 8);
    store_guest_word(bytes, 64, static_cast<std::uint32_t>(status.id[0]), 4);
    store_guest_word(bytes, 68, static_cast<std::uint32_t>(status.id[1]), 4);
    store_guest_word(bytes, 72, status.owner, 4);
    store_guest_word(bytes, 76, static_cast<std::uint16_t>(status.subtype), 2);
    store_guest_word(bytes, 78, static_cast<std::uint16_t>(status.type), 2);
    store_guest_word(bytes, 80, status.flags, 8);
    const auto text = [&](std::size_t at, std::string_view value, std::size_t max_len) {
        const std::size_t n = std::min(value.size(), max_len - 1U);
        for (std::size_t i = 0; i < n; ++i) bytes[at + i] = static_cast<std::byte>(static_cast<unsigned char>(value[i]));
    };
    text(104, status.type_name, 15);
    text(119, status.mount_path, 90);
    text(209, status.source, 90);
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
    const bool legacy = (number == kDarwinSysStatfs || number == kDarwinSysFstatfs || number == kDarwinSysGetfsstat);
    const std::size_t entry_size = legacy ? kDarwinStatfsLegacySize : kDarwinStatfs64Size;
    try {
        if (number == kDarwinSysGetfsstat64 || number == kDarwinSysGetfsstat) {
            const auto address = state.x[0];
            const auto size = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
            if (address != 0 && size < 0) return finish(kDarwinErrnoEinval);
            const auto result = host.filesystems(static_cast<std::uint32_t>(state.x[2]));
            if (!result) return finish(result.error);
            if (result.filesystems.size() > kDarwinMaxFilesystems) return bad_host();
            if (address == 0) return finish(0, result.filesystems.size());
            const auto count = std::min(result.filesystems.size(), static_cast<std::size_t>(size) / entry_size);
            if (count == 0) return finish(0, 0);
            std::vector<std::byte> bytes(count * entry_size);
            for (std::size_t i = 0; i < count; ++i) {
                const auto slice = std::span{bytes}.subspan(i * entry_size, entry_size);
                const bool ok = legacy ? encode_filesystem_legacy(result.filesystems[i], slice)
                                       : encode_filesystem(result.filesystems[i], slice);
                if (!ok) return bad_host();
            }
            if (!memory.probe_write(address, bytes.size()) || !memory.write(address, bytes)) return finish(kDarwinErrnoEfault);
            return finish(0, count);
        }
        const auto output = state.x[1];
        HostFilesystemResult result;
        if (number == kDarwinSysStatfs64 || number == kDarwinSysStatfs) {
            const auto path = copy_guest_path(memory, state.x[0]);
            if (path.error != 0) return finish(path.error);
            result = host.filesystem_status_path(path.path);
        } else {
            const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            if (fd < 0) return finish(kDarwinErrnoEbadf);
            result = host.filesystem_status_fd(fd);
        }
        if (!result) return finish(result.error);
        std::vector<std::byte> bytes(entry_size, std::byte{0});
        const bool ok = legacy ? encode_filesystem_legacy(result.status, bytes)
                               : encode_filesystem(result.status, bytes);
        if (!ok) return bad_host();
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

constexpr auto common_mask = kDarwinAttrCmnName | kDarwinAttrCmnDevid | kDarwinAttrCmnFsid | kDarwinAttrCmnObjtype |
    kDarwinAttrCmnObjtag | kDarwinAttrCmnObjid | kDarwinAttrCmnObjpermanentid | kDarwinAttrCmnScript |
    kDarwinAttrCmnCrtime | kDarwinAttrCmnModtime | kDarwinAttrCmnChgtime | kDarwinAttrCmnAcctime |
    kDarwinAttrCmnBkuptime | kDarwinAttrCmnFndrinfo |
    kDarwinAttrCmnOwnerid | kDarwinAttrCmnGrpid | kDarwinAttrCmnAccessmask | kDarwinAttrCmnFlags |
    kDarwinAttrCmnUseraccess | kDarwinAttrCmnFileid | kDarwinAttrCmnFullpath |
    kDarwinAttrCmnError | kDarwinAttrCmnReturned;
constexpr auto file_mask = kDarwinAttrFileLinkcount | kDarwinAttrFileTotalsize | kDarwinAttrFileAllocsize |
    kDarwinAttrFileIoblocksize | kDarwinAttrFileDevtype | kDarwinAttrFileDatalength | kDarwinAttrFileDataallocsize |
    kDarwinAttrFileRsrclength | kDarwinAttrFileRsrcallocsize;
constexpr auto directory_mask = kDarwinAttrDirLinkcount | kDarwinAttrDirEntrycount | kDarwinAttrDirMountstatus | kDarwinAttrDirIoblocksize;

[[nodiscard]] bool valid_attribute_status(const HostFileStatus& status) {
    const auto valid_time = [](const DarwinTimespec& time) { return time.nanoseconds >= 0 && time.nanoseconds < 1000000000; };
    return attribute_vtype(status.mode) && status.size >= 0 && status.blocks >= 0 && status.block_size >= 0 &&
        valid_time(status.birth_time) && valid_time(status.modification_time) &&
        valid_time(status.change_time) && valid_time(status.access_time);
}

// Attributes after the common name, device and filesystem fields have the
// same four-byte packed layout in single-object and directory batch requests.
[[nodiscard]] std::uint32_t pack_vnode_fields(AttributeWriter& packed, const HostFileStatus& status,
    std::uint32_t common, std::uint32_t directory, std::uint32_t file,
    std::optional<std::string_view> full_path = std::nullopt) {
    if ((common & (kDarwinAttrCmnObjid | kDarwinAttrCmnObjpermanentid)) && status.inode > UINT32_MAX) {
        return kDarwinErrnoEoverflow;
    }
    std::uint64_t allocated = 0;
    if (file & (kDarwinAttrFileAllocsize | kDarwinAttrFileDataallocsize)) {
        if (status.blocks > INT64_MAX / 512) return kDarwinErrnoEoverflow;
        allocated = static_cast<std::uint64_t>(status.blocks) * 512;
    }
    if (common & kDarwinAttrCmnObjtype) packed.number(attribute_vtype(status.mode));
    if (common & kDarwinAttrCmnObjtag) packed.number(16U); // VT_HFS / APFS-compatible tag
    if (common & kDarwinAttrCmnObjid) { packed.number(status.inode); packed.number(0); }
    if (common & kDarwinAttrCmnObjpermanentid) { packed.number(status.inode); packed.number(0); }
    if (common & kDarwinAttrCmnScript) packed.number(0U);
    if (common & kDarwinAttrCmnCrtime) packed.time(status.birth_time);
    if (common & kDarwinAttrCmnModtime) packed.time(status.modification_time);
    if (common & kDarwinAttrCmnChgtime) packed.time(status.change_time);
    if (common & kDarwinAttrCmnAcctime) packed.time(status.access_time);
    if (common & kDarwinAttrCmnBkuptime) packed.time({0, 0});
    if (common & kDarwinAttrCmnFndrinfo) {
        for (int z = 0; z < 8; ++z) packed.number(0U);
    }
    if (common & kDarwinAttrCmnOwnerid) packed.number(status.user_id);
    if (common & kDarwinAttrCmnGrpid) packed.number(status.group_id);
    if (common & kDarwinAttrCmnAccessmask) packed.number(status.mode);
    if (common & kDarwinAttrCmnFlags) packed.number(status.flags);
    if (common & kDarwinAttrCmnUseraccess) {
        std::uint32_t acc = 0U;
        if ((status.mode & 0444U) != 0U) acc |= 4U; // R_OK
        if ((status.mode & 0222U) != 0U) acc |= 2U; // W_OK
        if ((status.mode & 0111U) != 0U) acc |= 1U; // X_OK
        packed.number(acc);
    }
    if (common & kDarwinAttrCmnFileid) packed.number(status.inode, 8);
    if (common & kDarwinAttrCmnFullpath) packed.text(full_path);
    if (directory & kDarwinAttrDirLinkcount) packed.number(status.link_count);
    if (directory & kDarwinAttrDirEntrycount) packed.number(0U);
    if (directory & kDarwinAttrDirMountstatus) packed.number(full_path && *full_path == "/" ? 1U : 0U);
    if (directory & kDarwinAttrDirIoblocksize) packed.number(static_cast<std::uint32_t>(status.block_size));
    if (file & kDarwinAttrFileLinkcount) packed.number(status.link_count);
    if (file & kDarwinAttrFileTotalsize) packed.number(static_cast<std::uint64_t>(status.size), 8);
    if (file & kDarwinAttrFileAllocsize) packed.number(allocated, 8);
    if (file & kDarwinAttrFileIoblocksize) packed.number(static_cast<std::uint32_t>(status.block_size));
    if (file & kDarwinAttrFileDevtype) packed.number(static_cast<std::uint32_t>(status.special_device));
    if (file & kDarwinAttrFileDatalength) packed.number(static_cast<std::uint64_t>(status.size), 8);
    if (file & kDarwinAttrFileDataallocsize) packed.number(allocated, 8);
    if (file & kDarwinAttrFileRsrclength) packed.number(0ULL, 8);
    if (file & kDarwinAttrFileRsrcallocsize) packed.number(0ULL, 8);
    return 0;
}

[[nodiscard]] SyscallDispatchResult dispatch_bulk_attributes(CpuState& state, GuestAddressSpace& memory,
    DarwinHostServices& host, std::int32_t fd, std::uint32_t common, std::uint32_t directory, std::uint32_t file) {
    constexpr auto number = kDarwinSysGetattrlistbulk;
    constexpr auto required = kDarwinAttrCmnName | kDarwinAttrCmnReturned;
    const auto finish = [&](std::uint32_t error, std::size_t count = 0) {
        if (error) set_error(state, error);
        else set_success(state, count);
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    const auto invalid = SyscallDispatchResult{SyscallDispatchError::host_contract_violation, SyscallAction::resume, number, 0};
    if ((common & required) != required) return finish(kDarwinErrnoEinval);
    if ((common & ~(common_mask & ~kDarwinAttrCmnFsid)) || (directory & ~directory_mask) || (file & ~file_mask) ||
        (state.x[4] & ~(kDarwinFsoptPackInvalid | kDarwinFsoptNofollow | kDarwinFsoptExtended))) return finish(kDarwinErrnoEnotsup);

    const auto capacity = static_cast<std::size_t>(std::min<std::uint64_t>(state.x[3], kDarwinDirectoryReadLimit));
    const auto batch = host.peek_directory_entries(fd, kDarwinDirectoryReadLimit);
    if (!batch) return finish(batch.error);
    if (batch.base_offset < 0 || batch.entries.size() > kDarwinDirectoryReadLimit / 32 ||
        (batch.entries.empty() && !batch.end_of_directory)) return invalid;
    std::vector<std::byte> records;
    std::size_t count = 0;
    auto cursor = batch.base_offset;
    for (const auto& entry : batch.entries) {
        if (entry.seek_offset <= static_cast<std::uint64_t>(cursor) || entry.seek_offset > INT64_MAX ||
            entry.name.empty() || !valid_wire_string(entry.name, kDarwinMaxPathLength) ||
            entry.name.find('/') != std::string::npos) return invalid;
        if (entry.name == "." || entry.name == ".." || !entry.inode) {
            cursor = static_cast<std::int64_t>(entry.seek_offset);
            continue;
        }
        const auto info = host.path_status_at(fd, entry.name, kDarwinAtSymlinkNofollow);
        if (info && !valid_attribute_status(info.status)) return invalid;
        const bool is_dir = info && attribute_vtype(info.status.mode) == 2;
        const auto active_dir = is_dir ? directory : 0U;
        const auto active_file = info && !is_dir ? file : 0U;
        const auto actual_common = info ? common : common & (required | kDarwinAttrCmnError);
        const auto fields = (state.x[4] & kDarwinFsoptPackInvalid) ? common : actual_common;
        AttributeWriter record(true);
        if (common & kDarwinAttrCmnError) record.number(info.error);
        record.text(entry.name);
        const auto& status = info ? info.status : HostFileStatus{};
        if (fields & kDarwinAttrCmnDevid) record.number(static_cast<std::uint32_t>(status.device));
        if (const auto error = pack_vnode_fields(record, status, fields, active_dir, active_file)) {
            if (!count) return finish(error);
            break;
        }
        record.finish();
        const auto remaining = capacity - records.size();
        if (record.bytes.size() > remaining) {
            if (!count) return finish(kDarwinErrnoErange);
            break;
        }
        // XNU aligns the next record to eight bytes, allowing a final record
        // without the extra padding when only its four-byte layout fits.
        const auto padded = (record.bytes.size() + 7) & ~std::size_t{7};
        if (padded <= remaining) record.bytes.resize(padded);
        store_guest_word(record.bytes, 0, record.bytes.size(), 4);
        store_guest_word(record.bytes, 4, actual_common, 4);
        store_guest_word(record.bytes, 12, active_dir, 4);
        store_guest_word(record.bytes, 16, active_file, 4);
        records.insert(records.end(), record.bytes.begin(), record.bytes.end());
        cursor = static_cast<std::int64_t>(entry.seek_offset);
        ++count;
    }
    if (!records.empty() && !memory.write(state.x[2], records)) return finish(kDarwinErrnoEfault);
    if (cursor != batch.base_offset && !host.set_offset(fd, cursor)) return invalid;
    return finish(0, count);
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
    constexpr auto volume_mask = kDarwinAttrVolFstype | kDarwinAttrVolSize | kDarwinAttrVolSpacefree | kDarwinAttrVolSpaceavail |
        kDarwinAttrVolMinallocation | kDarwinAttrVolAllocationclump | kDarwinAttrVolIoblocksize | kDarwinAttrVolMountpoint |
        kDarwinAttrVolName | kDarwinAttrVolMountflags | kDarwinAttrVolMounteddevice | kDarwinAttrVolCapabilities |
        kDarwinAttrVolUuid | kDarwinAttrVolFstypename | kDarwinAttrVolFssubtype | kDarwinAttrVolOwner | kDarwinAttrVolSpaceused |
        kDarwinAttrVolAttributes | kDarwinAttrVolInfo;
    constexpr auto volume_common_mask = kDarwinAttrCmnName | kDarwinAttrCmnDevid | kDarwinAttrCmnFsid |
        kDarwinAttrCmnError | kDarwinAttrCmnReturned;
    const bool bulk = number == kDarwinSysGetattrlistbulk;
    const bool at = number == kDarwinSysGetattrlistat;
    const bool by_fd = bulk || number == kDarwinSysFgetattrlist;
    const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
    const auto alist_addr = state.x[at ? 2 : 1];
    const auto output = state.x[at ? 3 : 2], capacity = state.x[at ? 4 : 3], options = state.x[at ? 5 : 4];
    try {
        HostAttributesResult info;
        // fgetattrlist resolves its vnode before copyin; getattrlist/getattrlistat copies the
        // request first, then resolves its path before validating the layout.
        if (bulk) {
            if (fd < 0) return finish(kDarwinErrnoEbadf);
            const auto descriptor = host.descriptor_flags(fd);
            if (!descriptor) return finish(descriptor.error);
            if ((descriptor.status_flags & kDarwinOpenAccessMode) == kDarwinOpenWriteOnly) return finish(kDarwinErrnoEbadf);
            const auto status = host.file_status(fd);
            if (!status) return finish(status.error);
            if ((status.status.mode & kDarwinModeTypeMask) != kDarwinModeDirectory) return finish(kDarwinErrnoEnotdir);
        } else if (by_fd) {
            if (fd < 0) return finish(kDarwinErrnoEbadf);
            info = host.attributes_fd(fd);
            if (!info) return finish(info.error);
        }
        std::array<std::byte, kDarwinAttrlistSize> request{};
        if (!memory.read(alist_addr, request)) return finish(kDarwinErrnoEfault);
        const auto word = [&](std::size_t at_off, std::size_t width = 4) {
            std::uint32_t value = 0;
            for (std::size_t i = 0; i < width; ++i) value |= std::to_integer<std::uint32_t>(request[at_off + i]) << (8 * i);
            return value;
        };
        std::string path;
        if (!by_fd) {
            const auto copied = copy_guest_path(memory, state.x[at ? 1 : 0]);
            if (copied.error != 0) return finish(copied.error);
            path = copied.path;
            if (at && !path.empty() && path.front() != '/' && fd != kDarwinAtFdcwd) {
                if (fd < 0) return finish(kDarwinErrnoEbadf);
                const auto dir_st = host.file_status(fd);
                if (!dir_st) return finish(dir_st.error);
                if ((dir_st.status.mode & kDarwinModeTypeMask) != kDarwinModeDirectory) return finish(kDarwinErrnoEnotdir);
                const auto dir_path = host.descriptor_path(fd);
                if (!dir_path) return finish(dir_path.error);
                if (dir_path.path.empty() || dir_path.path.back() == '/') path = dir_path.path + path;
                else path = dir_path.path + "/" + path;
            }
            if ((options & kDarwinFsoptResolveBeneath) != 0) return finish(kDarwinErrnoEnotsup);
            info = host.attributes_path(path, (options & kDarwinFsoptNofollow) != 0, (options & kDarwinFsoptNofollowAny) != 0);
            if (!info) return finish(info.error);
        }
        if (capacity < 4) return finish(kDarwinErrnoErange);
        if (capacity > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) || word(0, 2) != 5) return finish(kDarwinErrnoEinval);
        if ((options & (kDarwinFsoptRealdev | kDarwinFsoptResolveBeneath)) != 0) return finish(kDarwinErrnoEnotsup);
        auto common = word(4);
        const auto volume = word(8), directory = word(12), file = word(16), fork = word(20);
        if (bulk) {
            if (volume) return finish(kDarwinErrnoEinval);
            if (fork) return finish(kDarwinErrnoEnotsup);
            return dispatch_bulk_attributes(state, memory, host, fd, common, directory, file);
        }
        const bool returned = (common & kDarwinAttrCmnReturned) != 0, pack_invalid = (options & kDarwinFsoptPackInvalid) != 0;
        if (pack_invalid && !returned) return finish(kDarwinErrnoEinval);
        if (volume != 0 && (directory != 0 || file != 0 || fork != 0)) return finish(kDarwinErrnoEinval);
        if (fork != 0) return finish((options & kDarwinFsoptExtended) != 0 ? kDarwinErrnoEnotsup : kDarwinErrnoEinval);
        const auto& status = info.status;
        const auto vtype = attribute_vtype(status.mode);
        if (!valid_attribute_status(status) ||
            (info.name && !valid_wire_string(*info.name, kDarwinMaxPathLength))) return bad_host();
        const bool is_dir = vtype == 2;
        const auto active_dir = volume == 0 && is_dir ? directory : 0U;
        const auto active_file = volume == 0 && !is_dir ? file : 0U;
        if ((common & ~(volume != 0 ? volume_common_mask : common_mask)) != 0 ||
            (active_dir & ~directory_mask) != 0 ||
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
        std::optional<std::string_view> full_path;
        if (info.full_path) full_path = *info.full_path;
        else if (!by_fd && !path.empty() && path.front() == '/') full_path = path;
        auto actual_common = common;
        if ((common & kDarwinAttrCmnName) != 0 && !name) {
            if (!returned) return finish(kDarwinErrnoEinval);
            actual_common &= ~kDarwinAttrCmnName;
            if (!pack_invalid) common &= ~kDarwinAttrCmnName;
        }
        if ((common & kDarwinAttrCmnFullpath) != 0 && !full_path) {
            if (!returned) return finish(kDarwinErrnoEinval);
            actual_common &= ~kDarwinAttrCmnFullpath;
            if (!pack_invalid) common &= ~kDarwinAttrCmnFullpath;
        }
        AttributeWriter packed(returned);
        if ((common & kDarwinAttrCmnError) != 0) packed.number(0);
        if ((common & kDarwinAttrCmnName) != 0) packed.text(name);
        if ((common & kDarwinAttrCmnDevid) != 0) packed.number(static_cast<std::uint32_t>(volume != 0 ? filesystem.status.id[0] : status.device));
        if ((common & kDarwinAttrCmnFsid) != 0) {
            const auto id = volume != 0 ? filesystem.status.id : info.filesystem_id;
            packed.number(static_cast<std::uint32_t>(id[0])); packed.number(static_cast<std::uint32_t>(id[1]));
        }
        if (const auto error = pack_vnode_fields(packed, status, common, active_dir, active_file, full_path)) return finish(error);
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
            if ((volume & kDarwinAttrVolCapabilities) != 0) {
                // vol_capabilities_attr_t: capabilities[4] + valid[4]
                constexpr std::uint32_t kFormatCaps = 0x00000001U /* PERSISTENTOBJECTIDS */ |
                    0x00000002U /* SYMBOLICLINKS */ | 0x00000004U /* HARDLINKS */ |
                    0x00000080U /* CASE_PRESERVING */ | 0x00000100U /* FAST_STATFS */ |
                    0x00000200U /* 2TB_FILESIZE */;
                constexpr std::uint32_t kIntCaps = 0x00000002U /* ATTRLIST */ | 0x00000020U /* READDIRATTR */;
                packed.number(kFormatCaps); packed.number(kIntCaps); packed.number(0U); packed.number(0U);
                packed.number(kFormatCaps); packed.number(kIntCaps); packed.number(0U); packed.number(0U);
            }
            if ((volume & kDarwinAttrVolUuid) != 0) {
                // Deterministic 16-byte volume UUID (RFC 4122 v4).
                packed.number(0x4d41434fU);
                packed.number(0x40005332U);
                packed.number(0x80003700U);
                packed.number(0x00000001U);
            }
            if ((volume & kDarwinAttrVolFstypename) != 0) packed.text(fs.type_name);
            if ((volume & kDarwinAttrVolFssubtype) != 0) packed.number(fs.subtype);
            if ((volume & kDarwinAttrVolOwner) != 0) packed.number(fs.owner);
            if ((volume & kDarwinAttrVolAttributes) != 0) {
                // vol_attributes_attr_t: validattr (20B) + nativeattr (20B)
                for (int pass = 0; pass < 2; ++pass) {
                    packed.number(common_mask);
                    packed.number(volume_mask & ~kDarwinAttrVolInfo);
                    packed.number(directory_mask);
                    packed.number(file_mask);
                    packed.number(0U);
                }
            }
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
    if (syscall_number == kDarwinSysChdir || syscall_number == kDarwinSysPthreadChdir) {
        const auto copied = copy_guest_path(address_space, state.x[0]);
        changed = copied.error != 0 ? HostDirectoryChangeResult{copied.error}
            : (syscall_number == kDarwinSysPthreadChdir
                ? host.change_thread_directory(copied.path)
                : host.change_directory(copied.path));
    } else {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const bool per_thread = (syscall_number == kDarwinSysPthreadFchdir);
        changed = (fd < 0 && !(per_thread && fd == -1))
            ? HostDirectoryChangeResult{kDarwinErrnoEbadf}
            : (per_thread ? host.change_thread_directory_fd(fd) : host.change_directory_fd(fd));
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
    const bool at = number == kDarwinSysRenameat || number == kDarwinSysRenameatxNp;
    const bool xnp = number == kDarwinSysRenameatxNp;
    const bool exch = number == kDarwinSysExchangedata;
    if (exch && state.x[2] != 0U) {
        set_error(state, kDarwinErrnoEinval);
        return {SyscallDispatchError::none, SyscallAction::resume, number, 0};
    }
    const auto flags = xnp ? static_cast<std::uint32_t>(state.x[4]) : (exch ? kDarwinRenameSwap : 0U);
    if (xnp) {
        constexpr std::uint32_t kAllowed =
            kDarwinRenameSeclude | kDarwinRenameSwap | kDarwinRenameExcl | kDarwinRenameNofollowAny;
        if ((flags & ~kAllowed) != 0U ||
            ((flags & kDarwinRenameSwap) != 0U && (flags & kDarwinRenameExcl) != 0U)) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, number, 0};
        }
    }
    const auto from = copy_guest_path(address_space, state.x[at ? 1 : 0]);
    if (from.error != 0) {
        set_error(state, from.error);
    } else {
        const auto to = copy_guest_path(address_space, state.x[at ? 3 : 1]);
        if (to.error != 0) set_error(state, to.error);
        else {
            HostPathOperationResult changed{};
            if (xnp || exch) {
                const auto fromfd = at ? static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])) : kDarwinAtFdcwd;
                const auto tofd = at ? static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2])) : kDarwinAtFdcwd;
                changed = host.rename_path_at_ex(fromfd, from.path, tofd, to.path, flags);
            } else if (at) {
                changed = host.rename_path_at(
                    static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])), from.path,
                    static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2])), to.path);
            } else {
                changed = host.rename_path(from.path, to.path);
            }
            if (!changed) set_error(state, changed.error);
            else set_success(state, 0);
        }
    }
    return {SyscallDispatchError::none, SyscallAction::resume, number, 0};
}

[[nodiscard]] SyscallDispatchResult dispatch_setattrlist(
    CpuState& state, const GuestAddressSpace& address_space, DarwinHostServices& host, std::uint64_t number) {
    const auto finish = [&]() {
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    const bool by_fd = number == kDarwinSysFsetattrlist;
    const bool at = number == kDarwinSysSetattrlistat;
    const std::int32_t fd = (by_fd || at) ? static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])) : -1;
    std::string path;
    if (!by_fd) {
        const auto copied = copy_guest_path(address_space, state.x[at ? 1 : 0]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
            return finish();
        }
        path = std::move(copied.path);
        if (at && !path.empty() && path.front() != '/' && fd != kDarwinAtFdcwd) {
            if (fd < 0) { set_error(state, kDarwinErrnoEbadf); return finish(); }
            const auto dir_st = host.file_status(fd);
            if (!dir_st) { set_error(state, dir_st.error); return finish(); }
            if ((dir_st.status.mode & kDarwinModeTypeMask) != kDarwinModeDirectory) {
                set_error(state, kDarwinErrnoEnotdir);
                return finish();
            }
            const auto dir_path = host.descriptor_path(fd);
            if (!dir_path) { set_error(state, dir_path.error); return finish(); }
            if (dir_path.path.empty() || dir_path.path.back() == '/') path = dir_path.path + path;
            else path = dir_path.path + "/" + path;
        }
    } else if (fd < 0) {
        set_error(state, kDarwinErrnoEbadf);
        return finish();
    }
    const auto alist_addr = state.x[at ? 2 : 1];
    const auto buf_addr = state.x[at ? 3 : 2];
    const auto buf_size = state.x[at ? 4 : 3];
    const auto options = static_cast<std::uint32_t>(state.x[at ? 5 : 4]);
    constexpr std::uint32_t kAllowedOpts = 0x00000001U /* FSOPT_NOFOLLOW */ | 0x00000800U /* FSOPT_NOFOLLOW_ANY */;
    if ((options & ~kAllowedOpts) != 0U || buf_size > kDarwinAttrMaxBuffer) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    std::array<std::byte, kDarwinAttrlistSize> raw_alist{};
    if (!address_space.read(alist_addr, raw_alist)) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }
    const auto read_u16 = [](std::span<const std::byte> b, std::size_t off) noexcept {
        return static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(std::to_integer<unsigned char>(b[off])) |
            (static_cast<std::uint16_t>(std::to_integer<unsigned char>(b[off + 1U])) << 8U));
    };
    const auto read_u32 = [](std::span<const std::byte> b, std::size_t off) noexcept {
        return static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off])) |
            (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 1U])) << 8U) |
            (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 2U])) << 16U) |
            (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 3U])) << 24U);
    };
    const auto read_i64 = [](std::span<const std::byte> b, std::size_t off) noexcept {
        std::uint64_t v = 0U;
        for (std::size_t i = 0U; i < 8U; ++i) {
            v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[off + i])) << (i * 8U);
        }
        return static_cast<std::int64_t>(v);
    };
    if (read_u16(raw_alist, 0U) != 5U) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    const std::uint32_t common = read_u32(raw_alist, 4U);
    const std::uint32_t vol = read_u32(raw_alist, 8U);
    const std::uint32_t dir = read_u32(raw_alist, 12U);
    const std::uint32_t file = read_u32(raw_alist, 16U);
    const std::uint32_t fork = read_u32(raw_alist, 20U);
    if (vol != 0U || dir != 0U || file != 0U || fork != 0U) {
        set_error(state, kDarwinErrnoEnotsup);
        return finish();
    }
    constexpr std::uint32_t kSettableCommon =
        kDarwinAttrCmnCrtime | kDarwinAttrCmnModtime | kDarwinAttrCmnChgtime | kDarwinAttrCmnAcctime |
        kDarwinAttrCmnOwnerid | kDarwinAttrCmnGrpid | kDarwinAttrCmnAccessmask | kDarwinAttrCmnFlags;
    if ((common & ~kSettableCommon) != 0U) {
        set_error(state, kDarwinErrnoEinval);
        return finish();
    }
    std::vector<std::byte> attr_buf(static_cast<std::size_t>(buf_size));
    if (buf_size > 0U && !address_space.read(buf_addr, attr_buf)) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }
    std::size_t cursor = 0U;
    const auto take_timespec = [&](DarwinTimespec& ts) -> bool {
        if (cursor + 16U > attr_buf.size()) return false;
        ts.seconds = read_i64(attr_buf, cursor);
        ts.nanoseconds = read_i64(attr_buf, cursor + 8U);
        cursor += 16U;
        return ts.nanoseconds >= 0 && ts.nanoseconds < 1000000000LL;
    };
    const auto take_u32 = [&](std::uint32_t& out) -> bool {
        if (cursor + 4U > attr_buf.size()) return false;
        out = read_u32(attr_buf, cursor);
        cursor += 4U;
        return true;
    };

    DarwinTimespec crtime{}, modtime{}, chgtime{}, acctime{};
    bool has_mod = false, has_acc = false;
    std::optional<std::uint32_t> new_uid, new_gid, new_mode, new_flags;
    if ((common & kDarwinAttrCmnCrtime) != 0U && !take_timespec(crtime)) { set_error(state, kDarwinErrnoEinval); return finish(); }
    if ((common & kDarwinAttrCmnModtime) != 0U) {
        if (!take_timespec(modtime)) { set_error(state, kDarwinErrnoEinval); return finish(); }
        has_mod = true;
    }
    if ((common & kDarwinAttrCmnChgtime) != 0U && !take_timespec(chgtime)) { set_error(state, kDarwinErrnoEinval); return finish(); }
    if ((common & kDarwinAttrCmnAcctime) != 0U) {
        if (!take_timespec(acctime)) { set_error(state, kDarwinErrnoEinval); return finish(); }
        has_acc = true;
    }
    if ((common & kDarwinAttrCmnOwnerid) != 0U) {
        std::uint32_t v = 0U;
        if (!take_u32(v)) { set_error(state, kDarwinErrnoEinval); return finish(); }
        new_uid = v;
    }
    if ((common & kDarwinAttrCmnGrpid) != 0U) {
        std::uint32_t v = 0U;
        if (!take_u32(v)) { set_error(state, kDarwinErrnoEinval); return finish(); }
        new_gid = v;
    }
    if ((common & kDarwinAttrCmnAccessmask) != 0U) {
        std::uint32_t v = 0U;
        if (!take_u32(v)) { set_error(state, kDarwinErrnoEinval); return finish(); }
        new_mode = v & 07777U;
    }
    if ((common & kDarwinAttrCmnFlags) != 0U) {
        std::uint32_t v = 0U;
        if (!take_u32(v)) { set_error(state, kDarwinErrnoEinval); return finish(); }
        if ((v & 0xffff0000U) != 0U) { set_error(state, kDarwinErrnoEperm); return finish(); }
        new_flags = v;
    }
    static_cast<void>(crtime);
    static_cast<void>(chgtime);

    const bool follow = (options & 0x1U) == 0U;
    const std::uint32_t at_flags = follow ? 0U : kDarwinAtSymlinkNofollow;
    if (has_mod || has_acc) {
        const auto cur = by_fd ? host.file_status(fd) : (follow ? host.path_status(path) : host.link_status(path));
        if (!cur) { set_error(state, cur.error); return finish(); }
        HostFileTimeUpdate upd{};
        upd.access_time = has_acc ? acctime : cur.status.access_time;
        upd.modification_time = has_mod ? modtime : cur.status.modification_time;
        const auto r = by_fd ? host.set_file_times(fd, upd) : host.set_path_times(path, upd);
        if (!r) { set_error(state, r.error); return finish(); }
    }
    if (new_uid || new_gid) {
        const std::uint32_t u = new_uid.value_or(0xffffffffU);
        const std::uint32_t g = new_gid.value_or(0xffffffffU);
        const auto r = by_fd ? host.change_fd_owner(fd, u, g)
                             : host.change_path_owner(kDarwinAtFdcwd, path, u, g, at_flags);
        if (!r) { set_error(state, r.error); return finish(); }
    }
    if (new_mode) {
        const auto r = by_fd ? host.change_fd_mode(fd, *new_mode)
                             : host.change_path_mode(kDarwinAtFdcwd, path, *new_mode, at_flags);
        if (!r) { set_error(state, r.error); return finish(); }
    }
    if (new_flags) {
        const auto r = by_fd ? host.change_fd_flags(fd, *new_flags)
                             : host.change_path_flags(path, *new_flags, follow);
        if (!r) { set_error(state, r.error); return finish(); }
    }
    if (!has_mod && !has_acc && !new_uid && !new_gid && !new_mode && !new_flags) {
        const auto cur = by_fd ? host.file_status(fd) : (follow ? host.path_status(path) : host.link_status(path));
        if (!cur) { set_error(state, cur.error); return finish(); }
    }
    set_success(state, 0U);
    return finish();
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
    const bool legacy = (number == kDarwinSysGetdirentries);
    const std::uint64_t buffer = state.x[1];
    const std::uint64_t requested = state.x[2];
    const std::uint64_t position = state.x[3];
    const bool extended = !legacy && requested >= kDarwinDirectoryExtendedBufferSize;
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
    if (read.base_offset < 0 || read.entries.size() > capacity / (legacy ? 12U : 32U) ||
        (read.entries.empty() && !read.end_of_directory)) return contract_error();

    std::array<std::byte, kDarwinDirectoryReadLimit> records{};
    std::size_t used = 0;
    const auto put = [](std::span<std::byte> output, std::size_t at, std::uint64_t value, std::size_t width) {
        for (std::size_t index = 0; index < width; ++index) {
            output[at + index] = static_cast<std::byte>((value >> (8 * index)) & 0xff);
        }
    };
    for (const auto& entry : read.entries) {
        const auto size = legacy
            ? (entry.name.size() > 255U ? std::size_t{0} : ((8U + entry.name.size() + 1U + 3U) & ~std::size_t{3}))
            : darwin_dirent64_record_size(entry.name.size());
        const bool valid_type = entry.type == 0 || entry.type == 1 || entry.type == 2 || entry.type == 4 ||
                                entry.type == 6 || entry.type == 8 || entry.type == 10 || entry.type == 12 || entry.type == 14;
        if (entry.name.empty() || size == 0 || size > capacity - used || !valid_type ||
            entry.name.find('\0') != std::string::npos || entry.name.find('/') != std::string::npos) {
            return contract_error();
        }
        if (legacy) {
            put(records, used, static_cast<std::uint32_t>(entry.inode), 4);
            put(records, used + 4, size, 2);
            records[used + 6] = static_cast<std::byte>(entry.type);
            records[used + 7] = static_cast<std::byte>(entry.name.size());
            for (std::size_t index = 0; index < entry.name.size(); ++index) {
                records[used + 8U + index] = static_cast<std::byte>(static_cast<unsigned char>(entry.name[index]));
            }
        } else {
            put(records, used, entry.inode, 8);
            put(records, used + 8, entry.seek_offset, 8);
            put(records, used + 16, size, 2);
            put(records, used + 18, entry.name.size(), 2);
            records[used + 20] = static_cast<std::byte>(entry.type);
            for (std::size_t index = 0; index < entry.name.size(); ++index) {
                records[used + kDarwinDirentNameOffset + index] = static_cast<std::byte>(
                    static_cast<unsigned char>(entry.name[index]));
            }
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
    MachContext& context,
    const MachThreadIdentity* current_thread,
    bool cooperative,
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
                if (host_result.error == kDarwinErrnoEagain && cooperative && current_thread != nullptr) {
                    const auto dflags = host.descriptor_flags(fd);
                    if (dflags && (dflags.status_flags & kDarwinOpenNonblock) == 0U) {
                        DarwinHostServices::HostPollQuery q{};
                        q.fd = fd;
                        q.events = kDarwinPollOut;
                        std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                        (void)host.query_descriptor_readiness(arr);
                        MachWaitContinuation saved{};
                        saved.thread = *current_thread;
                        saved.resume_pc = state.pc;
                        saved.call_number = static_cast<std::int64_t>(syscall_number);
                        for (std::size_t i = 0; i < saved.arguments.size(); ++i) saved.arguments[i] = state.x[i];
                        saved.kind = MachWaitKind::io_wait;
                        saved.io_wait = GuestIoWaitSpec{true, GuestIoWaitMode::fd_write, fd, {}, arr[0].is_host_socket, false, 0};
                        if (context.begin_io_wait(saved) == 0U) {
                            return {SyscallDispatchError::none, SyscallAction::block_thread, syscall_number, 0};
                        }
                    }
                }
                if (host_result.error == kDarwinErrnoEpipe) {
                    post_sigpipe_if_enabled(host, context, current_thread, fd);
                }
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
    MachContext& context,
    const MachThreadIdentity* current_thread,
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
        if (probe.error == kDarwinErrnoEpipe) {
            post_sigpipe_if_enabled(host, context, current_thread, fd);
        }
        return fail(probe.error);
    }

    std::uint64_t total_written = 0;
    const auto stop = [&](std::uint32_t error) {
        if (total_written == 0U) {
            if (error == kDarwinErrnoEpipe) {
                post_sigpipe_if_enabled(host, context, current_thread, fd);
            }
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
    MachContext& context,
    const MachThreadIdentity* current_thread,
    bool cooperative,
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
        if (host_result.error == kDarwinErrnoEagain && cooperative && current_thread != nullptr) {
            const auto dflags = host.descriptor_flags(fd);
            if (dflags && (dflags.status_flags & kDarwinOpenNonblock) == 0U) {
                DarwinHostServices::HostPollQuery q{};
                q.fd = fd;
                q.events = kDarwinPollIn;
                std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                (void)host.query_descriptor_readiness(arr);
                MachWaitContinuation saved{};
                saved.thread = *current_thread;
                saved.resume_pc = state.pc;
                saved.call_number = static_cast<std::int64_t>(syscall_number);
                for (std::size_t i = 0; i < saved.arguments.size(); ++i) saved.arguments[i] = state.x[i];
                saved.kind = MachWaitKind::io_wait;
                saved.io_wait = GuestIoWaitSpec{true, GuestIoWaitMode::fd_read, fd, {}, arr[0].is_host_socket, false, 0};
                if (context.begin_io_wait(saved) == 0U) {
                    return {SyscallDispatchError::none, SyscallAction::block_thread, syscall_number, 0};
                }
            }
        }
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

// XNU syscalls.master #540/#542: ssize_t preadv(int fd, const struct iovec *iov, int iovcnt, off_t offset).
// Scatter-reads from an explicit file offset without moving the descriptor's file offset.
[[nodiscard]] SyscallDispatchResult dispatch_preadv(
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
    const auto offset = static_cast<std::int64_t>(state.x[3]);
    if (count == 0U || count > kDarwinIovMax || offset == -1) {
        return fail(kDarwinErrnoEinval);
    }

    std::array<std::byte, kDarwinIovMax * kDarwinIovecSize> vectors{};
    const std::size_t vector_bytes = static_cast<std::size_t>(count) * kDarwinIovecSize;
    if (!address_space.read(vector_address, std::span<std::byte>(vectors.data(), vector_bytes))) {
        return fail(kDarwinErrnoEfault);
    }
    const auto field = [&](std::size_t index, std::size_t off) {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
            value |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(
                         vectors[index * kDarwinIovecSize + off + i]))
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

    const HostRandomAccessResult descriptor = host.random_access_status(fd, false);
    if (!descriptor) {
        return fail(descriptor.error);
    }
    if (offset < 0 && !descriptor.character_device) {
        return fail(kDarwinErrnoEinval);
    }
    constexpr std::int64_t kMaxOffset = std::numeric_limits<std::int64_t>::max();
    std::int64_t position = offset;
    std::uint64_t total_read = 0;
    const auto stop = [&](std::uint32_t error) {
        if (total_read == 0U) set_error(state, error);
        else set_success(state, total_read);
        return finish();
    };
    std::array<std::byte, kIoChunkSize> chunk{};
    for (std::size_t index = 0; index < count; ++index) {
        std::uint64_t guest_address = field(index, 0U);
        std::uint64_t remaining = field(index, 8U);
        while (remaining != 0U) {
            if (position == kMaxOffset) {
                set_success(state, total_read);
                return finish();
            }
            std::size_t requested = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, chunk.size()));
            if (position >= 0) {
                requested = static_cast<std::size_t>(
                    std::min<std::uint64_t>(requested, static_cast<std::uint64_t>(kMaxOffset - position)));
            }
            if (!address_space.probe_write(guest_address, requested)) {
                return stop(kDarwinErrnoEfault);
            }
            const HostReadResult read_res = host.read_at(
                fd, std::span<std::byte>(chunk.data(), requested), position);
            if (!read_res) {
                return stop(read_res.error);
            }
            if (read_res.bytes_read > requested) {
                return contract_violation();
            }
            if (read_res.bytes_read == 0U) {
                set_success(state, total_read);
                return finish();
            }
            if (!address_space.write(guest_address, std::span<const std::byte>(chunk.data(), read_res.bytes_read))) {
                return stop(kDarwinErrnoEfault);
            }
            total_read += read_res.bytes_read;
            position += static_cast<std::int64_t>(read_res.bytes_read);
            if (read_res.bytes_read != requested) {
                set_success(state, total_read);
                return finish();
            }
            remaining -= requested;
            if (remaining != 0U && guest_address > std::numeric_limits<std::uint64_t>::max() - requested) {
                return stop(kDarwinErrnoEfault);
            }
            guest_address += requested;
        }
    }
    set_success(state, total_read);
    return finish();
}

// XNU syscalls.master #541/#543: ssize_t pwritev(int fd, const struct iovec *iov, int iovcnt, off_t offset).
// Gather-writes at an explicit file offset, ignoring O_APPEND and preserving the descriptor's file offset.
[[nodiscard]] SyscallDispatchResult dispatch_pwritev(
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
    const auto offset = static_cast<std::int64_t>(state.x[3]);
    if (count == 0U || count > kDarwinIovMax || offset == -1) {
        return fail(kDarwinErrnoEinval);
    }

    std::array<std::byte, kDarwinIovMax * kDarwinIovecSize> vectors{};
    const std::size_t vector_bytes = static_cast<std::size_t>(count) * kDarwinIovecSize;
    if (!address_space.read(vector_address, std::span<std::byte>(vectors.data(), vector_bytes))) {
        return fail(kDarwinErrnoEfault);
    }
    const auto field = [&](std::size_t index, std::size_t off) {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
            value |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(
                         vectors[index * kDarwinIovecSize + off + i]))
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

    const HostRandomAccessResult descriptor = host.random_access_status(fd, true);
    if (!descriptor) {
        return fail(descriptor.error);
    }
    if (offset < 0 && !descriptor.character_device) {
        return fail(kDarwinErrnoEinval);
    }
    constexpr std::int64_t kMaxOffset = std::numeric_limits<std::int64_t>::max();
    if (offset == kMaxOffset) {
        return fail(kDarwinErrnoEfbig);
    }

    std::int64_t position = offset;
    std::uint64_t total_written = 0;
    const auto stop = [&](std::uint32_t error) {
        if (total_written == 0U) set_error(state, error);
        else set_success(state, total_written);
        return finish();
    };
    std::array<std::byte, kIoChunkSize> chunk{};
    for (std::size_t index = 0; index < count; ++index) {
        std::uint64_t guest_address = field(index, 0U);
        std::uint64_t remaining = field(index, 8U);
        while (remaining != 0U) {
            if (position == kMaxOffset) {
                return stop(kDarwinErrnoEfbig);
            }
            std::size_t requested = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, chunk.size()));
            if (position >= 0) {
                requested = static_cast<std::size_t>(
                    std::min<std::uint64_t>(requested, static_cast<std::uint64_t>(kMaxOffset - position)));
            }
            if (!address_space.read(guest_address, std::span<std::byte>(chunk.data(), requested))) {
                return stop(kDarwinErrnoEfault);
            }
            const HostWriteResult written = host.write_at(
                fd, std::span<const std::byte>(chunk.data(), requested), position);
            if (!written) {
                return stop(written.error);
            }
            if (written.bytes_written > requested) {
                return contract_violation();
            }
            total_written += written.bytes_written;
            position += static_cast<std::int64_t>(written.bytes_written);
            if (written.bytes_written != requested) {
                set_success(state, total_written);
                return finish();
            }
            remaining -= requested;
            if (remaining != 0U && guest_address > std::numeric_limits<std::uint64_t>::max() - requested) {
                return stop(kDarwinErrnoEfault);
            }
            guest_address += requested;
        }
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
    constexpr std::uint64_t max_noaccess_reserve_size = 64ULL * 1024ULL * 1024ULL * 1024ULL;
    constexpr std::size_t max_mappings = 4096;
    constexpr std::uint32_t prot_mask = 7U;
    constexpr std::uint32_t kDarwinMapNoreserve = 0x0040U;
    constexpr std::uint32_t valid_flags =
        kDarwinMapPrivate | kDarwinMapFixed | kDarwinMapNoreserve | kDarwinMapNoextend |
        kDarwinMapHassemaphore | kDarwinMapNocache | kDarwinMapJit | kDarwinMapAnonymous |
        kDarwinMapResilientCodesign | kDarwinMapResilientMedia | kDarwinMapUnix03 | kDarwinMapShared;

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
    const bool jit = (flags & kDarwinMapJit) != 0;
    constexpr std::uint64_t max_jit_allocation_size = 1024ULL * 1024ULL * 1024ULL;
    const std::uint64_t size_limit = (anonymous && prot == 0U)
        ? max_noaccess_reserve_size
        : (jit ? max_jit_allocation_size : max_allocation_size);
    if (rounded_size > size_limit) {
        return reject(kDarwinErrnoEnomem);
    }
    const auto hint = state.x[0];
    if (fixed && (hint < page_offset || (hint - page_offset) % page_size != 0 ||
                  hint - page_offset > std::numeric_limits<std::uint64_t>::max() - rounded_size)) {
        return reject(kDarwinErrnoEinval);
    }
    // XNU bsd/kern/kern_mman.c: MAP_JIT requires MAP_ANON | MAP_PRIVATE (never MAP_SHARED).
    if (jit && (!anonymous || shared || !(flags & kDarwinMapPrivate))) {
        return reject(kDarwinErrnoEinval);
    }

    // XNU chooses sharing whenever MAP_SHARED is set, even with MAP_PRIVATE.
    // Without MAP_UNIX03 a missing sharing flag defaults to a private map.
    // For MAP_ANON, Darwin accepts fd == -1 or VM_MAKE_TAG(tag) == (tag << 24).
    const bool executable = (prot & 4U) != 0;
    const bool valid_anon_fd = fd == -1 ||
        ((static_cast<std::uint32_t>(fd) & 0x00ffffffU) == 0U && fd != 0);
    if ((!jit && executable && (anonymous || shared || prot != 5 || page_offset || !(flags & kDarwinMapPrivate))) ||
        (anonymous && (shared || !valid_anon_fd || position != 0U))) {
        return reject(kDarwinErrnoEnosys);
    }
    const std::uint64_t file_base = position - page_offset;
    std::uint64_t data_size = 0;
    std::uint64_t backed_size = rounded_size;
    Protection maximum_protection = jit
        ? (Protection::read | Protection::write | Protection::execute)
        : (Protection::read | Protection::write);
    std::shared_ptr<const std::byte> image_bytes;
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
        // dyld maps individual segments using offsets in the enclosing file.
        // Serve them from the same immutable snapshot that passed the guest's
        // signature registration, including zero padding in the last page.
        // Non-fixed, non-executable mappings can inspect the entire universal
        // file, including its header and the other architectures' slices.
        const auto* snapshot = !shared && (fixed || executable) ? host.dylib_snapshot(fd) : nullptr;
        if (snapshot && *snapshot) {
            const auto& image = **snapshot;
            if (!image.contents || image.text_size > image.size || image.size % page_size) return contract_violation();
            if (file_base < image.file_start) return reject(kDarwinErrnoEacces);
            const auto offset = file_base - image.file_start;
            const auto limit = executable ? image.text_size : image.size;
            if (offset > limit || rounded_size > limit - offset) return reject(kDarwinErrnoEacces);
            image_bytes = {image.contents, image.contents.get() + offset};
            if (executable) maximum_protection = Protection::read | Protection::execute;
        } else if (executable) {
            return reject(kDarwinErrnoEacces);
        } else if (!shared) {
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
    if (executable) protection = protection | Protection::execute;
    try {
        GuestAddressSpace prepared;
        const auto map_region = [&](std::uint64_t base, std::uint64_t size, bool available) {
            return size == 0 || static_cast<bool>(prepared.map(
                base, size, protection, maximum_protection, available,
                anonymous ? MappingSource::anonymous : MappingSource::file_snapshot));
        };
        if (image_bytes) {
            if (!prepared.map_private_file(*address, rounded_size, protection, maximum_protection,
                                           std::move(image_bytes))) return reject(kDarwinErrnoEnomem);
        } else if (shared) {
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
[[nodiscard]] std::uint64_t guest_record_u64(
    std::span<const std::byte> bytes, std::size_t offset) noexcept {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        value |= static_cast<std::uint64_t>(
            std::to_integer<unsigned char>(bytes[offset + i])) << (i * 8U);
    }
    return value;
}

[[nodiscard]] std::uint32_t pthread_record_u32(
    std::span<const std::byte> bytes, std::size_t offset) noexcept {
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4U; ++i) {
        value |= static_cast<std::uint32_t>(
            std::to_integer<unsigned char>(bytes[offset + i])) << (i * 8U);
    }
    return value;
}

// Private user locks are keyed by guest address within this Mach context.
// The compare and insertion share one serialized guest syscall boundary.
[[nodiscard]] SyscallDispatchResult dispatch_user_lock(CpuState& state, GuestAddressSpace& memory,
    DarwinHostServices& host, MachContext& context, const MachThreadIdentity* thread, bool cooperative,
    std::uint64_t number) {
    constexpr auto deadline_flag = 0x02000000U;
    const auto operation = static_cast<std::uint32_t>(state.x[0]);
    const auto opcode = operation & 0xffU;
    const auto address = state.x[1];
    const auto caller = thread ? *thread : context.main_thread_identity();
    const auto finish = [&](std::uint32_t error) {
        if (error && !(operation & kDarwinUlockNoErrno)) set_error(state, error);
        else set_success(state, 0ULL - error);
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    if (!address || (opcode != 1 && opcode != 2 && opcode != 5)) return finish(kDarwinErrnoEinval);
    if (number == kDarwinSysUlockWake) {
        if ((operation & ~0x010007ffU) || ((operation & 0x200U) && ((operation & 0x100U) || opcode == 2)) ||
            ((operation & 0x400U) && opcode != 2)) return finish(kDarwinErrnoEinval);
        const auto error = refresh_wait_deadlines(context, &host);
        if (error != MachTrapDispatchError::none) return {SyscallDispatchError::host_clock_failure, SyscallAction::resume, number, 0};
        return finish(context.wake_user_lock(address, operation, caller, static_cast<std::uint32_t>(state.x[2])));
    }
    const auto width = opcode == 5 ? 8U : 4U;
    if ((operation & ~0x0307'00ffU) || (address & (width - 1))) return finish(kDarwinErrnoEinval);
    std::array<std::byte, 8> bytes{};
    if (!memory.read(address, std::span{bytes}.first(width))) return finish(kDarwinErrnoEfault);
    const std::uint64_t expected = width == 4U ? static_cast<std::uint32_t>(state.x[2]) : state.x[2];
    if (guest_record_u64(bytes, 0) != expected) return finish(0);
    if (!cooperative) return finish(kDarwinErrnoEnotsup);
    const auto timeout = number == kDarwinSysUlockWait ? static_cast<std::uint32_t>(state.x[3]) * 1000ULL : state.x[3];
    std::uint64_t deadline = 0;
    if (timeout) {
        const auto now = host.monotonic_time();
        if (!now) return {SyscallDispatchError::host_clock_failure, SyscallAction::resume, number, 0};
        deadline = (operation & deadline_flag) ? timeout :
            (timeout > UINT64_MAX - now.nanoseconds ? UINT64_MAX : now.nanoseconds + timeout);
        if (deadline <= now.nanoseconds) return finish(kDarwinErrnoEtimedout);
    }
    const auto wait = capture_wait(state, caller, static_cast<std::int64_t>(number), MachWaitKind::user_lock, deadline);
    if (const auto error = context.begin_user_lock_wait(wait)) return finish(error);
    return {SyscallDispatchError::none, SyscallAction::block_thread, number, 0};
}

// XNU bsd/sys/event_private.h packs a kevent_qos_s into 72 bytes.
constexpr unsigned ev_add = 1, ev_delete = 2, ev_enable = 4, ev_disable = 8;
constexpr unsigned ev_oneshot = 16, ev_clear = 32, ev_receipt = 64, ev_dispatch = 128;
constexpr unsigned ev_udata_specific = 0x100, ev_vanished = 0x200, ev_error = 0x4000, ev_eof = 0x8000;

[[nodiscard]] std::uint64_t workq_timer_duration_ns(std::uint32_t fflags, std::uint64_t count) noexcept {
    constexpr auto max_u64 = std::numeric_limits<std::uint64_t>::max();
    if (count == 0) return 0;
    if ((fflags & (kDarwinNoteNseconds | kDarwinNoteMachtime)) != 0U) return count;
    if ((fflags & kDarwinNoteUseconds) != 0U) return count > max_u64 / 1000ULL ? max_u64 : count * 1000ULL;
    if ((fflags & kDarwinNoteSeconds) != 0U) return count > max_u64 / 1000000000ULL ? max_u64 : count * 1000000000ULL;
    return count > max_u64 / 1000000ULL ? max_u64 : count * 1000000ULL;
}

[[nodiscard]] std::uint32_t change_workq_event(MachContext& context, GuestAddressSpace& memory,
                                               DarwinHostServices& host,
                                               std::uint64_t workloop, std::array<std::byte, 72>& record,
                                               std::optional<std::pair<std::uint64_t, std::uint64_t>>& sync_wait_out) {
    const auto id = guest_record_u64(record, 0);
    const auto kind = pthread_record_u32(record, 8);
    const auto filter = static_cast<std::uint16_t>(kind);
    const auto action = kind >> 16;
    const auto notes = pthread_record_u32(record, 24);
    const bool thread_request = filter == GuestWorkqueue::workloop_filter;
    const bool fd_filter = filter == GuestWorkqueue::read_filter || filter == GuestWorkqueue::write_filter;
    const bool vnode_filter = filter == GuestWorkqueue::vnode_filter;
    const bool sock_filter = filter == GuestWorkqueue::sock_filter;
    const bool proc_filter = filter == GuestWorkqueue::proc_filter;
    const bool timer_filter = filter == GuestWorkqueue::timer_filter;
    const bool signal_filter = filter == GuestWorkqueue::signal_filter;
    if (!thread_request && !fd_filter && !vnode_filter && !sock_filter && !proc_filter && !timer_filter &&
        !signal_filter && filter != GuestWorkqueue::user_filter && filter != GuestWorkqueue::memory_filter &&
        filter != GuestWorkqueue::mach_filter) return kDarwinErrnoEnotsup;
    if (action & ~0x3ffU) return kDarwinErrnoEnotsup;
    constexpr auto vanish_required = ev_add | ev_dispatch | ev_udata_specific;
    if ((action & ev_vanished) && (action & vanish_required) != vanish_required) return kDarwinErrnoEinval;
    std::optional<std::uint64_t> specific;
    if (action & ev_udata_specific) specific = guest_record_u64(record, 16);
    auto& events = context.workqueue().events;
    auto it = std::find_if(events.begin(), events.end(), [&](const auto& event) {
        return event.workloop == workloop && event.ident == id && event.filter == filter && event.specific_udata == specific;
    });
    const bool creating = it == events.end();
    // NOTE_WL_THREAD_REQUEST is a single outstanding request per workloop.
    // NOTE_WL_SYNC_WAKE / NOTE_WL_SYNC_WAIT coordinate synchronous workloop handoffs.
    // Compare the masked queue state before committing any change, including
    // deletion. The serialized guest cannot switch threads during this read.
    constexpr auto note_thread_request = 0x001U, note_sync_wait = 0x004U, note_sync_wake = 0x008U;
    constexpr auto update_qos = 0x010U, end_ownership = 0x020U, discover_owner = 0x080U;
    constexpr auto ignore_stale = 0x100U, discover_lock_owner = 0x200U;
    if (thread_request) {
        if (!workloop) return kDarwinErrnoEnotsup;
        const std::uint32_t wl_cmd = notes & 0x8000000fU;
        const std::uint32_t wl_mods = notes & ~0x8000000fU;
        if (wl_cmd == note_sync_wake || wl_cmd == note_sync_wait) {
            constexpr std::uint32_t allowed_sync_mods =
                update_qos | end_ownership | discover_owner | ignore_stale | discover_lock_owner;
            if ((wl_mods & ~allowed_sync_mods) != 0U) return kDarwinErrnoEnotsup;
            const auto address = guest_record_u64(record, 48);
            if (address) {
                if (address & 7U) return kDarwinErrnoEinval;
                std::array<std::byte, 8> word{};
                if (!memory.read(address, word)) return kDarwinErrnoEfault;
                const auto current = guest_record_u64(word, 0);
                const auto mismatch = (current ^ guest_record_u64(record, 64)) & guest_record_u64(record, 56);
                store_guest_word(record, 64, current, 8);
                if (mismatch) return (notes & ignore_stale) ? 0 : 70; // ESTALE
            }
            if (wl_cmd == note_sync_wake) {
                context.wake_workloop_sync(workloop, id, (action & ev_delete) == 0U);
            } else if ((action & ev_delete) != 0U) {
                context.wake_workloop_sync(workloop, id, false);
            } else {
                auto& prewakes = context.workqueue().sync_wakes;
                const auto pair = std::pair<std::uint64_t, std::uint64_t>{workloop, id};
                if (const auto pit = std::find(prewakes.begin(), prewakes.end(), pair); pit != prewakes.end()) {
                    prewakes.erase(pit);
                } else {
                    sync_wait_out = pair;
                }
            }
            return 0;
        }
        if ((notes & ~(update_qos | ignore_stale | end_ownership | discover_owner | discover_lock_owner)) != note_thread_request) {
            return kDarwinErrnoEnotsup;
        }
        if (id != workloop || specific || ((action & ev_delete) && (notes & update_qos))) return kDarwinErrnoEinval;
        if ((creating && (action & ev_add) && !(action & ev_delete)) || (notes & update_qos)) {
            const auto qos = (pthread_record_u32(record, 12) >> 8) & 0x3fU;
            if (!qos || (qos & (qos - 1))) return kDarwinErrnoErange;
        }
        const auto address = guest_record_u64(record, 48);
        if (address) {
            if (address & 7U) return kDarwinErrnoEinval;
            std::array<std::byte, 8> word{};
            if (!memory.read(address, word)) return kDarwinErrnoEfault;
            const auto current = guest_record_u64(word, 0);
            const auto mismatch = (current ^ guest_record_u64(record, 64)) & guest_record_u64(record, 56);
            store_guest_word(record, 64, current, 8);
            if (mismatch) return (notes & ignore_stale) ? 0 : 70; // ESTALE
        }
    }
    if (action & ev_delete) {
        if (creating) return kDarwinErrnoEnoent;
        events.erase(it);
        return 0;
    }
    if (creating && !(action & ev_add)) return kDarwinErrnoEnoent;
    if (fd_filter || sock_filter) {
        if (id > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) return kDarwinErrnoEbadf;
        DarwinHostServices::HostPollQuery q{};
        q.fd = static_cast<std::int32_t>(id);
        q.events = sock_filter
            ? static_cast<std::int16_t>(kDarwinPollIn | kDarwinPollOut)
            : (filter == GuestWorkqueue::read_filter ? kDarwinPollIn : kDarwinPollOut);
        std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
        if (host.query_descriptor_readiness(arr) == 0U && (arr[0].revents & kDarwinPollNval) != 0) {
            return kDarwinErrnoEbadf;
        }
    } else if (vnode_filter) {
        if (id > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) return kDarwinErrnoEbadf;
        const auto vres = host.query_vnode_events(static_cast<std::int32_t>(id), 0ULL);
        if (!vres || vres.closed) return vres.error != 0U ? vres.error : kDarwinErrnoEbadf;
    } else if (proc_filter) {
        if (id == 0 || id > UINT32_MAX) return kDarwinErrnoEsrch;
        if (!host.peek_child_exit(static_cast<std::uint32_t>(id))) return kDarwinErrnoEsrch;
    } else if (signal_filter) {
        if (id == 0 || id >= kDarwinNsig) return kDarwinErrnoEinval;
    } else if (filter == GuestWorkqueue::mach_filter) {
        const auto name = static_cast<std::uint32_t>(id);
        if (name != id || (!context.is_receive_port(name) && !context.is_port_set(name))) return kDarwinErrnoEnoent;
        if (context.is_special_reply_port(name)) return kDarwinErrnoEnotsup;
        if (!creating && ((notes ^ it->interests) & kMachRcvMsg)) return kDarwinErrnoEinval;
        if ((notes & kMachRcvMsg) && !mach_trailer_size(notes)) return kDarwinErrnoEnotsup;
    }
    if (creating) {
        if (filter == GuestWorkqueue::memory_filter && (notes & ~0xf000003fU)) return kDarwinErrnoEnotsup;
        if (events.size() >= GuestWorkqueue::max_events) return kDarwinErrnoEnomem;
        try {
            events.emplace_back();
        } catch (const std::bad_alloc&) {
            return kDarwinErrnoEnomem;
        }
        it = events.end() - 1;
        it->workloop = workloop;
        it->ident = id;
        it->filter = filter;
        it->specific_udata = specific;
        it->record = record;
        it->report_vanish = (action & ev_vanished) != 0;
        auto behavior = action & ~ev_vanished;
        if (behavior & ev_disable) behavior &= ~ev_enable;
        if (thread_request) behavior |= ev_clear;
        if (filter == GuestWorkqueue::memory_filter) {
            behavior |= ev_clear;
            std::fill(it->record.begin() + 32, it->record.end(), std::byte{});
        }
        store_guest_word(it->record, 10, behavior, 2);
    }
    if (action & (ev_enable | ev_add)) it->disabled = false;
    if (action & ev_disable) it->disabled = true;
    store_guest_word(it->record, 16, guest_record_u64(record, 16), 8);
    if (thread_request) {
        if (notes & update_qos) store_guest_word(it->record, 12, pthread_record_u32(record, 12), 4);
        store_guest_word(it->record, 32, 0, 8);
        std::copy(record.begin() + 40, record.end(), it->record.begin() + 40);
        it->value = notes;
        it->ready = true;
    } else if (fd_filter || sock_filter) {
        it->interests = notes;
        if (creating && sock_filter) it->value = 0U;
        store_guest_word(it->record, 12, pthread_record_u32(record, 12), 4);
    } else if (vnode_filter) {
        it->interests = notes;
        if (creating) {
            it->value = 0U;
            it->vnode_seq = host.query_vnode_events(static_cast<std::int32_t>(id), 0ULL).latest_seq;
        }
        store_guest_word(it->record, 12, pthread_record_u32(record, 12), 4);
    } else if (timer_filter) {
        it->interests = notes;
        store_guest_word(it->record, 10, (action & ~ev_vanished) | ev_clear | ((notes & kDarwinNoteAbsolute) ? ev_oneshot : 0U), 2);
        store_guest_word(it->record, 12, pthread_record_u32(record, 12), 4);
        store_guest_word(it->record, 24, notes, 4);
        store_guest_word(it->record, 28, 0, 4);
        const auto data = guest_record_u64(record, 32);
        const auto dur = workq_timer_duration_ns(notes, data);
        const bool continuous = (notes & 0x80U) != 0U; // NOTE_MACH_CONTINUOUS_TIME
        const auto now_sample = continuous ? host.continuous_time() : host.monotonic_time();
        const std::uint64_t now = now_sample ? now_sample.nanoseconds : 0ULL;
        it->timer_absolute = (notes & kDarwinNoteAbsolute) != 0U;
        it->timer_period_ns = dur;
        it->timer_fired_once = false;
        if (it->timer_absolute) {
            it->timer_next_ns = dur;
        } else {
            it->timer_next_ns = (now > UINT64_MAX - dur) ? UINT64_MAX : now + dur;
        }
        // NOTE_BACKGROUND / NOTE_MACH_CONTINUOUS_TIME / NOTE_CRITICAL / NOTE_LEEWAY accepted.
    } else if (proc_filter) {
        it->interests = notes;
        store_guest_word(it->record, 12, pthread_record_u32(record, 12), 4);
    } else if (signal_filter) {
        it->interests = notes;
        store_guest_word(it->record, 12, pthread_record_u32(record, 12), 4);
    } else if (filter == GuestWorkqueue::mach_filter) {
        it->interests = notes;
        std::copy_n(record.begin() + 40, 16, it->record.begin() + 40);
    } else if (filter == GuestWorkqueue::memory_filter) {
        it->interests = notes & 0xf000003fU;
    } else {
        const auto value = notes & 0x00ffffffU;
        if (creating) it->value = value;
        else switch (notes >> 30) {
        case 1: it->value &= value; break;
        case 2: it->value |= value; break;
        case 3: it->value = value; break;
        }
        store_guest_word(it->record, 32, guest_record_u64(record, 32), 8);
        if (notes & 0x01000000U) it->ready = true;
    }
    return 0;
}

// Receive into ext[0..1] or just report the selected port. Inspect the same
// queue head as mach_msg so reserved messages stay with their waiting thread.
void deliver_mach_event(MachContext& context, GuestAddressSpace& memory, const MachContext::PendingMessage& pending,
                        std::uint32_t name, std::uint32_t options, std::array<std::byte, 72>& record) {
    store_guest_word(record, 24, 0, 8);
    store_guest_word(record, 56, 0, 8);
    store_guest_word(record, 64, 0, 8);
    if (!(options & kMachRcvMsg)) {
        store_guest_word(record, 32, pending.member, 8);
        return;
    }
    const auto address = guest_record_u64(record, 40);
    const auto capacity = pthread_record_u32(record, 48);
    const auto size = ((pending.size + 3) & ~std::size_t{3}) + mach_trailer_size(options);
    auto result = kMachRcvTooLarge;
    if (size + pending.auxiliary_size <= capacity) {
        MachMessageReceiveBuffers buffers{{address, size}, {}, true};
        if (pending.auxiliary_size) buffers.auxiliary = MachMessageBuffer{address + size, pending.auxiliary_size};
        result = context.receive_message(name, memory, buffers, options & (kMachMsgReceiveOptions | kMachRcvVoucher), true);
    }
    // A short kevent receive reports the size in ext[1], never in the buffer.
    const bool identify = result == kMachRcvTooLarge && (!capacity || (options & kMachRcvLargeIdentity));
    store_guest_word(record, 24, result, 4);
    store_guest_word(record, 32, identify ? pending.member : 0, 8);
    store_guest_word(record, 48, result == kMachRcvTooLarge ? pending.size : size, 8);
    store_guest_word(record, 64, pending.auxiliary_size, 8);
}

// Immediate, single-change operations on the process workqueue or a named workloop.
[[nodiscard]] SyscallDispatchResult dispatch_workq_event(
    CpuState& state, GuestAddressSpace& memory, DarwinHostServices& host, MachContext& context,
    const MachThreadIdentity* thread, bool cooperative, std::uint64_t number) {
    const auto finish = [&](std::uint32_t error, std::uint32_t count = 0) {
        if (error) set_error(state, error);
        else set_success(state, count);
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    constexpr std::uint32_t immediate = 1, errors_only = 2, workq = 0x20, named = 0x400;
    auto& queue = context.workqueue();
    const bool by_id = number == kDarwinSysKeventId;
    const auto workloop = by_id ? state.x[0] : 0;
    const auto flags = static_cast<std::uint32_t>(state.x[7]);
    const auto changes = static_cast<std::int32_t>(state.x[2]);
    const auto capacity = static_cast<std::int32_t>(state.x[4]);
    if (changes < 0 || capacity < 0) return finish(kDarwinErrnoEinval);
    if (by_id && (!workloop || workloop == UINT64_MAX)) return finish(kDarwinErrnoEinval);
    constexpr std::uint32_t stack_data = 8, must_exist = 0x20000, must_not_exist = 0x40000;
    const auto lookup_flags = by_id ? must_exist | must_not_exist : 0U;
    if (!queue.open || (!by_id && static_cast<std::int32_t>(state.x[0]) != -1) ||
        !(flags & (immediate | errors_only)) || (flags & ~(immediate | errors_only | stack_data | lookup_flags)) != (by_id ? named : workq) ||
        changes > 16 || (state.x[5] && !state.x[6])) return finish(kDarwinErrnoEnotsup);
    if (flags & lookup_flags) {
        if ((flags & lookup_flags) == lookup_flags) return finish(kDarwinErrnoEinval);
        const bool exists = queue.active_workloop == workloop || std::any_of(queue.events.begin(), queue.events.end(),
            [workloop](const auto& event) { return event.workloop == workloop; });
        if (!exists && (flags & must_exist)) return finish(kDarwinErrnoEnoent);
        if (exists && (flags & must_not_exist)) return finish(17); // EEXIST
    }
    std::array<std::byte, 8> available{};
    if (state.x[6] && (!memory.read(state.x[6], available) || !memory.probe_write(state.x[6], available.size()))) {
        return finish(kDarwinErrnoEfault);
    }

    std::uint32_t emitted = 0;
    std::optional<std::pair<std::uint64_t, std::uint64_t>> sync_wait;
    for (std::int32_t ci = 0; ci < changes; ++ci) {
        std::array<std::byte, 72> record{};
        const auto offset = static_cast<std::uint64_t>(ci) * record.size();
        if (state.x[1] > UINT64_MAX - offset || !memory.read(state.x[1] + offset, record)) return finish(kDarwinErrnoEfault);
        const auto error = change_workq_event(context, memory, host, workloop, record, sync_wait);
        const auto action = pthread_record_u32(record, 8) >> 16;
        if (static_cast<std::int32_t>(emitted) < capacity && (error || (action & ev_receipt))) {
            store_guest_word(record, 10, action | ev_error, 2);
            store_guest_word(record, 32, error, 8);
            if (!memory.write(state.x[3] + static_cast<std::uint64_t>(emitted) * record.size(), record)) {
                return finish(kDarwinErrnoEfault);
            }
            ++emitted;
        } else if (error) {
            return finish(error);
        }
    }
    if (sync_wait && cooperative) {
        auto& prewakes = queue.sync_wakes;
        if (const auto pit = std::find(prewakes.begin(), prewakes.end(), *sync_wait); pit != prewakes.end()) {
            prewakes.erase(pit);
        } else {
            const auto caller = thread ? *thread : context.main_thread_identity();
            MachWaitContinuation wait = capture_wait(
                state, caller, static_cast<std::int64_t>(number), MachWaitKind::workloop_sync, 0U);
            wait.arguments[0] = sync_wait->first;
            wait.arguments[1] = sync_wait->second;
            wait.arguments[2] = emitted;
            if (const auto werr = context.begin_workloop_sync_wait(wait)) return finish(werr);
            return {SyscallDispatchError::none, SyscallAction::block_thread, number, 0};
        }
    }
    if (emitted > 0) return finish(0, emitted);
    if (!capacity || (flags & errors_only)) return finish(0);
    auto& events = queue.events;
    const auto now_sample = host.monotonic_time();
    const std::uint64_t now = now_sample ? now_sample.nanoseconds : 0ULL;
    for (auto it = events.begin(); it != events.end(); ++it) {
        auto& event = *it;
        if (event.workloop != workloop || event.disabled) continue;
        auto output = event.record;
        auto behavior = pthread_record_u32(output, 8) >> 16;
        store_guest_word(output, 24, event.value, 8);
        if (event.filter == GuestWorkqueue::mach_filter) {
            const auto name = static_cast<std::uint32_t>(event.ident);
            if (!context.is_receive_port(name) && !context.is_port_set(name)) {
                behavior |= ev_oneshot | (event.report_vanish ? ev_vanished : ev_eof);
                store_guest_word(output, 10, behavior, 2);
                store_guest_word(output, 32, 0, 8);
            } else {
                const auto pending = context.pending_message(name);
                if (!pending) continue;
                if (!memory.probe_write(state.x[3], output.size())) return finish(kDarwinErrnoEfault);
                // With no fixed receive buffer, kevent can carve the message,
                // trailer and auxiliary bytes out of the caller's data area.
                const auto remaining = guest_record_u64(available, 0);
                const auto size = ((pending->size + 3) & ~std::size_t{3}) + mach_trailer_size(event.interests) + pending->auxiliary_size;
                const bool carve = (event.interests & kMachRcvMsg) && !pthread_record_u32(output, 48) &&
                    state.x[5] && size <= remaining;
                if (carve) {
                    if (state.x[5] > UINT64_MAX - remaining) return finish(kDarwinErrnoEfault);
                    store_guest_word(output, 40, state.x[5] + ((flags & stack_data) ? remaining - size : 0), 8);
                    store_guest_word(output, 48, size, 8);
                }
                deliver_mach_event(context, memory, *pending, name, event.interests, output);
                if (carve && !pthread_record_u32(output, 24)) {
                    store_guest_word(available, 0, remaining - size, 8);
                    if (!memory.write(state.x[6], available)) return finish(kDarwinErrnoEfault);
                }
            }
        } else if (event.filter == GuestWorkqueue::read_filter || event.filter == GuestWorkqueue::write_filter) {
            DarwinHostServices::HostPollQuery q{};
            q.fd = static_cast<std::int32_t>(event.ident);
            q.events = (event.filter == GuestWorkqueue::read_filter) ? kDarwinPollIn : kDarwinPollOut;
            std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
            if (host.query_descriptor_readiness(arr) != 0U) continue;
            if (arr[0].revents & kDarwinPollNval) {
                behavior |= ev_oneshot | (event.report_vanish ? ev_vanished : ev_eof);
                store_guest_word(output, 10, behavior, 2);
                store_guest_word(output, 32, 0, 8);
            } else {
                const bool hit = (event.filter == GuestWorkqueue::read_filter)
                    ? ((arr[0].revents & (kDarwinPollIn | kDarwinPollHup | kDarwinPollErr)) != 0)
                    : ((arr[0].revents & (kDarwinPollOut | kDarwinPollHup | kDarwinPollErr)) != 0);
                if (!hit) continue;
                if (arr[0].eof || (arr[0].revents & kDarwinPollHup)) {
                    behavior |= ev_eof;
                    store_guest_word(output, 10, behavior, 2);
                }
                const auto avail = (event.filter == GuestWorkqueue::read_filter) ? arr[0].read_bytes : arr[0].write_bytes;
                store_guest_word(output, 24, 0, 8);
                store_guest_word(output, 32, static_cast<std::uint64_t>(avail), 8);
            }
        } else if (event.filter == GuestWorkqueue::vnode_filter) {
            const auto vres = host.query_vnode_events(static_cast<std::int32_t>(event.ident), event.vnode_seq);
            if (!vres || vres.closed) {
                behavior |= ev_oneshot | (event.report_vanish ? ev_vanished : ev_eof);
                store_guest_word(output, 10, behavior, 2);
                store_guest_word(output, 24, 0, 8);
                store_guest_word(output, 32, 0, 8);
            } else {
                const std::uint32_t combined = event.value | vres.notes;
                const std::uint32_t matched = combined & event.interests;
                if (matched == 0U) {
                    if (vres.latest_seq > event.vnode_seq) event.vnode_seq = vres.latest_seq;
                    continue;
                }
                event.vnode_seq = vres.latest_seq;
                event.value = (behavior & (ev_clear | ev_dispatch)) ? 0U : combined;
                store_guest_word(output, 24, matched, 4);
                store_guest_word(output, 28, 0, 4);
                store_guest_word(output, 32, 0, 8);
            }
        } else if (event.filter == GuestWorkqueue::sock_filter) {
            DarwinHostServices::HostPollQuery q{};
            q.fd = static_cast<std::int32_t>(event.ident);
            q.events = static_cast<std::int16_t>(kDarwinPollIn | kDarwinPollOut);
            std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
            if (host.query_descriptor_readiness(arr) != 0U) continue;
            if (arr[0].revents & kDarwinPollNval) {
                behavior |= ev_oneshot | (event.report_vanish ? ev_vanished : ev_eof);
                store_guest_word(output, 10, behavior, 2);
                store_guest_word(output, 32, 0, 8);
            } else {
                const std::uint32_t matched = arr[0].sock_notes & event.interests;
                const std::uint32_t newly_ready = matched & ~(event.value & kDarwinEvfiltSockLevelMask);
                if (newly_ready == 0U && arr[0].sock_error == 0U) continue;
                event.value |= (newly_ready & kDarwinEvfiltSockLevelMask);
                store_guest_word(output, 24, newly_ready, 4);
                store_guest_word(output, 28, 0, 4);
                if (arr[0].sock_error != 0U) {
                    behavior |= ev_eof;
                    store_guest_word(output, 10, behavior, 2);
                    store_guest_word(output, 32, arr[0].sock_error, 8);
                } else {
                    std::uint32_t sstate = 0U;
                    if (arr[0].sock_notes & kDarwinNoteConnected) sstate |= kDarwinSockevConnected;
                    if (arr[0].sock_notes & kDarwinNoteDisconnected) sstate |= kDarwinSockevDisconnected;
                    store_guest_word(output, 32, sstate, 8);
                }
            }
        } else if (event.filter == GuestWorkqueue::timer_filter) {
            if (event.timer_absolute && event.timer_fired_once) continue;
            const bool continuous = (event.interests & 0x80U) != 0U;
            const auto tnow_sample = continuous ? host.continuous_time() : host.monotonic_time();
            const std::uint64_t tnow = tnow_sample ? tnow_sample.nanoseconds : now;
            if (tnow < event.timer_next_ns) continue;
            std::uint64_t expiries = 1;
            if (event.timer_absolute || event.timer_period_ns == 0) {
                event.timer_fired_once = true;
            } else {
                expiries = 1ULL + (tnow - event.timer_next_ns) / event.timer_period_ns;
                const auto advance = expiries > (UINT64_MAX - event.timer_next_ns) / event.timer_period_ns
                    ? UINT64_MAX - event.timer_next_ns : expiries * event.timer_period_ns;
                event.timer_next_ns += advance;
            }
            store_guest_word(output, 24, event.interests, 4);
            store_guest_word(output, 28, 0, 4);
            store_guest_word(output, 32, expiries, 8);
            store_guest_word(output, 40, 0, 8);
        } else if (event.filter == GuestWorkqueue::proc_filter) {
            const auto exited = host.peek_child_exit(static_cast<std::uint32_t>(event.ident));
            if (!exited) continue;
            constexpr std::uint32_t note_exit = 0x80000000U;
            constexpr std::uint32_t note_exitstatus = 0x04000000U;
            const std::uint32_t fflags = note_exit | (event.interests & note_exitstatus);
            behavior |= ev_eof | ev_oneshot;
            store_guest_word(output, 10, behavior, 2);
            store_guest_word(output, 24, fflags, 4);
            store_guest_word(output, 28, 0, 4);
            store_guest_word(output, 32, (event.interests & note_exitstatus) ? static_cast<std::uint32_t>(exited.wait_status) : 0U, 8);
        } else if (event.filter == GuestWorkqueue::signal_filter) {
            const std::uint32_t bit = 1U << static_cast<std::uint32_t>(event.ident - 1U);
            if ((context.signals().pending_process & bit) == 0U) continue;
            context.signals().pending_process &= ~bit;
            store_guest_word(output, 24, 0, 8);
            store_guest_word(output, 32, 1, 8);
        } else if (!event.ready) continue;
        if (!memory.write(state.x[3], output)) return finish(kDarwinErrnoEfault);
        if (behavior & ev_oneshot) events.erase(it);
        else {
            if (behavior & ev_dispatch) event.disabled = true;
            if (behavior & ev_clear) event.ready = false;
            if (event.filter == GuestWorkqueue::memory_filter) event.value = 0;
        }
        return finish(0, 1);
    }
    return finish(0);
}

[[nodiscard]] SyscallDispatchResult dispatch_bsdthread_register(
    CpuState& state,
    GuestAddressSpace& address_space,
    MachContext& context,
    std::uint64_t syscall_number) {
    const auto reject = [&](std::uint32_t error) {
        set_error(state, error);
        return SyscallDispatchResult{
            SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    if (context.pthread_registered()) return reject(kDarwinErrnoEinval);
    const auto pthread_size = static_cast<std::int32_t>(
        static_cast<std::uint32_t>(state.x[2]));
    if (pthread_size < 0 || pthread_size > 64 * 1024) {
        return reject(kDarwinErrnoEinval);
    }
    PthreadRegistrationPreflight candidate{};
    // ARM64e binaries pass PAC-signed code pointers for threadstart and wqthread.
    candidate.threadstart = PointerAuthenticator::strip(state.x[0]);
    candidate.wqthread = PointerAuthenticator::strip(state.x[1]);
    candidate.pthread_size = static_cast<std::uint32_t>(pthread_size);
    const std::uint64_t data_address = state.x[3];
    const std::uint64_t data_size = state.x[4];
    std::array<std::byte, 56> record{};
    if (data_address != 0U) {
        if (data_size < sizeof(std::uint64_t)) {
            return reject(kDarwinErrnoEinval);
        }
        const std::size_t copied = static_cast<std::size_t>(
            std::min<std::uint64_t>(data_size, record.size()));
        if (!address_space.read(data_address, std::span<std::byte>(record).first(copied))) {
            return reject(kDarwinErrnoEfault);
        }
        if (guest_record_u64(record, 0U) != data_size) {
            return reject(kDarwinErrnoEinval);
        }
        candidate.record_size = data_size;
        candidate.record_address = data_address;
        candidate.copyout_size = static_cast<std::uint32_t>(copied);
        candidate.dispatch_queue_offset = guest_record_u64(record, 8U);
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
    if (candidate.copyout_size != record.size() || !candidate.threadstart_executable ||
        !candidate.wqthread_executable || !candidate.tsd_offset) return reject(kDarwinErrnoEnosys);

    // Consume the packed LP64 prefix from libpthread/kern/kern_internal.h.
    // Newer callers own the tail. The guest uses unspecified main QoS,
    // automatic stack placement and the default mutex policy.
    store_guest_word(record, 0, record.size(), 8);
    store_guest_word(record, 8, candidate.dispatch_queue_offset, 8);
    store_guest_word(record, 16, 0, 8);
    store_guest_word(record, 28, candidate.return_to_kernel_offset, 4);
    store_guest_word(record, 32, candidate.mach_thread_self_offset, 4);
    store_guest_word(record, 36, 0, 8);
    store_guest_word(record, 44, 0, 4);
    store_guest_word(record, 52, candidate.wq_quantum_expiry_offset, 4);
    if (!address_space.write(data_address, record)) return reject(kDarwinErrnoEfault);
    context.commit_pthread_registration();
    // libdispatch installs its workloop callback only with WORKLOOP (0x80).
    constexpr std::uint32_t features = 0x4000001e | 0x01 | 0x40 | 0x80;
    set_success(state, features);
    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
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

    const bool legacy =
        syscall_number == kDarwinSysStat || syscall_number == kDarwinSysFstat ||
        syscall_number == kDarwinSysLstat || syscall_number == kDarwinSysFstatat ||
        syscall_number == kDarwinSysStatExtended || syscall_number == kDarwinSysLstatExtended ||
        syscall_number == kDarwinSysFstatExtended;
    const bool at = syscall_number == kDarwinSysFstatat64 || syscall_number == kDarwinSysFstatat;
    const bool extended =
        syscall_number == kDarwinSysStat64Extended ||
        syscall_number == kDarwinSysLstat64Extended ||
        syscall_number == kDarwinSysFstat64Extended ||
        syscall_number == kDarwinSysStatExtended ||
        syscall_number == kDarwinSysLstatExtended ||
        syscall_number == kDarwinSysFstatExtended;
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
    } else if (at || syscall_number == kDarwinSysStat64 || syscall_number == kDarwinSysLstat64 ||
               syscall_number == kDarwinSysStat64Extended || syscall_number == kDarwinSysLstat64Extended ||
               syscall_number == kDarwinSysStat || syscall_number == kDarwinSysLstat ||
               syscall_number == kDarwinSysStatExtended || syscall_number == kDarwinSysLstatExtended) {
        const auto copied = copy_guest_path(address_space, state.x[at ? 1 : 0]);
        if (copied.error != 0) {
            set_error(state, copied.error);
            return finish();
        }
        const bool nofollow =
            syscall_number == kDarwinSysLstat64 || syscall_number == kDarwinSysLstat64Extended ||
            syscall_number == kDarwinSysLstat || syscall_number == kDarwinSysLstatExtended;
        described = at ? host.path_status_at(
            static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])), copied.path, at_flags)
            : nofollow ? host.link_status(copied.path) : host.path_status(copied.path);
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
    std::size_t write_len = kDarwinStat64Size;
    if (legacy) {
        // Legacy 32-bit-ino struct user64_stat (120 bytes on arm64)
        write_len = kDarwinStatLegacySize;
        put(0U, static_cast<std::uint32_t>(status.device), 4U);
        put(4U, static_cast<std::uint32_t>(status.inode), 4U);
        put(8U, status.mode, 2U);
        put(10U, status.link_count, 2U);
        put(12U, status.user_id, 4U);
        put(16U, status.group_id, 4U);
        put(20U, static_cast<std::uint32_t>(status.special_device), 4U);
        put_time(24U, status.access_time);
        put_time(40U, status.modification_time);
        put_time(56U, status.change_time);
        put(72U, static_cast<std::uint64_t>(status.size), 8U);
        put(80U, static_cast<std::uint64_t>(status.blocks), 8U);
        put(88U, static_cast<std::uint32_t>(status.block_size), 4U);
        put(92U, status.flags, 4U);
    } else {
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
    }

    if (!address_space.probe_write(guest_address, write_len) ||
        !address_space.write(guest_address, std::span<const std::byte>(record).first(write_len))) {
        set_error(state, kDarwinErrnoEfault);
        return finish();
    }
    if (extended) {
        // XNU stat64_extended/lstat64_extended/fstat64_extended: x2=xsecurity, x3=size_t *xsecurity_size.
        // Report 0 extended ACL bytes when xsecurity_size is non-null.
        if (state.x[2] != 0U && state.x[3] == 0U) {
            set_error(state, kDarwinErrnoEinval);
            return finish();
        }
        if (state.x[3] != 0U) {
            const std::array<std::byte, 8> zero_len{};
            if (!address_space.write(state.x[3], zero_len)) {
                set_error(state, kDarwinErrnoEfault);
                return finish();
            }
        }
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

[[nodiscard]] std::uint32_t register_dylib(GuestAddressSpace& memory, DarwinHostServices& host,
    std::int32_t fd, std::uint32_t command, std::uint64_t argument) {
    // LP64 fsignatures_t (original prefix) and fchecklv_t both start with
    // the slice offset. This model checks page integrity, not publisher trust.
    auto* snapshot = host.dylib_snapshot(fd);
    if (!snapshot) return kDarwinErrnoEnotsup;
    std::array<std::byte, 24> record{};
    if (!memory.read(argument, record)) return kDarwinErrnoEfault;
    const auto start = guest_record_u64(record, 0);
    if (command == kDarwinFcntlCheckLv) {
        return *snapshot && (*snapshot)->file_start == start ? 0 : kDarwinErrnoEacces;
    }
    if (!memory.probe_write(argument, 8)) return kDarwinErrnoEfault;
    const auto status = host.file_mapping_status(fd);
    if (!status) return status.error;
    constexpr std::int64_t max_image = 64LL * 1024 * 1024;
    if ((status.status.mode & kDarwinModeTypeMask) != kDarwinModeRegular || status.status.size <= 0) return kDarwinErrnoEinval;
    if (status.status.size > max_image) return kDarwinErrnoEfbig;
    try {
        std::vector<std::byte> file(static_cast<std::size_t>(status.status.size));
        for (std::size_t offset = 0; offset < file.size();) {
            const auto chunk = std::span{file}.subspan(offset, std::min(file.size() - offset, kIoChunkSize));
            const auto read = host.read_at(fd, chunk, static_cast<std::int64_t>(offset));
            if (!read) return read.error;
            if (!read.bytes_read || read.bytes_read > chunk.size()) return kDarwinErrnoEio;
            offset += read.bytes_read;
        }
        auto verified = macho::verify_dylib(file, start, guest_record_u64(record, 8), guest_record_u64(record, 16));
        if (!verified) return kDarwinErrnoEacces;
        store_guest_word(record, 0, verified->covered_end, 8);
        if (!memory.write(argument, std::span{record}.first(8))) return kDarwinErrnoEfault;
        *snapshot = std::move(verified);
        return 0;
    } catch (const std::bad_alloc&) {
        return kDarwinErrnoEnomem;
    }
}

// XNU bsd/kern/kern_descrip.c resolves fd before inspecting the command.
// A negative or unknown descriptor reports EBADF even for unsupported commands.
[[nodiscard]] SyscallDispatchResult dispatch_fcntl(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    MachContext& context,
    std::uint64_t syscall_number) {
    const std::uint32_t caller_pid = context.process_id();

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
    case kDarwinFcntlAddfilesigsReturn:
    case kDarwinFcntlCheckLv:
        if (const auto error = register_dylib(address_space, host, fd, command, argument)) set_error(state, error);
        else set_success(state, 0);
        return finish();
    case kDarwinFcntlGetpath:
    case kDarwinFcntlGetpathNofirmlink: {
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
    case kDarwinFcntlGetlk:
    case kDarwinFcntlGetlkpid:
    case kDarwinFcntlSetlk:
    case kDarwinFcntlSetlkw:
    case kDarwinFcntlSetlkwTimeout:
    case kDarwinFcntlOfdGetlk:
    case kDarwinFcntlOfdSetlk:
    case kDarwinFcntlOfdSetlkw:
    case kDarwinFcntlOfdSetlkwTimeout: {
        std::array<std::byte, 24> fl{};
        if (!address_space.read(argument, fl)) {
            set_error(state, kDarwinErrnoEfault);
            return finish();
        }
        const auto l_start = static_cast<std::int64_t>(guest_record_u64(fl, 0));
        const auto l_len = static_cast<std::int64_t>(guest_record_u64(fl, 8));
        const auto l_type = static_cast<std::int16_t>(
            std::to_integer<unsigned char>(fl[20]) | (std::to_integer<unsigned char>(fl[21]) << 8U));
        const auto l_whence = static_cast<std::int16_t>(
            std::to_integer<unsigned char>(fl[22]) | (std::to_integer<unsigned char>(fl[23]) << 8U));
        if ((l_type != 1 && l_type != 2 && l_type != 3) || (l_whence < 0 || l_whence > 2)) {
            set_error(state, kDarwinErrnoEinval);
            return finish();
        }
        const bool is_query =
            command == kDarwinFcntlGetlk || command == kDarwinFcntlGetlkpid || command == kDarwinFcntlOfdGetlk;
        const bool is_ofd =
            command == kDarwinFcntlOfdGetlk || command == kDarwinFcntlOfdSetlk ||
            command == kDarwinFcntlOfdSetlkw || command == kDarwinFcntlOfdSetlkwTimeout;
        if (!is_query) {
            const std::uint32_t acc = described.status_flags & kDarwinOpenAccessMode;
            if ((l_type == 1 && acc == kDarwinOpenWriteOnly) ||
                (l_type == 3 && acc == kDarwinOpenReadOnly)) {
                set_error(state, kDarwinErrnoEbadf);
                return finish();
            }
        }
        const auto locked = host.advisory_lock_fcntl(
            fd, caller_pid, is_ofd, is_query, l_type, l_whence, l_start, l_len);
        if (!locked) {
            set_error(state, locked.error);
            return finish();
        }
        if (is_query) {
            if (locked.conflict) {
                store_guest_word(fl, 0, static_cast<std::uint64_t>(locked.start), 8);
                store_guest_word(fl, 8, static_cast<std::uint64_t>(locked.len), 8);
                store_guest_word(fl, 16, static_cast<std::uint32_t>(locked.pid), 4);
                store_guest_word(fl, 20, static_cast<std::uint16_t>(locked.type), 2);
                store_guest_word(fl, 22, 0U, 2); // SEEK_SET
            } else {
                fl[20] = std::byte{2}; // F_UNLCK
                fl[21] = std::byte{0};
            }
            if (!address_space.write(argument, fl)) {
                set_error(state, kDarwinErrnoEfault);
                return finish();
            }
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlGetown:
        set_success(state, static_cast<std::uint64_t>(static_cast<std::uint32_t>(context.fd_owner(fd))));
        return finish();
    case kDarwinFcntlSetown:
        context.set_fd_owner(fd, static_cast<std::int32_t>(static_cast<std::uint32_t>(argument)));
        set_success(state, 0U);
        return finish();
    case kDarwinFcntlFlushData: {
        const HostSyncResult synced = host.synchronize_file(fd, false);
        if (!synced) set_error(state, synced.error);
        else set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlChkclean:
        set_success(state, 1U); // All pages clean
        return finish();
    case kDarwinFcntlGlobalNocache:
    case kDarwinFcntlAddsigs:
    case kDarwinFcntlAddfilesigs:
    case kDarwinFcntlGetprotectionlevel:
        set_success(state, 0U);
        return finish();
    case kDarwinFcntlGetcodedir:
    case kDarwinFcntlGetsigsinfo:
        set_error(state, kDarwinErrnoEnotsup);
        return finish();
    case kDarwinFcntlFullfsync:
    case kDarwinFcntlBarrierfsync: {
        const HostSyncResult synced = host.synchronize_file(fd, command == kDarwinFcntlBarrierfsync);
        if (!synced) set_error(state, synced.error);
        else set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlGetProtectionClass: {
        const HostDescriptorFlagsResult described = host.descriptor_flags(fd);
        if (!described) set_error(state, described.error);
        else set_success(state, 4U); // PROTECTION_CLASS_D (none)
        return finish();
    }
    case kDarwinFcntlSetProtectionClass:
    case kDarwinFcntlNocache:
    case kDarwinFcntlNocacheExt:
    case kDarwinFcntlSingleWriter:
    case kDarwinFcntlRdadvise:
    case kDarwinFcntlRdahead: {
        const HostDescriptorFlagsResult described = host.descriptor_flags(fd);
        if (!described) set_error(state, described.error);
        else set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlLog2phys:
    case kDarwinFcntlLog2physExt: {
        const HostStatResult st = host.file_status(fd);
        if (!st) {
            set_error(state, st.error);
            return finish();
        }
        if ((st.status.mode & kDarwinModeTypeMask) != kDarwinModeRegular) {
            set_error(state, kDarwinErrnoEnotty);
            return finish();
        }
        // XNU bsd/sys/fcntl.h: #pragma pack(4) struct log2phys (20 bytes: u32 flags, i64 contigbytes, i64 devoffset).
        std::array<std::byte, 20> l2p{};
        if (argument == 0U || !address_space.read(argument, l2p)) {
            set_error(state, kDarwinErrnoEfault);
            return finish();
        }
        std::int64_t file_offset = 0;
        std::int64_t query_len = 0;
        if (command == kDarwinFcntlLog2physExt) {
            query_len = static_cast<std::int64_t>(guest_record_u64(l2p, 4U));
            file_offset = static_cast<std::int64_t>(guest_record_u64(l2p, 12U));
            if (file_offset < 0 || query_len < 0) {
                set_error(state, kDarwinErrnoEinval);
                return finish();
            }
        } else {
            const HostSeekResult pos = host.seek_status(fd);
            if (!pos) {
                set_error(state, pos.error);
                return finish();
            }
            file_offset = pos.offset;
        }
        const std::int64_t fsize = std::max<std::int64_t>(st.status.size, 0);
        const std::int64_t rem = file_offset < fsize ? (fsize - file_offset) : 0;
        const std::int64_t contig = (command == kDarwinFcntlLog2physExt && query_len > 0)
            ? std::min<std::int64_t>(query_len, std::max<std::int64_t>(rem, 4096))
            : std::max<std::int64_t>(rem, 4096);
        const std::uint64_t dev_base = (st.status.inode != 0U ? (st.status.inode & 0x0fffffffULL) : 1ULL) * 4096ULL;
        const std::int64_t dev_off = static_cast<std::int64_t>(dev_base) + file_offset;
        store_guest_word(l2p, 0U, 0U, 4U);
        store_guest_word(l2p, 4U, static_cast<std::uint64_t>(contig), 8U);
        store_guest_word(l2p, 12U, static_cast<std::uint64_t>(dev_off), 8U);
        if (!address_space.write(argument, l2p)) {
            set_error(state, kDarwinErrnoEfault);
            return finish();
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlPunchhole: {
        const HostDescriptorFlagsResult described = host.descriptor_flags(fd);
        if (!described) {
            set_error(state, described.error);
            return finish();
        }
        if ((described.status_flags & kDarwinOpenAccessMode) == kDarwinOpenReadOnly) {
            set_error(state, kDarwinErrnoEbadf);
            return finish();
        }
        // XNU bsd/sys/fcntl.h: struct fpunchhole (24 bytes: u32 fp_flags, u32 reserved, i64 fp_offset, i64 fp_length).
        std::array<std::byte, 24> ph{};
        if (argument == 0U || !address_space.read(argument, ph)) {
            set_error(state, kDarwinErrnoEfault);
            return finish();
        }
        const auto off = static_cast<std::int64_t>(guest_record_u64(ph, 8U));
        const auto len = static_cast<std::int64_t>(guest_record_u64(ph, 16U));
        if (off < 0 || len < 0) {
            set_error(state, kDarwinErrnoEinval);
            return finish();
        }
        const HostStatResult st = host.file_status(fd);
        if (!st) {
            set_error(state, st.error);
            return finish();
        }
        if ((st.status.mode & kDarwinModeTypeMask) != kDarwinModeRegular) {
            set_error(state, kDarwinErrnoEinval);
            return finish();
        }
        const std::int64_t fsize = std::max<std::int64_t>(st.status.size, 0);
        if (off < fsize && len > 0) {
            std::int64_t remaining = std::min<std::int64_t>(len, fsize - off);
            std::int64_t cursor = off;
            constexpr std::size_t kZeroChunk = 4096U;
            const std::array<std::byte, kZeroChunk> zeros{};
            while (remaining > 0) {
                const auto chunk = static_cast<std::size_t>(std::min<std::int64_t>(remaining, kZeroChunk));
                const HostWriteResult wr = host.write_at(fd, std::span<const std::byte>(zeros.data(), chunk), cursor);
                if (!wr) {
                    set_error(state, wr.error);
                    return finish();
                }
                if (wr.bytes_written == 0U) break;
                cursor += static_cast<std::int64_t>(wr.bytes_written);
                remaining -= static_cast<std::int64_t>(wr.bytes_written);
            }
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlTrimActiveFile: {
        const HostDescriptorFlagsResult described = host.descriptor_flags(fd);
        if (!described) {
            set_error(state, described.error);
            return finish();
        }
        if ((described.status_flags & kDarwinOpenAccessMode) == kDarwinOpenReadOnly) {
            set_error(state, kDarwinErrnoEbadf);
            return finish();
        }
        std::array<std::byte, 16> trim{};
        if (argument == 0U || !address_space.read(argument, trim)) {
            set_error(state, kDarwinErrnoEfault);
            return finish();
        }
        const auto off = static_cast<std::int64_t>(guest_record_u64(trim, 0U));
        const auto len = static_cast<std::int64_t>(guest_record_u64(trim, 8U));
        if (off < 0 || len < 0) {
            set_error(state, kDarwinErrnoEinval);
            return finish();
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlSpeculativeRead: {
        const HostDescriptorFlagsResult described = host.descriptor_flags(fd);
        if (!described) {
            set_error(state, described.error);
            return finish();
        }
        std::array<std::byte, 24> sr{};
        if (argument == 0U || !address_space.read(argument, sr)) {
            set_error(state, kDarwinErrnoEfault);
            return finish();
        }
        const auto off = static_cast<std::int64_t>(guest_record_u64(sr, 8U));
        const auto len = static_cast<std::int64_t>(guest_record_u64(sr, 16U));
        if (off < 0 || len < 0) {
            set_error(state, kDarwinErrnoEinval);
            return finish();
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlPreallocate: {
        const HostDescriptorFlagsResult described = host.descriptor_flags(fd);
        if (!described) {
            set_error(state, described.error);
            return finish();
        }
        if ((described.status_flags & kDarwinOpenAccessMode) == kDarwinOpenReadOnly) {
            set_error(state, kDarwinErrnoEbadf);
            return finish();
        }
        std::array<std::byte, 32> fstore{};
        if (argument == 0U || !address_space.read(argument, fstore)) {
            set_error(state, kDarwinErrnoEfault);
            return finish();
        }
        const auto req_len = static_cast<std::int64_t>(guest_record_u64(fstore, 16U));
        if (req_len < 0) {
            set_error(state, kDarwinErrnoEinval);
            return finish();
        }
        const std::uint64_t alloc_bytes = ((static_cast<std::uint64_t>(req_len) + 4095ULL) / 4096ULL) * 4096ULL;
        store_guest_word(fstore, 24U, alloc_bytes, 8U);
        if (!address_space.write(argument, fstore)) {
            set_error(state, kDarwinErrnoEfault);
            return finish();
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinFcntlSetsize: {
        const auto target_size = static_cast<std::int64_t>(argument);
        if (target_size < 0) {
            set_error(state, kDarwinErrnoEinval);
            return finish();
        }
        const auto truncated = host.resize_file(fd, target_size);
        if (!truncated) set_error(state, truncated.error);
        else set_success(state, 0U);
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
    MachContext& context,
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
    case kDarwinIoctlFionread: {
        std::uint32_t avail = 0;
        const auto err = host.descriptor_bytes_available(fd, avail);
        if (err != 0U) {
            set_error(state, err);
            return finish();
        }
        std::array<std::byte, 4> record{};
        for (std::size_t i = 0; i < 4; ++i) {
            record[i] = static_cast<std::byte>((avail >> (8U * i)) & 0xffU);
        }
        return copy_out(record);
    }
    case kDarwinIoctlFiogetown:
    case kDarwinIoctlFiosetown:
        set_error(state, kDarwinErrnoEnosys);
        return finish();
    case kDarwinIoctlFionwrite:
    case kDarwinIoctlFionspace: {
        const std::uint32_t val = (command == kDarwinIoctlFionspace) ? 65536U : 0U;
        std::array<std::byte, 4> record{};
        for (std::size_t i = 0; i < 4U; ++i) record[i] = static_cast<std::byte>((val >> (8U * i)) & 0xffU);
        return copy_out(record);
    }
    case kDarwinIoctlTiocexcl:
    case kDarwinIoctlTiocnxcl: {
        if (!terminal) {
            set_error(state, terminal.error);
            return finish();
        }
        set_success(state, 0U);
        return finish();
    }
    case kDarwinIoctlTiocmget: {
        if (!terminal) {
            set_error(state, terminal.error);
            return finish();
        }
        constexpr std::uint32_t kModemReady = 0x066U; // TIOCM_DTR | TIOCM_RTS | TIOCM_CTS | TIOCM_CD
        std::array<std::byte, 4> record{};
        for (std::size_t i = 0; i < 4U; ++i) record[i] = static_cast<std::byte>((kModemReady >> (8U * i)) & 0xffU);
        return copy_out(record);
    }
    case kDarwinIoctlSiocgifindex: {
        std::array<std::byte, 32> req{};
        std::copy(argument.begin(), argument.begin() + 32, req.begin());
        std::string ifname;
        for (std::size_t i = 0; i < 16U && req[i] != std::byte{0}; ++i) {
            ifname.push_back(static_cast<char>(req[i]));
        }
        std::uint32_t ifidx = 0U;
        if (ifname == "lo0") ifidx = 1U;
        else if (ifname == "en0") ifidx = 2U;
        else {
            set_error(state, kDarwinErrnoEnxio);
            return finish();
        }
        store_guest_word(req, 16U, ifidx, 4U);
        return copy_out(req);
    }
    case kDarwinIoctlTiocgeta: {
        std::array<std::byte, kDarwinTermiosSize> record{};
        const auto pty_err = host.descriptor_pty_ioctl(
            fd, static_cast<std::uint32_t>(command), record, context.process_id());
        if (pty_err == 0U) return copy_out(record);
        if (!terminal) {
            set_error(state, terminal.error);
            return finish();
        }
        return copy_out(synthetic_termios());
    }
    case kDarwinIoctlTiocgwinsz: {
        std::array<std::byte, kDarwinWinsizeSize> record{};
        const auto pty_err = host.descriptor_pty_ioctl(
            fd, static_cast<std::uint32_t>(command), record, context.process_id());
        if (pty_err == 0U) return copy_out(record);
        if (!terminal) {
            set_error(state, terminal.error);
            return finish();
        }
        static_assert(kDarwinWinsizeSize == 8U, "struct winsize is four unsigned shorts");
        const std::array<std::uint16_t, 4> fields{
            terminal.rows, terminal.columns, terminal.x_pixels, terminal.y_pixels};
        for (std::size_t i = 0; i < fields.size(); ++i) {
            record[2U * i] = static_cast<std::byte>(fields[i] & 0xffU);
            record[2U * i + 1U] = static_cast<std::byte>(fields[i] >> 8U);
        }
        return copy_out(record);
    }
    case kDarwinIoctlTiocseta:
    case kDarwinIoctlTiocsetaw:
    case kDarwinIoctlTiocsetaf:
    case kDarwinIoctlTiocswinsz:
    case kDarwinIoctlTiocspgrp:
    case kDarwinIoctlTiocflush: {
        const std::uint32_t caller =
            (command == kDarwinIoctlTiocspgrp) ? context.process_group_id() : context.process_id();
        const auto pty_err = host.descriptor_pty_ioctl(
            fd, static_cast<std::uint32_t>(command),
            std::span<std::byte>(argument.data(), size), caller);
        if (pty_err != 0U) {
            if (command == kDarwinIoctlTiocspgrp && terminal) {
                const std::uint32_t pg = pthread_record_u32(argument, 0U);
                if (pg == 0U) set_error(state, kDarwinErrnoEinval);
                else set_success(state, 0U);
                return finish();
            }
            set_error(state, pty_err);
        } else {
            set_success(state, 0U);
        }
        return finish();
    }
    case kDarwinIoctlTiocptygrant:
    case kDarwinIoctlTiocptyunlk:
    case kDarwinIoctlTiocsctty:
    case kDarwinIoctlTiocnotty: {
        const std::uint32_t caller =
            (command == kDarwinIoctlTiocsctty || command == kDarwinIoctlTiocnotty)
                ? context.session_id()
                : context.process_id();
        const auto pty_err = host.descriptor_pty_ioctl(
            fd, static_cast<std::uint32_t>(command), {}, caller);
        if (pty_err != 0U) set_error(state, pty_err);
        else set_success(state, 0U);
        return finish();
    }
    case kDarwinIoctlTiocptygname:
    case kDarwinIoctlTiocgpgrp:
    case kDarwinIoctlTiocgsid:
    case kDarwinIoctlTiocoutq:
    case kDarwinIoctlFiodtype: {
        const std::size_t out_sz = (command == kDarwinIoctlTiocptygname) ? kDarwinPtyNameSize : 4U;
        std::array<std::byte, kDarwinPtyNameSize> out_buf{};
        const std::uint32_t caller =
            (command == kDarwinIoctlTiocgpgrp) ? context.process_group_id() :
            (command == kDarwinIoctlTiocgsid) ? context.session_id() : context.process_id();
        const auto pty_err = host.descriptor_pty_ioctl(
            fd, static_cast<std::uint32_t>(command),
            std::span<std::byte>(out_buf.data(), out_sz), caller);
        if (pty_err != 0U) {
            if (command == kDarwinIoctlFiodtype && terminal) {
                out_buf[0] = std::byte{3}; // D_TTY from bsd/sys/conf.h
                return copy_out(std::span<const std::byte>(out_buf.data(), 4U));
            }
            if ((command == kDarwinIoctlTiocgpgrp || command == kDarwinIoctlTiocgsid) && terminal) {
                const std::uint32_t val =
                    (command == kDarwinIoctlTiocgpgrp) ? context.process_group_id() : context.session_id();
                for (std::size_t i = 0U; i < 4U; ++i) {
                    out_buf[i] = static_cast<std::byte>((val >> (8U * i)) & 0xffU);
                }
                return copy_out(std::span<const std::byte>(out_buf.data(), 4U));
            }
            set_error(state, pty_err);
            return finish();
        }
        return copy_out(std::span<const std::byte>(out_buf.data(), out_sz));
    }
    case kDarwinIoctlSiocgifconf:
    case kDarwinIoctlSiocgifflags:
    case kDarwinIoctlSiocgifaddr:
    case kDarwinIoctlSiocgifdstaddr:
    case kDarwinIoctlSiocgifbrdaddr:
    case kDarwinIoctlSiocgifnetmask:
    case kDarwinIoctlSiocgifmtu: {
        const auto st = host.file_status(fd);
        if (!st) {
            set_error(state, st.error);
            return finish();
        }
        if ((st.status.mode & kDarwinModeTypeMask) != kDarwinModeSocket) {
            set_error(state, kDarwinErrnoEnotty);
            return finish();
        }
        struct SyntheticIfInfo {
            std::string_view name;
            std::array<std::uint8_t, 4> addr;
            std::array<std::uint8_t, 4> mask;
            std::array<std::uint8_t, 4> brd;
            bool has_brd;
            bool has_dst;
            std::uint16_t flags;
            std::int32_t mtu;
        };
        constexpr std::array<SyntheticIfInfo, 2> kInterfaces{{
            {"lo0", {127, 0, 0, 1}, {255, 0, 0, 0}, {0, 0, 0, 0}, false, true, 0x8049U, 16384},
            {"en0", {10, 0, 2, 15}, {255, 255, 255, 0}, {10, 0, 2, 255}, true, false, 0x8863U, 1500},
        }};
        const auto encode_sockaddr_in = [](std::span<std::byte> dst, std::array<std::uint8_t, 4> ip) {
            std::fill(dst.begin(), dst.end(), std::byte{0});
            dst[0] = std::byte{16}; // sin_len
            dst[1] = std::byte{2};  // AF_INET
            dst[4] = static_cast<std::byte>(ip[0]);
            dst[5] = static_cast<std::byte>(ip[1]);
            dst[6] = static_cast<std::byte>(ip[2]);
            dst[7] = static_cast<std::byte>(ip[3]);
        };
        if (command == kDarwinIoctlSiocgifconf) {
            // #pragma pack(4) struct ifconf { int32_t ifc_len; uint64_t ifc_buf; } (12 bytes)
            const auto ifc_len = static_cast<std::int32_t>(pthread_record_u32(argument, 0U));
            std::uint64_t ifc_buf = 0U;
            for (std::size_t i = 0; i < 8U; ++i) {
                ifc_buf |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(argument[4U + i])) << (8U * i);
            }
            if (ifc_len < 0) {
                set_error(state, kDarwinErrnoEinval);
                return finish();
            }
            std::int32_t out_len = static_cast<std::int32_t>(kInterfaces.size() * 32U);
            if (ifc_buf != 0U) {
                const std::size_t count = std::min<std::size_t>(
                    kInterfaces.size(), static_cast<std::size_t>(ifc_len) / 32U);
                std::vector<std::byte> entries(count * 32U, std::byte{0});
                for (std::size_t i = 0; i < count; ++i) {
                    auto rec = std::span{entries}.subspan(i * 32U, 32U);
                    for (std::size_t c = 0; c < kInterfaces[i].name.size(); ++c) {
                        rec[c] = static_cast<std::byte>(static_cast<unsigned char>(kInterfaces[i].name[c]));
                    }
                    encode_sockaddr_in(rec.subspan(16U, 16U), kInterfaces[i].addr);
                }
                if (!entries.empty() && !address_space.write(ifc_buf, entries)) {
                    set_error(state, kDarwinErrnoEfault);
                    return finish();
                }
                out_len = static_cast<std::int32_t>(count * 32U);
            }
            store_guest_word(std::span{argument.data(), 12U}, 0U, static_cast<std::uint32_t>(out_len), 4U);
            return copy_out(std::span<const std::byte>(argument.data(), 12U));
        }

        std::string ifname;
        for (std::size_t i = 0; i < 16U; ++i) {
            const char ch = static_cast<char>(std::to_integer<unsigned char>(argument[i]));
            if (ch == '\0') break;
            ifname.push_back(ch);
        }
        const SyntheticIfInfo* matched = nullptr;
        for (const auto& iface : kInterfaces) {
            if (iface.name == ifname) {
                matched = &iface;
                break;
            }
        }
        if (matched == nullptr) {
            set_error(state, kDarwinErrnoEnxio);
            return finish();
        }
        auto payload = std::span{argument.data() + 16U, 16U};
        std::fill(payload.begin(), payload.end(), std::byte{0});
        if (command == kDarwinIoctlSiocgifflags) {
            store_guest_word(payload, 0U, matched->flags, 2U);
        } else if (command == kDarwinIoctlSiocgifmtu) {
            store_guest_word(payload, 0U, static_cast<std::uint32_t>(matched->mtu), 4U);
        } else if (command == kDarwinIoctlSiocgifaddr) {
            encode_sockaddr_in(payload, matched->addr);
        } else if (command == kDarwinIoctlSiocgifnetmask) {
            encode_sockaddr_in(payload, matched->mask);
        } else if (command == kDarwinIoctlSiocgifbrdaddr) {
            if (!matched->has_brd) {
                set_error(state, kDarwinErrnoEaddrnotavail);
                return finish();
            }
            encode_sockaddr_in(payload, matched->brd);
        } else if (command == kDarwinIoctlSiocgifdstaddr) {
            if (!matched->has_dst) {
                set_error(state, kDarwinErrnoEaddrnotavail);
                return finish();
            }
            encode_sockaddr_in(payload, matched->addr);
        }
        return copy_out(std::span<const std::byte>(argument.data(), 32U));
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
    bool cooperative,
    GuestPthreadServices* pthreads) {

    if (execution.reason != StopReason::supervisor_call) {
        return {SyscallDispatchError::not_supervisor_call, SyscallAction::resume, 0, 0};
    }
    if (execution.supervisor_call != kDarwinSvcImmediate) {
        return {SyscallDispatchError::unsupported_svc, SyscallAction::resume, 0, 0};
    }

    const std::uint64_t syscall_number = static_cast<std::uint32_t>(state.x[16]);
    if (cooperative && current_thread == nullptr) return {SyscallDispatchError::host_contract_violation, SyscallAction::resume, syscall_number, 0};
    host.set_active_thread_id(current_thread != nullptr ? current_thread->thread_id : context.thread_id());
    switch (syscall_number) {
    case kDarwinSysUlockWait:
    case kDarwinSysUlockWait2:
    case kDarwinSysUlockWake:
        return dispatch_user_lock(state, address_space, host, context, current_thread, cooperative, syscall_number);
    case kDarwinSysSemwaitSignal:
    case kDarwinSysSemwaitSignalNocancel:
        return dispatch_darwin_semwait(state, context, host, syscall_number, cooperative ? current_thread : nullptr);
    case kDarwinSysSysctl:
    case kDarwinSysSysctlbyname:
        return dispatch_darwin_sysctl(state, address_space, host, syscall_number, &context);
    case kDarwinSysSharedRegionCheck: {
        // XNU uses -1 as an acknowledgement to stop kernel page-in linking.
        // The runtime resolves all supplied shared-cache chains eagerly.
        const auto output = state.x[0];
        const auto cache = address_space.shared_cache_base();
        if (output == UINT64_MAX) {
            set_success(state, 0);
        } else if (!cache) {
            set_error(state, kDarwinErrnoEinval);
        } else if (output == 0) {
            set_error(state, kDarwinErrnoEnotsup);
        } else {
            std::array<std::byte, 8> bytes{};
            for (std::size_t index = 0; index < bytes.size(); ++index) {
                bytes[index] = static_cast<std::byte>((*cache >> (index * 8)) & 0xffU);
            }
            if (address_space.write(output, bytes)) set_success(state, 0);
            else set_error(state, kDarwinErrnoEfault);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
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
    case kDarwinSysStatfs:
    case kDarwinSysFstatfs:
    case kDarwinSysGetfsstat:
        return dispatch_filesystem(state, address_space, host, syscall_number);
    case kDarwinSysGetattrlist:
    case kDarwinSysFgetattrlist:
    case kDarwinSysGetattrlistbulk:
    case kDarwinSysGetattrlistat:
        return dispatch_attributes(state, address_space, host, syscall_number);
    case kDarwinSysChdir:
    case kDarwinSysFchdir:
    case kDarwinSysPthreadChdir:
    case kDarwinSysPthreadFchdir:
        return dispatch_chdir(state, address_space, host, syscall_number);
    case kDarwinSysMkdir:
    case kDarwinSysRmdir:
    case kDarwinSysUnlink:
    case kDarwinSysDelete:
    case kDarwinSysMkdirat:
    case kDarwinSysUnlinkat:
        return dispatch_path_mutation(state, address_space, host, syscall_number);
    case kDarwinSysRename:
    case kDarwinSysRenameat:
    case kDarwinSysRenameatxNp:
    case kDarwinSysExchangedata:
        return dispatch_rename(state, address_space, host, syscall_number);
    case kDarwinSysSetattrlist:
    case kDarwinSysFsetattrlist:
    case kDarwinSysSetattrlistat:
        return dispatch_setattrlist(state, address_space, host, syscall_number);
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
    case kDarwinSysMlock:
    case kDarwinSysMunlock: {
        const std::uint64_t addr = state.x[0];
        const std::uint64_t len = state.x[1];
        if (len == 0U) {
            set_success(state, 0U);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        constexpr std::uint64_t page = GuestAddressSpace::kPageSize;
        const std::uint64_t start = addr & ~(page - 1U);
        if (len > std::numeric_limits<std::uint64_t>::max() - (addr - start)) {
            set_error(state, kDarwinErrnoEnomem);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const std::uint64_t span = (((addr - start) + len + page - 1U) / page) * page;
        bool valid = static_cast<bool>(address_space.probe_mapped(start, span));
        if (valid && syscall_number == kDarwinSysMlock) {
            const std::uint64_t end = start + span;
            for (const auto& m : address_space.mappings()) {
                if (m.base < end && start < m.base + m.size && m.protection == Protection::none) {
                    valid = false;
                    break;
                }
            }
        }
        if (!valid) {
            set_error(state, kDarwinErrnoEnomem);
        } else {
            set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysFileportMakeport: {
        // XNU #430: int fileport_makeport(int fd, fileport_t *portout).
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t port_out_ptr = state.x[1];
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (port_out_ptr == 0U || !address_space.probe_write(port_out_ptr, 4U)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto exported = host.export_fileport_descriptor(fd);
        if (!exported) {
            set_error(state, exported.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto port_name = context.create_fileport(exported.object);
        if (!port_name) {
            set_error(state, kDarwinErrnoEnomem);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::array<std::byte, 4> pbytes{};
        store_guest_word(pbytes, 0U, *port_name, 4U);
        if (!address_space.write(port_out_ptr, pbytes)) {
            (void)context.deallocate_port(*port_name);
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysFileportMakefd: {
        // XNU #431: int fileport_makefd(fileport_t port).
        const auto port_name = static_cast<std::uint32_t>(state.x[0]);
        auto obj = context.lookup_fileport(port_name);
        if (!obj) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto adopted = host.adopt_fileport_descriptor(std::move(obj));
        if (!adopted) set_error(state, adopted.error);
        else set_success(state, static_cast<std::uint64_t>(adopted.descriptor));
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysShmget:
    case kDarwinSysShmat:
    case kDarwinSysShmdt:
    case kDarwinSysShmctl:
    case kDarwinSysSemget:
    case kDarwinSysSemop:
    case kDarwinSysSemctl:
    case kDarwinSysMsgget:
    case kDarwinSysMsgsnd:
    case kDarwinSysMsgsndNocancel:
    case kDarwinSysMsgrcv:
    case kDarwinSysMsgrcvNocancel:
    case kDarwinSysMsgctl: {
        auto* reg = host.sysv_ipc_registry();
        if (reg == nullptr) {
            set_error(state, kDarwinErrnoEnosys);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto wc = host.wall_clock();
        const std::int64_t now_sec = wc ? wc.seconds : 0;
        const std::uint32_t pid = context.process_id();
        const auto park_sysv = [&](std::uint64_t wait_key) -> SyscallDispatchResult {
            const auto caller = current_thread != nullptr ? *current_thread : context.main_thread_identity();
            MachWaitContinuation saved{};
            saved.thread = caller;
            saved.resume_pc = state.pc;
            saved.call_number = static_cast<std::int64_t>(syscall_number);
            for (std::size_t i = 0; i < saved.arguments.size(); ++i) saved.arguments[i] = state.x[i];
            saved.kind = MachWaitKind::sysv_ipc;
            saved.sysv_wait_key = wait_key;
            if (const auto err = context.begin_sysv_ipc_wait(saved); err != 0U) {
                set_error(state, err);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            return {SyscallDispatchError::none, SyscallAction::block_thread, syscall_number, 0};
        };

        switch (syscall_number) {
        case kDarwinSysShmget: {
            const auto key = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            const std::uint64_t size = state.x[1];
            const auto flags = static_cast<std::uint32_t>(state.x[2]);
            const auto res = reg->shmget(key, size, flags, pid, now_sec);
            if (!res) set_error(state, res.error);
            else set_success(state, static_cast<std::uint64_t>(static_cast<std::uint32_t>(res.id)));
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        case kDarwinSysShmat: {
            const auto shmid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            std::uint64_t req_addr = state.x[1];
            const auto flags = static_cast<std::uint32_t>(state.x[2]);
            if (req_addr != 0U) {
                if ((flags & kDarwinShmRnd) != 0U) {
                    req_addr &= ~(kDarwinShmLba - 1ULL);
                } else if ((req_addr & (kDarwinShmLba - 1ULL)) != 0U) {
                    set_error(state, kDarwinErrnoEinval);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
            }
            const auto att = reg->shmat_acquire(shmid, pid, now_sec);
            if (!att) {
                set_error(state, att.error);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            std::uint64_t map_addr = req_addr;
            if (map_addr == 0U) {
                const auto found = address_space.find_free_range(MachContext::kVmAnywhereBase, att.mapped_size);
                if (!found) {
                    (void)reg->shmdt_release(shmid, pid, now_sec);
                    set_error(state, kDarwinErrnoEnomem);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
                map_addr = *found;
            }
            const Protection prot = (flags & kDarwinShmRdonly) != 0U
                ? Protection::read
                : (Protection::read | Protection::write);
            const auto mapped = address_space.map_backed(map_addr, att.mapped_size, prot, prot, att.backing, 0ULL);
            if (!mapped) {
                (void)reg->shmdt_release(shmid, pid, now_sec);
                set_error(state, mapped.error == VmError::overlap ? kDarwinErrnoEinval : kDarwinErrnoEnomem);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            context.record_sysv_shm_attach(map_addr, shmid, att.mapped_size);
            set_success(state, map_addr);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        case kDarwinSysShmdt: {
            const std::uint64_t addr = state.x[0];
            const auto att = context.take_sysv_shm_attach(addr);
            if (!att) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            (void)address_space.unmap_range(addr, att->mapped_size);
            (void)reg->shmdt_release(att->shmid, pid, now_sec);
            set_success(state, 0U);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        case kDarwinSysShmctl: {
            const auto shmid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            const auto cmd = static_cast<std::uint32_t>(state.x[1]);
            const std::uint64_t buf_ptr = state.x[2];
            std::array<std::byte, kDarwinShmidDsSize> in_ds{};
            std::span<const std::byte> in_span{};
            if (cmd == kDarwinIpcSet) {
                if (buf_ptr == 0U || !address_space.read(buf_ptr, in_ds)) {
                    set_error(state, kDarwinErrnoEfault);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
                in_span = in_ds;
            } else if (cmd == kDarwinIpcStat && buf_ptr == 0U) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const auto res = reg->shmctl(shmid, cmd, in_span, now_sec);
            if (!res) {
                set_error(state, res.error);
            } else if (cmd == kDarwinIpcStat && !address_space.write(buf_ptr, res.ds)) {
                set_error(state, kDarwinErrnoEfault);
            } else {
                set_success(state, 0U);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        case kDarwinSysSemget: {
            const auto key = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            const auto nsems = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
            const auto flags = static_cast<std::uint32_t>(state.x[2]);
            const auto res = reg->semget(key, nsems, flags, pid, now_sec);
            if (!res) set_error(state, res.error);
            else set_success(state, static_cast<std::uint64_t>(static_cast<std::uint32_t>(res.id)));
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        case kDarwinSysSemop: {
            const auto semid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            const std::uint64_t sops_ptr = state.x[1];
            const std::uint64_t nsops = state.x[2];
            if (nsops == 0U || nsops > 32U) {
                set_error(state, kDarwinErrnoE2big);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            std::vector<std::byte> raw(static_cast<std::size_t>(nsops) * 6U);
            if (sops_ptr == 0U || !address_space.read(sops_ptr, raw)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            std::vector<SysvSemBuf> ops(static_cast<std::size_t>(nsops));
            for (std::size_t i = 0; i < ops.size(); ++i) {
                const auto u16 = [&](std::size_t o) {
                    return static_cast<std::uint16_t>(
                        static_cast<std::uint32_t>(std::to_integer<unsigned char>(raw[i * 6U + o])) |
                        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(raw[i * 6U + o + 1U])) << 8U));
                };
                ops[i].num = u16(0U);
                ops[i].op = static_cast<std::int16_t>(u16(2U));
                ops[i].flg = static_cast<std::int16_t>(u16(4U));
            }
            const auto res = reg->semop(semid, ops, pid, now_sec);
            if (res.would_block) {
                if (cooperative) {
                    return park_sysv((1ULL << 32U) | static_cast<std::uint32_t>(semid));
                }
                set_error(state, kDarwinErrnoEagain);
            } else if (res.error != 0U) {
                set_error(state, res.error);
            } else {
                if (res.modified) {
                    context.wake_sysv_ipc_waiters((1ULL << 32U) | static_cast<std::uint32_t>(semid), 0U);
                }
                set_success(state, 0U);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        case kDarwinSysSemctl: {
            const auto semid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            const auto semnum = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
            const auto cmd = static_cast<std::uint32_t>(state.x[2]);
            const std::uint64_t arg = state.x[3];
            std::array<std::byte, kDarwinSemidDsSize> in_ds{};
            std::span<const std::byte> in_ds_span{};
            std::vector<std::uint16_t> in_all;
            if (cmd == kDarwinIpcSet) {
                if (arg == 0U || !address_space.read(arg, in_ds)) {
                    set_error(state, kDarwinErrnoEfault);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
                in_ds_span = in_ds;
            } else if (cmd == kDarwinSemSetall) {
                const auto cnt = reg->sem_count(semid);
                if (!cnt) {
                    set_error(state, kDarwinErrnoEinval);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
                std::vector<std::byte> raw(*cnt * 2U);
                if (arg == 0U || !address_space.read(arg, raw)) {
                    set_error(state, kDarwinErrnoEfault);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
                in_all.resize(*cnt);
                for (std::size_t i = 0; i < *cnt; ++i) {
                    in_all[i] = static_cast<std::uint16_t>(
                        static_cast<std::uint32_t>(std::to_integer<unsigned char>(raw[i * 2U])) |
                        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(raw[i * 2U + 1U])) << 8U));
                }
            }
            const auto res = reg->semctl(
                semid, semnum, cmd, static_cast<std::int32_t>(static_cast<std::uint32_t>(arg)),
                in_ds_span, in_all, pid, now_sec);
            if (!res) {
                set_error(state, res.error);
            } else if (cmd == kDarwinIpcStat) {
                if (arg == 0U || !address_space.write(arg, res.ds)) set_error(state, kDarwinErrnoEfault);
                else set_success(state, 0U);
            } else if (cmd == kDarwinSemGetall) {
                std::vector<std::byte> raw(res.all_vals.size() * 2U);
                for (std::size_t i = 0; i < res.all_vals.size(); ++i) {
                    raw[i * 2U] = static_cast<std::byte>(res.all_vals[i] & 0xffU);
                    raw[i * 2U + 1U] = static_cast<std::byte>((res.all_vals[i] >> 8U) & 0xffU);
                }
                if (arg == 0U || !address_space.write(arg, raw)) set_error(state, kDarwinErrnoEfault);
                else set_success(state, 0U);
            } else {
                if (res.removed) {
                    context.wake_sysv_ipc_waiters((1ULL << 32U) | static_cast<std::uint32_t>(semid), kDarwinErrnoEidrm);
                } else if (res.modified) {
                    context.wake_sysv_ipc_waiters((1ULL << 32U) | static_cast<std::uint32_t>(semid), 0U);
                }
                set_success(state, static_cast<std::uint64_t>(static_cast<std::uint32_t>(res.value)));
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        case kDarwinSysMsgget: {
            const auto key = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            const auto flags = static_cast<std::uint32_t>(state.x[1]);
            const auto res = reg->msgget(key, flags, now_sec);
            if (!res) set_error(state, res.error);
            else set_success(state, static_cast<std::uint64_t>(static_cast<std::uint32_t>(res.id)));
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        case kDarwinSysMsgsnd:
        case kDarwinSysMsgsndNocancel: {
            const auto msqid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            const std::uint64_t msgp = state.x[1];
            const std::uint64_t msgsz = state.x[2];
            const auto flags = static_cast<std::uint32_t>(state.x[3]);
            if (msgsz > 4ULL * 1024ULL * 1024ULL) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            std::array<std::byte, 8> mtype_bytes{};
            if (msgp == 0U || !address_space.read(msgp, mtype_bytes)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const auto mtype = static_cast<std::int64_t>(guest_record_u64(mtype_bytes, 0U));
            std::vector<std::byte> payload(static_cast<std::size_t>(msgsz));
            if (msgsz > 0U && !address_space.read(msgp + 8U, payload)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const auto res = reg->msgsnd(msqid, mtype, payload, flags, pid, now_sec);
            if (res.would_block) {
                if (cooperative) {
                    return park_sysv((2ULL << 32U) | static_cast<std::uint32_t>(msqid));
                }
                set_error(state, kDarwinErrnoEagain);
            } else if (res.error != 0U) {
                set_error(state, res.error);
            } else {
                context.wake_sysv_ipc_waiters((2ULL << 32U) | static_cast<std::uint32_t>(msqid), 0U);
                set_success(state, 0U);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        case kDarwinSysMsgrcv:
        case kDarwinSysMsgrcvNocancel: {
            const auto msqid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            const std::uint64_t msgp = state.x[1];
            const std::uint64_t msgsz = state.x[2];
            const auto msgtyp = static_cast<std::int64_t>(state.x[3]);
            const auto flags = static_cast<std::uint32_t>(state.x[4]);
            if (msgsz > 4ULL * 1024ULL * 1024ULL) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            if (msgp == 0U || !address_space.probe_write(msgp, 8U + static_cast<std::size_t>(msgsz))) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const auto res = reg->msgrcv(msqid, static_cast<std::size_t>(msgsz), msgtyp, flags, pid, now_sec);
            if (res.would_block) {
                if (cooperative) {
                    return park_sysv((2ULL << 32U) | static_cast<std::uint32_t>(msqid));
                }
                set_error(state, kDarwinErrnoEnomsg);
            } else if (res.error != 0U) {
                set_error(state, res.error);
            } else {
                std::array<std::byte, 8> mtype_bytes{};
                store_guest_word(mtype_bytes, 0U, static_cast<std::uint64_t>(res.mtype), 8U);
                if (!address_space.write(msgp, mtype_bytes) ||
                    (!res.payload.empty() && !address_space.write(msgp + 8U, res.payload))) {
                    set_error(state, kDarwinErrnoEfault);
                } else {
                    context.wake_sysv_ipc_waiters((2ULL << 32U) | static_cast<std::uint32_t>(msqid), 0U);
                    set_success(state, res.payload.size());
                }
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        case kDarwinSysMsgctl: {
            const auto msqid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            const auto cmd = static_cast<std::uint32_t>(state.x[1]);
            const std::uint64_t buf_ptr = state.x[2];
            std::array<std::byte, kDarwinMsqidDsSize> in_ds{};
            std::span<const std::byte> in_span{};
            if (cmd == kDarwinIpcSet) {
                if (buf_ptr == 0U || !address_space.read(buf_ptr, in_ds)) {
                    set_error(state, kDarwinErrnoEfault);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
                in_span = in_ds;
            } else if (cmd == kDarwinIpcStat && buf_ptr == 0U) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const auto res = reg->msgctl(msqid, cmd, in_span, now_sec);
            if (!res) {
                set_error(state, res.error);
            } else if (cmd == kDarwinIpcStat && !address_space.write(buf_ptr, res.ds)) {
                set_error(state, kDarwinErrnoEfault);
            } else {
                if (res.removed) {
                    context.wake_sysv_ipc_waiters((2ULL << 32U) | static_cast<std::uint32_t>(msqid), kDarwinErrnoEidrm);
                }
                set_success(state, 0U);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        default:
            set_error(state, kDarwinErrnoEnosys);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
    }
    case kDarwinSysShmOpen: {
        const auto copied = copy_guest_path(address_space, state.x[0]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
        } else {
            const auto flags = static_cast<std::uint32_t>(state.x[1]);
            const auto mode = static_cast<std::uint32_t>(state.x[2]);
            const auto opened = host.shm_open_object(copied.path, flags, mode);
            if (!opened) {
                set_error(state, opened.error);
            } else if (opened.descriptor < 0) {
                return {SyscallDispatchError::host_contract_violation, SyscallAction::resume, syscall_number, 0};
            } else {
                set_success(state, static_cast<std::uint64_t>(opened.descriptor));
            }
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysShmUnlink: {
        const auto copied = copy_guest_path(address_space, state.x[0]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
        } else {
            const auto unlinked = host.shm_unlink_object(copied.path);
            if (!unlinked) set_error(state, unlinked.error);
            else set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSemOpen: {
        // XNU #268: sem_t *sem_open(const char *name, int oflag, mode_t mode, unsigned int value).
        const auto copied = copy_guest_path(address_space, state.x[0]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
        } else {
            const auto flags = static_cast<std::uint32_t>(state.x[1]);
            const auto mode = static_cast<std::uint32_t>(state.x[2]);
            const auto value = static_cast<std::uint32_t>(state.x[3]);
            const auto opened = host.open_posix_sem(copied.path, flags, mode, value);
            if (!opened) set_error(state, opened.error);
            else set_success(state, opened.handle);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSemClose: {
        const auto res = host.close_posix_sem(state.x[0]);
        if (!res) set_error(state, res.error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSemUnlink: {
        const auto copied = copy_guest_path(address_space, state.x[0]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
        } else {
            const auto res = host.unlink_posix_sem(copied.path);
            if (!res) set_error(state, res.error);
            else set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSemTrywait: {
        const auto res = host.trywait_posix_sem(state.x[0]);
        if (!res) set_error(state, res.error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSemWait:
    case kDarwinSysSemWaitNocancel: {
        const auto res = host.trywait_posix_sem(state.x[0]);
        if (res) {
            set_success(state, 0U);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (res.error == kDarwinErrnoEagain && res.sem_id != 0U && cooperative) {
            const auto caller = current_thread != nullptr ? *current_thread : context.main_thread_identity();
            MachWaitContinuation saved{};
            saved.thread = caller;
            saved.resume_pc = state.pc;
            saved.call_number = static_cast<std::int64_t>(syscall_number);
            saved.kind = MachWaitKind::posix_sem;
            saved.arguments[0] = res.sem_id;
            saved.arguments[1] = state.x[0];
            if (const auto err = context.begin_posix_sem_wait(saved); err != 0U) {
                set_error(state, err);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            return {SyscallDispatchError::none, SyscallAction::block_thread, syscall_number, 0};
        }
        set_error(state, res.error);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSemPost: {
        const auto sem_id = host.resolve_posix_sem_id(state.x[0]);
        if (!sem_id) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const bool woke = context.wake_posix_sem_waiter(*sem_id);
        const auto res = host.post_posix_sem(state.x[0], woke);
        if (!res) set_error(state, res.error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetdirentries64:
    case kDarwinSysGetdirentries:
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
        return dispatch_read(state, address_space, host, context, current_thread, cooperative, syscall_number);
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
        return dispatch_write(state, address_space, host, context, current_thread, cooperative, syscall_number);
    case kDarwinSysWritev:
    case kDarwinSysWritevNocancel:
        // XNU syscalls.master #121 writev / #412 writev_nocancel gather the
        // guest's iovec array; each vector reaches the host only through the
        // same bounded write path, in order. No guest pthread can be
        // cancelled yet, so both entry points share one handler.
        return dispatch_writev(state, address_space, host, context, current_thread, syscall_number);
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
    case kDarwinSysStat64Extended:
    case kDarwinSysLstat64Extended:
    case kDarwinSysFstat64Extended:
    case kDarwinSysFstatat64:
    case kDarwinSysStat:
    case kDarwinSysFstat:
    case kDarwinSysLstat:
    case kDarwinSysStatExtended:
    case kDarwinSysLstatExtended:
    case kDarwinSysFstatExtended:
    case kDarwinSysFstatat:
        // XNU syscalls.master #339: int fstat64(int fd, user_addr_t ub). On
        // arm64, libSystem's fstat(3) traps here. Metadata comes only from the
        // host's guest-descriptor view and the dispatcher encodes the layout.
        return dispatch_stat64(state, address_space, host, syscall_number);
    case kDarwinSysIoctl:
        // XNU syscalls.master #54: int ioctl(int fd, u_long com, caddr_t data).
        // libSystem's isatty(3) and stdio's line-buffering probe issue
        // TIOCGETA; terminal state comes only from the host's view of the
        // guest descriptor and the dispatcher encodes every record itself.
        return dispatch_ioctl(state, address_space, host, context, syscall_number);
    case kDarwinSysFcntl:
    case kDarwinSysFcntlNocancel:
        // XNU syscalls.master #92 fcntl / #406 fcntl_nocancel: int fcntl(int
        // fd, int cmd, long arg). libSystem's fcntl(3) traps here. Descriptor
        // flags come only from the host's view of the guest descriptor; the
        // dispatcher validates them and encodes every result itself. No guest
        // pthread can be cancelled yet, so both entry points share one
        // handler.
        return dispatch_fcntl(state, address_space, host, context, syscall_number);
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
    case kDarwinSysPreadv:
    case kDarwinSysPreadvNocancel:
        return dispatch_preadv(state, address_space, host, syscall_number);
    case kDarwinSysPwritev:
    case kDarwinSysPwritevNocancel:
        return dispatch_pwritev(state, address_space, host, syscall_number);
    case kDarwinSysLseek:
        // XNU syscalls.master #199: off_t lseek(int fd, off_t offset, int whence).
        // libSystem's lseek(3) traps here, and stdio's fseeko(3), ftello(3) and
        // rewind(3) reach it through __sseek. arm64 passes the whole off_t in
        // x1 and returns the new offset in x0. The current offset and size
        // come only from the host's view of the guest descriptor; the
        // dispatcher applies XNU's whence arithmetic and range checks itself.
        return dispatch_lseek(state, host, syscall_number);
    case kDarwinSysWorkIntervalCtl: {
        // XNU syscalls.master #499: int __work_interval_ctl(uint32_t op, uint64_t work_interval_id, void *arg, size_t len).
        // Used by libdispatch os_workgroup_join_self / os_workgroup_leave and CoreAudio real-time HALB_IOThread.
        const auto op = static_cast<std::uint32_t>(state.x[0]);
        const auto arg = state.x[2];
        const auto len = state.x[3];
        if (op == 3U && arg != 0U && len >= 16U) { // WORK_INTERVAL_OPERATION_CREATE2
            std::array<std::byte, 16> out{};
            out[0] = std::byte{1}; // non-zero synthetic work_interval_id
            if (!address_space.write(arg, out)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        } else if (op == 6U && arg != 0U && len >= 4U) { // WORK_INTERVAL_OPERATION_GET_FLAGS
            const std::array<std::byte, 4> zero{};
            if (!address_space.write(arg, zero)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        if (op <= 6U) {
            set_success(state, 0);
        } else {
            set_error(state, kDarwinErrnoEinval);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysKqueueWorkloopCtl: {
        // XNU syscalls.master #530: int kqueue_workloop_ctl(uintptr_t cmd, uint64_t options, void *addr, size_t sz).
        // Used by libsystem_pthread __pthread_workloop_create / libdispatch custom-priority workloops.
        const auto cmd = state.x[0];
        const auto addr = state.x[2];
        const auto sz = state.x[3];
        if (cmd < 1U || cmd > 3U) {
            set_error(state, kDarwinErrnoEinval);
        } else if (sz != 0U) {
            if (sz > 4096U || addr == 0U) {
                set_error(state, kDarwinErrnoEfault);
            } else {
                std::vector<std::byte> probe(static_cast<std::size_t>(sz));
                if (!address_space.read(addr, probe)) {
                    set_error(state, kDarwinErrnoEfault);
                } else {
                    set_success(state, 0);
                }
            }
        } else {
            set_success(state, 0);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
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
    case kDarwinSysGethostuuid: {
        // XNU syscalls.master #142: int gethostuuid(uuid_t id, const struct timespec *wait).
        const std::uint64_t uuid_addr = state.x[0];
        const std::uint64_t wait_addr = state.x[1];
        if (uuid_addr == 0U) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (wait_addr != 0U) {
            std::array<std::byte, 16> ts{};
            if (!address_space.read(wait_addr, ts)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        // Deterministic RFC 4122 v4 synthetic host UUID for mac-os-arm guests.
        constexpr std::array<std::byte, 16> kSyntheticHostUuid{
            std::byte{0x4d}, std::byte{0x61}, std::byte{0x63}, std::byte{0x4f},
            std::byte{0x53}, std::byte{0x41}, std::byte{0x42}, std::byte{0x4d},
            std::byte{0x90}, std::byte{0x27}, std::byte{0x61}, std::byte{0x72},
            std::byte{0x6d}, std::byte{0x36}, std::byte{0x34}, std::byte{0x01},
        };
        if (!address_space.write(uuid_addr, kSyntheticHostUuid)) {
            set_error(state, kDarwinErrnoEfault);
        } else {
            set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysMacSyscall: {
        // XNU syscalls.master #381: int __mac_syscall(const char *policy, int call, void *arg).
        // Guest processes run unsandboxed: Sandbox check-policy (call=2) returns 0 (permitted /
        // not sandboxed, leaving caller's zeroed result slot unchanged), and container-path
        // queries (call=4) return ENOENT (no sandbox container).
        const auto policy = copy_guest_path(address_space, state.x[0]);
        if (policy.error != 0U) {
            set_error(state, policy.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto call = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        if (policy.path == "Sandbox") {
            if (call == 2) {
                set_success(state, 0U);
            } else if (call == 4) {
                set_error(state, kDarwinErrnoEnoent);
            } else {
                set_error(state, kDarwinErrnoEnosys);
            }
        } else {
            set_error(state, kDarwinErrnoEnosys);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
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
    case kDarwinSysFork:
    case kDarwinSysVfork: {
        // XNU bsd/kern/syscalls.master #2 fork / #66 vfork:
        // Parent receives x0 = child_pid, x1 = 0; child receives x0 = 0, x1 = 1.
        const auto forked = host.fork_process(state, address_space, context);
        if (!forked) {
            set_error(state, forked.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        state.x[0] = forked.child_pid;
        state.x[1] = 0U;
        state.pstate &= ~kA64PstateCarry;
        const auto& chld = context.signals().actions[kDarwinSigchld];
        if (chld.handler > kDarwinSigIgn) {
            context.signals().pending_process |= (1U << (kDarwinSigchld - 1U));
            context.signals().pending_info[kDarwinSigchld] = {1U, forked.child_pid, kDarwinSyntheticUserId};
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }

    case kDarwinSysExecve: {
        // XNU bsd/kern/syscalls.master #59: int execve(const char *path, char **argv, char **envp)
        const auto copied_path = copy_guest_path(address_space, state.x[0]);
        if (copied_path.error != 0U) {
            set_error(state, copied_path.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto read_string_array = [&](std::uint64_t array_ptr, std::size_t max_entries,
                                           std::vector<std::string>& out) -> std::uint32_t {
            if (array_ptr == 0U) return 0U;
            for (std::size_t i = 0; i < max_entries; ++i) {
                std::array<std::byte, 8> ptr_bytes{};
                if (!address_space.read(array_ptr + i * 8U, ptr_bytes)) return kDarwinErrnoEfault;
                const std::uint64_t str_ptr = guest_record_u64(ptr_bytes, 0);
                if (str_ptr == 0U) return 0U;
                std::string text;
                constexpr std::size_t kMaxArgLen = 4096U;
                for (std::size_t off = 0; off < kMaxArgLen; ++off) {
                    std::array<std::byte, 1> ch{};
                    if (!address_space.read(str_ptr + off, ch)) return kDarwinErrnoEfault;
                    const char c = static_cast<char>(std::to_integer<unsigned char>(ch[0]));
                    if (c == '\0') break;
                    text.push_back(c);
                }
                out.push_back(std::move(text));
            }
            return kDarwinErrnoEinval;
        };
        DarwinHostServices::HostSpawnRequest req{};
        req.path = copied_path.path;
        req.parent_pgroup = context.process_group_id();
        req.parent_sid = context.session_id();
        {
            const auto caller = current_thread != nullptr ? *current_thread : context.main_thread_identity();
            if (const auto* ts = context.find_thread_signals(caller.thread_id)) {
                req.parent_sigmask = ts->mask;
            }
            for (std::uint32_t sig = 1U; sig < 32U; ++sig) {
                if (context.signals().actions[sig].handler == 1U /* SIG_IGN */) {
                    req.parent_ignored_signals |= (1U << (sig - 1U));
                }
            }
        }
        if (const auto err = read_string_array(state.x[1], 128U, req.arguments)) {
            set_error(state, err);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (req.arguments.empty()) req.arguments.push_back(req.path);
        if (const auto err = read_string_array(state.x[2], 256U, req.environment)) {
            set_error(state, err);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto exec_res = host.exec_image(req);
        if (!exec_res.executed || exec_res.error != 0U) {
            set_error(state, exec_res.error ? exec_res.error : kDarwinErrnoEnoexec);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const std::int32_t exit_code = exec_res.terminating_signal != 0U
            ? static_cast<std::int32_t>(128U + (exec_res.terminating_signal & 0x7fU))
            : exec_res.exit_status;
        return {SyscallDispatchError::none, SyscallAction::exit_process, syscall_number, exit_code};
    }

    case kDarwinSysPosixSpawn: {
        // XNU syscalls.master #244: posix_spawn(pid_t *pid, const char *path,
        // const struct _posix_spawn_args_desc *adesc, char **argv, char **envp)
        const std::uint64_t pid_ptr = state.x[0];
        const std::uint64_t path_ptr = state.x[1];
        const std::uint64_t adesc_ptr = state.x[2];
        const std::uint64_t argv_ptr = state.x[3];
        const std::uint64_t envp_ptr = state.x[4];

        const auto copied_path = copy_guest_path(address_space, path_ptr);
        if (copied_path.error != 0U) {
            set_error(state, copied_path.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (pid_ptr != 0U && !address_space.probe_write(pid_ptr, 4U)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        const auto read_string_array = [&](std::uint64_t array_ptr, std::size_t max_entries,
                                           std::vector<std::string>& out) -> std::uint32_t {
            if (array_ptr == 0U) return 0U;
            for (std::size_t i = 0; i < max_entries; ++i) {
                std::array<std::byte, 8> ptr_bytes{};
                if (!address_space.read(array_ptr + i * 8U, ptr_bytes)) return kDarwinErrnoEfault;
                const std::uint64_t str_ptr = guest_record_u64(ptr_bytes, 0);
                if (str_ptr == 0U) return 0U;
                std::string text;
                constexpr std::size_t kMaxArgLen = 4096U;
                for (std::size_t off = 0; off < kMaxArgLen; ++off) {
                    std::array<std::byte, 1> ch{};
                    if (!address_space.read(str_ptr + off, ch)) return kDarwinErrnoEfault;
                    const char c = static_cast<char>(std::to_integer<unsigned char>(ch[0]));
                    if (c == '\0') break;
                    text.push_back(c);
                }
                out.push_back(std::move(text));
            }
            return kDarwinErrnoEinval;
        };

        DarwinHostServices::HostSpawnRequest req{};
        req.path = copied_path.path;
        req.parent_pgroup = context.process_group_id();
        req.parent_sid = context.session_id();
        {
            const auto caller = current_thread != nullptr ? *current_thread : context.main_thread_identity();
            if (const auto* ts = context.find_thread_signals(caller.thread_id)) {
                req.parent_sigmask = ts->mask;
            }
            for (std::uint32_t sig = 1U; sig < 32U; ++sig) {
                if (context.signals().actions[sig].handler == 1U /* SIG_IGN */) {
                    req.parent_ignored_signals |= (1U << (sig - 1U));
                }
            }
        }
        if (const auto err = read_string_array(argv_ptr, 128U, req.arguments)) {
            set_error(state, err);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (req.arguments.empty()) req.arguments.push_back(req.path);
        if (const auto err = read_string_array(envp_ptr, 256U, req.environment)) {
            set_error(state, err);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        if (adesc_ptr != 0U) {
            std::array<std::byte, 32> adesc{};
            if (!address_space.read(adesc_ptr, adesc)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const std::uint64_t attr_size = guest_record_u64(adesc, 0);
            const std::uint64_t attr_ptr = guest_record_u64(adesc, 8);
            const std::uint64_t fa_size = guest_record_u64(adesc, 16);
            const std::uint64_t fa_ptr = guest_record_u64(adesc, 24);
            if (attr_size >= 2U && attr_ptr != 0U) {
                const std::size_t to_read = static_cast<std::size_t>(std::min<std::uint64_t>(attr_size, 16U));
                std::array<std::byte, 16> abytes{};
                if (!address_space.read(attr_ptr, std::span{abytes}.first(to_read))) {
                    set_error(state, kDarwinErrnoEfault);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
                req.flags = static_cast<std::uint16_t>(
                    std::to_integer<unsigned char>(abytes[0]) |
                    (static_cast<std::uint16_t>(std::to_integer<unsigned char>(abytes[1])) << 8U));
                if (to_read >= 8U) req.sigdefault = pthread_record_u32(abytes, 4U);
                if (to_read >= 12U) req.sigmask = pthread_record_u32(abytes, 8U);
                if (to_read >= 16U) req.pgroup = pthread_record_u32(abytes, 12U);
            }
            if (fa_size >= 8U && fa_ptr != 0U) {
                std::array<std::byte, 8> fa_hdr{};
                if (!address_space.read(fa_ptr, fa_hdr)) {
                    set_error(state, kDarwinErrnoEfault);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
                const auto count = static_cast<std::int32_t>(pthread_record_u32(fa_hdr, 4));
                constexpr std::size_t kPsfaActionSize = 0x410U;
                if (count < 0 || count > 64 ||
                    static_cast<std::uint64_t>(count) * kPsfaActionSize + 8U > fa_size) {
                    set_error(state, kDarwinErrnoEinval);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
                for (std::int32_t i = 0; i < count; ++i) {
                    std::array<std::byte, kPsfaActionSize> act{};
                    const auto act_addr = fa_ptr + 8U + static_cast<std::uint64_t>(i) * kPsfaActionSize;
                    if (!address_space.read(act_addr, act)) {
                        set_error(state, kDarwinErrnoEfault);
                        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                    }
                    DarwinHostServices::HostSpawnFileAction fa{};
                    fa.type = pthread_record_u32(act, 0);
                    fa.fd = static_cast<std::int32_t>(pthread_record_u32(act, 4));
                    if (fa.type == 0U) { // PSFA_OPEN
                        fa.open_flags = pthread_record_u32(act, 8);
                        fa.open_mode = static_cast<std::uint32_t>(
                            std::to_integer<unsigned char>(act[12]) |
                            (static_cast<std::uint32_t>(std::to_integer<unsigned char>(act[13])) << 8U));
                        std::size_t len = 0;
                        while (len < 1024U && act[14U + len] != std::byte{0}) ++len;
                        fa.path.assign(reinterpret_cast<const char*>(act.data() + 14U), len);
                    } else if (fa.type == 2U) { // PSFA_DUP2
                        fa.new_fd = static_cast<std::int32_t>(pthread_record_u32(act, 8));
                    } else if (fa.type == 4U) { // PSFA_FILEPORT_DUP2
                        const std::uint32_t fport = pthread_record_u32(act, 4);
                        fa.new_fd = static_cast<std::int32_t>(pthread_record_u32(act, 8));
                        fa.fileport_object = context.lookup_fileport(fport);
                        if (!fa.fileport_object || fa.new_fd < 0) {
                            set_error(state, kDarwinErrnoEbadf);
                            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                        }
                    } else if (fa.type == 5U) { // PSFA_CHDIR
                        std::size_t len = 0;
                        while (len < 1024U && act[8U + len] != std::byte{0}) ++len;
                        fa.path.assign(reinterpret_cast<const char*>(act.data() + 8U), len);
                    }
                    req.file_actions.push_back(std::move(fa));
                }
            }
        }

        if ((req.flags & 0x0040U) != 0U) { // POSIX_SPAWN_SETEXEC
            const auto exec_res = host.exec_image(req);
            if (!exec_res.executed || exec_res.error != 0U) {
                set_error(state, exec_res.error ? exec_res.error : kDarwinErrnoEnoexec);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const std::int32_t exit_code = exec_res.terminating_signal != 0U
                ? static_cast<std::int32_t>(128U + (exec_res.terminating_signal & 0x7fU))
                : exec_res.exit_status;
            return {SyscallDispatchError::none, SyscallAction::exit_process, syscall_number, exit_code};
        }

        const auto spawned = host.spawn_process(req);
        if (!spawned) {
            set_error(state, spawned.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (pid_ptr != 0U) {
            std::array<std::byte, 4> pbytes{};
            store_guest_word(pbytes, 0, spawned.child_pid, 4);
            if (!address_space.write(pid_ptr, pbytes)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        // Notify SIGCHLD if a handler is installed (default SIGCHLD is ignored).
        const auto& chld = context.signals().actions[kDarwinSigchld];
        if (chld.handler > kDarwinSigIgn) {
            context.signals().pending_process |= (1U << (kDarwinSigchld - 1U));
            context.signals().pending_info[kDarwinSigchld] = {1U, spawned.child_pid, kDarwinSyntheticUserId};
        }
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysWait4:
    case kDarwinSysWait4Nocancel: {
        const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t status_ptr = state.x[1];
        const auto options = static_cast<std::uint32_t>(state.x[2]) & ~0x20U; // WNOWAIT is waitid-only
        const std::uint64_t rusage_ptr = state.x[3];
        if (pid == INT32_MIN) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (status_ptr != 0U && !address_space.probe_write(status_ptr, 4U)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (rusage_ptr != 0U && !address_space.probe_write(rusage_ptr, 144U)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto waited = (pid == 0)
            ? host.wait_child_pgid(context.process_group_id(), options)
            : (pid < -1)
                ? host.wait_child_pgid(static_cast<std::uint32_t>(-pid), options)
                : host.wait_child(pid, options);
        if (!waited) {
            set_error(state, waited.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (!waited.child_pid) {
            set_success(state, 0);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (status_ptr != 0U) {
            std::array<std::byte, 4> sbytes{};
            store_guest_word(sbytes, 0, static_cast<std::uint32_t>(waited.wait_status) & 0xffffU, 4);
            if (!address_space.write(status_ptr, sbytes)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        if (rusage_ptr != 0U) {
            std::array<std::byte, 144> zero_ru{};
            if (!address_space.write(rusage_ptr, zero_ru)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        set_success(state, waited.child_pid);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysWaitid:
    case kDarwinSysWaitidNocancel: {
        // XNU syscalls.master #173/#416: int waitid(idtype_t idtype, id_t id, siginfo_t *infop, int options).
        const auto idtype = static_cast<std::uint32_t>(state.x[0]);
        const auto id = static_cast<std::uint32_t>(state.x[1]);
        const std::uint64_t infop = state.x[2];
        const auto options = static_cast<std::uint32_t>(state.x[3]);
        constexpr std::uint32_t nohang = 1, exited = 4, stopped = 8, continued = 16, nowait = 32;
        constexpr auto allowed = nohang | exited | stopped | continued | nowait;
        if (idtype > 2U || !options || (options & ~allowed) || (idtype && id > INT32_MAX)) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (idtype && !id) {
            set_error(state, kDarwinErrnoEchild);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        // XNU copies siginfo before reaping. The guest scheduler serializes
        // this lookup, copyout and final consumption of the selected PID.
        const auto waited = idtype == 2 ? host.wait_child_pgid(id, options | nowait)
            : host.wait_child(idtype == 0 ? -1 : static_cast<std::int32_t>(id), options | nowait);
        if (!waited) {
            set_error(state, waited.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto ws = static_cast<std::uint32_t>(waited.wait_status);
        const auto signal = ws & 0x7fU;
        const auto event = signal != 0x7f ? exited : ((ws >> 8) == 19 ? continued : stopped);
        if (!waited.child_pid || !(options & event)) {
            // With WNOHANG, XNU leaves the entire output record untouched.
            // A synchronous host has no future child event to block on.
            if (options & nohang) set_success(state, 0);
            else set_error(state, kDarwinErrnoEagain);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto code = event == stopped ? 5U : event == continued ? 6U : !signal ? 1U : (ws & 0x80U) ? 3U : 2U;
        const auto status = event != exited ? (ws >> 8) : signal ? signal : waited.exit_code.value_or(ws >> 8);
        std::array<std::byte, 104> siginfo{}; // kern_exit.c zeroes si_uid and all unused fields
        store_guest_word(siginfo, 0, 20, 4); // SIGCHLD
        store_guest_word(siginfo, 8, code, 4);
        store_guest_word(siginfo, 12, waited.child_pid, 4);
        store_guest_word(siginfo, 20, status, 4);
        if (!infop || !address_space.write(infop, siginfo)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (!(options & nowait)) {
            const auto consumed = host.wait_child(static_cast<std::int32_t>(waited.child_pid), options);
            if (!consumed || consumed.child_pid != waited.child_pid) {
                return {SyscallDispatchError::host_contract_violation, SyscallAction::resume, syscall_number, 0};
            }
        }
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysProcInfo:
    case kDarwinSysProcInfoExtendedId: {
        constexpr std::uint32_t list_pids = 1, pid_info = 2, pid_fd_info = 3,
                                set_control = 5, pid_rusage = 9, set_dyld_images = 15;
        constexpr std::uint32_t list_fds = 1, task_all_info = 2, bsd_info = 3, task_info = 4,
                                thread_info = 5, list_threads = 6, region_info = 7, region_path_info = 8,
                                vnode_path_info = 9, thread_path_info = 10, pid_path_info = 11,
                                workqueue_info = 12, short_bsd_info = 13, list_fileports = 14,
                                thread_id64_info = 15, unique_identifier = 17, bsd_info_with_uniqid = 18,
                                arch_info = 19, coalition_info = 20, region_path_info2 = 22,
                                region_path_info3 = 23, list_thread_ids = 28, platform_info = 30,
                                region_path = 31, ipc_table_info = 32;
        constexpr std::uint32_t fd_vnode_info = 1, fd_vnode_path_info = 2, fd_socket_info = 3,
                                fd_psem_info = 4, fd_pshm_info = 5, fd_pipe_info = 6, fd_kqueue_info = 7;
        const bool is_ext = (syscall_number == kDarwinSysProcInfoExtendedId);
        if (is_ext) {
            const auto flags = static_cast<std::uint32_t>(state.x[3]);
            if ((flags & 3U) == 3U) { // PIF_COMPARE_IDVERSION | PIF_COMPARE_UNIQUEID
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        const auto callnum = static_cast<std::uint32_t>(state.x[0]);
        const auto pid = static_cast<std::uint32_t>(state.x[1]);
        const auto flavor = static_cast<std::uint32_t>(state.x[2]);
        const std::uint64_t arg = is_ext ? state.x[5] : state.x[3];
        const std::uint64_t buffer = is_ext ? state.x[6] : state.x[4];
        const auto bufsize = static_cast<std::int32_t>(is_ext ? state.x[7] : state.x[5]);

        const auto fill_bsd_info = [&](std::span<std::byte> info) {
            store_guest_word(info, 0, 0x10U, 4); // PROC_FLAG_LP64
            store_guest_word(info, 4, 2U, 4);    // SRUN
            store_guest_word(info, 12, context.process_id(), 4);
            store_guest_word(info, 16, context.parent_process_id(), 4);
            store_guest_word(info, 20, kDarwinSyntheticUserId, 4);
            store_guest_word(info, 24, kDarwinSyntheticGroupId, 4);
            store_guest_word(info, 28, kDarwinSyntheticUserId, 4);
            store_guest_word(info, 32, kDarwinSyntheticGroupId, 4);
            store_guest_word(info, 36, kDarwinSyntheticUserId, 4);
            store_guest_word(info, 40, kDarwinSyntheticGroupId, 4);
            const auto full = context.executable_path();
            const auto slash = full.rfind('/');
            const auto base = slash == std::string_view::npos ? full : full.substr(slash + 1);
            const std::size_t comm_n = std::min<std::size_t>(base.size(), 15U);
            const std::size_t name_n = std::min<std::size_t>(base.size(), 31U);
            for (std::size_t i = 0; i < comm_n; ++i) info[48 + i] = static_cast<std::byte>(static_cast<unsigned char>(base[i]));
            for (std::size_t i = 0; i < name_n; ++i) info[64 + i] = static_cast<std::byte>(static_cast<unsigned char>(base[i]));
            store_guest_word(info, 100, context.process_group_id(), 4); // pbi_pgid
        };

        const auto fill_task_info = [&](std::span<std::byte> info) {
            const auto ports = context.active_thread_ports();
            std::uint32_t running = 0U;
            for (const auto p : ports) {
                if (context.thread_suspend_count(p) == 0U) ++running;
            }
            store_guest_word(info, 0, address_space.virtual_bytes(), 8);
            store_guest_word(info, 8, address_space.resident_bytes(), 8);
            store_guest_word(info, 48, 1U, 4); // POLICY_TIMESHARE
            const auto& events = address_space.page_events();
            store_guest_word(info, 52, std::min<std::uint64_t>(events.faults(), INT32_MAX), 4);
            store_guest_word(info, 60, std::min<std::uint64_t>(events.cow_faults, INT32_MAX), 4);
            store_guest_word(info, 84, static_cast<std::uint32_t>(ports.size()), 4);
            store_guest_word(info, 88, std::max<std::uint32_t>(1U, running), 4);
            store_guest_word(info, 92, 31U, 4); // pti_priority
        };

        const auto vtype_from_mode = [](std::uint16_t mode) noexcept -> std::uint32_t {
            switch (mode & kDarwinModeTypeMask) {
            case kDarwinModeRegular: return 1U;    // VREG
            case kDarwinModeDirectory: return 2U;  // VDIR
            case kDarwinModeCharDevice: return 4U; // VCHR
            case kDarwinModeSymlink: return 5U;    // VLNK
            case kDarwinModeSocket: return 6U;     // VSOCK
            case kDarwinModeFifo: return 7U;       // VFIFO
            default: return 0U;
            }
        };

        const auto fill_vnode_info_path = [&](std::span<std::byte> out, const HostFileStatus& st, std::string_view p) {
            // struct vinfo_stat (136 bytes) + vi_type(4) + vi_pad(4) + vi_fsid(8) = 152 bytes, then vip_path[1024]
            store_guest_word(out, 0x00, static_cast<std::uint32_t>(st.device), 4);
            store_guest_word(out, 0x04, st.mode, 2);
            store_guest_word(out, 0x06, st.link_count, 2);
            store_guest_word(out, 0x08, st.inode, 8);
            store_guest_word(out, 0x10, st.user_id, 4);
            store_guest_word(out, 0x14, st.group_id, 4);
            store_guest_word(out, 0x18, static_cast<std::uint64_t>(st.access_time.seconds), 8);
            store_guest_word(out, 0x20, static_cast<std::uint64_t>(st.access_time.nanoseconds), 8);
            store_guest_word(out, 0x28, static_cast<std::uint64_t>(st.modification_time.seconds), 8);
            store_guest_word(out, 0x30, static_cast<std::uint64_t>(st.modification_time.nanoseconds), 8);
            store_guest_word(out, 0x38, static_cast<std::uint64_t>(st.change_time.seconds), 8);
            store_guest_word(out, 0x40, static_cast<std::uint64_t>(st.change_time.nanoseconds), 8);
            store_guest_word(out, 0x48, static_cast<std::uint64_t>(st.birth_time.seconds), 8);
            store_guest_word(out, 0x50, static_cast<std::uint64_t>(st.birth_time.nanoseconds), 8);
            store_guest_word(out, 0x58, static_cast<std::uint64_t>(st.size), 8);
            store_guest_word(out, 0x60, static_cast<std::uint64_t>(st.blocks ? st.blocks : (st.size + 511) / 512), 8);
            store_guest_word(out, 0x68, static_cast<std::uint32_t>(st.block_size ? st.block_size : 4096), 4);
            store_guest_word(out, 0x6c, st.flags, 4);
            store_guest_word(out, 0x74, static_cast<std::uint32_t>(st.special_device), 4);
            store_guest_word(out, 0x88, vtype_from_mode(st.mode), 4);
            store_guest_word(out, 0x90, static_cast<std::uint32_t>(st.device), 4);
            const std::size_t n = std::min<std::size_t>(p.size(), 1023U);
            for (std::size_t i = 0; i < n; ++i) {
                out[0x98U + i] = static_cast<std::byte>(static_cast<unsigned char>(p[i]));
            }
        };

        if (callnum == list_pids) {
            // PROC_INFO_CALL_LISTPIDS(1, type=pid, typeinfo=flavor, 0, buffer, bufsize)
            const std::uint32_t type = pid;
            const std::uint32_t typeinfo = flavor;
            bool match = false;
            if (type == 1U /* PROC_ALL_PIDS */) match = true;
            else if (type == 2U /* PROC_PGRP_ONLY */) match = (typeinfo == context.process_id());
            else if (type == 3U /* PROC_TTY_ONLY */) match = false;
            else if (type == 4U /* PROC_UID_ONLY */ || type == 5U /* PROC_RUID_ONLY */) match = (typeinfo == kDarwinSyntheticUserId);
            else if (type == 6U /* PROC_PPID_ONLY */) match = (typeinfo == kDarwinSyntheticParentProcessId);
            else {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            if (buffer == 0U || bufsize <= 0) {
                set_success(state, match ? 4U : 0U);
            } else if (!match || bufsize < 4) {
                set_success(state, 0U);
            } else {
                std::array<std::byte, 4> out{};
                store_guest_word(out, 0, context.process_id(), 4);
                if (address_space.write(buffer, out)) set_success(state, 4U);
                else set_error(state, kDarwinErrnoEfault);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        if (callnum == pid_fd_info) {
            if (pid != context.process_id()) {
                set_error(state, kDarwinErrnoEsrch);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(arg));
            if (flavor == fd_vnode_info || flavor == fd_vnode_path_info) {
                const bool with_path = (flavor == fd_vnode_path_info);
                const std::size_t kSize = with_path ? 1200U : 176U; // 24 (proc_fileinfo) + 152 (vnode_info) [+ 1024 path]
                if (bufsize < static_cast<std::int32_t>(kSize)) {
                    set_error(state, kDarwinErrnoEnomem);
                } else {
                    const auto desc = host.describe_descriptor_vnode(fd);
                    if (!desc) {
                        set_error(state, desc.error);
                    } else {
                        std::vector<std::byte> full_buf(1200U, std::byte{0});
                        store_guest_word(full_buf, 0x00, desc.open_flags, 4);
                        store_guest_word(full_buf, 0x08, static_cast<std::uint64_t>(desc.offset), 8);
                        store_guest_word(full_buf, 0x10, 1U /* PROX_FDTYPE_VNODE */, 4);
                        store_guest_word(full_buf, 0x14, desc.guard_flags, 4);
                        fill_vnode_info_path(std::span{full_buf}.subspan(24U, 1176U), desc.status, desc.path);
                        if (address_space.write(buffer, std::span{full_buf}.first(kSize))) set_success(state, kSize);
                        else set_error(state, kDarwinErrnoEfault);
                    }
                }
            } else if (flavor == fd_socket_info) {
                constexpr std::size_t kSize = 792U; // 24 (proc_fileinfo) + 768 (socket_info)
                if (bufsize < static_cast<std::int32_t>(kSize)) {
                    set_error(state, kDarwinErrnoEnomem);
                } else {
                    const auto st = host.file_status(fd);
                    const auto dflags = host.descriptor_flags(fd);
                    if (!st || !dflags) {
                        set_error(state, !st ? st.error : dflags.error);
                    } else if ((st.status.mode & kDarwinModeTypeMask) != kDarwinModeSocket) {
                        set_error(state, kDarwinErrnoEnotsup);
                    } else {
                        std::vector<std::byte> out(kSize, std::byte{0});
                        store_guest_word(out, 0x00U, dflags.status_flags, 4U);
                        store_guest_word(out, 0x10U, 2U /* PROX_FDTYPE_SOCKET */, 4U);
                        std::vector<std::byte> vtmp(1176U, std::byte{0});
                        fill_vnode_info_path(vtmp, st.status, {});
                        std::copy_n(vtmp.begin(), 136U, out.begin() + 24U);
                        store_guest_word(out, 24U + 136U, 0x10000ULL + static_cast<std::uint64_t>(fd), 8U); // soi_so
                        store_guest_word(out, 24U + 144U, 0x20000ULL + static_cast<std::uint64_t>(fd), 8U); // soi_pcb

                        std::uint32_t sock_type = kDarwinSockStream;
                        if (const auto opt = host.get_socket_option(fd, kDarwinSolSocket, kDarwinSoType, 4U);
                            opt && opt.option_value.size() >= 4U) {
                            sock_type = pthread_record_u32(opt.option_value, 0U);
                        }
                        std::uint32_t family = kDarwinAfInet;
                        const auto local_addr = host.socket_address(fd, false);
                        const auto peer_addr = host.socket_address(fd, true);
                        if (local_addr && local_addr.address.size() >= 2U) {
                            family = static_cast<std::uint32_t>(std::to_integer<unsigned char>(local_addr.address[1]));
                        } else if (peer_addr && peer_addr.address.size() >= 2U) {
                            family = static_cast<std::uint32_t>(std::to_integer<unsigned char>(peer_addr.address[1]));
                        }
                        std::uint32_t proto = 0U;
                        std::uint32_t kind = 0U; // SOCKINFO_GENERIC
                        if (family == kDarwinAfUnix) {
                            kind = 3U; // SOCKINFO_UN
                        } else if (family == kDarwinAfInet || family == kDarwinAfInet6) {
                            proto = (sock_type == kDarwinSockStream) ? 6U : 17U;
                            kind = (sock_type == kDarwinSockStream) ? 2U /* SOCKINFO_TCP */ : 1U /* SOCKINFO_IN */;
                        }
                        store_guest_word(out, 24U + 152U, sock_type, 4U);
                        store_guest_word(out, 24U + 156U, proto, 4U);
                        store_guest_word(out, 24U + 160U, family, 4U);
                        if (const auto opt = host.get_socket_option(fd, kDarwinSolSocket, kDarwinSoRcvbuf, 4U);
                            opt && opt.option_value.size() >= 4U) {
                            store_guest_word(out, 24U + 188U, pthread_record_u32(opt.option_value, 0U), 4U); // soi_rcv.sbi_hiwat
                        }
                        if (const auto opt = host.get_socket_option(fd, kDarwinSolSocket, kDarwinSoSndbuf, 4U);
                            opt && opt.option_value.size() >= 4U) {
                            store_guest_word(out, 24U + 212U, pthread_record_u32(opt.option_value, 0U), 4U); // soi_snd.sbi_hiwat
                        }
                        store_guest_word(out, 24U + 232U, kind, 4U);
                        if (kind == 1U || kind == 2U) {
                            if (peer_addr && peer_addr.address.size() >= 4U) {
                                const std::uint32_t fport =
                                    static_cast<std::uint32_t>(std::to_integer<unsigned char>(peer_addr.address[2])) |
                                    (static_cast<std::uint32_t>(std::to_integer<unsigned char>(peer_addr.address[3])) << 8U);
                                store_guest_word(out, 24U + 240U + 0U, fport, 4U);
                            }
                            if (local_addr && local_addr.address.size() >= 4U) {
                                const std::uint32_t lport =
                                    static_cast<std::uint32_t>(std::to_integer<unsigned char>(local_addr.address[2])) |
                                    (static_cast<std::uint32_t>(std::to_integer<unsigned char>(local_addr.address[3])) << 8U);
                                store_guest_word(out, 24U + 240U + 4U, lport, 4U);
                            }
                            out[24U + 240U + 24U] = std::byte{family == kDarwinAfInet6 ? static_cast<unsigned char>(2) : static_cast<unsigned char>(1)};
                            out[24U + 240U + 25U] = std::byte{64}; // insi_ip_ttl
                        } else if (kind == 3U && local_addr && !local_addr.address.empty()) {
                            const std::size_t n = std::min<std::size_t>(local_addr.address.size(), 255U);
                            std::copy_n(local_addr.address.begin(), n, out.begin() + 24 + 240 + 16);
                        }
                        if (address_space.write(buffer, out)) set_success(state, kSize);
                        else set_error(state, kDarwinErrnoEfault);
                    }
                }
            } else if (flavor == fd_psem_info || flavor == fd_pshm_info) {
                const auto dflags = host.descriptor_flags(fd);
                set_error(state, !dflags ? dflags.error : kDarwinErrnoEnotsup);
            } else if (flavor == fd_pipe_info) {
                constexpr std::size_t kSize = 184U; // 24 (proc_fileinfo) + 160 (pipe_info: 136 vinfo_stat + 24)
                if (bufsize < static_cast<std::int32_t>(kSize)) {
                    set_error(state, kDarwinErrnoEnomem);
                } else {
                    const auto fds = host.list_open_descriptors();
                    const bool is_pipe = std::any_of(fds.begin(), fds.end(), [&](const auto& e) {
                        return e.fd == fd && e.fdtype == 6U;
                    });
                    const auto st = host.file_status(fd);
                    if (!st) {
                        set_error(state, st.error);
                    } else if (!is_pipe && (st.status.mode & kDarwinModeTypeMask) != kDarwinModeFifo) {
                        set_error(state, kDarwinErrnoEnotsup);
                    } else {
                        std::vector<std::byte> out(kSize, std::byte{0});
                        const auto dflags = host.descriptor_flags(fd);
                        store_guest_word(out, 0x00, dflags ? dflags.status_flags : 0U, 4);
                        store_guest_word(out, 0x10, 6U /* PROX_FDTYPE_PIPE */, 4);
                        std::uint32_t avail = 0U;
                        (void)host.descriptor_bytes_available(fd, avail);
                        HostFileStatus pst = st.status;
                        pst.size = static_cast<std::int64_t>(avail);
                        std::vector<std::byte> vtmp(1176U, std::byte{0});
                        fill_vnode_info_path(vtmp, pst, {});
                        std::copy_n(vtmp.begin(), 136U, out.begin() + 24U);
                        store_guest_word(out, 24U + 136U, static_cast<std::uint64_t>(pst.inode ? pst.inode : static_cast<std::uint64_t>(fd) + 1U), 8);
                        store_guest_word(out, 24U + 144U, static_cast<std::uint64_t>(pst.inode ? pst.inode : static_cast<std::uint64_t>(fd) + 1U), 8);
                        if (address_space.write(buffer, out)) set_success(state, kSize);
                        else set_error(state, kDarwinErrnoEfault);
                    }
                }
            } else if (flavor == fd_kqueue_info) {
                constexpr std::size_t kSize = 168U; // 24 (proc_fileinfo) + 144 (kqueue_info: 136 vinfo_stat + 8)
                if (bufsize < static_cast<std::int32_t>(kSize)) {
                    set_error(state, kDarwinErrnoEnomem);
                } else {
                    const auto fds = host.list_open_descriptors();
                    const bool is_kq = std::any_of(fds.begin(), fds.end(), [&](const auto& e) {
                        return e.fd == fd && e.fdtype == 5U;
                    });
                    const auto dflags = host.descriptor_flags(fd);
                    if (!dflags) {
                        set_error(state, dflags.error);
                    } else if (!is_kq) {
                        set_error(state, kDarwinErrnoEnotsup);
                    } else {
                        std::vector<std::byte> out(kSize, std::byte{0});
                        store_guest_word(out, 0x00, dflags.status_flags, 4);
                        store_guest_word(out, 0x10, 5U /* PROX_FDTYPE_KQUEUE */, 4);
                        if (address_space.write(buffer, out)) set_success(state, kSize);
                        else set_error(state, kDarwinErrnoEfault);
                    }
                }
            } else {
                set_error(state, kDarwinErrnoEinval);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        if (callnum == set_control) {
            if (pid != context.process_id()) {
                set_error(state, kDarwinErrnoEsrch);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            if (flavor == 2U /* PROC_SELFSET_THREADNAME */) {
                const auto caller = current_thread != nullptr ? *current_thread : context.main_thread_identity();
                if (buffer == 0U || bufsize <= 0) {
                    context.set_thread_name(caller.thread_id, {});
                    set_success(state, 0U);
                } else {
                    const std::size_t n = std::min<std::size_t>(static_cast<std::size_t>(bufsize), 63U);
                    std::vector<std::byte> raw(n);
                    if (!address_space.read(buffer, raw)) {
                        set_error(state, kDarwinErrnoEfault);
                    } else {
                        std::string name;
                        name.reserve(n);
                        for (const auto b : raw) {
                            const char c = static_cast<char>(std::to_integer<unsigned char>(b));
                            if (c == '\0') break;
                            name.push_back(c);
                        }
                        context.set_thread_name(caller.thread_id, std::move(name));
                        set_success(state, 0U);
                    }
                }
            } else {
                set_success(state, 0U);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        if (callnum == pid_rusage) {
            if (pid != context.process_id()) {
                set_error(state, kDarwinErrnoEsrch);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            constexpr std::array<std::size_t, 7> kRusageSizes{96U, 144U, 160U, 232U, 296U, 304U, 464U};
            if (flavor >= kRusageSizes.size()) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            if (buffer == 0U) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            std::vector<std::byte> out(kRusageSizes[flavor], std::byte{0});
            const auto uuid = std::as_bytes(std::span{context.executable_uuid()});
            std::copy(uuid.begin(), uuid.end(), out.begin());
            const auto rsize = address_space.resident_bytes();
            const auto mono = host.monotonic_time();
            const std::uint64_t now_ns = mono ? mono.nanoseconds : 1000ULL;
            const std::uint64_t ticks = std::max<std::uint64_t>(1ULL, (now_ns * 3ULL) / 125ULL);
            store_guest_word(out, 0x10U, std::max<std::uint64_t>(1ULL, ticks / 1000ULL), 8U); // ri_user_time
            store_guest_word(out, 0x40U, rsize, 8U);                                          // ri_resident_size
            store_guest_word(out, 0x48U, rsize, 8U);                                          // ri_phys_footprint
            store_guest_word(out, 0x50U, ticks, 8U);                                          // ri_proc_start_abstime
            if (flavor >= 4U) {
                store_guest_word(out, 0xf0U, address_space.peak_resident_bytes(), 8U);  // ri_lifetime_max_phys_footprint
                store_guest_word(out, 0x118U, address_space.peak_resident_bytes(), 8U); // ri_interval_max_phys_footprint
            }
            if (address_space.write(buffer, out)) set_success(state, 0U);
            else set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        if (callnum == set_dyld_images) {
            if (pid != context.process_id() || buffer == 0U) {
                set_error(state, kDarwinErrnoEinval);
            } else {
                set_success(state, 0U);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        if (callnum != pid_info) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (pid != context.process_id()) {
            set_error(state, kDarwinErrnoEsrch);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (flavor == list_fds) {
            const auto fds = host.list_open_descriptors();
            if (buffer == 0U || bufsize <= 0) {
                set_success(state, fds.size() * 8U);
            } else {
                const std::size_t cap = static_cast<std::size_t>(bufsize) / 8U;
                const std::size_t count = std::min(fds.size(), cap);
                std::vector<std::byte> out(count * 8U, std::byte{0});
                for (std::size_t i = 0; i < count; ++i) {
                    store_guest_word(out, i * 8U, static_cast<std::uint32_t>(fds[i].fd), 4);
                    store_guest_word(out, i * 8U + 4U, fds[i].fdtype, 4);
                }
                if (count == 0U || address_space.write(buffer, out)) set_success(state, out.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == list_fileports) {
            const auto fports = context.active_fileport_names();
            if (buffer == 0U || bufsize <= 0) {
                set_success(state, fports.size() * 8U);
            } else {
                const std::size_t cap = static_cast<std::size_t>(bufsize) / 8U;
                const std::size_t count = std::min(fports.size(), cap);
                std::vector<std::byte> out(count * 8U, std::byte{0});
                for (std::size_t i = 0; i < count; ++i) {
                    store_guest_word(out, i * 8U, fports[i], 4);
                    store_guest_word(out, i * 8U + 4U, 1U /* PROX_FDTYPE_VNODE */, 4);
                }
                if (count == 0U || address_space.write(buffer, out)) set_success(state, out.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == task_info) {
            std::array<std::byte, 96> info{};
            if (bufsize < static_cast<std::int32_t>(info.size())) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                fill_task_info(info);
                if (address_space.write(buffer, info)) set_success(state, info.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == task_all_info) {
            std::array<std::byte, 232> info{};
            if (bufsize < static_cast<std::int32_t>(info.size())) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                fill_bsd_info(std::span{info}.first(136U));
                fill_task_info(std::span{info}.subspan(136U, 96U));
                if (address_space.write(buffer, info)) set_success(state, info.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == list_threads || flavor == list_thread_ids) {
            const auto ports = context.active_thread_ports();
            std::vector<std::uint64_t> tids;
            tids.reserve(ports.size());
            for (const auto p : ports) {
                if (const auto id_opt = context.find_thread_by_port(p)) {
                    tids.push_back(id_opt->thread_id);
                }
            }
            if (buffer == 0U || bufsize <= 0) {
                set_success(state, tids.size() * 8U);
            } else {
                const std::size_t cap = static_cast<std::size_t>(bufsize) / 8U;
                const std::size_t count = std::min(tids.size(), cap);
                std::vector<std::byte> out(count * 8U, std::byte{0});
                for (std::size_t i = 0; i < count; ++i) {
                    store_guest_word(out, i * 8U, tids[i], 8);
                }
                if (count == 0U || address_space.write(buffer, out)) set_success(state, out.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == thread_info || flavor == thread_id64_info || flavor == thread_path_info) {
            const bool with_path = (flavor == thread_path_info);
            const std::size_t kSize = with_path ? 1288U : 112U;
            if (bufsize < static_cast<std::int32_t>(kSize)) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                const auto caller = current_thread != nullptr ? *current_thread : context.main_thread_identity();
                const std::uint64_t target_tid = (arg == 0U) ? caller.thread_id : arg;
                bool found_tid = (target_tid == caller.thread_id);
                std::uint32_t target_port = caller.thread_self_port;
                if (!found_tid) {
                    for (const auto p : context.active_thread_ports()) {
                        if (const auto id_opt = context.find_thread_by_port(p); id_opt && id_opt->thread_id == target_tid) {
                            found_tid = true;
                            target_port = p;
                            break;
                        }
                    }
                }
                if (!found_tid && flavor == thread_id64_info) {
                    set_error(state, kDarwinErrnoEsrch);
                } else {
                    std::vector<std::byte> out(kSize, std::byte{0});
                    std::uint64_t ticks = std::max<std::uint64_t>(context.slice_instructions(), 100ULL);
                    if (auto* inspector = context.thread_inspector()) {
                        if (const auto insp = inspector->inspect_thread(target_port)) {
                            ticks = std::max<std::uint64_t>(insp->instructions, 100ULL);
                        }
                    }
                    store_guest_word(out, 0U, ticks, 8U);   // pth_user_time
                    store_guest_word(out, 20U, 1U, 4U);     // pth_policy = POLICY_TIMESHARE
                    store_guest_word(out, 24U, context.thread_suspend_count(target_port) != 0U ? 2U : 1U, 4U); // pth_run_state
                    store_guest_word(out, 36U, 31U, 4U);    // pth_curpri
                    store_guest_word(out, 40U, 31U, 4U);    // pth_priority
                    store_guest_word(out, 44U, 63U, 4U);    // pth_maxpriority
                    const std::string tname = context.thread_name(target_tid);
                    const std::size_t n = std::min<std::size_t>(tname.size(), 63U);
                    for (std::size_t i = 0U; i < n; ++i) {
                        out[48U + i] = static_cast<std::byte>(static_cast<unsigned char>(tname[i]));
                    }
                    if (address_space.write(buffer, out)) set_success(state, kSize);
                    else set_error(state, kDarwinErrnoEfault);
                }
            }
        } else if (flavor == workqueue_info) {
            std::array<std::byte, 16> info{};
            if (bufsize < static_cast<std::int32_t>(info.size())) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                const auto nthreads = static_cast<std::uint32_t>(context.active_thread_ports().size());
                store_guest_word(info, 0U, nthreads, 4U);
                store_guest_word(info, 4U, nthreads, 4U);
                store_guest_word(info, 12U, 0x4U, 4U); // WQ_FLAGS_AVAILABLE
                if (address_space.write(buffer, info)) set_success(state, info.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == bsd_info_with_uniqid) {
            std::array<std::byte, 192> info{};
            if (bufsize < static_cast<std::int32_t>(info.size())) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                fill_bsd_info(std::span{info}.first(136U));
                const auto uuid = std::as_bytes(std::span{context.executable_uuid()});
                std::copy(uuid.begin(), uuid.end(), info.begin() + 136);
                store_guest_word(info, 136U + 16U, context.process_id(), 8U);
                store_guest_word(info, 136U + 24U, context.parent_process_id(), 8U);
                store_guest_word(info, 136U + 32U, 1U, 4U);
                store_guest_word(info, 136U + 36U, 1U, 4U);
                if (address_space.write(buffer, info)) set_success(state, info.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == coalition_info) {
            std::array<std::byte, 40> info{}; // uint64_t coalition_id[2] + reserved[3]
            if (bufsize < static_cast<std::int32_t>(info.size())) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                store_guest_word(info, 0U, 1ULL, 8U); // COALITION_TYPE_RESOURCE
                store_guest_word(info, 8U, 2ULL, 8U); // COALITION_TYPE_JETSAM
                if (address_space.write(buffer, info)) set_success(state, info.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == platform_info) {
            std::array<std::byte, 4> info{};
            if (bufsize < 4) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                store_guest_word(info, 0U, 1U, 4U); // PLATFORM_MACOS
                if (address_space.write(buffer, info)) set_success(state, info.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == ipc_table_info) {
            std::array<std::byte, 8> info{};
            if (bufsize < 8) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                store_guest_word(info, 0U, 1024U, 4U); // table_size
                store_guest_word(info, 4U, 960U, 4U);  // table_free
                if (address_space.write(buffer, info)) set_success(state, info.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == vnode_path_info) {
            constexpr std::size_t kSize = 2352U; // 2 * 1176
            if (bufsize < static_cast<std::int32_t>(kSize)) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                std::vector<std::byte> out(kSize, std::byte{0});
                const std::string cwd = host.current_working_directory();
                HostFileStatus cwd_st{};
                cwd_st.mode = static_cast<std::uint16_t>(kDarwinModeDirectory | 0755U);
                if (const auto r = host.path_status(cwd); r) cwd_st = r.status;
                HostFileStatus root_st{};
                root_st.mode = static_cast<std::uint16_t>(kDarwinModeDirectory | 0755U);
                if (const auto r = host.path_status("/"); r) root_st = r.status;
                fill_vnode_info_path(std::span{out}.subspan(0U, 1176U), cwd_st, cwd);
                fill_vnode_info_path(std::span{out}.subspan(1176U, 1176U), root_st, "/");
                if (address_space.write(buffer, out)) set_success(state, kSize);
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == unique_identifier) {
            std::array<std::byte, 56> info{};
            if (bufsize < static_cast<std::int32_t>(info.size())) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                const auto uuid = std::as_bytes(std::span{context.executable_uuid()});
                std::copy(uuid.begin(), uuid.end(), info.begin());
                store_guest_word(info, 16, context.process_id(), 8);
                store_guest_word(info, 24, kDarwinSyntheticParentProcessId, 8);
                store_guest_word(info, 32, 1, 4);
                store_guest_word(info, 36, 1, 4);
                if (address_space.write(buffer, info)) set_success(state, info.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == pid_path_info) {
            if (bufsize < 1024) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                const auto path = context.executable_path();
                const std::size_t n = std::min<std::size_t>(path.size(), static_cast<std::size_t>(bufsize) - 1U);
                std::vector<std::byte> out(n + 1U, std::byte{0});
                for (std::size_t i = 0; i < n; ++i) out[i] = static_cast<std::byte>(static_cast<unsigned char>(path[i]));
                if (address_space.write(buffer, out)) set_success(state, n);
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == bsd_info) {
            std::array<std::byte, 136> info{};
            if (bufsize < static_cast<std::int32_t>(info.size())) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                fill_bsd_info(info);
                if (address_space.write(buffer, info)) set_success(state, info.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == short_bsd_info) {
            std::array<std::byte, 64> info{};
            if (bufsize < static_cast<std::int32_t>(info.size())) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                store_guest_word(info, 0, context.process_id(), 4);
                store_guest_word(info, 4, context.parent_process_id(), 4);
                store_guest_word(info, 8, context.process_group_id(), 4);
                store_guest_word(info, 12, 2U, 4); // SRUN
                const auto full = context.executable_path();
                const auto slash = full.rfind('/');
                const auto base = slash == std::string_view::npos ? full : full.substr(slash + 1);
                const std::size_t comm_n = std::min<std::size_t>(base.size(), 15U);
                for (std::size_t i = 0; i < comm_n; ++i) info[16 + i] = static_cast<std::byte>(static_cast<unsigned char>(base[i]));
                store_guest_word(info, 32, 0x10U, 4); // PROC_FLAG_LP64
                store_guest_word(info, 36, kDarwinSyntheticUserId, 4);
                store_guest_word(info, 40, kDarwinSyntheticGroupId, 4);
                store_guest_word(info, 44, kDarwinSyntheticUserId, 4);
                store_guest_word(info, 48, kDarwinSyntheticGroupId, 4);
                store_guest_word(info, 52, kDarwinSyntheticUserId, 4);
                store_guest_word(info, 56, kDarwinSyntheticGroupId, 4);
                if (address_space.write(buffer, info)) set_success(state, info.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (flavor == region_info || flavor == region_path_info ||
                   flavor == region_path_info2 || flavor == region_path_info3 ||
                   flavor == region_path) {
            const bool is_short_rp = (flavor == region_path);
            const bool with_path = (flavor != region_info && !is_short_rp);
            const std::size_t kSize = is_short_rp ? 1040U : (with_path ? 1272U : 96U);
            if (bufsize < static_cast<std::int32_t>(kSize)) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                const auto all_mappings = address_space.mappings();
                const Mapping* found = nullptr;
                for (const auto& m : all_mappings) {
                    if (m.base + m.size > arg) {
                        if (found == nullptr || m.base < found->base) found = &m;
                    }
                }
                if (found == nullptr) {
                    set_error(state, kDarwinErrnoEinval);
                } else {
                    std::vector<std::byte> info(kSize, std::byte{0});
                    if (is_short_rp) {
                        store_guest_word(info, 0U, found->base, 8U);
                        store_guest_word(info, 8U, found->size, 8U);
                        const auto ep = context.executable_path();
                        const std::size_t n = std::min<std::size_t>(ep.size(), 1023U);
                        for (std::size_t i = 0U; i < n; ++i) {
                            info[16U + i] = static_cast<std::byte>(static_cast<unsigned char>(ep[i]));
                        }
                    } else {
                        std::uint32_t prot = 0U;
                        if (has_protection(found->protection, Protection::read)) prot |= 1U;
                        if (has_protection(found->protection, Protection::write)) prot |= 2U;
                        if (has_protection(found->protection, Protection::execute)) prot |= 4U;
                        const bool is_shared = (found->backing != nullptr);
                        const std::uint32_t pages = static_cast<std::uint32_t>(
                            found->protection == Protection::none ? 0ULL : ((found->size + 16383ULL) / 16384ULL));
                        store_guest_word(info, 0, prot, 4);
                        store_guest_word(info, 4, prot | 3U, 4);
                        store_guest_word(info, 8, is_shared ? 0U : 1U, 4);   // VM_INHERIT_SHARE / COPY
                        store_guest_word(info, 12, is_shared ? 2U : 0U, 4);  // PROC_REGION_SHARED
                        store_guest_word(info, 36, pages, 4);                // pri_pages_resident
                        store_guest_word(info, 52, 1U, 4);                   // pri_ref_count
                        store_guest_word(info, 60, is_shared ? 4U : 2U, 4);  // SM_SHARED / SM_PRIVATE
                        store_guest_word(info, 64, is_shared ? 0U : pages, 4);
                        store_guest_word(info, 68, is_shared ? pages : 0U, 4);
                        store_guest_word(info, 80, found->base, 8);
                        store_guest_word(info, 88, found->size, 8);
                        if (with_path) {
                            HostFileStatus vst{};
                            vst.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0755U);
                            const auto ep = context.executable_path();
                            if (!ep.empty()) {
                                if (const auto r = host.path_status(ep); r) vst = r.status;
                                fill_vnode_info_path(std::span{info}.subspan(96U, 1176U), vst, ep);
                            }
                        }
                    }
                    if (address_space.write(buffer, info)) set_success(state, kSize);
                    else set_error(state, kDarwinErrnoEfault);
                }
            }
        } else if (flavor == arch_info) {
            std::array<std::byte, 8> info{};
            if (bufsize < static_cast<std::int32_t>(info.size())) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                store_guest_word(info, 0, 0x0100000cU, 4); // CPU_TYPE_ARM64
                store_guest_word(info, 4, 0U, 4);          // CPU_SUBTYPE_ARM64_ALL
                if (address_space.write(buffer, info)) set_success(state, info.size());
                else set_error(state, kDarwinErrnoEfault);
            }
        } else {
            set_error(state, kDarwinErrnoEinval);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysUmask:
    case kDarwinSysUmaskExtended: {
        const auto next = static_cast<std::uint32_t>(state.x[0]);
        set_success(state, context.set_umask(next));
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetpgrp:
        set_success(state, context.process_group_id());
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysSetpgid: {
        const auto pid = static_cast<std::uint32_t>(state.x[0]);
        const auto pgid = static_cast<std::uint32_t>(state.x[1]);
        if (static_cast<std::int32_t>(pgid) < 0) {
            set_error(state, kDarwinErrnoEinval);
        } else if (pid != 0U && pid != context.process_id()) {
            const auto err = host.set_child_process_group(pid, pgid == 0U ? pid : pgid);
            if (err != 0U) set_error(state, err);
            else set_success(state, 0U);
        } else {
            context.set_process_group_id(pgid == 0U ? context.process_id() : pgid);
            set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSetsid: {
        context.set_session_id(context.process_id());
        context.set_process_group_id(context.process_id());
        set_success(state, context.session_id());
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetpgid: {
        const auto pid = static_cast<std::uint32_t>(state.x[0]);
        if (pid == 0U || pid == context.process_id()) {
            set_success(state, context.process_group_id());
        } else {
            const auto info = host.query_child_job_info(pid);
            if (info) set_success(state, info.pgid);
            else set_error(state, info.error);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetsid: {
        const auto pid = static_cast<std::uint32_t>(state.x[0]);
        if (pid == 0U || pid == context.process_id()) {
            set_success(state, context.session_id());
        } else {
            const auto info = host.query_child_job_info(pid);
            if (info) set_success(state, info.sid);
            else set_error(state, info.error);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetpriority:
    case kDarwinSysSetpriority: {
        const auto which = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto who = static_cast<std::uint32_t>(state.x[1]);
        if (which != 0 && which != 1 && which != 2 && which != 3 && which != 4 &&
            which != 0x1000 && which != 0x1001) {
            set_error(state, kDarwinErrnoEinval);
        } else if (which == 0 && who != 0U && who != context.process_id()) {
            set_error(state, kDarwinErrnoEsrch);
        } else if (syscall_number == kDarwinSysSetpriority) {
            if (which == 0 || which == 1 || which == 2) {
                const auto prio = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2]));
                context.set_process_priority(prio);
            }
            set_success(state, 0U);
        } else {
            const std::int32_t prio = (which == 0 || which == 1 || which == 2) ? context.process_priority() : 0;
            set_success(state, static_cast<std::uint64_t>(static_cast<std::uint32_t>(prio)));
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetrusage: {
        const auto who = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        if (who != 0 && who != -1) {
            set_error(state, kDarwinErrnoEinval);
        } else {
            std::array<std::byte, 144> usage{};
            if (who == 0 /* RUSAGE_SELF */) {
                // Darwin rusage LP64: ru_utime (16B @ 0), ru_stime (16B @ 16), ru_maxrss (8B @ 32, in bytes on macOS!).
                if (const auto t = host.monotonic_time(); t) {
                    const std::uint64_t usec = (t.nanoseconds / 1000ULL) % 1000000ULL;
                    store_guest_word(usage, 0U, 0ULL, 8U);
                    store_guest_word(usage, 8U, static_cast<std::uint32_t>(usec == 0U ? 1U : usec), 4U);
                }
                store_guest_word(usage, 32U, address_space.peak_resident_bytes(), 8U);
                // XNU ru_minflt = task faults - pageins. Local materialization
                // and COW require no guest pager I/O, so ru_majflt stays zero.
                store_guest_word(usage, 64U, std::min<std::uint64_t>(address_space.page_events().faults(), INT32_MAX), 8U);
            }
            if (address_space.write(state.x[1], usage)) set_success(state, 0U);
            else set_error(state, kDarwinErrnoEfault);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysFlock: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto op = static_cast<std::uint32_t>(state.x[1]);
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
        } else if ((op & ~0x0fU) != 0U || (op & 0x0bU) == 0U) {
            set_error(state, kDarwinErrnoEinval);
        } else {
            const auto locked = host.advisory_lock_flock(fd, op);
            if (!locked) set_error(state, locked.error);
            else set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysMkfifo:
    case kDarwinSysMkfifoExtended:
    case kDarwinSysMkfifoat:
    case kDarwinSysMknod:
    case kDarwinSysMknodat: {
        // XNU #132 mkfifo, #291 mkfifo_extended, #553 mkfifoat, #14 mknod, #554 mknodat.
        const bool is_at = (syscall_number == kDarwinSysMkfifoat || syscall_number == kDarwinSysMknodat);
        const bool is_mknod = (syscall_number == kDarwinSysMknod || syscall_number == kDarwinSysMknodat);
        const auto raw_mode = static_cast<std::uint32_t>(
            is_at ? state.x[2] : (syscall_number == kDarwinSysMkfifoExtended ? state.x[3] : state.x[1]));
        if (is_mknod && (raw_mode & kDarwinModeTypeMask) != kDarwinModeFifo) {
            // XNU vfs_syscalls.c:5580 requires root for non-FIFO mknod/mknodat.
            set_error(state, kDarwinErrnoEperm);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto copied = copy_guest_path(address_space, state.x[is_at ? 1U : 0U]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto mode = (raw_mode & 07777U) & ~context.umask();
        const auto res = is_at
            ? host.make_fifo_at(static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])), copied.path, mode)
            : host.make_fifo(copied.path, mode);
        if (!res) set_error(state, res.error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysOpenDprotectedNp:
    case kDarwinSysOpenatDprotectedNp:
    case kDarwinSysOpenExtended: {
        // XNU #216 open_dprotected_np(path, flags, class, dpflags, mode),
        // #218 openat_dprotected_np(fd, path, flags, class, dpflags, mode, authfd),
        // #277 open_extended(path, flags, uid, gid, mode, xsecurity).
        const bool is_at = (syscall_number == kDarwinSysOpenatDprotectedNp);
        const bool is_dp = (syscall_number == kDarwinSysOpenDprotectedNp || is_at);
        const auto flags = static_cast<std::uint32_t>(state.x[is_at ? 2U : 1U]);
        if (is_dp) {
            const auto dpflags = static_cast<std::uint32_t>(state.x[is_at ? 4U : 3U]);
            if ((dpflags & kDarwinOpenDpAuthenticate) != 0U && (!is_at || (flags & kDarwinOpenCreate) != 0U)) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        const auto copied = copy_guest_path(address_space, state.x[is_at ? 1U : 0U]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto mode = static_cast<std::uint32_t>(state.x[is_at ? 5U : 4U]);
        const auto opened = is_at
            ? host.open_file_at(static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])), copied.path, flags, mode)
            : host.open_file(copied.path, flags, mode);
        if (!opened) set_error(state, opened.error);
        else if (opened.descriptor < 0) return {SyscallDispatchError::host_contract_violation, SyscallAction::resume, syscall_number, 0};
        else set_success(state, static_cast<std::uint64_t>(opened.descriptor));
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysMkdirExtended: {
        // XNU #292: int mkdir_extended(path, uid, gid, mode, xsecurity)
        const auto copied = copy_guest_path(address_space, state.x[0]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto mode = static_cast<std::uint32_t>(state.x[3]) & 0777U;
        const auto res = host.make_directory(copied.path, mode);
        if (!res) set_error(state, res.error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysIopolicysys: {
        // XNU #322: int iopolicysys(int cmd, struct _iopol_param_t *arg)
        const auto cmd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t arg_va = state.x[1];
        std::array<std::byte, 12> raw{};
        if (!address_space.read(arg_va, raw)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto scope = static_cast<std::int32_t>(pthread_record_u32(raw, 0U));
        const auto iotype = static_cast<std::int32_t>(pthread_record_u32(raw, 4U));
        auto policy = static_cast<std::int32_t>(pthread_record_u32(raw, 8U));
        const std::uint64_t tid = current_thread != nullptr ? current_thread->thread_id : context.thread_id();
        if (cmd != kDarwinIopolCmdGet && cmd != kDarwinIopolCmdSet) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (iotype == kDarwinIopolTypeDisk) {
            if (scope != kDarwinIopolScopeProcess && scope != kDarwinIopolScopeThread && scope != kDarwinIopolScopeDarwinBg) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            if (cmd == kDarwinIopolCmdSet) {
                if (policy == kDarwinIopolDefault) {
                    policy = (scope == kDarwinIopolScopeDarwinBg) ? kDarwinIopolUtility : kDarwinIopolImportant;
                } else if (policy == kDarwinIopolUtility || policy == kDarwinIopolThrottle) {
                    // Valid for all scopes.
                } else if (policy == kDarwinIopolImportant || policy == kDarwinIopolStandard || policy == kDarwinIopolPassive) {
                    if (scope == kDarwinIopolScopeDarwinBg) {
                        set_error(state, kDarwinErrnoEinval);
                        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                    }
                } else {
                    set_error(state, kDarwinErrnoEinval);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
                context.set_iopolicy(scope, iotype, policy, tid);
                set_success(state, 0U);
            } else {
                store_guest_word(raw, 8U, static_cast<std::uint32_t>(context.get_iopolicy(scope, iotype, tid)), 4U);
                if (!address_space.write(arg_va, raw)) set_error(state, kDarwinErrnoEfault);
                else set_success(state, 0U);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const bool vfs_type =
            (iotype >= 1 && iotype <= 10) || iotype == 11 || iotype == 12 || iotype == 13 || iotype == 14;
        if (!vfs_type || (scope != kDarwinIopolScopeProcess && scope != kDarwinIopolScopeThread)) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (cmd == kDarwinIopolCmdSet) {
            const std::int32_t max_val = (iotype == 3 /* MATERIALIZE_DATALESS_FILES */) ? 2 : 1;
            if (policy < 0 || policy > max_val) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            context.set_iopolicy(scope, iotype, policy, tid);
            set_success(state, 0U);
        } else {
            store_guest_word(raw, 8U, static_cast<std::uint32_t>(context.get_iopolicy(scope, iotype, tid)), 4U);
            if (!address_space.write(arg_va, raw)) set_error(state, kDarwinErrnoEfault);
            else set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysPthreadMarkcancel: {
        // XNU #332: int __pthread_markcancel(int thread_port)
        const auto tport = static_cast<std::uint32_t>(state.x[0]);
        const auto target = context.find_thread_by_port(tport);
        if (!target) {
            set_error(state, kDarwinErrnoEsrch);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        auto& cs = context.thread_cancel_state(target->thread_id);
        if (!cs.pending && !cs.canceled) {
            cs.pending = true;
            if (!cs.disabled) {
                (void)context.interrupt_wait(*target);
            }
        }
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysPthreadCanceled: {
        // XNU #333: int __pthread_canceled(int action)
        // action=1: enable cancel, action=2: disable cancel, action=0/default: test+consume pending cancel (0 or EINVAL).
        const auto action = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t tid = current_thread != nullptr ? current_thread->thread_id : context.thread_id();
        auto& cs = context.thread_cancel_state(tid);
        if (action == 1) {
            cs.disabled = false;
            set_success(state, 0U);
        } else if (action == 2) {
            cs.disabled = true;
            set_success(state, 0U);
        } else if (cs.pending && !cs.disabled && !cs.canceled) {
            cs.pending = false;
            cs.canceled = true;
            set_success(state, 0U);
        } else {
            set_error(state, kDarwinErrnoEinval);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysProcRlimitControl: {
        // XNU #446: int proc_rlimit_control(pid_t pid, int flavor, void *arg)
        const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto flavor = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const auto arg_u32 = static_cast<std::uint32_t>(state.x[2]);
        if (pid != -1 && pid != static_cast<std::int32_t>(context.process_id())) {
            set_error(state, kDarwinErrnoEsrch);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (flavor == kDarwinRlimitWakeupsMonitor) {
            set_success(state, 0U);
        } else if (flavor == kDarwinRlimitCpuUsageMonitor) {
            if ((arg_u32 & 0x1000U /* CPUMON_MAKE_FATAL */) == 0U) set_error(state, kDarwinErrnoEinval);
            else set_success(state, 0U);
        } else if (flavor == kDarwinRlimitThreadCpulimits) {
            const std::uint32_t percent = arg_u32 & 0xffU;
            if (pid != -1 || percent == 0U || percent >= 100U) set_error(state, kDarwinErrnoEinval);
            else set_success(state, 0U);
        } else if (flavor == kDarwinRlimitFootprintInterval) {
            if ((arg_u32 & 1U /* FOOTPRINT_INTERVAL_RESET */) == 0U) set_error(state, kDarwinErrnoEinval);
            else set_success(state, 0U);
        } else {
            set_error(state, kDarwinErrnoEinval);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysMemorystatusControl: {
        // XNU #440: int memorystatus_control(command, pid, flags, buffer, buffersize)
        const auto cmd = static_cast<std::uint32_t>(state.x[0]);
        const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const auto flags = static_cast<std::uint32_t>(state.x[2]);
        const bool unpriv_cmd =
            (cmd == kDarwinMemstatCmdSetFreezable || cmd == kDarwinMemstatCmdGetFreezable || cmd == kDarwinMemstatCmdGetFrozen);
        if (!unpriv_cmd) {
            set_error(state, kDarwinErrnoEperm);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (pid == 0) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (cmd == kDarwinMemstatCmdSetFreezable && flags != 0U) {
            // Re-enabling freezable requires root or com.apple.private.memorystatus entitlement.
            set_error(state, kDarwinErrnoEperm);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (pid != static_cast<std::int32_t>(context.process_id())) {
            set_error(state, cmd == kDarwinMemstatCmdGetFrozen ? kDarwinErrnoEperm : kDarwinErrnoEsrch);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (cmd == kDarwinMemstatCmdSetFreezable) {
            context.set_process_freezable(false);
            set_success(state, 0U);
        } else if (cmd == kDarwinMemstatCmdGetFreezable) {
            set_success(state, context.process_freezable() ? 1U : 0U);
        } else {
            set_success(state, 0U); // not frozen
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysProcessPolicy: {
        // XNU #323: int process_policy(scope, action, policy, subtype, attrp, target_pid, target_threadid)
        const auto scope = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto action = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const auto policy = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2]));
        const auto subtype = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[3]));
        const std::uint64_t attrp = state.x[4];
        const auto target_pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[5]));
        const std::uint64_t target_tid = state.x[6];
        if (scope != kDarwinProcPolicyScopeProcess && scope != kDarwinProcPolicyScopeThread) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (target_pid != 0 && target_pid != static_cast<std::int32_t>(context.process_id())) {
            set_error(state, kDarwinErrnoEsrch);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (policy == kDarwinProcPolicyBackground || policy == kDarwinProcPolicyHardwareAccess) {
            set_error(state, kDarwinErrnoEnotsup);
        } else if (policy == kDarwinProcPolicyResourceStarvation) {
            if ((subtype != 0 && subtype != 1) || action != kDarwinProcPolicyActionRestore) {
                set_error(state, kDarwinErrnoEinval);
            } else {
                set_success(state, 0U);
            }
        } else if (policy == kDarwinProcPolicyResourceUsage) {
            if (subtype == kDarwinProcPolicyRusageCpu) {
                if (action == kDarwinProcPolicyActionGet) {
                    if (!address_space.write(attrp, context.process_cpu_usage_policy())) set_error(state, kDarwinErrnoEfault);
                    else set_success(state, 0U);
                } else if (action == kDarwinProcPolicyActionApply || action == kDarwinProcPolicyActionSet) {
                    std::array<std::byte, 24> attr{};
                    if (!address_space.read(attrp, attr)) set_error(state, kDarwinErrnoEfault);
                    else {
                        context.process_cpu_usage_policy() = attr;
                        set_success(state, 0U);
                    }
                } else if (action == kDarwinProcPolicyActionRestore) {
                    context.process_cpu_usage_policy().fill(std::byte{0});
                    set_success(state, 0U);
                } else if (action == kDarwinProcPolicyActionEnable) {
                    set_success(state, 0U);
                } else {
                    set_error(state, kDarwinErrnoEinval);
                }
            } else if (subtype >= 0 && subtype <= 6) {
                set_error(state, kDarwinErrnoEnotsup);
            } else {
                set_error(state, kDarwinErrnoEinval);
            }
        } else if (policy == kDarwinProcPolicyNoSmt || policy == kDarwinProcPolicyTecs) {
            const std::uint64_t self_tid = current_thread != nullptr ? current_thread->thread_id : context.thread_id();
            if (action != kDarwinProcPolicyActionApply ||
                (scope == kDarwinProcPolicyScopeThread && target_tid != self_tid)) {
                set_error(state, kDarwinErrnoEinval);
            } else {
                set_success(state, 0U);
            }
        } else {
            set_error(state, kDarwinErrnoEinval);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysFsctl:
    case kDarwinSysFfsctl: {
        // XNU #242 fsctl(path, cmd, data, options) & #245 ffsctl(fd, cmd, data, options)
        const bool is_fd = (syscall_number == kDarwinSysFfsctl);
        const auto cmd = static_cast<std::uint32_t>(state.x[1]);
        const std::uint64_t data_va = state.x[2];
        const auto options = static_cast<std::uint32_t>(state.x[3]);
        if (!is_fd && cmd == kDarwinFsiocFdOnlyOpenOnce) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const std::uint32_t parm_len = (cmd >> 16U) & 0x1fffU;
        if (parm_len > 4096U) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        HostStatResult st{};
        if (is_fd) {
            const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            st = fd < 0 ? HostStatResult{{}, kDarwinErrnoEbadf} : host.file_status(fd);
        } else {
            const auto copied = copy_guest_path(address_space, state.x[0]);
            if (copied.error != 0U) {
                set_error(state, copied.error);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            st = (options & kDarwinFsoptNofollow) != 0U
                ? host.link_status(copied.path)
                : host.path_status(copied.path);
        }
        if (!st) {
            set_error(state, st.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto ftype = static_cast<std::uint16_t>(st.status.mode & kDarwinModeTypeMask);
        if (ftype == kDarwinModeCharDevice || ftype == kDarwinModeBlockDevice) {
            set_error(state, kDarwinErrnoEnotty);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (cmd == kDarwinFsiocSyncVolume) {
            std::array<std::byte, 4> flags_in{};
            if (!address_space.read(data_va, flags_in)) set_error(state, kDarwinErrnoEfault);
            else set_success(state, 0U);
        } else if (is_fd && cmd == kDarwinFsiocFdOnlyOpenOnce) {
            std::array<std::byte, 4> out{};
            store_guest_word(out, 0U, 1U, 4U);
            if (!address_space.write(data_va, out)) set_error(state, kDarwinErrnoEfault);
            else set_success(state, 0U);
        } else {
            set_error(state, kDarwinErrnoEnotsup);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysVmPressureMonitor: {
        // XNU #296: int vm_pressure_monitor(wait_for_pressure, nsecs_monitored, uint32_t *pages_reclaimed)
        const std::uint64_t reclaimed_va = state.x[2];
        if (reclaimed_va != 0U) {
            std::array<std::byte, 4> zero{};
            if (!address_space.write(reclaimed_va, zero)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysProcUuidPolicy:
    case kDarwinSysVfsPurge:
    case kDarwinSysProcTraceLog:
    case kDarwinSysLogData:
    case kDarwinSysAcct:
    case kDarwinSysReboot:
    case kDarwinSysRevoke:
    case kDarwinSysChroot:
    case kDarwinSysSwapon:
    case kDarwinSysSettimeofday:
    case kDarwinSysAdjtime:
    case kDarwinSysOslogCoprocReg:
    case kDarwinSysOslogCoproc:
    case kDarwinSysNfssvc:
    case kDarwinSysPanicWithData:
    case kDarwinSysSettid:
    case kDarwinSysSettidWithPid:
    case kDarwinSysSharedRegionMapAndSlide2Np:
    case kDarwinSysMapWithLinkingNp:
    case kDarwinSysUnmount:
    case kDarwinSysGetfh:
    case kDarwinSysFunmount:
    case kDarwinSysQuotactl:
    case kDarwinSysMount:
    case kDarwinSysFhopen:
    case kDarwinSysIdentitysvc:
    case kDarwinSysAudit:
    case kDarwinSysSetauid:
    case kDarwinSysSetauditAddr:
    case kDarwinSysAuditctl:
    case kDarwinSysMacMount:
    case kDarwinSysKasInfo:
    case kDarwinSysUsrctl:
    case kDarwinSysSocketDelegate:
    case kDarwinSysTelemetry:
    case kDarwinSysSystemOverride:
    case kDarwinSysStackSnapshotWithConfig:
    case kDarwinSysMicrostackshot:
    case kDarwinSysGrabPgoData:
    case kDarwinSysNexusOpen:
    case kDarwinSysChannelOpen:
    case kDarwinSysFsSnapshot:
    case kDarwinSysFmount:
    case kDarwinSysPivotRoot:
    case kDarwinSysTrackerAction:
    case kDarwinSysDebugSyscallReject:
    case kDarwinSysDebugSyscallRejectConfig:
    case kDarwinSysGraftdmg:
    case kDarwinSysRecordSystemEvent:
    case kDarwinSysUngraftdmg:
        // Require root / driver-extension / entitlement privileges per XNU.
        set_error(state, kDarwinErrnoEperm);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysUndelete:
    case kDarwinSysGetdirentriesattr:
    case kDarwinSysSearchfs:
    case kDarwinSysCopyfile:
    case kDarwinSysMacExecve:
    case kDarwinSysMacGetfsstat:
    case kDarwinSysPeeloff:
        set_error(state, kDarwinErrnoEnotsup);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysCrossarchTrap:
        // XNU #38 (bsd/kern/kern_crossarch.c): EINVAL if name > 2, else ENOTSUP
        set_error(state, static_cast<std::uint32_t>(state.x[0]) > 2U ? kDarwinErrnoEinval : kDarwinErrnoEnotsup);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysSemsys:
    case kDarwinSysMsgsys:
    case kDarwinSysShmsys: {
        // XNU #251 semsys / #252 msgsys / #253 shmsys SVR4 SysV IPC multiplexers.
        const auto which = static_cast<std::uint32_t>(state.x[0]);
        std::uint64_t target = 0U;
        if (syscall_number == kDarwinSysSemsys) {
            constexpr std::array<std::uint64_t, 3> kSem{kDarwinSysSemctl, kDarwinSysSemget, kDarwinSysSemop};
            if (which >= kSem.size()) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            target = kSem[which];
        } else if (syscall_number == kDarwinSysMsgsys) {
            constexpr std::array<std::uint64_t, 4> kMsg{kDarwinSysMsgctl, kDarwinSysMsgget, kDarwinSysMsgsnd, kDarwinSysMsgrcv};
            if (which >= kMsg.size()) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            target = kMsg[which];
        } else {
            constexpr std::array<std::uint64_t, 5> kShm{kDarwinSysShmat, kDarwinSysShmctl, kDarwinSysShmdt, kDarwinSysShmget, kDarwinSysShmctl};
            if (which >= kShm.size()) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            target = kShm[which];
        }
        CpuState sub = state;
        for (std::size_t i = 0U; i < 6U; ++i) sub.x[i] = state.x[i + 1U];
        sub.x[16] = target;
        const auto res = dispatch_darwin_syscall(sub, address_space, execution, host, context, current_thread, cooperative);
        state.x[0] = sub.x[0];
        state.x[1] = sub.x[1];
        state.pstate = sub.pstate;
        return {res.error, res.action, syscall_number, res.exit_status};
    }
    case kDarwinSysNexusRegister:
    case kDarwinSysNexusDeregister:
    case kDarwinSysNexusCreate:
    case kDarwinSysNexusDestroy:
    case kDarwinSysNexusGetOpt:
    case kDarwinSysNexusSetOpt:
    case kDarwinSysChannelGetInfo:
    case kDarwinSysChannelSync:
    case kDarwinSysChannelGetOpt:
    case kDarwinSysChannelSetOpt:
        // Skywalk nexus/channel descriptor operations with no open Skywalk FD -> EBADF.
        set_error(state, kDarwinErrnoEbadf);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysMacGetFile:
    case kDarwinSysMacSetFile:
    case kDarwinSysMacGetLink:
    case kDarwinSysMacSetLink:
    case kDarwinSysMacGetProc:
    case kDarwinSysMacSetProc:
    case kDarwinSysMacGetFd:
    case kDarwinSysMacSetFd:
    case kDarwinSysMacGetPid:
    case kDarwinSysMacGetMount: {
        // XNU security/mac_base.c: struct user64_mac { uint64_t m_buflen; uint64_t m_string; }
        const bool is_proc = (syscall_number == kDarwinSysMacGetProc || syscall_number == kDarwinSysMacSetProc);
        const bool is_set = (syscall_number == kDarwinSysMacSetFile || syscall_number == kDarwinSysMacSetLink ||
                             syscall_number == kDarwinSysMacSetProc || syscall_number == kDarwinSysMacSetFd);
        const std::uint64_t mac_va = is_proc ? state.x[0] : state.x[1];
        std::array<std::byte, 16> mac_raw{};
        if (mac_va == 0U || !address_space.read(mac_va, mac_raw)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const std::uint64_t buflen = guest_record_u64(mac_raw, 0U);
        const std::uint64_t str_va = guest_record_u64(mac_raw, 8U);
        constexpr std::uint64_t kMacMaxLabelBufLen = 8192U;
        if (buflen == 0U || buflen > kMacMaxLabelBufLen) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::string elem;
        bool found_nul = false;
        for (std::uint64_t i = 0U; i < buflen; ++i) {
            std::byte ch{};
            if (!address_space.read(str_va + i, std::span<std::byte>(&ch, 1U))) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            if (ch == std::byte{0}) {
                found_nul = true;
                break;
            }
            elem.push_back(static_cast<char>(ch));
        }
        if (!found_nul) {
            set_error(state, kDarwinErrnoEnametoolong);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (syscall_number == kDarwinSysMacGetPid) {
            const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            if (pid != static_cast<std::int32_t>(context.process_id())) {
                set_error(state, kDarwinErrnoEsrch);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        } else if (syscall_number == kDarwinSysMacGetFd || syscall_number == kDarwinSysMacSetFd) {
            const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            if (fd < 0) {
                set_error(state, kDarwinErrnoEbadf);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        } else if (!is_proc) {
            const auto copied = copy_guest_path(address_space, state.x[0]);
            if (copied.error != 0U) {
                set_error(state, copied.error);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            if (copied.path.empty()) {
                set_error(state, kDarwinErrnoEnoent);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        if (is_set) {
            set_error(state, kDarwinErrnoEperm);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (!elem.empty() && elem != "*" && elem[0] != '?') {
            set_error(state, kDarwinErrnoEnoent);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const std::byte nul{0};
        if (!address_space.write(str_va, std::span<const std::byte>(&nul, 1U))) {
            set_error(state, kDarwinErrnoEfault);
        } else {
            set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysKdebugTypefilter: {
        // XNU #177: int kdebug_typefilter(void **addr, size_t *size)
        const std::uint64_t addr_va = state.x[0];
        const std::uint64_t size_va = state.x[1];
        if (addr_va == 0U || size_va == 0U) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        constexpr std::uint64_t kBitmapSize = 8192U; // KDBG_TYPEFILTER_BITMAP_SIZE
        const auto found = address_space.find_free_range(MachContext::kVmAnywhereBase, GuestAddressSpace::kPageSize);
        if (!found || !address_space.map(*found, GuestAddressSpace::kPageSize, Protection::read)) {
            set_error(state, kDarwinErrnoEnomem);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::array<std::byte, 8> out_addr{}, out_size{};
        store_guest_word(out_addr, 0U, *found, 8U);
        store_guest_word(out_size, 0U, kBitmapSize, 8U);
        if (!address_space.write(addr_va, out_addr) || !address_space.write(size_va, out_size)) {
            (void)address_space.unmap(*found, GuestAddressSpace::kPageSize);
            set_error(state, kDarwinErrnoEfault);
        } else {
            set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysMremapEncrypted: {
        // XNU #489: int mremap_encrypted(caddr_t addr, size_t len, uint32_t cryptid, uint32_t cputype, uint32_t cpusubtype)
        const std::uint64_t addr = state.x[0];
        const std::uint64_t len = state.x[1];
        const auto cryptid = static_cast<std::uint32_t>(state.x[2]);
        if (len == 0U || addr > std::numeric_limits<std::uint64_t>::max() - len) {
            set_error(state, kDarwinErrnoEinval);
        } else if (cryptid == 0U) {
            set_success(state, 0U);
        } else if (cryptid == 1U || cryptid == 2U || cryptid == 0x10U) {
            set_error(state, kDarwinErrnoEnotsup);
        } else {
            set_error(state, kDarwinErrnoEinval);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysNetagentTrigger: {
        // XNU #490: int netagent_trigger(uuid_t agent_uuid, size_t agent_uuidlen)
        const std::uint64_t uuid_va = state.x[0];
        const std::uint64_t uuid_len = state.x[1];
        if (uuid_va == 0U) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (uuid_len != 16U) {
            set_error(state, kDarwinErrnoErange);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::array<std::byte, 16> uuid{};
        if (!address_space.read(uuid_va, uuid)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        bool all_zero = true;
        for (const auto b : uuid) {
            if (b != std::byte{0}) { all_zero = false; break; }
        }
        set_error(state, all_zero ? kDarwinErrnoEinval : kDarwinErrnoEnoent);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysNecpSessionOpen:
        // XNU #522 (bsd/net/necp.c): requires platform binary + PRIV_NET_PRIVILEGED_NECP_POLICIES -> EACCES
        set_error(state, kDarwinErrnoEacces);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysNecpSessionAction:
        // XNU #523: no open NECP session descriptors -> EBADF
        set_error(state, kDarwinErrnoEbadf);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysPtrace: {
        // XNU #26: int ptrace(int req, pid_t pid, caddr_t addr, int data)
        const auto req = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        if (req == kDarwinPtDenyAttach) {
            context.set_deny_attach(true);
            set_success(state, 0U);
        } else if (req == kDarwinPtTraceMe || req == kDarwinPtSigexc) {
            set_success(state, 0U);
        } else if (req == kDarwinPtForceQuota) {
            set_error(state, kDarwinErrnoEperm);
        } else if (req == kDarwinPtAttach || req == kDarwinPtAttachexc || req == kDarwinPtDetach) {
            set_error(state, (pid == static_cast<std::int32_t>(context.process_id()) || pid == 1)
                                 ? kDarwinErrnoEperm : kDarwinErrnoEsrch);
        } else {
            set_error(state, kDarwinErrnoEinval);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSetprivexec: {
        // XNU #152: int setprivexec(int flag) -> returns previous p_debugger flag
        const bool prev = context.privexec();
        context.set_privexec(static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])) != 0);
        set_success(state, prev ? 1U : 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSfiCtl: {
        // XNU #456: int sfi_ctl(uint32_t operation, uint32_t sfi_class, uint64_t time, uint64_t *out_time)
        const auto op = static_cast<std::uint32_t>(state.x[0]);
        const auto sfi_class = static_cast<std::uint32_t>(state.x[1]);
        const std::uint64_t time = state.x[2];
        const std::uint64_t out_va = state.x[3];
        if (op == kDarwinSfiCtlSetWindow) {
            if (out_va != 0U || sfi_class != 0U) set_error(state, kDarwinErrnoEinval);
            else set_error(state, kDarwinErrnoEperm);
        } else if (op == kDarwinSfiCtlGetWindow) {
            if (time != 0U || sfi_class != 0U) set_error(state, kDarwinErrnoEinval);
            else {
                std::array<std::byte, 8> zero{};
                if (!address_space.write(out_va, zero)) set_error(state, kDarwinErrnoEfault);
                else set_success(state, 0U);
            }
        } else if (op == kDarwinSfiCtlSetClassOfftime) {
            if (out_va != 0U) set_error(state, kDarwinErrnoEinval);
            else set_error(state, kDarwinErrnoEperm);
        } else if (op == kDarwinSfiCtlGetClassOfftime) {
            if (time != 0U) set_error(state, kDarwinErrnoEinval);
            else {
                std::array<std::byte, 8> zero{};
                if (!address_space.write(out_va, zero)) set_error(state, kDarwinErrnoEfault);
                else set_success(state, 0U);
            }
        } else {
            set_error(state, kDarwinErrnoEnotsup);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSfiPidctl: {
        // XNU #457: int sfi_pidctl(uint32_t operation, pid_t pid, uint32_t sfi_flags, uint32_t *out_sfi_flags)
        const auto op = static_cast<std::uint32_t>(state.x[0]);
        const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const auto flags = static_cast<std::uint32_t>(state.x[2]);
        const std::uint64_t out_va = state.x[3];
        if (op == kDarwinSfiPidctlSetFlags) {
            if (out_va != 0U || (flags & 3U) == 0U || flags == 3U) set_error(state, kDarwinErrnoEinval);
            else set_error(state, kDarwinErrnoEperm);
        } else if (op == kDarwinSfiPidctlGetFlags) {
            if (flags != 0U || pid == 0) set_error(state, kDarwinErrnoEinval);
            else if (pid != static_cast<std::int32_t>(context.process_id())) set_error(state, kDarwinErrnoEsrch);
            else {
                std::array<std::byte, 4> out{};
                store_guest_word(out, 0U, kDarwinSfiProcessSetUnmanaged, 4U);
                if (!address_space.write(out_va, out)) set_error(state, kDarwinErrnoEfault);
                else set_success(state, 0U);
            }
        } else {
            set_error(state, kDarwinErrnoEnotsup);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysNetQosGuideline: {
        // XNU #525: int net_qos_guideline(struct net_qos_param *param, uint32_t param_len)
        const std::uint64_t param_va = state.x[0];
        const auto param_len = static_cast<std::uint32_t>(state.x[1]);
        if (param_va == 0U || param_len != kDarwinNetQosParamSize) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::array<std::byte, kDarwinNetQosParamSize> qbuf{};
        if (!address_space.read(param_va, qbuf)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        set_success(state, 0U); // RETURN_USE_DEFAULT
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysObjcBpAssistCfgNp:
        // XNU #535 (bsd/kern/stubs.c): returns KERN_FAILURE (5)
        set_error(state, 5U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysInitgroups: {
        const auto gidsetsize = static_cast<std::uint32_t>(state.x[0]);
        set_error(state, gidsetsize > 16U ? kDarwinErrnoEinval : kDarwinErrnoEperm);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysLedger: {
        // XNU #373: int ledger(int cmd, caddr_t arg1, caddr_t arg2, caddr_t arg3)
        const auto cmd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t arg1 = state.x[1];
        const std::uint64_t arg2 = state.x[2];
        const std::uint64_t arg3 = state.x[3];
        constexpr std::int32_t kEntryCount = 3;
        if (cmd < 0 || cmd > kDarwinLedgerEntryInfoV2 || cmd == kDarwinLedgerLimit) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (cmd == kDarwinLedgerTemplateInfo) {
            std::array<std::byte, 4> lenb{};
            if (!address_space.read(arg2, lenb)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const auto req_len = static_cast<std::int32_t>(pthread_record_u32(lenb, 0U));
            if (req_len < 0) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const std::int32_t n = std::min(req_len, kEntryCount);
            struct TemplateSpec { const char* name; const char* group; const char* units; };
            constexpr std::array<TemplateSpec, 3> kSpecs{{
                {"cpu_time", "sched", "ns"},
                {"phys_footprint", "vm", "bytes"},
                {"phys_mem", "vm", "bytes"},
            }};
            std::vector<std::byte> out(static_cast<std::size_t>(n) * kDarwinLedgerTemplateInfoSize, std::byte{0});
            const auto copy_str = [](std::span<std::byte> dst, std::size_t off, const char* s) {
                for (std::size_t i = 0U; s[i] != '\0' && i < 31U; ++i) {
                    dst[off + i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
                }
            };
            for (std::int32_t i = 0; i < n; ++i) {
                const std::size_t base_off = static_cast<std::size_t>(i) * kDarwinLedgerTemplateInfoSize;
                copy_str(out, base_off + 0U, kSpecs[static_cast<std::size_t>(i)].name);
                copy_str(out, base_off + 32U, kSpecs[static_cast<std::size_t>(i)].group);
                copy_str(out, base_off + 64U, kSpecs[static_cast<std::size_t>(i)].units);
            }
            store_guest_word(lenb, 0U, static_cast<std::uint32_t>(n), 4U);
            if ((n > 0 && !address_space.write(arg1, out)) || !address_space.write(arg2, lenb)) {
                set_error(state, kDarwinErrnoEfault);
            } else {
                set_success(state, 0U);
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(arg1));
        if (pid != static_cast<std::int32_t>(context.process_id())) {
            set_error(state, kDarwinErrnoEsrch);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (cmd == kDarwinLedgerInfo) {
            std::array<std::byte, kDarwinLedgerInfoSize> info{};
            constexpr std::string_view kName = "task";
            for (std::size_t i = 0U; i < kName.size(); ++i) info[i] = static_cast<std::byte>(static_cast<unsigned char>(kName[i]));
            store_guest_word(info, 32U, context.process_id(), 8U);
            store_guest_word(info, 40U, static_cast<std::uint64_t>(kEntryCount), 8U);
            if (!address_space.write(arg2, info)) set_error(state, kDarwinErrnoEfault);
            else set_success(state, 0U);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        // LEDGER_ENTRY_INFO (1) or LEDGER_ENTRY_INFO_V2 (4)
        std::array<std::byte, 4> lenb{};
        if (!address_space.read(arg3, lenb)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto req_len = static_cast<std::int32_t>(pthread_record_u32(lenb, 0U));
        if (req_len < 0) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const bool v2 = (cmd == kDarwinLedgerEntryInfoV2);
        const std::size_t esize = v2 ? kDarwinLedgerEntryInfoV2Size : kDarwinLedgerEntryInfoSize;
        const std::int32_t n = std::min(req_len, kEntryCount);
        const std::uint32_t self_port = current_thread ? current_thread->thread_self_port : context.thread_self_port();
        std::uint64_t retired = context.slice_instructions();
        if (auto* inspector = context.thread_inspector()) {
            if (const auto info = inspector->inspect_thread(self_port)) retired = info->instructions;
        }
        const auto resident = address_space.resident_bytes();
        const std::array<std::uint64_t, 3> balances{retired, resident, resident};
        constexpr std::uint64_t kLimitInf = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
        std::vector<std::byte> out(static_cast<std::size_t>(n) * esize, std::byte{0});
        for (std::int32_t i = 0; i < n; ++i) {
            const std::size_t off = static_cast<std::size_t>(i) * esize;
            const std::uint64_t bal = balances[static_cast<std::size_t>(i)];
            store_guest_word(out, off + 0U, bal, 8U);       // lei_balance
            store_guest_word(out, off + 8U, bal, 8U);       // lei_credit
            store_guest_word(out, off + 24U, kLimitInf, 8U); // lei_limit
            if (v2) store_guest_word(out, off + 48U, i == 0 ? bal : address_space.peak_resident_bytes(), 8U);
        }
        store_guest_word(lenb, 0U, static_cast<std::uint32_t>(n), 4U);
        if ((n > 0 && !address_space.write(arg2, out)) || !address_space.write(arg3, lenb)) {
            set_error(state, kDarwinErrnoEfault);
        } else {
            set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysNtpGettime: {
        // XNU #528: int ntp_gettime(struct ntptimeval *ntvp) -> returns TIME_OK (0)
        std::array<std::byte, kDarwinNtptimeval64Size> ntv{};
        std::int64_t sec = 1735430400LL;
        std::int64_t nsec = 0LL;
        if (const auto w = host.wall_clock()) {
            sec = w.seconds;
            nsec = static_cast<std::int64_t>(w.microseconds) * 1000LL;
        }
        store_guest_word(ntv, 0U, static_cast<std::uint64_t>(sec), 8U);
        store_guest_word(ntv, 8U, static_cast<std::uint64_t>(nsec), 8U);
        store_guest_word(ntv, 16U, 500000ULL, 8U); // maxerror (us)
        store_guest_word(ntv, 24U, 500000ULL, 8U); // esterror (us)
        store_guest_word(ntv, 32U, 37ULL, 8U);     // tai offset
        store_guest_word(ntv, 40U, 0U, 4U);        // TIME_OK
        if (!address_space.write(state.x[0], ntv)) set_error(state, kDarwinErrnoEfault);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysNtpAdjtime: {
        // XNU #527: int ntp_adjtime(struct timex *tp)
        std::array<std::byte, kDarwinTimex64Size> tx{};
        if (!address_space.read(state.x[0], tx)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const std::uint32_t modes = pthread_record_u32(tx, 0U);
        if (modes != 0U) {
            set_error(state, kDarwinErrnoEperm);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        tx.fill(std::byte{0});
        store_guest_word(tx, 24U, 500000ULL, 8U); // maxerror
        store_guest_word(tx, 32U, 500000ULL, 8U); // esterror
        store_guest_word(tx, 56U, 1000ULL, 8U);   // precision
        if (!address_space.write(state.x[0], tx)) set_error(state, kDarwinErrnoEfault);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysNecpMatchPolicy: {
        // XNU #460: int necp_match_policy(parameters, parameters_size, returned_result)
        const std::uint64_t params_va = state.x[0];
        const std::uint64_t params_sz = state.x[1];
        const std::uint64_t result_va = state.x[2];
        if (params_va == 0U || params_sz == 0U || params_sz > 1024U || result_va == 0U) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::vector<std::byte> in_params(static_cast<std::size_t>(params_sz));
        if (!address_space.read(params_va, in_params)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::array<std::byte, kDarwinNecpAggregateResultSize> res{};
        store_guest_word(res, 0U, 1U, 4U);  // NECP_KERNEL_POLICY_RESULT_PASS
        store_guest_word(res, 16U, 1U, 4U); // routed_interface_index = 1
        if (!address_space.write(result_va, res)) set_error(state, kDarwinErrnoEfault);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSetsgroups:
    case kDarwinSysGetsgroups:
    case kDarwinSysSetwgroups:
    case kDarwinSysGetwgroups:
        // XNU bsd/kern/kern_prot.c unconditionally returns ENOTSUP for sgroups/wgroups.
        set_error(state, kDarwinErrnoEnotsup);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysMachBridgeRemoteTime:
        // XNU osfmk/kern/remote_time.c: without bridge send/recv config, echoes local_timestamp.
        set_success(state, state.x[0]);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysPidSuspend:
    case kDarwinSysPidResume: {
        // XNU #433 pid_suspend(pid) & #434 pid_resume(pid)
        const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        if (pid == 0) set_error(state, kDarwinErrnoEperm);
        else if (pid != static_cast<std::int32_t>(context.process_id())) set_error(state, kDarwinErrnoEsrch);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysPidHibernate: {
        // XNU #435 pid_hibernate(pid): -2 triggers sweep (0); other pids ENOTSUP without freezer.
        const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        if (pid == -2) set_success(state, 0U);
        else set_error(state, kDarwinErrnoEnotsup);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysPidShutdownSockets: {
        // XNU #436 pid_shutdown_sockets(pid, level): level must be 1 (DISCONNECT_SVC) or 2 (DISCONNECT_ALL).
        const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto level = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        if (level != 1 && level != 2) set_error(state, kDarwinErrnoEinval);
        else if (pid != static_cast<std::int32_t>(context.process_id())) set_error(state, kDarwinErrnoEsrch);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysAccessExtended: {
        // XNU #284: int access_extended(entries, size, results, uid)
        constexpr std::size_t kDescSize = 16U;
        constexpr std::size_t kMaxTable = 16U * 1024U;
        constexpr std::size_t kMaxDesc = 100U;
        const std::uint64_t entries_va = state.x[0];
        const std::uint64_t size = state.x[1];
        const std::uint64_t results_va = state.x[2];
        if (size > kMaxTable) {
            set_error(state, kDarwinErrnoEnomem);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (size < kDescSize + 2U) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::vector<std::byte> buf(static_cast<std::size_t>(size));
        if (!address_space.read(entries_va, buf)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        buf.back() = std::byte{0};
        const std::size_t desc_max = (static_cast<std::size_t>(size) - 2U) / kDescSize;
        std::size_t desc_actual = desc_max;
        for (std::size_t i = 0U; i < desc_actual; ++i) {
            const std::uint32_t off = pthread_record_u32(buf, i * kDescSize);
            const std::size_t j = off / kDescSize;
            if (j > desc_max || (j != 0U && j <= i) || off >= size || (j == 0U && i == 0U)) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            if (j != 0U && j < desc_actual) desc_actual = j;
        }
        if (desc_actual > kMaxDesc) {
            set_error(state, kDarwinErrnoEnomem);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::vector<std::byte> out(desc_actual * 4U, std::byte{0});
        std::string last_path;
        for (std::size_t i = 0U; i < desc_actual; ++i) {
            const std::uint32_t off = pthread_record_u32(buf, i * kDescSize);
            const std::uint32_t ad_flags = pthread_record_u32(buf, i * kDescSize + 4U);
            if (off != 0U) {
                const char* pstr = reinterpret_cast<const char*>(buf.data() + off);
                last_path.assign(pstr);
            }
            const std::uint32_t std_mode = ad_flags & 7U;
            std::uint32_t entry_err = 0U;
            if (std_mode != 0U || (ad_flags & kDarwinAccessExtendedMask) == 0U) {
                const auto chk = host.check_access(last_path, std_mode, 0U);
                entry_err = chk.error;
            } else {
                const auto st = host.path_status(last_path);
                entry_err = st.error;
            }
            store_guest_word(out, i * 4U, entry_err, 4U);
        }
        if (!address_space.write(results_va, out)) set_error(state, kDarwinErrnoEfault);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysFreadlink: {
        // XNU #551: int freadlink(int fd, user_addr_t buf, user_size_t bufsize)
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t output = state.x[1];
        const std::uint64_t count = state.x[2];
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto link = host.read_link_fd(fd);
        if (!link) {
            set_error(state, link.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (count > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto size = std::min(link.target.size(), static_cast<std::size_t>(count));
        if (size != 0U && (!address_space.probe_write(output, size) ||
            !address_space.write(output, std::as_bytes(std::span{link.target.data(), size})))) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        set_success(state, size);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSetitimer:
    case kDarwinSysGetitimer: {
        // XNU #83 setitimer(which, value, ovalue) and #86 getitimer(which, value).
        const auto which = static_cast<std::uint32_t>(state.x[0]);
        if (which > 2U) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto now_sample = host.monotonic_time();
        const std::uint64_t now_ns = now_sample ? now_sample.nanoseconds : 0ULL;
        const auto encode_itimer = [](std::array<std::byte, 32>& out,
                                      std::uint64_t interval_ns, std::uint64_t remaining_ns) {
            const std::uint64_t isec = interval_ns / 1000000000ULL;
            const std::uint32_t iusec = static_cast<std::uint32_t>((interval_ns % 1000000000ULL) / 1000ULL);
            const std::uint64_t vsec = remaining_ns / 1000000000ULL;
            const std::uint32_t vusec = static_cast<std::uint32_t>((remaining_ns % 1000000000ULL) / 1000ULL);
            store_guest_word(out, 0U, isec, 8U);
            store_guest_word(out, 8U, iusec, 4U);
            store_guest_word(out, 16U, vsec, 8U);
            store_guest_word(out, 24U, vusec, 4U);
        };
        if (syscall_number == kDarwinSysGetitimer) {
            const std::uint64_t out_ptr = state.x[1];
            if (out_ptr == 0U) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            context.poll_interval_timers(now_ns);
            std::uint64_t rem_ns = 0U, iv_ns = 0U;
            context.get_interval_timer(which, now_ns, rem_ns, iv_ns);
            std::array<std::byte, 32> out{};
            encode_itimer(out, iv_ns, rem_ns);
            if (!address_space.write(out_ptr, out)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            set_success(state, 0U);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        // setitimer
        const std::uint64_t val_ptr = state.x[1];
        const std::uint64_t oval_ptr = state.x[2];
        if (val_ptr == 0U) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::array<std::byte, 32> in{};
        if (!address_space.read(val_ptr, in)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (oval_ptr != 0U && !address_space.probe_write(oval_ptr, 32U)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto isec = static_cast<std::int64_t>(guest_record_u64(in, 0U));
        const auto iusec = static_cast<std::int32_t>(pthread_record_u32(in, 8U));
        const auto vsec = static_cast<std::int64_t>(guest_record_u64(in, 16U));
        const auto vusec = static_cast<std::int32_t>(pthread_record_u32(in, 24U));
        if (isec < 0 || iusec < 0 || iusec >= 1000000 || vsec < 0 || vusec < 0 || vusec >= 1000000) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto to_ns = [](std::int64_t sec, std::int32_t usec) noexcept -> std::uint64_t {
            constexpr std::uint64_t kMaxSec = std::numeric_limits<std::uint64_t>::max() / 1000000000ULL - 1ULL;
            const std::uint64_t s = static_cast<std::uint64_t>(sec);
            if (s > kMaxSec) return std::numeric_limits<std::uint64_t>::max();
            return s * 1000000000ULL + static_cast<std::uint64_t>(usec) * 1000ULL;
        };
        std::uint64_t prev_rem = 0U, prev_iv = 0U;
        context.set_interval_timer(which, now_ns, to_ns(vsec, vusec), to_ns(isec, iusec), prev_rem, prev_iv);
        if (oval_ptr != 0U) {
            std::array<std::byte, 32> out{};
            encode_itimer(out, prev_iv, prev_rem);
            if (!address_space.write(oval_ptr, out)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysChmod:
    case kDarwinSysFchmodat: {
        const bool at = syscall_number == kDarwinSysFchmodat;
        const auto dirfd = at ? static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])) : kDarwinAtFdcwd;
        const auto copied = copy_guest_path(address_space, state.x[at ? 1 : 0]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto mode = static_cast<std::uint32_t>(state.x[at ? 2 : 1]) & 07777U;
        const auto flags = at ? static_cast<std::uint32_t>(state.x[3]) : 0U;
        const auto res = host.change_path_mode(dirfd, copied.path, mode, flags);
        if (!res) set_error(state, res.error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysFchmod: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
        } else {
            const auto res = host.change_fd_mode(fd, static_cast<std::uint32_t>(state.x[1]) & 07777U);
            if (!res) set_error(state, res.error);
            else set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysChmodExtended:
    case kDarwinSysFchmodExtended: {
        // XNU syscalls.master #282/#283: chmod_extended(path, uid, gid, mode, xsecurity)
        // and fchmod_extended(fd, uid, gid, mode, xsecurity).
        const bool by_fd = syscall_number == kDarwinSysFchmodExtended;
        const auto uid = static_cast<std::uint32_t>(state.x[1]);
        const auto gid = static_cast<std::uint32_t>(state.x[2]);
        const auto raw_mode = static_cast<std::uint32_t>(state.x[3]) & 0xffffU;
        const bool set_owner = uid != 0xffffffffU || gid != 0xffffffffU;
        const bool set_mode = raw_mode != 0xffffU;
        if (by_fd) {
            const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            if (fd < 0) {
                set_error(state, kDarwinErrnoEbadf);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            if (set_owner) {
                if (const auto res = host.change_fd_owner(fd, uid, gid); !res) {
                    set_error(state, res.error);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
            }
            if (set_mode) {
                if (const auto res = host.change_fd_mode(fd, raw_mode & 07777U); !res) {
                    set_error(state, res.error);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
            } else if (!set_owner) {
                if (const auto desc = host.descriptor_flags(fd); !desc) {
                    set_error(state, desc.error);
                    return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                }
            }
            set_success(state, 0U);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto copied = copy_guest_path(address_space, state.x[0]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (set_owner) {
            if (const auto res = host.change_path_owner(kDarwinAtFdcwd, copied.path, uid, gid, 0U); !res) {
                set_error(state, res.error);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        if (set_mode) {
            if (const auto res = host.change_path_mode(kDarwinAtFdcwd, copied.path, raw_mode & 07777U, 0U); !res) {
                set_error(state, res.error);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        } else if (!set_owner) {
            if (const auto st = host.path_status(copied.path); !st) {
                set_error(state, st.error);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysChown:
    case kDarwinSysLchown:
    case kDarwinSysFchownat: {
        const bool at = syscall_number == kDarwinSysFchownat;
        const auto dirfd = at ? static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0])) : kDarwinAtFdcwd;
        const auto copied = copy_guest_path(address_space, state.x[at ? 1 : 0]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto uid = static_cast<std::uint32_t>(state.x[at ? 2 : 1]);
        const auto gid = static_cast<std::uint32_t>(state.x[at ? 3 : 2]);
        const auto flags = at ? static_cast<std::uint32_t>(state.x[4])
                              : (syscall_number == kDarwinSysLchown ? kDarwinAtSymlinkNofollow : 0U);
        const auto res = host.change_path_owner(dirfd, copied.path, uid, gid, flags);
        if (!res) set_error(state, res.error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysFchown: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
        } else {
            const auto res = host.change_fd_owner(
                fd, static_cast<std::uint32_t>(state.x[1]), static_cast<std::uint32_t>(state.x[2]));
            if (!res) set_error(state, res.error);
            else set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysChflags: {
        const auto copied = copy_guest_path(address_space, state.x[0]);
        const auto flags = static_cast<std::uint32_t>(state.x[1]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
        } else if ((flags & 0xffff0000U) != 0U) {
            set_error(state, kDarwinErrnoEperm);
        } else {
            const auto res = host.change_path_flags(copied.path, flags, true);
            if (!res) set_error(state, res.error);
            else set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysFchflags: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto flags = static_cast<std::uint32_t>(state.x[1]);
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
        } else if ((flags & 0xffff0000U) != 0U) {
            set_error(state, kDarwinErrnoEperm);
        } else {
            const auto res = host.change_fd_flags(fd, flags);
            if (!res) set_error(state, res.error);
            else set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysFsgetpath:
    case kDarwinSysFsgetpathExt: {
        // XNU #427 fsgetpath(buf, bufsize, fsid, objid) & #217 fsgetpath_ext(..., options)
        const std::uint64_t buf_addr = state.x[0];
        const std::uint64_t buf_size = state.x[1];
        const std::uint64_t fsid_addr = state.x[2];
        const std::uint64_t objid = state.x[3];
        if (syscall_number == kDarwinSysFsgetpathExt &&
            (static_cast<std::uint32_t>(state.x[4]) & ~(kDarwinFsoptNofirmlinkpath | kDarwinFsoptRealdev)) != 0U) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::array<std::byte, 8> fsid_bytes{};
        if (!address_space.read(fsid_addr, fsid_bytes)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (buf_size == 0U || buf_size > 8192U /* MAXLONGPATHLEN */) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto fsid0 = static_cast<std::int32_t>(pthread_record_u32(fsid_bytes, 0));
        const auto fsid1 = static_cast<std::int32_t>(pthread_record_u32(fsid_bytes, 4));
        const auto found = host.path_by_object_id(fsid0, fsid1, objid);
        if (!found) {
            set_error(state, found.error);
        } else if (buf_size < found.path.size() + 1U) {
            set_error(state, kDarwinErrnoEnospc);
        } else {
            std::vector<std::byte> out(found.path.size() + 1U, std::byte{0});
            for (std::size_t i = 0U; i < found.path.size(); ++i) {
                out[i] = static_cast<std::byte>(static_cast<unsigned char>(found.path[i]));
            }
            if (!address_space.write(buf_addr, out)) set_error(state, kDarwinErrnoEfault);
            else set_success(state, out.size());
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysThreadSelfusage:
    case kDarwinSysThreadSelfcounts: {
        // XNU #482 thread_selfusage(void) returns the thread's CPU time in Mach ticks, and
        // #186 thread_selfcounts(kind, buf, size) copies out its struct thsc_* counters.
        // As in thread_info, a retired instruction costs one tick of the 1 GHz guest counter.
        const std::uint32_t self = current_thread ? current_thread->thread_self_port : context.thread_self_port();
        std::uint64_t retired = context.slice_instructions();
        if (auto* inspector = context.thread_inspector()) {
            if (const auto info = inspector->inspect_thread(self)) retired = info->instructions;
        }
        if (syscall_number == kDarwinSysThreadSelfusage) {
            set_success(state, retired);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto kind = static_cast<std::uint32_t>(state.x[0]);
        if (kind < 1U || kind > 6U) {
            set_error(state, kDarwinErrnoEnotsup);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        // Per-perf-level kinds return one record per level, and the guest has one level
        // (hw.nperflevels). System time and energy are not measured and stay zero.
        const std::size_t words = kind <= 2U ? 2U : (kind <= 4U ? 4U : 5U);
        std::array<std::byte, 40> record{};
        store_guest_word(record, 0U, retired, 8U); // instructions
        store_guest_word(record, 8U, retired, 8U); // cycles
        if (words >= 4U) store_guest_word(record, 16U, retired, 8U); // user_time_mach
        const auto copied = static_cast<std::size_t>(std::min<std::uint64_t>(words * 8U, state.x[2]));
        if (copied != 0U && !address_space.write(state.x[1], std::span{record}.first(copied))) {
            set_error(state, kDarwinErrnoEfault);
        } else {
            set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysMemorystatusGetLevel: {
        // XNU #453: percentage of physical pages that are free, active or inactive.
        const auto pages = darwin_machine::memory_pages(address_space, &host);
        const std::uint64_t available = std::min(pages.total, pages.free + pages.active + pages.inactive);
        std::array<std::byte, 4> level{};
        store_guest_word(level, 0U, available * 100U / pages.total, 4U);
        if (!address_space.write(state.x[0], level)) set_error(state, kDarwinErrnoEfault);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysMemorystatusAvailableMemory:
        // XNU #534: macOS returns 0 for a process without a jetsam memory limit.
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysOsFaultWithPayload:
        // XNU #529: a simulated EXC_GUARD, limited per process. An unreadable payload
        // only marks the crash report, so it is not an error here.
        if (!context.record_user_fault()) set_error(state, kDarwinErrnoEqfull);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysTaskInspectForPid:
    case kDarwinSysTaskReadForPid: {
        // XNU #538 task_inspect_for_pid & #539 task_read_for_pid(target_tport, pid, *t).
        // There are no separate inspect/read flavors, so both name the task's own port.
        const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        std::uint32_t error = 0U;
        if (pid == 0) error = kDarwinErrnoEperm;
        else if (static_cast<std::uint32_t>(state.x[0]) != context.task_self_port()) error = kDarwinErrnoEinval;
        else if (pid != static_cast<std::int32_t>(context.process_id())) error = kDarwinErrnoEsrch;
        std::array<std::byte, 4> port{};
        if (error == 0U) store_guest_word(port, 0U, context.task_self_port(), 4U);
        // XNU deliberately ignores copyout's result in both calls.
        (void)address_space.write(state.x[2], port);
        if (error != 0U) set_error(state, error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysMachEventlinkSignal: {
        // XNU #496: uint64_t mach_eventlink_signal(mach_port_name_t port, uint64_t signal_count)
        // Always returns BSD error 0 (carry clear) with (kr << 56) | count in x0.
        const auto port = static_cast<std::uint32_t>(state.x[0]);
        const std::uint32_t kr = context.signal_eventlink(port);
        set_success(state, (static_cast<std::uint64_t>(kr) & 0xffULL) << 56U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysMachEventlinkWaitUntil:
    case kDarwinSysMachEventlinkSignalWaitUntil: {
        // XNU syscalls.master #497 (port, wait_count, deadline, clock_id, option)
        // and #498 (port, wait_count, signal_count, deadline, clock_id, option).
        const bool also_signal = (syscall_number == kDarwinSysMachEventlinkSignalWaitUntil);
        const auto port = static_cast<std::uint32_t>(state.x[0]);
        const std::uint64_t wait_count = state.x[1];
        const std::uint64_t deadline = also_signal ? state.x[3] : state.x[2];
        const auto clock_id = static_cast<std::uint32_t>(also_signal ? state.x[4] : state.x[3]);
        const auto option = static_cast<std::uint32_t>(also_signal ? state.x[5] : state.x[4]);
        std::uint64_t now_ns = 0ULL;
        if (deadline != 0U) {
            if (const auto now = host.monotonic_time()) now_ns = now.nanoseconds;
        }
        const auto caller = current_thread != nullptr ? *current_thread : context.main_thread_identity();
        const auto waited = context.wait_eventlink(
            port, also_signal, wait_count, deadline, clock_id, option, caller, cooperative, state.pc, now_ns);
        if (waited.blocked) {
            return {SyscallDispatchError::none, SyscallAction::block_thread, syscall_number, 0};
        }
        const std::uint64_t packed =
            (waited.count & 0x00ffffffffffffffULL) | ((static_cast<std::uint64_t>(waited.kr) & 0xffULL) << 56U);
        set_success(state, packed);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysPersona: {
        // XNU #494: int persona(op, flags, info, id, idlen, path)
        const auto op = static_cast<std::uint32_t>(state.x[0]);
        const std::uint64_t infop = state.x[2];
        const std::uint64_t idp = state.x[3];
        const std::uint64_t idlenp = state.x[4];
        const std::uint64_t path_va = state.x[5];
        constexpr std::uint32_t kDefaultPersonaId = kDarwinSyntheticUserId;
        constexpr std::string_view kDefaultPersonaName = "macosarm";
        constexpr std::string_view kDefaultPersonaPath = "/Users/macosarm";

        const auto copyout_persona_info = [&](std::uint64_t dst) -> std::uint32_t {
            std::array<std::byte, 4> ver_bytes{};
            if (!address_space.read(dst, ver_bytes)) return kDarwinErrnoEfault;
            const std::uint32_t ver = pthread_record_u32(ver_bytes, 0U);
            if (ver != kDarwinPersonaInfoV1 && ver != kDarwinPersonaInfoV2) return kDarwinErrnoEinval;
            const std::size_t out_size = (ver == kDarwinPersonaInfoV1) ? kDarwinPersonaInfoV1Size : kDarwinPersonaInfoV2Size;
            std::array<std::byte, kDarwinPersonaInfoV2Size> info{};
            store_guest_word(info, 0U, ver, 4U);
            store_guest_word(info, 4U, kDefaultPersonaId, 4U);
            store_guest_word(info, 8U, static_cast<std::uint32_t>(kDarwinPersonaDefault), 4U);
            for (std::size_t i = 0U; i < kDefaultPersonaName.size(); ++i) {
                info[88U + i] = static_cast<std::byte>(static_cast<unsigned char>(kDefaultPersonaName[i]));
            }
            store_guest_word(info, 344U, kDarwinSyntheticUserId, 4U);
            if (!address_space.write(dst, std::span{info}.first(out_size))) return kDarwinErrnoEfault;
            return 0U;
        };

        switch (op) {
        case kDarwinPersonaOpAlloc:
        case kDarwinPersonaOpPalloc:
        case kDarwinPersonaOpDealloc:
            set_error(state, kDarwinErrnoEperm);
            break;
        case kDarwinPersonaOpGet: {
            std::array<std::byte, 4> idb{};
            store_guest_word(idb, 0U, kDefaultPersonaId, 4U);
            if (!address_space.write(idp, idb)) set_error(state, kDarwinErrnoEfault);
            else set_success(state, 0U);
            break;
        }
        case kDarwinPersonaOpInfo: {
            std::array<std::byte, 4> idb{};
            if (!address_space.read(idp, idb)) {
                set_error(state, kDarwinErrnoEfault);
                break;
            }
            const std::uint32_t req_id = pthread_record_u32(idb, 0U);
            if (req_id != 0U && req_id != kDefaultPersonaId) {
                set_error(state, kDarwinErrnoEperm);
                break;
            }
            if (const auto err = copyout_persona_info(infop); err != 0U) set_error(state, err);
            else set_success(state, 0U);
            break;
        }
        case kDarwinPersonaOpPidinfo: {
            std::array<std::byte, 4> pidb{};
            if (!address_space.read(idp, pidb)) {
                set_error(state, kDarwinErrnoEfault);
                break;
            }
            const std::uint32_t req_pid = pthread_record_u32(pidb, 0U);
            if (req_pid != context.process_id()) {
                set_error(state, kDarwinErrnoEperm);
                break;
            }
            if (const auto err = copyout_persona_info(infop); err != 0U) set_error(state, err);
            else set_success(state, 0U);
            break;
        }
        case kDarwinPersonaOpGetpath: {
            if (path_va == 0U) {
                set_error(state, kDarwinErrnoEinval);
                break;
            }
            std::array<std::byte, 4> idb{};
            if (!address_space.read(idp, idb)) {
                set_error(state, kDarwinErrnoEfault);
                break;
            }
            const std::uint32_t req_id = pthread_record_u32(idb, 0U);
            if (req_id != 0U && req_id != kDefaultPersonaId) {
                set_error(state, kDarwinErrnoEperm);
                break;
            }
            std::array<std::byte, kDefaultPersonaPath.size() + 1U> pbuf{};
            for (std::size_t i = 0U; i < kDefaultPersonaPath.size(); ++i) {
                pbuf[i] = static_cast<std::byte>(static_cast<unsigned char>(kDefaultPersonaPath[i]));
            }
            if (!address_space.write(path_va, pbuf)) set_error(state, kDarwinErrnoEfault);
            else set_success(state, 0U);
            break;
        }
        case kDarwinPersonaOpFind:
        case kDarwinPersonaOpFindByType: {
            std::array<std::byte, 8> lenb{};
            if (!address_space.read(idlenp, lenb)) {
                set_error(state, kDarwinErrnoEfault);
                break;
            }
            const std::uint64_t u_idlen = guest_record_u64(lenb, 0U);
            std::array<std::byte, 4> ver_bytes{};
            if (!address_space.read(infop, ver_bytes)) {
                set_error(state, kDarwinErrnoEfault);
                break;
            }
            const std::uint32_t ver = pthread_record_u32(ver_bytes, 0U);
            if (ver != kDarwinPersonaInfoV1 && ver != kDarwinPersonaInfoV2) {
                set_error(state, kDarwinErrnoEinval);
                break;
            }
            const std::size_t in_size = (ver == kDarwinPersonaInfoV1) ? kDarwinPersonaInfoV1Size : kDarwinPersonaInfoV2Size;
            std::array<std::byte, kDarwinPersonaInfoV2Size> q{};
            if (!address_space.read(infop, std::span{q}.first(in_size))) {
                set_error(state, kDarwinErrnoEfault);
                break;
            }
            const std::uint32_t q_id = pthread_record_u32(q, 4U);
            const auto q_type = static_cast<std::int32_t>(pthread_record_u32(q, 8U));
            std::string q_name;
            for (std::size_t i = 0U; i < 255U; ++i) {
                const char c = static_cast<char>(std::to_integer<unsigned char>(q[88U + i]));
                if (c == '\0') break;
                q_name.push_back(c);
            }
            const bool id_match = (q_id == 0U || q_id == 0xffffffffU || q_id == kDefaultPersonaId);
            const bool type_match = (q_type == 0 || q_type == kDarwinPersonaDefault);
            const bool name_match = q_name.empty() || q_name == kDefaultPersonaName;
            if (!id_match || !type_match || !name_match) {
                store_guest_word(lenb, 0U, 0U, 8U);
                (void)address_space.write(idlenp, lenb);
                set_error(state, kDarwinErrnoEsrch);
                break;
            }
            std::uint32_t out_err = 0U;
            if (u_idlen > 0U) {
                std::array<std::byte, 4> found_id{};
                store_guest_word(found_id, 0U, kDefaultPersonaId, 4U);
                if (!address_space.write(idp, found_id)) out_err = kDarwinErrnoEfault;
            }
            store_guest_word(lenb, 0U, 1U, 8U);
            (void)address_space.write(idlenp, lenb);
            if (out_err != 0U) set_error(state, out_err);
            else set_success(state, 0U);
            break;
        }
        default:
            set_error(state, kDarwinErrnoEnosys);
            break;
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysCoalition:
    case kDarwinSysCoalitionLedger:
    case kDarwinSysCoalitionPolicySet:
    case kDarwinSysCoalitionPolicyGet:
        // Unprivileged processes lack coalition-spawn / root / coalition-policy entitlements.
        set_error(state, kDarwinErrnoEperm);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysCoalitionInfo: {
        // XNU #459: int coalition_info(uint32_t flavor, uint64_t *cid, void *buffer, size_t *bufsize)
        const auto flavor = static_cast<std::uint32_t>(state.x[0]);
        const std::uint64_t cidp = state.x[1];
        const std::uint64_t buffer = state.x[2];
        const std::uint64_t bufsizep = state.x[3];
        std::array<std::byte, 8> cid_bytes{};
        if (!address_space.read(cidp, cid_bytes)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const std::uint64_t cid = guest_record_u64(cid_bytes, 0U);
        if (cid != 1ULL && cid != 2ULL) {
            set_error(state, kDarwinErrnoEsrch);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::array<std::byte, 8> sz_bytes{};
        if (!address_space.read(bufsizep, sz_bytes)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const std::uint64_t bufsize = guest_record_u64(sz_bytes, 0U);
        if (flavor == kDarwinCoalitionInfoResourceUsage) {
            std::array<std::byte, kDarwinCoalitionResourceUsageSize> cru{};
            const std::uint32_t self = current_thread ? current_thread->thread_self_port : context.thread_self_port();
            std::uint64_t retired = context.slice_instructions();
            if (auto* inspector = context.thread_inspector()) {
                if (const auto info = inspector->inspect_thread(self)) retired = info->instructions;
            }
            store_guest_word(cru, 0U, 1ULL, 8U);         // tasks_started
            store_guest_word(cru, 24U, retired, 8U);     // cpu_time (mach ticks)
            store_guest_word(cru, 184U, 7ULL, 8U);       // cpu_time_eqos_len
            store_guest_word(cru, 248U, retired, 8U);    // cpu_instructions
            store_guest_word(cru, 256U, retired, 8U);    // cpu_cycles
            store_guest_word(cru, 320U, address_space.resident_bytes(), 8U); // phys_footprint
            const auto copy_n = static_cast<std::size_t>(std::min<std::uint64_t>(bufsize, cru.size()));
            if (copy_n != 0U && !address_space.write(buffer, std::span{cru}.first(copy_n))) {
                set_error(state, kDarwinErrnoEfault);
            } else {
                set_success(state, 0U);
            }
        } else if (flavor == kDarwinCoalitionInfoSetName) {
            if (cid != 2ULL) {
                set_error(state, kDarwinErrnoEinval);
            } else {
                const auto copy_n = static_cast<std::size_t>(std::min<std::uint64_t>(bufsize, 63U));
                std::vector<std::byte> tmp(copy_n);
                if (copy_n != 0U && !address_space.read(buffer, tmp)) set_error(state, kDarwinErrnoEfault);
                else set_success(state, 0U);
            }
        } else if (flavor == kDarwinCoalitionInfoSetEfficiency) {
            if (cid != 2ULL) {
                set_error(state, kDarwinErrnoEinval);
            } else {
                std::array<std::byte, 8> fl_bytes{};
                const auto copy_n = static_cast<std::size_t>(std::min<std::uint64_t>(bufsize, 8U));
                if (copy_n != 0U && !address_space.read(buffer, std::span{fl_bytes}.first(copy_n))) {
                    set_error(state, kDarwinErrnoEfault);
                } else if ((guest_record_u64(fl_bytes, 0U) & 1ULL) == 0U) {
                    set_error(state, kDarwinErrnoEinval);
                } else {
                    set_error(state, kDarwinErrnoEnotsup);
                }
            }
        } else if (flavor == kDarwinCoalitionInfoGetDebugInfo) {
            std::array<std::byte, kDarwinCoalitionDebugInfoSize> dbg{};
            store_guest_word(dbg, 0U, 1ULL, 8U); // thread_group_id
            store_guest_word(dbg, 16U, 1U, 4U);  // focal_task_count
            const auto copy_n = static_cast<std::size_t>(std::min<std::uint64_t>(bufsize, dbg.size()));
            if (copy_n != 0U && !address_space.write(buffer, std::span{dbg}.first(copy_n))) {
                set_error(state, kDarwinErrnoEfault);
            } else {
                set_success(state, 0U);
            }
        } else {
            set_error(state, kDarwinErrnoEinval);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysOpenbyidNp: {
        // XNU syscalls.master #479: int openbyid_np(fsid_t *fsid, fsobj_id_t *objid, int oflags)
        const std::uint64_t fsid_addr = state.x[0];
        const std::uint64_t objid_addr = state.x[1];
        const auto oflags = static_cast<std::uint32_t>(state.x[2]);
        std::array<std::byte, 8> fsid_bytes{};
        std::array<std::byte, 8> objid_bytes{};
        if (!address_space.read(fsid_addr, fsid_bytes) || !address_space.read(objid_addr, objid_bytes)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto fsid0 = static_cast<std::int32_t>(pthread_record_u32(fsid_bytes, 0));
        const auto fsid1 = static_cast<std::int32_t>(pthread_record_u32(fsid_bytes, 4));
        const std::uint64_t objid = guest_record_u64(objid_bytes, 0);
        const auto found = host.path_by_object_id(fsid0, fsid1, objid);
        if (!found) {
            set_error(state, found.error);
        } else {
            const auto opened = host.open_file(found.path, oflags & ~kDarwinOpenCreate, 0U);
            if (!opened) set_error(state, opened.error);
            else set_success(state, static_cast<std::uint64_t>(static_cast<std::uint32_t>(opened.descriptor)));
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetlogin: {
        // XNU #49: int getlogin(char *namebuf, u_int namelen)
        const std::uint64_t namebuf = state.x[0];
        const auto namelen = static_cast<std::uint32_t>(state.x[1]);
        constexpr std::string_view kLogin = "macosarm";
        if (namelen == 0U) {
            set_success(state, 0U);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const std::size_t out_len = std::min<std::size_t>(namelen, kLogin.size() + 1U);
        std::vector<std::byte> out(out_len, std::byte{0});
        const std::size_t copy_n = std::min<std::size_t>(out_len - 1U, kLogin.size());
        for (std::size_t i = 0U; i < copy_n; ++i) {
            out[i] = static_cast<std::byte>(static_cast<unsigned char>(kLogin[i]));
        }
        if (!address_space.write(namebuf, out)) set_error(state, kDarwinErrnoEfault);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSetlogin: {
        // Non-root synthetic uid 501 cannot change session login name (EPERM).
        const auto copied = copy_guest_path(address_space, state.x[0]);
        set_error(state, copied.error != 0U ? copied.error : kDarwinErrnoEperm);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSetuid:
    case kDarwinSysSeteuid: {
        const auto uid = static_cast<std::uint32_t>(state.x[0]);
        if (uid == kDarwinSyntheticUserId) set_success(state, 0U);
        else set_error(state, kDarwinErrnoEperm);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSetreuid: {
        const auto ruid = static_cast<std::uint32_t>(state.x[0]);
        const auto euid = static_cast<std::uint32_t>(state.x[1]);
        if ((ruid == kDarwinSyntheticUserId || ruid == 0xffffffffU) &&
            (euid == kDarwinSyntheticUserId || euid == 0xffffffffU)) {
            set_success(state, 0U);
        } else {
            set_error(state, kDarwinErrnoEperm);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSetgid:
    case kDarwinSysSetegid: {
        const auto gid = static_cast<std::uint32_t>(state.x[0]);
        if (gid == kDarwinSyntheticGroupId) set_success(state, 0U);
        else set_error(state, kDarwinErrnoEperm);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSetregid: {
        const auto rgid = static_cast<std::uint32_t>(state.x[0]);
        const auto egid = static_cast<std::uint32_t>(state.x[1]);
        if ((rgid == kDarwinSyntheticGroupId || rgid == 0xffffffffU) &&
            (egid == kDarwinSyntheticGroupId || egid == 0xffffffffU)) {
            set_success(state, 0U);
        } else {
            set_error(state, kDarwinErrnoEperm);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSetgroups: {
        const auto ngroups = static_cast<std::uint32_t>(state.x[0]);
        if (ngroups > 16U) {
            set_error(state, kDarwinErrnoEinval);
        } else {
            std::array<std::byte, 64> gids{};
            if (ngroups > 0U && !address_space.read(state.x[1], std::span{gids}.first(static_cast<std::size_t>(ngroups) * 4U))) {
                set_error(state, kDarwinErrnoEfault);
            } else {
                set_error(state, kDarwinErrnoEperm);
            }
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysSync:
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysMinherit: {
        // XNU #250: int minherit(caddr_t addr, size_t len, int inherit)
        const std::uint64_t addr = state.x[0];
        const std::uint64_t len = state.x[1];
        const auto inherit = static_cast<std::uint32_t>(state.x[2]);
        if (inherit > 3U) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (len == 0U) {
            set_success(state, 0U);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        constexpr std::uint64_t kPageMask = GuestAddressSpace::kPageSize - 1U;
        const std::uint64_t base = addr & ~kPageMask;
        const std::uint64_t off = addr - base;
        if (len > std::numeric_limits<std::uint64_t>::max() - off - kPageMask) {
            set_error(state, kDarwinErrnoEnomem);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const std::uint64_t rounded = (len + off + kPageMask) & ~kPageMask;
        if (!address_space.probe_mapped(base, rounded)) {
            set_error(state, kDarwinErrnoEnomem);
        } else {
            set_success(state, 0U);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysKdebugTrace:
    case kDarwinSysKdebugTrace64:
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysKdebugTraceString: {
        const std::uint64_t str_id = state.x[1];
        set_success(state, str_id != 0U ? str_id : 1U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysCsops:
    case kDarwinSysCsopsAudittoken: {
        const auto pid = static_cast<std::uint32_t>(state.x[0]);
        const auto ops = static_cast<std::uint32_t>(state.x[1]);
        const std::uint64_t addr = state.x[2];
        const std::uint64_t size = state.x[3];
        if (pid != 0U && pid != context.process_id()) {
            set_error(state, kDarwinErrnoEsrch);
        } else if (ops == 0U) { // CS_OPS_STATUS
            if (size < 4U) set_error(state, kDarwinErrnoErange);
            else {
                std::array<std::byte, 4> flags{};
                store_guest_word(flags, 0, 0x00000003U, 4); // CS_VALID | CS_ADHOC
                if (address_space.write(addr, flags)) set_success(state, 0U);
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (ops == 6U) { // CS_OPS_PIDOFFSET
            if (size < 8U) set_error(state, kDarwinErrnoErange);
            else {
                std::array<std::byte, 8> zero{};
                if (address_space.write(addr, zero)) set_success(state, 0U);
                else set_error(state, kDarwinErrnoEfault);
            }
        } else if (ops == 7U) { // CS_OPS_ENTITLEMENTS_BLOB (CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xfade7171)
            constexpr std::string_view kDefaultEntitlementsXml =
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                "<plist version=\"1.0\"><dict>"
                "<key>com.apple.coreaudio.allow-vorbis-decode</key><true/>"
                "<key>com.apple.security.cs.allow-jit</key><true/>"
                "</dict></plist>\n";
            const std::uint32_t total_len = static_cast<std::uint32_t>(8U + kDefaultEntitlementsXml.size());
            std::vector<std::byte> blob(total_len);
            // Big-endian CS_GenericBlob header: magic + length.
            blob[0] = std::byte{0xfa}; blob[1] = std::byte{0xde};
            blob[2] = std::byte{0x71}; blob[3] = std::byte{0x71};
            blob[4] = static_cast<std::byte>((total_len >> 24U) & 0xffU);
            blob[5] = static_cast<std::byte>((total_len >> 16U) & 0xffU);
            blob[6] = static_cast<std::byte>((total_len >> 8U) & 0xffU);
            blob[7] = static_cast<std::byte>(total_len & 0xffU);
            for (std::size_t i = 0; i < kDefaultEntitlementsXml.size(); ++i) {
                blob[8U + i] = static_cast<std::byte>(static_cast<unsigned char>(kDefaultEntitlementsXml[i]));
            }
            if (size < 8U) {
                set_error(state, kDarwinErrnoErange);
            } else if (size < total_len) {
                if (!address_space.write(addr, std::span<const std::byte>(blob.data(), 8U))) {
                    set_error(state, kDarwinErrnoEfault);
                } else {
                    set_error(state, kDarwinErrnoErange);
                }
            } else if (address_space.write(addr, blob)) {
                set_success(state, 0U);
            } else {
                set_error(state, kDarwinErrnoEfault);
            }
        } else if (ops == 16U) { // CS_OPS_DER_ENTITLEMENTS_BLOB (CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xfade7172)
            constexpr std::array<std::string_view, 2> kKeys{
                "com.apple.coreaudio.allow-vorbis-decode",
                "com.apple.security.cs.allow-jit",
            };
            // CoreEntitlements v1 DER: APPLICATION[16] { INT 1, CONTEXT[16] { SEQ { UTF8String key, BOOL true }... } }
            std::vector<std::byte> dict_body;
            const auto push_to = [](std::vector<std::byte>& dst, std::uint8_t b) {
                dst.push_back(static_cast<std::byte>(b));
            };
            for (const auto key : kKeys) {
                const auto klen = static_cast<std::uint8_t>(key.size());
                const auto slen = static_cast<std::uint8_t>(2U + klen + 3U);
                push_to(dict_body, 0x30); push_to(dict_body, slen);
                push_to(dict_body, 0x0c); push_to(dict_body, klen);
                for (const char ch : key) push_to(dict_body, static_cast<std::uint8_t>(static_cast<unsigned char>(ch)));
                push_to(dict_body, 0x01); push_to(dict_body, 0x01); push_to(dict_body, 0xff);
            }
            const auto append_der_tlv = [&](std::vector<std::byte>& dst, std::uint8_t tag, std::size_t len) {
                push_to(dst, tag);
                if (len < 128U) {
                    push_to(dst, static_cast<std::uint8_t>(len));
                } else {
                    push_to(dst, 0x81);
                    push_to(dst, static_cast<std::uint8_t>(len));
                }
            };
            std::vector<std::byte> outer_body;
            push_to(outer_body, 0x02); push_to(outer_body, 0x01); push_to(outer_body, 0x01);
            append_der_tlv(outer_body, 0xb0, dict_body.size());
            outer_body.insert(outer_body.end(), dict_body.begin(), dict_body.end());
            std::vector<std::byte> der;
            append_der_tlv(der, 0x70, outer_body.size());
            der.insert(der.end(), outer_body.begin(), outer_body.end());
            const std::uint32_t total_len = static_cast<std::uint32_t>(8U + der.size());
            std::vector<std::byte> blob;
            blob.reserve(total_len);
            push_to(blob, 0xfa); push_to(blob, 0xde); push_to(blob, 0x71); push_to(blob, 0x72);
            push_to(blob, static_cast<std::uint8_t>((total_len >> 24U) & 0xffU));
            push_to(blob, static_cast<std::uint8_t>((total_len >> 16U) & 0xffU));
            push_to(blob, static_cast<std::uint8_t>((total_len >> 8U) & 0xffU));
            push_to(blob, static_cast<std::uint8_t>(total_len & 0xffU));
            blob.insert(blob.end(), der.begin(), der.end());
            if (size < 8U) {
                set_error(state, kDarwinErrnoErange);
            } else if (size < total_len) {
                if (!address_space.write(addr, std::span<const std::byte>(blob.data(), 8U))) {
                    set_error(state, kDarwinErrnoEfault);
                } else {
                    set_error(state, kDarwinErrnoErange);
                }
            } else if (address_space.write(addr, blob)) {
                set_success(state, 0U);
            } else {
                set_error(state, kDarwinErrnoEfault);
            }
        } else if (ops == 5U || ops == 10U || ops == 11U || ops == 14U || ops == 18U) {
            set_error(state, kDarwinErrnoEnoent);
        } else {
            set_error(state, kDarwinErrnoEinval);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysPathconf:
    case kDarwinSysFpathconf: {
        const auto name = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        if (syscall_number == kDarwinSysPathconf) {
            const auto copied = copy_guest_path(address_space, state.x[0]);
            if (copied.error != 0U) { set_error(state, copied.error); return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0}; }
            const auto st = host.path_status(copied.path);
            if (!st) { set_error(state, st.error); return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0}; }
        } else {
            const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            if (fd < 0) { set_error(state, kDarwinErrnoEbadf); return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0}; }
            const auto desc = host.descriptor_flags(fd);
            if (!desc) { set_error(state, desc.error); return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0}; }
        }
        std::int64_t val = -1;
        switch (name) {
        case 1: val = 32767; break;      // _PC_LINK_MAX
        case 2: case 3: val = 1024; break;
        case 4: case 10: val = 255; break; // _PC_NAME_MAX
        case 5: case 24: val = 1024; break; // _PC_PATH_MAX / _PC_SYMLINK_MAX
        case 6: val = 512; break;        // _PC_PIPE_BUF
        case 7: case 8: case 12: case 15: val = 1; break;
        case 11: case 13: case 14: case 17: case 19: val = 0; break;
        case 16: case 20: case 22: case 23: case 27: val = 4096; break;
        case 18: val = 64; break;        // _PC_FILESIZEBITS
        case 21: val = 1048576; break;
        case 25: val = 1; break;
        case 26: val = 32; break;
        default: set_error(state, kDarwinErrnoEinval); return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        set_success(state, static_cast<std::uint64_t>(val));
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetxattr:
    case kDarwinSysFgetxattr:
    case kDarwinSysListxattr:
    case kDarwinSysFlistxattr:
    case kDarwinSysSetxattr:
    case kDarwinSysFsetxattr:
    case kDarwinSysRemovexattr:
    case kDarwinSysFremovexattr: {
        const bool by_fd =
            syscall_number == kDarwinSysFgetxattr || syscall_number == kDarwinSysFlistxattr ||
            syscall_number == kDarwinSysFsetxattr || syscall_number == kDarwinSysFremovexattr;
        const bool is_list = syscall_number == kDarwinSysListxattr || syscall_number == kDarwinSysFlistxattr;
        const bool is_get = syscall_number == kDarwinSysGetxattr || syscall_number == kDarwinSysFgetxattr;
        const bool is_set = syscall_number == kDarwinSysSetxattr || syscall_number == kDarwinSysFsetxattr;

        std::int32_t fd = -1;
        std::string path;
        if (by_fd) {
            fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            if (fd < 0) {
                set_error(state, kDarwinErrnoEbadf);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        } else {
            const auto copied = copy_guest_path(address_space, state.x[0]);
            if (copied.error != 0U) {
                set_error(state, copied.error);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            path = copied.path;
        }

        const auto options = static_cast<std::uint32_t>(
            is_list ? state.x[3] : (is_get || is_set ? state.x[5] : state.x[2]));
        constexpr std::uint32_t kAllowedXattrOpts =
            kDarwinXattrNofollow | kDarwinXattrCreate | kDarwinXattrReplace |
            kDarwinXattrNosecurity | kDarwinXattrNodefault | kDarwinXattrShowcompression;
        if ((options & ~kAllowedXattrOpts) != 0U || (by_fd && (options & kDarwinXattrNofollow) != 0U)) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        if (is_list) {
            const std::uint64_t buf_ptr = state.x[1];
            const std::uint64_t buf_size = state.x[2];
            const bool size_only = (buf_ptr == 0U);
            const std::size_t capped = static_cast<std::size_t>(std::min<std::uint64_t>(buf_size, 16ULL * 1024ULL * 1024ULL));
            const auto res = by_fd ? host.list_xattr_fd(fd, options, size_only, capped)
                                   : host.list_xattr_path(path, options, size_only, capped);
            if (!res) {
                set_error(state, res.error);
            } else {
                if (!size_only && !res.bytes.empty() && !address_space.write(buf_ptr, res.bytes)) {
                    set_error(state, kDarwinErrnoEfault);
                } else {
                    set_success(state, res.total_size);
                }
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        const auto copied_name = copy_guest_path(address_space, state.x[1]);
        if (copied_name.error != 0U) {
            set_error(state, copied_name.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        if (is_get) {
            const std::uint64_t val_ptr = state.x[2];
            const std::uint64_t val_size = state.x[3];
            const auto position = static_cast<std::uint32_t>(state.x[4]);
            const bool size_only = (val_ptr == 0U);
            const std::size_t capped = static_cast<std::size_t>(std::min<std::uint64_t>(val_size, 16ULL * 1024ULL * 1024ULL));
            const auto res = by_fd
                ? host.get_xattr_fd(fd, copied_name.path, position, options, size_only, capped)
                : host.get_xattr_path(path, copied_name.path, position, options, size_only, capped);
            if (!res) {
                set_error(state, res.error);
            } else {
                if (!size_only && !res.bytes.empty() && !address_space.write(val_ptr, res.bytes)) {
                    set_error(state, kDarwinErrnoEfault);
                } else {
                    set_success(state, res.total_size);
                }
            }
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        if (is_set) {
            const std::uint64_t val_ptr = state.x[2];
            const std::uint64_t val_size = state.x[3];
            const auto position = static_cast<std::uint32_t>(state.x[4]);
            if (val_size > 16ULL * 1024ULL * 1024ULL) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            std::vector<std::byte> value(static_cast<std::size_t>(val_size));
            if (val_size > 0U && (val_ptr == 0U || !address_space.read(val_ptr, value))) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const auto res = by_fd
                ? host.set_xattr_fd(fd, copied_name.path, value, position, options)
                : host.set_xattr_path(path, copied_name.path, value, position, options);
            if (!res) set_error(state, res.error);
            else set_success(state, 0U);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }

        // removexattr / fremovexattr
        const auto res = by_fd
            ? host.remove_xattr_fd(fd, copied_name.path, options)
            : host.remove_xattr_path(path, copied_name.path, options);
        if (!res) set_error(state, res.error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysClonefileat: {
        // XNU syscalls.master #462: int clonefileat(int src_dirfd, const char *src, int dst_dirfd, const char *dst, uint32_t flags).
        const auto src_dirfd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto src = copy_guest_path(address_space, state.x[1]);
        if (src.error != 0U) {
            set_error(state, src.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto dst_dirfd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2]));
        const auto dst = copy_guest_path(address_space, state.x[3]);
        if (dst.error != 0U) {
            set_error(state, dst.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto flags = static_cast<std::uint32_t>(state.x[4]);
        const auto res = host.clone_file_at(src_dirfd, src.path, dst_dirfd, dst.path, flags);
        if (!res) set_error(state, res.error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysFclonefileat: {
        // XNU syscalls.master #517: int fclonefileat(int srcfd, int dst_dirfd, const char *dst, uint32_t flags).
        const auto src_fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        if (src_fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto dst_dirfd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const auto dst = copy_guest_path(address_space, state.x[2]);
        if (dst.error != 0U) {
            set_error(state, dst.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto flags = static_cast<std::uint32_t>(state.x[3]);
        const auto res = host.clone_file_fd(src_fd, dst_dirfd, dst.path, flags);
        if (!res) set_error(state, res.error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGuardedOpenNp:
    case kDarwinSysGuardedOpenDprotectedNp: {
        const bool dprot = syscall_number == kDarwinSysGuardedOpenDprotectedNp;
        std::array<std::byte, 8> gbytes{};
        if (!address_space.read(state.x[1], gbytes)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto guard = guest_record_u64(gbytes, 0);
        const auto gflags = static_cast<std::uint32_t>(state.x[2]);
        if (guard == 0U || gflags == 0U || (gflags & ~kDarwinGuardAll) != 0U) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto copied = copy_guest_path(address_space, state.x[0]);
        if (copied.error != 0U) {
            set_error(state, copied.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        // Strip O_CLOFORK (0x08000000) and O_NOCTTY (0x00020000) which are harmless for regular files.
        const auto flags = (static_cast<std::uint32_t>(state.x[3]) & ~(0x08000000U | 0x00020000U)) | kDarwinOpenCloseOnExec;
        const auto mode = static_cast<std::uint32_t>(state.x[dprot ? 6 : 4]);
        const HostOpenResult opened = host.open_file(copied.path, flags, mode);
        if (!opened) {
            set_error(state, opened.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto guarded = host.set_descriptor_guard(opened.descriptor, guard, gflags);
        if (!guarded) {
            (void)host.close(opened.descriptor);
            set_error(state, guarded.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        set_success(state, static_cast<std::uint64_t>(opened.descriptor));
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGuardedCloseNp: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        std::array<std::byte, 8> gbytes{};
        if (!address_space.read(state.x[1], gbytes)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const auto closed = host.guarded_close(fd, guest_record_u64(gbytes, 0));
        if (!closed) set_error(state, closed.error);
        else set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysChangeFdguardNp: {
        // int change_fdguard_np(int fd, const guardid_t *guard, u_int guardflags,
        //                       const guardid_t *nguard, u_int nguardflags, int *fdflagsp);
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t old_guard_ptr = state.x[1];
        const std::uint64_t new_guard_ptr = state.x[3];
        const auto new_gflags = static_cast<std::uint32_t>(state.x[4]);
        const std::uint64_t fdflags_ptr = state.x[5];
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (old_guard_ptr != 0U) {
            std::array<std::byte, 8> gbytes{};
            if (!address_space.read(old_guard_ptr, gbytes)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const auto chk = host.check_descriptor_guard(fd, guest_record_u64(gbytes, 0), 0U);
            if (!chk) {
                set_error(state, chk.error);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        if (new_guard_ptr != 0U) {
            std::array<std::byte, 8> gbytes{};
            if (!address_space.read(new_guard_ptr, gbytes)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            const auto setr = host.set_descriptor_guard(fd, guest_record_u64(gbytes, 0), new_gflags);
            if (!setr) {
                set_error(state, setr.error);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        } else {
            const auto clr = host.set_descriptor_guard(fd, 0U, 0U);
            if (!clr) {
                set_error(state, clr.error);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        if (fdflags_ptr != 0U) {
            std::array<std::byte, 4> fraw{};
            if (!address_space.read(fdflags_ptr, fraw)) {
                set_error(state, kDarwinErrnoEfault);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            std::uint32_t fflags = 0U;
            for (std::size_t i = 0U; i < 4U; ++i) {
                fflags |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(fraw[i])) << (i * 8U);
            }
            (void)host.set_close_on_exec(fd, (fflags & 1U) != 0U);
        }
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGuardedWriteNp:
    case kDarwinSysGuardedPwriteNp:
    case kDarwinSysGuardedWritevNp: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        std::array<std::byte, 8> gbytes{};
        if (!address_space.read(state.x[1], gbytes)) {
            set_error(state, kDarwinErrnoEfault);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        if (fd < 0) {
            set_error(state, kDarwinErrnoEbadf);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        // XNU fp_guard_lookup only requires that the descriptor's guard ID matches;
        // descriptors opened without GUARD_WRITE (e.g. SQLite WAL -shm with 0x0f)
        // are still permitted to use guarded_pwrite_np / guarded_write_np.
        const auto ok = host.check_descriptor_guard(fd, guest_record_u64(gbytes, 0), 0U);
        if (!ok) {
            set_error(state, ok.error);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        CpuState shifted = state;
        shifted.x[1] = state.x[2];
        shifted.x[2] = state.x[3];
        shifted.x[3] = state.x[4];
        SyscallDispatchResult res{};
        if (syscall_number == kDarwinSysGuardedWriteNp) {
            res = dispatch_write(shifted, address_space, host, context, current_thread, cooperative, syscall_number);
        } else if (syscall_number == kDarwinSysGuardedPwriteNp) {
            res = dispatch_pwrite(shifted, address_space, host, syscall_number);
        } else {
            res = dispatch_writev(shifted, address_space, host, context, current_thread, syscall_number);
        }
        state.x[0] = shifted.x[0];
        state.pstate = shifted.pstate;
        return res;
    }
    case kDarwinSysGettid:
        // No per-thread credential override is active; XNU reports ESRCH.
        set_error(state, kDarwinErrnoEsrch);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysCsrctl: {
        const auto op = static_cast<std::uint32_t>(state.x[0]);
        const std::uint64_t addr = state.x[1];
        const std::uint64_t size = state.x[2];
        if (op == 0U) { // CSR_SYSCALL_CHECK
            if (size < 4U) set_error(state, kDarwinErrnoEinval);
            else {
                std::array<std::byte, 4> mask{};
                if (!address_space.read(addr, mask)) set_error(state, kDarwinErrnoEfault);
                else {
                    const std::uint32_t req =
                        static_cast<std::uint32_t>(std::to_integer<unsigned char>(mask[0])) |
                        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(mask[1])) << 8U) |
                        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(mask[2])) << 16U) |
                        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(mask[3])) << 24U);
                    if (req != 0U && (context.csr_active_config() & req) == req) {
                        set_success(state, 0U);
                    } else {
                        set_error(state, kDarwinErrnoEperm);
                    }
                }
            }
        } else if (op == 1U) { // CSR_SYSCALL_GET_ACTIVE_CONFIG
            if (size < 4U) set_error(state, kDarwinErrnoEinval);
            else {
                const std::uint32_t cfg = context.csr_active_config();
                std::array<std::byte, 4> cfg_bytes{
                    static_cast<std::byte>(cfg & 0xffU),
                    static_cast<std::byte>((cfg >> 8U) & 0xffU),
                    static_cast<std::byte>((cfg >> 16U) & 0xffU),
                    static_cast<std::byte>((cfg >> 24U) & 0xffU),
                };
                if (address_space.write(addr, cfg_bytes)) set_success(state, 0U);
                else set_error(state, kDarwinErrnoEfault);
            }
        } else {
            set_error(state, kDarwinErrnoEinval);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetauid: {
        std::array<std::byte, 4> auid{};
        store_guest_word(auid, 0, kDarwinSyntheticUserId, 4);
        if (address_space.write(state.x[0], auid)) set_success(state, 0U);
        else set_error(state, kDarwinErrnoEfault);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetauditAddr:
    case kDarwinSysAuditon: {
        constexpr std::uint32_t synthetic_asid = 100000U;
        constexpr std::uint64_t session_flags = 0x0010ULL | 0x0020ULL | 0x2000ULL | 0x4000ULL;
        const bool is_auditon = syscall_number == kDarwinSysAuditon;
        if (is_auditon && static_cast<std::uint32_t>(state.x[0]) != 32U) { // A_GETSINFO_ADDR
            set_error(state, kDarwinErrnoEnotsup);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        const std::uint64_t addr = state.x[is_auditon ? 1 : 0];
        const auto length = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[is_auditon ? 2 : 1]));
        if (length < 48) {
            set_error(state, kDarwinErrnoEinval);
            return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
        }
        std::array<std::byte, 48> info{};
        store_guest_word(info, 0, kDarwinSyntheticUserId, 4); // ai_auid
        store_guest_word(info, 16, 4U, 4);                    // AU_IPv4
        store_guest_word(info, 36, synthetic_asid, 4);        // ai_asid
        store_guest_word(info, 40, session_flags, 8);         // ai_flags
        if (address_space.write(addr, info)) set_success(state, 0U);
        else set_error(state, kDarwinErrnoEfault);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysAuditSessionSelf: {
        // Return a synthetic send right name (0 if unavailable; non-zero placeholder via task_self).
        set_success(state, context.task_self_port());
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysAuditSessionPort: {
        // XNU #432: int audit_session_port(au_asid_t asid, mach_port_name_t *portnamep)
        constexpr std::int32_t synthetic_asid = 100000;
        const auto asid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t out_va = state.x[1];
        if (asid == -1 || asid == synthetic_asid) {
            std::array<std::byte, 4> pbuf{};
            store_guest_word(pbuf, 0U, context.task_self_port(), 4U);
            if (!address_space.write(out_va, pbuf)) set_error(state, kDarwinErrnoEfault);
            else set_success(state, 0U);
        } else {
            set_error(state, kDarwinErrnoEsrch);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysAuditSessionJoin: {
        // XNU #429: au_asid_t audit_session_join(mach_port_name_t port)
        constexpr std::uint64_t synthetic_asid = 100000U;
        const auto port = static_cast<std::uint32_t>(state.x[0]);
        if (port == context.task_self_port() && port != 0U) {
            set_success(state, synthetic_asid);
        } else {
            set_error(state, kDarwinErrnoEinval);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysGetpid:
        // XNU bsd/kern/syscalls.master: BSD #20, int getpid(void).
        // Process identity belongs to the shared context, never to the host.
        set_success(state, context.process_id());
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysGetppid:
        // XNU syscalls.master #39: int getppid(void). Root translated processes
        // report synthetic launchd (1); forked/spawned children report their parent.
        set_success(state, context.parent_process_id());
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
    case kDarwinSysGetgroups: {
        // Darwin includes the effective GID in the credential's group list.
        // A count query ignores the output address, even when non-null.
        const auto capacity = static_cast<std::int32_t>(state.x[0]);
        std::array<std::byte, 4> gid{};
        store_guest_word(gid, 0, kDarwinSyntheticGroupId, gid.size());
        if (capacity < 0) set_error(state, kDarwinErrnoEinval);
        else if (capacity && !address_space.write(state.x[1], gid)) set_error(state, kDarwinErrnoEfault);
        else set_success(state, 1);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysIssetugid:
        // XNU syscalls.master #327: int issetugid(void). The synthetic
        // credentials never change and no image is launched set-id, so the
        // process is not tainted; libSystem may then honor environment vars.
        set_success(state, 0U);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysBsdthreadRegister:
        return dispatch_bsdthread_register(
            state, address_space, context, syscall_number);
    case kDarwinSysKeventQos:
    case kDarwinSysKeventId:
        return dispatch_workq_event(state, address_space, host, context, current_thread, cooperative, syscall_number);
    case kDarwinSysWorkqOpen:
        if (!context.pthread_registered()) set_error(state, kDarwinErrnoEinval);
        else {
            context.workqueue().open = true;
            set_success(state, 0);
        }
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysWorkqKernreturn: {
        auto& queue = context.workqueue();
        const auto op = static_cast<std::uint32_t>(state.x[0]);
        const auto argument = static_cast<std::uint32_t>(state.x[2]);
        if (!context.pthread_registered()) set_error(state, kDarwinErrnoEinval);
        else if (op == 0x20) { // WQOPS_QUEUE_REQTHREADS
            const auto priority = static_cast<std::uint32_t>(state.x[3]);
            const auto qos = (priority >> 8) & 0x3fU;
            if (!queue.open || !argument || argument > UINT16_MAX || !qos || (qos & (qos - 1))) {
                set_error(state, kDarwinErrnoEinval);
            } else if (argument > GuestWorkqueue::max_requests - queue.pending_priorities.size()) {
                set_error(state, kDarwinErrnoEnomem);
            } else {
                try {
                    queue.pending_priorities.insert(queue.pending_priorities.end(), argument, priority);
                    set_success(state, 0);
                } catch (const std::bad_alloc&) {
                    set_error(state, kDarwinErrnoEnomem);
                }
            }
        } else if ((op == 0x100 || op == 0x40 || op == 4) && current_thread && queue.worker_port == current_thread->thread_self_port) {
            // WQOPS_THREAD_WORKLOOP_RETURN (0x100), WQOPS_THREAD_KEVENT_RETURN (0x40),
            // and WQOPS_THREAD_RETURN (4) park the libpthread upcall after applying
            // any deferred kevent changes.
            const bool valid =
                (op == 0x100 && argument <= 16 && queue.active_workloop != 0) ||
                (op == 0x40 && argument <= 16 && queue.active_workloop == 0) ||
                (op == 4 && argument == 0);
            if (!valid) set_error(state, kDarwinErrnoEinval);
            else {
                const std::uint64_t target_loop = (op == 0x100) ? queue.active_workloop : 0ULL;
                for (std::uint32_t i = 0; i < argument; ++i) {
                    std::array<std::byte, 72> change{};
                    const auto offset = i * change.size();
                    if (state.x[1] > UINT64_MAX - offset || !address_space.read(state.x[1] + offset, change)) {
                        set_error(state, kDarwinErrnoEfault);
                        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                    }
                    std::optional<std::pair<std::uint64_t, std::uint64_t>> ignored_sync_wait;
                    const auto error = change_workq_event(
                        context, address_space, host, target_loop, change, ignored_sync_wait);
                    if (error && error != kDarwinErrnoEnoent) {
                        set_error(state, error);
                        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
                    }
                }
                queue.active_workloop = 0;
                queue.active_kevent_upcall = false;
                queue.worker_port = 0;
                queue.worker_task_voucher = false;
                set_success(state, 0);
                return {SyscallDispatchError::none, SyscallAction::exit_thread, syscall_number, 0};
            }
        } else if (op == 0x400) { // WQOPS_SETUP_DISPATCH, workq_dispatch_config v1 and v2
            std::array<std::byte, 24> bytes{};
            const auto size = std::min<std::size_t>(bytes.size(), argument);
            if (!address_space.read(state.x[1], std::span{bytes}.first(size))) set_error(state, kDarwinErrnoEfault);
            else if (pthread_record_u32(bytes, 0) == 0 || pthread_record_u32(bytes, 4) != 0) set_error(state, kDarwinErrnoEnotsup);
            else {
                queue.serial_number_offset = guest_record_u64(bytes, 8);
                if (pthread_record_u32(bytes, 0) >= 2) queue.label_offset = guest_record_u64(bytes, 16);
                set_success(state, 0);
            }
        } else if (op == 0x10) { // WQOPS_QUEUE_NEWSPISUPP
            queue.serial_number_offset = argument;
            set_success(state, 0);
        } else set_error(state, kDarwinErrnoEnotsup);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysBsdthreadCtl: {
        if (state.x[0] == 0x800) { // BSDTHREAD_CTL_QOS_MAX_PARALLELISM
            const auto qos = static_cast<std::uint32_t>(state.x[1]);
            const auto flags = state.x[2];
            if (state.x[3] || (flags & ~7ULL)) set_error(state, kDarwinErrnoEinval);
            else if (flags & 4U) set_error(state, kDarwinErrnoEnotsup);
            else if ((flags & 2U) ? qos != 0 : (qos == 0 || qos > 6)) set_error(state, kDarwinErrnoEinval);
            else set_success(state, darwin_machine::cpu_count);
        } else if (state.x[0] == 0x100 && context.pthread_registered()) { // BSDTHREAD_CTL_SET_SELF
            const auto priority = static_cast<std::uint32_t>(state.x[1]);
            const auto qos = (priority >> 8) & 0x3fU;
            const auto voucher = static_cast<std::uint32_t>(state.x[2]);
            const bool worker = current_thread && current_thread->thread_self_port == context.workqueue().worker_port;
            if (state.x[3] == 2 && (worker || !current_thread || *current_thread == context.main_thread_identity())) {
                if (voucher && voucher != context.task_voucher_name()) set_error(state, kDarwinErrnoEinval);
                else {
                    auto& queue = context.workqueue();
                    (worker ? queue.worker_task_voucher : queue.main_task_voucher) = voucher != 0;
                    set_success(state, 0);
                }
            } else if (state.x[3] != 1 || (current_thread && *current_thread != context.main_thread_identity())) {
                set_error(state, kDarwinErrnoEnotsup);
            } else if (qos == 0 || (qos & (qos - 1)) != 0) set_error(state, kDarwinErrnoEinval);
            else {
                context.workqueue().main_priority = priority;
                set_success(state, 0);
            }
        } else set_error(state, kDarwinErrnoEinval);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysBsdthreadTerminate:
        // Host-managed contexts may still exit without passing any resources.
        if (!current_thread || state.x[0] || state.x[1] || state.x[2] || state.x[3]) {
            const auto error = cooperative && pthreads && current_thread
                ? pthreads->terminate_pthread(state, *current_thread) : kDarwinErrnoEnosys;
            if (error) {
                set_error(state, error);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        host.clear_thread_directory(current_thread != nullptr ? current_thread->thread_id : context.thread_id());
        return {SyscallDispatchError::none, SyscallAction::exit_thread, syscall_number, 0};
    case kDarwinSysPipe:
    case kDarwinSysPoll:
    case kDarwinSysPollNocancel:
    case kDarwinSysSelect:
    case kDarwinSysSelectNocancel:
    case kDarwinSysPselect:
    case kDarwinSysPselectNocancel:
    case kDarwinSysKqueue:
    case kDarwinSysGuardedKqueueNp:
    case kDarwinSysKevent:
    case kDarwinSysKevent64:
    case kDarwinSysSocket:
    case kDarwinSysSocketpair:
    case kDarwinSysBind:
    case kDarwinSysListen:
    case kDarwinSysAccept:
    case kDarwinSysAcceptNocancel:
    case kDarwinSysConnect:
    case kDarwinSysConnectNocancel:
    case kDarwinSysConnectx:
    case kDarwinSysDisconnectx:
    case kDarwinSysNecpOpen:
    case kDarwinSysNecpClientAction:
    case kDarwinSysSendto:
    case kDarwinSysSendtoNocancel:
    case kDarwinSysRecvfrom:
    case kDarwinSysRecvfromNocancel:
    case kDarwinSysSendmsg:
    case kDarwinSysSendmsgNocancel:
    case kDarwinSysSendmsgX:
    case kDarwinSysRecvmsg:
    case kDarwinSysRecvmsgNocancel:
    case kDarwinSysRecvmsgX:
    case kDarwinSysShutdown:
    case kDarwinSysGetsockname:
    case kDarwinSysGetpeername:
    case kDarwinSysSetsockopt:
    case kDarwinSysGetsockopt:
    case kDarwinSysSendfile:
    case kDarwinSysAioFsync:
    case kDarwinSysAioReturn:
    case kDarwinSysAioSuspend:
    case kDarwinSysAioSuspendNocancel:
    case kDarwinSysAioCancel:
    case kDarwinSysAioError:
    case kDarwinSysAioRead:
    case kDarwinSysAioWrite:
    case kDarwinSysLioListio:
        return dispatch_darwin_io_or_socket(state, address_space, host, context, current_thread, cooperative, syscall_number);
    case kDarwinSysKill:
    case kDarwinSysSigaction:
    case kDarwinSysSigprocmask:
    case kDarwinSysSigpending:
    case kDarwinSysSigaltstack:
    case kDarwinSysSigsuspend:
    case kDarwinSysSigsuspendNocancel:
    case kDarwinSysSigreturn:
    case kDarwinSysPthreadKill:
    case kDarwinSysPthreadSigmask:
    case kDarwinSysSigwait:
    case kDarwinSysSigwaitNocancel:
    case kDarwinSysDisableThreadsignal:
        return dispatch_darwin_signal(state, address_space, host, context, current_thread, cooperative, syscall_number);
    case kDarwinSysPsynchRwLongrdlock:
    case kDarwinSysPsynchRwYieldwrlock:
    case kDarwinSysPsynchRwDowngrade:
    case kDarwinSysPsynchRwUpgrade:
    case kDarwinSysPsynchMutexwait:
    case kDarwinSysPsynchMutexdrop:
    case kDarwinSysPsynchCvbroad:
    case kDarwinSysPsynchCvsignal:
    case kDarwinSysPsynchCvwait:
    case kDarwinSysPsynchRwRdlock:
    case kDarwinSysPsynchRwWrlock:
    case kDarwinSysPsynchRwUnlock:
    case kDarwinSysPsynchRwUnlock2:
    case kDarwinSysPsynchCvclrprepost:
        return dispatch_darwin_psynch(
            state, address_space, host, context, current_thread, cooperative, syscall_number);
    case kDarwinSysBsdthreadCreate: {
        if (!context.pthread_registered()) set_error(state, kDarwinErrnoEinval);
        else if (!cooperative || !pthreads) set_error(state, kDarwinErrnoEnosys);
        else if (const auto error = pthreads->create_pthread(state, *current_thread)) set_error(state, error);
        else set_success(state, state.x[3]);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    case kDarwinSysThreadSelfid:
        // _thread_selfid reports a 64-bit thread ID, not the Mach port name.
        // The current thread is the process main thread in the legacy path.
        set_success(state, current_thread != nullptr
                               ? current_thread->thread_id : context.thread_id());
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    case kDarwinSysTerminateWithPayload: // #520 terminate_with_payload(pid, ns, code, payload, payload_size, reason_string, flags)
    case kDarwinSysAbortWithPayload: { // #521 abort_with_payload(ns, code, payload, payload_size, reason_string, flags)
        if (syscall_number == kDarwinSysTerminateWithPayload) {
            const auto pid = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
            if (pid <= 0) {
                set_error(state, kDarwinErrnoEinval);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
            if (pid != static_cast<std::int32_t>(context.process_id())) {
                set_error(state, kDarwinErrnoEsrch);
                return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
            }
        }
        const std::uint64_t ns = (syscall_number == kDarwinSysTerminateWithPayload) ? state.x[1] : state.x[0];
        const std::uint64_t code = (syscall_number == kDarwinSysTerminateWithPayload) ? state.x[2] : state.x[1];
        const std::uint64_t reason_va = (syscall_number == kDarwinSysTerminateWithPayload) ? state.x[5] : state.x[4];
        std::string msg = "abort_with_payload: ns=" + std::to_string(ns) + " code=0x";
        constexpr char kHex[] = "0123456789abcdef";
        for (int shift = 60; shift >= 0; shift -= 4) {
            msg.push_back(kHex[(code >> shift) & 0xfU]);
        }
        if (reason_va != 0U) {
            std::string reason;
            for (std::size_t i = 0; i < 256U; ++i) {
                std::byte b{};
                if (!address_space.read(reason_va + i, std::span<std::byte>(&b, 1)) || b == std::byte{0}) {
                    break;
                }
                reason.push_back(static_cast<char>(b));
            }
            if (!reason.empty()) {
                msg += " reason=\"" + reason + "\"";
            }
        }
        msg.push_back('\n');
        (void)host.write(2, std::as_bytes(std::span<const char>(msg.data(), msg.size())));
        return {SyscallDispatchError::none, SyscallAction::exit_process, syscall_number, 134};
    }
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
