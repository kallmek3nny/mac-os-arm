#include "macosarm/mach_trap.hpp"

#include "macosarm/darwin_syscall.hpp"
#include "darwin_machine.hpp"
#include "mach_wait.hpp"
#include "mach_semaphore.hpp"
#include "mach_port.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace macosarm {
namespace {

// The rehost models one main thread per context. Give independently created
// contexts distinct POSIX process IDs without exposing host process identity.
// Retire the namespace instead of wrapping into a recycled pid.
std::atomic<std::uint64_t> next_synthetic_process_id{
    MachContext::kFirstSyntheticProcessId};

[[nodiscard]] std::uint32_t allocate_synthetic_process_id() {
    const std::uint64_t candidate =
        next_synthetic_process_id.fetch_add(1U, std::memory_order_relaxed);
    if (candidate > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) {
        throw std::overflow_error("synthetic process pid namespace exhausted");
    }
    return static_cast<std::uint32_t>(candidate);
}


[[nodiscard]] std::optional<std::uint64_t> round_up_guest_page(std::uint64_t size) noexcept {
    if (size == 0) {
        return std::nullopt;
    }

    constexpr std::uint64_t page_size = GuestAddressSpace::kPageSize;
    const std::uint64_t remainder = size % page_size;
    if (remainder == 0) {
        return size;
    }

    const std::uint64_t increment = page_size - remainder;
    if (size > std::numeric_limits<std::uint64_t>::max() - increment) {
        return std::nullopt;
    }
    return size + increment;
}

[[nodiscard]] std::uint32_t read_u32_le(
    std::span<const std::byte> bytes,
    std::size_t offset) noexcept {

    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[offset + i]))
            << (i * 8);
    }
    return value;
}

void write_u32_le(
    std::span<std::byte> bytes,
    std::size_t offset,
    std::uint32_t value) noexcept {

    for (std::size_t i = 0; i < 4; ++i) {
        bytes[offset + i] = static_cast<std::byte>((value >> (i * 8)) & 0xffU);
    }
}

[[nodiscard]] VmResult read_guest_u64(
    const GuestAddressSpace& address_space,
    std::uint64_t address,
    std::uint64_t& value) {

    std::array<std::byte, 8> bytes{};
    const VmResult result = address_space.read(address, bytes);
    if (!result) {
        return result;
    }

    value = 0;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        value |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(bytes[i])) << (i * 8);
    }
    return {};
}

[[nodiscard]] VmResult write_guest_u64(
    GuestAddressSpace& address_space,
    std::uint64_t address,
    std::uint64_t value) {

    std::array<std::byte, 8> bytes{};
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = static_cast<std::byte>((value >> (i * 8)) & 0xffU);
    }
    return address_space.write(address, bytes);
}

[[nodiscard]] std::optional<std::uint64_t> find_anywhere_range(
    const GuestAddressSpace& address_space,
    std::uint64_t size) {

    std::uint64_t candidate = MachContext::kVmAnywhereBase;
    const auto mappings = address_space.mappings();

    for (const Mapping& mapping : mappings) {
        if (mapping.base > candidate) {
            const std::uint64_t gap = mapping.base - candidate;
            if (size <= gap) {
                return candidate;
            }
        }

        if (mapping.size > std::numeric_limits<std::uint64_t>::max() - mapping.base) {
            return std::nullopt;
        }
        const std::uint64_t mapping_end = mapping.base + mapping.size;
        if (mapping_end > candidate) {
            candidate = mapping_end;
        }
    }

    if (candidate > std::numeric_limits<std::uint64_t>::max() - size) {
        return std::nullopt;
    }
    return candidate;
}

[[nodiscard]] bool valid_task_target(const CpuState& state, const MachContext& context) noexcept {
    return state.x[0] == static_cast<std::uint64_t>(context.task_self_port());
}

[[nodiscard]] Protection decode_vm_protection(std::uint32_t value) noexcept {
    Protection protection = Protection::none;
    if ((value & kMachVmProtRead) != 0) {
        protection = protection | Protection::read;
    }
    if ((value & kMachVmProtWrite) != 0) {
        protection = protection | Protection::write;
    }
    if ((value & kMachVmProtExecute) != 0) {
        protection = protection | Protection::execute;
    }
    return protection;
}

[[nodiscard]] MachTrapDispatchResult guest_mach_return(
    CpuState& state,
    std::int64_t trap_number,
    std::uint32_t kern_return) noexcept {

    state.x[0] = kern_return;
    return {MachTrapDispatchError::none, trap_number, 0};
}

[[nodiscard]] MachTrapDispatchResult dispatch_vm_allocate(
    CpuState& state,
    GuestAddressSpace& address_space,
    MachContext& context,
    std::int64_t trap_number) {

    if (!valid_task_target(state, context)) {
        return guest_mach_return(state, trap_number, kMachKernInvalidArgument);
    }

    const std::uint64_t address_pointer = state.x[1];
    const auto rounded_size = round_up_guest_page(state.x[2]);
    if (!rounded_size.has_value()) {
        return guest_mach_return(state, trap_number, kMachKernInvalidArgument);
    }

    const std::uint64_t flags = state.x[3];
    if ((flags & ~kMachVmFlagsAnywhere) != 0) {
        return guest_mach_return(state, trap_number, kMachKernInvalidArgument);
    }

    std::uint64_t base = 0;
    if ((flags & kMachVmFlagsAnywhere) != 0) {
        const auto candidate = find_anywhere_range(address_space, *rounded_size);
        if (!candidate.has_value()) {
            return guest_mach_return(state, trap_number, kMachKernNoSpace);
        }
        base = *candidate;
    } else {
        const VmResult read_result = read_guest_u64(address_space, address_pointer, base);
        if (!read_result) {
            return guest_mach_return(state, trap_number, kMachKernInvalidAddress);
        }
        if ((base % GuestAddressSpace::kPageSize) != 0) {
            return guest_mach_return(state, trap_number, kMachKernInvalidArgument);
        }
    }

    const VmResult map_result = address_space.map(
        base,
        *rounded_size,
        Protection::read | Protection::write);
    if (!map_result) {
        const std::uint32_t kern_return =
            map_result.error == VmError::overlap ? kMachKernNoSpace : kMachKernInvalidArgument;
        return guest_mach_return(state, trap_number, kern_return);
    }

    const VmResult copyout_result = write_guest_u64(address_space, address_pointer, base);
    if (!copyout_result) {
        (void)address_space.unmap(base, *rounded_size);
        return guest_mach_return(state, trap_number, kMachKernInvalidAddress);
    }

    return guest_mach_return(state, trap_number, kMachKernSuccess);
}

[[nodiscard]] MachTrapDispatchResult dispatch_vm_deallocate(
    CpuState& state,
    GuestAddressSpace& address_space,
    const MachContext& context,
    std::int64_t trap_number) {

    if (!valid_task_target(state, context)) {
        return guest_mach_return(state, trap_number, kMachKernInvalidArgument);
    }

    const std::uint64_t address = state.x[1];
    const auto rounded_size = round_up_guest_page(state.x[2]);
    if (!rounded_size.has_value() || (address % GuestAddressSpace::kPageSize) != 0) {
        return guest_mach_return(state, trap_number, kMachKernInvalidArgument);
    }

    const VmResult result = address_space.unmap(address, *rounded_size);
    if (!result) {
        return guest_mach_return(state, trap_number, kMachKernInvalidAddress);
    }
    return guest_mach_return(state, trap_number, kMachKernSuccess);
}

[[nodiscard]] MachTrapDispatchResult dispatch_vm_protect(
    CpuState& state,
    GuestAddressSpace& address_space,
    const MachContext& context,
    std::int64_t trap_number) {

    if (!valid_task_target(state, context)) {
        return guest_mach_return(state, trap_number, kMachKernInvalidArgument);
    }

    const std::uint64_t address = state.x[1];
    const auto rounded_size = round_up_guest_page(state.x[2]);
    const std::uint64_t set_maximum = state.x[3];
    const std::uint64_t raw_protection = state.x[4];

    if (!rounded_size.has_value() ||
        (address % GuestAddressSpace::kPageSize) != 0 ||
        set_maximum != 0 ||
        raw_protection > std::numeric_limits<std::uint32_t>::max() ||
        (static_cast<std::uint32_t>(raw_protection) & ~kMachVmProtMask) != 0) {
        return guest_mach_return(state, trap_number, kMachKernInvalidArgument);
    }

    const Protection protection = decode_vm_protection(static_cast<std::uint32_t>(raw_protection));
    const VmResult result = address_space.protect(address, *rounded_size, protection);
    if (!result) {
        return guest_mach_return(state, trap_number,
            result.error == VmError::protection
                ? kMachKernProtectionFailure : kMachKernInvalidAddress);
    }
    return guest_mach_return(state, trap_number, kMachKernSuccess);
}

constexpr std::size_t kHostInfoRequestSize = 40U;
constexpr std::uint32_t kHostInfoMessageId = 200U;
constexpr std::uint32_t kHostPageSizeMessageId = 202U;
constexpr std::uint32_t kHostGetClockServiceMessageId = 206U;
constexpr std::uint32_t kClockGetTimeMessageId = 1000U;
constexpr std::uint32_t kSemaphoreCreateMessageId = 3418U;
constexpr std::uint32_t kSemaphoreDestroyMessageId = 3419U;
constexpr std::uint32_t kPortTypeMessageId = 3201U;
constexpr std::uint32_t kPortDestroyMessageId = 3205U;
constexpr std::uint32_t kPortGetRefsMessageId = 3207U;
constexpr std::uint32_t kHostBasicInfoFlavor = 1U;
constexpr std::uint32_t kHostPriorityInfoFlavor = 5U;
constexpr std::uint32_t kHostPreferredUserArchFlavor = 12U;
constexpr std::uint32_t kHostBasicInfoOldCount = 5U;
constexpr std::uint32_t kHostBasicInfoCount = 12U;
constexpr std::uint32_t kHostPriorityInfoCount = 8U;
constexpr std::uint32_t kMigBadId = static_cast<std::uint32_t>(-303);
constexpr std::uint32_t kMigBadArguments = static_cast<std::uint32_t>(-304);
constexpr std::array<std::byte, 8> kMachLittleEndianNdr{
    std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
    std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0},
};
constexpr std::array<std::uint32_t, kHostPriorityInfoCount> kHostPriorityInfoValues{
    80U, // MINPRI_KERNEL
    80U, // MINPRI_KERNEL
    64U, // MINPRI_RESERVED
    31U, // BASEPRI_DEFAULT
    0U,  // DEPRESSPRI
    0U,  // IDLEPRI
    0U,  // MINPRI_USER
    79U, // MAXPRI_RESERVED
};

struct ServiceRequestResult {
    std::uint32_t status{};
    MachTrapDispatchError error{MachTrapDispatchError::none};
};

[[nodiscard]] std::uint32_t validate_service_header(std::span<const std::byte> bytes, const MachContext& context, bool complex = false) {
    if (read_u32_le(bytes, 4U) != bytes.size()) return kMachSendInvalidData;
    if (read_u32_le(bytes, 0U) != (kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U) | (complex ? kMachMsgBitsComplex : 0U))) {
        return kMachSendInvalidHeader;
    }
    if (read_u32_le(bytes, 16U) != 0) return kMachSendInvalidVoucher;
    if (!context.is_receive_port(read_u32_le(bytes, 12U))) return kMachSendInvalidReply;
    return 0;
}

void write_service_reply_header(std::span<std::byte> bytes, std::uint32_t reply_port, std::uint32_t id, bool complex = false) {
    write_u32_le(bytes, 0U, (kMachMsgTypeMoveSendOnce << 8U) | (complex ? kMachMsgBitsComplex : 0U));
    write_u32_le(bytes, 4U, static_cast<std::uint32_t>(bytes.size()));
    write_u32_le(bytes, 12U, reply_port);
    write_u32_le(bytes, 20U, id + 100U);
}

// XNU mach_host.defs (subsystem 200), mach_types.defs and host_info.h.
// Only simple LP64, little-endian COPY_SEND / MAKE_SEND_ONCE RPCs are modeled.
// The transport stages replies in the existing bounded receive queue, rather
// than writing guest request memory while dispatching the send half.
[[nodiscard]] ServiceRequestResult dispatch_host_request(
    const std::vector<std::byte>& request,
    MachContext& context,
    DarwinHostServices* host) {

    try {
        const std::span<const std::byte> bytes{request};
        if (const auto error = validate_service_header(bytes, context); error != 0) return {error};
        const auto reply_port = read_u32_le(bytes, 12U);

        const auto id = read_u32_le(bytes, 20U);
        std::uint32_t result = kMachKernSuccess, count = 0;
        std::array<std::uint32_t, kHostBasicInfoCount> values{};
        bool page_size_reply = false;
        if (id == kHostInfoMessageId) {
            if (request.size() != kHostInfoRequestSize ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                // MIG bounds the caller's array count to the 68-element
                // host_info_t wire type before calling host_info. No result
                // allocation is proportional to the untrusted count.
                const auto capacity = std::min(read_u32_le(bytes, 36U), 68U);
                switch (read_u32_le(bytes, 32U)) {
                case kHostBasicInfoFlavor: {
                    if (capacity < kHostBasicInfoOldCount || host == nullptr) {
                        result = kMachKernFailure;
                        break;
                    }
                    const auto physical = host->physical_memory();
                    if (!physical) {
                        result = physical.error == kDarwinErrnoEnomem ? kMachKernResourceShortage : kMachKernFailure;
                        break;
                    }
                    if (!darwin_machine::valid_physical_memory(physical.bytes)) return {0, MachTrapDispatchError::host_contract_violation};
                    count = capacity < kHostBasicInfoCount ? kHostBasicInfoOldCount : kHostBasicInfoCount;
                    values[0] = values[1] = darwin_machine::cpu_count;
                    // Keep the legacy natural_t memory field at its documented
                    // 2 GiB compatibility ceiling; max_mem retains all bits.
                    values[2] = static_cast<std::uint32_t>(std::min(physical.bytes, std::uint64_t{0x80000000}));
                    values[3] = darwin_machine::cpu_type;
                    values[4] = darwin_machine::cpu_subtype;
                    values[5] = darwin_machine::cpu_threadtype;
                    values[6] = values[7] = values[8] = values[9] = darwin_machine::cpu_count;
                    values[10] = static_cast<std::uint32_t>(physical.bytes);
                    values[11] = static_cast<std::uint32_t>(physical.bytes >> 32U);
                    break;
                }
                case kHostPriorityInfoFlavor:
                    if (capacity < kHostPriorityInfoCount) result = kMachKernFailure;
                    else {
                        count = kHostPriorityInfoCount;
                        std::copy(kHostPriorityInfoValues.begin(), kHostPriorityInfoValues.end(), values.begin());
                    }
                    break;
                case kHostPreferredUserArchFlavor:
                    if (capacity < 2) result = kMachKernFailure;
                    else {
                        count = 2;
                        values[0] = darwin_machine::cpu_type;
                        values[1] = darwin_machine::cpu_subtype;
                    }
                    break;
                default: result = kMachKernInvalidArgument; break;
                }
            }
        } else if (id == kHostPageSizeMessageId) {
            if (request.size() != kMachMsgHeaderSize) result = kMigBadArguments;
            else page_size_reply = true;
        } else if (id == kHostGetClockServiceMessageId) {
            if (request.size() != 36 || !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto clock = read_u32_le(bytes, 32U);
                if (clock > 1) result = kMachKernInvalidArgument;
                else if (!context.can_reserve_clock_right(clock)) result = kMachKernResourceShortage;
                else {
                    // A successful port-only MIG reply has one descriptor and
                    // no NDR/RetCode. The receive-side disposition is PORT_SEND.
                    std::vector<std::byte> reply(40, std::byte{0});
                    write_service_reply_header(reply, reply_port, id, true);
                    write_u32_le(reply, 24, 1);
                    write_u32_le(reply, 28, MachContext::clock_port(clock));
                    reply[38] = std::byte{17};
                    if (!context.enqueue_clock_reply(reply_port, std::move(reply), clock)) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else result = kMigBadId;

        // MIG errors contain only header/NDR/RetCode; successful host_info
        // replies append a count and exactly that many 32-bit integer slots.
        const auto size = result != 0 ? 36U : page_size_reply ? 44U : 40U + count * 4U;
        std::vector<std::byte> reply(size, std::byte{0});
        std::span<std::byte> reply_bytes{reply};
        write_service_reply_header(reply_bytes, reply_port, id);
        std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
        write_u32_le(reply_bytes, 32U, result);
        if (result == 0) {
            if (page_size_reply) {
                write_u32_le(reply_bytes, 36U, static_cast<std::uint32_t>(GuestAddressSpace::kPageSize));
                write_u32_le(reply_bytes, 40U, 0);
            } else {
                write_u32_le(reply_bytes, 36U, count);
                for (std::size_t i = 0; i < count; ++i) write_u32_le(reply_bytes, 40U + i * 4U, values[i]);
            }
        }
        if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
        return {};
    } catch (const std::bad_alloc&) {
        return {kMachSendNoBuffer};
    }
}

[[nodiscard]] ServiceRequestResult dispatch_clock_request(
    const std::vector<std::byte>& request, MachContext& context, DarwinHostServices* host, std::uint32_t clock) {
    try {
        const std::span<const std::byte> bytes{request};
        if (const auto error = validate_service_header(bytes, context); error != 0) return {error};
        const auto reply_port = read_u32_le(bytes, 12U), id = read_u32_le(bytes, 20U);
        std::uint32_t result = 0, seconds = 0, nanoseconds = 0;
        if (id != kClockGetTimeMessageId) result = kMigBadId;
        else if (request.size() != kMachMsgHeaderSize) result = kMigBadArguments;
        else if (host == nullptr) result = kMachKernFailure;
        else if (clock == 0) {
            const auto time = host->monotonic_time();
            if (!time) result = time.error == kDarwinErrnoEnomem ? kMachKernResourceShortage : kMachKernFailure;
            else {
                seconds = static_cast<std::uint32_t>(time.nanoseconds / kGuestCounterFrequency);
                nanoseconds = static_cast<std::uint32_t>(time.nanoseconds % kGuestCounterFrequency);
            }
        } else {
            const auto time = host->wall_clock();
            if (!time) result = time.error == kDarwinErrnoEnomem ? kMachKernResourceShortage : kMachKernFailure;
            else if (time.microseconds >= 1000000U) return {0, MachTrapDispatchError::host_contract_violation};
            else {
                // XNU clock_oldops.c casts seconds to unsigned int for this
                // older ABI, including wraparound at 2^32 seconds.
                seconds = static_cast<std::uint32_t>(time.seconds);
                nanoseconds = time.microseconds * 1000U;
            }
        }
        std::vector<std::byte> reply(result == 0 ? 44 : 36, std::byte{0});
        write_service_reply_header(reply, reply_port, id);
        std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
        write_u32_le(reply, 32, result);
        if (result == 0) { write_u32_le(reply, 36, seconds); write_u32_le(reply, 40, nanoseconds); }
        if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
        return {};
    } catch (const std::bad_alloc&) {
        return {kMachSendNoBuffer};
    }
}

[[nodiscard]] ServiceRequestResult dispatch_task_request(
    const std::vector<std::byte>& request, MachContext& context, DarwinHostServices* host) {
    std::optional<std::uint32_t> reserved;
    try {
        const std::span<const std::byte> bytes{request};
        const bool complex = (read_u32_le(bytes, 0) & kMachMsgBitsComplex) != 0;
        if (const auto error = validate_service_header(bytes, context, complex); error != 0) return {error};
        const auto id = read_u32_le(bytes, 20), reply_port = read_u32_le(bytes, 12);
        if (id == kPortTypeMessageId || id == kPortDestroyMessageId || id == kPortGetRefsMessageId) {
            std::uint32_t code = 0, value = 0;
            std::optional<std::uint32_t> destroyed;
            if (complex || request.size() != (id == kPortGetRefsMessageId ? 40U : 36U) ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) code = kMigBadArguments;
            else {
                const auto name = read_u32_le(bytes, 32);
                if (id == kPortDestroyMessageId) {
                    code = context.port_destroy_status(name);
                    if (code == 0) destroyed = name;
                } else {
                    const auto query = id == kPortTypeMessageId ? context.port_type(name) : context.port_refs(name, read_u32_le(bytes, 36));
                    code = query.result;
                    value = query.value;
                }
            }
            std::vector<std::byte> reply(code == 0 && id != kPortDestroyMessageId ? 40 : 36, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, code);
            if (reply.size() == 40) write_u32_le(reply, 36, value);
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            if (destroyed) (void)context.destroy_port(*destroyed);
            return {};
        }
        std::uint32_t result = 0;
        std::optional<std::uint32_t> destroy;
        if (id == kSemaphoreCreateMessageId) {
            if (complex || request.size() != 40 || !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto policy = read_u32_le(bytes, 32);
                const auto count = std::bit_cast<std::int32_t>(read_u32_le(bytes, 36));
                // Current XNU accepts FIFO/LIFO and the obsolete PREPOST bit,
                // but not the formerly supported fixed-priority policy.
                if ((policy & ~6U) != 0 || count < 0) result = kMachKernInvalidArgument;
                else {
                    if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
                    reserved = context.allocate_semaphore(count, policy);
                    if (!reserved) result = kMachKernResourceShortage;
                    else {
                        std::vector<std::byte> reply(40, std::byte{0});
                        write_service_reply_header(reply, reply_port, id, true);
                        write_u32_le(reply, 24, 1);
                        write_u32_le(reply, 28, *reserved);
                        reply[38] = std::byte{17};
                        if (!context.enqueue_semaphore_reply(reply_port, std::move(reply), *reserved)) {
                            (void)context.discard_reserved_semaphore(*reserved);
                            return {kMachSendNoBuffer};
                        }
                        return {};
                    }
                }
            }
        } else if (id == kSemaphoreDestroyMessageId) {
            if (!complex || request.size() != 40 || read_u32_le(bytes, 24) != 1 ||
                read_u32_le(bytes, 32) != 0 || read_u32_le(bytes, 36) != (17U << 16U)) {
                result = kMigBadArguments;
            } else {
                const auto port = read_u32_le(bytes, 28);
                if (port == 0 || port == std::numeric_limits<std::uint32_t>::max()) result = kMachKernInvalidArgument;
                else if (context.semaphore_status(port) != 0) return {kMachSendInvalidRight};
                else destroy = port;
            }
        } else result = kMigBadId;

        if (destroy) {
            const auto error = refresh_wait_deadlines(context, host);
            if (error != MachTrapDispatchError::none) return {0, error};
        }
        std::vector<std::byte> reply(36, std::byte{0});
        write_service_reply_header(reply, reply_port, id);
        std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
        write_u32_le(reply, 32, result);
        if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
        // Preflight/queue allocation failures cannot consume the caller's
        // only right. Once the reply is queued, MOVE_SEND destruction commits.
        if (destroy) (void)context.destroy_semaphore(*destroy);
        return {};
    } catch (const std::bad_alloc&) {
        if (reserved) (void)context.discard_reserved_semaphore(*reserved);
        return {kMachSendNoBuffer};
    }
}

[[nodiscard]] MachTrapDispatchResult dispatch_mach_message(
    CpuState& state,
    GuestAddressSpace& address_space,
    MachContext& context,
    std::int64_t trap_number,
    DarwinHostServices* host) {

    const std::uint64_t message_address = state.x[0];
    const std::uint64_t raw_options = state.x[1];
    const std::uint64_t send_size = state.x[2];
    const std::uint64_t receive_size = state.x[3];
    const std::uint64_t raw_receive_name = state.x[4];
    const std::uint64_t notify = state.x[6];

    if (raw_options > std::numeric_limits<std::uint32_t>::max()) {
        return guest_mach_return(state, trap_number, kMachSendInvalidHeader);
    }

    const std::uint32_t options = static_cast<std::uint32_t>(raw_options);
    const bool wants_send = (options & kMachSendMsg) != 0;
    const bool wants_receive = (options & kMachRcvMsg) != 0;

    if (!wants_send && !wants_receive) {
        return guest_mach_return(state, trap_number, kMachSendInvalidHeader);
    }
    if ((options & ~kMachMsgSimpleSupportedOptions) != 0) {
        return guest_mach_return(
            state,
            trap_number,
            wants_send ? kMachSendInvalidHeader : kMachRcvInvalidData);
    }
    if (notify != 0) {
        return guest_mach_return(state, trap_number, kMachSendInvalidNotify);
    }

    if (wants_send) {
        if (send_size < kMachMsgHeaderSize || (send_size & 3U) != 0) {
            return guest_mach_return(state, trap_number, kMachSendMsgTooSmall);
        }
        if (send_size > kMachMsgMaxInlineSize) {
            return guest_mach_return(state, trap_number, kMachSendTooLarge);
        }

        std::vector<std::byte> message(static_cast<std::size_t>(send_size));
        const VmResult copyin = address_space.read(message_address, message);
        if (!copyin) {
            return guest_mach_return(state, trap_number, kMachSendInvalidData);
        }

        const std::span<const std::byte> const_message{message};
        const std::uint32_t bits = read_u32_le(const_message, 0);
        const std::uint32_t destination_port = read_u32_le(const_message, 8);
        const bool semaphore_destroy = destination_port == context.task_self_port() &&
            read_u32_le(const_message, 20) == kSemaphoreDestroyMessageId;
        if ((bits & kMachMsgBitsComplex) != 0 && !semaphore_destroy) {
            return guest_mach_return(state, trap_number, kMachSendInvalidType);
        }

        const auto clock = MachContext::clock_id(destination_port);
        if (destination_port == context.task_self_port()) {
            const auto result = dispatch_task_request(message, context, host);
            if (result.error != MachTrapDispatchError::none) return {result.error, trap_number, 0};
            if (result.status != kMachMsgSuccess) return guest_mach_return(state, trap_number, result.status);
        } else if (destination_port == context.host_self_port() || clock) {
            if (clock ? !context.has_clock_send_right(destination_port) : !context.has_host_self_send_right()) {
                return guest_mach_return(state, trap_number, kMachSendInvalidDest);
            }
            const auto host_result = clock ? dispatch_clock_request(message, context, host, *clock) : dispatch_host_request(message, context, host);
            if (host_result.error != MachTrapDispatchError::none) {
                return {host_result.error, trap_number, 0};
            }
            if (host_result.status != kMachMsgSuccess) {
                return guest_mach_return(state, trap_number, host_result.status);
            }
        } else {
            const bool nonblocking = (options & kMachSendTimeout) != 0 && static_cast<std::uint32_t>(state.x[5]) == 0;
            const auto result = context.send_local_message(std::move(message), nonblocking);
            if (result != 0) return guest_mach_return(state, trap_number, result);
        }
    }

    if (wants_receive) {
        if (raw_receive_name > std::numeric_limits<std::uint32_t>::max()) {
            return guest_mach_return(state, trap_number, kMachRcvInvalidName);
        }
        const std::uint32_t receive_name = static_cast<std::uint32_t>(raw_receive_name);
        return guest_mach_return(state, trap_number, context.receive_message(receive_name, address_space, message_address, receive_size));
    }

    return guest_mach_return(state, trap_number, kMachMsgSuccess);
}

} // namespace

MachContext::MachContext() : process_id_(allocate_synthetic_process_id()) {}

std::optional<MachThreadIdentity> MachContext::allocate_worker_thread_identity() noexcept {
    const auto free = std::find_if(
        active_worker_threads_.begin(), active_worker_threads_.end(),
        [](const auto& identity) { return !identity.has_value(); });
    if (free == active_worker_threads_.end() ||
        next_worker_serial_ >= kFirstSemaphorePort - kFirstWorkerThreadPort) {
        return std::nullopt;
    }
    const std::uint64_t serial = next_worker_serial_++;
    const MachThreadIdentity identity{
        kSyntheticMainThreadId + 1U + serial,
        static_cast<std::uint32_t>(kFirstWorkerThreadPort + serial)};
    *free = identity;
    return identity;
}

bool MachContext::is_active_worker_thread_identity(
    MachThreadIdentity identity) const noexcept {
    return std::any_of(
        active_worker_threads_.begin(), active_worker_threads_.end(),
        [identity](const auto& active) {
            return active && active->thread_id == identity.thread_id &&
                   active->thread_self_port == identity.thread_self_port;
        });
}

bool MachContext::has_thread_port(std::uint32_t port) const noexcept {
    return port == thread_self_port_ || std::any_of(active_worker_threads_.begin(), active_worker_threads_.end(), [port](const auto& thread) {
        return thread && thread->thread_self_port == port;
    });
}

bool MachContext::retire_worker_thread_identity(MachThreadIdentity identity) noexcept {
    const auto it = std::find_if(
        active_worker_threads_.begin(), active_worker_threads_.end(),
        [identity](const auto& active) {
            return active && active->thread_id == identity.thread_id &&
                   active->thread_self_port == identity.thread_self_port;
        });
    if (it == active_worker_threads_.end()) return false;
    (void)discard_wait(identity);
    it->reset();
    return true;
}

bool MachContext::acquire_host_self_send_right() noexcept {
    if (host_self_send_refs_ == std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    ++host_self_send_refs_;
    return true;
}

bool MachContext::release_host_self_send_right() noexcept {
    if (host_self_send_refs_ == 0) {
        return false;
    }
    --host_self_send_refs_;
    return true;
}

std::optional<std::uint32_t> MachContext::clock_id(std::uint32_t port) noexcept {
    if (port == kSystemClockPort) return 0;
    if (port == kCalendarClockPort) return 1;
    return std::nullopt;
}

std::uint32_t MachContext::clock_port(std::uint32_t id) noexcept {
    return id == 0 ? kSystemClockPort : id == 1 ? kCalendarClockPort : 0;
}

bool MachContext::has_clock_send_right(std::uint32_t port) const noexcept {
    const auto id = clock_id(port);
    return id && clock_send_refs_[*id] != 0;
}

bool MachContext::release_clock_send_right(std::uint32_t port) noexcept {
    const auto id = clock_id(port);
    if (!id || clock_send_refs_[*id] == 0) return false;
    --clock_send_refs_[*id];
    return true;
}

bool MachContext::can_reserve_clock_right(std::uint32_t id) const noexcept {
    return id < clock_send_refs_.size() &&
        pending_clock_refs_[id] < std::numeric_limits<std::uint32_t>::max() - clock_send_refs_[id];
}

std::int64_t decode_darwin_trap_number(const CpuState& state) noexcept {
    // XNU arm64 get_saved_state_svc_number returns int, including veneers
    // which write w16 and therefore zero-extend negative trap numbers.
    return std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[16]));
}

MachTrapDispatchResult dispatch_mach_trap(
    CpuState& state,
    GuestAddressSpace& address_space,
    const ExecutionResult& execution,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    DarwinHostServices* host,
    bool cooperative) {

    if (execution.reason != StopReason::supervisor_call) {
        return {MachTrapDispatchError::not_supervisor_call, 0, 0};
    }
    if (execution.supervisor_call != kDarwinSvcImmediate) {
        return {MachTrapDispatchError::unsupported_svc, 0, 0};
    }

    const std::int64_t trap_number = decode_darwin_trap_number(state);
    if (trap_number >= 0) {
        return {MachTrapDispatchError::not_mach_trap, trap_number, 0};
    }
    if (cooperative && current_thread == nullptr) return {MachTrapDispatchError::host_contract_violation, trap_number, 0};

    switch (trap_number) {
    case kMachTrapPortAllocate:
    case kMachTrapPortDeallocate:
    case kMachTrapPortModRefs:
    case kMachTrapPortInsertRight:
    case kMachTrapPortConstruct:
    case kMachTrapPortType:
        return dispatch_mach_port(state, address_space, context, trap_number);
    case kMachTrapSemaphoreSignal:
    case kMachTrapSemaphoreSignalAll:
    case kMachTrapSemaphoreSignalThread:
    case kMachTrapSemaphoreWait:
    case kMachTrapSemaphoreWaitSignal:
    case kMachTrapSemaphoreTimedwait:
    case kMachTrapSemaphoreTimedwaitSignal:
        return dispatch_mach_semaphore(state, context, host, trap_number, cooperative ? current_thread : nullptr);
    case kMachTrapWaitUntil:
    case kMachTrapClockSleep:
        return dispatch_mach_wait(state, address_space, context, host, trap_number, cooperative ? current_thread : nullptr);
    case kMachTrapAbsoluteTime:
    case kMachTrapContinuousTime: {
        if (host == nullptr) return {MachTrapDispatchError::host_clock_failure, trap_number, 0};
        const auto time = trap_number == kMachTrapContinuousTime ? host->continuous_time() : host->monotonic_time();
        if (!time) return {MachTrapDispatchError::host_clock_failure, trap_number, 0};
        state.x[0] = time.nanoseconds;
        return {MachTrapDispatchError::none, trap_number, 0};
    }
    case kMachTrapTimebaseInfo: {
        static_assert(kGuestCounterFrequency == 1000000000U);
        const std::array<std::byte, 8> ratio{std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0},
                                          std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}};
        // XNU deliberately ignores copyout's result in this trap.
        (void)address_space.write(state.x[0], ratio);
        return guest_mach_return(state, trap_number, kMachKernSuccess);
    }
    case kMachTrapVmAllocate:
        return dispatch_vm_allocate(state, address_space, context, trap_number);
    case kMachTrapVmDeallocate:
        return dispatch_vm_deallocate(state, address_space, context, trap_number);
    case kMachTrapVmProtect:
        return dispatch_vm_protect(state, address_space, context, trap_number);
    case kMachTrapReplyPort: {
        const auto allocated = context.allocate_port(kMachPortRightReceive);
        if (!allocated) {
            return {MachTrapDispatchError::port_namespace_exhausted, trap_number, 0};
        }
        state.x[0] = allocated.value;
        return {MachTrapDispatchError::none, trap_number, allocated.value};
    }
    case kMachTrapThreadSelf: {
        const std::uint32_t port = current_thread != nullptr
                                       ? current_thread->thread_self_port
                                       : context.thread_self_port();
        state.x[0] = port;
        return {MachTrapDispatchError::none, trap_number, port};
    }
    case kMachTrapTaskSelf:
        state.x[0] = context.task_self_port();
        return {MachTrapDispatchError::none, trap_number, context.task_self_port()};
    case kMachTrapHostSelf:
        if (!context.acquire_host_self_send_right()) {
            state.x[0] = 0;
            return {MachTrapDispatchError::none, trap_number, 0};
        }
        state.x[0] = context.host_self_port();
        return {MachTrapDispatchError::none, trap_number, context.host_self_port()};
    case kMachTrapMessage:
        return dispatch_mach_message(state, address_space, context, trap_number, host);
    default:
        return {MachTrapDispatchError::unsupported_trap, trap_number, 0};
    }
}

MachTrapDispatchResult dispatch_mach_trap(
    CpuState& state,
    GuestAddressSpace& address_space,
    const ExecutionResult& execution,
    MachContext& context) {
    return dispatch_mach_trap(state, address_space, execution, context, nullptr);
}

std::string_view mach_trap_dispatch_error_name(MachTrapDispatchError error) noexcept {
    switch (error) {
    case MachTrapDispatchError::none: return "none";
    case MachTrapDispatchError::not_supervisor_call: return "not_supervisor_call";
    case MachTrapDispatchError::unsupported_svc: return "unsupported_svc";
    case MachTrapDispatchError::not_mach_trap: return "not_mach_trap";
    case MachTrapDispatchError::unsupported_trap: return "unsupported_trap";
    case MachTrapDispatchError::port_namespace_exhausted: return "port_namespace_exhausted";
    case MachTrapDispatchError::host_contract_violation: return "host_contract_violation";
    case MachTrapDispatchError::host_clock_failure: return "host_clock_failure";
    case MachTrapDispatchError::host_wait_failure: return "host_wait_failure";
    case MachTrapDispatchError::wait_budget_exhausted: return "wait_budget_exhausted";
    }
    return "unknown";
}

} // namespace macosarm
