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
#include <iterator>
#include <limits>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace macosarm {
namespace {

// The rehost models one main thread per context. Give independently created
// contexts distinct POSIX process IDs without exposing host process identity.
// Retire the namespace instead of wrapping into a recycled pid.
std::atomic<std::uint64_t> next_synthetic_process_id{
    MachContext::kFirstSyntheticProcessId};
std::atomic<std::uint64_t> next_activity_id{1};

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

// XNU VM_FLAGS_ALIAS_MASK is an accounting tag, including VM_MEMORY_DYLD.
// It does not affect placement or access permissions.
constexpr std::uint32_t kMachVmAliasMask = 0xff000000U;
// XNU ANON_MAX_PAGES: a purgeable allocation has to fit in a single object.
constexpr std::uint64_t kMaxPurgeableBytes = UINT32_MAX * GuestAddressSpace::kPageSize;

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

    const auto flags = static_cast<std::uint32_t>(state.x[3]);
    if ((flags & ~(kMachVmAliasMask | kMachVmFlagsAnywhere | kMachVmFlagsPurgable)) != 0 ||
        ((flags & kMachVmFlagsPurgable) && *rounded_size > kMaxPurgeableBytes)) {
        return guest_mach_return(state, trap_number, kMachKernInvalidArgument);
    }

    std::uint64_t base = 0;
    if ((flags & kMachVmFlagsAnywhere) != 0) {
        const auto candidate = address_space.find_free_range(MachContext::kVmAnywhereBase, *rounded_size);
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
    if (flags & kMachVmFlagsPurgable) (void)address_space.mark_purgeable(base);

    return guest_mach_return(state, trap_number, kMachKernSuccess);
}

struct AnonymousMachMapping {
    std::uint64_t base;
    std::uint64_t size;
    std::uint32_t status;
};

constexpr std::uint32_t kMachVmFlagsPermanent = 0x0080U;
constexpr std::uint32_t kMachVmFlagsOverwrite = 0x4000U;
constexpr std::uint32_t kMapMemNamedCreate = 0x020000U;
constexpr std::uint32_t kMachVmProtNoChange = 0x08U;
constexpr std::uint32_t kMachVmProtCopy = 0x10U;
constexpr std::uint32_t kMachVmProtIsMask = 0x40U;
constexpr std::uint32_t kMachVmProtAllowedBits =
    kMachVmProtMask | kMachVmProtNoChange | kMachVmProtCopy | kMachVmProtIsMask;

[[nodiscard]] std::uint32_t encode_vm_protection(Protection p) noexcept {
    std::uint32_t b = 0U;
    if (has_protection(p, Protection::read)) b |= kMachVmProtRead;
    if (has_protection(p, Protection::write)) b |= kMachVmProtWrite;
    if (has_protection(p, Protection::execute)) b |= kMachVmProtExecute;
    return b;
}

class SharedMemoryEntryBacking final : public MemoryBacking {
public:
    explicit SharedMemoryEntryBacking(std::size_t size) : bytes_(size, std::byte{0}) {}

    [[nodiscard]] VmResult probe(std::uint64_t offset, std::uint64_t size, bool) const noexcept override {
        if (offset > bytes_.size() || size > bytes_.size() - offset) return {VmError::backing_unavailable};
        return {};
    }

    [[nodiscard]] VmResult read(std::uint64_t offset, std::span<std::byte> out) const noexcept override {
        if (offset > bytes_.size() || out.size() > bytes_.size() - offset) return {VmError::backing_unavailable};
        std::copy_n(bytes_.data() + offset, out.size(), out.data());
        return {};
    }

    [[nodiscard]] VmResult write(std::uint64_t offset, std::span<const std::byte> bytes) noexcept override {
        if (offset > bytes_.size() || bytes.size() > bytes_.size() - offset) return {VmError::backing_unavailable};
        std::copy_n(bytes.data(), bytes.size(), bytes_.data() + offset);
        return {};
    }

    [[nodiscard]] VmResult sync(std::uint64_t, std::uint64_t, bool, bool) noexcept override {
        return {};
    }

    [[nodiscard]] std::size_t size() const noexcept { return bytes_.size(); }

private:
    std::vector<std::byte> bytes_;
};

[[nodiscard]] std::uint32_t promote_range_to_shared_backing(
    GuestAddressSpace& address_space,
    std::uint64_t base,
    std::uint64_t size,
    std::shared_ptr<MemoryBacking>& out_backing,
    std::uint64_t& out_backing_offset,
    std::uint32_t& out_cur_prot,
    std::uint32_t& out_max_prot) {
    constexpr auto page_mask = GuestAddressSpace::kPageSize - 1U;
    if (size == 0U || (base & page_mask) != 0U || (size & page_mask) != 0U ||
        size > UINT64_MAX - base || size > 256ULL * 1024ULL * 1024ULL) {
        return kMachKernInvalidArgument;
    }
    if (!address_space.probe_mapped(base, size)) return kMachKernInvalidAddress;

    const std::uint64_t end = base + size;
    const auto all_maps = address_space.mappings();
    std::uint32_t cur_mask = kMachVmProtMask;
    std::uint32_t max_mask = kMachVmProtMask;
    bool found_any = false;
    for (const auto& m : all_maps) {
        const std::uint64_t m_end = m.base + m.size;
        if (m_end <= base || m.base >= end) continue;
        // Promotion would detach a purgeable object from its queue and turn
        // its pages into permanently retained shared bytes.
        if (m.purgeable || m.private_file != nullptr || has_protection(m.protection, Protection::execute)) {
            return kMachKernInvalidArgument;
        }
        found_any = true;
        cur_mask &= encode_vm_protection(m.protection);
        max_mask &= encode_vm_protection(m.maximum_protection);
        if (m.base <= base && m_end >= end && m.backing != nullptr) {
            out_backing = m.backing;
            out_backing_offset = m.backing_offset + (base - m.base);
            out_cur_prot = cur_mask & ~kMachVmProtExecute;
            out_max_prot = (max_mask & ~kMachVmProtExecute) | out_cur_prot;
            return kMachKernSuccess;
        }
    }
    if (!found_any) return kMachKernInvalidAddress;

    std::vector<std::byte> snapshot(static_cast<std::size_t>(size), std::byte{0});
    if (!address_space.read(base, snapshot)) return kMachKernProtectionFailure;
    auto shared = std::make_shared<SharedMemoryEntryBacking>(static_cast<std::size_t>(size));
    if (!shared->write(0U, snapshot)) return kMachKernResourceShortage;

    GuestAddressSpace prepared;
    for (const auto& m : all_maps) {
        const std::uint64_t m_end = m.base + m.size;
        if (m_end <= base || m.base >= end) continue;
        const std::uint64_t seg_start = std::max(base, m.base);
        const std::uint64_t seg_end = std::min(end, m_end);
        const std::uint32_t seg_cur = encode_vm_protection(m.protection) & ~kMachVmProtExecute;
        const std::uint32_t seg_max = (encode_vm_protection(m.maximum_protection) & ~kMachVmProtExecute) | seg_cur;
        if (!prepared.map_backed(seg_start, seg_end - seg_start,
                                 decode_vm_protection(seg_cur), decode_vm_protection(seg_max),
                                 shared, seg_start - base)) {
            return kMachKernResourceShortage;
        }
    }
    if (!address_space.install_range(base, size, std::move(prepared), true)) {
        return kMachKernResourceShortage;
    }
    out_backing = std::move(shared);
    out_backing_offset = 0U;
    out_cur_prot = cur_mask & ~kMachVmProtExecute;
    out_max_prot = (max_mask & ~kMachVmProtExecute) | out_cur_prot;
    return kMachKernSuccess;
}

[[nodiscard]] std::uint32_t apply_purgable_control(
    GuestAddressSpace& address_space,
    std::uint64_t address,
    std::uint32_t control,
    std::uint32_t& state_in_out) noexcept {
    if (control == 2U) { // VM_PURGABLE_PURGE_ALL
        address_space.purge_volatile_memory();
        return kMachKernSuccess;
    }
    if (control > 1U) return kMachKernInvalidArgument; // SET_STATE_FROM_KERNEL is not a user control.
    std::optional<PurgeableObject> requested;
    if (control == 0U) {
        // mach/vm_purgable.h: queue selection and debug/aging bits are input only.
        constexpr std::uint32_t allowed = 0x3U | 0x70U | 0x700U | 0x3000U | 0x10000U;
        const auto state = state_in_out & 3U;
        if ((state_in_out & ~allowed) || state == 3U) return kMachKernInvalidArgument;
        const auto group = (state_in_out >> 8) & 7U;
        const auto queue = (state_in_out & 0x20U) ? 8U : ((state_in_out & 0x40U) ? 9U : 0U) + group;
        requested = PurgeableObject{static_cast<PurgeableState>(state), static_cast<std::uint8_t>(queue),
                                    (state_in_out & 0x1000U) != 0, (state_in_out & 0x2000U) != 0};
    }
    PurgeableState previous{};
    const auto result = address_space.purgeable_control(address, requested, previous);
    if (result.error == VmError::unmapped) return kMachKernInvalidAddress;
    if (result.error == VmError::protection) return kMachKernProtectionFailure;
    if (!result) return kMachKernInvalidArgument;
    state_in_out = static_cast<std::uint32_t>(previous);
    return kMachKernSuccess;
}

[[nodiscard]] AnonymousMachMapping map_backed_mach_range(GuestAddressSpace& address_space,
    std::uint64_t hint, std::uint64_t raw_size, std::uint64_t alignment_mask, std::uint32_t flags,
    std::uint32_t raw_protection, std::uint32_t maximum,
    std::shared_ptr<MemoryBacking> backing, std::uint64_t backing_offset) {
    constexpr auto page_mask = GuestAddressSpace::kPageSize - 1;
    const auto size = round_up_guest_page(raw_size);
    const auto mask = alignment_mask | page_mask;
    const bool overwrite = (flags & kMachVmFlagsOverwrite) != 0;
    const bool anywhere = (flags & kMachVmFlagsAnywhere) != 0;
    constexpr std::uint32_t kAllowedMapFlags =
        kMachVmAliasMask | kMachVmFlagsAnywhere | kMachVmFlagsPermanent | kMachVmFlagsOverwrite;
    if (!size || !backing || (backing_offset & page_mask) != 0 ||
        mask == UINT64_MAX || (mask & (mask + 1)) != 0 ||
        (flags & ~kAllowedMapFlags) != 0 || (overwrite && anywhere) ||
        (maximum & ~kMachVmProtMask) != 0 || (raw_protection & ~maximum) != 0) {
        return {0, 0, kMachKernInvalidArgument};
    }

    auto base = hint & ~page_mask;
    if (anywhere) {
        const auto candidate = address_space.find_free_range(
            std::max(base, MachContext::kVmAnywhereBase), *size, mask + 1);
        if (!candidate) return {0, 0, kMachKernNoSpace};
        base = *candidate;
    } else if ((base & mask) != 0) {
        return {0, 0, kMachKernNoSpace};
    }

    const auto initial = decode_vm_protection(raw_protection & ~kMachVmProtExecute);
    const auto max_protection = decode_vm_protection(maximum & ~kMachVmProtExecute);
    VmResult mapped;
    if (overwrite) {
        if (*size > UINT64_MAX - base) return {0, 0, kMachKernNoSpace};
        GuestAddressSpace prepared;
        mapped = prepared.map_backed(base, *size, initial, max_protection, std::move(backing), backing_offset);
        if (mapped) mapped = address_space.install_range(base, *size, std::move(prepared), true);
    } else {
        mapped = address_space.map_backed(base, *size, initial, max_protection, std::move(backing), backing_offset);
    }
    if (!mapped) {
        const auto error = mapped.error == VmError::overlap || mapped.error == VmError::address_overflow
            ? kMachKernNoSpace : kMachKernResourceShortage;
        return {0, 0, error};
    }
    return {base, *size, kMachKernSuccess};
}

[[nodiscard]] AnonymousMachMapping map_anonymous_mach_range(GuestAddressSpace& address_space,
    std::uint64_t hint, std::uint64_t raw_size, std::uint64_t alignment_mask, std::uint32_t flags,
    std::uint32_t raw_protection, std::uint32_t maximum, std::optional<std::uint64_t> output = std::nullopt) {
    constexpr auto page_mask = GuestAddressSpace::kPageSize - 1;
    const auto size = round_up_guest_page(raw_size);
    const auto mask = alignment_mask | page_mask;
    const bool overwrite = (flags & kMachVmFlagsOverwrite) != 0;
    const bool anywhere = (flags & kMachVmFlagsAnywhere) != 0;
    constexpr std::uint32_t kAllowedMapFlags =
        kMachVmAliasMask | kMachVmFlagsAnywhere | kMachVmFlagsPurgable | kMachVmFlagsPermanent | kMachVmFlagsOverwrite;
    if (!size || mask == UINT64_MAX || (mask & (mask + 1)) != 0 ||
        ((flags & kMachVmFlagsPurgable) && *size > kMaxPurgeableBytes) ||
        (flags & ~kAllowedMapFlags) != 0 || (overwrite && anywhere) ||
        (maximum & ~kMachVmProtMask) != 0 || (raw_protection & ~maximum) != 0) {
        return {0, 0, kMachKernInvalidArgument};
    }

    auto base = hint & ~page_mask;
    if (anywhere) {
        const auto candidate = address_space.find_free_range(
            std::max(base, MachContext::kVmAnywhereBase), *size, mask + 1);
        if (!candidate) return {0, 0, kMachKernNoSpace};
        base = *candidate;
    } else if ((base & mask) != 0) {
        return {0, 0, kMachKernNoSpace};
    }

    const auto initial = decode_vm_protection(raw_protection);
    const auto max_protection = decode_vm_protection(maximum);
    VmResult mapped;
    if (overwrite) {
        if (*size > UINT64_MAX - base) return {0, 0, kMachKernNoSpace};
        if (output && *output < base + *size && base < *output + sizeof(std::uint64_t)) {
            return {0, 0, kMachKernInvalidAddress};
        }
        GuestAddressSpace prepared;
        mapped = prepared.map(base, *size, initial, max_protection);
        if (mapped) mapped = address_space.install_range(base, *size, std::move(prepared), true);
    } else {
        mapped = address_space.map(base, *size, initial, max_protection);
    }
    if (!mapped) {
        const auto error = mapped.error == VmError::overlap || mapped.error == VmError::address_overflow
            ? kMachKernNoSpace : kMachKernResourceShortage;
        return {0, 0, error};
    }
    return {base, *size, kMachKernSuccess};
}

[[nodiscard]] MachTrapDispatchResult dispatch_vm_map(
    CpuState& state, GuestAddressSpace& address_space, const MachContext& context) {
    constexpr auto trap = kMachTrapVmMap;
    if (!valid_task_target(state, context)) {
        return guest_mach_return(state, trap, kMachSendInvalidDest);
    }
    const auto output = state.x[1];
    std::uint64_t hint{};
    if (!read_guest_u64(address_space, output, hint) || !address_space.probe_write(output, sizeof(hint))) {
        return guest_mach_return(state, trap, kMachKernInvalidAddress);
    }
    const auto flags = static_cast<std::uint32_t>(state.x[4]);
    // Overwrite can remove existing pages. Materialize copyout on the
    // caller-owned memory before making a destructive replacement.
    if ((flags & kMachVmFlagsOverwrite) != 0 &&
        (address_space.backing_at(output) || address_space.backing_at(output + sizeof(hint) - 1) ||
         !write_guest_u64(address_space, output, hint))) {
        return guest_mach_return(state, trap, kMachKernInvalidAddress);
    }
    const auto mapped = map_anonymous_mach_range(address_space, hint, state.x[2], state.x[3], flags,
        static_cast<std::uint32_t>(state.x[5]), kMachVmProtMask, output);
    if (mapped.status != kMachKernSuccess) return guest_mach_return(state, trap, mapped.status);
    if (!write_guest_u64(address_space, output, mapped.base)) {
        (void)address_space.unmap(mapped.base, mapped.size);
        return guest_mach_return(state, trap, kMachKernInvalidAddress);
    }
    if (flags & kMachVmFlagsPurgable) (void)address_space.mark_purgeable(mapped.base);
    return guest_mach_return(state, trap, kMachKernSuccess);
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

    const VmResult result = address_space.unmap_range(address, *rounded_size);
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
    constexpr std::uint32_t copy = 0x10U; // VM_PROT_COPY

    if (!rounded_size.has_value() ||
        (address % GuestAddressSpace::kPageSize) != 0 ||
        raw_protection > std::numeric_limits<std::uint32_t>::max() ||
        (static_cast<std::uint32_t>(raw_protection) & ~(kMachVmProtMask | copy)) != 0) {
        return guest_mach_return(state, trap_number, kMachKernInvalidArgument);
    }

    const Protection protection = decode_vm_protection(static_cast<std::uint32_t>(raw_protection));
    const bool make_private = (raw_protection & copy) != 0;
    VmResult result{};
    if (set_maximum != 0) {
        if (make_private) {
            // VM_PROT_COPY on set_maximum isn't used for permanent freeze; handle defensively.
            result = address_space.protect_range(address, *rounded_size, protection, true);
            if (result) result = address_space.restrict_maximum_protection_range(address, *rounded_size, protection, true);
        } else {
            result = address_space.restrict_maximum_protection_range(address, *rounded_size, protection, true);
        }
    } else {
        result = make_private ? address_space.protect_range(address, *rounded_size, protection, true)
                              : address_space.protect(address, *rounded_size, protection);
        if (result.error == VmError::not_exact_mapping) {
            result = address_space.protect_range(address, *rounded_size, protection);
        }
    }
    if (!result) {
        return guest_mach_return(state, trap_number,
            result.error == VmError::protection
                ? kMachKernProtectionFailure : kMachKernInvalidAddress);
    }
    return guest_mach_return(state, trap_number, kMachKernSuccess);
}

constexpr std::size_t kHostInfoRequestSize = 40U;
constexpr std::uint32_t kHostInfoMessageId = 200U;
constexpr std::uint32_t kHostKernelVersionMessageId = 201U;
constexpr std::uint32_t kHostPageSizeMessageId = 202U;
constexpr std::uint32_t kHostProcessorInfoMessageId = 204U; // 0x00cc -> reply 0x0130 (complex OOL)
constexpr std::uint32_t kHostGetIoMainMessageId = 205U;
constexpr std::uint32_t kHostGetClockServiceMessageId = 206U;
constexpr std::uint32_t kHostStatisticsMessageId = 216U;    // 0x00d8 -> reply 0x013c
constexpr std::uint32_t kHostRequestNotificationMessageId = 217U;
constexpr std::uint32_t kHostStatistics64MessageId = 219U;  // 0x00db -> reply 0x013f
constexpr std::uint32_t kHostGetAtmDiagnosticFlagMessageId = 226U;
constexpr std::uint32_t kHostGetMultiuserConfigFlagsMessageId = 229U;
constexpr std::uint32_t kHostCheckMultiuserModeMessageId = 230U;
constexpr std::uint32_t kHostGetBootInfoMessageId = 400U;   // 0x0190 -> reply 0x01f4
constexpr std::uint32_t kClockGetTimeMessageId = 1000U;
constexpr std::uint32_t kClockGetAttributesMessageId = 1001U;
constexpr std::uint32_t kTaskThreadsMessageId = 3402U; // 0x0d4a -> reply 0x0dae (complex OOL ports)
constexpr std::uint32_t kPortsRegisterMessageId = 3403U;
constexpr std::uint32_t kPortsLookupMessageId = 3404U;
constexpr std::uint32_t kTaskInfoMessageId = 3405U;
constexpr std::uint32_t kTaskAbsoluteTimeInfoFlavor = 1U;
constexpr std::uint32_t kTaskEventsInfoFlavor = 2U;
constexpr std::uint32_t kTaskThreadTimesInfoFlavor = 3U;
constexpr std::uint32_t kTaskBasicInfo32Flavor = 4U;
constexpr std::uint32_t kTaskBasicInfoLegacyFlavor = 5U;
constexpr std::uint32_t kTaskBasicPeakFlavor = 6U;
constexpr std::uint32_t kTaskSecurityTokenFlavor = 13U;
constexpr std::uint32_t kTaskAuditTokenFlavor = 15U;
constexpr std::uint32_t kTaskAffinityTagInfoFlavor = 16U;
constexpr std::uint32_t kTaskDyldInfoFlavor = 17U;
constexpr std::uint32_t kTaskBasicInfo64Flavor = 18U; // ARM64 TASK_BASIC_INFO_64_2
constexpr std::uint32_t kTaskExtmodInfoFlavor = 19U;
constexpr std::uint32_t kMachTaskBasicInfoFlavor = 20U;
constexpr std::uint32_t kTaskPowerInfoFlavor = 21U;
constexpr std::uint32_t kTaskPowerInfoV2Flavor = 26U;
constexpr std::uint32_t kTaskVmInfoFlavor = 22U;
constexpr std::uint32_t kTaskVmInfoPurgeableFlavor = 23U;
constexpr std::uint32_t kTaskFlagsInfoFlavor = 28U;
constexpr std::uint32_t kTaskSuspendMessageId = 3407U;
constexpr std::uint32_t kTaskResumeMessageId = 3408U;
constexpr std::uint32_t kTaskGetSpecialPortMessageId = 3409U;
constexpr std::uint32_t kTaskSetSpecialPortMessageId = 3410U; // 0x0d52 -> reply 0x0db6 (complex port)
constexpr std::uint32_t kTaskSetExceptionPortsMessageId = 3413U;
constexpr std::uint32_t kTaskGetExceptionPortsMessageId = 3414U;
constexpr std::uint32_t kTaskSwapExceptionPortsMessageId = 3415U;
constexpr std::uint32_t kSemaphoreCreateMessageId = 3418U;
constexpr std::uint32_t kSemaphoreDestroyMessageId = 3419U;
constexpr std::uint32_t kEventlinkCreateMessageId = 716200U;
constexpr std::uint32_t kEventlinkDestroyMessageId = 716201U;
constexpr std::uint32_t kEventlinkAssociateMessageId = 716202U;
constexpr std::uint32_t kEventlinkDisassociateMessageId = 716203U;
constexpr std::uint32_t kTaskPolicySetMessageId = 3420U;
constexpr std::uint32_t kTaskPolicyGetMessageId = 3421U;
constexpr std::uint32_t kTaskSetPhysFootprintLimitMessageId = 3435U; // 0x0d6b -> reply 0x0dcf
constexpr std::uint32_t kTaskSuspend2MessageId = 3436U;              // 0x0d6c -> reply 0x0dd0 (complex port)
constexpr std::uint32_t kTaskResume2MessageId = 3437U;               // 0x0d6d -> reply 0x0dd1 (on token port)
constexpr std::uint32_t kTaskPurgableInfoMessageId = 3438U;          // 0x0d6e -> reply 0x0dd2
constexpr std::uint32_t kTaskGetMachVoucherMessageId = 3439U;        // 0x0d6f -> reply 0x0dd3 (complex port)
constexpr std::uint32_t kTaskSetMachVoucherMessageId = 3440U;        // 0x0d70 -> reply 0x0dd4 (complex req)
constexpr std::uint32_t kTaskSwapMachVoucherMessageId = 3441U;       // 0x0d71 -> reply 0x0dd5 (complex req+reply)
constexpr std::uint32_t kTaskInspectMessageId = 3451U;               // 0x0d7b -> reply 0x0ddf
constexpr std::uint32_t kTaskGetExcGuardBehaviorMessageId = 3452U;   // 0x0d7c -> reply 0x0de0
constexpr std::uint32_t kTaskSetExcGuardBehaviorMessageId = 3453U;   // 0x0d7d -> reply 0x0de1
constexpr std::uint32_t kMachTaskIsSelfMessageId = 3455U;            // 0x0d7f -> reply 0x0de3
constexpr std::uint32_t kTaskCreateIdentityTokenMessageId = 3457U;   // 0x0d81 -> reply 0x0de5 (complex port)
constexpr std::uint32_t kTaskIdentityTokenGetTaskPortMessageId = 3458U; // 0x0d82 -> reply 0x0de6 (on token port)
constexpr std::uint32_t kTaskRegisterHardenedExceptionHandlerMessageId = 3465U;
constexpr std::uint32_t kThreadGetStateMessageId = 3603U;      // 0x0e13 -> reply 0x0e77
constexpr std::uint32_t kThreadSetStateMessageId = 3604U;      // 0x0e14 -> reply 0x0e78
constexpr std::uint32_t kThreadSuspendMessageId = 3605U;       // 0x0e15 -> reply 0x0e79
constexpr std::uint32_t kThreadResumeMessageId = 3606U;        // 0x0e16 -> reply 0x0e7a
constexpr std::uint32_t kThreadAbortMessageId = 3607U;         // 0x0e17 -> reply 0x0e7b
constexpr std::uint32_t kThreadAbortSafelyMessageId = 3608U;   // 0x0e18 -> reply 0x0e7c
constexpr std::uint32_t kThreadDepressAbortMessageId = 3609U;  // 0x0e19 -> reply 0x0e7d
constexpr std::uint32_t kThreadGetSpecialPortMessageId = 3610U;// 0x0e1a -> reply 0x0e7e (complex port)
constexpr std::uint32_t kThreadSetSpecialPortMessageId = 3611U;// 0x0e1b -> reply 0x0e7f
constexpr std::uint32_t kThreadInfoMessageId = 3612U;          // 0x0e1c -> reply 0x0e80
constexpr std::uint32_t kThreadSetExceptionPortsMessageId = 3613U;
constexpr std::uint32_t kThreadGetExceptionPortsMessageId = 3614U;
constexpr std::uint32_t kThreadSwapExceptionPortsMessageId = 3615U;
constexpr std::uint32_t kThreadPolicyLegacyMessageId = 3616U;  // 0x0e20 -> reply 0x0e84
constexpr std::uint32_t kThreadPolicySetMessageId = 3617U;
constexpr std::uint32_t kThreadPolicyGetMessageId = 3618U;
constexpr std::uint32_t kThreadGetMachVoucherMessageId = 3625U;// 0x0e29 -> reply 0x0e8d (complex port)
constexpr std::uint32_t kThreadSetMachVoucherMessageId = 3626U;// 0x0e2a -> reply 0x0e8e (complex req)
constexpr std::uint32_t kThreadSwapMachVoucherMessageId = 3627U;// 0x0e2b -> reply 0x0e8f (complex req+reply)
constexpr std::uint32_t kThreadAdoptExceptionHandlerMessageId = 3631U;
constexpr std::uint32_t kVmAllocateMessageId = 4800U;        // 0x12c0 -> reply 0x1324
constexpr std::uint32_t kVmDeallocateMessageId = 4801U;      // 0x12c1 -> reply 0x1325
constexpr std::uint32_t kVmProtectMessageId = 4802U;         // 0x12c2 -> reply 0x1326
constexpr std::uint32_t kVmInheritMessageId = 4803U;         // 0x12c3 -> reply 0x1327
constexpr std::uint32_t kVmReadMessageId = 4804U;            // 0x12c4 -> reply 0x1328 (complex OOL)
constexpr std::uint32_t kVmReadListMessageId = 4805U;        // 0x12c5 -> reply 0x1329
constexpr std::uint32_t kVmWriteMessageId = 4806U;           // 0x12c6 -> reply 0x132a (complex OOL req)
constexpr std::uint32_t kVmCopyMessageId = 4807U;            // 0x12c7 -> reply 0x132b
constexpr std::uint32_t kVmReadOverwriteMessageId = 4808U;   // 0x12c8 -> reply 0x132c
constexpr std::uint32_t kVmMsyncMessageId = 4809U;           // 0x12c9 -> reply 0x132d
constexpr std::uint32_t kVmBehaviorSetMessageId = 4810U;     // 0x12ca -> reply 0x132e
constexpr std::uint32_t kVmMapMessageId = 4811U;             // 0x12cb -> reply 0x132f
constexpr std::uint32_t kVmMachineAttributeMessageId = 4812U; // 0x12cc -> reply 0x1330
constexpr std::uint32_t kVmRemapMessageId = 4813U;           // 0x12cd -> reply 0x1331
constexpr std::uint32_t kVmPageQueryMessageId = 4814U;       // 0x12ce -> reply 0x1332
constexpr std::uint32_t kVmRegionRecurseMessageId = 4815U;   // 0x12cf -> reply 0x1333
constexpr std::uint32_t kVmRegionMessageId = 4816U;          // 0x12d0 -> reply 0x1334 (complex port)
constexpr std::uint32_t kVmMakeMemoryEntry64MessageId = 4817U; // 0x12d1 -> reply 0x1335
constexpr std::uint32_t kVmPurgableControlMessageId = 4818U;   // 0x12d2 -> reply 0x1336
constexpr std::uint32_t kVmPageInfoMessageId = 4819U;          // 0x12d3 -> reply 0x1337
constexpr std::uint32_t kVmPageRangeQueryMessageId = 4820U;    // 0x12d4 -> reply 0x1338
constexpr std::uint32_t kVmRemapNewMessageId = 4821U;          // 0x12d5 -> reply 0x1339
constexpr std::uint32_t kPortNamesMessageId = 3200U;
constexpr std::uint32_t kPortTypeMessageId = 3201U;
// XNU mach_port.defs skips 3202 (obsolete mach_port_rename) and 3225.
constexpr std::uint32_t kPortAllocateNameMessageId = 3203U;
constexpr std::uint32_t kPortAllocateMessageId = 3204U;
constexpr std::uint32_t kPortDestroyMessageId = 3205U;
constexpr std::uint32_t kPortDeallocateMessageId = 3206U;
constexpr std::uint32_t kPortGetRefsMessageId = 3207U;
constexpr std::uint32_t kPortModRefsMessageId = 3208U;
constexpr std::uint32_t kPortPeekMessageId = 3209U;
constexpr std::uint32_t kPortSetMakeSendCountMessageId = 3210U;
constexpr std::uint32_t kPortGetSetStatusMessageId = 3211U;
constexpr std::uint32_t kPortMoveMemberMessageId = 3212U;
constexpr std::uint32_t kPortRequestNotificationMessageId = 3213U;
constexpr std::uint32_t kPortInsertRightMessageId = 3214U;
constexpr std::uint32_t kPortExtractRightMessageId = 3215U;
constexpr std::uint32_t kPortSetSeqnoMessageId = 3216U;
constexpr std::uint32_t kPortGetAttributesMessageId = 3217U;
constexpr std::uint32_t kPortSetAttributesMessageId = 3218U;
constexpr std::uint32_t kPortAllocateQosMessageId = 3219U;
constexpr std::uint32_t kPortAllocateFullMessageId = 3220U;
constexpr std::uint32_t kPortLimitsInfoFlavor = 1U;
constexpr std::uint32_t kPortReceiveStatusFlavor = 2U;
constexpr std::uint32_t kPortDnrequestsSizeFlavor = 3U;
constexpr std::uint32_t kPortTempOwnerFlavor = 4U;
constexpr std::uint32_t kPortImportanceFlavor = 5U;
constexpr std::uint32_t kPortDenapFlavor = 6U;
constexpr std::uint32_t kPortExtendedInfoFlavor = 7U;
constexpr std::uint32_t kPortGuardInfoFlavor = 8U;
constexpr std::uint32_t kPortServiceThrottledFlavor = 9U;
constexpr std::uint32_t kPortReceiveStatusCount = 10U;
constexpr std::uint32_t kPortExtendedInfoCount = kPortReceiveStatusCount + 1U + 6U;
constexpr std::uint32_t kPortInfoMaxCount = 17U;
static_assert(kPortExtendedInfoCount == kPortInfoMaxCount);
constexpr std::uint32_t kTaskSetPortSpaceMessageId = 3221U;
constexpr std::uint32_t kPortGetSrightsMessageId = 3222U;
constexpr std::uint32_t kPortSpaceInfoMessageId = 3223U;
constexpr std::uint32_t kPortDnrequestInfoMessageId = 3224U;
constexpr std::uint32_t kPortInsertMemberMessageId = 3226U;
constexpr std::uint32_t kPortExtractMemberMessageId = 3227U;
constexpr std::uint32_t kPortGetContextMessageId = 3228U;
constexpr std::uint32_t kPortSetContextMessageId = 3229U;
constexpr std::uint32_t kPortKobjectMessageId = 3230U;
constexpr std::uint32_t kPortConstructMessageId = 3231U;
constexpr std::uint32_t kPortDestructMessageId = 3232U;
constexpr std::uint32_t kPortGuardMessageId = 3233U;
constexpr std::uint32_t kPortUnguardMessageId = 3234U;
constexpr std::uint32_t kPortSpaceBasicInfoMessageId = 3235U;
constexpr std::uint32_t kPortResetSpecialReplyLinkMessageId = 3236U;
constexpr std::uint32_t kPortGuardWithFlagsMessageId = 3237U;
constexpr std::uint32_t kPortSwapGuardMessageId = 3238U;
constexpr std::uint32_t kPortKobjectDescriptionMessageId = 3239U;
constexpr std::uint32_t kPortIsConnectionForServiceMessageId = 3240U; // 0xca8
constexpr std::uint32_t kPortGetServicePortInfoMessageId = 3241U;
constexpr std::uint32_t kPortAssertAttributesMessageId = 3242U;
constexpr std::uint32_t kHostBasicInfoFlavor = 1U;
constexpr std::uint32_t kHostSchedInfoFlavor = 3U;
constexpr std::uint32_t kHostPriorityInfoFlavor = 5U;
constexpr std::uint32_t kHostSemaphoreTrapsFlavor = 7U;
constexpr std::uint32_t kHostMachMsgTrapFlavor = 8U;
constexpr std::uint32_t kHostCanHasDebuggerFlavor = 11U;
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

// The fast trap and MIG use the same host-independent mach_port_info_t words.
// Only MIG has an in-flight send-once right for the current RPC's reply port.
[[nodiscard]] MachPortResult port_attributes(const MachContext& context, std::uint32_t name,
    std::uint32_t flavor, std::uint32_t capacity, std::array<std::uint32_t, kPortInfoMaxCount>& values,
    std::uint32_t reply_port = 0) noexcept {
    if (flavor == kPortLimitsInfoFlavor || flavor == kPortDnrequestsSizeFlavor) {
        if (!capacity) return {kMachKernFailure};
        if (!name || name == kMachPortDead) return {0, flavor == kPortLimitsInfoFlavor ? 0U : 1U};
        if (flavor == kPortLimitsInfoFlavor) {
            const auto limit = context.port_queue_limit(name);
            values[0] = limit.value;
            return {limit.result, 1};
        }
        std::uint32_t used = 0;
        return {context.port_dnrequest_info(name, values[0], used), 1};
    }
    if (flavor == kPortServiceThrottledFlavor) {
        if (!capacity) return {kMachKernFailure};
        const auto query = context.service_port_throttled(name);
        values[0] = query.value;
        return {query.result, 1};
    }
    if (flavor != kPortReceiveStatusFlavor && flavor != kPortExtendedInfoFlavor) return {kMachKernInvalidArgument};
    const auto count = flavor == kPortExtendedInfoFlavor ? kPortExtendedInfoCount : kPortReceiveStatusCount;
    if (capacity < count) return {kMachKernFailure};
    MachPortReceiveStatus status{};
    if (const auto error = context.port_receive_status(name, status)) return {error};
    if (name == reply_port) ++status.send_once_rights;
    values = {status.in_port_set, status.sequence, status.make_send_count, status.queue_limit,
        status.message_count, status.send_once_rights, status.has_send_rights,
        status.port_destroyed_requested, status.no_senders_requested, status.flags};
    return {0, count};
}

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

void write_ool_array_descriptor(std::span<std::byte> reply, const MachMessageOolMemory& array) {
    // The LP64 address is filled at receive time.
    reply[array.address_offset + 8] = std::byte{1}; // deallocate
    reply[array.address_offset + 9] = std::byte{1}; // MACH_MSG_VIRTUAL_COPY
    reply[array.address_offset + 11] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR
    write_u32_le(reply, array.address_offset + 12, static_cast<std::uint32_t>(array.bytes.size()));
}

// mach/host_info.h: capacities are in natural_t words. Return only a
// complete revision; the 32-bit and 64-bit forms order the purge fields differently.
[[nodiscard]] std::vector<std::uint32_t> host_vm_info(const GuestAddressSpace& vm,
    DarwinHostServices* host, std::uint32_t capacity, bool wide) {
    constexpr std::array narrow_counts{12U, 14U, 15U};
    constexpr std::array wide_counts{24U, 38U, 40U};
    const auto& counts = wide ? wide_counts : narrow_counts;
    const auto end = std::upper_bound(counts.begin(), counts.end(), capacity);
    if (end == counts.begin()) return {};
    std::vector<std::uint32_t> words(*std::prev(end));
    const auto narrow = [](std::uint64_t value) {
        return static_cast<std::uint32_t>(std::min<std::uint64_t>(value, UINT32_MAX));
    };
    const auto pages = darwin_machine::memory_pages(vm, host);
    words[0] = narrow(pages.free);
    words[1] = narrow(pages.active);
    words[2] = narrow(pages.inactive);
    words[3] = narrow(pages.wired);
    const auto& events = vm.page_events();
    if (wide) {
        const auto put = [&](std::size_t index, std::uint64_t value) {
            words[index] = static_cast<std::uint32_t>(value);
            words[index + 1] = static_cast<std::uint32_t>(value >> 32);
        };
        put(4, events.zero_fills);
        put(12, events.faults());
        put(14, events.cow_faults);
        put(20, events.purges);
        words[22] = narrow(vm.volatile_page_count());
        if (words.size() >= 38) words[35] = words[1]; // local materialized pages are internal
        // No guest compressor or swap: rev1 compression and rev2 swapped_count stay zero.
    } else {
        words[4] = narrow(events.zero_fills);
        words[8] = narrow(events.faults());
        words[9] = narrow(events.cow_faults);
        if (words.size() >= 14) {
            words[12] = narrow(vm.volatile_page_count());
            words[13] = narrow(events.purges);
        }
    }
    return words;
}

// XNU mach_host.defs (subsystem 200), mach_types.defs and host_info.h.
// Only simple LP64, little-endian COPY_SEND / MAKE_SEND_ONCE RPCs are modeled.
// The transport stages replies in the existing bounded receive queue, rather
// than writing guest request memory while dispatching the send half.
[[nodiscard]] ServiceRequestResult dispatch_host_request(
    const std::vector<std::byte>& request,
    MachContext& context,
    DarwinHostServices* host,
    const GuestAddressSpace& address_space) {

    try {
        const std::span<const std::byte> bytes{request};
        const bool complex = (read_u32_le(bytes, 0U) & kMachMsgBitsComplex) != 0U;
        if (const auto error = validate_service_header(bytes, context, complex); error != 0) return {error};
        const auto reply_port = read_u32_le(bytes, 12U);

        const auto id = read_u32_le(bytes, 20U);
        std::uint32_t result = kMachKernSuccess, count = 0;
        std::array<std::uint32_t, kHostBasicInfoCount> values{};
        bool page_size_reply = false;
        if (id == kHostInfoMessageId) {
            if (complex || request.size() != kHostInfoRequestSize ||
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
                case kHostSchedInfoFlavor:
                    if (capacity < 2U) result = kMachKernFailure;
                    else {
                        count = 2U;
                        values[0] = 10U; // min_timeout (ms)
                        values[1] = 10U; // min_quantum (ms)
                    }
                    break;
                case kHostSemaphoreTrapsFlavor:
                case kHostMachMsgTrapFlavor:
                    count = 0U;
                    break;
                case kHostCanHasDebuggerFlavor:
                    if (capacity < 1U) result = kMachKernFailure;
                    else {
                        count = 1U;
                        values[0] = 0U;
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
        } else if (id == kHostGetIoMainMessageId) {
            if (request.size() != kMachMsgHeaderSize) {
                result = kMigBadArguments;
            } else if (context.io_main_port() == 0U) {
                result = kMachKernFailure;
            } else {
                std::vector<std::byte> reply(40, std::byte{0});
                write_service_reply_header(reply, reply_port, id, true);
                write_u32_le(reply, 24, 1);
                write_u32_le(reply, 28, context.io_main_port());
                reply[38] = std::byte{17}; // MACH_MSG_TYPE_PORT_SEND
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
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
        } else if (id == kHostStatisticsMessageId || id == kHostStatistics64MessageId) {
            const std::uint32_t max_cap = (id == kHostStatistics64MessageId) ? 256U : 68U;
            if (complex || request.size() != 40U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const std::uint32_t flavor = read_u32_le(bytes, 32U);
                const std::uint32_t capacity = std::min(read_u32_le(bytes, 36U), max_cap);
                std::vector<std::uint32_t> stat_words;
                if (flavor == 1U /* HOST_LOAD_INFO */) {
                    if (capacity < 6U) result = kMachKernFailure;
                    else stat_words = {500U, 400U, 300U, 900U, 900U, 900U};
                } else if (flavor == 2U || (flavor == 4U && id == kHostStatistics64MessageId)) {
                    stat_words = host_vm_info(address_space, host, capacity, flavor == 4U);
                    if (stat_words.empty()) result = kMachKernFailure;
                } else if (flavor == 3U /* HOST_CPU_LOAD_INFO */) {
                    if (capacity < 4U) {
                        result = kMachKernFailure;
                    } else {
                        std::uint32_t ticks = 1000U;
                        if (host != nullptr) {
                            if (const auto t = host->monotonic_time(); t) {
                                ticks = static_cast<std::uint32_t>(1000U + (t.nanoseconds / 10000000ULL));
                            }
                        }
                        stat_words = {ticks, ticks / 4U, ticks * 8U, 0U}; // USER, SYSTEM, IDLE, NICE
                    }
                } else if (flavor == 5U /* HOST_EXTMOD_INFO64 */ && id == kHostStatistics64MessageId) {
                    if (capacity < 12U) result = kMachKernFailure;
                    else stat_words.assign(12U, 0U);
                } else if (flavor == 6U /* HOST_EXPIRED_TASK_INFO */) {
                    if (capacity < 12U) result = kMachKernFailure;
                    else stat_words.assign(capacity >= 26U ? 26U : 12U, 0U);
                } else if (flavor == 7U /* HOST_VM_COMPRESSOR_Q_LENS */ && id == kHostStatistics64MessageId) {
                    result = capacity < 17U ? kMachKernFailure : kMachKernNotSupported;
                } else {
                    result = kMachKernInvalidArgument;
                }
                if (result == kMachKernSuccess) {
                    std::vector<std::byte> reply(40U + stat_words.size() * 4U, std::byte{0});
                    write_service_reply_header(reply, reply_port, id);
                    std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                    write_u32_le(reply, 32U, kMachKernSuccess);
                    write_u32_le(reply, 36U, static_cast<std::uint32_t>(stat_words.size()));
                    for (std::size_t i = 0; i < stat_words.size(); ++i) {
                        write_u32_le(reply, 40U + i * 4U, stat_words[i]);
                    }
                    if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else if (id == kHostProcessorInfoMessageId) {
            if (request.size() != 36U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
                const std::uint32_t flavor = read_u32_le(bytes, 32U);
                const std::uint32_t ncpu = darwin_machine::cpu_count;
                std::vector<std::uint32_t> words;
                if (flavor == 1U /* PROCESSOR_BASIC_INFO */) {
                    words.reserve(static_cast<std::size_t>(ncpu) * 5U);
                    for (std::uint32_t i = 0; i < ncpu; ++i) {
                        words.push_back(darwin_machine::cpu_type);
                        words.push_back(darwin_machine::cpu_subtype);
                        words.push_back(1U);             // running
                        words.push_back(i);              // slot_num
                        words.push_back(i == 0U ? 1U : 0U); // is_master
                    }
                } else if (flavor == 2U /* PROCESSOR_CPU_LOAD_INFO */) {
                    words.reserve(static_cast<std::size_t>(ncpu) * 4U);
                    for (std::uint32_t i = 0; i < ncpu; ++i) {
                        words.push_back(1000U + i * 10U); // USER
                        words.push_back(250U);            // SYSTEM
                        words.push_back(50000U);          // IDLE
                        words.push_back(0U);              // NICE
                    }
                } else if (flavor == 4U /* PROCESSOR_TEMPERATURE */) {
                    words.assign(ncpu, 40U);
                } else {
                    result = kMachKernInvalidArgument;
                }
                if (result == kMachKernSuccess) {
                    std::vector<std::byte> ool(words.size() * 4U, std::byte{0});
                    for (std::size_t i = 0; i < words.size(); ++i) write_u32_le(ool, i * 4U, words[i]);
                    std::vector<std::byte> reply(60U, std::byte{0});
                    write_service_reply_header(reply, reply_port, id, true);
                    write_u32_le(reply, 24U, 1U); // 1 OOL descriptor
                    std::vector<MachMessageOolMemory> arrays;
                    arrays.push_back({std::move(ool), 28U});
                    write_ool_array_descriptor(reply, arrays.front());
                    std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 44);
                    write_u32_le(reply, 52U, ncpu);
                    write_u32_le(reply, 56U, static_cast<std::uint32_t>(words.size()));
                    if (!context.enqueue_ool_reply(reply_port, std::move(reply), std::move(arrays))) {
                        return {kMachSendNoBuffer};
                    }
                    return {};
                }
            }
        } else if (id == kHostKernelVersionMessageId) {
            if (complex || request.size() != kMachMsgHeaderSize) {
                result = kMigBadArguments;
            } else {
                constexpr std::string_view kVer = "Darwin Kernel Version 27.0.0: ARM64_T6020";
                const std::uint32_t str_len = static_cast<std::uint32_t>(kVer.size() + 1U);
                const std::uint32_t aligned_len = (str_len + 3U) & ~3U;
                std::vector<std::byte> reply(44U + aligned_len, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32U, kMachKernSuccess);
                write_u32_le(reply, 36U, 0U);      // kernel_versionOffset
                write_u32_le(reply, 40U, str_len); // kernel_versionCnt
                for (std::size_t i = 0; i < kVer.size(); ++i) {
                    reply[44U + i] = static_cast<std::byte>(static_cast<unsigned char>(kVer[i]));
                }
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
        } else if (id == kHostRequestNotificationMessageId) {
            if (!complex || request.size() != 52U || read_u32_le(bytes, 24U) != 1U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) {
                result = kMigBadArguments;
            } else {
                std::vector<std::byte> reply(36U, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32U, kMachKernSuccess);
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
        } else if (id == kHostGetAtmDiagnosticFlagMessageId ||
                   id == kHostGetMultiuserConfigFlagsMessageId ||
                   id == kHostCheckMultiuserModeMessageId) {
            if (complex || request.size() != kMachMsgHeaderSize) {
                result = kMigBadArguments;
            } else {
                std::vector<std::byte> reply(40U, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32U, kMachKernSuccess);
                write_u32_le(reply, 36U, 0U);
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
        } else if (id == kHostGetBootInfoMessageId) {
            if (request.size() != kMachMsgHeaderSize) {
                result = kMigBadArguments;
            } else {
                constexpr std::string_view kBootInfo = "macOS 27 (mac-os-arm)";
                const std::uint32_t str_len = static_cast<std::uint32_t>(kBootInfo.size() + 1U);
                const std::uint32_t aligned_len = (str_len + 3U) & ~3U;
                std::vector<std::byte> reply(44U + aligned_len, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32U, kMachKernSuccess);
                write_u32_le(reply, 36U, 0U);       // boot_infoOffset
                write_u32_le(reply, 40U, str_len);  // boot_infoCnt
                for (std::size_t i = 0; i < kBootInfo.size(); ++i) {
                    reply[44U + i] = static_cast<std::byte>(static_cast<unsigned char>(kBootInfo[i]));
                }
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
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
        if (id == kClockGetAttributesMessageId) {
            std::uint32_t attr_val = 0U;
            if (request.size() != 40U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto flavor = read_u32_le(bytes, 32U);
                const auto count = read_u32_le(bytes, 36U);
                if (count != 1U) {
                    result = kMachKernFailure;
                } else if (flavor == 1U /* CLOCK_GET_TIME_RES */) {
                    attr_val = static_cast<std::uint32_t>(kGuestCounterFrequency / 100U); // 10 ms per XNU clock_oldops.c
                } else if (flavor == 3U || flavor == 4U || flavor == 5U /* CLOCK_ALARM_CUR/MIN/MAXRES */) {
                    attr_val = (clock == 0U) ? static_cast<std::uint32_t>(kGuestCounterFrequency / 100U) : 0U;
                } else {
                    result = kMachKernInvalidValue;
                }
            }
            std::vector<std::byte> reply(result == 0 ? 44U : 36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, result);
            if (result == 0) {
                write_u32_le(reply, 36, 1U);
                write_u32_le(reply, 40, attr_val);
            }
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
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

// The Objective-C runtime reserves a writable data page followed by a copy
// of a dylib's read-only executable text. The source and the new view can
// share immutable backing, with independent mapping lifetimes.
[[nodiscard]] std::uint32_t prepare_text_remap(std::span<const std::byte> bytes,
    const MachContext& context, const GuestAddressSpace& memory, GuestAddressSpace& prepared,
    std::uint64_t& target, std::uint64_t& size) {
    const auto word = [&](std::size_t offset) { return read_u32_le(bytes, offset); };
    const auto wide = [&](std::size_t offset) { return word(offset) | (std::uint64_t{word(offset + 4)} << 32); };
    if (bytes.size() != 92 || !(word(0) & kMachMsgBitsComplex) || word(24) != 1 || word(32) != 0 ||
        word(36) != (kMachMsgTypeCopySend << 16) ||
        !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) return kMigBadArguments;
    target = wide(48);
    size = wide(56);
    const auto source = wide(76);
    constexpr auto page = GuestAddressSpace::kPageSize;
    if (word(28) != context.task_self_port() || wide(64) || word(72) != kMachVmFlagsOverwrite ||
        word(84) != 1 || word(88) > 2 || !size || (source | target | size) % page ||
        size > UINT64_MAX - source || size > UINT64_MAX - target ||
        (source < target + size && target < source + size)) return kMachKernInvalidArgument;
    if (size > 64ULL * 1024 * 1024) return kMachKernResourceShortage;
    if (!memory.probe_mapped(target, size) || !memory.probe_mapped(source, size)) return kMachKernInvalidAddress;
    constexpr auto rx = Protection::read | Protection::execute;
    std::shared_ptr<const std::byte> contents;
    for (const auto& mapping : memory.mappings()) {
        const auto end = mapping.base + mapping.size;
        if (mapping.base < target + size && target < end &&
            (mapping.source != MappingSource::anonymous || mapping.backing || !mapping.backing_available ||
             !has_protection(mapping.protection, Protection::write))) return kMachKernProtectionFailure;
        if (mapping.base <= source && end >= source + size && mapping.private_file &&
            mapping.protection == rx && mapping.maximum_protection == rx) {
            contents = {mapping.private_file, mapping.private_file.get() + (source - mapping.base)};
        }
    }
    if (!contents) return kMachKernProtectionFailure;
    for (auto address = source; address < source + size; address += page) {
        if (memory.page_status(address).copied) return kMachKernProtectionFailure;
    }
    return prepared.map_private_file(target, size, rx, rx, std::move(contents))
        ? kMachKernSuccess : kMachKernResourceShortage;
}

// XNU mach/task_info.h packs this record on four-byte boundaries. A caller
// can supply any capacity, but only complete revisions may be copied out.
[[nodiscard]] std::vector<std::uint32_t> task_vm_info(const GuestAddressSpace& vm, const MachContext& context,
    std::uint32_t requested, bool include_purgeable) {
    constexpr std::array revisions{36U, 38U, 42U, 84U, 86U, 87U, 89U, 93U};
    const auto end = std::upper_bound(revisions.begin(), revisions.end(), requested);
    if (end == revisions.begin()) return {};
    std::vector<std::uint32_t> words(*(end - 1));
    const auto wide = [&](std::size_t offset, std::uint64_t value) {
        if (offset + 1 >= words.size()) return;
        words[offset] = static_cast<std::uint32_t>(value);
        words[offset + 1] = static_cast<std::uint32_t>(value >> 32);
    };
    const auto current = vm.resident_bytes();
    const auto peak = vm.peak_resident_bytes();
    wide(0, vm.virtual_bytes());
    words[2] = static_cast<std::uint32_t>(vm.region_count());
    words[3] = GuestAddressSpace::kPageSize;
    wide(4, current);
    wide(6, peak);
    wide(12, current); // internal: materialized guest pages
    wide(14, peak);
    if (include_purgeable) {
        std::uint64_t resident = 0, allocated = 0;
        for (const auto& mapping : vm.mappings()) {
            if (!mapping.purgeable || mapping.purgeable->state != PurgeableState::volatile_memory) continue;
            allocated += mapping.size;
            resident += vm.resident_bytes_in(mapping);
        }
        wide(24, resident); // purgeable_volatile_pmap
        wide(26, resident);
        wide(28, allocated);
    }
    // No guest compressor: compressed, compressed_peak and lifetime stay zero.
    wide(36, current); // phys_footprint
    wide(38, 0);
    wide(40, 0x00007ffffe000000ULL); // same upper bound as the platform trap
    wide(42, peak);
    if (context.task_phys_footprint_limit_mb() > 0) {
        const auto limit = static_cast<std::uint64_t>(context.task_phys_footprint_limit_mb()) << 20;
        wide(84, limit > current ? limit - current : 0);
    }
    return words;
}

[[nodiscard]] ServiceRequestResult dispatch_task_request(
    const std::vector<std::byte>& request, MachContext& context, DarwinHostServices* host,
    GuestAddressSpace& address_space) {
    std::optional<std::uint32_t> reserved;
    std::optional<std::uint32_t> unpublished_port;
    try {
        const std::span<const std::byte> bytes{request};
        const bool complex = (read_u32_le(bytes, 0) & kMachMsgBitsComplex) != 0;
        if (const auto error = validate_service_header(bytes, context, complex); error != 0) return {error};
        const auto id = read_u32_le(bytes, 20), reply_port = read_u32_le(bytes, 12);
        if (id == kTaskThreadsMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            if (complex || bytes.size() != 24U) {
                std::vector<std::byte> reply(36U, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32, kMigBadArguments);
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
            auto ports = context.active_thread_ports();
            const auto count = static_cast<std::uint32_t>(ports.size());
            std::vector<std::byte> reply(56U, std::byte{0});
            write_service_reply_header(reply, reply_port, id, true);
            write_u32_le(reply, 24, 1U); // msgh_descriptor_count = 1
            // mach_msg_ool_ports_descriptor_t at offset 28 (16 bytes):
            // address[28..35] & deallocate/copy/disposition[36..38] populated on delivery.
            reply[38] = std::byte{kMachMsgTypeMoveSend}; // 0x11
            reply[39] = std::byte{2};                    // MACH_MSG_OOL_PORTS_DESCRIPTOR (0x02)
            write_u32_le(reply, 40, count);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 44);
            write_u32_le(reply, 52, count);
            if (!context.enqueue_ool_ports_reply(reply_port, std::move(reply), 28U, kMachMsgTypeMoveSend, std::move(ports))) {
                return {kMachSendNoBuffer};
            }
            return {};
        }
        if (id == kVmAllocateMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            std::uint64_t allocated_addr = 0U;
            if (!complex && bytes.size() == 52U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t req_addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint64_t req_sz = read_u32_le(bytes, 40) | (std::uint64_t{read_u32_le(bytes, 44)} << 32);
                const std::uint32_t flags = read_u32_le(bytes, 48);
                const auto rounded = round_up_guest_page(req_sz);
                if (!rounded || (flags & ~(kMachVmAliasMask | kMachVmFlagsAnywhere | kMachVmFlagsPurgable)) != 0U ||
                    ((flags & kMachVmFlagsPurgable) && *rounded > kMaxPurgeableBytes)) {
                    ret = kMachKernInvalidArgument;
                } else {
                    std::uint64_t base = req_addr;
                    if ((flags & kMachVmFlagsAnywhere) != 0U) {
                        const auto cand = address_space.find_free_range(MachContext::kVmAnywhereBase, *rounded);
                        if (!cand) ret = kMachKernNoSpace;
                        else { base = *cand; ret = kMachKernSuccess; }
                    } else if ((base % GuestAddressSpace::kPageSize) != 0U) {
                        ret = kMachKernInvalidArgument;
                    } else {
                        ret = kMachKernSuccess;
                    }
                    if (ret == kMachKernSuccess) {
                        const auto mr = address_space.map(base, *rounded, Protection::read | Protection::write);
                        if (!mr) ret = mr.error == VmError::overlap ? kMachKernNoSpace : kMachKernInvalidArgument;
                        else {
                            if (flags & kMachVmFlagsPurgable) (void)address_space.mark_purgeable(base);
                            allocated_addr = base;
                        }
                    }
                }
            }
            std::vector<std::byte> reply(ret == kMachKernSuccess ? 44U : 36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (ret == kMachKernSuccess) {
                write_u32_le(reply, 36, static_cast<std::uint32_t>(allocated_addr));
                write_u32_le(reply, 40, static_cast<std::uint32_t>(allocated_addr >> 32U));
            }
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmDeallocateMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            if (!complex && bytes.size() == 48U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint64_t sz = read_u32_le(bytes, 40) | (std::uint64_t{read_u32_le(bytes, 44)} << 32);
                const auto rounded = round_up_guest_page(sz);
                if (!rounded || (addr % GuestAddressSpace::kPageSize) != 0U) ret = kMachKernInvalidArgument;
                else ret = address_space.unmap_range(addr, *rounded) ? kMachKernSuccess : kMachKernInvalidAddress;
            }
            std::vector<std::byte> reply(36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmProtectMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            if (!complex && bytes.size() == 56U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint64_t sz = read_u32_le(bytes, 40) | (std::uint64_t{read_u32_le(bytes, 44)} << 32);
                const std::uint32_t set_max = read_u32_le(bytes, 48);
                const std::uint32_t raw_prot = read_u32_le(bytes, 52);
                constexpr std::uint32_t kCopy = 0x10U;
                const auto rounded = round_up_guest_page(sz);
                if (!rounded || (addr % GuestAddressSpace::kPageSize) != 0U || (raw_prot & ~(kMachVmProtMask | kCopy)) != 0U) {
                    ret = kMachKernInvalidArgument;
                } else {
                    const Protection prot = decode_vm_protection(raw_prot);
                    const bool make_priv = (raw_prot & kCopy) != 0U;
                    VmResult vr{};
                    if (set_max != 0U) {
                        if (make_priv) {
                            vr = address_space.protect_range(addr, *rounded, prot, true);
                            if (vr) vr = address_space.restrict_maximum_protection_range(addr, *rounded, prot, true);
                        } else {
                            vr = address_space.restrict_maximum_protection_range(addr, *rounded, prot, true);
                        }
                    } else {
                        vr = address_space.protect_range(addr, *rounded, prot, make_priv);
                    }
                    ret = vr ? kMachKernSuccess : (vr.error == VmError::protection ? kMachKernProtectionFailure : kMachKernInvalidAddress);
                }
            }
            std::vector<std::byte> reply(36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmReadListMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            constexpr std::size_t kEntries = 256U;
            constexpr std::size_t kListBytes = kEntries * 16U;
            std::uint32_t ret = kMigBadArguments;
            std::vector<std::byte> out_list;
            if (!complex && bytes.size() == 36U + kListBytes &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint32_t count = read_u32_le(bytes, 32U + kListBytes);
                if (count > kEntries) {
                    ret = kMachKernInvalidArgument;
                } else {
                    out_list.assign(bytes.begin() + 32, bytes.begin() + 32 + static_cast<std::ptrdiff_t>(kListBytes));
                    ret = kMachKernSuccess;
                    std::vector<std::pair<std::uint64_t, std::uint64_t>> mapped_copies;
                    for (std::uint32_t i = 0U; i < count; ++i) {
                        const std::size_t eoff = static_cast<std::size_t>(i) * 16U;
                        const std::uint64_t src_addr = read_u32_le(out_list, eoff) |
                            (std::uint64_t{read_u32_le(out_list, eoff + 4U)} << 32);
                        const std::uint64_t src_size = read_u32_le(out_list, eoff + 8U) |
                            (std::uint64_t{read_u32_le(out_list, eoff + 12U)} << 32);
                        if (src_size == 0U) {
                            write_u32_le(out_list, eoff, 0U);
                            write_u32_le(out_list, eoff + 4U, 0U);
                            continue;
                        }
                        if (src_size > 16U * 1024U * 1024U) { ret = kMachKernInvalidArgument; break; }
                        std::vector<std::byte> tmp(static_cast<std::size_t>(src_size));
                        if (!address_space.read(src_addr, tmp)) { ret = kMachKernInvalidAddress; break; }
                        const auto rounded = round_up_guest_page(src_size);
                        if (!rounded) { ret = kMachKernInvalidArgument; break; }
                        const auto dst = address_space.find_free_range(MachContext::kVmAnywhereBase, *rounded);
                        if (!dst || !address_space.map(*dst, *rounded, Protection::read | Protection::write) ||
                            !address_space.write(*dst, tmp)) {
                            ret = kMachKernNoSpace;
                            break;
                        }
                        mapped_copies.emplace_back(*dst, *rounded);
                        write_u32_le(out_list, eoff, static_cast<std::uint32_t>(*dst));
                        write_u32_le(out_list, eoff + 4U, static_cast<std::uint32_t>(*dst >> 32U));
                    }
                    if (ret != kMachKernSuccess) {
                        for (const auto& [da, ds] : mapped_copies) (void)address_space.unmap_range(da, ds);
                    }
                }
            }
            std::vector<std::byte> reply(ret == kMachKernSuccess ? 36U + kListBytes : 36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (ret == kMachKernSuccess) {
                std::copy(out_list.begin(), out_list.end(), reply.begin() + 36);
            }
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmInheritMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            if (!complex && bytes.size() == 52U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint64_t sz = read_u32_le(bytes, 40) | (std::uint64_t{read_u32_le(bytes, 44)} << 32);
                const std::uint32_t inh = read_u32_le(bytes, 48);
                if (inh > 2U) {
                    ret = kMachKernInvalidArgument;
                } else if (sz == 0U) {
                    ret = kMachKernSuccess;
                } else {
                    const std::uint64_t base = addr & ~(GuestAddressSpace::kPageSize - 1U);
                    const std::uint64_t end_off = (addr - base) + sz;
                    const auto rounded = round_up_guest_page(end_off);
                    if (!rounded) {
                        ret = kMachKernInvalidAddress;
                    } else {
                        const auto probed = address_space.probe_mapped(base, *rounded);
                        ret = probed ? kMachKernSuccess : kMachKernInvalidAddress;
                    }
                }
            }
            std::vector<std::byte> reply(36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmReadMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            std::vector<std::byte> read_bytes;
            if (!complex && bytes.size() == 48U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint64_t sz = read_u32_le(bytes, 40) | (std::uint64_t{read_u32_le(bytes, 44)} << 32);
                if (sz > 64ULL * 1024ULL * 1024ULL) {
                    ret = kMachKernInvalidArgument;
                } else {
                    read_bytes.resize(static_cast<std::size_t>(sz));
                    const auto r = (sz == 0U) ? VmResult{} : address_space.read(addr, read_bytes);
                    if (r) ret = kMachKernSuccess;
                    else if (r.error == VmError::protection) ret = kMachKernProtectionFailure;
                    else ret = kMachKernInvalidAddress;
                }
            }
            if (ret == kMachKernSuccess) {
                std::vector<std::byte> reply(56U, std::byte{0});
                write_service_reply_header(reply, reply_port, id, true);
                write_u32_le(reply, 24, 1U); // 1 OOL descriptor
                const auto cnt = static_cast<std::uint32_t>(read_bytes.size());
                std::vector<MachMessageOolMemory> arrays;
                arrays.push_back({std::move(read_bytes), 28U});
                write_ool_array_descriptor(reply, arrays.front());
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 44);
                write_u32_le(reply, 52, cnt);
                if (!context.enqueue_ool_reply(reply_port, std::move(reply), std::move(arrays))) return {kMachSendNoBuffer};
            } else {
                std::vector<std::byte> reply(36U, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32, ret);
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            }
            return {};
        }
        if (id == kVmWriteMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            if (complex && bytes.size() == 64U && read_u32_le(bytes, 24) == 1U &&
                bytes[39] == std::byte{1} && // MACH_MSG_OOL_DESCRIPTOR
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 44)) {
                const std::uint64_t src_addr = read_u32_le(bytes, 28) | (std::uint64_t{read_u32_le(bytes, 32)} << 32);
                const std::uint32_t ool_size = read_u32_le(bytes, 40);
                const std::uint64_t dst_addr = read_u32_le(bytes, 52) | (std::uint64_t{read_u32_le(bytes, 56)} << 32);
                const std::uint32_t data_cnt = read_u32_le(bytes, 60);
                if (ool_size != data_cnt || data_cnt > 64U * 1024U * 1024U) {
                    ret = kMachKernInvalidArgument;
                } else if (data_cnt == 0U) {
                    ret = kMachKernSuccess;
                } else {
                    std::vector<std::byte> tmp(data_cnt);
                    const auto rr = address_space.read(src_addr, tmp);
                    if (!rr) {
                        ret = (rr.error == VmError::protection) ? kMachKernProtectionFailure : kMachKernInvalidAddress;
                    } else {
                        const auto wr = address_space.write(dst_addr, tmp);
                        if (wr) ret = kMachKernSuccess;
                        else ret = (wr.error == VmError::protection) ? kMachKernProtectionFailure : kMachKernInvalidAddress;
                    }
                }
            }
            std::vector<std::byte> reply(36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmCopyMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            if (!complex && bytes.size() == 56U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t src_addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint64_t sz = read_u32_le(bytes, 40) | (std::uint64_t{read_u32_le(bytes, 44)} << 32);
                const std::uint64_t dst_addr = read_u32_le(bytes, 48) | (std::uint64_t{read_u32_le(bytes, 52)} << 32);
                if (sz > 64ULL * 1024ULL * 1024ULL) {
                    ret = kMachKernInvalidArgument;
                } else if (sz == 0U) {
                    ret = kMachKernSuccess;
                } else {
                    std::vector<std::byte> tmp(static_cast<std::size_t>(sz));
                    const auto rr = address_space.read(src_addr, tmp);
                    if (!rr) {
                        ret = (rr.error == VmError::protection) ? kMachKernProtectionFailure : kMachKernInvalidAddress;
                    } else {
                        const auto wr = address_space.write(dst_addr, tmp);
                        if (wr) ret = kMachKernSuccess;
                        else ret = (wr.error == VmError::protection) ? kMachKernProtectionFailure : kMachKernInvalidAddress;
                    }
                }
            }
            std::vector<std::byte> reply(36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmReadOverwriteMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            std::uint64_t out_size = 0U;
            if (!complex && bytes.size() == 56U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t src_addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint64_t sz = read_u32_le(bytes, 40) | (std::uint64_t{read_u32_le(bytes, 44)} << 32);
                const std::uint64_t dst_addr = read_u32_le(bytes, 48) | (std::uint64_t{read_u32_le(bytes, 52)} << 32);
                if (sz > 64ULL * 1024ULL * 1024ULL) {
                    ret = kMachKernInvalidArgument;
                } else if (sz == 0U) {
                    ret = kMachKernSuccess;
                    out_size = 0U;
                } else {
                    std::vector<std::byte> tmp(static_cast<std::size_t>(sz));
                    const auto rr = address_space.read(src_addr, tmp);
                    if (!rr) {
                        ret = (rr.error == VmError::protection) ? kMachKernProtectionFailure : kMachKernInvalidAddress;
                    } else {
                        const auto wr = address_space.write(dst_addr, tmp);
                        if (wr) {
                            ret = kMachKernSuccess;
                            out_size = sz;
                        } else {
                            ret = (wr.error == VmError::protection) ? kMachKernProtectionFailure : kMachKernInvalidAddress;
                        }
                    }
                }
            }
            std::vector<std::byte> reply(ret == kMachKernSuccess ? 44U : 36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (ret == kMachKernSuccess) {
                write_u32_le(reply, 36, static_cast<std::uint32_t>(out_size));
                write_u32_le(reply, 40, static_cast<std::uint32_t>(out_size >> 32));
            }
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmMsyncMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            if (!complex && bytes.size() == 52U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint64_t sz = read_u32_le(bytes, 40) | (std::uint64_t{read_u32_le(bytes, 44)} << 32);
                const std::uint32_t flags = read_u32_le(bytes, 48);
                if (sz == 0U) {
                    ret = kMachKernSuccess;
                } else {
                    const std::uint64_t base = addr & ~(GuestAddressSpace::kPageSize - 1U);
                    const auto rounded = round_up_guest_page((addr - base) + sz);
                    if (!rounded) {
                        ret = kMachKernInvalidAddress;
                    } else {
                        const auto sr = address_space.sync_range(base, *rounded, (flags & 2U) != 0U, (flags & 4U) != 0U);
                        ret = sr ? kMachKernSuccess : kMachKernInvalidAddress;
                    }
                }
            }
            std::vector<std::byte> reply(36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmBehaviorSetMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            if (!complex && bytes.size() == 52U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint64_t sz = read_u32_le(bytes, 40) | (std::uint64_t{read_u32_le(bytes, 44)} << 32);
                const std::uint32_t beh = read_u32_le(bytes, 48);
                std::optional<MemoryAdvice> adv;
                switch (beh) {
                case 0U: adv = MemoryAdvice::normal; break;
                case 1U: adv = MemoryAdvice::random; break;
                case 2U: case 3U: adv = MemoryAdvice::sequential; break;
                case 4U: adv = MemoryAdvice::will_need; break;
                case 5U: adv = MemoryAdvice::dont_need; break;
                case 6U: adv = MemoryAdvice::free; break;
                case 7U: adv = MemoryAdvice::zero; break;
                case 8U: adv = MemoryAdvice::reusable; break;
                case 9U: adv = MemoryAdvice::reuse; break;
                case 10U: adv = MemoryAdvice::can_reuse; break;
                case 11U: adv = MemoryAdvice::dont_need; break;
                default: break;
                }
                if (!adv) {
                    ret = kMachKernInvalidArgument;
                } else if (sz == 0U) {
                    ret = kMachKernSuccess;
                } else {
                    const std::uint64_t base = addr & ~(GuestAddressSpace::kPageSize - 1U);
                    const auto rounded = round_up_guest_page((addr - base) + sz);
                    if (!rounded) {
                        ret = kMachKernInvalidAddress;
                    } else {
                        const auto ar = address_space.advise_range(base, *rounded, *adv);
                        ret = ar ? kMachKernSuccess : kMachKernInvalidAddress;
                    }
                }
            }
            std::vector<std::byte> reply(36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmRegionMessageId || id == kVmRegionRecurseMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            const bool recurse = (id == kVmRegionRecurseMessageId);
            std::uint32_t ret = kMigBadArguments;
            std::optional<Mapping> found;
            std::uint32_t flavor = 9U;
            std::uint32_t req_count = 0U;
            if (!complex && bytes.size() == 48U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t query_addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                flavor = read_u32_le(bytes, 40);
                req_count = read_u32_le(bytes, 44);
                const auto maps = address_space.mappings();
                for (const auto& m : maps) {
                    if (m.base + m.size > query_addr) {
                        found = m;
                        break;
                    }
                }
                ret = found ? kMachKernSuccess : kMachKernInvalidAddress;
            }
            if (ret == kMachKernSuccess && found) {
                const auto prot_bits = [](Protection p) noexcept -> std::uint32_t {
                    std::uint32_t b = 0U;
                    if (has_protection(p, Protection::read)) b |= kMachVmProtRead;
                    if (has_protection(p, Protection::write)) b |= kMachVmProtWrite;
                    if (has_protection(p, Protection::execute)) b |= kMachVmProtExecute;
                    return b;
                };
                const auto beh_val = [](AccessPattern a) noexcept -> std::uint32_t {
                    if (a == AccessPattern::random) return 1U;
                    if (a == AccessPattern::sequential) return 2U;
                    return 0U;
                };
                std::uint32_t resident_pages = 0U, dirty_pages = 0U;
                const std::uint64_t max_scan = std::min<std::uint64_t>(found->size / GuestAddressSpace::kPageSize, 4096U);
                for (std::uint64_t p = 0U; p < max_scan; ++p) {
                    const auto ps = address_space.page_status(found->base + p * GuestAddressSpace::kPageSize);
                    if (ps.resident) ++resident_pages;
                    if (ps.modified) ++dirty_pages;
                }
                if (recurse) {
                    const std::uint32_t out_cnt = (req_count >= 19U) ? 19U : std::min<std::uint32_t>(req_count, 12U);
                    if (out_cnt < 12U) {
                        ret = kMachKernInvalidArgument;
                    } else {
                        std::vector<std::byte> reply(60U + out_cnt * 4U, std::byte{0});
                        write_service_reply_header(reply, reply_port, id);
                        std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                        write_u32_le(reply, 32, kMachKernSuccess);
                        write_u32_le(reply, 36, static_cast<std::uint32_t>(found->base));
                        write_u32_le(reply, 40, static_cast<std::uint32_t>(found->base >> 32));
                        write_u32_le(reply, 44, static_cast<std::uint32_t>(found->size));
                        write_u32_le(reply, 48, static_cast<std::uint32_t>(found->size >> 32));
                        write_u32_le(reply, 52, 0U); // nesting_depth
                        write_u32_le(reply, 56, out_cnt);
                        // vm_region_submap_info_64 (starts at offset 60):
                        write_u32_le(reply, 60 + 0U, prot_bits(found->protection));
                        write_u32_le(reply, 60 + 4U, prot_bits(found->maximum_protection));
                        write_u32_le(reply, 60 + 8U, 1U); // VM_INHERIT_COPY
                        write_u32_le(reply, 60 + 12U, static_cast<std::uint32_t>(found->backing_offset));
                        write_u32_le(reply, 60 + 16U, static_cast<std::uint32_t>(found->backing_offset >> 32));
                        write_u32_le(reply, 60 + 20U, 0U); // user_tag
                        write_u32_le(reply, 60 + 24U, resident_pages);
                        write_u32_le(reply, 60 + 36U, dirty_pages);
                        write_u32_le(reply, 60 + 40U, 1U); // ref_count
                        const std::uint8_t ext_pager = (found->source != MappingSource::anonymous) ? 1U : 0U;
                        const std::uint8_t share_mode = (found->backing != nullptr) ? 4U /* SM_SHARED */ : 3U /* SM_PRIVATE */;
                        reply[60 + 46U] = std::byte{ext_pager};
                        reply[60 + 47U] = std::byte{share_mode};
                        if (out_cnt >= 19U) {
                            write_u32_le(reply, 60 + 48U, 0U); // is_submap = false
                            write_u32_le(reply, 60 + 52U, beh_val(found->access_pattern));
                            write_u32_le(reply, 60 + 56U, static_cast<std::uint32_t>(found->allocation_id));
                            write_u32_le(reply, 60 + 68U, static_cast<std::uint32_t>(found->allocation_id));
                            write_u32_le(reply, 60 + 72U, static_cast<std::uint32_t>(found->allocation_id >> 32));
                        }
                        if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                        return {};
                    }
                } else {
                    std::uint32_t out_cnt = 0U;
                    if (flavor == 9U /* VM_REGION_BASIC_INFO_64 */) out_cnt = 9U;
                    else if (flavor == 10U /* VM_REGION_BASIC_INFO */ || flavor == 13U /* VM_REGION_EXTENDED_INFO */) out_cnt = 8U;
                    else if (flavor == 12U /* VM_REGION_TOP_INFO */) out_cnt = 6U;
                    else ret = kMachKernInvalidArgument;
                    if (ret == kMachKernSuccess && req_count < out_cnt) ret = kMachKernInvalidArgument;
                    if (ret == kMachKernSuccess) {
                        std::vector<std::byte> reply(68U + out_cnt * 4U, std::byte{0});
                        write_service_reply_header(reply, reply_port, id, true);
                        write_u32_le(reply, 24, 1U); // 1 port descriptor (object_name = MACH_PORT_NULL)
                        write_u32_le(reply, 28, 0U); // MACH_PORT_NULL
                        reply[38] = std::byte{0x11}; // MACH_MSG_TYPE_PORT_SEND (required by libsystem_kernel!)
                        reply[39] = std::byte{0x00}; // MACH_MSG_PORT_DESCRIPTOR
                        std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 40);
                        write_u32_le(reply, 48, static_cast<std::uint32_t>(found->base));
                        write_u32_le(reply, 52, static_cast<std::uint32_t>(found->base >> 32));
                        write_u32_le(reply, 56, static_cast<std::uint32_t>(found->size));
                        write_u32_le(reply, 60, static_cast<std::uint32_t>(found->size >> 32));
                        write_u32_le(reply, 64, out_cnt);
                        if (flavor == 9U) {
                            write_u32_le(reply, 68 + 0U, prot_bits(found->protection));
                            write_u32_le(reply, 68 + 4U, prot_bits(found->maximum_protection));
                            write_u32_le(reply, 68 + 8U, 1U); // VM_INHERIT_COPY
                            write_u32_le(reply, 68 + 12U, found->backing != nullptr ? 1U : 0U);
                            write_u32_le(reply, 68 + 16U, 0U); // reserved
                            write_u32_le(reply, 68 + 20U, static_cast<std::uint32_t>(found->backing_offset));
                            write_u32_le(reply, 68 + 24U, static_cast<std::uint32_t>(found->backing_offset >> 32));
                            write_u32_le(reply, 68 + 28U, beh_val(found->access_pattern));
                            write_u32_le(reply, 68 + 32U, 0U); // user_wired_count
                        } else if (flavor == 10U) {
                            write_u32_le(reply, 68 + 0U, prot_bits(found->protection));
                            write_u32_le(reply, 68 + 4U, prot_bits(found->maximum_protection));
                            write_u32_le(reply, 68 + 8U, 1U);
                            write_u32_le(reply, 68 + 12U, found->backing != nullptr ? 1U : 0U);
                            write_u32_le(reply, 68 + 16U, 0U);
                            write_u32_le(reply, 68 + 20U, static_cast<std::uint32_t>(found->backing_offset));
                            write_u32_le(reply, 68 + 24U, beh_val(found->access_pattern));
                            write_u32_le(reply, 68 + 28U, 0U);
                        } else if (flavor == 13U) {
                            write_u32_le(reply, 68 + 0U, prot_bits(found->protection));
                            write_u32_le(reply, 68 + 4U, 0U); // user_tag
                            write_u32_le(reply, 68 + 8U, resident_pages);
                            write_u32_le(reply, 68 + 20U, dirty_pages);
                            write_u32_le(reply, 68 + 24U, 1U); // ref_count
                            const std::uint8_t share_mode = (found->backing != nullptr) ? 4U : 3U;
                            reply[68 + 31U] = std::byte{share_mode};
                        } else {
                            write_u32_le(reply, 68 + 0U, static_cast<std::uint32_t>(found->allocation_id));
                            write_u32_le(reply, 68 + 4U, 1U);
                            write_u32_le(reply, 68 + 8U, found->backing == nullptr ? resident_pages : 0U);
                            write_u32_le(reply, 68 + 12U, found->backing != nullptr ? resident_pages : 0U);
                            reply[68 + 16U] = std::byte{found->backing != nullptr ? std::uint8_t{4} : std::uint8_t{3}};
                        }
                        if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                        return {};
                    }
                }
            }
            std::vector<std::byte> reply(36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmPageRangeQueryMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            std::uint64_t written_count = 0U;
            if (!complex && bytes.size() == 64U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint64_t sz = read_u32_le(bytes, 40) | (std::uint64_t{read_u32_le(bytes, 44)} << 32);
                const std::uint64_t disp_addr = read_u32_le(bytes, 48) | (std::uint64_t{read_u32_le(bytes, 52)} << 32);
                const std::uint64_t disp_cap = read_u32_le(bytes, 56) | (std::uint64_t{read_u32_le(bytes, 60)} << 32);
                const std::uint64_t base = addr & ~(GuestAddressSpace::kPageSize - 1U);
                const auto rounded = (sz == 0U) ? std::optional<std::uint64_t>{0U} : round_up_guest_page((addr - base) + sz);
                if (!rounded) {
                    ret = kMachKernInvalidAddress;
                } else {
                    const std::uint64_t total_pages = *rounded / GuestAddressSpace::kPageSize;
                    const std::uint64_t n = std::min<std::uint64_t>(total_pages, std::min<std::uint64_t>(disp_cap, 65536U));
                    std::vector<std::byte> out_buf(static_cast<std::size_t>(n * 4U), std::byte{0});
                    for (std::uint64_t p = 0U; p < n; ++p) {
                        const std::uint64_t va = base + p * GuestAddressSpace::kPageSize;
                        const auto ps = address_space.page_status(va);
                        std::uint32_t d = 0U;
                        if (ps.resident) d |= 0x01U;  // VM_PAGE_QUERY_PAGE_PRESENT
                        if (ps.referenced) d |= 0x08U; // VM_PAGE_QUERY_PAGE_REF
                        if (ps.modified) d |= 0x10U;   // VM_PAGE_QUERY_PAGE_DIRTY
                        write_u32_le(out_buf, static_cast<std::size_t>(p * 4U), d);
                    }
                    if (n == 0U || address_space.write(disp_addr, out_buf)) {
                        written_count = n;
                        ret = kMachKernSuccess;
                    } else {
                        ret = kMachKernInvalidAddress;
                    }
                }
            }
            std::vector<std::byte> reply(ret == kMachKernSuccess ? 44U : 36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (ret == kMachKernSuccess) {
                write_u32_le(reply, 36, static_cast<std::uint32_t>(written_count));
                write_u32_le(reply, 40, static_cast<std::uint32_t>(written_count >> 32));
            }
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmRemapMessageId || id == kVmRemapNewMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            const bool is_new = (id == kVmRemapNewMessageId);
            GuestAddressSpace prepared;
            std::uint64_t target{}, size{};
            const auto text_status = is_new
                ? kMachKernInvalidArgument
                : prepare_text_remap(bytes, context, address_space, prepared, target, size);
            if (!is_new && text_status == kMachKernSuccess) {
                std::vector<std::byte> reply(52U, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32, kMachKernSuccess);
                write_u32_le(reply, 36, static_cast<std::uint32_t>(target));
                write_u32_le(reply, 40, static_cast<std::uint32_t>(target >> 32));
                write_u32_le(reply, 44, kMachVmProtRead | kMachVmProtExecute);
                write_u32_le(reply, 48, kMachVmProtRead | kMachVmProtExecute);
                if (!context.enqueue_remap_reply(reply_port, std::move(reply), address_space,
                                                 std::move(prepared), target, size)) return {kMachSendNoBuffer};
                return {};
            }

            // General mach_vm_remap / mach_vm_remap_new: supports shared-backing
            // aliases (copy==0, e.g. mirrored circular ring buffers with
            // VM_FLAGS_OVERWRITE or VM_FLAGS_ANYWHERE) and private copy remaps (copy!=0).
            const auto word = [&](std::size_t offset) { return read_u32_le(bytes, offset); };
            const auto wide = [&](std::size_t offset) { return word(offset) | (std::uint64_t{word(offset + 4)} << 32); };
            std::uint32_t status = is_new ? kMigBadArguments : text_status;
            std::uint64_t out_target = 0U;
            std::uint32_t out_cur = 0U;
            std::uint32_t out_max = 0U;
            const std::size_t expected_size = is_new ? 100U : 92U;
            if (complex && bytes.size() == expected_size && word(24) == 1U && word(32) == 0U &&
                (word(36) & 0xff00ffffU) == 0U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) {
                const std::uint32_t src_task = word(28);
                const std::uint64_t target_hint = wide(48);
                const std::uint64_t raw_size = wide(56);
                const std::uint64_t mask = wide(64);
                const std::uint32_t flags = word(72);
                const std::uint64_t src_addr = wide(76);
                const std::uint32_t copy = word(84);
                const std::uint32_t req_cur_raw = is_new ? word(88) : 0U;
                const std::uint32_t req_max_raw = is_new ? word(92) : 0U;
                const std::uint32_t inh = is_new ? word(96) : word(88);
                const bool prot_valid = !is_new ||
                    ((req_cur_raw & ~kMachVmProtAllowedBits) == 0U &&
                     (req_max_raw & ~kMachVmProtAllowedBits) == 0U);
                constexpr auto page_mask = GuestAddressSpace::kPageSize - 1U;
                const auto rounded = round_up_guest_page(raw_size);
                if (src_task != context.task_self_port() || !rounded || !prot_valid || (flags & kMachVmFlagsPurgable) ||
                    (src_addr & page_mask) != 0U || inh > 2U ||
                    *rounded > UINT64_MAX - src_addr || *rounded > 256ULL * 1024ULL * 1024ULL) {
                    status = kMachKernInvalidArgument;
                } else if (!address_space.probe_mapped(src_addr, *rounded)) {
                    status = kMachKernInvalidAddress;
                } else if (copy == 0U) {
                    std::shared_ptr<MemoryBacking> backing;
                    std::uint64_t backing_offset = 0U;
                    std::uint32_t src_cur = 0U, src_max = 0U;
                    status = promote_range_to_shared_backing(
                        address_space, src_addr, *rounded, backing, backing_offset, src_cur, src_max);
                    if (status == kMachKernSuccess) {
                        std::uint32_t eff_cur = src_cur;
                        std::uint32_t eff_max = src_max;
                        if (is_new) {
                            const std::uint32_t want_cur = req_cur_raw & kMachVmProtMask;
                            const std::uint32_t want_max = req_max_raw & kMachVmProtMask;
                            if ((req_max_raw & kMachVmProtIsMask) != 0U) eff_max = src_max & want_max;
                            else if (want_max != 0U) {
                                if ((want_max & ~src_max) != 0U) status = kMachKernProtectionFailure;
                                else eff_max = want_max;
                            }
                            if ((req_cur_raw & kMachVmProtIsMask) != 0U) eff_cur = src_cur & want_cur & eff_max;
                            else if (want_cur != 0U) {
                                if ((want_cur & ~eff_max) != 0U) status = kMachKernProtectionFailure;
                                else eff_cur = want_cur;
                            } else {
                                eff_cur &= eff_max;
                            }
                        }
                        if (status == kMachKernSuccess) {
                            const auto mapped = map_backed_mach_range(
                                address_space, target_hint, *rounded, mask, flags, eff_cur, eff_max,
                                std::move(backing), backing_offset);
                            status = mapped.status;
                            out_target = mapped.base;
                            out_cur = eff_cur;
                            out_max = eff_max;
                        }
                    }
                } else if (!is_new && flags == kMachVmFlagsOverwrite) {
                    // Preserve prepare_text_remap's strict validation for overwrite+copy text remaps.
                    status = text_status;
                } else {
                    const auto all_maps = address_space.mappings();
                    std::uint32_t src_cur = kMachVmProtMask;
                    std::uint32_t src_max = kMachVmProtMask;
                    const std::uint64_t src_end = src_addr + *rounded;
                    bool has_private_text = false;
                    for (const auto& m : all_maps) {
                        if (m.base + m.size <= src_addr || m.base >= src_end) continue;
                        src_cur &= encode_vm_protection(m.protection);
                        src_max &= encode_vm_protection(m.maximum_protection);
                        if (m.private_file && has_protection(m.protection, Protection::execute)) {
                            has_private_text = true;
                        }
                    }
                    if (!is_new && has_private_text) {
                        status = text_status;
                    } else {
                        std::uint32_t eff_cur = src_cur;
                        std::uint32_t eff_max = src_max;
                        status = kMachKernSuccess;
                        if (is_new) {
                            const std::uint32_t want_cur = req_cur_raw & kMachVmProtMask;
                            const std::uint32_t want_max = req_max_raw & kMachVmProtMask;
                            if ((req_max_raw & kMachVmProtIsMask) != 0U) eff_max = src_max & want_max;
                            else if (want_max != 0U) eff_max = want_max;
                            if ((req_cur_raw & kMachVmProtIsMask) != 0U) eff_cur = src_cur & want_cur & eff_max;
                            else if (want_cur != 0U) {
                                if ((want_cur & ~eff_max) != 0U) status = kMachKernProtectionFailure;
                                else eff_cur = want_cur;
                            } else {
                                eff_cur &= eff_max;
                            }
                        }
                        if (status == kMachKernSuccess) {
                            std::vector<std::byte> snapshot(static_cast<std::size_t>(*rounded), std::byte{0});
                            if (!address_space.read(src_addr, snapshot)) {
                                status = kMachKernProtectionFailure;
                            } else {
                                const bool needs_write_init = (eff_cur & kMachVmProtWrite) == 0U;
                                const auto mapped = map_anonymous_mach_range(
                                    address_space, target_hint, *rounded, mask, flags,
                                    needs_write_init ? (eff_cur | kMachVmProtWrite) : eff_cur,
                                    needs_write_init ? (eff_max | kMachVmProtWrite) : eff_max);
                                status = mapped.status;
                                if (status == kMachKernSuccess) {
                                    (void)address_space.write(mapped.base, snapshot);
                                    if (needs_write_init) {
                                        (void)address_space.protect(mapped.base, mapped.size, decode_vm_protection(eff_cur));
                                    }
                                    out_target = mapped.base;
                                    out_cur = eff_cur;
                                    out_max = eff_max;
                                }
                            }
                        }
                    }
                }
            }
            std::vector<std::byte> reply(status ? 36U : 52U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, status);
            if (status == kMachKernSuccess) {
                write_u32_le(reply, 36, static_cast<std::uint32_t>(out_target));
                write_u32_le(reply, 40, static_cast<std::uint32_t>(out_target >> 32));
                write_u32_le(reply, 44, out_cur);
                write_u32_le(reply, 48, out_max);
            }
            if (!context.enqueue_message(reply_port, std::move(reply))) {
                if (status == kMachKernSuccess) (void)address_space.unmap(out_target, size ? size : *round_up_guest_page(wide(56)));
                return {kMachSendNoBuffer};
            }
            return {};
        }
        if (id == kVmMapMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::vector<std::byte> reply(44);
            AnonymousMachMapping mapped{0, 0, kMigBadArguments};
            const auto word = [&](std::size_t offset) { return read_u32_le(bytes, offset); };
            const auto wide = [&](std::size_t offset) { return word(offset) | (std::uint64_t{word(offset + 4)} << 32); };
            if (complex && bytes.size() == 100 && word(24) == 1 &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) {
                // The map request carries a memory-entry port descriptor. A
                // null descriptor selects fresh anonymous memory; a registered
                // host/guest memory-entry port maps its backing bytes (shared
                // when copy==0, isolated snapshot when copy!=0).
                const std::uint32_t object_port = word(28);
                const auto* host_mem = object_port != 0U ? context.host_memory_entry(object_port) : nullptr;
                const auto guest_mem = (object_port != 0U && host_mem == nullptr)
                    ? context.guest_memory_entry(object_port) : std::nullopt;
                const std::uint64_t map_offset = wide(76);
                const bool copy_req = (word(84) != 0U);
                const std::uint32_t raw_cur = word(88);
                const std::uint32_t raw_max = word(92);
                const bool has_guest_backing = guest_mem.has_value() && guest_mem->backing != nullptr;
                const bool shared_guest_backing = has_guest_backing && !copy_req;
                const bool prot_bits_valid =
                    (raw_cur & ~kMachVmProtAllowedBits) == 0U && (raw_max & ~kMachVmProtAllowedBits) == 0U;
                std::uint32_t cur_prot = raw_cur & kMachVmProtMask;
                std::uint32_t max_prot = raw_max & kMachVmProtMask;
                if (guest_mem) {
                    if ((raw_cur & kMachVmProtIsMask) != 0U) cur_prot &= guest_mem->max_permission;
                    if ((raw_max & kMachVmProtIsMask) != 0U) max_prot &= guest_mem->max_permission;
                }
                if ((object_port != 0U && (word(72) & kMachVmFlagsPurgable)) ||
                    (object_port != 0U && host_mem == nullptr && !guest_mem) || word(32) != 0 ||
                    (word(36) & 0xff00ffffU) != 0 || (!has_guest_backing && map_offset != 0U) ||
                    (object_port == 0U && copy_req) || !prot_bits_valid ||
                    (cur_prot & ~max_prot) != 0U || word(96) > 2U) {
                    mapped.status = kMachKernInvalidArgument;
                } else if (shared_guest_backing) {
                    if (map_offset > guest_mem->size) {
                        mapped.status = kMachKernInvalidArgument;
                    } else {
                        mapped = map_backed_mach_range(
                            address_space, wide(48), wide(56), wide(64), word(72), cur_prot, max_prot,
                            guest_mem->backing, guest_mem->backing_offset + map_offset);
                    }
                } else {
                    const bool has_backing = (host_mem != nullptr && !host_mem->empty()) ||
                        (guest_mem.has_value() && guest_mem->size != 0U);
                    const bool needs_write_init = has_backing && ((cur_prot & 2U) == 0U);
                    mapped = map_anonymous_mach_range(address_space, wide(48), wide(56), wide(64),
                                                      word(72), needs_write_init ? (cur_prot | 2U) : cur_prot,
                                                      needs_write_init ? (max_prot | 2U) : max_prot);
                    if (mapped.status == kMachKernSuccess && has_backing) {
                        if (host_mem != nullptr && !host_mem->empty()) {
                            const std::size_t copy_len = std::min<std::size_t>(host_mem->size(), mapped.size);
                            (void)address_space.write(mapped.base, std::span<const std::byte>{*host_mem}.first(copy_len));
                            context.record_host_memory_mapping(object_port, mapped.base, address_space);
                        } else if (guest_mem && guest_mem->backing != nullptr) {
                            if (map_offset < guest_mem->size) {
                                const std::size_t copy_len = static_cast<std::size_t>(
                                    std::min<std::uint64_t>(guest_mem->size - map_offset, mapped.size));
                                std::vector<std::byte> tmp(copy_len);
                                if (guest_mem->backing->read(guest_mem->backing_offset + map_offset, tmp)) {
                                    (void)address_space.write(mapped.base, tmp);
                                }
                            }
                        } else if (guest_mem) {
                            const std::size_t copy_len = static_cast<std::size_t>(std::min<std::uint64_t>(guest_mem->size, mapped.size));
                            std::vector<std::byte> tmp(copy_len);
                            if (address_space.read(guest_mem->address, tmp)) {
                                (void)address_space.write(mapped.base, tmp);
                            }
                        }
                        if (needs_write_init) {
                            (void)address_space.protect(mapped.base, mapped.size,
                                static_cast<Protection>(cur_prot & 7U));
                        }
                    }
                    if (mapped.status == kMachKernSuccess && (word(72) & kMachVmFlagsPurgable) != 0) {
                        (void)address_space.mark_purgeable(mapped.base);
                    }
                }
            }
            if (mapped.status != kMachKernSuccess) reply.resize(36);
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, mapped.status);
            if (mapped.status == kMachKernSuccess) {
                write_u32_le(reply, 36, static_cast<std::uint32_t>(mapped.base));
                write_u32_le(reply, 40, static_cast<std::uint32_t>(mapped.base >> 32));
            }
            if (!context.enqueue_message(reply_port, std::move(reply))) {
                if (mapped.status == kMachKernSuccess) (void)address_space.unmap(mapped.base, mapped.size);
                return {kMachSendNoBuffer};
            }
            return {};
        }
        if (id == kVmMakeMemoryEntry64MessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            const auto word = [&](std::size_t offset) { return read_u32_le(bytes, offset); };
            const auto wide = [&](std::size_t offset) { return word(offset) | (std::uint64_t{word(offset + 4)} << 32); };
            std::uint32_t ret = kMigBadArguments;
            std::uint32_t entry_port = 0U;
            std::uint64_t out_size = 0U;
            if (complex && bytes.size() == 68U && word(24) == 1U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) {
                const std::uint32_t parent_port = word(28);
                const std::uint64_t req_size = wide(48);
                const std::uint64_t req_offset = wide(56);
                const std::uint32_t req_perm = word(64);
                const std::uint32_t perm_bits = (req_perm & kMachVmProtMask) != 0U
                    ? (req_perm & kMachVmProtMask) : (kMachVmProtRead | kMachVmProtWrite);
                constexpr auto page_mask = GuestAddressSpace::kPageSize - 1U;
                if (req_size > 0U && req_size <= 256ULL * 1024ULL * 1024ULL) {
                    const auto rounded = round_up_guest_page(req_size);
                    if (rounded) {
                        if (parent_port != 0U) {
                            const auto parent = context.guest_memory_entry(parent_port);
                            if (!parent || (req_offset & page_mask) != 0U ||
                                req_offset > parent->size || *rounded > parent->size - req_offset) {
                                ret = kMachKernInvalidArgument;
                            } else {
                                const std::uint32_t sub_perm = perm_bits & parent->max_permission;
                                entry_port = context.register_guest_memory_entry(
                                    parent->address + req_offset, *rounded, parent->backing,
                                    parent->backing_offset + req_offset, sub_perm);
                                if (entry_port != 0U) {
                                    out_size = *rounded;
                                    ret = kMachKernSuccess;
                                } else {
                                    ret = kMachKernResourceShortage;
                                }
                            }
                        } else if ((req_perm & kMapMemNamedCreate) != 0U || req_offset == 0U) {
                            auto backing = std::make_shared<SharedMemoryEntryBacking>(static_cast<std::size_t>(*rounded));
                            entry_port = context.register_guest_memory_entry(
                                0U, *rounded, std::move(backing), 0U, perm_bits);
                            if (entry_port != 0U) {
                                out_size = *rounded;
                                ret = kMachKernSuccess;
                            } else {
                                ret = kMachKernResourceShortage;
                            }
                        } else {
                            // Promote mapped guest memory (e.g. xpc_shmem_create) to a shared
                            // MemoryBacking so original + mach_vm_map views stay live-coherent.
                            const std::uint64_t aligned_base = req_offset & ~page_mask;
                            const std::uint64_t sub_off = req_offset - aligned_base;
                            const auto span = round_up_guest_page(sub_off + req_size);
                            std::shared_ptr<MemoryBacking> backing;
                            std::uint64_t backing_offset = 0U;
                            std::uint32_t src_cur = 0U, src_max = 0U;
                            if (span && promote_range_to_shared_backing(
                                    address_space, aligned_base, *span, backing, backing_offset,
                                    src_cur, src_max) == kMachKernSuccess) {
                                const std::uint32_t eff_perm = perm_bits & (src_max != 0U ? src_max : perm_bits);
                                entry_port = context.register_guest_memory_entry(
                                    req_offset, *span, std::move(backing), backing_offset, eff_perm);
                                if (entry_port != 0U) {
                                    out_size = *span;
                                    ret = kMachKernSuccess;
                                } else {
                                    ret = kMachKernResourceShortage;
                                }
                            } else {
                                entry_port = context.register_guest_memory_entry(
                                    req_offset, *rounded, {}, 0U, perm_bits);
                                if (entry_port != 0U) {
                                    out_size = *rounded;
                                    ret = kMachKernSuccess;
                                } else {
                                    ret = kMachKernResourceShortage;
                                }
                            }
                        }
                    }
                }
            }
            if (ret == kMachKernSuccess) {
                std::vector<std::byte> reply(56U, std::byte{0});
                write_service_reply_header(reply, reply_port, id, true);
                write_u32_le(reply, 24, 1U);
                write_u32_le(reply, 28, entry_port);
                reply[38] = std::byte{kMachMsgTypeMoveSend};
                reply[39] = std::byte{0};
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 40);
                write_u32_le(reply, 48, static_cast<std::uint32_t>(out_size));
                write_u32_le(reply, 52, static_cast<std::uint32_t>(out_size >> 32));
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            } else {
                std::vector<std::byte> reply(36U, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32, ret);
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            }
            return {};
        }
        if (id == kVmPurgableControlMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            std::uint32_t pstate = 0U;
            if (!complex && bytes.size() == 48U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint32_t control = read_u32_le(bytes, 40);
                pstate = read_u32_le(bytes, 44);
                ret = apply_purgable_control(address_space, addr, control, pstate);
            }
            std::vector<std::byte> reply(ret == kMachKernSuccess ? 40U : 36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (ret == kMachKernSuccess) write_u32_le(reply, 36, pstate);
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmMachineAttributeMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            std::uint32_t out_val = 0U;
            if (!complex && bytes.size() == 56U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t addr = read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32);
                const std::uint64_t sz = read_u32_le(bytes, 40) | (std::uint64_t{read_u32_le(bytes, 44)} << 32);
                const std::uint32_t attr = read_u32_le(bytes, 48);
                const std::uint32_t val = read_u32_le(bytes, 52);
                if (attr != 1U /* MATTR_CACHE */ && attr != 2U /* MATTR_MIGRATE */ && attr != 4U /* MATTR_REPLICATE */) {
                    ret = kMachKernInvalidArgument;
                } else if (sz != 0U && !address_space.probe_mapped(addr, sz)) {
                    ret = kMachKernInvalidAddress;
                } else {
                    out_val = (val == 2U /* MATTR_VAL_GET */ || val == 10U /* MATTR_VAL_GET_INFO */) ? 1U : val;
                    ret = kMachKernSuccess;
                }
            }
            std::vector<std::byte> reply(ret == kMachKernSuccess ? 40U : 36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (ret == kMachKernSuccess) write_u32_le(reply, 36, out_val);
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmPageQueryMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            std::uint32_t disp = 0U;
            std::uint32_t ref_count = 0U;
            if (!complex && bytes.size() == 40U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t page = (read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32)) &
                                           ~(GuestAddressSpace::kPageSize - 1ULL);
                for (const auto& m : address_space.mappings()) {
                    if (page >= m.base && page < m.base + m.size) {
                        if (m.protection != Protection::none) {
                            disp = 0x1U /* VM_PAGE_QUERY_PAGE_PRESENT */ |
                                   (has_protection(m.protection, Protection::write) ? 0x4U /* DIRTY */ : 0U) |
                                   0x20U /* REFERENCED */;
                            ref_count = 1U;
                        }
                        break;
                    }
                }
                ret = kMachKernSuccess;
            }
            std::vector<std::byte> reply(ret == kMachKernSuccess ? 44U : 36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (ret == kMachKernSuccess) {
                write_u32_le(reply, 36, disp);
                write_u32_le(reply, 40, ref_count);
            }
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kVmPageInfoMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            std::array<std::byte, 32> basic{};
            if (!complex && bytes.size() == 48U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const std::uint64_t page = (read_u32_le(bytes, 32) | (std::uint64_t{read_u32_le(bytes, 36)} << 32)) &
                                           ~(GuestAddressSpace::kPageSize - 1ULL);
                const std::uint32_t flavor = read_u32_le(bytes, 40);
                const std::uint32_t count = read_u32_le(bytes, 44);
                if (flavor != 1U /* VM_PAGE_INFO_BASIC */ || count < 8U) {
                    ret = kMachKernInvalidArgument;
                } else {
                    std::uint32_t disp = 0U;
                    std::uint32_t ref_count = 0U;
                    std::uint64_t obj_id = 0U;
                    std::uint64_t obj_off = 0U;
                    for (const auto& m : address_space.mappings()) {
                        if (page >= m.base && page < m.base + m.size) {
                            if (m.protection != Protection::none) {
                                disp = 0x1U | (has_protection(m.protection, Protection::write) ? 0x4U : 0U) | 0x20U;
                                ref_count = 1U;
                            }
                            obj_id = m.allocation_id != 0U ? m.allocation_id : (m.base >> 14U);
                            obj_off = page - m.base;
                            break;
                        }
                    }
                    write_u32_le(basic, 0U, disp);
                    write_u32_le(basic, 4U, ref_count);
                    write_u32_le(basic, 8U, static_cast<std::uint32_t>(obj_id));
                    write_u32_le(basic, 12U, static_cast<std::uint32_t>(obj_id >> 32));
                    write_u32_le(basic, 16U, static_cast<std::uint32_t>(obj_off));
                    write_u32_le(basic, 20U, static_cast<std::uint32_t>(obj_off >> 32));
                    ret = kMachKernSuccess;
                }
            }
            std::vector<std::byte> reply(ret == kMachKernSuccess ? 72U : 36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            if (ret == kMachKernSuccess) {
                write_u32_le(reply, 36, 8U); // VM_PAGE_INFO_BASIC_COUNT
                std::copy(basic.begin(), basic.end(), reply.begin() + 40);
            }
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kPortIsConnectionForServiceMessageId) {
            if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
            std::uint32_t ret = kMigBadArguments;
            if (!complex && bytes.size() == 40U &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                const auto conn_port = read_u32_le(bytes, 32);
                const auto svc_port = read_u32_le(bytes, 36);
                ret = context.is_connection_for_service(conn_port, svc_port)
                    ? kMachKernSuccess
                    : kMachKernInvalidCapability;
            }
            std::vector<std::byte> reply(ret == kMachKernSuccess ? 44U : 36U, std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, ret);
            // filter_policy_id (uint64_t at +36..+43) remains 0 when ret == KERN_SUCCESS.
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            return {};
        }
        if (id == kPortAllocateMessageId || id == kPortAllocateNameMessageId || id == kPortConstructMessageId ||
            id == kPortAllocateQosMessageId || id == kPortAllocateFullMessageId) {
            // allocate_full carries a prototype port. construct instead passes
            // a 24-byte mach_port_options_t through a single OOL descriptor.
            const bool full = id == kPortAllocateFullMessageId;
            const bool construct = id == kPortConstructMessageId;
            const bool named = id == kPortAllocateNameMessageId;
            const bool qos = full || id == kPortAllocateQosMessageId;
            const auto ndr = construct ? 44U : full ? 40U : 24U;
            const auto expected = construct ? 60U : full ? 64U : qos ? 44U : named ? 40U : 36U;
            std::vector<std::byte> reply(qos ? 48U : named ? 36U : 40U, std::byte{0});
            std::uint32_t result = kMigBadArguments;
            if (complex == (full || construct) && bytes.size() == expected &&
                (!full || (read_u32_le(bytes, 24) == 1 && read_u32_le(bytes, 32) == 0 &&
                           read_u32_le(bytes, 36) == (kMachMsgTypeCopySend << 16))) &&
                (!construct || (read_u32_le(bytes, 24) == 1 && read_u32_le(bytes, 40) == kMachPortOptionsSize &&
                                (read_u32_le(bytes, 36) & ~0x100U) == 0x01000000U)) &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + ndr)) {
                if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
                const auto right = construct ? kMachPortRightReceive : read_u32_le(bytes, ndr + 8);
                const auto flags = qos ? read_u32_le(bytes, ndr + 12) : 0U;
                const auto length = qos ? read_u32_le(bytes, ndr + 16) : 0U;
                MachPortConstruction plan;
                std::uint64_t port_context = 0;
                result = kMachKernSuccess;
                if (construct) {
                    const auto address = read_u32_le(bytes, 28) | (std::uint64_t{read_u32_le(bytes, 32)} << 32);
                    std::array<std::byte, kMachPortOptionsSize> options{};
                    if (!address || !address_space.read(address, options)) return {kMachSendInvalidMemory};
                    port_context = read_u32_le(bytes, 52) | (std::uint64_t{read_u32_le(bytes, 56)} << 32);
                    result = decode_port_options(context, options, plan);
                }
                std::optional<std::uint32_t> requested;
                if (named) requested = read_u32_le(bytes, 36);
                if (full && (flags & 1U)) requested = read_u32_le(bytes, 60);
                if (id == kPortAllocateQosMessageId && (flags & 1U)) result = kMachKernInvalidArgument;
                else if (full && read_u32_le(bytes, 28)) result = kMachKernInvalidValue;
                else if (requested && (!*requested || *requested == kMachPortDead)) result = kMachKernInvalidValue;
                else if ((flags & 2U) && length > UINT32_MAX - mach_trailer_size(kMachRcvTrailerAV)) result = kMachKernResourceShortage;
                else if ((flags & 2U) && right != kMachPortRightReceive) result = kMachKernInvalidValue;
                if (result == kMachKernSuccess) {
                    const auto allocation = context.allocate_port(right, plan.limit, (plan.flags & kMachPortOptionsInsertSend) != 0,
                                                                  port_context, plan.flags, requested);
                    result = allocation.result;
                    if (allocation) {
                        unpublished_port = allocation.value;
                        if (plan.service) context.set_port_connection_service(allocation.value, plan.service);
                        if (qos) {
                            // XNU validates legacy preallocation requests, then clears the bit.
                            write_u32_le(reply, 36, flags & ~2U);
                            write_u32_le(reply, 40, length);
                            write_u32_le(reply, 44, allocation.value);
                        } else if (!named) write_u32_le(reply, 36, allocation.value);
                    }
                }
            }
            if (result != 0) reply.resize(36);
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, result);
            if (!context.enqueue_message(reply_port, std::move(reply))) {
                if (unpublished_port) (void)context.rollback_reply_port_allocation(*unpublished_port);
                return {kMachSendNoBuffer};
            }
            return {};
        }
        if (id == kPortTypeMessageId || id == kPortDestroyMessageId || id == kPortGetRefsMessageId ||
            id == kPortGetContextMessageId || id == kPortGetSrightsMessageId) {
            std::uint32_t code = 0;
            std::uint64_t value = 0;
            std::optional<std::uint32_t> destroyed;
            if (complex || request.size() != (id == kPortGetRefsMessageId ? 40U : 36U) ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) code = kMigBadArguments;
            else {
                const auto name = read_u32_le(bytes, 32);
                if (id == kPortDestroyMessageId) {
                    code = context.port_destroy_status(name);
                    if (code == 0) destroyed = name;
                } else if (id == kPortGetContextMessageId) {
                    code = context.get_port_context(name, value);
                } else if (id == kPortGetSrightsMessageId) {
                    const auto query = context.port_send_rights(name);
                    code = query.result;
                    value = query.value;
                } else {
                    const auto query = id == kPortTypeMessageId ? context.port_type(name) : context.port_refs(name, read_u32_le(bytes, 36));
                    code = query.result;
                    value = query.value;
                }
            }
            const auto output_size = id == kPortDestroyMessageId ? 0U : id == kPortGetContextMessageId ? 8U : 4U;
            std::vector<std::byte> reply(36U + (code == 0 ? output_size : 0U), std::byte{0});
            write_service_reply_header(reply, reply_port, id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32, code);
            if (reply.size() >= 40) write_u32_le(reply, 36, static_cast<std::uint32_t>(value));
            if (reply.size() == 44) write_u32_le(reply, 40, static_cast<std::uint32_t>(value >> 32U));
            if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
            if (destroyed) (void)context.destroy_port(*destroyed);
            return {};
        }
        std::uint32_t result = 0;
        std::optional<std::uint32_t> destroy;
        bool update_port = false;
        if (id == kPortsRegisterMessageId) {
            // libsyscall/mach/task.c pads the public array to exactly three
            // COPY_SEND descriptors, with no NDR or trailing inline count.
            if (!complex || bytes.size() != 64 || read_u32_le(bytes, 24) != 3) {
                result = kMigBadArguments;
            } else {
                std::array<std::uint32_t, 3> ports{};
                for (std::size_t i = 0; i < ports.size(); ++i) {
                    const auto off = 28U + i * 12U;
                    if (read_u32_le(bytes, off + 4) != 0 || read_u32_le(bytes, off + 8) != (kMachMsgTypeCopySend << 16)) {
                        result = kMigBadArguments;
                        break;
                    }
                    ports[i] = read_u32_le(bytes, off);
                }
                if (!result) {
                    std::vector<std::byte> reply(36);
                    write_service_reply_header(reply, reply_port, id);
                    std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                    result = context.register_task_ports(reply_port, ports, std::move(reply));
                    if (result == kMachKernSuccess || result == kMachSendNoBuffer || result == kMachSendInvalidRight) {
                        return {result};
                    }
                }
            }
        } else if (id == kPortsLookupMessageId) {
            if (complex || bytes.size() != kMachMsgHeaderSize) result = kMigBadArguments;
            else {
                std::vector<std::byte> reply(64);
                write_service_reply_header(reply, reply_port, id, true);
                if (!context.enqueue_registered_ports(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
        } else if (id == kPortKobjectMessageId || id == kPortKobjectDescriptionMessageId) {
            if (complex || bytes.size() != 36 ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto name = read_u32_le(bytes, 32);
                const auto object = context.port_kobject_type(name);
                result = object.result;
                if (object) {
                    const bool describe = id == kPortKobjectDescriptionMessageId;
                    std::string text;
                    if (describe && context.is_task_identity_token_port(name)) {
                        const auto pid = std::to_string(context.process_id());
                        text = pid + "," + pid + ",1"; // PROC_PIDUNIQIDENTIFIERINFO
                    }
                    const auto length = static_cast<std::uint32_t>(text.size() + 1U);
                    std::vector<std::byte> reply(describe ? 56U + ((length + 3U) & ~3U) : 48U);
                    write_service_reply_header(reply, reply_port, id);
                    std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                    write_u32_le(reply, 36, object.value);
                    // Release kernels leave the 64-bit address at +40 zero.
                    if (describe) {
                        write_u32_le(reply, 52, length); // c_string offset = 0, count includes NUL
                        for (std::size_t i = 0; i < text.size(); ++i) reply[56 + i] = static_cast<std::byte>(text[i]);
                    }
                    if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else if (id == kTaskInfoMessageId) {
            if (complex || bytes.size() != 40 ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto flavor = read_u32_le(bytes, 32);
                const auto requested = read_u32_le(bytes, 36);
                const auto audit = mach_audit_token(context.process_id());
                constexpr std::array<std::uint32_t, 5> dyld_info{0U, 0U, 0U, 0U, 1U}; // TASK_DYLD_ALL_IMAGE_INFO_64
                std::vector<std::uint32_t> dynamic_values;
                std::span<const std::uint32_t> values;
                if (flavor == kTaskAuditTokenFlavor) values = audit;
                else if (flavor == kTaskSecurityTokenFlavor) values = std::span{audit}.subspan<1, 2>();
                else if (flavor == kTaskDyldInfoFlavor) values = dyld_info;
                else if (flavor == kTaskAbsoluteTimeInfoFlavor) {
                    const std::uint64_t user_ticks = std::max<std::uint64_t>(context.slice_instructions(), 100ULL);
                    dynamic_values.assign(8U, 0U); // TASK_ABSOLUTETIME_INFO_COUNT = 8
                    dynamic_values[0] = static_cast<std::uint32_t>(user_ticks);
                    dynamic_values[1] = static_cast<std::uint32_t>(user_ticks >> 32U);
                    dynamic_values[4] = static_cast<std::uint32_t>(user_ticks);
                    dynamic_values[5] = static_cast<std::uint32_t>(user_ticks >> 32U);
                    values = dynamic_values;
                } else if (flavor == kTaskAffinityTagInfoFlavor) {
                    dynamic_values.assign(4U, 0U); // TASK_AFFINITY_TAG_INFO_COUNT = 4
                    values = dynamic_values;
                } else if (flavor == kTaskPowerInfoFlavor || flavor == kTaskPowerInfoV2Flavor) {
                    const std::uint64_t user_ticks = std::max<std::uint64_t>(context.slice_instructions(), 100ULL);
                    // ARM64 v2 includes task_energy; the old form ends before ptime and pset switches.
                    dynamic_values.assign(flavor == kTaskPowerInfoFlavor ? 12U : (requested < 26 ? 22U : 26U), 0U);
                    dynamic_values[0] = static_cast<std::uint32_t>(user_ticks);
                    dynamic_values[1] = static_cast<std::uint32_t>(user_ticks >> 32U);
                    values = dynamic_values;
                } else if (flavor == kTaskFlagsInfoFlavor) {
                    dynamic_values = {3U}; // TF_LP64 (1) | TF_64B_DATA (2)
                    values = dynamic_values;
                } else if (flavor == kTaskEventsInfoFlavor) {
                    dynamic_values.assign(8U, 0U); // TASK_EVENTS_INFO_COUNT = 8
                    const auto& events = address_space.page_events();
                    dynamic_values[0] = static_cast<std::uint32_t>(std::min<std::uint64_t>(events.faults(), INT32_MAX));
                    dynamic_values[2] = static_cast<std::uint32_t>(std::min<std::uint64_t>(events.cow_faults, INT32_MAX));
                    values = dynamic_values;
                } else if (flavor == kTaskThreadTimesInfoFlavor) {
                    dynamic_values.assign(4U, 0U); // TASK_THREAD_TIMES_INFO_COUNT = 4 (user_time + system_time)
                    dynamic_values[1] = 100U;      // 100 us non-zero user_time
                    values = dynamic_values;
                } else if (flavor == kTaskBasicInfo32Flavor || flavor == kTaskBasicInfoLegacyFlavor ||
                           flavor == kTaskBasicPeakFlavor) {
                    const auto rss = flavor == kTaskBasicPeakFlavor ? address_space.peak_resident_bytes() : address_space.resident_bytes();
                    dynamic_values = {context.task_suspend_count(), static_cast<std::uint32_t>(address_space.virtual_bytes()),
                        static_cast<std::uint32_t>(std::min<std::uint64_t>(rss, UINT32_MAX)), 0, 100, 0, 0, 1};
                    values = dynamic_values;
                } else if (flavor == kTaskBasicInfo64Flavor) {
                    const auto total_vm = address_space.virtual_bytes();
                    const auto rss_vm = address_space.resident_bytes();
                    dynamic_values.assign(10U, 0U); // TASK_BASIC_INFO_64_COUNT = 10 (40 bytes)
                    // suspend_count(0), virtual_size(1..2), resident_size(3..4), user_time(5..6), sys_time(7..8), policy(9)
                    dynamic_values[0] = context.task_suspend_count();
                    dynamic_values[1] = static_cast<std::uint32_t>(total_vm);
                    dynamic_values[2] = static_cast<std::uint32_t>(total_vm >> 32U);
                    dynamic_values[3] = static_cast<std::uint32_t>(rss_vm);
                    dynamic_values[4] = static_cast<std::uint32_t>(rss_vm >> 32U);
                    dynamic_values[6] = 100U;
                    dynamic_values[9] = 1U; // POLICY_TIMESHARE
                    values = dynamic_values;
                } else if (flavor == kTaskExtmodInfoFlavor) {
                    // task_uuid[16] precedes the six int64_t external-modification counters.
                    dynamic_values.assign(16U, 0U);
                    const auto uuid = std::as_bytes(std::span{context.executable_uuid()});
                    for (std::size_t i = 0; i < 4; ++i) dynamic_values[i] = read_u32_le(uuid, i * 4);
                    values = dynamic_values;
                } else if (flavor == kMachTaskBasicInfoFlavor) {
                    const auto total_vm = address_space.virtual_bytes();
                    const auto rss_vm = address_space.resident_bytes();
                    const auto peak = address_space.peak_resident_bytes();
                    dynamic_values.assign(12U, 0U); // MACH_TASK_BASIC_INFO_COUNT = 12 (48 bytes)
                    dynamic_values[0] = static_cast<std::uint32_t>(total_vm);
                    dynamic_values[1] = static_cast<std::uint32_t>(total_vm >> 32U);
                    dynamic_values[2] = static_cast<std::uint32_t>(rss_vm);
                    dynamic_values[3] = static_cast<std::uint32_t>(rss_vm >> 32U);
                    dynamic_values[4] = static_cast<std::uint32_t>(peak);
                    dynamic_values[5] = static_cast<std::uint32_t>(peak >> 32U);
                    dynamic_values[10] = 1U; // POLICY_TIMESHARE
                    dynamic_values[11] = context.task_suspend_count();
                    values = dynamic_values;
                } else if (flavor == kTaskVmInfoFlavor || flavor == kTaskVmInfoPurgeableFlavor) {
                    dynamic_values = task_vm_info(address_space, context, requested, flavor == kTaskVmInfoPurgeableFlavor);
                    values = dynamic_values;
                }
                if (values.empty() || requested < values.size()) {
                    result = kMachKernInvalidArgument;
                } else {
                    std::vector<std::byte> reply(40 + values.size_bytes());
                    write_service_reply_header(reply, reply_port, id);
                    std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                    write_u32_le(reply, 36, static_cast<std::uint32_t>(values.size()));
                    for (std::size_t i = 0; i < values.size(); ++i) write_u32_le(reply, 40 + i * 4, values[i]);
                    if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else if (id == kTaskGetSpecialPortMessageId) {
            if (complex || bytes.size() != 36 ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto selector = read_u32_le(bytes, 32);
                const auto found = context.task_special_port(selector);
                if (!found) {
                    result = kMachKernInvalidArgument;
                } else {
                    std::vector<std::byte> reply(40);
                    write_service_reply_header(reply, reply_port, id, true);
                    write_u32_le(reply, 24, 1);
                    write_u32_le(reply, 28, *found);
                    reply[38] = std::byte{kMachMsgTypeMoveSend};
                    if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else if (id == kTaskSetSpecialPortMessageId) {
            if (!complex || bytes.size() != 52U || read_u32_le(bytes, 24) != 1U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) {
                result = kMigBadArguments;
            } else {
                const std::uint32_t new_port = read_u32_le(bytes, 28);
                const std::uint32_t which = read_u32_le(bytes, 48);
                result = context.set_task_special_port(which, new_port) ? kMachKernSuccess : kMachKernInvalidArgument;
            }
        } else if (id == kPortGetServicePortInfoMessageId || id == kPortResetSpecialReplyLinkMessageId) {
            // Release configuration: CONFIG_SERVICE_PORT_INFO and DEBUG/DEVELOPMENT are off.
            result = !complex && bytes.size() == 36 &&
                std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)
                ? kMachKernNotSupported : kMigBadArguments;
        } else if (id == kPortNamesMessageId || id == kPortSpaceInfoMessageId) {
            if (complex || request.size() != kMachMsgHeaderSize) {
                result = kMigBadArguments;
            } else {
                if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
                std::vector<MachMessageOolMemory> arrays{{{}, 28}, {{}, 44}};
                const bool space = id == kPortSpaceInfoMessageId;
                std::vector<std::byte> reply(space ? 100 : 76, std::byte{0});
                if (space) {
                    // ipc_info_space_t followed by tableCnt and treeCnt. XNU
                    // still requires the empty descriptor for the obsolete tree.
                    const auto info = context.snapshot_port_space(arrays[0].bytes);
                    write_u32_le(reply, 68, info.genno_mask);
                    write_u32_le(reply, 72, info.table_size);
                    write_u32_le(reply, 92, info.table_size);
                } else {
                    context.snapshot_port_names(arrays[0].bytes, arrays[1].bytes);
                    const auto count = static_cast<std::uint32_t>(arrays[0].bytes.size() / sizeof(std::uint32_t));
                    write_u32_le(reply, 68, count);
                    write_u32_le(reply, 72, count);
                }
                write_service_reply_header(reply, reply_port, id, true);
                write_u32_le(reply, 24, 2);
                for (const auto& array : arrays) write_ool_array_descriptor(reply, array);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 60);
                if (!context.enqueue_ool_reply(reply_port, std::move(reply), std::move(arrays))) return {kMachSendNoBuffer};
                return {};
            }
        } else if (id == kTaskSetPortSpaceMessageId) {
            if (complex || request.size() != 36U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                result = kMachKernSuccess;
            }
        } else if (id == kPortDnrequestInfoMessageId) {
            if (complex || request.size() != 36U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                std::uint32_t total = 0U, used = 0U;
                result = context.port_dnrequest_info(read_u32_le(bytes, 32), total, used);
                if (result == kMachKernSuccess) {
                    std::vector<std::byte> reply(44U, std::byte{0});
                    write_service_reply_header(reply, reply_port, id);
                    std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                    write_u32_le(reply, 36, total);
                    write_u32_le(reply, 40, used);
                    if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else if (id == kPortSpaceBasicInfoMessageId) {
            if (complex || request.size() != kMachMsgHeaderSize) {
                result = kMigBadArguments;
            } else {
                const auto info = context.port_space_basic_info();
                std::vector<std::byte> reply(60U, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 36, info.genno_mask);
                write_u32_le(reply, 40, info.table_size);
                write_u32_le(reply, 44, info.table_next);
                write_u32_le(reply, 48, info.table_inuse);
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
        } else if (id == kPortRequestNotificationMessageId) {
            if (!complex || request.size() != 60U || read_u32_le(bytes, 24) != 1U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 40)) {
                result = kMigBadArguments;
            } else {
                const auto notify = read_u32_le(bytes, 28);
                const auto poly = static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[38]));
                const auto name = read_u32_le(bytes, 48);
                const auto msgid = read_u32_le(bytes, 52);
                const auto sync = read_u32_le(bytes, 56);
                std::uint32_t prev_port = 0U;
                if (msgid == kMachNotifyDeadName || msgid == kMachNotifySendPossible) {
                    result = context.request_dead_name(name, msgid, sync, notify, poly, prev_port);
                } else {
                    result = kMachKernNotSupported;
                }
                if (result == kMachKernSuccess) {
                    std::vector<std::byte> reply(40U, std::byte{0});
                    write_service_reply_header(reply, reply_port, id, true);
                    write_u32_le(reply, 24, 1U);
                    write_u32_le(reply, 28, prev_port);
                    reply[38] = std::byte{kMachMsgTypeMoveSendOnce};
                    reply[39] = std::byte{0};
                    if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else if (id == kPortInsertRightMessageId) {
            if (!complex || bytes.size() != 52 || read_u32_le(bytes, 24) != 1 || read_u32_le(bytes, 32) != 0 ||
                (read_u32_le(bytes, 36) & 0xff00ffffU) != 0 ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) {
                result = kMigBadArguments;
            } else update_port = true;
        } else if (id == kPortExtractRightMessageId) {
            if (complex || request.size() != 40 ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                std::vector<std::byte> reply(40, std::byte{0});
                write_service_reply_header(reply, reply_port, id, true);
                result = context.enqueue_extracted_right(reply_port, read_u32_le(bytes, 32), read_u32_le(bytes, 36), std::move(reply));
                if (result == kMachSendNoBuffer) return {result};
                if (result == kMachKernSuccess) return {};
            }
        } else if (id == kPortPeekMessageId) {
            if (complex || request.size() != 48 || !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto name = read_u32_le(bytes, 32);
                const auto trailer = read_u32_le(bytes, 36), capacity = read_u32_le(bytes, 44);
                const auto trailer_size = mach_trailer_size(trailer);
                if (name == 0 || name == kMachPortDead) result = kMachKernInvalidRight;
                else if ((trailer & ~kMachRcvTrailerMask) != 0 || trailer_size == 0 ||
                         trailer >= kMachRcvTrailerContext || capacity < trailer_size) result = kMachKernInvalidValue;
                else {
                    const auto peek = context.peek_port_message(name, read_u32_le(bytes, 40));
                    result = peek.result;
                    if (result == 0) {
                        std::vector<std::byte> reply(52 + trailer_size, std::byte{0});
                        write_service_reply_header(reply, reply_port, id);
                        std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                        write_u32_le(reply, 36, peek.sequence);
                        write_u32_le(reply, 40, peek.size);
                        write_u32_le(reply, 44, peek.id);
                        write_u32_le(reply, 48, trailer_size);
                        // Peek returns the queued trailer's original size in its header.
                        write_mach_trailer(std::span{reply}.subspan(52), 8, peek.sequence,
                            peek.guest_sender ? std::optional{context.process_id()} : std::nullopt);
                        if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                        return {};
                    }
                }
            }
        } else if (id == kPortGetAttributesMessageId) {
            if (complex || request.size() != 44 || !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto name = read_u32_le(bytes, 32);
                const auto flavor = read_u32_le(bytes, 36), capacity = read_u32_le(bytes, 40);
                std::array<std::uint32_t, kPortInfoMaxCount> values{};
                const auto attributes = port_attributes(context, name, flavor, capacity, values, reply_port);
                result = attributes.result;
                const auto count = attributes.value;
                if (result == 0) {
                    std::vector<std::byte> reply(40U + count * 4U, std::byte{0});
                    write_service_reply_header(reply, reply_port, id);
                    std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                    write_u32_le(reply, 36, count);
                    for (std::size_t i = 0; i < count; ++i) {
                        write_u32_le(reply, 40 + i * 4, values[i]);
                    }
                    if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else if (id == kPortSetAttributesMessageId || id == kPortAssertAttributesMessageId) {
            if (complex || request.size() < 44 || !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto flavor = read_u32_le(bytes, 36);
                const auto count = read_u32_le(bytes, 40);
                if (count > kPortInfoMaxCount || request.size() != 44U + count * 4U) result = kMigBadArguments;
                else if (id == kPortAssertAttributesMessageId) {
                    if (flavor != kPortGuardInfoFlavor) result = kMachKernInvalidArgument;
                    else if (count < 2) result = kMachKernFailure;
                    else result = context.assert_port_guard(read_u32_le(bytes, 32),
                        read_u32_le(bytes, 44) | (std::uint64_t{read_u32_le(bytes, 48)} << 32));
                } else if (flavor == kPortLimitsInfoFlavor || flavor == kPortDnrequestsSizeFlavor ||
                           flavor == kPortServiceThrottledFlavor) {
                    if (count == 0) result = kMachKernFailure;
                    else update_port = true;
                } else if (flavor == kPortTempOwnerFlavor || flavor == kPortImportanceFlavor || flavor == kPortDenapFlavor) {
                    update_port = true;
                } else {
                    result = kMachKernInvalidArgument;
                }
            }
        } else if (id == kPortGetSetStatusMessageId) {
            if (complex || request.size() != 36 || !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                if (context.queued_message_count(reply_port) >= kMachMsgMaxQueueDepth) return {kMachSendNoBuffer};
                std::vector<std::byte> names;
                result = context.port_set_members(read_u32_le(bytes, 32), names);
                if (result == 0) {
                    std::vector<std::byte> reply(56, std::byte{0});
                    write_service_reply_header(reply, reply_port, id, true);
                    write_u32_le(reply, 24, 1); // Descriptor count.
                    const auto count = static_cast<std::uint32_t>(names.size() / sizeof(std::uint32_t));
                    std::vector<MachMessageOolMemory> arrays;
                    arrays.push_back({std::move(names), 28});
                    write_ool_array_descriptor(reply, arrays.front());
                    std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 44);
                    write_u32_le(reply, 52, count);
                    if (!context.enqueue_ool_reply(reply_port, std::move(reply), std::move(arrays))) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else if (id == kPortDeallocateMessageId || id == kPortModRefsMessageId ||
                   id == kPortMoveMemberMessageId || id == kPortInsertMemberMessageId ||
                   id == kPortExtractMemberMessageId || id == kPortSetSeqnoMessageId ||
                   id == kPortSetMakeSendCountMessageId || id == kPortSetContextMessageId ||
                   id == kPortDestructMessageId || id == kPortGuardMessageId ||
                   id == kPortUnguardMessageId || id == kPortGuardWithFlagsMessageId ||
                   id == kPortSwapGuardMessageId) {
            const auto size = id == kPortDeallocateMessageId ? 36U :
                (id == kPortGuardWithFlagsMessageId || id == kPortSwapGuardMessageId) ? 52U :
                (id == kPortDestructMessageId || id == kPortGuardMessageId) ? 48U :
                (id == kPortModRefsMessageId || id == kPortSetContextMessageId || id == kPortUnguardMessageId ? 44U : 40U);
            if (complex || request.size() != size ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                update_port = true;
            }
        } else if (id == kEventlinkCreateMessageId) {
            if (complex || request.size() != 36U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), request.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto option = read_u32_le(bytes, 32U);
                // XNU osfmk/ipc/ipc_eventlink.c:214 accepts only MELC_OPTION_NO_COPYIN (1).
                if (option != 1U) {
                    result = kMachKernInvalidArgument;
                } else {
                    const auto created = context.create_eventlink_pair();
                    if (!created) {
                        result = kMachKernResourceShortage;
                    } else {
                        std::vector<std::byte> reply(52U, std::byte{0});
                        write_service_reply_header(reply, reply_port, id, true);
                        write_u32_le(reply, 24U, 2U); // msgh_descriptor_count = 2
                        write_u32_le(reply, 28U, created->first);
                        reply[38U] = std::byte{kMachMsgTypeMoveSend};
                        write_u32_le(reply, 40U, created->second);
                        reply[50U] = std::byte{kMachMsgTypeMoveSend};
                        if (!context.enqueue_message(reply_port, std::move(reply))) {
                            (void)context.destroy_eventlink(created->first);
                            (void)context.destroy_eventlink(created->second);
                            return {kMachSendNoBuffer};
                        }
                        return {};
                    }
                }
            }
        } else if (id == kSemaphoreCreateMessageId) {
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
        } else if (id == kTaskSuspendMessageId) {
            if (complex || bytes.size() != kMachMsgHeaderSize) result = kMigBadArguments;
            else {
                context.increment_task_suspend_count();
                result = kMachKernSuccess;
            }
        } else if (id == kTaskResumeMessageId) {
            if (complex || bytes.size() != kMachMsgHeaderSize) result = kMigBadArguments;
            else result = context.decrement_task_suspend_count() ? kMachKernSuccess : kMachKernFailure;
        } else if (id == kTaskPolicySetMessageId) {
            if (complex || bytes.size() < 40 ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto flavor = read_u32_le(bytes, 32);
                const auto count = read_u32_le(bytes, 36);
                if (count > 16U || bytes.size() != 40U + static_cast<std::size_t>(count) * 4U) {
                    result = kMigBadArguments;
                } else if (flavor == 1U /* TASK_CATEGORY_POLICY */) {
                    if (count < 1U) result = kMachKernInvalidArgument;
                    else {
                        context.set_task_category_role(read_u32_le(bytes, 40U));
                        result = kMachKernSuccess;
                    }
                } else if (flavor == 8U /* TASK_BASE_QOS_POLICY */ || flavor == 9U /* TASK_OVERRIDE_QOS_POLICY */) {
                    if (count < 2U) result = kMachKernInvalidArgument;
                    else {
                        const std::array<std::uint32_t, 2> qos{read_u32_le(bytes, 40U), read_u32_le(bytes, 44U)};
                        if (flavor == 8U) context.set_task_base_qos(qos);
                        else context.set_task_override_qos(qos);
                        result = kMachKernSuccess;
                    }
                } else if (flavor == 3U /* TASK_SUPPRESSION_POLICY */) {
                    if (count < 16U) result = kMachKernInvalidArgument;
                    else {
                        std::array<std::uint32_t, 16> pol{};
                        for (std::size_t i = 0U; i < 16U; ++i) pol[i] = read_u32_le(bytes, 40U + i * 4U);
                        context.set_task_suppression_policy(pol);
                        result = kMachKernSuccess;
                    }
                } else {
                    result = kMachKernSuccess;
                }
            }
        } else if (id == kTaskPolicyGetMessageId) {
            if (complex || bytes.size() != 44U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto flavor = read_u32_le(bytes, 32U);
                const auto req_count = read_u32_le(bytes, 36U);
                const bool get_default = read_u32_le(bytes, 40U) != 0U;
                std::vector<std::uint32_t> vals;
                if (flavor == 1U /* TASK_CATEGORY_POLICY */) {
                    if (req_count < 1U) result = kMachKernInvalidArgument;
                    else vals = {get_default ? 0U : context.task_category_role()};
                } else if (flavor == 8U /* TASK_BASE_QOS_POLICY */ || flavor == 9U /* TASK_OVERRIDE_QOS_POLICY */) {
                    if (req_count < 2U) result = kMachKernInvalidArgument;
                    else if (get_default) vals = {0U, 0U};
                    else {
                        const auto qos = (flavor == 8U) ? context.task_base_qos() : context.task_override_qos();
                        vals = {qos[0], qos[1]};
                    }
                } else if (flavor == 3U /* TASK_SUPPRESSION_POLICY */) {
                    if (req_count < 16U) result = kMachKernInvalidArgument;
                    else if (get_default) vals.assign(16U, 0U);
                    else {
                        const auto& pol = context.task_suppression_policy();
                        vals.assign(pol.begin(), pol.end());
                    }
                } else if (flavor == 4U /* TASK_POLICY_STATE */) {
                    result = (req_count < 16U) ? kMachKernInvalidArgument : kMachKernProtectionFailure;
                } else {
                    result = kMachKernInvalidArgument;
                }
                if (result == kMachKernSuccess) {
                    const std::uint32_t out_count = std::min<std::uint32_t>(req_count, static_cast<std::uint32_t>(vals.size()));
                    std::vector<std::byte> reply(44U + static_cast<std::size_t>(out_count) * 4U, std::byte{0});
                    write_service_reply_header(reply, reply_port, id);
                    std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                    write_u32_le(reply, 32, kMachKernSuccess);
                    write_u32_le(reply, 36, out_count);
                    for (std::size_t i = 0U; i < out_count; ++i) write_u32_le(reply, 40U + i * 4U, vals[i]);
                    write_u32_le(reply, 40U + static_cast<std::size_t>(out_count) * 4U, get_default ? 1U : 0U);
                    if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else if (id == kTaskSetExceptionPortsMessageId) {
            if (!complex || bytes.size() != 60 || read_u32_le(bytes, 24) != 1 ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) {
                result = kMigBadArguments;
            } else {
                const auto port = read_u32_le(bytes, 28);
                const auto mask = read_u32_le(bytes, 48);
                const auto behavior = read_u32_le(bytes, 52);
                const auto flavor = read_u32_le(bytes, 56);
                if (port == std::numeric_limits<std::uint32_t>::max()) {
                    result = kMachKernInvalidArgument;
                } else {
                    context.set_exception_ports(std::nullopt, mask, port, behavior, flavor);
                    result = kMachKernSuccess;
                }
            }
        } else if (id == kTaskGetExceptionPortsMessageId || id == kTaskSwapExceptionPortsMessageId) {
            const bool swap = id == kTaskSwapExceptionPortsMessageId;
            const std::size_t expected_size = swap ? 60U : 36U;
            const std::size_t ndr_off = swap ? 40U : 24U;
            if (complex != swap || bytes.size() != expected_size ||
                (swap && read_u32_le(bytes, 24) != 1) ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(),
                            bytes.begin() + static_cast<std::ptrdiff_t>(ndr_off))) {
                result = kMigBadArguments;
            } else {
                const auto mask = read_u32_le(bytes, ndr_off + 8U);
                const auto old_ports = context.get_exception_ports(std::nullopt, mask);
                if (swap) {
                    const auto new_port = read_u32_le(bytes, 28);
                    const auto behavior = read_u32_le(bytes, 52);
                    const auto flavor = read_u32_le(bytes, 56);
                    context.set_exception_ports(std::nullopt, mask, new_port, behavior, flavor);
                }
                const std::size_t count = std::min<std::size_t>(old_ports.size(), 32U);
                std::vector<std::byte> reply(0x1a8U + count * 12U, std::byte{0});
                write_service_reply_header(reply, reply_port, id, true);
                write_u32_le(reply, 24, 32U); // fixed 32-descriptor array
                for (std::size_t i = 0; i < 32U; ++i) {
                    const std::size_t doff = 28U + i * 12U;
                    write_u32_le(reply, doff, i < count ? old_ports[i].port : 0U);
                    reply[doff + 10U] = std::byte{kMachMsgTypeMoveSend};
                    reply[doff + 11U] = std::byte{0};
                }
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 0x19c);
                write_u32_le(reply, 0x1a4, static_cast<std::uint32_t>(count));
                for (std::size_t i = 0; i < count; ++i) {
                    write_u32_le(reply, 0x1a8U + i * 4U, old_ports[i].mask);
                    write_u32_le(reply, 0x1a8U + count * 4U + i * 4U, old_ports[i].behavior);
                    write_u32_le(reply, 0x1a8U + count * 8U + i * 4U, old_ports[i].flavor);
                }
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
        } else if (id == kTaskRegisterHardenedExceptionHandlerMessageId) {
            if (!complex || bytes.size() != 64 || read_u32_le(bytes, 24) != 1 ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) {
                result = kMigBadArguments;
            } else {
                const auto port = read_u32_le(bytes, 28);
                if (port == 0 || port == std::numeric_limits<std::uint32_t>::max()) result = kMachKernInvalidArgument;
                else result = kMachKernSuccess;
            }
        } else if (id == kTaskSetPhysFootprintLimitMessageId) {
            if (complex || bytes.size() != 36U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const auto new_limit = std::bit_cast<std::int32_t>(read_u32_le(bytes, 32U));
                const auto old_limit = context.set_task_phys_footprint_limit_mb(new_limit);
                std::vector<std::byte> reply(40U, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32U, kMachKernSuccess);
                write_u32_le(reply, 36U, std::bit_cast<std::uint32_t>(old_limit));
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
        } else if (id == kTaskSuspend2MessageId) {
            if (complex || bytes.size() != kMachMsgHeaderSize) {
                result = kMigBadArguments;
            } else {
                const auto token = context.create_task_suspend_token();
                if (!token) {
                    result = kMachKernResourceShortage;
                } else {
                    std::vector<std::byte> reply(40U, std::byte{0});
                    write_service_reply_header(reply, reply_port, id, true);
                    write_u32_le(reply, 24U, 1U);
                    write_u32_le(reply, 28U, *token);
                    reply[38] = std::byte{kMachMsgTypeMoveSendOnce};
                    reply[39] = std::byte{0};
                    if (!context.enqueue_message(reply_port, std::move(reply))) {
                        (void)context.consume_task_suspend_token(*token);
                        return {kMachSendNoBuffer};
                    }
                    return {};
                }
            }
        } else if (id == kTaskPurgableInfoMessageId) {
            if (complex || bytes.size() != kMachMsgHeaderSize) {
                result = kMigBadArguments;
            } else {
                // struct vm_purgeable_info: fifo_data[8] + obsolete_data + lifo_data[8] = 17 * 16 = 272 bytes.
                std::vector<std::byte> reply(36U + 272U, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32U, kMachKernSuccess);
                std::array<std::uint64_t, 34> totals{};
                std::unordered_set<std::uint64_t> seen;
                for (const auto& mapping : address_space.mappings()) {
                    if (!mapping.purgeable || mapping.purgeable->state != PurgeableState::volatile_memory) continue;
                    const auto slot = 2U * mapping.purgeable->queue;
                    if (seen.insert(mapping.allocation_id).second) ++totals[slot];
                    totals[slot + 1] += address_space.resident_bytes_in(mapping);
                }
                for (std::size_t i = 0; i < totals.size(); ++i) {
                    write_u32_le(reply, 36 + 8 * i, static_cast<std::uint32_t>(totals[i]));
                    write_u32_le(reply, 40 + 8 * i, static_cast<std::uint32_t>(totals[i] >> 32));
                }
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
        } else if (id == kTaskGetMachVoucherMessageId) {
            if (complex || bytes.size() != 36U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const std::uint32_t which = read_u32_le(bytes, 32U);
                if (which > 1U /* MACH_VOUCHER_SELECTOR_CURRENT/EFFECTIVE */) {
                    result = kMachKernInvalidArgument;
                } else {
                    const std::uint32_t voucher = context.task_mach_voucher();
                    context.retain_voucher_send_right(voucher);
                    std::vector<std::byte> reply(40U, std::byte{0});
                    write_service_reply_header(reply, reply_port, id, true);
                    write_u32_le(reply, 24U, 1U);
                    write_u32_le(reply, 28U, voucher);
                    reply[38] = std::byte{kMachMsgTypeMoveSend};
                    reply[39] = std::byte{0};
                    if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else if (id == kTaskSetMachVoucherMessageId) {
            if (!complex || bytes.size() != 40U || read_u32_le(bytes, 24U) != 1U) {
                result = kMigBadArguments;
            } else {
                const std::uint32_t voucher = read_u32_le(bytes, 28U);
                if (voucher == 0U || voucher == kMachPortDead) {
                    context.set_task_mach_voucher(0U);
                    result = kMachKernSuccess;
                } else if (!context.port_type(voucher)) {
                    result = kMachKernInvalidName;
                } else {
                    context.set_task_mach_voucher(voucher);
                    result = kMachKernSuccess;
                }
            }
        } else if (id == kTaskSwapMachVoucherMessageId) {
            if (!complex || bytes.size() != 52U || read_u32_le(bytes, 24U) != 2U) {
                result = kMigBadArguments;
            } else {
                const std::uint32_t new_voucher = read_u32_le(bytes, 28U);
                if (new_voucher != 0U && new_voucher != kMachPortDead && !context.port_type(new_voucher)) {
                    result = kMachKernInvalidName;
                } else {
                    const std::uint32_t old_voucher = context.task_mach_voucher();
                    context.set_task_mach_voucher(new_voucher == kMachPortDead ? 0U : new_voucher);
                    context.retain_voucher_send_right(old_voucher);
                    std::vector<std::byte> reply(40U, std::byte{0});
                    write_service_reply_header(reply, reply_port, id, true);
                    write_u32_le(reply, 24U, 1U);
                    write_u32_le(reply, 28U, old_voucher);
                    reply[38] = std::byte{kMachMsgTypeMoveSend};
                    reply[39] = std::byte{0};
                    if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                    return {};
                }
            }
        } else if (id == kTaskInspectMessageId) {
            if (complex || bytes.size() != 40U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const std::uint32_t flavor = read_u32_le(bytes, 32U);
                const std::uint32_t req_count = read_u32_le(bytes, 36U);
                if (flavor == 1U /* TASK_INSPECT_BASIC_COUNTS */) {
                    if (req_count < 4U) {
                        result = kMachKernInvalidArgument;
                    } else {
                        std::uint64_t total_instructions = 0U;
                        if (auto* inspector = context.thread_inspector()) {
                            for (const auto tp : inspector->list_active_thread_ports()) {
                                if (const auto insp = inspector->inspect_thread(tp)) {
                                    total_instructions += insp->instructions;
                                }
                            }
                        }
                        if (total_instructions == 0U) total_instructions = 1024U;
                        const std::uint64_t total_cycles = total_instructions;
                        std::vector<std::byte> reply(40U + 16U, std::byte{0});
                        write_service_reply_header(reply, reply_port, id);
                        std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                        write_u32_le(reply, 32U, kMachKernSuccess);
                        write_u32_le(reply, 36U, 4U);
                        write_u32_le(reply, 40U, static_cast<std::uint32_t>(total_instructions));
                        write_u32_le(reply, 44U, static_cast<std::uint32_t>(total_instructions >> 32U));
                        write_u32_le(reply, 48U, static_cast<std::uint32_t>(total_cycles));
                        write_u32_le(reply, 52U, static_cast<std::uint32_t>(total_cycles >> 32U));
                        if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                        return {};
                    }
                } else {
                    result = kMachKernInvalidArgument;
                }
            }
        } else if (id == kTaskGetExcGuardBehaviorMessageId) {
            if (complex || bytes.size() != kMachMsgHeaderSize) {
                result = kMigBadArguments;
            } else {
                std::vector<std::byte> reply(40U, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32U, kMachKernSuccess);
                write_u32_le(reply, 36U, context.task_exc_guard_behavior());
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
        } else if (id == kTaskSetExcGuardBehaviorMessageId) {
            if (complex || bytes.size() != 36U ||
                !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                result = kMigBadArguments;
            } else {
                const std::uint32_t behavior = read_u32_le(bytes, 32U);
                if ((behavior & ~0xffU) != 0U) {
                    result = kMachKernInvalidValue;
                } else {
                    context.set_task_exc_guard_behavior(behavior);
                    result = kMachKernSuccess;
                }
            }
        } else if (id == kMachTaskIsSelfMessageId) {
            if (complex || bytes.size() != kMachMsgHeaderSize) {
                result = kMigBadArguments;
            } else {
                std::vector<std::byte> reply(40U, std::byte{0});
                write_service_reply_header(reply, reply_port, id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32U, kMachKernSuccess);
                write_u32_le(reply, 36U, 1U); // TRUE
                if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
                return {};
            }
        } else if (id == kTaskCreateIdentityTokenMessageId) {
            if (complex || bytes.size() != kMachMsgHeaderSize) {
                result = kMigBadArguments;
            } else {
                const auto token = context.create_task_identity_token();
                if (!token) {
                    result = kMachKernResourceShortage;
                } else {
                    std::vector<std::byte> reply(40U, std::byte{0});
                    write_service_reply_header(reply, reply_port, id, true);
                    write_u32_le(reply, 24U, 1U);
                    write_u32_le(reply, 28U, *token);
                    reply[38] = std::byte{kMachMsgTypeMoveSend};
                    reply[39] = std::byte{0};
                    if (!context.enqueue_message(reply_port, std::move(reply))) {
                        (void)context.release_task_identity_token(*token);
                        return {kMachSendNoBuffer};
                    }
                    return {};
                }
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
        // Moving the vector into the queue preserves its storage. Stage the
        // reply before mutating the port, then fill in the operation result.
        const std::span reply_bytes{reply};
        if (!context.enqueue_message(reply_port, std::move(reply))) return {kMachSendNoBuffer};
        if (update_port) {
            const auto name = read_u32_le(bytes, 32);
            const auto argument = bytes.size() >= 40 ? read_u32_le(bytes, 36) : 0U;
            switch (id) {
            case kPortDeallocateMessageId: result = context.deallocate_port(name); break;
            case kPortInsertRightMessageId:
                result = context.insert_port_right(read_u32_le(bytes, 48), read_u32_le(bytes, 28), argument >> 16);
                break;
            case kPortModRefsMessageId:
                result = context.mod_port_refs(name, argument, std::bit_cast<std::int32_t>(read_u32_le(bytes, 40)));
                break;
            case kPortDestructMessageId:
                result = context.destruct_port(name, std::bit_cast<std::int32_t>(argument),
                    read_u32_le(bytes, 40) | (static_cast<std::uint64_t>(read_u32_le(bytes, 44)) << 32U));
                break;
            case kPortMoveMemberMessageId: result = context.move_port_member(name, argument); break;
            case kPortInsertMemberMessageId: result = context.insert_port_member(name, argument); break;
            case kPortExtractMemberMessageId: result = context.extract_port_member(name, argument); break;
            case kPortSetMakeSendCountMessageId: result = context.set_port_make_send_count(name, argument); break;
            case kPortSetSeqnoMessageId: result = context.set_port_sequence(name, argument); break;
            case kPortSetAttributesMessageId:
                if (argument == kPortLimitsInfoFlavor) {
                    result = context.set_port_queue_limit(name, read_u32_le(bytes, 44));
                } else if (argument == kPortDnrequestsSizeFlavor) {
                    // The obsolete resize request only validates the receive right.
                    result = context.port_queue_limit(name).result;
                } else if (argument == kPortServiceThrottledFlavor) {
                    result = context.set_service_port_throttled(name, read_u32_le(bytes, 44) != 0);
                } else {
                    result = context.set_port_importance(name, argument == kPortTempOwnerFlavor);
                }
                break;
            case kPortSetContextMessageId:
                result = context.set_port_context(name, argument | (static_cast<std::uint64_t>(read_u32_le(bytes, 40)) << 32U));
                break;
            case kPortGuardMessageId:
                result = context.guard_port(name,
                    argument | (static_cast<std::uint64_t>(read_u32_le(bytes, 40)) << 32U),
                    read_u32_le(bytes, 44) != 0U);
                break;
            case kPortUnguardMessageId:
                result = context.unguard_port(name,
                    argument | (static_cast<std::uint64_t>(read_u32_le(bytes, 40)) << 32U));
                break;
            case kPortGuardWithFlagsMessageId:
                result = context.guard_port(name,
                    argument | (static_cast<std::uint64_t>(read_u32_le(bytes, 40)) << 32U),
                    (read_u32_le(bytes, 44) & 1U) != 0U);
                break;
            case kPortSwapGuardMessageId:
                result = context.swap_port_guard(name,
                    argument | (static_cast<std::uint64_t>(read_u32_le(bytes, 40)) << 32U),
                    read_u32_le(bytes, 44) | (static_cast<std::uint64_t>(read_u32_le(bytes, 48)) << 32U));
                break;
            }
            // Removing the reply port's receive right discards its queue,
            // including the response that was just staged.
            if (context.is_receive_port(reply_port)) write_u32_le(reply_bytes, 32, result);
        }
        // Preflight/queue allocation failures cannot consume the caller's
        // only right. Once the reply is queued, MOVE_SEND destruction commits.
        if (destroy) (void)context.destroy_semaphore(*destroy);
        return {};
    } catch (const std::bad_alloc&) {
        if (unpublished_port) (void)context.rollback_reply_port_allocation(*unpublished_port);
        if (reserved) (void)context.discard_reserved_semaphore(*reserved);
        return {kMachSendNoBuffer};
    }
}

[[nodiscard]] MachTrapDispatchError message_wait_deadline(MachContext& context, DarwinHostServices* host,
    bool timed, std::uint32_t timeout, std::uint64_t& deadline) {
    if (!timed) return MachTrapDispatchError::none;
    if (host == nullptr) return MachTrapDispatchError::host_clock_failure;
    const auto now = host->monotonic_time();
    if (!now) return MachTrapDispatchError::host_clock_failure;
    context.expire_waits(now.nanoseconds);
    const auto duration = static_cast<std::uint64_t>(timeout) * 1'000'000;
    if (duration > std::numeric_limits<std::uint64_t>::max() - now.nanoseconds) {
        return MachTrapDispatchError::wait_budget_exhausted;
    }
    deadline = now.nanoseconds + duration;
    return MachTrapDispatchError::none;
}

[[nodiscard]] MachTrapDispatchResult dispatch_mach_message(
    CpuState& state,
    GuestAddressSpace& address_space,
    MachContext& context,
    std::int64_t trap_number,
    DarwinHostServices* host,
    const MachThreadIdentity* wait_thread, MachThreadIdentity caller) {

    constexpr std::uint64_t kobject_call = 0x0000000200000000ULL;
    constexpr std::uint64_t message_queue_call = 0x0000000400000000ULL;
    constexpr auto call_types = kobject_call | message_queue_call;
    const bool packed = trap_number == kMachTrapMessage2;
    std::uint64_t message_address = state.x[0];
    const std::uint64_t raw_options = state.x[1];
    std::uint64_t send_size = packed ? state.x[2] >> 32 : state.x[2];
    const bool vector = packed && (raw_options & kMach64MessageVector) != 0;
    if (!packed && raw_options > std::numeric_limits<std::uint32_t>::max()) {
        return guest_mach_return(state, trap_number, kMachSendInvalidHeader);
    }

    const std::uint32_t options = static_cast<std::uint32_t>(raw_options);
    const bool wants_send = (options & kMachSendMsg) != 0;
    const bool wants_receive = (options & kMachRcvMsg) != 0;
    const auto call_type = raw_options & call_types;
    constexpr auto upper_options = 0xffffffff00000000ULL;
    if (packed) {
        const auto unsupported = raw_options & (upper_options & ~(call_types | kMach64MessageVector));
        const bool valid_send_type = call_type == message_queue_call || (call_type == kobject_call && !vector);
        if (unsupported || (wants_send && !valid_send_type)) {
            return guest_mach_return(state, trap_number, kMachSendInvalidOptions);
        }
    }

    if (!wants_send && !wants_receive) {
        return guest_mach_return(state, trap_number, kMachSendInvalidHeader);
    }
    // mach_msg2 uses MACH_RCV_SYNC_WAIT and MACH_MSG_STRICT_REPLY for
    // synchronous receives on the calling thread's special reply port (both
    // receive-only and combined send+receive XPC pipe routines).
    constexpr std::uint32_t sync_wait = 0x4000U;
    constexpr std::uint32_t send_filter_nonfatal = 0x00010000U;
    constexpr std::uint32_t send_noimportance = 0x00040000U;
    constexpr std::uint32_t send_propagate_qos = 0x00200000U;
    constexpr std::uint32_t send_sync_bootstrap_checkin = 0x00800000U;
    const bool mq = packed && call_type == message_queue_call;
    const auto sync_options = mq && wants_receive ? sync_wait | kMachMsgStrictReply : 0U;
    // The serialized scheduler has no competing CPU priority to override.
    // XNU allows MACH_SEND_* hint flags in MACH64_MSG_OPTION_USER even on
    // receive-only mach_msg2 retries (e.g. libxpc's MACH_RCV_TOO_LARGE retry
    // mask 0x03b10202 retains MACH_SEND_FILTER_NONFATAL / MACH_SEND_SYNC_OVERRIDE).
    const auto send_options = mq
        ? kMachSendOverride | kMachSendSyncOverride | kMachMsgStrictReply |
              send_filter_nonfatal | send_noimportance | send_propagate_qos | send_sync_bootstrap_checkin
        : 0U;
    const auto receive_options = kMachMsgReceiveOptions | (packed ? kMachRcvVoucher : 0) | sync_options;
    const auto supported_options = kMachMsgSimpleSupportedOptions | receive_options | send_options;
    if ((options & ~supported_options) != 0 || mach_trailer_size(options) == 0 ||
        (!wants_receive && (options & receive_options) != 0)) {
        return guest_mach_return(
            state,
            trap_number,
            wants_send ? kMachSendInvalidHeader : kMachRcvInvalidData);
    }
    if (options & sync_options) {
        const auto name = static_cast<std::uint32_t>(state.x[5] >> 32);
        if (!context.is_receive_port(name)) return guest_mach_return(state, trap_number, kMachRcvInvalidName);
        if (!context.owns_special_reply_port(name, caller)) return guest_mach_return(state, trap_number, kMachRcvInvalidArguments);
    }
    if (wants_send && (options & kMachMsgStrictReply)) {
        const auto reply = static_cast<std::uint32_t>(state.x[3] >> 32);
        const auto disposition = (state.x[2] & kMachMsgBitsLocalMask) >> 8;
        const bool valid_null = (reply == 0U && disposition == 0U);
        const bool valid_reply = (reply != 0U && disposition == kMachMsgTypeMakeSendOnce && context.is_receive_port(reply));
        if (!valid_null && !valid_reply) {
            return guest_mach_return(state, trap_number, kMachSendInvalidReply);
        }
    }
    if (!packed && state.x[6] != 0) {
        return guest_mach_return(state, trap_number, kMachSendInvalidNotify);
    }
    if (wait_thread != nullptr || context.next_timer_deadline()) {
        const auto error = refresh_wait_deadlines(context, host);
        if (error != MachTrapDispatchError::none) return {error, trap_number, 0};
    }

    std::optional<MachMessageReceiveBuffers> vector_receive;
    MachMessageBuffer auxiliary_send;
    if (vector) {
        // mach_msg_vector_t contains two LP64 addresses and two 32-bit sizes.
        constexpr std::size_t vector_size = 24;
        constexpr std::uint32_t max_vectors = 2;
        const auto receive_count = static_cast<std::uint32_t>(state.x[6]);
        const auto count = std::max(send_size, static_cast<std::uint64_t>(receive_count));
        if (count == 0) {
            return guest_mach_return(state, trap_number, wants_send ? kMachSendMsgTooSmall : kMachRcvInvalidArguments);
        }
        std::array<std::byte, max_vectors * vector_size> data{};
        if (count > max_vectors || !address_space.read(message_address, std::span{data}.first(count * vector_size))) {
            return guest_mach_return(state, trap_number, wants_send ? kMachSendInvalidData : kMachRcvInvalidArguments);
        }
        if (wants_send && send_size == 0) return guest_mach_return(state, trap_number, kMachSendMsgTooSmall);
        const auto vector_address = [&](std::size_t offset) {
            return read_u32_le(data, offset) | (std::uint64_t{read_u32_le(data, offset + 4)} << 32);
        };
        const auto receive_buffer = [&](std::size_t offset, std::uint64_t fallback) {
            const auto address = vector_address(offset + 8);
            return MachMessageBuffer{address != 0 ? address : fallback, read_u32_le(data, offset + 20)};
        };
        message_address = vector_address(0);
        const auto auxiliary_address = vector_address(vector_size);
        if (send_size == max_vectors) auxiliary_send = {auxiliary_address, read_u32_le(data, vector_size + 16)};
        if (receive_count != 0) {
            vector_receive = MachMessageReceiveBuffers{receive_buffer(0, message_address), {}, true};
            if (receive_count == max_vectors) vector_receive->auxiliary = receive_buffer(vector_size, auxiliary_address);
        }
        send_size = read_u32_le(data, 16);
        if (wants_send && message_address == 0) return guest_mach_return(state, trap_number, kMachSendInvalidData);
    }

    if (wants_send) {
        if (send_size < kMachMsgHeaderSize || (send_size & 3U) != 0) {
            return guest_mach_return(state, trap_number, kMachSendMsgTooSmall);
        }
        if (send_size > kMachMsgMaxInlineSize) {
            return guest_mach_return(state, trap_number, kMachSendTooLarge);
        }

        if (auxiliary_send.capacity != 0 && auxiliary_send.address == 0) {
            return guest_mach_return(state, trap_number, kMachSendInvalidData);
        }
        if (auxiliary_send.capacity != 0 && auxiliary_send.capacity < kMachMsgAuxHeaderSize) {
            return guest_mach_return(state, trap_number, kMachSendAuxTooSmall);
        }
        if (auxiliary_send.capacity > kMachMsgMaxAuxSize) {
            return guest_mach_return(state, trap_number, kMachSendAuxTooLarge);
        }
        MachMessageSend send;
        auto& message = send.message;
        try {
            message.resize(static_cast<std::size_t>(send_size));
            send.auxiliary.resize(static_cast<std::size_t>(auxiliary_send.capacity));
        } catch (const std::bad_alloc&) {
            return guest_mach_return(state, trap_number, kMachSendNoBuffer);
        }
        if (packed) {
            const auto bits = static_cast<std::uint32_t>(state.x[2]);
            const auto descriptors = static_cast<std::uint32_t>(state.x[5]);
            const bool complex = (bits & kMachMsgBitsComplex) != 0;
            const auto prefix = kMachMsgHeaderSize + (complex ? sizeof(std::uint32_t) : 0);
            if (send_size < prefix) return guest_mach_return(state, trap_number, kMachSendMsgTooSmall);
            if (!complex && descriptors != 0) return guest_mach_return(state, trap_number, kMachSendTooLarge);
            constexpr auto min_descriptor_size = 12U;
            if (descriptors > (send_size - prefix) / min_descriptor_size) {
                return guest_mach_return(state, trap_number, kMachSendMsgTooSmall);
            }
            write_u32_le(message, 0, bits);
            write_u32_le(message, 4, static_cast<std::uint32_t>(send_size));
            write_u32_le(message, 8, static_cast<std::uint32_t>(state.x[3]));
            write_u32_le(message, 12, static_cast<std::uint32_t>(state.x[3] >> 32));
            write_u32_le(message, 16, static_cast<std::uint32_t>(state.x[4]));
            write_u32_le(message, 20, static_cast<std::uint32_t>(state.x[4] >> 32));
            if (complex) write_u32_le(message, kMachMsgHeaderSize, descriptors);
            if (send_size > prefix && (message_address > std::numeric_limits<std::uint64_t>::max() - prefix ||
                !address_space.read(message_address + prefix, std::span{message}.subspan(prefix)))) {
                return guest_mach_return(state, trap_number, kMachSendInvalidData);
            }
        } else if (!address_space.read(message_address, message)) {
            return guest_mach_return(state, trap_number, kMachSendInvalidData);
        }
        // The transport synthesizes the auxiliary header from the vector size.
        if (send.auxiliary.size() > kMachMsgAuxHeaderSize &&
            (auxiliary_send.address > std::numeric_limits<std::uint64_t>::max() - kMachMsgAuxHeaderSize ||
             !address_space.read(auxiliary_send.address + kMachMsgAuxHeaderSize, std::span{send.auxiliary}.subspan(kMachMsgAuxHeaderSize)))) {
            return guest_mach_return(state, trap_number, kMachSendInvalidData);
        }

        const std::span<const std::byte> const_message{message};
        const std::uint32_t bits = read_u32_le(const_message, 0);
        const std::uint32_t destination_port = read_u32_le(const_message, 8);
        if ((bits & kMachMsgBitsComplex) != 0 &&
            (context.is_local_message_destination(destination_port) || context.is_host_service_port(destination_port))) {
            if (message.size() < kMachMsgHeaderSize + sizeof(std::uint32_t)) {
                return guest_mach_return(state, trap_number, kMachSendMsgTooSmall);
            }
            const auto descriptor_count = read_u32_le(const_message, kMachMsgHeaderSize);
            if (descriptor_count > kMachMsgMaxDescriptors) return guest_mach_return(state, trap_number, kMachSendTooLarge);
            std::size_t offset = kMachMsgHeaderSize + sizeof(std::uint32_t);
            std::uint64_t total_ool_size = 0;
            std::size_t total_ool_ports = 0;
            try {
                send.out_of_line_memory.reserve(descriptor_count);
                for (std::uint32_t index = 0; index < descriptor_count; ++index) {
                    if (offset > message.size() || message.size() - offset < 12) {
                        return guest_mach_return(state, trap_number, kMachSendMsgTooSmall);
                    }
                    const auto type = std::to_integer<std::uint32_t>(message[offset + 11]);
                    if (type == 0) {
                        offset += 12;
                        continue;
                    }
                    if (type != 1 && type != 2 && type != 3) {
                        return guest_mach_return(state, trap_number, kMachSendInvalidType);
                    }
                    if (message.size() - offset < 16) {
                        return guest_mach_return(state, trap_number, kMachSendMsgTooSmall);
                    }
                    const auto source = read_u32_le(const_message, offset) |
                        (std::uint64_t{read_u32_le(const_message, offset + 4)} << 32U);
                    const auto deallocate = std::to_integer<std::uint32_t>(message[offset + 8]);
                    const auto copy = std::to_integer<std::uint32_t>(message[offset + 9]);
                    const auto disposition = std::to_integer<std::uint32_t>(message[offset + 10]);
                    const auto count = read_u32_le(const_message, offset + 12);
                    const bool port_array = type == 2;
                    if (port_array && count > kMachMsgMaxOolPortCount - total_ool_ports) {
                        return guest_mach_return(state, trap_number, kMachSendTooLarge);
                    }
                    if (deallocate > 1 || copy > 1 ||
                        (port_array &&
                         (disposition < kMachMsgTypeMoveSend || disposition > kMachMsgTypeMakeSendOnce))) {
                        return guest_mach_return(state, trap_number, kMachSendInvalidType);
                    }
                    const auto size = port_array ? std::size_t{count} * sizeof(std::uint32_t) : count;
                    if (size > kMachMsgMaxOolSize - total_ool_size ||
                        (size != 0 && (source == 0 || source > std::numeric_limits<std::uint64_t>::max() - size))) {
                        return guest_mach_return(state, trap_number, kMachSendInvalidMemory);
                    }
                    if (deallocate != 0 && size != 0) {
                        const auto source_page = source & ~(GuestAddressSpace::kPageSize - 1);
                        const auto rounded_size = round_up_guest_page(source + size - source_page);
                        if (!rounded_size || source_page > std::numeric_limits<std::uint64_t>::max() - *rounded_size) {
                            return guest_mach_return(state, trap_number, kMachSendInvalidMemory);
                        }
                        send.source_deallocations.emplace_back(source_page, *rounded_size);
                    }
                    std::vector<std::byte> snapshot(size);
                    if (size != 0 && !address_space.read(source, snapshot)) {
                        return guest_mach_return(state, trap_number, kMachSendInvalidMemory);
                    }
                    if (port_array) {
                        MachMessageOolPortArray transfer{{}, offset, source, disposition};
                        transfer.names.reserve(count);
                        for (std::size_t item = 0; item < count; ++item) {
                            transfer.names.push_back(read_u32_le(snapshot, item * sizeof(std::uint32_t)));
                        }
                        send.out_of_line_ports.push_back(std::move(transfer));
                        total_ool_ports += count;
                    } else {
                        send.out_of_line_memory.push_back({std::move(snapshot), offset, source, type});
                    }
                    total_ool_size += size;
                    offset += 16;
                }
            } catch (const std::bad_alloc&) {
                return guest_mach_return(state, trap_number, kMachSendNoBuffer);
            }
        }
        const auto message_id = read_u32_le(const_message, 20);
        const bool is_thread_target = context.has_thread_port(destination_port);
        const bool is_eventlink_target = context.is_eventlink_port(destination_port);
        const bool is_task_suspend_token = context.is_task_suspend_token_port(destination_port);
        const bool is_task_identity_token = context.is_task_identity_token_port(destination_port);
        const bool complex_task_message = (destination_port == context.task_self_port() &&
            (message_id == kSemaphoreDestroyMessageId || message_id == kVmMapMessageId ||
             message_id == kVmWriteMessageId ||
             message_id == kVmMakeMemoryEntry64MessageId ||
             message_id == kVmRemapMessageId || message_id == kVmRemapNewMessageId ||
             message_id == kPortRequestNotificationMessageId ||
             message_id == kPortAllocateFullMessageId || message_id == kPortInsertRightMessageId ||
             message_id == kPortConstructMessageId || message_id == kPortsRegisterMessageId ||
             message_id == kTaskSetSpecialPortMessageId ||
             message_id == kTaskSetExceptionPortsMessageId ||
             message_id == kTaskSwapExceptionPortsMessageId ||
             message_id == kTaskSetMachVoucherMessageId ||
             message_id == kTaskSwapMachVoucherMessageId ||
             message_id == kTaskRegisterHardenedExceptionHandlerMessageId)) ||
            (is_thread_target && (message_id == kThreadSetSpecialPortMessageId ||
             message_id == kThreadSetExceptionPortsMessageId ||
             message_id == kThreadSwapExceptionPortsMessageId ||
             message_id == kThreadSetMachVoucherMessageId ||
             message_id == kThreadSwapMachVoucherMessageId ||
             message_id == kThreadAdoptExceptionHandlerMessageId)) ||
            (destination_port == context.host_self_port() &&
             message_id == kHostRequestNotificationMessageId) ||
            (is_eventlink_target && message_id == kEventlinkAssociateMessageId);
        const bool local_service = destination_port == context.task_self_port() ||
            destination_port == context.host_self_port() || MachContext::clock_id(destination_port).has_value() ||
            is_thread_target || is_eventlink_target || is_task_suspend_token || is_task_identity_token;
        if ((bits & kMachMsgBitsComplex) != 0 && !complex_task_message && local_service) {
            return guest_mach_return(state, trap_number, kMachSendInvalidType);
        }

        const auto clock = MachContext::clock_id(destination_port);
        const bool host_svc = context.is_host_service_port(destination_port);
        const bool service = destination_port == context.task_self_port() || destination_port == context.host_self_port() ||
            clock.has_value() || is_thread_target || is_eventlink_target ||
            is_task_suspend_token || is_task_identity_token;
        if (packed && ((service && (call_type != kobject_call || !wants_receive)) ||
                       (!service && !host_svc && call_type != message_queue_call))) {
            return guest_mach_return(state, trap_number, kMachSendInvalidOptions);
        }
        if (destination_port == context.task_self_port()) {
            const auto result = dispatch_task_request(message, context, host, address_space);
            if (result.error != MachTrapDispatchError::none) return {result.error, trap_number, 0};
            if (result.status != kMachMsgSuccess) return guest_mach_return(state, trap_number, result.status);
        } else if (is_thread_target) {
            const std::span<const std::byte> bytes{message};
            const bool complex = (bits & kMachMsgBitsComplex) != 0;
            if (const auto err = validate_service_header(bytes, context, complex); err != 0) {
                return guest_mach_return(state, trap_number, err);
            }
            const auto reply_port = read_u32_le(bytes, 12);
            const auto caller_id = caller;
            const auto write_u64 = [](std::span<std::byte> out, std::size_t off, std::uint64_t val) {
                write_u32_le(out, off, static_cast<std::uint32_t>(val & 0xffffffffULL));
                write_u32_le(out, off + 4U, static_cast<std::uint32_t>(val >> 32U));
            };
            const auto read_u64 = [](std::span<const std::byte> in, std::size_t off) -> std::uint64_t {
                return static_cast<std::uint64_t>(read_u32_le(in, off)) |
                       (static_cast<std::uint64_t>(read_u32_le(in, off + 4U)) << 32U);
            };
            std::uint32_t ret = kMigBadId;
            bool replied = false;
            if (message_id == kThreadSuspendMessageId) {
                if (complex || bytes.size() != 24U) {
                    ret = kMigBadArguments;
                } else {
                    ret = context.suspend_thread(destination_port);
                }
            } else if (message_id == kThreadResumeMessageId) {
                if (complex || bytes.size() != 24U) {
                    ret = kMigBadArguments;
                } else {
                    ret = context.resume_thread(destination_port);
                }
            } else if (message_id == kThreadAbortMessageId ||
                       message_id == kThreadAbortSafelyMessageId ||
                       message_id == kThreadDepressAbortMessageId) {
                if (complex || bytes.size() != 24U) {
                    ret = kMigBadArguments;
                } else {
                    ret = kMachKernSuccess;
                }
            } else if (message_id == kThreadGetSpecialPortMessageId) {
                if (complex || bytes.size() != 36U ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                    ret = kMigBadArguments;
                } else {
                    const std::uint32_t which = read_u32_le(bytes, 32U);
                    if (which < 1U || which > 3U /* THREAD_KERNEL/INSPECT/READ_PORT */) {
                        ret = kMachKernInvalidArgument;
                    } else {
                        std::vector<std::byte> reply(40U, std::byte{0});
                        write_service_reply_header(reply, reply_port, message_id, true);
                        write_u32_le(reply, 24, 1U);
                        write_u32_le(reply, 28, destination_port);
                        reply[38] = std::byte{kMachMsgTypeMoveSend};
                        if (!context.enqueue_message(reply_port, std::move(reply))) {
                            return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                        }
                        replied = true;
                    }
                }
            } else if (message_id == kThreadSetSpecialPortMessageId) {
                if (!complex || bytes.size() != 52U || read_u32_le(bytes, 24) != 1U ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) {
                    ret = kMigBadArguments;
                } else {
                    const std::uint32_t which = read_u32_le(bytes, 48U);
                    ret = (which == 1U /* THREAD_KERNEL_PORT */) ? kMachKernNoAccess : kMachKernInvalidArgument;
                }
            } else if (message_id == kThreadInfoMessageId) {
                if (complex || bytes.size() != 40U ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                    ret = kMigBadArguments;
                } else {
                    const std::uint32_t flavor = read_u32_le(bytes, 32);
                    const std::uint32_t max_count = std::min<std::uint32_t>(read_u32_le(bytes, 36), 32U);
                    std::optional<GuestThreadInspection> insp;
                    if (auto* inspector = context.thread_inspector()) {
                        insp = inspector->inspect_thread(destination_port);
                    }
                    if (!insp) {
                        if (const auto id_opt = context.find_thread_by_port(destination_port)) {
                            GuestThreadInspection fallback{};
                            fallback.identity = *id_opt;
                            fallback.cpu = (destination_port == caller_id.thread_self_port) ? &state : nullptr;
                            fallback.thread_handle = (fallback.cpu && fallback.cpu->tpidrro_el0 != 0U)
                                ? fallback.cpu->tpidrro_el0 : id_opt->thread_id;
                            fallback.run_state = context.thread_suspend_count(destination_port) != 0U ? 2U : 1U;
                            insp = fallback;
                        }
                    }
                    if (!insp) {
                        ret = kMachKernInvalidArgument;
                    } else if (flavor == 3U /* THREAD_BASIC_INFO */) {
                        constexpr std::uint32_t kCount = 10U;
                        if (max_count < kCount) {
                            ret = kMachKernInvalidArgument;
                        } else {
                            std::vector<std::byte> reply(40U + kCount * 4U, std::byte{0});
                            write_service_reply_header(reply, reply_port, message_id);
                            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                            write_u32_le(reply, 32, kMachKernSuccess);
                            write_u32_le(reply, 36, kCount);
                            const std::uint64_t usec_total = insp->instructions / 1000ULL;
                            write_u32_le(reply, 40U + 0U, static_cast<std::uint32_t>(usec_total / 1000000ULL));
                            write_u32_le(reply, 40U + 4U, static_cast<std::uint32_t>(usec_total % 1000000ULL));
                            write_u32_le(reply, 40U + 20U, 1U); // POLICY_TIMESHARE
                            write_u32_le(reply, 40U + 24U, insp->run_state);
                            write_u32_le(reply, 40U + 32U, context.thread_suspend_count(destination_port));
                            if (!context.enqueue_message(reply_port, std::move(reply))) {
                                return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                            }
                            replied = true;
                        }
                    } else if (flavor == 4U /* THREAD_IDENTIFIER_INFO */) {
                        constexpr std::uint32_t kCount = 6U;
                        if (max_count < kCount) {
                            ret = kMachKernInvalidArgument;
                        } else {
                            std::vector<std::byte> reply(40U + kCount * 4U, std::byte{0});
                            write_service_reply_header(reply, reply_port, message_id);
                            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                            write_u32_le(reply, 32, kMachKernSuccess);
                            write_u32_le(reply, 36, kCount);
                            write_u64(reply, 40U + 0U, insp->identity.thread_id);
                            write_u64(reply, 40U + 8U, insp->thread_handle);
                            write_u64(reply, 40U + 16U, insp->dispatch_qaddr);
                            if (!context.enqueue_message(reply_port, std::move(reply))) {
                                return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                            }
                            replied = true;
                        }
                    } else if (flavor == 5U /* THREAD_EXTENDED_INFO */) {
                        constexpr std::uint32_t kCount = 28U; // 112 bytes
                        if (max_count < kCount) {
                            ret = kMachKernInvalidArgument;
                        } else {
                            std::vector<std::byte> reply(40U + kCount * 4U, std::byte{0});
                            write_service_reply_header(reply, reply_port, message_id);
                            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                            write_u32_le(reply, 32, kMachKernSuccess);
                            write_u32_le(reply, 36, kCount);
                            write_u64(reply, 40U + 0U, insp->instructions); // pth_user_time (ns)
                            write_u32_le(reply, 40U + 20U, 1U);             // pth_policy = POLICY_TIMESHARE
                            write_u32_le(reply, 40U + 24U, insp->run_state);
                            write_u32_le(reply, 40U + 36U, 31U);            // pth_curpri
                            write_u32_le(reply, 40U + 40U, 31U);            // pth_priority
                            write_u32_le(reply, 40U + 44U, 63U);            // pth_maxpriority
                            const std::string tname = context.thread_name(insp->identity.thread_id);
                            const std::size_t n = std::min<std::size_t>(tname.size(), 63U);
                            for (std::size_t i = 0; i < n; ++i) {
                                reply[40U + 48U + i] = static_cast<std::byte>(static_cast<unsigned char>(tname[i]));
                            }
                            if (!context.enqueue_message(reply_port, std::move(reply))) {
                                return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                            }
                            replied = true;
                        }
                    } else if (flavor == 10U /* THREAD_SCHED_TIMESHARE_INFO */ ||
                               flavor == 11U /* THREAD_SCHED_RR_INFO */ ||
                               flavor == 12U /* THREAD_SCHED_FIFO_INFO */) {
                        const std::uint32_t kCount = (flavor == 12U) ? 4U : 5U;
                        if (max_count < kCount) {
                            ret = kMachKernInvalidArgument;
                        } else {
                            std::vector<std::byte> reply(40U + kCount * 4U, std::byte{0});
                            write_service_reply_header(reply, reply_port, message_id);
                            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                            write_u32_le(reply, 32, kMachKernSuccess);
                            write_u32_le(reply, 36, kCount);
                            write_u32_le(reply, 40U + 0U, 63U); // max_priority
                            write_u32_le(reply, 40U + 4U, 31U); // base_priority
                            if (flavor == 10U) write_u32_le(reply, 40U + 8U, 31U);      // cur_priority
                            else if (flavor == 11U) write_u32_le(reply, 40U + 8U, 10U); // quantum
                            if (!context.enqueue_message(reply_port, std::move(reply))) {
                                return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                            }
                            replied = true;
                        }
                    } else {
                        ret = kMachKernInvalidArgument;
                    }
                }
            } else if (message_id == kThreadGetStateMessageId) {
                if (complex || bytes.size() != 40U ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                    ret = kMigBadArguments;
                } else {
                    const std::uint32_t flavor = read_u32_le(bytes, 32);
                    const std::uint32_t max_count = std::min<std::uint32_t>(read_u32_le(bytes, 36), 0x510U);
                    CpuState* target_cpu = nullptr;
                    if (destination_port == caller_id.thread_self_port) {
                        target_cpu = &state;
                    } else if (auto* inspector = context.thread_inspector()) {
                        if (const auto insp = inspector->inspect_thread(destination_port)) {
                            target_cpu = insp->cpu;
                        }
                    }
                    if (target_cpu == nullptr) {
                        ret = kMachKernInvalidArgument;
                    } else if (flavor == 6U /* ARM_THREAD_STATE64 */) {
                        constexpr std::uint32_t kCount = 68U; // 272 bytes
                        if (max_count < kCount) {
                            ret = kMachKernInvalidArgument;
                        } else {
                            std::vector<std::byte> reply(40U + kCount * 4U, std::byte{0});
                            write_service_reply_header(reply, reply_port, message_id);
                            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                            write_u32_le(reply, 32, kMachKernSuccess);
                            write_u32_le(reply, 36, kCount);
                            for (std::size_t i = 0; i < 29U; ++i) write_u64(reply, 40U + i * 8U, target_cpu->x[i]);
                            write_u64(reply, 40U + 232U, target_cpu->x[29]);
                            write_u64(reply, 40U + 240U, target_cpu->x[30]);
                            write_u64(reply, 40U + 248U, target_cpu->sp);
                            write_u64(reply, 40U + 256U, target_cpu->pc);
                            write_u32_le(reply, 40U + 264U, target_cpu->pstate);
                            write_u32_le(reply, 40U + 268U, 1U); // __DARWIN_ARM_THREAD_STATE64_FLAGS_NO_PTRAUTH
                            if (!context.enqueue_message(reply_port, std::move(reply))) {
                                return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                            }
                            replied = true;
                        }
                    } else if (flavor == 17U /* ARM_NEON_STATE64 */) {
                        constexpr std::uint32_t kCount = 132U; // 528 bytes
                        if (max_count < kCount) {
                            ret = kMachKernInvalidArgument;
                        } else {
                            std::vector<std::byte> reply(40U + kCount * 4U, std::byte{0});
                            write_service_reply_header(reply, reply_port, message_id);
                            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                            write_u32_le(reply, 32, kMachKernSuccess);
                            write_u32_le(reply, 36, kCount);
                            for (std::size_t i = 0; i < 32U; ++i) {
                                write_u64(reply, 40U + i * 16U, target_cpu->vectors[i].low);
                                write_u64(reply, 40U + i * 16U + 8U, target_cpu->vectors[i].high);
                            }
                            write_u32_le(reply, 40U + 512U, target_cpu->fpsr);
                            write_u32_le(reply, 40U + 516U, target_cpu->fpcr);
                            if (!context.enqueue_message(reply_port, std::move(reply))) {
                                return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                            }
                            replied = true;
                        }
                    } else if (flavor == 7U /* ARM_EXCEPTION_STATE64 */ || flavor == 15U /* ARM_DEBUG_STATE64 */) {
                        const std::uint32_t count = (flavor == 7U) ? 4U : 130U;
                        if (max_count < count) {
                            ret = kMachKernInvalidArgument;
                        } else {
                            std::vector<std::byte> reply(40U + static_cast<std::size_t>(count) * 4U, std::byte{0});
                            write_service_reply_header(reply, reply_port, message_id);
                            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                            write_u32_le(reply, 32, kMachKernSuccess);
                            write_u32_le(reply, 36, count);
                            if (!context.enqueue_message(reply_port, std::move(reply))) {
                                return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                            }
                            replied = true;
                        }
                    } else {
                        ret = kMachKernInvalidArgument;
                    }
                }
            } else if (message_id == kThreadSetStateMessageId) {
                if (complex || bytes.size() < 40U ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                    ret = kMigBadArguments;
                } else {
                    const std::uint32_t flavor = read_u32_le(bytes, 32);
                    const std::uint32_t count = read_u32_le(bytes, 36);
                    if (count > 0x510U || bytes.size() != 40U + static_cast<std::size_t>(count) * 4U) {
                        ret = kMigBadArguments;
                    } else {
                        const bool is_self = (destination_port == caller_id.thread_self_port);
                        CpuState* target_cpu = nullptr;
                        if (!is_self) {
                            if (auto* inspector = context.thread_inspector()) {
                                if (const auto insp = inspector->inspect_thread(destination_port)) {
                                    target_cpu = insp->cpu;
                                }
                            }
                        } else {
                            target_cpu = &state;
                        }
                        if (target_cpu == nullptr) {
                            ret = kMachKernInvalidArgument;
                        } else if (flavor == 6U /* ARM_THREAD_STATE64 */) {
                            if (is_self || count != 68U) {
                                ret = kMachKernInvalidArgument;
                            } else {
                                for (std::size_t i = 0; i < 29U; ++i) target_cpu->x[i] = read_u64(bytes, 40U + i * 8U);
                                target_cpu->x[29] = read_u64(bytes, 40U + 232U);
                                target_cpu->x[30] = read_u64(bytes, 40U + 240U);
                                target_cpu->sp = read_u64(bytes, 40U + 248U);
                                target_cpu->pc = read_u64(bytes, 40U + 256U);
                                target_cpu->pstate = read_u32_le(bytes, 40U + 264U) & 0xf0000000U;
                                ret = kMachKernSuccess;
                            }
                        } else if (flavor == 17U /* ARM_NEON_STATE64 */) {
                            if (count != 132U) {
                                ret = kMachKernInvalidArgument;
                            } else {
                                for (std::size_t i = 0; i < 32U; ++i) {
                                    target_cpu->vectors[i].low = read_u64(bytes, 40U + i * 16U);
                                    target_cpu->vectors[i].high = read_u64(bytes, 40U + i * 16U + 8U);
                                }
                                target_cpu->fpsr = read_u32_le(bytes, 40U + 512U);
                                target_cpu->fpcr = read_u32_le(bytes, 40U + 516U);
                                ret = kMachKernSuccess;
                            }
                        } else if (flavor == 7U /* ARM_EXCEPTION_STATE64 */) {
                            ret = (count == 4U) ? kMachKernSuccess : kMachKernInvalidArgument;
                        } else if (flavor == 15U /* ARM_DEBUG_STATE64 */) {
                            ret = (count == 130U) ? kMachKernSuccess : kMachKernInvalidArgument;
                        } else {
                            ret = kMachKernInvalidArgument;
                        }
                    }
                }
            } else if (message_id == kThreadPolicyLegacyMessageId || message_id == kThreadPolicySetMessageId) {
                if (complex || bytes.size() < 40 ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                    ret = kMigBadArguments;
                } else {
                    const auto count = read_u32_le(bytes, 36);
                    const std::size_t expected = (message_id == kThreadPolicyLegacyMessageId ? 44U : 40U) +
                                                 static_cast<std::size_t>(count) * 4U;
                    ret = (count <= 16U && bytes.size() == expected)
                        ? kMachKernSuccess : kMigBadArguments;
                }
            } else if (message_id == kThreadPolicyGetMessageId) {
                if (complex || bytes.size() != 44 ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                    ret = kMigBadArguments;
                } else {
                    const std::uint32_t count = std::min<std::uint32_t>(read_u32_le(bytes, 36), 16U);
                    std::vector<std::byte> reply(44U + static_cast<std::size_t>(count) * 4U, std::byte{0});
                    write_service_reply_header(reply, reply_port, message_id);
                    std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                    write_u32_le(reply, 32, kMachKernSuccess);
                    write_u32_le(reply, 36, count);
                    // get_default at offset 40 + count*4 remains 0 (standard / non-realtime)
                    if (!context.enqueue_message(reply_port, std::move(reply))) {
                        return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                    }
                    replied = true;
                }
            } else if (message_id == kThreadGetMachVoucherMessageId) {
                if (complex || bytes.size() != 36U ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                    ret = kMigBadArguments;
                } else {
                    const std::uint32_t which = read_u32_le(bytes, 32U);
                    if (which > 1U /* MACH_VOUCHER_SELECTOR_CURRENT/EFFECTIVE */) {
                        ret = kMachKernInvalidArgument;
                    } else {
                        std::uint32_t voucher = context.thread_mach_voucher(destination_port);
                        if (voucher == 0U && which == 1U) voucher = context.task_mach_voucher();
                        context.retain_voucher_send_right(voucher);
                        std::vector<std::byte> reply(40U, std::byte{0});
                        write_service_reply_header(reply, reply_port, message_id, true);
                        write_u32_le(reply, 24U, 1U);
                        write_u32_le(reply, 28U, voucher);
                        reply[38] = std::byte{kMachMsgTypeMoveSend};
                        reply[39] = std::byte{0};
                        if (!context.enqueue_message(reply_port, std::move(reply))) {
                            return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                        }
                        replied = true;
                    }
                }
            } else if (message_id == kThreadSetMachVoucherMessageId) {
                if (!complex || bytes.size() != 40U || read_u32_le(bytes, 24U) != 1U) {
                    ret = kMigBadArguments;
                } else {
                    const std::uint32_t voucher = read_u32_le(bytes, 28U);
                    if (voucher == 0U || voucher == kMachPortDead) {
                        context.set_thread_mach_voucher(destination_port, 0U);
                        ret = kMachKernSuccess;
                    } else if (!context.port_type(voucher)) {
                        ret = kMachKernInvalidName;
                    } else {
                        context.set_thread_mach_voucher(destination_port, voucher);
                        ret = kMachKernSuccess;
                    }
                }
            } else if (message_id == kThreadSwapMachVoucherMessageId) {
                if (!complex || bytes.size() != 52U || read_u32_le(bytes, 24U) != 2U) {
                    ret = kMigBadArguments;
                } else {
                    const std::uint32_t new_voucher = read_u32_le(bytes, 28U);
                    if (new_voucher != 0U && new_voucher != kMachPortDead && !context.port_type(new_voucher)) {
                        ret = kMachKernInvalidName;
                    } else {
                        const std::uint32_t old_voucher = context.thread_mach_voucher(destination_port);
                        context.set_thread_mach_voucher(destination_port, new_voucher == kMachPortDead ? 0U : new_voucher);
                        context.retain_voucher_send_right(old_voucher);
                        std::vector<std::byte> reply(40U, std::byte{0});
                        write_service_reply_header(reply, reply_port, message_id, true);
                        write_u32_le(reply, 24U, 1U);
                        write_u32_le(reply, 28U, old_voucher);
                        reply[38] = std::byte{kMachMsgTypeMoveSend};
                        reply[39] = std::byte{0};
                        if (!context.enqueue_message(reply_port, std::move(reply))) {
                            return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                        }
                        replied = true;
                    }
                }
            } else if (message_id == kThreadSetExceptionPortsMessageId ||
                       message_id == kThreadAdoptExceptionHandlerMessageId) {
                if (!complex || bytes.size() != 60 || read_u32_le(bytes, 24) != 1 ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) {
                    ret = kMigBadArguments;
                } else {
                    const auto port = read_u32_le(bytes, 28);
                    const auto mask = read_u32_le(bytes, 48);
                    const auto behavior = read_u32_le(bytes, 52);
                    const auto flavor = read_u32_le(bytes, 56);
                    context.set_exception_ports(destination_port, mask, port, behavior, flavor);
                    ret = kMachKernSuccess;
                }
            } else if (message_id == kThreadGetExceptionPortsMessageId ||
                       message_id == kThreadSwapExceptionPortsMessageId) {
                const bool swap = message_id == kThreadSwapExceptionPortsMessageId;
                const std::size_t expected_size = swap ? 60U : 36U;
                const std::size_t ndr_off = swap ? 40U : 24U;
                if (complex != swap || bytes.size() != expected_size ||
                    (swap && read_u32_le(bytes, 24) != 1) ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(),
                                bytes.begin() + static_cast<std::ptrdiff_t>(ndr_off))) {
                    ret = kMigBadArguments;
                } else {
                    const auto mask = read_u32_le(bytes, ndr_off + 8U);
                    const auto old_ports = context.get_exception_ports(destination_port, mask);
                    if (swap) {
                        context.set_exception_ports(
                            destination_port, mask, read_u32_le(bytes, 28), read_u32_le(bytes, 52), read_u32_le(bytes, 56));
                    }
                    const std::size_t count = std::min<std::size_t>(old_ports.size(), 32U);
                    std::vector<std::byte> reply(0x1a8U + count * 12U, std::byte{0});
                    write_service_reply_header(reply, reply_port, message_id, true);
                    write_u32_le(reply, 24, 32U);
                    for (std::size_t i = 0; i < 32U; ++i) {
                        const std::size_t doff = 28U + i * 12U;
                        write_u32_le(reply, doff, i < count ? old_ports[i].port : 0U);
                        reply[doff + 10U] = std::byte{kMachMsgTypeMoveSend};
                        reply[doff + 11U] = std::byte{0};
                    }
                    std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 0x19c);
                    write_u32_le(reply, 0x1a4, static_cast<std::uint32_t>(count));
                    for (std::size_t i = 0; i < count; ++i) {
                        write_u32_le(reply, 0x1a8U + i * 4U, old_ports[i].mask);
                        write_u32_le(reply, 0x1a8U + count * 4U + i * 4U, old_ports[i].behavior);
                        write_u32_le(reply, 0x1a8U + count * 8U + i * 4U, old_ports[i].flavor);
                    }
                    if (!context.enqueue_message(reply_port, std::move(reply))) {
                        return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                    }
                    replied = true;
                }
            }
            if (!replied) {
                std::vector<std::byte> reply(36, std::byte{0});
                write_service_reply_header(reply, reply_port, message_id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32, ret);
                if (!context.enqueue_message(reply_port, std::move(reply))) {
                    return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                }
            }
        } else if (is_eventlink_target) {
            const std::span<const std::byte> bytes{message};
            const bool complex = (bits & kMachMsgBitsComplex) != 0;
            const auto reply_port = read_u32_le(bytes, 12U);
            const auto remote_disp = bits & 0xffU;
            const auto local_disp = (bits >> 8U) & 0xffU;
            if (read_u32_le(bytes, 4U) != bytes.size()) return guest_mach_return(state, trap_number, kMachSendInvalidData);
            if (read_u32_le(bytes, 16U) != 0U) return guest_mach_return(state, trap_number, kMachSendInvalidVoucher);
            if (!context.is_receive_port(reply_port)) return guest_mach_return(state, trap_number, kMachSendInvalidReply);
            const bool valid_disp = (message_id == kEventlinkDestroyMessageId)
                ? ((remote_disp == kMachMsgTypeMoveSend || remote_disp == kMachMsgTypeCopySend) && local_disp == kMachMsgTypeMakeSendOnce)
                : (remote_disp == kMachMsgTypeCopySend && local_disp == kMachMsgTypeMakeSendOnce);
            if (!valid_disp) return guest_mach_return(state, trap_number, kMachSendInvalidHeader);
            const auto read_u64 = [](std::span<const std::byte> in, std::size_t off) -> std::uint64_t {
                return static_cast<std::uint64_t>(read_u32_le(in, off)) |
                       (static_cast<std::uint64_t>(read_u32_le(in, off + 4U)) << 32U);
            };
            std::uint32_t ret = kMigBadId;
            if (message_id == kEventlinkDestroyMessageId) {
                if (complex || bytes.size() != 24U) {
                    ret = kMigBadArguments;
                } else {
                    ret = context.destroy_eventlink(destination_port);
                }
            } else if (message_id == kEventlinkAssociateMessageId) {
                if (!complex || bytes.size() != 84U || read_u32_le(bytes, 24U) != 1U ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 40)) {
                    ret = kMigBadArguments;
                } else {
                    const std::uint32_t thread_port = read_u32_le(bytes, 28U);
                    const std::uint64_t waddr = read_u64(bytes, 48U);
                    const std::uint64_t wmask = read_u64(bytes, 56U);
                    const std::uint64_t saddr = read_u64(bytes, 64U);
                    const std::uint64_t smask = read_u64(bytes, 72U);
                    const std::uint32_t option = read_u32_le(bytes, 80U);
                    if (waddr != 0U || wmask != 0U || saddr != 0U || smask != 0U) {
                        ret = kMachKernInvalidArgument;
                    } else {
                        ret = context.associate_eventlink(destination_port, thread_port, option);
                    }
                }
            } else if (message_id == kEventlinkDisassociateMessageId) {
                if (complex || bytes.size() != 36U ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                    ret = kMigBadArguments;
                } else {
                    ret = context.disassociate_eventlink(destination_port, read_u32_le(bytes, 32U));
                }
            }
            std::vector<std::byte> reply(36U, std::byte{0});
            write_service_reply_header(reply, reply_port, message_id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32U, ret);
            if (!context.enqueue_message(reply_port, std::move(reply))) {
                return guest_mach_return(state, trap_number, kMachSendNoBuffer);
            }
        } else if (is_task_suspend_token) {
            const std::span<const std::byte> bytes{message};
            const bool complex = (bits & kMachMsgBitsComplex) != 0;
            const auto reply_port = read_u32_le(bytes, 12);
            const auto remote_disp = bits & 0xffU;
            const auto local_disp = (bits >> 8U) & 0xffU;
            if (read_u32_le(bytes, 4U) != bytes.size()) return guest_mach_return(state, trap_number, kMachSendInvalidData);
            if (read_u32_le(bytes, 16U) != 0U) return guest_mach_return(state, trap_number, kMachSendInvalidVoucher);
            if (!context.is_receive_port(reply_port)) return guest_mach_return(state, trap_number, kMachSendInvalidReply);
            if ((remote_disp != kMachMsgTypeMoveSendOnce && remote_disp != kMachMsgTypeCopySend &&
                 remote_disp != kMachMsgTypeMoveSend) || local_disp != kMachMsgTypeMakeSendOnce) {
                return guest_mach_return(state, trap_number, kMachSendInvalidHeader);
            }
            std::uint32_t ret = kMigBadId;
            if (message_id == kTaskResume2MessageId) {
                if (complex || bytes.size() != kMachMsgHeaderSize) {
                    ret = kMigBadArguments;
                } else {
                    ret = context.consume_task_suspend_token(destination_port) ? kMachKernSuccess : kMachKernFailure;
                }
            }
            std::vector<std::byte> reply(36U, std::byte{0});
            write_service_reply_header(reply, reply_port, message_id);
            std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
            write_u32_le(reply, 32U, ret);
            if (!context.enqueue_message(reply_port, std::move(reply))) {
                return guest_mach_return(state, trap_number, kMachSendNoBuffer);
            }
        } else if (is_task_identity_token) {
            const std::span<const std::byte> bytes{message};
            const bool complex = (bits & kMachMsgBitsComplex) != 0;
            if (const auto err = validate_service_header(bytes, context, complex); err != 0) {
                return guest_mach_return(state, trap_number, err);
            }
            const auto reply_port = read_u32_le(bytes, 12);
            std::uint32_t ret = kMigBadId;
            bool replied = false;
            if (message_id == kTaskIdentityTokenGetTaskPortMessageId) {
                if (complex || bytes.size() != 36U ||
                    !std::equal(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), bytes.begin() + 24)) {
                    ret = kMigBadArguments;
                } else {
                    const std::uint32_t flavor = read_u32_le(bytes, 32U);
                    if (flavor > 3U /* TASK_FLAVOR_CONTROL..TASK_FLAVOR_NAME */) {
                        ret = kMachKernInvalidArgument;
                    } else {
                        std::vector<std::byte> reply(40U, std::byte{0});
                        write_service_reply_header(reply, reply_port, message_id, true);
                        write_u32_le(reply, 24U, 1U);
                        write_u32_le(reply, 28U, context.task_self_port());
                        reply[38] = std::byte{kMachMsgTypeMoveSend};
                        reply[39] = std::byte{0};
                        if (!context.enqueue_message(reply_port, std::move(reply))) {
                            return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                        }
                        replied = true;
                    }
                }
            }
            if (!replied) {
                std::vector<std::byte> reply(36U, std::byte{0});
                write_service_reply_header(reply, reply_port, message_id);
                std::copy(kMachLittleEndianNdr.begin(), kMachLittleEndianNdr.end(), reply.begin() + 24);
                write_u32_le(reply, 32U, ret);
                if (!context.enqueue_message(reply_port, std::move(reply))) {
                    return guest_mach_return(state, trap_number, kMachSendNoBuffer);
                }
            }
        } else if (destination_port == context.host_self_port() || clock) {
            if (clock ? !context.has_clock_send_right(destination_port) : !context.has_host_self_send_right()) {
                return guest_mach_return(state, trap_number, kMachSendInvalidDest);
            }
            const auto host_result = clock
                ? dispatch_clock_request(message, context, host, *clock)
                : dispatch_host_request(message, context, host, address_space);
            if (host_result.error != MachTrapDispatchError::none) {
                return {host_result.error, trap_number, 0};
            }
            if (host_result.status != kMachMsgSuccess) {
                return guest_mach_return(state, trap_number, host_result.status);
            }
        } else if (context.is_exception_reply_port(destination_port)) {
            const auto status = context.complete_exception_reply(destination_port, const_message);
            if (status != kMachMsgSuccess) {
                return guest_mach_return(state, trap_number, status);
            }
        } else if (context.is_host_service_port(destination_port)) {
            const auto reply_port = read_u32_le(const_message, 12);
            if (reply_port != 0U && !context.is_receive_port(reply_port)) {
                return guest_mach_return(state, trap_number, kMachSendInvalidReply);
            }
            const auto now_sample = host != nullptr ? host->monotonic_time() : HostMonotonicTimeResult{};
            const MachContext::HostMachRequest host_req{
                destination_port,
                reply_port,
                message_id,
                (bits & kMachMsgBitsComplex) != 0,
                const_message,
                send.out_of_line_memory,
                &address_space,
                now_sample ? now_sample.nanoseconds : 0ULL,
            };
            const auto status = context.dispatch_host_service(host_req);
            if (status != kMachMsgSuccess) {
                return guest_mach_return(state, trap_number, status);
            }
            for (const auto& [addr, sz] : send.source_deallocations) {
                (void)address_space.unmap(addr, sz);
            }
        } else {
            const bool timed = (options & kMachSendTimeout) != 0;
            const auto timeout = static_cast<std::uint32_t>(state.x[packed ? 7 : 5]);
            std::uint32_t blocked_destination = 0;
            const auto result = context.send_local_message(send, timed && timeout == 0, blocked_destination, &address_space);
            if (blocked_destination != 0 && wait_thread != nullptr) {
                std::uint64_t deadline = 0;
                const auto error = message_wait_deadline(context, host, timed, timeout, deadline);
                if (error != MachTrapDispatchError::none) return {error, trap_number, 0};
                auto saved = capture_wait(state, *wait_thread, trap_number, MachWaitKind::message_send, deadline);
                saved.vector_receive = vector_receive;
                if (const auto status = context.begin_send_wait(saved, blocked_destination, std::move(send), &address_space)) {
                    return guest_mach_return(state, trap_number, status);
                }
                return {MachTrapDispatchError::none, trap_number, 0, true};
            }
            if (result != 0) return guest_mach_return(state, trap_number, result);
        }
    }

    if (wants_receive) return dispatch_mach_receive(state, address_space, context, trap_number, host, wait_thread, vector_receive);
    return guest_mach_return(state, trap_number, kMachMsgSuccess);
}

} // namespace

MachTrapDispatchResult dispatch_mach_receive(CpuState& state, GuestAddressSpace& memory, MachContext& context,
    std::int64_t trap, DarwinHostServices* host, const MachThreadIdentity* wait_thread,
    const std::optional<MachMessageReceiveBuffers>& vector_receive) {
    if (trap == kMachTrapMessage2 && (state.x[1] & kMach64MessageVector) != 0 && !vector_receive) {
        return guest_mach_return(state, trap, kMachRcvInvalidArguments);
    }
    const auto receive = mach_message_receive(trap, state.x);
    if (receive.name > std::numeric_limits<std::uint32_t>::max()) return guest_mach_return(state, trap, kMachRcvInvalidName);
    const auto buffers = vector_receive.value_or(MachMessageReceiveBuffers{{receive.address, receive.capacity}});
    if (buffers.auxiliary && (buffers.auxiliary->address == 0 || buffers.auxiliary->capacity < kMachMsgAuxHeaderSize)) {
        return guest_mach_return(state, trap, kMachRcvInvalidArguments);
    }
    const auto result = context.receive_message(static_cast<std::uint32_t>(receive.name), memory,
        buffers, receive.options, trap == kMachTrapMessage2);
    const bool timed = (receive.options & kMachRcvTimeout) != 0;
    if (result != kMachRcvTimedOut || wait_thread == nullptr || (timed && receive.timeout == 0)) {
        return guest_mach_return(state, trap, result);
    }
    std::uint64_t deadline = 0;
    const auto error = message_wait_deadline(context, host, timed, receive.timeout, deadline);
    if (error != MachTrapDispatchError::none) return {error, trap, 0};
    auto saved = capture_wait(state, *wait_thread, trap, MachWaitKind::message_receive, deadline);
    saved.vector_receive = vector_receive;
    if (const auto status = context.begin_receive_wait(saved)) return guest_mach_return(state, trap, status);
    return {MachTrapDispatchError::none, trap, 0, true};
}

MachContext::MachContext() : process_id_(allocate_synthetic_process_id()) {}

// XNU kern_fork.c keeps the existing PID for an exec copy. Only process
// attributes survive here; the new image installs its own entry points,
// address space, pthread state and signal dispositions during bootstrap.
MachContext::MachContext(ExecImage image)
    : process_id_(image.previous.process_id()), parent_process_id_(image.previous.parent_process_id()),
      pgid_(image.previous.process_group_id()), sid_(image.previous.session_id()),
      umask_(image.previous.umask()), process_priority_(image.previous.process_priority()) {}

bool MachContext::enqueue_remap_reply(std::uint32_t port, std::vector<std::byte> reply,
    GuestAddressSpace& memory, GuestAddressSpace&& prepared, std::uint64_t address, std::uint64_t size) {
    if (!is_receive_port(port) || reply.size() != 52) return false;
    auto& receiver = local_ports_.at(port);
    if (receiver.messages.size() >= kMachMsgMaxQueueDepth) return false;
    receiver.messages.push_back({std::move(reply), std::nullopt});
    if (!memory.install_range(address, size, std::move(prepared), true)) {
        auto& error = receiver.messages.back().bytes;
        error.resize(36);
        write_u32_le(error, 4, 36);
        write_u32_le(error, 32, kMachKernResourceShortage);
    }
    offer_receive_message(port, receiver);
    return true;
}

std::optional<MachThreadIdentity> MachContext::allocate_worker_thread_identity() noexcept {
    const auto free = std::find_if(
        active_worker_threads_.begin(), active_worker_threads_.end(),
        [](const auto& identity) { return !identity.has_value(); });
    if (free == active_worker_threads_.end()) return std::nullopt;
    // Explicit allocations can reserve a future worker's table index. Each
    // index has 64 consecutive worker names (the low two bits are fixed).
    while (named_generations_.contains(static_cast<std::uint32_t>((kFirstWorkerThreadPort + 4U * next_worker_serial_) >> 8))) {
        next_worker_serial_ = (next_worker_serial_ | 63U) + 1U;
    }
    if (next_worker_serial_ > (kFirstSemaphorePort - 1U - kFirstWorkerThreadPort) / 4U) return std::nullopt;
    const std::uint64_t serial = next_worker_serial_++;
    const MachThreadIdentity identity{
        kSyntheticMainThreadId + 1U + serial,
        static_cast<std::uint32_t>(kFirstWorkerThreadPort + 4U * serial)};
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

std::vector<std::uint32_t> MachContext::active_thread_ports() const {
    if (thread_inspector_ != nullptr) {
        return thread_inspector_->list_active_thread_ports();
    }
    std::vector<std::uint32_t> ports;
    ports.push_back(thread_self_port_);
    for (const auto& thread : active_worker_threads_) {
        if (thread) ports.push_back(thread->thread_self_port);
    }
    return ports;
}

std::uint32_t MachContext::thread_suspend_count(std::uint32_t port) const noexcept {
    const auto it = thread_suspend_counts_.find(port);
    return it == thread_suspend_counts_.end() ? 0U : it->second;
}

std::uint32_t MachContext::suspend_thread(std::uint32_t port) noexcept {
    if (!has_thread_port(port)) return kMachKernInvalidArgument;
    std::uint32_t& count = thread_suspend_counts_[port];
    if (count == std::numeric_limits<std::uint32_t>::max()) return kMachKernResourceShortage;
    ++count;
    if (thread_inspector_ != nullptr) {
        thread_inspector_->on_thread_suspend_changed(port, count);
    }
    return kMachKernSuccess;
}

std::uint32_t MachContext::resume_thread(std::uint32_t port) noexcept {
    if (!has_thread_port(port)) return kMachKernInvalidArgument;
    const auto it = thread_suspend_counts_.find(port);
    if (it == thread_suspend_counts_.end() || it->second == 0U) return kMachKernFailure;
    --it->second;
    const std::uint32_t next = it->second;
    if (next == 0U) thread_suspend_counts_.erase(it);
    if (thread_inspector_ != nullptr) {
        thread_inspector_->on_thread_suspend_changed(port, next);
    }
    return kMachKernSuccess;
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
    signals_.threads.erase(identity.thread_id);
    thread_names_.erase(identity.thread_id);
    thread_cancel_.erase(identity.thread_id);
    thread_iopolicies_.erase(identity.thread_id);
    thread_suspend_counts_.erase(identity.thread_self_port);
    retired_thread_ports_[identity.thread_self_port] = true;
    for (auto& [name, port] : local_ports_) {
        if (port.special_reply_owner == identity) port.special_reply_owner.reset();
    }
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
    case kDarwinArmPlatformTrap: {
        // XNU arm64 platform_syscall takes the selector in w3 and leaves
        // NZCV and the argument registers alone except for get_cthread_self.
        constexpr std::uint64_t max_user_address = 0x00007ffffe000000ULL;
        const auto operation = static_cast<std::uint32_t>(state.x[3]);
        if (operation == 2) {
            state.tpidrro_el0 = state.x[0] <= max_user_address ? state.x[0] : 0;
        } else if (operation == 3) {
            state.x[0] = state.tpidrro_el0;
        }
        return {MachTrapDispatchError::none, trap_number, 0};
    }
    case kMachTrapPortAllocate:
    case kMachTrapPortDeallocate:
    case kMachTrapPortModRefs:
    case kMachTrapPortMoveMember:
    case kMachTrapPortInsertRight:
    case kMachTrapPortInsertMember:
    case kMachTrapPortExtractMember:
    case kMachTrapPortConstruct:
    case kMachTrapPortDestruct:
    case kMachTrapPortType:
    case kMachTrapPortRequestNotification:
        if (cooperative) {
            const auto error = refresh_wait_deadlines(context, host);
            if (error != MachTrapDispatchError::none) return {error, trap_number, 0};
        }
        return dispatch_mach_port(state, address_space, context, trap_number);
    case kMachTrapPortGetAttributes: { // _kernelrpc_mach_port_get_attributes_trap(target, name, flavor, info_out, count_inout)
        if (!valid_task_target(state, context)) return guest_mach_return(state, trap_number, kMachSendInvalidDest);
        const auto name = static_cast<std::uint32_t>(state.x[1]);
        const auto flavor = static_cast<std::uint32_t>(state.x[2]);
        const auto info_out_addr = state.x[3];
        const auto count_addr = state.x[4];
        std::array<std::byte, 4> cnt_bytes{};
        if (count_addr == 0U || !address_space.read(count_addr, cnt_bytes)) {
            return guest_mach_return(state, trap_number, kMachKernInvalidAddress);
        }
        const std::uint32_t capacity = read_u32_le(cnt_bytes, 0);
        std::array<std::uint32_t, kPortExtendedInfoCount> values{};
        const auto [result, count] = port_attributes(context, name, flavor, capacity, values);
        if (result == kMachKernSuccess) {
            std::vector<std::byte> out_buf(static_cast<std::size_t>(count) * 4U, std::byte{0});
            for (std::uint32_t i = 0; i < count; ++i) write_u32_le(out_buf, static_cast<std::size_t>(i) * 4U, values[i]);
            write_u32_le(cnt_bytes, 0, count);
            if ((count > 0U && (info_out_addr == 0U || !address_space.write(info_out_addr, out_buf))) ||
                !address_space.write(count_addr, cnt_bytes)) {
                return guest_mach_return(state, trap_number, kMachKernInvalidAddress);
            }
        }
        return guest_mach_return(state, trap_number, result);
    }
    case kMachTrapPortGuard: {
        if (!valid_task_target(state, context)) return guest_mach_return(state, trap_number, kMachSendInvalidDest);
        const auto name = static_cast<std::uint32_t>(state.x[1]);
        const auto guard = state.x[2];
        const bool strict = state.x[3] != 0U;
        return guest_mach_return(state, trap_number, context.guard_port(name, guard, strict));
    }
    case kMachTrapPortUnguard: {
        if (!valid_task_target(state, context)) return guest_mach_return(state, trap_number, kMachSendInvalidDest);
        const auto name = static_cast<std::uint32_t>(state.x[1]);
        const auto guard = state.x[2];
        return guest_mach_return(state, trap_number, context.unguard_port(name, guard));
    }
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
    case kMachTrapTimerCreate:
        return guest_mach_return(state, trap_number, context.create_timer());
    case kMachTrapTimerDestroy:
    case kMachTrapTimerArm:
    case kMachTrapTimerArmLeeway:
    case kMachTrapTimerCancel: {
        const auto name = static_cast<std::uint32_t>(state.x[0]);
        if (const auto error = context.timer_status(name)) return guest_mach_return(state, trap_number, error);
        if (trap_number == kMachTrapTimerDestroy) return guest_mach_return(state, trap_number, context.destroy_port(name));
        const bool cancel = trap_number == kMachTrapTimerCancel;
        if (!host) return {MachTrapDispatchError::host_clock_failure, trap_number, 0};
        const auto now = host->monotonic_time();
        if (!now) return {MachTrapDispatchError::host_clock_failure, trap_number, 0};
        context.expire_waits(now.nanoseconds);
        // Leeway permits coalescing. Use the requested absolute time for
        // both normal and critical timers on the serialized guest clock.
        std::optional<std::uint64_t> deadline;
        if (!cancel) deadline = state.x[trap_number == kMachTrapTimerArmLeeway ? 2 : 1];
        std::uint64_t previous{};
        if (const auto error = context.set_timer(name, deadline, previous)) return guest_mach_return(state, trap_number, error);
        if (cancel && state.x[1] && !write_guest_u64(address_space, state.x[1], previous)) {
            return guest_mach_return(state, trap_number, kMachKernFailure);
        }
        if (deadline && *deadline <= now.nanoseconds) context.expire_waits(now.nanoseconds);
        return guest_mach_return(state, trap_number, kMachKernSuccess);
    }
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
    case kMachTrapVmPurgableControl: {
        if (!valid_task_target(state, context)) {
            return guest_mach_return(state, trap_number, kMachSendInvalidDest);
        }
        const std::uint64_t address = state.x[1];
        const auto control = static_cast<std::uint32_t>(state.x[2]);
        const std::uint64_t state_ptr = state.x[3];
        // mach_kernelrpc.c copies the state in even for PURGE_ALL. A failed
        // copyout after the operation does not undo the object's transition.
        std::array<std::byte, 4> sbytes{};
        if (!address_space.read(state_ptr, sbytes)) {
            return guest_mach_return(state, trap_number, kMachKernMemoryError);
        }
        std::uint32_t pstate = read_u32_le(sbytes, 0);
        const auto status = apply_purgable_control(address_space, address, control, pstate);
        if (status != kMachKernSuccess) return guest_mach_return(state, trap_number, status);
        for (std::size_t i = 0; i < 4; ++i) sbytes[i] = static_cast<std::byte>((pstate >> (i * 8U)) & 0xffU);
        if (!address_space.write(state_ptr, sbytes)) {
            return guest_mach_return(state, trap_number, kMachKernMemoryError);
        }
        return guest_mach_return(state, trap_number, kMachKernSuccess);
    }
    case kMachTrapVmDeallocate:
        return dispatch_vm_deallocate(state, address_space, context, trap_number);
    case kMachTrapVmProtect:
        return dispatch_vm_protect(state, address_space, context, trap_number);
    case kMachTrapVmMap:
        return dispatch_vm_map(state, address_space, context);
    case kMachTrapHostCreateVoucher: {
        const auto finish = [&](std::uint32_t result) { return guest_mach_return(state, trap_number, result); };
        if (static_cast<std::uint32_t>(state.x[0]) != context.host_self_port() || !context.has_host_self_send_right()) {
            return finish(kMachSendInvalidDest);
        }
        const auto size = static_cast<std::int32_t>(state.x[2]);
        if (size < 0) return finish(kMachKernInvalidArgument);
        if (size > 5120) return finish(static_cast<std::uint32_t>(-307)); // MIG_ARRAY_TOO_LARGE
        if (!size) return finish(address_space.write(state.x[3], std::array<std::byte, 4>{}) ? 0 : kMachKernInvalidAddress);
        std::array<std::byte, 16> recipe{};
        if (size < 16) return finish(kMachKernInvalidArgument);
        if (!address_space.read(state.x[1], recipe)) return finish(kMachKernInvalidAddress);
        if (read_u32_le(recipe, 12) > static_cast<std::uint32_t>(size - 16)) return finish(kMachKernInvalidArgument);
        // One MACH_VOUCHER_ATTR_KEY_BANK / BANK_CREATE recipe, without a
        // previous voucher or any payload. Other managers are unsupported.
        if (size != 16 || read_u32_le(recipe, 0) != 3 || read_u32_le(recipe, 4) != 610 ||
            read_u32_le(recipe, 8) != 0) return finish(kMachKernNotSupported);
        return finish(context.create_task_voucher(address_space, state.x[3]));
    }
    case kMachTrapGenerateActivityId: {
        // ipc_voucher.c reserves the entire range before copying out the
        // first ID. The allocator is shared by all tasks in this runtime.
        const auto count = static_cast<std::uint32_t>(state.x[1]);
        if (count == 0 || count > 16) state.x[0] = kMachKernInvalidArgument;
        else {
            const auto first = next_activity_id.fetch_add(count, std::memory_order_relaxed);
            state.x[0] = write_guest_u64(address_space, state.x[2], first) ? 0 : kDarwinErrnoEfault;
        }
        return {MachTrapDispatchError::none, trap_number, 0};
    }
    case kMachTrapTaskNameForPid: // task_name_for_pid(target_tport, pid, &tn)
    case kMachTrapTaskForPid: { // task_for_pid(target_tport, pid, &t)
        const auto pid = static_cast<std::int32_t>(state.x[1]);
        const auto out_va = state.x[2];
        if (pid == static_cast<std::int32_t>(context.process_id())) {
            std::array<std::byte, 4> port_bytes{};
            write_u32_le(port_bytes, 0, context.task_self_port());
            state.x[0] = address_space.write(out_va, port_bytes) ? kMachKernSuccess : kMachKernInvalidAddress;
        } else {
            state.x[0] = kMachKernFailure;
        }
        return {MachTrapDispatchError::none, trap_number, 0};
    }
    case kMachTrapPidForTask: { // pid_for_task(t, &pid)
        const auto tport = static_cast<std::uint32_t>(state.x[0]);
        const auto out_va = state.x[1];
        if (tport == context.task_self_port()) {
            std::array<std::byte, 4> pid_bytes{};
            write_u32_le(pid_bytes, 0, context.process_id());
            state.x[0] = address_space.write(out_va, pid_bytes) ? kMachKernSuccess : kMachKernInvalidAddress;
        } else {
            state.x[0] = kMachKernFailure;
        }
        return {MachTrapDispatchError::none, trap_number, 0};
    }
    case kMachTrapThreadGetSpecialReplyPort: {
        const auto name = context.bind_special_reply_port(current_thread ? *current_thread : context.main_thread_identity());
        state.x[0] = name;
        return {MachTrapDispatchError::none, trap_number, name};
    }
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
    case kMachTrapSwtchPri:
    case kMachTrapSwtch:
    case kMachTrapThreadSwitch:
    case kMachTrapPfzExit:
    case kMachTrapVmReclaimUpdateAccounting:
        return guest_mach_return(state, trap_number, 0);
    case kMachTrapVoucherExtractAttrRecipe: {
        // XNU osfmk/kern/mach_kernelrpc.c:535: (voucher_name, key, recipe_out, recipe_size_inout)
        const auto vport = static_cast<std::uint32_t>(state.x[0]);
        const std::uint64_t size_va = state.x[3];
        std::array<std::byte, 4> sz_bytes{};
        if (!address_space.read(size_va, sz_bytes)) {
            return guest_mach_return(state, trap_number, kMachKernInvalidAddress);
        }
        const std::uint32_t sz = read_u32_le(sz_bytes, 0U);
        if (sz > 5120U) {
            return guest_mach_return(state, trap_number, static_cast<std::uint32_t>(-307)); // MIG_ARRAY_TOO_LARGE
        }
        if (!context.is_voucher_port(vport)) {
            return guest_mach_return(state, trap_number, kMachSendInvalidDest);
        }
        write_u32_le(sz_bytes, 0U, 0U);
        if (!address_space.write(size_va, sz_bytes)) {
            return guest_mach_return(state, trap_number, kMachKernInvalidAddress);
        }
        return guest_mach_return(state, trap_number, kMachKernSuccess);
    }
    case kMachTrapTaskDyldProcessInfoNotifyGet: {
        // XNU osfmk/kern/mach_kernelrpc.c:617:
        // task_dyld_process_info_notify_get_trap(names_addr, names_count_addr)
        const std::uint64_t names_addr = state.x[0];
        const std::uint64_t count_addr = state.x[1];
        if (names_addr == 0U || count_addr == 0U) {
            return guest_mach_return(state, trap_number, kMachKernInvalidArgument);
        }
        std::array<std::byte, 4> cnt_bytes{};
        if (!address_space.read(count_addr, cnt_bytes)) {
            return guest_mach_return(state, trap_number, kMachKernInvalidAddress);
        }
        if (read_u32_le(cnt_bytes, 0) == 0U) {
            return guest_mach_return(state, trap_number, kMachKernNoSpace);
        }
        write_u32_le(cnt_bytes, 0, 0U);
        if (!address_space.write(count_addr, cnt_bytes)) {
            return guest_mach_return(state, trap_number, kMachKernInvalidAddress);
        }
        return guest_mach_return(state, trap_number, kMachKernSuccess);
    }
    case kMachTrapMacxSwapon:
    case kMachTrapMacxSwapoff:
    case kMachTrapMacxTriggers:
    case kMachTrapMacxBackingStoreSuspend:
    case kMachTrapMacxBackingStoreRecovery:
        // XNU bsd/vm/dp_backing_file.c: return ENOTSUP (45) on modern macOS.
        return guest_mach_return(state, trap_number, 45U);
    case kMachTrapExclavesCtl:
        // XNU osfmk/kern/exclaves.c: KERN_NOT_SUPPORTED when exclaves unavailable.
        return guest_mach_return(state, trap_number, kMachKernNotSupported);
    case kMachTrapDebugControlPortForPid:
        return guest_mach_return(state, trap_number, kMachKernFailure);
    case kMachTrapHostSelf:
        if (!context.acquire_host_self_send_right()) {
            state.x[0] = 0;
            return {MachTrapDispatchError::none, trap_number, 0};
        }
        state.x[0] = context.host_self_port();
        return {MachTrapDispatchError::none, trap_number, context.host_self_port()};
    case kMachTrapMessage:
    case kMachTrapMessageOverwrite:
    case kMachTrapMessage2:
        return dispatch_mach_message(state, address_space, context, trap_number, host, cooperative ? current_thread : nullptr,
                                     current_thread ? *current_thread : context.main_thread_identity());
    case kMachTrapIokitUserClient: {
        const std::array<std::uint64_t, 6> args{
            state.x[2], state.x[3], state.x[4], state.x[5], state.x[6], state.x[7],
        };
        const auto ret = context.dispatch_iokit_trap(
            address_space,
            static_cast<std::uint32_t>(state.x[0]),
            static_cast<std::uint32_t>(state.x[1]),
            args);
        return guest_mach_return(state, trap_number, ret);
    }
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
