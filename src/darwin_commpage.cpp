#include "macosarm/darwin_commpage.hpp"
#include "macosarm/execution.hpp"
#include "darwin_machine.hpp"

#include <algorithm>
#include <new>
#include <utility>

namespace macosarm {

class DarwinCommpageBacking final : public MemoryBacking {
public:
    DarwinCommpageBacking() {
        bytes_[0x025] = bytes_[0x037] = std::byte{kDarwinCommpagePageShift};
        bytes_[0x022] = bytes_[0x034] = bytes_[0x035] = bytes_[0x036] = std::byte{darwin_machine::cpu_count};
        bytes_[0x02f] = std::byte{1}; // One CPU cluster.
        bytes_[0x090] = std::byte{1}; // USER_TIMEBASE_SPEC: ISB + CNTVCT_EL0
        bytes_[0x0c8] = std::byte{1}; // APPROX_TIME_SUPPORTED
    }

    CpuCounterSource* bind(CpuCounterSource* source) noexcept { return std::exchange(source_, source); }

    VmResult probe(std::uint64_t offset, std::uint64_t size, bool writing) const noexcept override {
        if (offset > bytes_.size() || size > bytes_.size() - offset) return {VmError::backing_unavailable};
        return {writing ? VmError::protection : VmError::none};
    }

    VmResult read(std::uint64_t offset, std::span<std::byte> out) const noexcept override {
        if (const auto valid = probe(offset, out.size(), false); !valid) return valid;
        const auto intersects = [&](std::uint64_t field) { return !out.empty() && offset < field + 8 && field < offset + out.size(); };
        const bool base = intersects(0x098), approximate = intersects(0x0c0);
        std::optional<std::uint64_t> base_value, approximate_value;
        // Sample everything before touching the output, including a broad read
        // spanning both fields. Static discovery bytes need no clock source.
        try {
            if (base) {
                if (source_ == nullptr || !(base_value = source_->sleep_ticks())) return {VmError::backing_unavailable};
            }
            if (approximate) {
                if (source_ == nullptr || !(approximate_value = source_->counter_ticks())) return {VmError::backing_unavailable};
            }
        } catch (...) {
            return {VmError::backing_unavailable};
        }
        std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset), out.size(), out.begin());
        const auto overlay = [&](std::uint64_t field, std::uint64_t value) {
            for (unsigned i = 0; i < 8; ++i) {
                const auto position = field + i;
                if (offset <= position && position - offset < out.size()) out[static_cast<std::size_t>(position - offset)] = std::byte((value >> (8U * i)) & 255U);
            }
        };
        if (base_value) overlay(0x098, *base_value);
        if (approximate_value) overlay(0x0c0, *approximate_value);
        return {};
    }

    VmResult write(std::uint64_t, std::span<const std::byte>) noexcept override { return {VmError::protection}; }
    VmResult sync(std::uint64_t, std::uint64_t, bool, bool) noexcept override { return {VmError::not_supported}; }

private:
    std::array<std::byte, GuestAddressSpace::kPageSize> bytes_{};
    CpuCounterSource* source_{};
};

DarwinCommpageClockScope::DarwinCommpageClockScope(GuestAddressSpace& address_space, CpuCounterSource* source) noexcept
    : backing_(std::dynamic_pointer_cast<DarwinCommpageBacking>(address_space.backing_at(kDarwinCommpageDataAddress))) {
    if (backing_) previous_ = backing_->bind(source);
}

DarwinCommpageClockScope::~DarwinCommpageClockScope() {
    if (backing_) (void)backing_->bind(previous_);
}

DarwinCommpageResult materialize_darwin_commpage(GuestAddressSpace& address_space) {
    std::shared_ptr<DarwinCommpageBacking> backing;
    try {
        backing = std::make_shared<DarwinCommpageBacking>();
    } catch (const std::bad_alloc&) {
        return {DarwinCommpageError::data_map_failure, VmError::resource_exhausted};
    }
    const auto data_mapping = address_space.map_backed(kDarwinCommpageDataAddress, GuestAddressSpace::kPageSize,
                                                      Protection::read, Protection::read, std::move(backing), 0);
    if (!data_mapping) return {DarwinCommpageError::data_map_failure, data_mapping.error};
    const auto read_only_mapping = address_space.map(kDarwinCommpageReadOnlyAddress, GuestAddressSpace::kPageSize,
                                                     Protection::read, Protection::read);
    if (!read_only_mapping) {
        (void)address_space.unmap(kDarwinCommpageDataAddress, GuestAddressSpace::kPageSize);
        return {DarwinCommpageError::read_only_map_failure, read_only_mapping.error};
    }
    const std::array<std::byte, 1> page_shift{std::byte{kDarwinCommpagePageShift}};
    const auto user_shift = address_space.load_bytes(kDarwinCommpageUserPageShift64Address, page_shift);
    const auto kernel_shift = user_shift ? address_space.load_bytes(kDarwinCommpageKernelPageShiftAddress, page_shift) : VmResult{};
    if (!user_shift || !kernel_shift) {
        (void)address_space.unmap(kDarwinCommpageReadOnlyAddress, GuestAddressSpace::kPageSize);
        (void)address_space.unmap(kDarwinCommpageDataAddress, GuestAddressSpace::kPageSize);
        return {!user_shift ? DarwinCommpageError::user_page_shift_failure : DarwinCommpageError::kernel_page_shift_failure,
                !user_shift ? user_shift.error : kernel_shift.error};
    }
    return {};
}

} // namespace macosarm
