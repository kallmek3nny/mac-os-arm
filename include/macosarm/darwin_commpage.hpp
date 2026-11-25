#pragma once

#include "macosarm/address_space.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace macosarm {

class CpuCounterSource;
class DarwinCommpageBacking;

constexpr std::uint64_t kDarwinCommpageDataAddress = 0x0000000FFFFFC000ULL;
constexpr std::uint64_t kDarwinCommpageReadOnlyAddress = 0x0000000FFFFF4000ULL;
constexpr std::uint64_t kDarwinCommpageKdebugEnableAddress =
    kDarwinCommpageDataAddress + 0x100ULL;
constexpr std::uint64_t kDarwinCommpageUserPageShift64Address =
    kDarwinCommpageReadOnlyAddress + 0x025ULL;
constexpr std::uint64_t kDarwinCommpageKernelPageShiftAddress =
    kDarwinCommpageReadOnlyAddress + 0x037ULL;
constexpr std::uint8_t kDarwinCommpagePageShift = 14U;
constexpr std::uint64_t kDarwinCommpageTimebaseOffsetAddress = kDarwinCommpageDataAddress + 0x088;
constexpr std::uint64_t kDarwinCommpageUserTimebaseAddress = kDarwinCommpageDataAddress + 0x090;
constexpr std::uint64_t kDarwinCommpageContinuousHardwareAddress = kDarwinCommpageDataAddress + 0x091;
constexpr std::uint64_t kDarwinCommpageContinuousBaseAddress = kDarwinCommpageDataAddress + 0x098;
constexpr std::uint64_t kDarwinCommpageApproximateTimeAddress = kDarwinCommpageDataAddress + 0x0c0;
constexpr std::uint64_t kDarwinCommpageApproximateSupportedAddress = kDarwinCommpageDataAddress + 0x0c8;

// Bind only the runtime-owned commpage backing, including across nested CPU
// calls. Guest replacement mappings never acquire a host clock association.
class DarwinCommpageClockScope {
public:
    DarwinCommpageClockScope(GuestAddressSpace& address_space, CpuCounterSource* source) noexcept;
    ~DarwinCommpageClockScope();
    DarwinCommpageClockScope(const DarwinCommpageClockScope&) = delete;
    DarwinCommpageClockScope& operator=(const DarwinCommpageClockScope&) = delete;
private:
    std::shared_ptr<DarwinCommpageBacking> backing_;
    CpuCounterSource* previous_{};
};

static_assert((std::uint64_t{1} << kDarwinCommpagePageShift) == GuestAddressSpace::kPageSize);
static_assert((kDarwinCommpageDataAddress % GuestAddressSpace::kPageSize) == 0);
static_assert((kDarwinCommpageReadOnlyAddress % GuestAddressSpace::kPageSize) == 0);

enum class DarwinCommpageError {
    none,
    data_map_failure,
    read_only_map_failure,
    user_page_shift_failure,
    kernel_page_shift_failure,
};

struct DarwinCommpageResult {
    DarwinCommpageError error{DarwinCommpageError::none};
    VmError vm_error{VmError::none};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == DarwinCommpageError::none;
    }
};

[[nodiscard]] DarwinCommpageResult materialize_darwin_commpage(GuestAddressSpace& address_space);

[[nodiscard]] inline std::string_view darwin_commpage_error_name(
    DarwinCommpageError error) noexcept {
    switch (error) {
    case DarwinCommpageError::none: return "none";
    case DarwinCommpageError::data_map_failure: return "data_map_failure";
    case DarwinCommpageError::read_only_map_failure: return "read_only_map_failure";
    case DarwinCommpageError::user_page_shift_failure: return "user_page_shift_failure";
    case DarwinCommpageError::kernel_page_shift_failure: return "kernel_page_shift_failure";
    }
    return "unknown";
}

} // namespace macosarm
