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
        const auto put_u16 = [&](std::size_t off, std::uint16_t v) {
            bytes_[off + 0U] = static_cast<std::byte>(v & 0xffU);
            bytes_[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
        };
        const auto put_u32 = [&](std::size_t off, std::uint32_t v) {
            for (std::size_t i = 0U; i < 4U; ++i) bytes_[off + i] = static_cast<std::byte>((v >> (8U * i)) & 0xffU);
        };
        const auto put_u64 = [&](std::size_t off, std::uint64_t v) {
            for (std::size_t i = 0U; i < 8U; ++i) bytes_[off + i] = static_cast<std::byte>((v >> (8U * i)) & 0xffU);
        };
        // XNU osfmk/arm/cpu_capabilities.h: honest ARM64 capabilities matching
        // our Dynarmic + custom-emulated ISA (AdvSIMD/NEON, FP16, FHM, VFP, FMA,
        // Crypto, LSE, CRC32, FCMA, FlagM/FlagM2, DotProd, FRINTTS, LRCPC/LRCPC2,
        // JSCVT, PAuth).
        constexpr std::uint32_t kCaps32 =
            0x00000008U | // kHasFeatFP16
            0x00000040U | // kCache128
            0x00000100U | // kHasAdvSIMD
            0x00000200U | // kHasAdvSIMD_HPFPCvt
            0x00000400U | // kHasVfp
            0x00001000U | // kHasEvent
            0x00002000U | // kHasFMA
            0x00004000U | // kHasFeatFHM
            (darwin_machine::cpu_count == 1 ? 0x00008000U : 0U) | // kUP
            (static_cast<std::uint32_t>(darwin_machine::cpu_count) << 16U) | // kNumCPUs
            0x01000000U | // kHasARMv8Crypto
            0x02000000U | // kHasFeatLSE
            0x04000000U;  // kHasARMv8Crc32
        constexpr std::uint64_t kCaps64 =
            static_cast<std::uint64_t>(kCaps32) |
            0x0000000200000000ULL | // kHasFeatFCMA
            0x0000010000000000ULL | // kHasFEATFlagM
            0x0000020000000000ULL | // kHasFEATFlagM2
            0x0000040000000000ULL | // kHasFeatDotProd
            0x0000400000000000ULL | // kHasFeatFRINTTS
            0x0001000000000000ULL | // kHasFeatLRCPC
            0x0002000000000000ULL | // kHasFeatLRCPC2
            0x0004000000000000ULL | // kHasFeatJSCVT
            0x0008000000000000ULL;  // kHasFeatPAuth
        put_u64(0x010U, kCaps64);                    // _COMM_PAGE_CPU_CAPABILITIES64
        put_u16(0x01eU, 3U);                         // _COMM_PAGE_VERSION
        put_u32(0x020U, kCaps32);                    // _COMM_PAGE_CPU_CAPABILITIES
        bytes_[0x024] = std::byte{kDarwinCommpagePageShift}; // _COMM_PAGE_USER_PAGE_SHIFT_32
        bytes_[0x025] = bytes_[0x037] = std::byte{kDarwinCommpagePageShift};
        put_u16(0x026U, 128U);                       // _COMM_PAGE_CACHE_LINESIZE
        bytes_[0x022] = bytes_[0x034] = bytes_[0x035] = bytes_[0x036] = std::byte{darwin_machine::cpu_count};
        bytes_[0x02f] = std::byte{1};                // One CPU cluster.
        put_u64(0x038U, 8ULL * 1024ULL * 1024ULL * 1024ULL); // _COMM_PAGE_MEMORY_SIZE
        put_u32(0x080U, 0x1b588bb3U);                // _COMM_PAGE_CPUFAMILY (Apple M1/Firestorm)
        bytes_[0x090] = std::byte{1};                // USER_TIMEBASE_SPEC: ISB + CNTVCT_EL0
        bytes_[0x0c8] = std::byte{1};                // APPROX_TIME_SUPPORTED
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
