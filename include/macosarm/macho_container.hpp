#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace macosarm::macho {

constexpr std::uint32_t kMaxUniversalArchitectures = 64;

enum class SliceError {
    none,
    truncated,
    invalid_architecture_count,
    invalid_range,
    invalid_alignment,
    overlapping_slices,
    invalid_architecture,
    no_arm64_slice,
};

struct Arm64SliceResult {
    std::span<const std::byte> bytes{};
    std::uint64_t container_offset{};
    SliceError error{SliceError::none};
    bool universal{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == SliceError::none;
    }
};

// Selects an unchanged, borrowed ARM64 slice from a bounded FAT/FAT64 table.
// Prefer ARM64_ALL, then ARM64_V8, then ARM64E, independently of table order.
// All slice ranges are validated, including architectures we cannot execute.
// Non-universal input passes through for the ordinary Mach-O parser to validate.
// Every Mach-O file offset is relative to the returned bytes, not the container.
[[nodiscard]] Arm64SliceResult select_arm64_slice(std::span<const std::byte> file) noexcept;
[[nodiscard]] std::string_view slice_error_name(SliceError error) noexcept;

} // namespace macosarm::macho
