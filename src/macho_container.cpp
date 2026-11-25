#include "macosarm/macho_container.hpp"

#include "macosarm/macho.hpp"

#include <algorithm>
#include <array>
#include <limits>

namespace macosarm::macho {
namespace {

// Apple cctools include/mach-o/fat.h: fat_header is 8 bytes, fat_arch is
// 20 bytes and fat_arch_64 is 32 bytes. Decode explicitly on every host.
constexpr std::uint32_t kFatMagic = 0xcafebabeU;
constexpr std::uint32_t kFatMagic64 = 0xcafebabfU;
constexpr std::uint32_t kFatCigam = 0xbebafecaU;
constexpr std::uint32_t kFatCigam64 = 0xbfbafecaU;

[[nodiscard]] std::uint64_t read_word(
    std::span<const std::byte> bytes,
    std::size_t offset,
    std::size_t width,
    bool little_endian) noexcept {
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < width; ++index) {
        const std::size_t shift = little_endian ? index : width - 1 - index;
        value |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(bytes[offset + index]))
                 << (shift * 8);
    }
    return value;
}

[[nodiscard]] Arm64SliceResult fail(SliceError error) noexcept {
    return {{}, 0, error, true};
}

struct SliceRange {
    std::uint64_t offset{};
    std::uint64_t size{};
};

} // namespace

Arm64SliceResult select_arm64_slice(std::span<const std::byte> file) noexcept {
    if (file.size() < 4) {
        return {file, 0, SliceError::none, false};
    }
    const std::uint64_t magic = read_word(file, 0, 4, false);
    const bool wide = magic == kFatMagic64 || magic == kFatCigam64;
    const bool little = magic == kFatCigam || magic == kFatCigam64;
    if (!wide && magic != kFatMagic && magic != kFatCigam) {
        return {file, 0, SliceError::none, false};
    }
    if (file.size() < 8) {
        return fail(SliceError::truncated);
    }
    const std::uint64_t count = read_word(file, 4, 4, little);
    if (count == 0 || count > kMaxUniversalArchitectures) {
        return fail(SliceError::invalid_architecture_count);
    }
    const std::size_t entry_size = wide ? 32 : 20;
    if (count > (file.size() - 8) / entry_size) {
        return fail(SliceError::truncated);
    }
    const std::size_t table_end = 8 + static_cast<std::size_t>(count) * entry_size;
    std::array<SliceRange, kMaxUniversalArchitectures> ranges{};
    SliceRange selected{};
    std::uint64_t selected_subtype = 0;
    unsigned best_rank = std::numeric_limits<unsigned>::max();
    for (std::size_t index = 0; index < count; ++index) {
        const std::size_t at = 8 + index * entry_size;
        const std::uint64_t cpu = read_word(file, at, 4, little);
        const std::uint64_t subtype = read_word(file, at + 4, 4, little);
        const std::uint64_t offset = read_word(file, at + 8, wide ? 8 : 4, little);
        const std::uint64_t size = read_word(file, at + (wide ? 16 : 12), wide ? 8 : 4, little);
        const std::uint64_t alignment = read_word(file, at + (wide ? 24 : 16), 4, little);
        if (wide && read_word(file, at + 28, 4, little) != 0) {
            return fail(SliceError::invalid_architecture);
        }
        if (size == 0 || offset < table_end || offset > file.size() || size > file.size() - offset) {
            return fail(SliceError::invalid_range);
        }
        if (alignment >= 64 || (offset & ((std::uint64_t{1} << alignment) - 1)) != 0) {
            return fail(SliceError::invalid_alignment);
        }
        ranges[index] = {offset, size};
        if (cpu == static_cast<std::uint32_t>(kCpuTypeArm64)) {
            // CPU_SUBTYPE_MASK reserves the high byte for capability/ABI bits.
            const std::uint64_t base_subtype = subtype & 0x00ffffffU;
            if (base_subtype <= static_cast<std::uint32_t>(kCpuSubtypeArm64e) && base_subtype < best_rank) {
                best_rank = static_cast<unsigned>(base_subtype);
                selected = ranges[index];
                selected_subtype = subtype;
            }
        }
    }

    const auto end = ranges.begin() + static_cast<std::ptrdiff_t>(count);
    std::sort(ranges.begin(), end, [](const SliceRange& left, const SliceRange& right) {
        return left.offset < right.offset;
    });
    for (std::size_t index = 1; index < count; ++index) {
        if (ranges[index].offset < ranges[index - 1].offset + ranges[index - 1].size) {
            return fail(SliceError::overlapping_slices);
        }
    }
    if (best_rank == std::numeric_limits<unsigned>::max()) {
        return fail(SliceError::no_arm64_slice);
    }

    const auto bytes = file.subspan(static_cast<std::size_t>(selected.offset),
                                   static_cast<std::size_t>(selected.size));
    if (bytes.size() < 32 || read_word(bytes, 0, 4, true) != kMhMagic64 ||
        read_word(bytes, 4, 4, true) != static_cast<std::uint32_t>(kCpuTypeArm64) ||
        read_word(bytes, 8, 4, true) != selected_subtype) {
        return fail(SliceError::invalid_architecture);
    }
    return {bytes, selected.offset, SliceError::none, true};
}

std::string_view slice_error_name(SliceError error) noexcept {
    switch (error) {
    case SliceError::none: return "none";
    case SliceError::truncated: return "truncated";
    case SliceError::invalid_architecture_count: return "invalid_architecture_count";
    case SliceError::invalid_range: return "invalid_range";
    case SliceError::invalid_alignment: return "invalid_alignment";
    case SliceError::overlapping_slices: return "overlapping_slices";
    case SliceError::invalid_architecture: return "invalid_architecture";
    case SliceError::no_arm64_slice: return "no_arm64_slice";
    }
    return "unknown";
}

} // namespace macosarm::macho
