#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace macosarm {

[[nodiscard]] inline bool read_uleb(std::span<const std::byte> bytes, std::size_t& cursor,
                                    std::uint64_t& value) noexcept {
    value = 0;
    for (unsigned shift = 0; shift < 64; shift += 7) {
        if (cursor >= bytes.size()) {
            return false;
        }
        const auto byte = std::to_integer<unsigned>(bytes[cursor++]);
        const std::uint64_t payload = byte & 0x7fU;
        if (shift == 63 && payload > 1) {
            return false;
        }
        value |= payload << shift;
        if ((byte & 0x80U) == 0) {
            return true;
        }
    }
    return false;
}

} // namespace macosarm
