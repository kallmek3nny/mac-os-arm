#pragma once

#include "macosarm/macho.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <span>
#include <vector>

namespace macho_test {

inline void put_be32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value) {
    for (std::size_t index = 0; index < 4; ++index) {
        bytes.at(offset + index) = static_cast<std::byte>((value >> ((3 - index) * 8)) & 0xffU);
    }
}

inline std::vector<std::byte> wrap_universal_arm64(std::span<const std::byte> image) {
    constexpr std::uint32_t offset = 0x4000;
    if (image.size() < 12 || image.size() > std::numeric_limits<std::uint32_t>::max()) {
        std::abort();
    }
    std::uint32_t subtype = 0;
    for (std::size_t index = 0; index < 4; ++index) {
        subtype |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(image[8 + index])) << (index * 8);
    }
    const std::array<std::uint32_t, 7> words{
        0xcafebabeU, 1, static_cast<std::uint32_t>(macosarm::macho::kCpuTypeArm64),
        subtype, offset, static_cast<std::uint32_t>(image.size()), 14};
    std::vector<std::byte> file(offset + image.size());
    for (std::size_t index = 0; index < words.size(); ++index) {
        put_be32(file, index * 4, words[index]);
    }
    std::copy(image.begin(), image.end(), file.begin() + offset);
    return file;
}

} // namespace macho_test
