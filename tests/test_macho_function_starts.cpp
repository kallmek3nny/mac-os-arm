#include "macosarm/macho.hpp"

#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <limits>

int main() {
    using namespace macosarm::macho;
    constexpr std::uint64_t base = 0x18d542000;
    Image image;
    image.segments = {{"__TEXT", base, 0x4000, 0, 0x3000, 5, 5},
                      {"__DATA", base + 0x4000, 0x4000, 0x3000, 0x4000, 3, 3}};
    const auto decode = [&](std::initializer_list<unsigned char> stream) {
        image.function_starts = {0, static_cast<std::uint32_t>(stream.size()), true};
        return decode_function_starts(image, std::as_bytes(std::span(stream)));
    };
    if (decode({0xa8, 0x30, 0xd4, 1, 0, 0}) != std::vector<std::uint64_t>{base + 0x1828, base + 0x18fc} ||
        decode({0}) != std::vector<std::uint64_t>{}) {
        std::cerr << "Incorrect delta accumulation or zero padding\n";
        return EXIT_FAILURE;
    }
    if (decode({4}) || decode({4, 0x80}) || decode({0, 4}) || decode({6, 0}) ||
        decode({0x80, 0x60, 0}) || decode({0x80, 0x80, 1, 0}) ||
        decode({0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 2, 0})) {
        std::cerr << "Accepted malformed or non-executable start\n";
        return EXIT_FAILURE;
    }
    image.segments[0].vm_address = std::numeric_limits<std::uint64_t>::max() - 7;
    return decode({8, 0}) ? EXIT_FAILURE : EXIT_SUCCESS;
}
