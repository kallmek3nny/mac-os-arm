#include "macosarm/macho.hpp"
#include "uleb.hpp"

#include <algorithm>
#include <limits>

namespace macosarm::macho {

std::optional<std::vector<std::uint64_t>> decode_function_starts(
    const Image& image, std::span<const std::byte> payload) {
    const auto text = std::find_if(image.segments.begin(), image.segments.end(),
        [](const auto& segment) { return segment.name == "__TEXT"; });
    if (text == image.segments.end() || !image.function_starts.present ||
        image.function_starts.size != payload.size()) {
        return std::nullopt;
    }
    std::size_t cursor = 0;
    std::uint64_t address = text->vm_address;
    std::vector<std::uint64_t> starts;
    while (cursor < payload.size()) {
        std::uint64_t delta = 0;
        if (!read_uleb(payload, cursor, delta)) {
            return std::nullopt;
        }
        if (delta == 0) {
            for (auto byte : payload.subspan(cursor)) {
                if (byte != std::byte{}) {
                    return std::nullopt;
                }
            }
            return starts;
        }
        if (delta > std::numeric_limits<std::uint64_t>::max() - address) {
            return std::nullopt;
        }
        address += delta;
        const auto executable = [address](const Segment& segment) {
            const auto size = std::min(segment.vm_size, segment.file_size);
            return (segment.initial_protection & 4U) && address >= segment.vm_address &&
                size >= 4 && address - segment.vm_address <= size - 4;
        };
        if ((address & 3U) || starts.size() >= (1U << 22) ||
            std::none_of(image.segments.begin(), image.segments.end(), executable)) {
            return std::nullopt;
        }
        starts.push_back(address);
    }
    return std::nullopt; // The zero terminator is mandatory.
}

} // namespace macosarm::macho
