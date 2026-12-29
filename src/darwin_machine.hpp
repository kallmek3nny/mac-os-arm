#pragma once

#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/macho.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>

namespace macosarm::darwin_machine {

// The guest is one serialized ARM64 execution resource, regardless of the
// native CPU architecture or topology. This is not an Apple hardware model.
constexpr std::int32_t cpu_count = 1;
constexpr std::int32_t cpu_type = macho::kCpuTypeArm64;
constexpr std::int32_t cpu_subtype = 0;
constexpr std::int32_t cpu_threadtype = 0;

[[nodiscard]] constexpr bool valid_physical_memory(std::uint64_t bytes) noexcept {
    return bytes != 0 && bytes <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
}

struct MemoryPages {
    std::uint64_t total{};
    std::uint64_t free{};
    std::uint64_t active{};
    std::uint64_t inactive{};
    std::uint64_t wired{};
};

// One page model for host_statistics64 and memorystatus_get_level.
[[nodiscard]] inline MemoryPages memory_pages(const GuestAddressSpace& memory, DarwinHostServices* host) {
    std::uint64_t physical = 8ULL * 1024ULL * 1024ULL * 1024ULL;
    if (host != nullptr) {
        if (const auto reported = host->physical_memory(); reported && reported.bytes >= GuestAddressSpace::kPageSize) {
            physical = reported.bytes;
        }
    }
    std::uint64_t resident = 0U;
    for (const auto& mapping : memory.mappings()) {
        if (mapping.protection != Protection::none) resident += mapping.size;
    }
    MemoryPages pages;
    pages.total = physical / GuestAddressSpace::kPageSize;
    pages.active = std::max<std::uint64_t>(1U, resident / GuestAddressSpace::kPageSize);
    pages.wired = std::min<std::uint64_t>(pages.total / 16U, 16384U);
    pages.inactive = std::min<std::uint64_t>(pages.total / 8U, 32768U);
    const std::uint64_t used = pages.active + pages.wired + pages.inactive;
    pages.free = pages.total > used ? pages.total - used : 1024U;
    return pages;
}

} // namespace macosarm::darwin_machine
