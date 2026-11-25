#pragma once

#include "macosarm/macho.hpp"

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

} // namespace macosarm::darwin_machine
