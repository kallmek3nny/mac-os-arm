#pragma once

#include "macosarm/pointer_auth.hpp"

#include <cstdint>

namespace macosarm::dyld {

struct AuthenticatedFixupSlot {
    std::uint64_t storage_address{};
    PointerAuthKey key{PointerAuthKey::instruction_a};
    std::uint16_t diversity{};
    bool address_diversity{};

    [[nodiscard]] friend constexpr bool operator==(
        const AuthenticatedFixupSlot&, const AuthenticatedFixupSlot&) = default;
};

} // namespace macosarm::dyld
