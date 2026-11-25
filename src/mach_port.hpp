#pragma once

#include "macosarm/mach_trap.hpp"

namespace macosarm {

[[nodiscard]] MachTrapDispatchResult dispatch_mach_port(
    CpuState& state, GuestAddressSpace& memory, MachContext& context, std::int64_t number);

} // namespace macosarm
