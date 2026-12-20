#pragma once

#include "macosarm/darwin_syscall.hpp"

namespace macosarm {

class MachContext;

[[nodiscard]] SyscallDispatchResult dispatch_darwin_sysctl(
    CpuState& state,
    GuestAddressSpace& memory,
    DarwinHostServices& host,
    std::uint64_t number,
    const MachContext* context = nullptr);

} // namespace macosarm
