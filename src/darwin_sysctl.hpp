#pragma once

#include "macosarm/darwin_syscall.hpp"

namespace macosarm {

class MachContext;

// XNU_TARGET_OS_OSX: bsd/sys/syslimits.h ARG_MAX, also reported by kern.argmax.
inline constexpr std::size_t kDarwinArgMax = 1024 * 1024;

[[nodiscard]] SyscallDispatchResult dispatch_darwin_sysctl(
    CpuState& state,
    GuestAddressSpace& memory,
    DarwinHostServices& host,
    std::uint64_t number,
    const MachContext* context = nullptr);

} // namespace macosarm
