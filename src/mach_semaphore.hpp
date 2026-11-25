#pragma once

#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

namespace macosarm {

[[nodiscard]] MachTrapDispatchResult dispatch_mach_semaphore(
    CpuState& state, MachContext& context, DarwinHostServices* host, std::int64_t number,
    const MachThreadIdentity* wait_thread = nullptr);

[[nodiscard]] SyscallDispatchResult dispatch_darwin_semwait(
    CpuState& state, MachContext& context, DarwinHostServices& host, std::uint64_t number,
    const MachThreadIdentity* wait_thread = nullptr);

[[nodiscard]] std::uint32_t semaphore_bsd_error(std::uint32_t result) noexcept;

} // namespace macosarm
