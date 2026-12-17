#pragma once

#include "macosarm/mach_trap.hpp"

namespace macosarm {

[[nodiscard]] MachWaitContinuation capture_wait(const CpuState& state, MachThreadIdentity thread,
    std::int64_t number, MachWaitKind kind, std::uint64_t deadline);

[[nodiscard]] MachTrapDispatchResult dispatch_mach_wait(
    CpuState& state, GuestAddressSpace& memory, MachContext& context,
    DarwinHostServices* host, std::int64_t number, const MachThreadIdentity* wait_thread = nullptr);

// Clock sleep has an ignored-error copyout at syscall return, not at timer expiry.
void copy_mach_wait_result(GuestAddressSpace& memory, const MachWaitContinuation& continuation);

} // namespace macosarm
