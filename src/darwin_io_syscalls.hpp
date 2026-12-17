#pragma once

#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <cstdint>

namespace macosarm {

[[nodiscard]] SyscallDispatchResult dispatch_darwin_io_or_socket(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    bool cooperative,
    std::uint64_t syscall_number,
    bool from_io_resume = false);

void post_sigpipe_if_enabled(
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    std::int32_t fd,
    bool msg_nosignal = false);

} // namespace macosarm
