#pragma once

#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <cstdint>

namespace macosarm {

enum class SignalDeliveryKind {
    none,
    delivered,
    terminated,
};

struct SignalDeliveryResult {
    SignalDeliveryKind kind{SignalDeliveryKind::none};
    std::uint32_t signal_number{};
};

[[nodiscard]] SyscallDispatchResult dispatch_darwin_signal(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    bool cooperative,
    std::uint64_t syscall_number);

void post_process_signal(
    MachContext& context,
    std::uint32_t signum,
    std::uint32_t si_code = 0U) noexcept;

[[nodiscard]] SignalDeliveryResult deliver_pending_signal(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread);

// Deliver a synchronous hardware fault (SIGSEGV, SIGBUS, SIGILL, SIGTRAP) to a
// caught guest signal handler with full ARM64 siginfo_t + ucontext_t/mcontext64
// (including __es.__far, __es.__esr, __es.__exception). Returns kind=none if
// the signal is not caught or is blocked, letting the caller report the raw stop.
[[nodiscard]] SignalDeliveryResult deliver_synchronous_fault(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    std::uint32_t signum,
    std::uint32_t si_code,
    std::uint64_t fault_address,
    std::uint32_t esr,
    std::uint32_t exception_num);

} // namespace macosarm
