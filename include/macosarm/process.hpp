#pragma once

#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

namespace macosarm {

enum class ProcessStopReason {
    exited,
    thread_exited,
    blocked,
    yielded,
    instruction_budget,
    exception,
    memory_fault,
    backend_error,
    syscall_error,
    mach_trap_error,
};

struct ProcessResult {
    ProcessStopReason reason{ProcessStopReason::backend_error};
    std::uint64_t instructions_executed{};
    std::int32_t exit_status{};
    VmError vm_error{VmError::none};
    SyscallDispatchError syscall_error{SyscallDispatchError::none};
    MachTrapDispatchError mach_trap_error{MachTrapDispatchError::none};
    std::optional<ExecutionMemoryFault> fault{};
    std::uint32_t terminating_signal{};
};

// One completed dispatch. Arguments and PC are captured before dispatch can
// overwrite return registers. Blocked calls publish on continuation completion.
// Negative numbers identify Mach traps.
struct ProcessTrapTrace {
    std::uint64_t pc{};
    std::int64_t number{};
    std::uint32_t immediate{};
    std::array<std::uint64_t, 8> arguments{};
    std::uint64_t result{};
    bool carry{};
    SyscallAction action{SyscallAction::resume};
    SyscallDispatchError syscall_error{SyscallDispatchError::none};
    MachTrapDispatchError mach_trap_error{MachTrapDispatchError::none};
};

class ProcessTraceSink {
public:
    virtual ~ProcessTraceSink() = default;
    virtual void on_supervisor_call(const ProcessTrapTrace& trace) = 0;
};

[[nodiscard]] ProcessResult run_process(
    CpuState& state,
    GuestAddressSpace& address_space,
    ExecutionBackend& backend,
    DarwinHostServices& host,
    MachContext& mach_context,
    std::uint64_t instruction_budget);

[[nodiscard]] ProcessResult run_process(
    CpuState& state,
    GuestAddressSpace& address_space,
    ExecutionBackend& backend,
    DarwinHostServices& host,
    std::uint64_t instruction_budget);

// Alternate explicit guest thread identity for cooperative translated contexts.
// Cooperative mode parks semaphore and clock waits, resuming saved returns on a
// later call; a blocked result executes no further guest instructions.
[[nodiscard]] ProcessResult run_process(
    CpuState& state,
    GuestAddressSpace& address_space,
    ExecutionBackend& backend,
    DarwinHostServices& host,
    MachContext& mach_context,
    std::uint64_t instruction_budget,
    const MachThreadIdentity* current_thread,
    ProcessTraceSink* trace_sink = nullptr,
    bool cooperative = false,
    GuestPthreadServices* pthreads = nullptr);

[[nodiscard]] std::string_view process_stop_reason_name(ProcessStopReason reason) noexcept;

} // namespace macosarm
