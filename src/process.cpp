#include "macosarm/process.hpp"
#include "macosarm/darwin_commpage.hpp"
#include "mach_semaphore.hpp"
#include "mach_wait.hpp"

namespace macosarm {
namespace {

[[nodiscard]] ProcessResult backend_contract_error(std::uint64_t executed) noexcept {
    return {
        ProcessStopReason::backend_error,
        executed,
        0,
        VmError::none,
        SyscallDispatchError::none,
        MachTrapDispatchError::none,
    };
}

} // namespace

ProcessResult run_process(
    CpuState& state,
    GuestAddressSpace& address_space,
    ExecutionBackend& backend,
    DarwinHostServices& host,
    MachContext& mach_context,
    std::uint64_t instruction_budget,
    const MachThreadIdentity* current_thread,
    ProcessTraceSink* trace_sink,
    bool cooperative) {

    if (instruction_budget == 0) {
        return {
            ProcessStopReason::instruction_budget,
            0,
            0,
            VmError::none,
            SyscallDispatchError::none,
            MachTrapDispatchError::none,
        };
    }

    std::uint64_t remaining = instruction_budget;
    DarwinCommpageClockScope commpage_clock(address_space, &host);
    std::uint64_t total_executed = 0;

    if (cooperative) {
        if (current_thread == nullptr) return backend_contract_error(0);
        if (*current_thread != mach_context.main_thread_identity() && !mach_context.is_active_worker_thread_identity(*current_thread)) {
            return backend_contract_error(0);
        }
        const auto* suspended = mach_context.wait_continuation(*current_thread);
        if (suspended && suspended->resume_pc != state.pc) return backend_contract_error(0);
        const auto error = refresh_wait_deadlines(mach_context, &host);
        if (error != MachTrapDispatchError::none) return {ProcessStopReason::mach_trap_error, 0, 0, VmError::none, SyscallDispatchError::none, error};
        suspended = mach_context.wait_continuation(*current_thread);
        if (suspended && !suspended->result) return {ProcessStopReason::blocked, 0, 0, VmError::none, SyscallDispatchError::none, MachTrapDispatchError::none};
        if (const auto completed = mach_context.take_wait_completion(*current_thread)) {
            copy_mach_wait_result(address_space, *completed);
            const bool bsd = completed->call_number >= 0;
            state.x[0] = bsd ? semaphore_bsd_error(*completed->result) : *completed->result;
            if (bsd) {
                if (state.x[0]) state.pstate |= kA64PstateCarry;
                else state.pstate &= ~kA64PstateCarry;
            }
            if (trace_sink != nullptr) {
                ProcessTrapTrace trace{};
                trace.pc = completed->resume_pc - 4;
                trace.number = completed->call_number;
                trace.immediate = kDarwinSvcImmediate;
                trace.arguments = completed->arguments;
                trace.result = state.x[0];
                trace.carry = (state.pstate & kA64PstateCarry) != 0;
                trace_sink->on_supervisor_call(trace);
            }
        }
    } else {
        const auto thread = current_thread != nullptr ? *current_thread : mach_context.main_thread_identity();
        if (mach_context.wait_continuation(thread)) return backend_contract_error(0);
    }

    while (remaining != 0) {
        const ExecutionResult execution = backend.run_with_counter(state, address_space, remaining, host);
        if (execution.instructions_executed > remaining) {
            return backend_contract_error(total_executed);
        }

        remaining -= execution.instructions_executed;
        total_executed += execution.instructions_executed;

        switch (execution.reason) {
        case StopReason::yielded:
            if (execution.instructions_executed == 0) return backend_contract_error(total_executed);
            if (cooperative) return {ProcessStopReason::yielded, total_executed, 0, VmError::none,
                                     SyscallDispatchError::none, MachTrapDispatchError::none};
            break;
        case StopReason::instruction_budget:
            return {
                ProcessStopReason::instruction_budget,
                total_executed,
                0,
                VmError::none,
                SyscallDispatchError::none,
                MachTrapDispatchError::none,
            };

        case StopReason::supervisor_call: {
            if (execution.instructions_executed == 0) {
                return backend_contract_error(total_executed);
            }

            const std::int64_t trap_number = decode_darwin_trap_number(state);
            ProcessTrapTrace trace{};
            if (trace_sink != nullptr) {
                trace.pc = state.pc - 4;
                trace.number = trap_number;
                trace.immediate = execution.supervisor_call;
                for (std::size_t index = 0; index < trace.arguments.size(); ++index) {
                    trace.arguments[index] = state.x[index];
                }
            }
            const auto publish_trace = [&]() {
                if (trace_sink != nullptr) {
                    trace.result = state.x[0];
                    trace.carry = (state.pstate & kA64PstateCarry) != 0;
                    trace_sink->on_supervisor_call(trace);
                }
            };

            if (trap_number < 0) {
                const MachTrapDispatchResult mach_dispatch =
                    dispatch_mach_trap(state, address_space, execution, mach_context,
                                       current_thread, &host, cooperative);
                trace.mach_trap_error = mach_dispatch.error;
                if (mach_dispatch && mach_dispatch.blocked) {
                    return {ProcessStopReason::blocked, total_executed, 0, VmError::none, SyscallDispatchError::none, MachTrapDispatchError::none};
                }
                publish_trace();
                if (!mach_dispatch) {
                    return {
                        ProcessStopReason::mach_trap_error,
                        total_executed,
                        0,
                        VmError::none,
                        SyscallDispatchError::none,
                        mach_dispatch.error,
                    };
                }
            } else {
                const SyscallDispatchResult dispatch =
                    dispatch_darwin_syscall(state, address_space, execution, host,
                                            mach_context, current_thread, cooperative);
                trace.syscall_error = dispatch.error;
                trace.action = dispatch.action;
                if (dispatch && dispatch.action == SyscallAction::block_thread) {
                    return {ProcessStopReason::blocked, total_executed, 0, VmError::none, SyscallDispatchError::none, MachTrapDispatchError::none};
                }
                publish_trace();
                if (!dispatch) {
                    return {
                        ProcessStopReason::syscall_error,
                        total_executed,
                        0,
                        VmError::none,
                        dispatch.error,
                        MachTrapDispatchError::none,
                    };
                }
                if (dispatch.action == SyscallAction::exit_thread) {
                    return {
                        ProcessStopReason::thread_exited,
                        total_executed,
                        0,
                        VmError::none,
                        SyscallDispatchError::none,
                        MachTrapDispatchError::none,
                    };
                }
                if (dispatch.action == SyscallAction::exit_process) {
                    return {
                        ProcessStopReason::exited,
                        total_executed,
                        dispatch.exit_status,
                        VmError::none,
                        SyscallDispatchError::none,
                        MachTrapDispatchError::none,
                    };
                }
            }

            if (remaining == 0) {
                return {
                    ProcessStopReason::instruction_budget,
                    total_executed,
                    0,
                    VmError::none,
                    SyscallDispatchError::none,
                    MachTrapDispatchError::none,
                };
            }
            break;
        }

        case StopReason::exception:
            return {
                ProcessStopReason::exception,
                total_executed,
                0,
                VmError::none,
                SyscallDispatchError::none,
                MachTrapDispatchError::none,
            };

        case StopReason::memory_fault:
            return {
                ProcessStopReason::memory_fault,
                total_executed,
                0,
                execution.vm_error,
                SyscallDispatchError::none,
                MachTrapDispatchError::none,
            };

        case StopReason::backend_error:
            return backend_contract_error(total_executed);
        }
    }

    return {
        ProcessStopReason::instruction_budget,
        total_executed,
        0,
        VmError::none,
        SyscallDispatchError::none,
        MachTrapDispatchError::none,
    };
}

ProcessResult run_process(
    CpuState& state,
    GuestAddressSpace& address_space,
    ExecutionBackend& backend,
    DarwinHostServices& host,
    MachContext& mach_context,
    std::uint64_t instruction_budget) {
    return run_process(state, address_space, backend, host, mach_context,
                       instruction_budget, nullptr);
}

ProcessResult run_process(
    CpuState& state,
    GuestAddressSpace& address_space,
    ExecutionBackend& backend,
    DarwinHostServices& host,
    std::uint64_t instruction_budget) {
    MachContext mach_context;
    return run_process(
        state,
        address_space,
        backend,
        host,
        mach_context,
        instruction_budget);
}

std::string_view process_stop_reason_name(ProcessStopReason reason) noexcept {
    switch (reason) {
    case ProcessStopReason::exited: return "exited";
    case ProcessStopReason::thread_exited: return "thread_exited";
    case ProcessStopReason::blocked: return "blocked";
    case ProcessStopReason::yielded: return "yielded";
    case ProcessStopReason::instruction_budget: return "instruction_budget";
    case ProcessStopReason::exception: return "exception";
    case ProcessStopReason::memory_fault: return "memory_fault";
    case ProcessStopReason::backend_error: return "backend_error";
    case ProcessStopReason::syscall_error: return "syscall_error";
    case ProcessStopReason::mach_trap_error: return "mach_trap_error";
    }
    return "unknown";
}

} // namespace macosarm
