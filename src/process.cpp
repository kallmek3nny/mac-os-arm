#include "macosarm/process.hpp"
#include "macosarm/darwin_commpage.hpp"
#include "darwin_io_syscalls.hpp"
#include "darwin_signal.hpp"
#include "mach_port.hpp"
#include "mach_semaphore.hpp"
#include "mach_wait.hpp"

#include <algorithm>
#include <array>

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
    bool cooperative,
    GuestPthreadServices* pthreads) {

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
        if (auto completed = mach_context.take_wait_completion(*current_thread, &address_space)) {
            if (completed->kind == MachWaitKind::message_send && *completed->result == kMachMsgSuccess &&
                (completed->arguments[1] & kMachRcvMsg) != 0) {
                CpuState receive{};
                receive.pc = completed->resume_pc;
                std::copy(completed->arguments.begin(), completed->arguments.end(), receive.x.begin());
                const auto result = dispatch_mach_receive(receive, address_space, mach_context, completed->call_number,
                    &host, current_thread, completed->vector_receive);
                if (!result) return {ProcessStopReason::mach_trap_error, 0, 0, VmError::none, SyscallDispatchError::none, result.error};
                if (result.blocked) return {ProcessStopReason::blocked, 0, 0, VmError::none, SyscallDispatchError::none, MachTrapDispatchError::none};
                completed->result = static_cast<std::uint32_t>(receive.x[0]);
            }
            copy_mach_wait_result(address_space, *completed);
            const bool bsd = completed->call_number >= 0;
            if (completed->kind == MachWaitKind::user_lock) {
                const auto error = *completed->result;
                const bool negative = (completed->arguments[0] & kDarwinUlockNoErrno) != 0;
                state.x[0] = error ? (negative ? 0ULL - error : error) : completed->lock_waiters;
                if (error && !negative) state.pstate |= kA64PstateCarry;
                else state.pstate &= ~kA64PstateCarry;
            } else if (completed->kind == MachWaitKind::signal_suspend) {
                const auto error = *completed->result;
                state.x[0] = error;
                if (error) state.pstate |= kA64PstateCarry;
                else state.pstate &= ~kA64PstateCarry;
            } else if (completed->kind == MachWaitKind::signal_wait) {
                auto error = *completed->result;
                if (error == 0U && completed->arguments[1] != 0U) {
                    std::array<std::byte, 4> sig_bytes{};
                    for (std::size_t i = 0; i < 4; ++i) {
                        sig_bytes[i] = static_cast<std::byte>((completed->signal_number >> (i * 8U)) & 0xffU);
                    }
                    if (!address_space.write(completed->arguments[1], sig_bytes)) error = kDarwinErrnoEfault;
                }
                state.x[0] = error;
                if (error) state.pstate |= kA64PstateCarry;
                else state.pstate &= ~kA64PstateCarry;
            } else if (completed->kind == MachWaitKind::psynch) {
                const auto error = *completed->result;
                state.x[0] = error ? error : completed->psynch_retval;
                if (error) state.pstate |= kA64PstateCarry;
                else state.pstate &= ~kA64PstateCarry;
            } else if (completed->kind == MachWaitKind::workloop_sync) {
                const auto error = *completed->result;
                state.x[0] = error ? error : completed->arguments[2];
                if (error) state.pstate |= kA64PstateCarry;
                else state.pstate &= ~kA64PstateCarry;
            } else if (completed->kind == MachWaitKind::posix_sem) {
                const auto error = *completed->result;
                state.x[0] = error;
                if (error) state.pstate |= kA64PstateCarry;
                else state.pstate &= ~kA64PstateCarry;
            } else if (completed->kind == MachWaitKind::eventlink) {
                const auto kr = *completed->result;
                const std::uint64_t count = completed->arguments[3] & 0x00ffffffffffffffULL;
                state.x[0] = count | ((static_cast<std::uint64_t>(kr) & 0xffULL) << 56U);
                state.pstate &= ~kA64PstateCarry;
            } else if (completed->kind == MachWaitKind::sysv_ipc) {
                const auto err = *completed->result;
                if (err != 0U) {
                    state.x[0] = err;
                    state.pstate |= kA64PstateCarry;
                } else {
                    for (std::size_t i = 0; i < completed->arguments.size(); ++i) {
                        state.x[i] = completed->arguments[i];
                    }
                    state.x[16] = static_cast<std::uint64_t>(completed->call_number);
                    const ExecutionResult synth{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
                    const auto resumed = dispatch_darwin_syscall(
                        state, address_space, synth, host, mach_context, current_thread, cooperative, pthreads);
                    if (!resumed) {
                        return {ProcessStopReason::syscall_error, 0, 0, VmError::none, resumed.error, MachTrapDispatchError::none};
                    }
                    if (resumed.action == SyscallAction::block_thread) {
                        return {ProcessStopReason::blocked, 0, 0, VmError::none, SyscallDispatchError::none, MachTrapDispatchError::none};
                    }
                }
            } else if (completed->kind == MachWaitKind::io_wait) {
                if (completed->io_wait.active && completed->io_wait.has_pselect_mask) {
                    mach_context.thread_signals(completed->thread.thread_id).mask = completed->io_wait.saved_sigmask;
                }
                const auto err = *completed->result;
                if (err == kDarwinErrnoEintr) {
                    state.x[0] = kDarwinErrnoEintr;
                    state.pstate |= kA64PstateCarry;
                } else {
                    for (std::size_t i = 0; i < completed->arguments.size(); ++i) {
                        state.x[i] = completed->arguments[i];
                    }
                    state.x[16] = static_cast<std::uint64_t>(completed->call_number);
                    SyscallDispatchResult resumed{};
                    const auto num = static_cast<std::uint64_t>(completed->call_number);
                    if (num == kDarwinSysRead || num == kDarwinSysReadNocancel ||
                        num == kDarwinSysWrite || num == kDarwinSysWriteNocancel) {
                        const ExecutionResult synth{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
                        resumed = dispatch_darwin_syscall(
                            state, address_space, synth, host, mach_context, current_thread, cooperative, pthreads);
                    } else {
                        resumed = dispatch_darwin_io_or_socket(
                            state, address_space, host, mach_context, current_thread, cooperative, num, true);
                    }
                    if (!resumed) {
                        return {ProcessStopReason::syscall_error, 0, 0, VmError::none, resumed.error, MachTrapDispatchError::none};
                    }
                    if (resumed.action == SyscallAction::block_thread) {
                        return {ProcessStopReason::blocked, 0, 0, VmError::none, SyscallDispatchError::none, MachTrapDispatchError::none};
                    }
                }
            } else if (completed->kind == MachWaitKind::exception_reply) {
                if (*completed->result == kMachKernSuccess) {
                    if (completed->exception_state_valid) {
                        const auto& ns = completed->exception_new_state;
                        const auto read64 = [&](std::size_t word) {
                            return static_cast<std::uint64_t>(ns[word]) |
                                (static_cast<std::uint64_t>(ns[word + 1U]) << 32U);
                        };
                        for (std::size_t i = 0; i < 29U; ++i) state.x[i] = read64(i * 2U);
                        state.x[29] = read64(58U);
                        state.x[30] = read64(60U);
                        state.sp = read64(62U);
                        state.pc = read64(64U);
                        state.pstate = ns[66U] & 0xf0000000U;
                    }
                } else {
                    state.pc = completed->exception_fallback_pc;
                    const auto delivered = deliver_synchronous_fault(
                        state, address_space, host, mach_context, current_thread,
                        completed->exception_fallback_signum, completed->exception_fallback_code,
                        completed->exception_fallback_addr, completed->exception_fallback_esr,
                        completed->exception_fallback_exc);
                    if (delivered.kind != SignalDeliveryKind::delivered) {
                        if (completed->exception_is_memory_fault) {
                            return {
                                ProcessStopReason::memory_fault,
                                total_executed,
                                0,
                                completed->exception_vm_error,
                                SyscallDispatchError::none,
                                MachTrapDispatchError::none,
                                ExecutionMemoryFault{completed->exception_fallback_pc, completed->exception_fallback_addr},
                            };
                        }
                        return {
                            ProcessStopReason::exception,
                            total_executed,
                            0,
                            VmError::none,
                            SyscallDispatchError::none,
                            MachTrapDispatchError::none,
                        };
                    }
                }
            } else {
                state.x[0] = bsd ? semaphore_bsd_error(*completed->result) : *completed->result;
                if (bsd) {
                    if (state.x[0]) state.pstate |= kA64PstateCarry;
                    else state.pstate &= ~kA64PstateCarry;
                }
            }
            if (trace_sink != nullptr && completed->kind != MachWaitKind::exception_reply) {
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

    const auto check_pending_signals = [&]() -> std::optional<ProcessResult> {
        if (mach_context.has_armed_interval_timer()) {
            if (const auto now = host.monotonic_time()) {
                mach_context.poll_interval_timers(now.nanoseconds);
            }
        }
        const auto delivered = deliver_pending_signal(state, address_space, host, mach_context, current_thread);
        if (delivered.kind == SignalDeliveryKind::terminated) {
            return ProcessResult{
                ProcessStopReason::exited,
                total_executed,
                128 + static_cast<std::int32_t>(delivered.signal_number),
                VmError::none,
                SyscallDispatchError::none,
                MachTrapDispatchError::none,
                std::nullopt,
                delivered.signal_number,
            };
        }
        return std::nullopt;
    };

    while (remaining != 0) {
        if (auto terminated = check_pending_signals()) return *terminated;
        const ExecutionResult execution = backend.run_with_counter(state, address_space, remaining, host);
        if (execution.instructions_executed > remaining) {
            return backend_contract_error(total_executed);
        }

        remaining -= execution.instructions_executed;
        total_executed += execution.instructions_executed;
        mach_context.set_slice_instructions(total_executed);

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
            const auto publish_trace = [&](std::int32_t exit_status = 0) {
                if (trace_sink != nullptr) {
                    trace.result = trace.action == SyscallAction::exit_process
                        ? static_cast<std::uint32_t>(exit_status) : state.x[0];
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
                if (cooperative) {
                    const auto active_id = current_thread != nullptr ? *current_thread : mach_context.main_thread_identity();
                    if (mach_context.thread_suspend_count(active_id.thread_self_port) != 0U) {
                        return {ProcessStopReason::blocked, total_executed, 0, VmError::none, SyscallDispatchError::none, MachTrapDispatchError::none};
                    }
                }
            } else {
                const SyscallDispatchResult dispatch =
                    dispatch_darwin_syscall(state, address_space, execution, host,
                                            mach_context, current_thread, cooperative, pthreads);
                trace.syscall_error = dispatch.error;
                trace.action = dispatch.action;
                if (dispatch && dispatch.action == SyscallAction::block_thread) {
                    return {ProcessStopReason::blocked, total_executed, 0, VmError::none, SyscallDispatchError::none, MachTrapDispatchError::none};
                }
                publish_trace(dispatch.exit_status);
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
                        std::nullopt,
                        dispatch.terminating_signal,
                    };
                }
                if (auto terminated = check_pending_signals()) return *terminated;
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

        case StopReason::exception: {
            std::uint32_t sig = kDarwinSigill;
            std::uint32_t code = 1U; // ILL_ILLOPC
            std::uint32_t esr = 0U;
            std::uint32_t exc = 2U;  // EXC_BAD_INSTRUCTION
            std::uint64_t fault_pc = state.pc;
            if (state.pc >= 4U) {
                std::array<std::byte, 4> prev{};
                if (address_space.fetch_code(state.pc - 4U, prev)) {
                    const std::uint32_t insn =
                        static_cast<std::uint32_t>(std::to_integer<unsigned char>(prev[0])) |
                        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(prev[1])) << 8U) |
                        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(prev[2])) << 16U) |
                        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(prev[3])) << 24U);
                    if ((insn & 0xffe0001fU) == 0xd4200000U) { // BRK #imm16
                        sig = kDarwinSigtrap;
                        code = 1U; // TRAP_BRKPT
                        esr = 0xf2000000U | ((insn >> 5U) & 0xffffU);
                        exc = 6U;  // EXC_BREAKPOINT
                        fault_pc = state.pc - 4U;
                    }
                }
            }
            const std::uint64_t saved_pc = state.pc;
            state.pc = fault_pc;
            if (cooperative && current_thread != nullptr) {
                const std::uint64_t exc_code0 = 1ULL; // EXC_ARM_BREAKPOINT or EXC_ARM_UNDEFINED
                const std::uint64_t exc_code1 = exc == 6U ? static_cast<std::uint64_t>(esr) : fault_pc;
                if (mach_context.begin_exception_delivery(
                        state, *current_thread, exc, exc_code0, exc_code1,
                        false, VmError::none, sig, code, esr, fault_pc, fault_pc)) {
                    return {
                        ProcessStopReason::blocked,
                        total_executed,
                        0,
                        VmError::none,
                        SyscallDispatchError::none,
                        MachTrapDispatchError::none,
                    };
                }
            }
            const auto delivered = deliver_synchronous_fault(
                state, address_space, host, mach_context, current_thread,
                sig, code, fault_pc, esr, exc);
            if (delivered.kind == SignalDeliveryKind::delivered) {
                break;
            }
            state.pc = saved_pc;
            return {
                ProcessStopReason::exception,
                total_executed,
                0,
                VmError::none,
                SyscallDispatchError::none,
                MachTrapDispatchError::none,
            };
        }

        case StopReason::memory_fault: {
            if (execution.fault.has_value()) {
                const bool is_unaligned = execution.vm_error == VmError::unaligned;
                const std::uint32_t sig = is_unaligned ? kDarwinSigbus : kDarwinSigsegv;
                const std::uint32_t code = is_unaligned
                    ? 1U /* BUS_ADRALN */
                    : (execution.vm_error == VmError::protection ? 2U /* SEGV_ACCERR */ : 1U /* SEGV_MAPERR */);
                const std::uint32_t esr = execution.fault->pc == execution.fault->address
                    ? 0x82000000U /* EC_IABT_LOWER */
                    : 0x92000000U /* EC_DABT_LOWER */;
                const std::uint64_t saved_pc = state.pc;
                state.pc = execution.fault->pc;
                if (cooperative && current_thread != nullptr) {
                    const std::uint64_t mach_code0 = is_unaligned
                        ? 0x101ULL /* EXC_ARM_DA_ALIGN */
                        : (execution.vm_error == VmError::protection ? 2ULL /* KERN_PROTECTION_FAILURE */
                                                                     : 1ULL /* KERN_INVALID_ADDRESS */);
                    if (mach_context.begin_exception_delivery(
                            state, *current_thread, 1U /* EXC_BAD_ACCESS */, mach_code0, execution.fault->address,
                            true, execution.vm_error, sig, code, esr, execution.fault->address, execution.fault->pc)) {
                        return {
                            ProcessStopReason::blocked,
                            total_executed,
                            0,
                            VmError::none,
                            SyscallDispatchError::none,
                            MachTrapDispatchError::none,
                        };
                    }
                }
                const auto delivered = deliver_synchronous_fault(
                    state, address_space, host, mach_context, current_thread,
                    sig, code, execution.fault->address, esr, 1U /* EXC_BAD_ACCESS */);
                if (delivered.kind == SignalDeliveryKind::delivered) {
                    break;
                }
                state.pc = saved_pc;
            }
            return {
                ProcessStopReason::memory_fault,
                total_executed,
                0,
                execution.vm_error,
                SyscallDispatchError::none,
                MachTrapDispatchError::none,
                execution.fault,
            };
        }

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
