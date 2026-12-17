#include "mach_semaphore.hpp"

#include <algorithm>
#include <bit>
#include <limits>

namespace macosarm {

std::optional<std::uint32_t> MachContext::allocate_semaphore(std::int32_t count, std::uint32_t policy) {
    if (count < 0 || (policy & ~6U) != 0 || semaphores_.size() >= kMaxSemaphores || next_semaphore_port_ >= std::numeric_limits<std::uint32_t>::max()) {
        return std::nullopt;
    }
    const auto port = static_cast<std::uint32_t>(next_semaphore_port_);
    semaphores_.emplace(port, Semaphore{count, SemaphorePhase::reserved, policy});
    ++next_semaphore_port_;
    return port;
}

bool MachContext::discard_reserved_semaphore(std::uint32_t port) noexcept {
    const auto it = semaphores_.find(port);
    if (it == semaphores_.end() || it->second.phase != SemaphorePhase::reserved) return false;
    semaphores_.erase(it);
    return true;
}

std::uint32_t MachContext::semaphore_status(std::uint32_t port) const noexcept {
    const auto it = semaphores_.find(port);
    if (it != semaphores_.end()) return it->second.phase == SemaphorePhase::ready ? kMachKernSuccess : kMachKernInvalidName;
    if (port == task_self_port_ || port == thread_self_port_ ||
        (port == host_self_port_ && has_host_self_send_right()) || has_clock_send_right(port) ||
        std::any_of(active_worker_threads_.begin(), active_worker_threads_.end(), [port](const auto& thread) {
            return thread && thread->thread_self_port == port;
        })) return kMachKernInvalidCapability;
    if (is_receive_port(port)) return kMachKernInvalidRight;
    return kMachKernInvalidName;
}

bool MachContext::release_semaphore(std::uint32_t port) noexcept {
    const auto it = semaphores_.find(port);
    if (it == semaphores_.end() || it->second.phase != SemaphorePhase::ready) return false;
    // An outstanding wait retains the object after its last send name closes.
    // It can still expire or be interrupted, but the closed name is unusable.
    if (has_semaphore_waiters(port)) it->second.phase = SemaphorePhase::orphaned;
    else semaphores_.erase(it);
    return true;
}

bool MachContext::destroy_semaphore(std::uint32_t port) noexcept {
    const auto it = semaphores_.find(port);
    if (it == semaphores_.end() || it->second.phase != SemaphorePhase::ready) return false;
    for (auto& wait : waits_) {
        if (wait && wait->continuation.kind == MachWaitKind::semaphore && wait->continuation.semaphore == port && !wait->continuation.result) {
            wait->continuation.result = kMachKernTerminated;
        }
    }
    semaphores_.erase(it);
    return true;
}

bool MachContext::has_semaphore_waiters(std::uint32_t port) const noexcept {
    return std::any_of(waits_.begin(), waits_.end(), [port](const auto& wait) {
        return wait && wait->continuation.kind == MachWaitKind::semaphore && wait->continuation.semaphore == port && !wait->continuation.result;
    });
}

MachContext::WaitRecord* MachContext::select_semaphore_waiter(std::uint32_t port, std::optional<std::uint32_t> thread) noexcept {
    const auto semaphore = semaphores_.find(port);
    if (semaphore == semaphores_.end()) return nullptr;
    const bool lifo = (semaphore->second.policy & 2U) != 0;
    WaitRecord* selected = nullptr;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.kind != MachWaitKind::semaphore || wait->continuation.semaphore != port || wait->continuation.result ||
            (thread && wait->continuation.thread.thread_self_port != *thread)) continue;
        if (!selected || (lifo ? wait->sequence > selected->sequence : wait->sequence < selected->sequence)) selected = &*wait;
    }
    return selected;
}

std::uint32_t MachContext::signal_semaphore(std::uint32_t port, bool all) noexcept {
    if (const auto error = semaphore_status(port); error != 0) return error;
    auto& semaphore = semaphores_.find(port)->second;
    if (all) {
        for (auto& wait : waits_) {
            if (wait && wait->continuation.kind == MachWaitKind::semaphore && wait->continuation.semaphore == port && !wait->continuation.result) {
                wait->continuation.result = kMachKernSuccess;
            }
        }
        return kMachKernSuccess;
    }
    if (auto* wait = select_semaphore_waiter(port)) {
        wait->continuation.result = kMachKernSuccess;
        return kMachKernSuccess;
    }
    if (semaphore.count == std::numeric_limits<std::int32_t>::max()) return kMachKernResourceShortage;
    ++semaphore.count;
    return kMachKernSuccess;
}

std::uint32_t MachContext::signal_semaphore_thread(std::uint32_t port, std::uint32_t thread_port) noexcept {
    if (thread_port != 0 && !has_thread_port(thread_port)) return kMachKernInvalidArgument;
    if (const auto error = semaphore_status(port); error != 0) return error;
    auto* selected = select_semaphore_waiter(port, thread_port == 0 ? std::nullopt : std::optional{thread_port});
    if (!selected) return kMachKernNotWaiting;
    selected->continuation.result = kMachKernSuccess;
    return kMachKernSuccess;
}

MachSemaphoreWaitResult MachContext::begin_semaphore_wait(
    std::uint32_t wait_port, std::optional<std::uint32_t> signal_port, bool polling,
    const MachWaitContinuation* continuation) noexcept {
    if (signal_port) {
        if (const auto error = semaphore_status(*signal_port); error != 0) return {error};
    }
    if (const auto error = semaphore_status(wait_port); error != 0) return {error};
    if (continuation) {
        if (continuation->thread != main_thread_identity() && !is_active_worker_thread_identity(continuation->thread)) return {kMachKernInvalidArgument};
        if (wait_continuation(continuation->thread)) return {kMachKernAlreadyWaiting};
    }
    auto& waiter = semaphores_.find(wait_port)->second;
    const bool same = signal_port && *signal_port == wait_port;
    if (signal_port && !same && semaphores_.find(*signal_port)->second.count == std::numeric_limits<std::int32_t>::max()) {
        return {kMachKernResourceShortage};
    }
    const bool acquired = waiter.count > 0;
    auto slot = waits_.end();
    if (continuation && !acquired && !polling) {
        slot = std::find_if(waits_.begin(), waits_.end(), [](const auto& wait) { return !wait; });
        if (slot == waits_.end() || next_wait_sequence_ == std::numeric_limits<std::uint64_t>::max()) return {kMachKernResourceShortage};
    }
    if (acquired) --waiter.count;
    if (slot != waits_.end()) {
        auto saved = *continuation;
        saved.semaphore = wait_port;
        saved.result.reset();
        saved.kind = MachWaitKind::semaphore;
        saved.wakeup_nanoseconds = 0;
        saved.receive_member = 0;
        *slot = WaitRecord{saved, next_wait_sequence_++};
    } else if (!continuation && same && !acquired && !polling &&
               (!has_semaphore_waiters(wait_port) || (waiter.policy & 2U) != 0)) {
        return {kMachKernSuccess, false, true};
    }
    // Registration precedes posting. FIFO may wake an older waiter instead
    // of this thread even when both arguments name the same semaphore.
    if (signal_port) (void)signal_semaphore(*signal_port);
    if (slot != waits_.end()) {
        if ((*slot)->continuation.result) {
            const auto result = *(*slot)->continuation.result;
            slot->reset();
            return {result, false, true};
        }
        return {kMachKernSuccess, true, true};
    }
    if (acquired) return {kMachKernSuccess};
    if (polling) return {kMachKernOperationTimedOut};
    return {kMachKernSuccess, true, true};
}

void MachContext::collect_orphan_semaphores() noexcept {
    for (auto it = semaphores_.begin(); it != semaphores_.end();) {
        if (it->second.phase == SemaphorePhase::orphaned && !has_semaphore_waiters(it->first)) it = semaphores_.erase(it);
        else ++it;
    }
}

std::uint32_t semaphore_bsd_error(std::uint32_t result) noexcept {
    if (result == kMachKernSuccess) return 0;
    if (result == kMachKernAborted) return kDarwinErrnoEintr;
    if (result == kMachKernOperationTimedOut) return kDarwinErrnoEtimedout;
    return kDarwinErrnoEinval;
}

namespace {

struct SemaphoreResult {
    std::uint32_t result{};
    MachTrapDispatchError error{MachTrapDispatchError::none};
    bool continuation{};
    bool blocked{};
};

SemaphoreResult wait_semaphore(MachContext& context, DarwinHostServices* host, std::uint32_t wait_port,
                               std::optional<std::uint32_t> signal_port, bool timed,
                               std::uint32_t seconds, std::int32_t nanoseconds,
                               const MachWaitContinuation* continuation) {
    if (timed && (nanoseconds < 0 || nanoseconds >= static_cast<std::int32_t>(kGuestCounterFrequency))) return {kMachKernInvalidValue};
    if (signal_port) {
        if (const auto error = context.semaphore_status(*signal_port); error != 0) return {error};
    }
    if (const auto error = context.semaphore_status(wait_port); error != 0) return {error};
    if (const auto error = refresh_wait_deadlines(context, host); error != MachTrapDispatchError::none) return {0, error};
    const bool polling = timed && seconds == 0 && nanoseconds == 0;
    std::uint64_t deadline = 0, observed = 0;
    if (timed && !polling) {
        if (host == nullptr) return {0, MachTrapDispatchError::host_clock_failure};
        const auto now = host->monotonic_time();
        if (!now) return {0, MachTrapDispatchError::host_clock_failure};
        observed = now.nanoseconds;
        const auto interval = static_cast<std::uint64_t>(seconds) * kGuestCounterFrequency + static_cast<std::uint32_t>(nanoseconds);
        // XNU clock_absolutetime_interval_to_deadline saturates overflow.
        deadline = interval > std::numeric_limits<std::uint64_t>::max() - observed
            ? std::numeric_limits<std::uint64_t>::max() : observed + interval;
    }
    std::optional<MachWaitContinuation> saved;
    if (continuation) { saved = *continuation; saved->deadline = deadline; }
    const auto started = context.begin_semaphore_wait(wait_port, signal_port, polling, saved ? &*saved : nullptr);
    if (!started.needs_wait) return {started.result, MachTrapDispatchError::none, started.continuation};
    if (saved) return {0, MachTrapDispatchError::none, true, true};
    if (host == nullptr) return {0, MachTrapDispatchError::host_wait_failure};
    const auto waited = host->wait_until(deadline);
    switch (waited.status) {
    case HostWaitStatus::reached:
        if (deadline == 0 || waited.wakeup_nanoseconds < deadline) return {0, MachTrapDispatchError::host_contract_violation};
        return {kMachKernOperationTimedOut, MachTrapDispatchError::none, true};
    case HostWaitStatus::interrupted:
        if (waited.wakeup_nanoseconds < observed) return {0, MachTrapDispatchError::host_contract_violation};
        return {kMachKernAborted, MachTrapDispatchError::none, true};
    case HostWaitStatus::unavailable: return {0, MachTrapDispatchError::host_wait_failure};
    case HostWaitStatus::budget_exhausted: return {0, MachTrapDispatchError::wait_budget_exhausted};
    }
    return {0, MachTrapDispatchError::host_contract_violation};
}

SyscallDispatchError bsd_wait_error(MachTrapDispatchError error) {
    switch (error) {
    case MachTrapDispatchError::none: return SyscallDispatchError::none;
    case MachTrapDispatchError::host_clock_failure: return SyscallDispatchError::host_clock_failure;
    case MachTrapDispatchError::host_wait_failure: return SyscallDispatchError::host_wait_failure;
    case MachTrapDispatchError::wait_budget_exhausted: return SyscallDispatchError::wait_budget_exhausted;
    default: return SyscallDispatchError::host_contract_violation;
    }
}

std::optional<MachWaitContinuation> save_continuation(
    const CpuState& state, const MachThreadIdentity* thread, std::int64_t number) {
    if (thread == nullptr) return std::nullopt;
    MachWaitContinuation saved{};
    saved.thread = *thread;
    saved.resume_pc = state.pc;
    saved.call_number = number;
    std::copy_n(state.x.begin(), saved.arguments.size(), saved.arguments.begin());
    return saved;
}

} // namespace

MachTrapDispatchResult dispatch_mach_semaphore(
    CpuState& state, MachContext& context, DarwinHostServices* host, std::int64_t number,
    const MachThreadIdentity* wait_thread) {
    const auto wait_port = static_cast<std::uint32_t>(state.x[0]);
    SemaphoreResult result;
    if (number == kMachTrapSemaphoreSignal || number == kMachTrapSemaphoreSignalAll || number == kMachTrapSemaphoreSignalThread) {
        const auto target = static_cast<std::uint32_t>(state.x[1]);
        if (number == kMachTrapSemaphoreSignalThread && target != 0 && !context.has_thread_port(target)) result.result = kMachKernInvalidArgument;
        else if (const auto error = context.semaphore_status(wait_port); error != 0) result.result = error;
        else {
            result.error = refresh_wait_deadlines(context, host);
            if (result.error == MachTrapDispatchError::none) {
                result.result = number == kMachTrapSemaphoreSignalThread ? context.signal_semaphore_thread(wait_port, target)
                    : context.signal_semaphore(wait_port, number == kMachTrapSemaphoreSignalAll);
            }
        }
    } else {
        const bool signal = number == kMachTrapSemaphoreWaitSignal || number == kMachTrapSemaphoreTimedwaitSignal;
        const bool timed = number == kMachTrapSemaphoreTimedwait || number == kMachTrapSemaphoreTimedwaitSignal;
        const auto seconds = static_cast<std::uint32_t>(state.x[signal ? 2 : 1]);
        const auto nanos = std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[signal ? 3 : 2]));
        const auto saved = save_continuation(state, wait_thread, number);
        result = wait_semaphore(context, host, wait_port,
            signal ? std::optional{static_cast<std::uint32_t>(state.x[1])} : std::nullopt, timed, seconds, nanos, saved ? &*saved : nullptr);
    }
    if (result.error == MachTrapDispatchError::none && !result.blocked) state.x[0] = result.result;
    return {result.error, number, 0, result.blocked};
}

SyscallDispatchResult dispatch_darwin_semwait(
    CpuState& state, MachContext& context, DarwinHostServices& host, std::uint64_t number,
    const MachThreadIdentity* wait_thread) {
    const auto finish = [&](std::uint32_t error) {
        state.x[0] = error;
        if (error) state.pstate |= kA64PstateCarry;
        else state.pstate &= ~kA64PstateCarry;
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, number, 0};
    };
    const bool timed = static_cast<std::uint32_t>(state.x[2]) != 0;
    const bool relative = static_cast<std::uint32_t>(state.x[3]) != 0;
    bool truncated = false;
    std::uint32_t seconds = 0;
    std::int32_t nanos = 0;
    if (timed) {
        truncated = (state.x[4] >> 32U) != 0;
        seconds = truncated ? std::numeric_limits<std::uint32_t>::max() : static_cast<std::uint32_t>(state.x[4]);
        nanos = truncated ? 0 : std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[5]));
        if (!relative) {
            const auto now = host.wall_clock();
            if (!now) return {SyscallDispatchError::host_clock_failure, SyscallAction::resume, number, 0};
            if (now.microseconds >= 1000000U) return {SyscallDispatchError::host_contract_violation, SyscallAction::resume, number, 0};
            const auto wall_nanos = now.microseconds * 1000U;
            if (now.seconds > static_cast<std::int64_t>(seconds) ||
                (now.seconds == static_cast<std::int64_t>(seconds) && static_cast<std::int64_t>(wall_nanos) > nanos)) {
                seconds = 0;
                nanos = 0;
            } else {
                seconds -= static_cast<std::uint32_t>(now.seconds);
                auto difference = static_cast<std::uint32_t>(nanos) - wall_nanos;
                if (std::bit_cast<std::int32_t>(difference) < 0) { difference += kGuestCounterFrequency; --seconds; }
                nanos = std::bit_cast<std::int32_t>(difference);
            }
        }
    }
    const auto signal = static_cast<std::uint32_t>(state.x[1]);
    const auto saved = save_continuation(state, wait_thread, static_cast<std::int64_t>(number));
    const auto result = wait_semaphore(context, &host, static_cast<std::uint32_t>(state.x[0]),
        signal != 0 ? std::optional{signal} : std::nullopt, timed, seconds, nanos, saved ? &*saved : nullptr);
    if (result.error != MachTrapDispatchError::none) return {bsd_wait_error(result.error), SyscallAction::resume, number, 0};
    if (result.blocked) return {SyscallDispatchError::none, SyscallAction::block_thread, number, 0};
    if (result.result == kMachKernSuccess) return finish(truncated && !result.continuation ? kDarwinErrnoEintr : 0);
    return finish(semaphore_bsd_error(result.result));
}

} // namespace macosarm
