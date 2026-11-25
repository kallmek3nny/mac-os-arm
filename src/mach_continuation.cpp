#include "macosarm/mach_trap.hpp"
#include "macosarm/darwin_syscall.hpp"

#include <algorithm>
#include <limits>

namespace macosarm {

std::uint32_t MachContext::begin_deadline_wait(const MachWaitContinuation& continuation) noexcept {
    const bool absolute = continuation.kind == MachWaitKind::absolute_deadline && continuation.call_number == kMachTrapWaitUntil;
    const bool sleep = continuation.kind == MachWaitKind::clock_sleep && continuation.call_number == kMachTrapClockSleep && continuation.deadline != 0;
    if ((!absolute && !sleep) || (continuation.thread != main_thread_identity() && !is_active_worker_thread_identity(continuation.thread))) {
        return kMachKernInvalidArgument;
    }
    if (wait_continuation(continuation.thread)) return kMachKernAlreadyWaiting;
    const auto slot = std::find_if(waits_.begin(), waits_.end(), [](const auto& wait) { return !wait; });
    if (slot == waits_.end() || next_wait_sequence_ == std::numeric_limits<std::uint64_t>::max()) return kMachKernResourceShortage;
    auto saved = continuation;
    saved.semaphore = 0;
    saved.result.reset();
    saved.wakeup_nanoseconds = 0;
    *slot = WaitRecord{saved, next_wait_sequence_++};
    return kMachKernSuccess;
}

const MachWaitContinuation* MachContext::wait_continuation(MachThreadIdentity thread) const noexcept {
    for (const auto& wait : waits_) if (wait && wait->continuation.thread == thread) return &wait->continuation;
    return nullptr;
}

std::optional<MachWaitContinuation> MachContext::take_wait_completion(MachThreadIdentity thread) noexcept {
    for (auto& wait : waits_) {
        if (wait && wait->continuation.thread == thread && wait->continuation.result) {
            auto result = wait->continuation;
            wait.reset();
            collect_orphan_semaphores();
            return result;
        }
    }
    return std::nullopt;
}

bool MachContext::discard_wait(MachThreadIdentity thread) noexcept {
    for (auto& wait : waits_) {
        if (wait && wait->continuation.thread == thread) {
            wait.reset();
            collect_orphan_semaphores();
            return true;
        }
    }
    return false;
}

bool MachContext::interrupt_wait(MachThreadIdentity thread) noexcept {
    for (auto& wait : waits_) {
        if (wait && wait->continuation.thread == thread && !wait->continuation.result) {
            wait->continuation.result = kMachKernAborted;
            collect_orphan_semaphores();
            return true;
        }
    }
    return false;
}

std::optional<std::uint64_t> MachContext::next_wait_deadline() const noexcept {
    std::optional<std::uint64_t> next;
    for (const auto& wait : waits_) {
        if (wait && !wait->continuation.result && wait->continuation.deadline != 0 && (!next || wait->continuation.deadline < *next)) {
            next = wait->continuation.deadline;
        }
    }
    return next;
}

void MachContext::expire_waits(std::uint64_t now) noexcept {
    for (auto& wait : waits_) {
        if (wait && !wait->continuation.result && wait->continuation.deadline != 0 && wait->continuation.deadline <= now) {
            wait->continuation.result = wait->continuation.kind == MachWaitKind::semaphore ? kMachKernOperationTimedOut : kMachKernSuccess;
            wait->continuation.wakeup_nanoseconds = now;
        }
    }
    collect_orphan_semaphores();
}

MachTrapDispatchError refresh_wait_deadlines(MachContext& context, DarwinHostServices* host) {
    if (!context.next_wait_deadline()) return MachTrapDispatchError::none;
    if (host == nullptr) return MachTrapDispatchError::host_clock_failure;
    const auto now = host->monotonic_time();
    if (!now) return MachTrapDispatchError::host_clock_failure;
    context.expire_waits(now.nanoseconds);
    return MachTrapDispatchError::none;
}

} // namespace macosarm
