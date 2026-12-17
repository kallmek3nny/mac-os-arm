#include "mach_wait.hpp"
#include "macosarm/darwin_syscall.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <limits>

namespace macosarm {
namespace {

struct ClockTime {
    std::uint32_t seconds{}, nanoseconds{};
};

ClockTime clock_time(std::uint64_t ticks) {
    return {static_cast<std::uint32_t>(ticks / kGuestCounterFrequency),
            static_cast<std::uint32_t>(ticks % kGuestCounterFrequency)};
}

void copy_clock_time(GuestAddressSpace& memory, std::uint64_t address, ClockTime time) {
    std::array<std::byte, 8> bytes{};
    for (unsigned i = 0; i < 4; ++i) {
        bytes[i] = static_cast<std::byte>((time.seconds >> (8U * i)) & 255U);
        bytes[i + 4] = static_cast<std::byte>((time.nanoseconds >> (8U * i)) & 255U);
    }
    // XNU clock_sleep_trap ignores copyout errors, including for INVALID_VALUE.
    // GuestAddressSpace preflights each complete record before touching bytes.
    (void)memory.write(address, bytes);
}

MachTrapDispatchError wait_error(const HostWaitResult& result, std::uint64_t deadline) {
    switch (result.status) {
    case HostWaitStatus::reached:
        return deadline != 0 && result.wakeup_nanoseconds >= deadline
            ? MachTrapDispatchError::none : MachTrapDispatchError::host_contract_violation;
    case HostWaitStatus::interrupted: return MachTrapDispatchError::none;
    case HostWaitStatus::unavailable: return MachTrapDispatchError::host_wait_failure;
    case HostWaitStatus::budget_exhausted: return MachTrapDispatchError::wait_budget_exhausted;
    }
    return MachTrapDispatchError::host_contract_violation;
}

} // namespace

MachWaitContinuation capture_wait(const CpuState& state, MachThreadIdentity thread, std::int64_t number,
                                  MachWaitKind kind, std::uint64_t deadline) {
    MachWaitContinuation saved{};
    saved.thread = thread;
    saved.deadline = deadline;
    saved.resume_pc = state.pc;
    saved.call_number = number;
    saved.kind = kind;
    std::copy_n(state.x.begin(), saved.arguments.size(), saved.arguments.begin());
    return saved;
}

MachTrapDispatchResult dispatch_mach_wait(
    CpuState& state, GuestAddressSpace& memory, MachContext& context,
    DarwinHostServices* host, std::int64_t number, const MachThreadIdentity* wait_thread) {
    const auto fail = [&](MachTrapDispatchError error) { return MachTrapDispatchResult{error, number, 0}; };
    const auto finish = [&](std::uint32_t code) {
        state.x[0] = code;
        return fail(MachTrapDispatchError::none);
    };
    if (wait_thread != nullptr) {
        if (*wait_thread != context.main_thread_identity() && !context.is_active_worker_thread_identity(*wait_thread)) {
            return finish(kMachKernInvalidArgument);
        }
        if (context.wait_continuation(*wait_thread)) return finish(kMachKernAlreadyWaiting);
    }
    if (number == kMachTrapWaitUntil) {
        const auto deadline = state.x[0];
        if (wait_thread != nullptr) {
            if (deadline != 0) {
                if (host == nullptr) return fail(MachTrapDispatchError::host_clock_failure);
                const auto now = host->monotonic_time();
                if (!now) return fail(MachTrapDispatchError::host_clock_failure);
                context.expire_waits(now.nanoseconds);
                if (deadline <= now.nanoseconds) return finish(kMachKernSuccess);
            }
            const auto saved = capture_wait(state, *wait_thread, number, MachWaitKind::absolute_deadline, deadline);
            if (const auto error = context.begin_deadline_wait(saved); error != 0) return finish(error);
            return {MachTrapDispatchError::none, number, 0, true};
        }
        if (host == nullptr) return fail(MachTrapDispatchError::host_wait_failure);
        const auto waited = host->wait_until(deadline);
        if (const auto error = wait_error(waited, deadline); error != MachTrapDispatchError::none) return fail(error);
        return finish(waited.status == HostWaitStatus::interrupted ? kMachKernAborted : kMachKernSuccess);
    }

    // clock_sleep_trap's first four arguments are 32-bit values. A null clock
    // selects SYSTEM_CLOCK; named clocks require a delivered send reference.
    const auto port = static_cast<std::uint32_t>(state.x[0]);
    if (port != 0) {
        const auto clock = MachContext::clock_id(port);
        if (!clock || !context.has_clock_send_right(port)) return finish(kMachKernInvalidArgument);
        if (*clock != 0) return finish(kMachKernFailure);
    }
    if (host == nullptr) return fail(MachTrapDispatchError::host_clock_failure);
    const auto now = host->monotonic_time();
    if (!now) return fail(MachTrapDispatchError::host_clock_failure);
    if (wait_thread != nullptr) context.expire_waits(now.nanoseconds);
    const auto current = clock_time(now.nanoseconds);
    auto target = ClockTime{static_cast<std::uint32_t>(state.x[2]), static_cast<std::uint32_t>(state.x[3])};
    const auto sleep_type = static_cast<std::uint32_t>(state.x[1]);
    const auto complete = [&](std::uint32_t code, ClockTime output) {
        copy_clock_time(memory, state.x[4], output);
        return finish(code);
    };
    if ((sleep_type & ~1U) != 0 || std::bit_cast<std::int32_t>(target.nanoseconds) < 0 || target.nanoseconds >= kGuestCounterFrequency) {
        return complete(kMachKernInvalidValue, target);
    }
    if (sleep_type == 1) {
        target.seconds += current.seconds;
        target.nanoseconds += current.nanoseconds;
        if (target.nanoseconds >= kGuestCounterFrequency) {
            ++target.seconds;
            target.nanoseconds -= kGuestCounterFrequency;
        }
    }
    if (target.seconds < current.seconds || (target.seconds == current.seconds && target.nanoseconds <= current.nanoseconds)) {
        return complete(kMachKernSuccess, current);
    }

    const auto target_ticks = static_cast<std::uint64_t>(target.seconds) * kGuestCounterFrequency + target.nanoseconds;
    const auto current_ticks = static_cast<std::uint64_t>(current.seconds) * kGuestCounterFrequency + current.nanoseconds;
    const auto delta = target_ticks - current_ticks;
    if (delta > std::numeric_limits<std::uint64_t>::max() - now.nanoseconds) return fail(MachTrapDispatchError::wait_budget_exhausted);
    const auto deadline = now.nanoseconds + delta;
    if (wait_thread != nullptr) {
        const auto saved = capture_wait(state, *wait_thread, number, MachWaitKind::clock_sleep, deadline);
        if (const auto error = context.begin_deadline_wait(saved); error != 0) {
            return error == kMachKernInvalidArgument || error == kMachKernFailure ? finish(error) : complete(error, target);
        }
        return {MachTrapDispatchError::none, number, 0, true};
    }
    const auto waited = host->wait_until(deadline);
    if (const auto error = wait_error(waited, deadline); error != MachTrapDispatchError::none) return fail(error);
    if (waited.wakeup_nanoseconds < now.nanoseconds) return fail(MachTrapDispatchError::host_contract_violation);
    // XNU leaves alarm->al_time at the target on interruption. Normal alarm
    // expiry replaces it with the observed clock time before waking the thread.
    return waited.status == HostWaitStatus::interrupted
        ? complete(kMachKernAborted, target)
        : complete(kMachKernSuccess, clock_time(waited.wakeup_nanoseconds));
}

void copy_mach_wait_result(GuestAddressSpace& memory, const MachWaitContinuation& continuation) {
    if (continuation.kind != MachWaitKind::clock_sleep || !continuation.result) return;
    const auto time = *continuation.result == kMachKernAborted ? continuation.deadline : continuation.wakeup_nanoseconds;
    copy_clock_time(memory, continuation.arguments[4], clock_time(time));
}

} // namespace macosarm
