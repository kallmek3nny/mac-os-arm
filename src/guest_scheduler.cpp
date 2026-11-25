#include "macosarm/guest_threads.hpp"

#include <algorithm>

namespace macosarm {

GuestScheduleResult GuestThreadGroup::run_scheduled(
    ExecutionBackend& backend, DarwinHostServices& host,
    const GuestScheduleConfig& config, ProcessTraceSink* trace_sink) {
    GuestScheduleResult result;
    const auto initial_budget = remaining_;
    const auto finish = [&](GuestScheduleStop stop) {
        result.stop = stop;
        result.instructions_executed = initial_budget - remaining_;
        result.next_deadline = next_wait_deadline();
        return result;
    };
    const auto host_error = [&](MachTrapDispatchError error) {
        result.wait_error = error;
        return finish(GuestScheduleStop::host_error);
    };
    const auto runnable = [&]() {
        return std::any_of(threads_.begin(), threads_.end(), [](const GuestThread& thread) {
            return thread.status == GuestThreadStatus::runnable;
        });
    };
    if (config.quantum == 0 || config.max_dispatches == 0) return finish(GuestScheduleStop::invalid_config);
    if (threads_.empty()) return finish(GuestScheduleStop::no_threads);

    while (true) {
        if (stopped_) {
            result.process = terminal_result_;
            return finish(GuestScheduleStop::process_stopped);
        }
        if (std::all_of(threads_.begin(), threads_.end(), [](const GuestThread& thread) {
                return thread.status == GuestThreadStatus::stopped;
            })) return finish(GuestScheduleStop::complete);
        if (remaining_ == 0) return finish(GuestScheduleStop::instruction_budget);
        if (result.dispatches >= config.max_dispatches) return finish(GuestScheduleStop::dispatch_limit);

        if (const auto error = poll_waits(host); error != MachTrapDispatchError::none) return host_error(error);
        GuestThread* selected = nullptr;
        for (auto& thread : threads_) {
            if (thread.status == GuestThreadStatus::runnable && thread.identity.thread_id > last_scheduled_thread_) {
                selected = &thread;
                break;
            }
        }
        if (selected == nullptr) {
            for (auto& thread : threads_) {
                if (thread.status == GuestThreadStatus::runnable) { selected = &thread; break; }
            }
        }
        if (selected != nullptr) {
            result.last_thread_id = selected->identity.thread_id;
            ++result.dispatches;
            const auto slice = run_slice(result.last_thread_id, backend, host, config.quantum, trace_sink);
            result.process = slice.process;
            // A broken backend must not turn the dispatch driver into a busy
            // loop that makes no progress against its instruction budget.
            if (!slice || (slice.process.reason == ProcessStopReason::instruction_budget && slice.process.instructions_executed == 0)) {
                ProcessResult failure;
                failure.reason = ProcessStopReason::backend_error;
                stop_process(failure);
            }
            continue;
        }

        const auto deadline = next_wait_deadline();
        if (!deadline || !config.wait_for_deadlines) return finish(GuestScheduleStop::waiting);
        // Recheck immediately before blocking. A deadline that elapsed while
        // choosing a context needs no host wait call or wait-budget charge.
        const auto before = host.monotonic_time();
        if (!before) return host_error(MachTrapDispatchError::host_clock_failure);
        mach_.expire_waits(before.nanoseconds);
        refresh_thread_statuses();
        if (runnable()) continue;

        ++result.idle_waits;
        const auto waited = host.wait_until(*deadline);
        switch (waited.status) {
        case HostWaitStatus::reached:
            if (waited.wakeup_nanoseconds < *deadline) return host_error(MachTrapDispatchError::host_contract_violation);
            mach_.expire_waits(waited.wakeup_nanoseconds);
            refresh_thread_statuses();
            break;
        case HostWaitStatus::interrupted:
            if (waited.wakeup_nanoseconds < before.nanoseconds) return host_error(MachTrapDispatchError::host_contract_violation);
            mach_.expire_waits(waited.wakeup_nanoseconds);
            refresh_thread_statuses();
            // Interruption of the shared idle waiter is not an abort of every
            // guest syscall. Process any real wakeup, otherwise yield control.
            if (!runnable()) return finish(GuestScheduleStop::interrupted);
            break;
        case HostWaitStatus::unavailable: return host_error(MachTrapDispatchError::host_wait_failure);
        case HostWaitStatus::budget_exhausted: return host_error(MachTrapDispatchError::wait_budget_exhausted);
        default: return host_error(MachTrapDispatchError::host_contract_violation);
        }
    }
}

std::string_view guest_schedule_stop_name(GuestScheduleStop stop) noexcept {
    switch (stop) {
    case GuestScheduleStop::complete: return "complete";
    case GuestScheduleStop::process_stopped: return "process_stopped";
    case GuestScheduleStop::no_threads: return "no_threads";
    case GuestScheduleStop::instruction_budget: return "instruction_budget";
    case GuestScheduleStop::dispatch_limit: return "dispatch_limit";
    case GuestScheduleStop::waiting: return "waiting";
    case GuestScheduleStop::interrupted: return "interrupted";
    case GuestScheduleStop::host_error: return "host_error";
    case GuestScheduleStop::invalid_config: return "invalid_config";
    }
    return "unknown";
}

} // namespace macosarm
