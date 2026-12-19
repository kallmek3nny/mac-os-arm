#include "macosarm/guest_threads.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <new>

namespace macosarm {

ProcessResult GuestThreadGroup::run_with_workloops(CpuState& state, ExecutionBackend& backend,
                                                   DarwinHostServices& host, ProcessTraceSink* trace_sink) {
    // bsdthread_create can append a worker while run_process holds references
    // to the caller's CPU and identity. Never relocate these mid-slice.
    try {
        threads_.reserve(MachContext::kMaxGuestThreads);
    } catch (const std::bad_alloc&) {
        return {ProcessStopReason::backend_error};
    }
    const auto main = add_main(state);
    if (!main) return {ProcessStopReason::backend_error};
    service_workqueues_ = true;
    const auto run = run_scheduled(backend, host, {100000, std::max<std::uint64_t>(1, remaining_), true}, trace_sink);
    service_workqueues_ = false;
    if (const auto* last = find(run.last_thread_id)) state = last->cpu;
    auto result = run.process.value_or(ProcessResult{});
    result.instructions_executed = run.instructions_executed;
    switch (run.stop) {
    case GuestScheduleStop::process_stopped:
    case GuestScheduleStop::complete: break;
    case GuestScheduleStop::instruction_budget: result.reason = ProcessStopReason::instruction_budget; break;
    case GuestScheduleStop::waiting:
    case GuestScheduleStop::interrupted: result.reason = ProcessStopReason::blocked; break;
    case GuestScheduleStop::host_error:
        result.reason = ProcessStopReason::mach_trap_error;
        result.mach_trap_error = run.wait_error;
        break;
    default: result.reason = ProcessStopReason::backend_error; break;
    }
    return result;
}

std::uint32_t GuestThreadGroup::create_pthread(const CpuState& args, MachThreadIdentity caller) {
    // libpthread/kern/kern_support.c, _bsdthread_create (LP64 ARM).
    constexpr std::uint32_t custom = 0x01000000, setsched = 0x02000000, detached = 0x04000000,
                            qos = 0x08000000, tsd_set = 0x10000000;
    const auto flags = static_cast<std::uint32_t>(args.x[4]);
    const auto& registration = mach_.pthread_registration();
    if (!registration || !(flags & custom)) return kDarwinErrnoEinval;
    // The cooperative scheduler does not support suspended starts (0x20000000).
    // Detached/scheduling policy bits are passed through to the guest thread startup.
    if (flags & ~(custom | setsched | detached | qos | 0x00ffffffU)) return kDarwinErrnoEnotsup;
    const auto self = args.x[3];
    const auto offset = registration->mach_thread_self_offset;
    const auto size = registration->pthread_size;
    if (!self || (self & 7) || (args.x[2] & 15) || !registration->tsd_offset ||
        (registration->tsd_offset & 7) || (offset & 7)) return kDarwinErrnoEinval;
    if (!vm_.probe_write(self, size)) return kDarwinErrnoEfault;
    const auto allocation = vm_.allocation_id_at(self);
    if (!allocation || vm_.allocation_id_at(self + size - 1) != allocation) return kDarwinErrnoEfault;

    CpuState child{};
    child.pc = registration->threadstart;
    child.sp = args.x[2];
    child.tpidrro_el0 = self + registration->tsd_offset;
    child.x[0] = self;
    child.x[2] = args.x[0];
    child.x[3] = args.x[1];
    child.x[4] = child.sp;
    child.x[5] = flags | tsd_set;
    const auto added = add_worker(child);
    if (!added) return added.error == GuestThreadAddError::capacity ? kDarwinErrnoEnomem : kDarwinErrnoEfault;
    auto& worker = threads_.back();
    worker.pthread_allocation = allocation;
    worker.cpu.x[1] = worker.identity.thread_self_port;
    mach_.inherit_thread_signal_mask(caller.thread_id, worker.identity.thread_id);
    // The guest initialized self, errno and the other TSD entries already.
    // Publish just the new thread port before returning to the creator.
    if (offset) {
        std::array<std::byte, 8> port{};
        for (std::size_t i = 0; i < port.size(); ++i) port[i] = std::byte(worker.cpu.x[1] >> (8 * i));
        try {
            if (vm_.write(child.tpidrro_el0 + offset, port)) return 0;
        } catch (const std::bad_alloc&) {
            (void)mach_.retire_worker_thread_identity(worker.identity);
            threads_.pop_back();
            return kDarwinErrnoEnomem;
        }
        (void)mach_.retire_worker_thread_identity(worker.identity);
        threads_.pop_back();
        return kDarwinErrnoEfault;
    }
    return 0;
}

std::uint32_t GuestThreadGroup::terminate_pthread(const CpuState& args, MachThreadIdentity caller) {
    const auto* worker = find(caller.thread_id);
    if (!worker || worker->identity != caller || !worker->pthread_allocation) return kDarwinErrnoEnosys;
    const auto port = static_cast<std::uint32_t>(args.x[2]);
    const auto semaphore = static_cast<std::uint32_t>(args.x[3]);
    if (port && port != caller.thread_self_port) return kDarwinErrnoEinval;
    if (semaphore && mach_.semaphore_status(semaphore)) return kDarwinErrnoEinval;
    const auto base = args.x[0], size = args.x[1];
    if (base && size) {
        // The guard page and stack can be protection splits of the same VM
        // allocation. Never reclaim a replacement mapping or the joiner's data.
        const auto released = vm_.unmap_allocation(base, size, *worker->pthread_allocation);
        if (!released) return released.error == VmError::resource_exhausted ? kDarwinErrnoEnomem : kDarwinErrnoEinval;
    }
    if (semaphore) (void)mach_.signal_semaphore(semaphore);
    return 0;
}

bool GuestThreadGroup::prepare_workloop_event(CpuState& upcall, std::uint64_t loop, bool is_workloop,
                                              DarwinHostServices& host) {
    // LP64 workq_setup_thread places the ID immediately before the 16-entry
    // kevent list. The 32 KiB buffer below it holds inline Mach messages.
    constexpr std::uint64_t data_size = 32 * 1024;
    const auto list = upcall.x[0] - 16 * 72;
    const auto data = list - data_size;
    const auto write_word = [&](std::uint64_t address, std::uint64_t value) {
        std::array<std::byte, 8> bytes{};
        for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = std::byte(value >> (8 * i));
        return vm_.write(address, bytes);
    };

    if (!write_word(list - 8, loop) || !write_word(data - 8, data_size - 8)) return false;
    CpuState poll{};
    poll.x[0] = is_workloop ? loop : static_cast<std::uint64_t>(-1);
    poll.x[3] = list;
    poll.x[4] = 1;
    poll.x[5] = data;
    poll.x[6] = data - 8;
    poll.x[7] = is_workloop ? 0x409ULL : 0x29ULL; // (WORKLOOP|WORKQ) | STACK_DATA | IMMEDIATE
    poll.x[16] = is_workloop ? kDarwinSysKeventId : kDarwinSysKeventQos;
    const auto fetched = dispatch_darwin_syscall(poll, vm_, {StopReason::supervisor_call, 1, kDarwinSvcImmediate}, host, mach_);
    if (!fetched || (poll.pstate & kA64PstateCarry) || poll.x[0] != 1) return false;
    upcall.sp = data - 16;
    upcall.x[3] = list;
    upcall.x[4] |= is_workloop ? 0x480000U : 0x80000U; // WORKLOOP|KEVENT vs KEVENT
    upcall.x[5] = 1;
    return true;
}

bool GuestThreadGroup::start_workqueue_turn(DarwinHostServices& host) {
    auto& queue = mach_.workqueue();
    const auto& registration = mach_.pthread_registration();
    if (!queue.open || !registration) return true;
    const auto event_is_ready = [&](const GuestWorkqueue::Event& event) {
        if (event.disabled) return false;
        if (event.workloop != 0) {
            // Only one worker may drain a given named workloop at a time.
            if (std::any_of(threads_.begin(), threads_.end(), [&](const auto& t) {
                    return t.workloop == event.workloop && t.status != GuestThreadStatus::stopped;
                })) return false;
        } else {
            // Only one active kevent worker drains the default workqueue at a time.
            if (std::any_of(threads_.begin(), threads_.end(), [&](const auto& t) {
                    return t.kevent_upcall && t.workloop == 0 && t.status != GuestThreadStatus::stopped;
                })) return false;
        }
        if (event.filter == GuestWorkqueue::mach_filter) {
            const auto name = static_cast<std::uint32_t>(event.ident);
            return mach_.pending_message(name).has_value() || (!mach_.is_receive_port(name) && !mach_.is_port_set(name));
        }
        if (event.filter == GuestWorkqueue::read_filter || event.filter == GuestWorkqueue::write_filter) {
            DarwinHostServices::HostPollQuery q{};
            q.fd = static_cast<std::int32_t>(event.ident);
            q.events = (event.filter == GuestWorkqueue::read_filter) ? kDarwinPollIn : kDarwinPollOut;
            std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
            if (host.query_descriptor_readiness(arr) != 0U) return false;
            return arr[0].revents != 0;
        }
        if (event.filter == GuestWorkqueue::vnode_filter) {
            const auto vres = host.query_vnode_events(static_cast<std::int32_t>(event.ident), event.vnode_seq);
            if (!vres || vres.closed) return true;
            return ((event.value | vres.notes) & event.interests) != 0U;
        }
        if (event.filter == GuestWorkqueue::sock_filter) {
            DarwinHostServices::HostPollQuery q{};
            q.fd = static_cast<std::int32_t>(event.ident);
            q.events = static_cast<std::int16_t>(kDarwinPollIn | kDarwinPollOut);
            std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
            if (host.query_descriptor_readiness(arr) != 0U) return false;
            if (arr[0].revents & kDarwinPollNval) return true;
            const std::uint32_t matched = arr[0].sock_notes & event.interests;
            const std::uint32_t newly_ready = matched & ~(event.value & kDarwinEvfiltSockLevelMask);
            return newly_ready != 0U || arr[0].sock_error != 0U;
        }
        if (event.filter == GuestWorkqueue::timer_filter) {
            if (event.timer_absolute && event.timer_fired_once) return false;
            const bool continuous = (event.interests & 0x80U) != 0U;
            const auto tnow_sample = continuous ? host.continuous_time() : host.monotonic_time();
            if (!tnow_sample) return false;
            return tnow_sample.nanoseconds >= event.timer_next_ns;
        }
        if (event.filter == GuestWorkqueue::proc_filter) {
            return static_cast<bool>(host.peek_child_exit(static_cast<std::uint32_t>(event.ident)));
        }
        if (event.filter == GuestWorkqueue::signal_filter) {
            const std::uint32_t bit = 1U << static_cast<std::uint32_t>(event.ident - 1U);
            return (mach_.signals().pending_process & bit) != 0U;
        }
        return event.ready;
    };
    const auto ready = std::find_if(queue.events.begin(), queue.events.end(), event_is_ready);
    const bool has_event = ready != queue.events.end();
    if (!has_event && queue.pending_priorities.empty()) return true;
    const bool is_workloop = has_event && ready->workloop != 0;
    const auto loop = has_event ? ready->workloop : 0;
    const auto read_u32 = [](const std::array<std::byte, 72>& rec, std::size_t off) noexcept {
        std::uint32_t v = 0;
        for (std::size_t i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(rec[off + i])) << (i * 8U);
        return v;
    };
    const auto priority = has_event ? read_u32(ready->record, 12) : queue.pending_priorities.front();
    const bool event_manager = (priority & 0x02000000U) != 0U;
    const auto qos = (priority >> 8) & 0x3fU;
    auto slot = std::find_if(threads_.begin() + 1, threads_.end(), [](const auto& t) {
        return t.workloop.has_value() && t.status == GuestThreadStatus::stopped;
    });
    const bool reuse = slot != threads_.end();
    CpuState upcall{};
    upcall.pc = registration->wqthread;
    if (!reuse) {
        if (threads_.size() == MachContext::kMaxGuestThreads) return true;
        if (!add_owned_worker_with_tsd(upcall, 512 * 1024, registration->pthread_size, registration->tsd_offset)) return false;
        slot = threads_.end() - 1;
    }
    const auto& stack = *slot->owned_stack;
    for (std::uint64_t offset = 0; offset < stack.size; offset += GuestAddressSpace::kPageSize) {
        if (vm_.allocation_id_at(stack.base + offset) != stack.allocation_id) return false;
    }
    upcall.sp = stack.pthread_base;
    upcall.tpidrro_el0 = stack.tsd_base;
    upcall.x[0] = stack.pthread_base;
    upcall.x[1] = slot->identity.thread_self_port;
    upcall.x[2] = stack.base + GuestAddressSpace::kPageSize;
    // ARM64 libpthread starts with NEWSPI | TSD_BASE_SET | (EVENT_MANAGER or PRIO_QOS).
    upcall.x[4] = 0x240000U | (reuse ? 0x20000U : 0U) |
                  (event_manager ? 0x100000U : (0x4000U | (qos ? std::bit_width(qos) : 4U)));
    if (has_event) {
        if (!prepare_workloop_event(upcall, loop, is_workloop, host)) return false;
    } else {
        if (priority & 0x80000000U) upcall.x[4] |= 0x10000U; // OVERCOMMIT
        queue.pending_priorities.pop_front();
    }
    slot->workloop = loop;
    slot->kevent_upcall = has_event && !is_workloop;
    slot->cpu = upcall;
    slot->status = GuestThreadStatus::runnable;
    return true;
}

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
        if (service_workqueues_ && !start_workqueue_turn(host)) {
            stop_process({ProcessStopReason::backend_error});
            continue;
        }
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
            auto& queue = mach_.workqueue();
            if (selected->workloop) {
                queue.worker_port = selected->identity.thread_self_port;
                queue.active_workloop = *selected->workloop;
                queue.active_kevent_upcall = selected->kevent_upcall;
                queue.worker_task_voucher = selected->task_voucher;
            }
            const auto slice = run_slice(result.last_thread_id, backend, host, config.quantum, trace_sink);
            if (selected->workloop) {
                selected->task_voucher = queue.worker_task_voucher;
                queue.worker_port = 0;
                queue.active_workloop = 0;
                queue.active_kevent_upcall = false;
                queue.worker_task_voucher = false;
            } else if (selected->pthread_allocation && slice.process.reason == ProcessStopReason::thread_exited) {
                // All references held by run_slice are gone. libpthread handles
                // the public join state in guest memory, so the CPU can retire.
                if (!reap_stopped_worker(result.last_thread_id)) stop_process({ProcessStopReason::backend_error});
            }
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
        const bool host_socket_wait = mach_.has_host_socket_io_wait();
        if ((!deadline && !host_socket_wait) || !config.wait_for_deadlines) return finish(GuestScheduleStop::waiting);
        // Recheck immediately before blocking. A deadline that elapsed while
        // choosing a context needs no host wait call or wait-budget charge.
        const auto before = host.monotonic_time();
        if (!before) return host_error(MachTrapDispatchError::host_clock_failure);
        mach_.expire_waits(before.nanoseconds);
        mach_.poll_io_waits(&host, before.nanoseconds);
        refresh_thread_statuses();
        if (runnable()) continue;

        std::uint64_t wake_target = deadline.value_or(std::numeric_limits<std::uint64_t>::max());
        if (host_socket_wait) {
            constexpr std::uint64_t kSocketPollSliceNs = 2000000ULL; // 2 ms
            const auto slice_target = before.nanoseconds > std::numeric_limits<std::uint64_t>::max() - kSocketPollSliceNs
                ? std::numeric_limits<std::uint64_t>::max()
                : before.nanoseconds + kSocketPollSliceNs;
            if (slice_target < wake_target) wake_target = slice_target;
        }

        ++result.idle_waits;
        const auto waited = host.wait_until(wake_target);
        switch (waited.status) {
        case HostWaitStatus::reached:
            if (waited.wakeup_nanoseconds < wake_target) return host_error(MachTrapDispatchError::host_contract_violation);
            mach_.expire_waits(waited.wakeup_nanoseconds);
            mach_.poll_io_waits(&host, waited.wakeup_nanoseconds);
            refresh_thread_statuses();
            break;
        case HostWaitStatus::interrupted:
            if (waited.wakeup_nanoseconds < before.nanoseconds) return host_error(MachTrapDispatchError::host_contract_violation);
            mach_.expire_waits(waited.wakeup_nanoseconds);
            mach_.poll_io_waits(&host, waited.wakeup_nanoseconds);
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
