#include "mach_port.hpp"
#include "macosarm/darwin_syscall.hpp"

#include <algorithm>
#include <limits>
#include <new>

namespace macosarm {

std::uint32_t MachContext::begin_user_lock_wait(const MachWaitContinuation& saved) noexcept {
    const auto opcode = saved.arguments[0] & 0xffU;
    const auto address = saved.arguments[1];
    if (saved.kind != MachWaitKind::user_lock || !address) return kDarwinErrnoEinval;
    const auto owner = opcode == 2 ? static_cast<std::uint32_t>(saved.arguments[2]) | 3U : 0U;
    if (owner && owner != kMachPortDead && (!has_thread_port(owner) || owner == saved.thread.thread_self_port)) {
        return kDarwinErrnoEownerdead;
    }
    for (const auto& wait : waits_) {
        if (!wait || wait->continuation.kind != MachWaitKind::user_lock || wait->continuation.result) continue;
        const auto& args = wait->continuation.arguments;
        if (args[1] == address && (args[0] & 0xffU) != opcode) return kDarwinErrnoEdom;
    }
    const auto result = register_wait(saved);
    if (result) return result == kMachKernResourceShortage ? kDarwinErrnoEnomem : kDarwinErrnoEinval;
    for (auto& wait : waits_) {
        if (wait && wait->continuation.kind == MachWaitKind::user_lock && !wait->continuation.result &&
            wait->continuation.arguments[1] == address) wait->lock_owner = owner;
    }
    return 0;
}

std::uint32_t MachContext::wake_user_lock(std::uint64_t address, std::uint32_t operation,
                                         MachThreadIdentity caller, std::uint32_t target) noexcept {
    constexpr auto all = 0x100U, specific = 0x200U, non_owner = 0x400U;
    const auto opcode = operation & 0xffU;
    if ((operation & specific) && (!has_thread_port(target) || target == caller.thread_self_port)) return kDarwinErrnoEsrch;
    WaitRecord* selected = nullptr;
    std::uint32_t count = 0;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.kind != MachWaitKind::user_lock || wait->continuation.result ||
            wait->continuation.arguments[1] != address) continue;
        if ((wait->continuation.arguments[0] & 0xffU) != opcode) return kDarwinErrnoEdom;
        if (opcode == 2 && !(operation & non_owner) && wait->lock_owner != caller.thread_self_port) return 0;
        ++count;
        if ((operation & specific) && wait->continuation.thread.thread_self_port != target) continue;
        if (!selected || wait->sequence < selected->sequence) selected = &*wait;
    }
    if (!count) return kDarwinErrnoEnoent;
    if (!selected) return kDarwinErrnoEalready;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.kind != MachWaitKind::user_lock || wait->continuation.result ||
            wait->continuation.arguments[1] != address) continue;
        if ((operation & all) || &*wait == selected) {
            wait->continuation.lock_waiters = (operation & all) ? 0 : count - 1;
            wait->continuation.result = 0;
        } else if (opcode == 2) {
            wait->lock_owner = selected->continuation.thread.thread_self_port;
        }
    }
    return 0;
}

std::uint32_t MachContext::begin_workloop_sync_wait(const MachWaitContinuation& saved) noexcept {
    if (saved.kind != MachWaitKind::workloop_sync || !saved.arguments[0]) return kDarwinErrnoEinval;
    const auto result = register_wait(saved);
    return result == kMachKernSuccess ? 0U
        : (result == kMachKernResourceShortage ? kDarwinErrnoEnomem : kDarwinErrnoEinval);
}

void MachContext::wake_workloop_sync(std::uint64_t workloop, std::uint64_t ident, bool record_prewake) noexcept {
    auto& prewakes = workqueue_.sync_wakes;
    const auto pair = std::pair<std::uint64_t, std::uint64_t>{workloop, ident};
    if (!record_prewake) {
        std::erase(prewakes, pair);
    }
    bool woke = false;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.kind != MachWaitKind::workloop_sync || wait->continuation.result) continue;
        if (wait->continuation.arguments[0] == workloop && wait->continuation.arguments[1] == ident) {
            wait->continuation.result = 0U;
            woke = true;
        }
    }
    if (!woke && record_prewake && std::find(prewakes.begin(), prewakes.end(), pair) == prewakes.end()) {
        if (prewakes.size() < GuestWorkqueue::max_events) {
            prewakes.push_back(pair);
        }
    }
}

std::uint32_t MachContext::begin_deadline_wait(const MachWaitContinuation& continuation) noexcept {
    const bool absolute = continuation.kind == MachWaitKind::absolute_deadline && continuation.call_number == kMachTrapWaitUntil;
    const bool sleep = continuation.kind == MachWaitKind::clock_sleep && continuation.call_number == kMachTrapClockSleep && continuation.deadline != 0;
    if (!absolute && !sleep) return kMachKernInvalidArgument;
    return register_wait(continuation);
}

std::uint32_t MachContext::begin_receive_wait(const MachWaitContinuation& continuation) noexcept {
    const auto name = mach_message_receive(continuation.call_number, continuation.arguments).name;
    if (continuation.kind != MachWaitKind::message_receive || !is_message_trap(continuation.call_number) ||
        name > std::numeric_limits<std::uint32_t>::max()) return kMachKernInvalidArgument;
    const auto port = static_cast<std::uint32_t>(name);
    if (!is_receive_port(port) && !is_port_set(port)) return kMachRcvInvalidName;
    const auto result = register_wait(continuation);
    return result == kMachKernResourceShortage ? kMachRcvHeaderError | kMachMsgIpcSpace : result;
}

std::uint32_t MachContext::begin_send_wait(const MachWaitContinuation& continuation,
    std::uint32_t destination, MachMessageSend send, GuestAddressSpace* memory) noexcept {
    if (continuation.kind != MachWaitKind::message_send || !is_message_trap(continuation.call_number) ||
        !is_receive_port(destination)) return kMachSendInvalidDest;
    if (!send.source_deallocations.empty()) {
        if (memory == nullptr) return kMachSendInvalidMemory;
        constexpr auto page = GuestAddressSpace::kPageSize;
        // Each descriptor can add up to two partial pages to the byte budget.
        constexpr auto max_pages = kMachMsgMaxOolSize / page + 2 * kMachMsgMaxDescriptors;
        send.deallocation_pages.clear();
        try {
            for (const auto& [base, size] : send.source_deallocations) {
                if (base % page != 0 || size % page != 0 || size > std::numeric_limits<std::uint64_t>::max() - base ||
                    size / page > max_pages - send.deallocation_pages.size()) {
                    return kMachSendInvalidMemory;
                }
                for (std::uint64_t offset = 0; offset < size; offset += page) {
                    const auto address = base + offset;
                    const auto id = memory->allocation_id_at(address);
                    if (!id) return kMachSendInvalidMemory;
                    send.deallocation_pages.push_back({address, *id});
                }
            }
        } catch (const std::bad_alloc&) {
            return kMachSendNoBuffer;
        }
    }
    const auto result = register_wait(continuation, destination, std::move(send), memory);
    return result == kMachKernResourceShortage ? kMachSendNoBuffer : result;
}

std::uint32_t MachContext::begin_io_wait(const MachWaitContinuation& continuation) noexcept {
    if (continuation.kind != MachWaitKind::io_wait || !continuation.io_wait.active) return kDarwinErrnoEinval;
    const auto result = register_wait(continuation);
    return result == kMachKernSuccess ? 0U
        : (result == kMachKernResourceShortage ? kDarwinErrnoEnomem : kDarwinErrnoEinval);
}

std::uint32_t MachContext::begin_posix_sem_wait(const MachWaitContinuation& continuation) noexcept {
    if (continuation.kind != MachWaitKind::posix_sem || continuation.arguments[0] == 0U) return kDarwinErrnoEinval;
    const auto result = register_wait(continuation);
    return result == kMachKernSuccess ? 0U
        : (result == kMachKernResourceShortage ? kDarwinErrnoEnomem : kDarwinErrnoEinval);
}

bool MachContext::wake_posix_sem_waiter(std::uint64_t sem_id) noexcept {
    if (sem_id == 0U) return false;
    WaitRecord* selected = nullptr;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.result || wait->continuation.kind != MachWaitKind::posix_sem) continue;
        if (wait->continuation.arguments[0] != sem_id) continue;
        if (!selected || wait->sequence < selected->sequence) selected = &*wait;
    }
    if (selected == nullptr) return false;
    selected->continuation.result = 0U;
    return true;
}

std::uint32_t MachContext::begin_sysv_ipc_wait(const MachWaitContinuation& continuation) noexcept {
    if (continuation.kind != MachWaitKind::sysv_ipc || continuation.sysv_wait_key == 0U) return kDarwinErrnoEinval;
    const auto result = register_wait(continuation);
    return result == kMachKernSuccess ? 0U
        : (result == kMachKernResourceShortage ? kDarwinErrnoEnomem : kDarwinErrnoEinval);
}

void MachContext::wake_sysv_ipc_waiters(std::uint64_t wait_key, std::uint32_t result_code) noexcept {
    if (wait_key == 0U) return;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.result || wait->continuation.kind != MachWaitKind::sysv_ipc) continue;
        if (wait->continuation.sysv_wait_key != wait_key) continue;
        wait->continuation.result = result_code;
    }
}

bool MachContext::has_active_io_wait() const noexcept {
    for (const auto& wait : waits_) {
        if (wait && !wait->continuation.result && wait->continuation.kind == MachWaitKind::io_wait &&
            wait->continuation.io_wait.active) {
            return true;
        }
    }
    return false;
}

bool MachContext::has_host_socket_io_wait() const noexcept {
    for (const auto& wait : waits_) {
        if (wait && !wait->continuation.result && wait->continuation.kind == MachWaitKind::io_wait &&
            wait->continuation.io_wait.active && wait->continuation.io_wait.has_host_socket) {
            return true;
        }
    }
    for (const auto& ev : workqueue_.events) {
        if (!ev.disabled &&
            (ev.filter == GuestWorkqueue::read_filter || ev.filter == GuestWorkqueue::write_filter ||
             ev.filter == GuestWorkqueue::sock_filter)) {
            return true;
        }
    }
    return false;
}

void MachContext::poll_io_waits(DarwinHostServices* host, std::uint64_t now_nanoseconds) noexcept {
    if (host == nullptr) return;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.result || wait->continuation.kind != MachWaitKind::io_wait ||
            !wait->continuation.io_wait.active) {
            continue;
        }
        const auto& spec = wait->continuation.io_wait;
        switch (spec.mode) {
        case GuestIoWaitMode::fd_read:
        case GuestIoWaitMode::fd_write: {
            DarwinHostServices::HostPollQuery q{};
            q.fd = spec.fd;
            q.events = (spec.mode == GuestIoWaitMode::fd_read) ? kDarwinPollIn : kDarwinPollOut;
            std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
            if (host->query_descriptor_readiness(arr) == 0U && arr[0].revents != 0) {
                wait->continuation.result = 0U;
            }
            break;
        }
        case GuestIoWaitMode::poll_set: {
            if (spec.poll_fds.empty()) break;
            std::vector<DarwinHostServices::HostPollQuery> queries(spec.poll_fds.size());
            for (std::size_t i = 0; i < spec.poll_fds.size(); ++i) {
                queries[i].fd = spec.poll_fds[i].first;
                queries[i].events = spec.poll_fds[i].second;
            }
            if (host->query_descriptor_readiness(queries) == 0U) {
                for (const auto& q : queries) {
                    if (q.revents != 0) {
                        wait->continuation.result = 0U;
                        break;
                    }
                }
            }
            break;
        }
        case GuestIoWaitMode::kqueue: {
            const auto* tstate = find_thread_signals(wait->continuation.thread.thread_id);
            const std::uint32_t pending_sigs = signals_.pending_process | (tstate ? tstate->pending : 0U);
            const auto probed = host->poll_kqueue(spec.fd, {}, {}, now_nanoseconds, pending_sigs);
            if (!probed || probed.event_count > 0) {
                wait->continuation.result = 0U;
            } else if (probed.next_timer_deadline) {
                if (wait->continuation.deadline == 0 || *probed.next_timer_deadline < wait->continuation.deadline) {
                    wait->continuation.deadline = *probed.next_timer_deadline;
                }
            }
            break;
        }
        case GuestIoWaitMode::aio_suspend: {
            for (const std::uint64_t ptr : spec.aio_pointers) {
                if (aio_.find_done(ptr) != nullptr) {
                    wait->continuation.result = 0U;
                    break;
                }
            }
            break;
        }
        }
    }
}

void MachContext::wake_aio_suspend_waiters(std::uint64_t aiocbp) noexcept {
    if (aiocbp == 0U) return;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.result || wait->continuation.kind != MachWaitKind::io_wait ||
            !wait->continuation.io_wait.active || wait->continuation.io_wait.mode != GuestIoWaitMode::aio_suspend) {
            continue;
        }
        const auto& ptrs = wait->continuation.io_wait.aio_pointers;
        if (std::find(ptrs.begin(), ptrs.end(), aiocbp) != ptrs.end()) {
            wait->continuation.result = 0U;
        }
    }
}

std::uint32_t MachContext::register_wait(MachWaitContinuation continuation,
    std::uint32_t destination, MachMessageSend send, GuestAddressSpace* memory) noexcept {
    if (continuation.thread != main_thread_identity() && !is_active_worker_thread_identity(continuation.thread)) return kMachKernInvalidArgument;
    if (wait_continuation(continuation.thread)) return kMachKernAlreadyWaiting;
    const auto slot = std::find_if(waits_.begin(), waits_.end(), [](const auto& wait) { return !wait; });
    if (slot == waits_.end() || next_wait_sequence_ == std::numeric_limits<std::uint64_t>::max()) return kMachKernResourceShortage;
    continuation.semaphore = 0;
    continuation.result.reset();
    continuation.wakeup_nanoseconds = 0;
    continuation.receive_member = 0;
    *slot = WaitRecord{continuation, next_wait_sequence_++, destination, std::move(send), memory};
    return kMachKernSuccess;
}

const MachWaitContinuation* MachContext::wait_continuation(MachThreadIdentity thread) const noexcept {
    for (const auto& wait : waits_) if (wait && wait->continuation.thread == thread) return &wait->continuation;
    return nullptr;
}

std::optional<MachWaitContinuation> MachContext::take_wait_completion(MachThreadIdentity thread, GuestAddressSpace* memory) {
    for (auto& wait : waits_) {
        if (wait && wait->continuation.thread == thread && wait->continuation.result) {
            auto result = wait->continuation;
            if (result.receive_member != 0 && memory == nullptr) return std::nullopt;
            wait.reset();
            if (result.receive_member != 0) {
                const auto member = result.receive_member;
                auto& port = local_ports_.at(member);
                port.receive_reserved = false;
                const auto receive = mach_message_receive(result.call_number, result.arguments);
                const auto buffers = result.vector_receive.value_or(MachMessageReceiveBuffers{{receive.address, receive.capacity}});
                result.result = deliver_message(member, static_cast<std::uint32_t>(receive.name), *memory,
                    buffers, receive.options, result.call_number == kMachTrapMessage2);
                if (*result.result != kMachMsgSuccess) offer_receive_message(member, port);
            }
            collect_orphan_semaphores();
            return result;
        }
    }
    return std::nullopt;
}

bool MachContext::discard_wait(MachThreadIdentity thread) noexcept {
    for (auto& wait : waits_) {
        if (wait && wait->continuation.thread == thread) {
            if (!wait->continuation.result && wait->continuation.kind == MachWaitKind::psynch) {
                (void)abort_psynch_wait(wait->continuation, kDarwinErrnoEintr, true);
            }
            const auto member = wait->continuation.receive_member;
            wait.reset();
            if (member != 0) release_receive_message(member);
            collect_orphan_semaphores();
            return true;
        }
    }
    return false;
}

bool MachContext::interrupt_wait(MachThreadIdentity thread) noexcept {
    for (auto& wait : waits_) {
        if (wait && wait->continuation.thread == thread && !wait->continuation.result) {
            switch (wait->continuation.kind) {
            case MachWaitKind::user_lock:
            case MachWaitKind::signal_suspend:
            case MachWaitKind::signal_wait:
            case MachWaitKind::io_wait:
            case MachWaitKind::workloop_sync:
            case MachWaitKind::posix_sem:
            case MachWaitKind::sysv_ipc:
                wait->continuation.result = kDarwinErrnoEintr;
                break;
            case MachWaitKind::psynch:
                wait->continuation.result = abort_psynch_wait(wait->continuation, kDarwinErrnoEintr, false);
                break;
            case MachWaitKind::message_send:
                wait->continuation.result = kMachSendInterrupted;
                wait->send = {};
                break;
            case MachWaitKind::message_receive: wait->continuation.result = kMachRcvInterrupted; break;
            case MachWaitKind::eventlink: {
                const auto el_port = static_cast<std::uint32_t>(wait->continuation.arguments[0]);
                if (const auto it = eventlinks_.find(el_port); it != eventlinks_.end() && it->second.pair) {
                    it->second.pair->endpoints[it->second.side].wait_counter = std::numeric_limits<std::uint64_t>::max();
                }
                wait->continuation.arguments[3] = wait->continuation.arguments[2];
                wait->continuation.result = kMachKernAborted;
                break;
            }
            default: wait->continuation.result = kMachKernAborted; break;
            }
            collect_orphan_semaphores();
            return true;
        }
    }
    return false;
}

std::optional<std::uint64_t> MachContext::next_wait_deadline() const noexcept {
    auto next = next_timer_deadline();
    if (const auto it_next = next_interval_timer_deadline()) {
        if (!next || *it_next < *next) next = *it_next;
    }
    for (const auto& wait : waits_) {
        if (wait && !wait->continuation.result && wait->continuation.deadline != 0 && (!next || wait->continuation.deadline < *next)) {
            next = wait->continuation.deadline;
        }
    }
    return next;
}

void MachContext::set_interval_timer(
    std::uint32_t which, std::uint64_t now_ns,
    std::uint64_t value_ns, std::uint64_t interval_ns,
    std::uint64_t& prev_remaining_ns, std::uint64_t& prev_interval_ns) noexcept {
    prev_remaining_ns = 0U;
    prev_interval_ns = 0U;
    if (which >= interval_timers_.size()) return;
    poll_interval_timers(now_ns);
    auto& t = interval_timers_[which];
    prev_interval_ns = t.interval_ns;
    if (t.armed && t.deadline_ns > now_ns) {
        prev_remaining_ns = t.deadline_ns - now_ns;
    }
    t.interval_ns = interval_ns;
    if (value_ns == 0U) {
        t.armed = false;
        t.deadline_ns = 0U;
    } else {
        t.armed = true;
        t.deadline_ns = (now_ns > std::numeric_limits<std::uint64_t>::max() - value_ns)
            ? std::numeric_limits<std::uint64_t>::max()
            : (now_ns + value_ns);
    }
}

void MachContext::get_interval_timer(
    std::uint32_t which, std::uint64_t now_ns,
    std::uint64_t& remaining_ns, std::uint64_t& interval_ns) const noexcept {
    remaining_ns = 0U;
    interval_ns = 0U;
    if (which >= interval_timers_.size()) return;
    const auto& t = interval_timers_[which];
    interval_ns = t.interval_ns;
    if (t.armed && t.deadline_ns > now_ns) {
        remaining_ns = t.deadline_ns - now_ns;
    }
}

bool MachContext::has_armed_interval_timer() const noexcept {
    for (const auto& t : interval_timers_) {
        if (t.armed) return true;
    }
    return false;
}

std::optional<std::uint64_t> MachContext::next_interval_timer_deadline() const noexcept {
    std::optional<std::uint64_t> earliest;
    for (const auto& t : interval_timers_) {
        if (t.armed && (!earliest || t.deadline_ns < *earliest)) {
            earliest = t.deadline_ns;
        }
    }
    return earliest;
}

void MachContext::poll_interval_timers(std::uint64_t now_ns) noexcept {
    static constexpr std::array<std::uint32_t, 3> kTimerSignals{14U /* SIGALRM */, 26U /* SIGVTALRM */, 27U /* SIGPROF */};
    for (std::size_t i = 0U; i < interval_timers_.size(); ++i) {
        auto& t = interval_timers_[i];
        if (!t.armed || now_ns < t.deadline_ns) continue;
        if (t.interval_ns > 0U) {
            const std::uint64_t elapsed = now_ns - t.deadline_ns;
            const std::uint64_t periods = 1ULL + elapsed / t.interval_ns;
            const std::uint64_t advance = periods > (std::numeric_limits<std::uint64_t>::max() - t.deadline_ns) / t.interval_ns
                ? (std::numeric_limits<std::uint64_t>::max() - t.deadline_ns)
                : (periods * t.interval_ns);
            t.deadline_ns += advance;
        } else {
            t.armed = false;
            t.deadline_ns = 0U;
        }
        const std::uint32_t sig = kTimerSignals[i];
        bool consumed = false;
        (void)wake_signal_waiters(sig, std::nullopt, consumed);
        if (!consumed) {
            signals_.pending_process |= (1U << (sig - 1U));
            (void)wake_signal_waiters(sig, std::nullopt, consumed);
        }
    }
}

void MachContext::expire_waits(std::uint64_t now) noexcept {
    expire_timers(now);
    poll_interval_timers(now);
    for (auto& wait : waits_) {
        if (wait && !wait->continuation.result && wait->continuation.deadline != 0 && wait->continuation.deadline <= now) {
            switch (wait->continuation.kind) {
            case MachWaitKind::user_lock: wait->continuation.result = kDarwinErrnoEtimedout; break;
            case MachWaitKind::semaphore: wait->continuation.result = kMachKernOperationTimedOut; break;
            case MachWaitKind::message_receive: wait->continuation.result = kMachRcvTimedOut; break;
            case MachWaitKind::message_send:
                wait->continuation.result = kMachSendTimedOut;
                wait->send = {};
                break;
            case MachWaitKind::absolute_deadline:
            case MachWaitKind::clock_sleep: wait->continuation.result = kMachKernSuccess; break;
            case MachWaitKind::signal_suspend:
            case MachWaitKind::signal_wait: wait->continuation.result = kDarwinErrnoEintr; break;
            case MachWaitKind::io_wait: wait->continuation.result = kDarwinErrnoEtimedout; break;
            case MachWaitKind::psynch:
                wait->continuation.result = abort_psynch_wait(wait->continuation, kDarwinErrnoEtimedout, false);
                break;
            case MachWaitKind::exception_reply:
                wait->continuation.result = kMachKernFailure;
                break;
            case MachWaitKind::workloop_sync:
            case MachWaitKind::posix_sem:
            case MachWaitKind::sysv_ipc:
                wait->continuation.result = kDarwinErrnoEtimedout;
                break;
            case MachWaitKind::eventlink: {
                const auto el_port = static_cast<std::uint32_t>(wait->continuation.arguments[0]);
                if (const auto it = eventlinks_.find(el_port); it != eventlinks_.end() && it->second.pair) {
                    it->second.pair->endpoints[it->second.side].wait_counter = std::numeric_limits<std::uint64_t>::max();
                }
                wait->continuation.arguments[3] = wait->continuation.arguments[2];
                wait->continuation.result = kMachKernOperationTimedOut;
                break;
            }
            }
            wait->continuation.wakeup_nanoseconds = now;
        }
    }
    collect_orphan_semaphores();
}

MachTrapDispatchError refresh_wait_deadlines(MachContext& context, DarwinHostServices* host) {
    std::uint64_t now = 0;
    if (context.next_wait_deadline()) {
        if (host == nullptr) return MachTrapDispatchError::host_clock_failure;
        const auto sample = host->monotonic_time();
        if (!sample) return MachTrapDispatchError::host_clock_failure;
        now = sample.nanoseconds;
        context.expire_waits(now);
    }
    if (context.has_active_io_wait()) {
        if (now == 0 && host != nullptr) {
            if (const auto sample = host->monotonic_time()) now = sample.nanoseconds;
        }
        context.poll_io_waits(host, now);
    }
    return MachTrapDispatchError::none;
}

std::optional<std::pair<std::uint32_t, std::uint32_t>> MachContext::create_eventlink_pair() {
    if (eventlinks_.size() + 2U > kMaxEventlinkPairs * 2U) return std::nullopt;
    if (next_eventlink_port_ + 2U > std::numeric_limits<std::uint32_t>::max()) return std::nullopt;
    const auto p0 = static_cast<std::uint32_t>(next_eventlink_port_++);
    const auto p1 = static_cast<std::uint32_t>(next_eventlink_port_++);
    auto pair = std::make_shared<EventlinkPairState>();
    pair->endpoints[0].port = p0;
    pair->endpoints[1].port = p1;
    eventlinks_.emplace(p0, EventlinkPortEntry{pair, 0U, 1U});
    eventlinks_.emplace(p1, EventlinkPortEntry{pair, 1U, 1U});
    return std::make_pair(p0, p1);
}

void MachContext::wake_eventlink_waiters(std::uint32_t endpoint_port, std::uint32_t kr, std::uint64_t out_count, bool all) noexcept {
    WaitRecord* earliest = nullptr;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.result || wait->continuation.kind != MachWaitKind::eventlink) continue;
        if (static_cast<std::uint32_t>(wait->continuation.arguments[0]) != endpoint_port) continue;
        if (all) {
            wait->continuation.arguments[3] = (kr == kMachKernSuccess) ? out_count : wait->continuation.arguments[2];
            wait->continuation.result = kr;
        } else if (!earliest || wait->sequence < earliest->sequence) {
            earliest = &*wait;
        }
    }
    if (!all && earliest != nullptr) {
        earliest->continuation.arguments[3] = (kr == kMachKernSuccess)
            ? (earliest->continuation.arguments[1] + 1ULL) // XNU ipc_eventlink.c:798
            : earliest->continuation.arguments[2];
        earliest->continuation.result = kr;
    }
}

std::uint32_t MachContext::destroy_eventlink(std::uint32_t port) noexcept {
    const auto it = eventlinks_.find(port);
    if (it == eventlinks_.end()) return kMachKernInvalidRight;
    auto pair = it->second.pair;
    if (pair && pair->active) {
        pair->active = false;
        for (std::size_t i = 0U; i < 2U; ++i) {
            pair->endpoints[i].associated_thread.reset();
            pair->endpoints[i].wait_counter = std::numeric_limits<std::uint64_t>::max();
            wake_eventlink_waiters(pair->endpoints[i].port, kMachKernTerminated, pair->endpoints[i].sync_counter, true);
        }
    }
    // Consume only the port on which destroy was called; remote port remains valid as terminated
    // so the remote side's mach_eventlink_destroy also returns KERN_SUCCESS (XNU ipc_eventlink.c:302).
    eventlinks_.erase(it);
    return kMachKernSuccess;
}

bool MachContext::release_eventlink(std::uint32_t port) noexcept {
    const auto it = eventlinks_.find(port);
    if (it == eventlinks_.end()) return false;
    if (it->second.refs > 1U) {
        --it->second.refs;
        return true;
    }
    (void)destroy_eventlink(port);
    return true;
}

std::uint32_t MachContext::associate_eventlink(std::uint32_t port, std::uint32_t thread_port, std::uint32_t option) noexcept {
    const auto it = eventlinks_.find(port);
    if (it == eventlinks_.end() || !it->second.pair) return kMachKernTerminated;
    if (option > 1U) return kMachKernInvalidArgument;
    if ((thread_port == 0U && option == 0U) || (thread_port != 0U && option == 1U)) {
        return kMachKernInvalidArgument;
    }
    auto& pair = *it->second.pair;
    if (!pair.active) return kMachKernTerminated;
    auto& ep = pair.endpoints[it->second.side];
    if (ep.associated_thread.has_value()) return kMachKernNameExists;
    if (option == 1U) {
        ep.associated_thread = 0ULL; // THREAD_ASSOCIATE_WILD
        return kMachKernSuccess;
    }
    const auto tid = find_thread_by_port(thread_port);
    if (!tid) return kMachKernInvalidArgument;
    ep.associated_thread = tid->thread_id;
    return kMachKernSuccess;
}

std::uint32_t MachContext::disassociate_eventlink(std::uint32_t port, std::uint32_t option) noexcept {
    const auto it = eventlinks_.find(port);
    if (it == eventlinks_.end() || !it->second.pair) return kMachKernTerminated;
    if (option != 0U) return kMachKernInvalidArgument;
    auto& pair = *it->second.pair;
    if (!pair.active) return kMachKernTerminated;
    auto& ep = pair.endpoints[it->second.side];
    if (!ep.associated_thread.has_value()) return kMachKernInvalidArgument;
    ep.associated_thread.reset();
    ep.wait_counter = std::numeric_limits<std::uint64_t>::max();
    wake_eventlink_waiters(ep.port, kMachKernTerminated, ep.sync_counter, true);
    return kMachKernSuccess;
}

std::uint32_t MachContext::signal_eventlink(std::uint32_t port) noexcept {
    const auto it = eventlinks_.find(port);
    if (it == eventlinks_.end() || !it->second.pair) return kMachKernInvalidName;
    auto& pair = *it->second.pair;
    if (!pair.active) return kMachKernTerminated;
    auto& remote = pair.endpoints[it->second.side ^ 1U];
    ++remote.sync_counter;
    if (remote.sync_counter > remote.wait_counter) {
        remote.wait_counter = std::numeric_limits<std::uint64_t>::max();
        wake_eventlink_waiters(remote.port, kMachKernSuccess, remote.sync_counter, false);
    }
    return kMachKernSuccess;
}

MachContext::EventlinkWaitResult MachContext::wait_eventlink(
    std::uint32_t port, bool also_signal, std::uint64_t wait_count,
    std::uint64_t deadline, std::uint32_t clock_id, std::uint32_t option,
    MachThreadIdentity caller, bool cooperative, std::uint64_t resume_pc, std::uint64_t now_ns) noexcept {

    if (clock_id != 1U /* KERN_CLOCK_MACH_ABSOLUTE_TIME */) {
        return {kMachKernInvalidArgument, wait_count, false};
    }
    const auto it = eventlinks_.find(port);
    if (it == eventlinks_.end() || !it->second.pair) {
        return {kMachKernInvalidName, wait_count, false};
    }
    auto& pair = *it->second.pair;
    if (!pair.active) {
        return {kMachKernTerminated, wait_count, false};
    }
    auto& local = pair.endpoints[it->second.side];
    auto& remote = pair.endpoints[it->second.side ^ 1U];
    if (!local.associated_thread.has_value() ||
        (*local.associated_thread != 0ULL && *local.associated_thread != caller.thread_id)) {
        return {kMachKernInvalidArgument, wait_count, false};
    }
    if (*local.associated_thread == 0ULL && local.wait_counter != std::numeric_limits<std::uint64_t>::max()) {
        return {kMachKernInvalidArgument, wait_count, false};
    }

    const auto signal_remote = [&]() noexcept {
        if (!also_signal) return;
        ++remote.sync_counter;
        if (remote.sync_counter > remote.wait_counter) {
            remote.wait_counter = std::numeric_limits<std::uint64_t>::max();
            wake_eventlink_waiters(remote.port, kMachKernSuccess, remote.sync_counter, false);
        }
    };

    if (wait_count < local.sync_counter) {
        const std::uint64_t out = local.sync_counter;
        signal_remote();
        return {kMachKernSuccess, out, false};
    }
    if ((option & 1U /* MELSW_OPTION_NO_WAIT */) != 0U || (deadline != 0U && deadline <= now_ns) || !cooperative) {
        const std::uint64_t out = local.sync_counter;
        signal_remote();
        return {kMachKernOperationTimedOut, out, false};
    }

    MachWaitContinuation cont{};
    cont.thread = caller;
    cont.resume_pc = resume_pc;
    cont.call_number = also_signal ? 498 : 497;
    cont.deadline = deadline;
    cont.kind = MachWaitKind::eventlink;
    cont.arguments[0] = port;
    cont.arguments[1] = wait_count;
    cont.arguments[2] = local.sync_counter;
    cont.arguments[3] = local.sync_counter;
    if (const auto reg = register_wait(cont); reg != kMachKernSuccess) {
        signal_remote();
        return {reg, local.sync_counter, false};
    }
    local.wait_counter = wait_count;
    signal_remote();
    return {kMachKernSuccess, 0U, true};
}

} // namespace macosarm
