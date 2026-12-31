#include "mach_port.hpp"
#include "macosarm/darwin_syscall.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <new>

namespace macosarm {
namespace {

std::uint32_t read32(std::span<const std::byte> bytes, std::size_t offset) noexcept {
    std::uint32_t value{};
    for (unsigned i = 0; i < 4; ++i) value |= std::to_integer<std::uint32_t>(bytes[offset + i]) << (8U * i);
    return value;
}

void write32(std::span<std::byte> bytes, std::size_t offset, std::uint32_t value) noexcept {
    for (unsigned i = 0; i < 4; ++i) bytes[offset + i] = std::byte((value >> (8U * i)) & 255U);
}

std::uint64_t read64(std::span<const std::byte> bytes, std::size_t offset) noexcept {
    return read32(bytes, offset) | (std::uint64_t{read32(bytes, offset + 4)} << 32U);
}

void write64(std::span<std::byte> bytes, std::size_t offset, std::uint64_t value) noexcept {
    write32(bytes, offset, static_cast<std::uint32_t>(value));
    write32(bytes, offset + 4, static_cast<std::uint32_t>(value >> 32U));
}

std::optional<std::uint64_t> round_to_page(std::uint64_t size) noexcept {
    if (size == 0) return 0;
    const auto remainder = size % GuestAddressSpace::kPageSize;
    const auto increment = remainder == 0 ? 0 : GuestAddressSpace::kPageSize - remainder;
    if (size > std::numeric_limits<std::uint64_t>::max() - increment) return std::nullopt;
    return size + increment;
}

std::uint32_t delivered_type(std::uint32_t disposition) noexcept {
    switch (disposition) {
    case kMachMsgTypeMoveSend:
    case kMachMsgTypeCopySend:
    case kMachMsgTypeMakeSend: return kMachMsgTypeMoveSend;
    case kMachMsgTypeMoveSendOnce:
    case kMachMsgTypeMakeSendOnce: return kMachMsgTypeMoveSendOnce;
    default: return 0;
    }
}

bool moves(std::uint32_t disposition) noexcept {
    return disposition == kMachMsgTypeMoveSend || disposition == kMachMsgTypeMoveSendOnce;
}

std::uint32_t report_large_message(GuestAddressSpace& memory, const MachMessageReceiveBuffers& buffers,
    std::uint32_t options, std::uint32_t size, std::uint32_t member, std::uint32_t auxiliary_size) {
    if ((options & kMachRcvLarge) == 0) return kMachRcvTooLarge;
    const auto copy_field = [&](std::uint64_t address, std::size_t offset, std::uint32_t value) {
        if (address > std::numeric_limits<std::uint64_t>::max() - offset) return false;
        std::array<std::byte, 4> field{};
        write32(field, 0, value);
        try { return static_cast<bool>(memory.write(address + offset, field)); }
        catch (const std::bad_alloc&) { return false; }
    };
    // Attempt every applicable field even if an earlier copyout failed.
    const auto [address, capacity] = buffers.message;
    const bool identity = (options & kMachRcvLargeIdentity) != 0 && capacity >= 16;
    const bool identity_ok = !identity || copy_field(address, 12, member);
    const bool size_ok = capacity < 8 || copy_field(address, 4, size);
    const bool auxiliary_ok = !buffers.auxiliary || copy_field(buffers.auxiliary->address, 0, auxiliary_size);
    return identity_ok && size_ok && auxiliary_ok ? kMachRcvTooLarge : kMachRcvInvalidData;
}

} // namespace

std::uint32_t mach_trailer_size(std::uint32_t options) noexcept {
    switch (options & kMachRcvTrailerMask) {
    case 0: return 8;
    case kMachRcvTrailerSeqno: return 12;
    case kMachRcvTrailerSender: return 20;
    case kMachRcvTrailerAudit: return 52;
    case kMachRcvTrailerContext: return 60;
    case kMachRcvTrailerAV: return 68; // context, allow filter ID and null sender label
    default: return 0;
    }
}

std::array<std::uint32_t, 8> mach_audit_token(std::uint32_t pid) noexcept {
    // No modeled login audit session. Guest PIDs never recycle and the
    // runtime has no exec transition, so the PID version is constant.
    return {0xffffffffU, kDarwinSyntheticUserId, kDarwinSyntheticGroupId,
            kDarwinSyntheticUserId, kDarwinSyntheticGroupId, pid, 0U, 1U};
}

void write_mach_trailer(std::span<std::byte> trailer, std::uint32_t reported_size, std::uint32_t sequence,
    std::optional<std::uint32_t> sender_pid, std::uint64_t port_context) noexcept {
    std::fill(trailer.begin(), trailer.end(), std::byte{0});
    write32(trailer, 4, reported_size);
    if (trailer.size() >= 12) write32(trailer, 8, sequence);
    const bool root_host = sender_pid.has_value() && *sender_pid == 1U;
    if (trailer.size() >= 20) {
        write32(trailer, 12, sender_pid ? (root_host ? 0U : kDarwinSyntheticUserId) : 0U);
        write32(trailer, 16, sender_pid ? (root_host ? 0U : kDarwinSyntheticGroupId) : 1U);
    }
    if (trailer.size() >= 52 && sender_pid) {
        const auto audit = root_host
            ? std::array<std::uint32_t, 8>{0xffffffffU, 0U, 0U, 0U, 0U, 1U, 0U, 1U}
            : mach_audit_token(*sender_pid);
        for (std::size_t i = 0; i < audit.size(); ++i) write32(trailer, 20 + i * 4, audit[i]);
    }
    if (trailer.size() >= 60) {
        write32(trailer, 52, static_cast<std::uint32_t>(port_context));
        write32(trailer, 56, static_cast<std::uint32_t>(port_context >> 32U));
    }
}

std::optional<std::uint32_t> MachContext::allocate_local_name(LocalPort port) {
    // Keep local names disjoint from thread and semaphore names. Published
    // names never recycle; an unpublished reservation can be rolled back.
    if (local_ports_.size() >= kMaxReplyPorts) return std::nullopt;
    auto name = next_reply_port_;
    while (named_generations_.contains(name >> 8)) name = (name | 0xffU) + 1U;
    if (name >= kFirstWorkerThreadPort) return std::nullopt;
    if (!local_ports_.try_emplace(name, std::move(port)).second) return std::nullopt;
    next_reply_port_ = name + 1U;
    return name;
}

void MachContext::rollback_local_name(std::uint32_t name) noexcept {
    if (is_port_set(name)) drop_port_set(name);
    else local_ports_.erase(name);
    if (next_reply_port_ == name + 1U) next_reply_port_ = name;
}

MachPortResult MachContext::allocate_port(std::uint32_t right, std::uint32_t queue_limit, bool insert_send,
                                         std::uint64_t context, std::uint32_t options,
                                         std::optional<std::uint32_t> requested_name) {
    if (right != kMachPortRightReceive && right != kMachPortRightPortSet && right != kMachPortRightDeadName) return {kMachKernInvalidValue};
    if (insert_send && right != kMachPortRightReceive) return {kMachKernInvalidValue};
    if (requested_name && (*requested_name == 0 || *requested_name == kMachPortDead)) return {kMachKernInvalidValue};
    if (queue_limit > kMachMsgMaxQueueDepth) return {kMachKernResourceShortage};
    try {
        LocalPort port;
        port.kind = right == kMachPortRightReceive ? PortKind::receive : right == kMachPortRightPortSet ? PortKind::port_set : PortKind::dead_name;
        port.refs = right == kMachPortRightDeadName || insert_send ? 1U : 0U;
        port.queue_limit = queue_limit;
        port.make_send_count = insert_send ? 1U : 0U;
        port.options = options;
        if (options & kMachPortOptionsContextAsGuard) port.guard = context;
        else port.context = context;
        // XNU mach_port_allocate_full uses ipc_object_alloc_dead (automatic
        // allocation) even when the caller supplied a name for a dead right.
        if (requested_name && right != kMachPortRightDeadName) {
            const auto name = *requested_name;
            const auto index = name >> 8;
            if (index >= kMaxReplyPorts) return {kMachKernNoSpace};
            if ((name & 3U) != 3U) return {kMachKernInvalidValue}; // IE_BITS_ROLL_MASK
            if (!index) return {kMachKernFailure};
            if (local_ports_.contains(name) || port_type(name)) return {kMachKernNameExists};
            const auto bit = std::uint64_t{1} << ((name >> 2) & 63U);
            if (const auto used = named_generations_.find(index); used != named_generations_.end()) {
                if (used->second & bit) return {kMachKernFailure};
                for (const auto& entry : local_ports_) {
                    if ((entry.first >> 8) == index) return {kMachKernFailure};
                }
            } else {
                // Keep the synthetic service, automatic and worker ranges disjoint.
                const auto first = index << 8;
                if (first < next_reply_port_ ||
                    (index >= (kFirstWorkerThreadPort >> 8) && first + 3U < kFirstWorkerThreadPort + 4U * next_worker_serial_)) {
                    return {kMachKernFailure};
                }
            }
            if (local_ports_.size() >= kMaxReplyPorts) return {kMachKernResourceShortage};
            const auto [used, inserted] = named_generations_.try_emplace(index, 0);
            try {
                local_ports_.emplace(name, std::move(port));
            } catch (const std::bad_alloc&) {
                if (inserted) named_generations_.erase(used);
                throw;
            }
            used->second |= bit;
            return {kMachKernSuccess, name};
        }
        const auto name = allocate_local_name(std::move(port));
        return name ? MachPortResult{0, *name} : MachPortResult{kMachKernResourceShortage};
    } catch (const std::bad_alloc&) {
        return {kMachKernResourceShortage};
    }
}

std::uint32_t MachContext::create_timer() {
    const auto allocated = allocate_port(kMachPortRightReceive);
    if (!allocated) return 0;
    auto& port = local_ports_.at(allocated.value);
    port.timer = true;
    port.make_send_count = 1; // XNU keeps the send right in the timer itself.
    return allocated.value;
}

std::uint32_t MachContext::timer_status(std::uint32_t name) const noexcept {
    if (const auto error = receive_right_status(name)) return error;
    return local_ports_.at(name).timer ? kMachKernSuccess : kMachKernInvalidArgument;
}

std::uint32_t MachContext::set_timer(std::uint32_t name, std::optional<std::uint64_t> deadline,
                                     std::uint64_t& previous) noexcept {
    if (const auto error = timer_status(name)) return error;
    auto& port = local_ports_.at(name);
    previous = port.timer_deadline.value_or(0);
    port.timer_deadline = deadline;
    return kMachKernSuccess;
}

std::optional<std::uint64_t> MachContext::next_timer_deadline() const noexcept {
    std::optional<std::uint64_t> next;
    for (const auto& [name, port] : local_ports_) {
        if (port.timer_deadline && (!next || *port.timer_deadline < *next)) next = port.timer_deadline;
    }
    for (const auto& scheduled : scheduled_host_replies_) {
        if (!next || scheduled.deadline_nanoseconds < *next) next = scheduled.deadline_nanoseconds;
    }
    return next;
}

void MachContext::schedule_host_reply(
    std::uint32_t reply_port, std::uint64_t deadline_nanoseconds, std::vector<std::byte> reply) {
    if (reply_port == 0U) return;
    scheduled_host_replies_.push_back(ScheduledHostReply{reply_port, deadline_nanoseconds, std::move(reply)});
}

void MachContext::cancel_scheduled_host_replies(std::uint32_t reply_port) noexcept {
    std::erase_if(scheduled_host_replies_, [reply_port](const ScheduledHostReply& item) noexcept {
        return item.reply_port == reply_port;
    });
}

void MachContext::expire_timers(std::uint64_t now) noexcept {
    for (auto& [name, port] : local_ports_) {
        if (!port.timer_deadline || *port.timer_deadline > now) continue;
        port.timer_deadline.reset();
        // XNU reuses one outstanding mk_timer_expire_msg_t per timer. Its
        // receive-side header is followed by three unused 64-bit words.
        if (port.messages.size() >= kMachMsgMaxQueueDepth ||
            std::any_of(port.messages.begin(), port.messages.end(), [](const auto& msg) { return msg.timer_expiration; })) continue;
        try {
            QueuedMessage message{};
            message.timer_expiration = true;
            message.bytes.resize(48);
            write32(message.bytes, 0, kMachMsgTypeMoveSend << 8);
            write32(message.bytes, 4, 48);
            write32(message.bytes, 12, name);
            port.messages.push_back(std::move(message));
            offer_receive_message(name, port);
        } catch (const std::bad_alloc&) {
            // An expired one-shot must never make the scheduler spin.
        }
    }
    std::vector<ScheduledHostReply> due;
    std::size_t keep = 0U;
    for (std::size_t i = 0U; i < scheduled_host_replies_.size(); ++i) {
        if (scheduled_host_replies_[i].deadline_nanoseconds <= now) {
            due.push_back(std::move(scheduled_host_replies_[i]));
        } else {
            if (keep != i) scheduled_host_replies_[keep] = std::move(scheduled_host_replies_[i]);
            ++keep;
        }
    }
    scheduled_host_replies_.resize(keep);
    for (auto& item : due) {
        try {
            (void)enqueue_host_reply(item.reply_port, std::move(item.message));
        } catch (const std::bad_alloc&) {
            // Never let a scheduled host reply throw out of expire_timers.
        }
    }
}

std::optional<std::uint32_t> MachContext::allocate_reply_port() {
    const auto result = allocate_port(kMachPortRightReceive, static_cast<std::uint32_t>(kMachMsgMaxQueueDepth));
    return result ? std::optional{result.value} : std::nullopt;
}

bool MachContext::rollback_reply_port_allocation(std::uint32_t name) noexcept {
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || !it->second.messages.empty() ||
        !it->second.member_sets.empty() || it->second.receive_in_transit || it->second.kind == PortKind::send_once) return false;
    if (const auto used = named_generations_.find(name >> 8); used != named_generations_.end()) {
        used->second &= ~(std::uint64_t{1} << ((name >> 2) & 63U));
        if (!used->second) named_generations_.erase(used);
    } else if (next_reply_port_ != name + 1U) return false;
    rollback_local_name(name);
    return true;
}

bool MachContext::live_endpoint(std::uint32_t name) const noexcept {
    const auto it = local_ports_.find(name);
    return it != local_ports_.end() && it->second.kind == PortKind::receive;
}

bool MachContext::is_receive_port(std::uint32_t name) const noexcept {
    return live_endpoint(name) && !local_ports_.at(name).receive_in_transit;
}

std::uint32_t MachContext::bind_special_reply_port(MachThreadIdentity thread) {
    // Each call replaces the binding. The caller retains its previous rights.
    for (auto& [name, port] : local_ports_) {
        if (port.special_reply_owner == thread) port.special_reply_owner.reset();
    }
    const auto result = allocate_port(kMachPortRightReceive, kMachPortDefaultQueueLimit, true, 0,
                                      kMachPortOptionsReplyPort | kMachPortOptionsImmovableReceive);
    if (!result) return 0;
    local_ports_.at(result.value).special_reply_owner = thread;
    return result.value;
}

bool MachContext::is_special_reply_port(std::uint32_t name) const noexcept {
    return is_receive_port(name) && local_ports_.at(name).special_reply_owner.has_value();
}

bool MachContext::owns_special_reply_port(std::uint32_t name, MachThreadIdentity thread) const noexcept {
    return is_receive_port(name) && local_ports_.at(name).special_reply_owner == thread;
}

std::uint32_t MachContext::task_voucher_name() const noexcept {
    for (const auto& [name, port] : local_ports_) {
        if (port.kind == PortKind::task_voucher) return name;
    }
    return 0;
}

std::uint32_t MachContext::create_task_voucher(GuestAddressSpace& memory, std::uint64_t output) {
    // BANK_CREATE represents the current task. Repeated creation coalesces
    // the same voucher into a single send name in this namespace.
    std::array<std::byte, 4> bytes{};
    if (const auto name = task_voucher_name()) {
        auto& port = local_ports_.at(name);
        write32(bytes, 0, name);
        if (!memory.write(output, bytes)) return kMachKernInvalidAddress;
        if (port.refs < kMachPortUrefsMax) ++port.refs;
        return 0;
    }
    if (!memory.probe_write(output, 4)) return kMachKernInvalidAddress;
    std::optional<std::uint32_t> name;
    try {
        LocalPort port;
        port.kind = PortKind::task_voucher;
        port.refs = 1;
        name = allocate_local_name(std::move(port));
        if (!name) return kMachKernResourceShortage;
        write32(bytes, 0, *name);
        if (memory.write(output, bytes)) return 0;
        rollback_local_name(*name);
        return kMachKernInvalidAddress;
    } catch (const std::bad_alloc&) {
        if (name) rollback_local_name(*name);
        return kMachKernResourceShortage;
    }
}

void MachContext::retain_voucher_send_right(std::uint32_t name) noexcept {
    if (name == 0U || name == kMachPortDead) return;
    if (const auto it = local_ports_.find(name); it != local_ports_.end()) {
        if (it->second.refs < kMachPortUrefsMax) ++it->second.refs;
    }
}

std::optional<std::uint32_t> MachContext::create_task_suspend_token() {
    if (task_suspend_tokens_.size() >= kMaxTaskSuspendTokens) return std::nullopt;
    for (std::size_t attempts = 0U; attempts < kMaxTaskSuspendTokens * 4U; ++attempts) {
        const std::uint32_t candidate = next_task_suspend_token_port_;
        next_task_suspend_token_port_ = (candidate + 4U < kFirstTaskSuspendTokenPort + 0x00100000U)
            ? (candidate + 4U) : kFirstTaskSuspendTokenPort;
        if (task_suspend_tokens_.find(candidate) == task_suspend_tokens_.end()) {
            task_suspend_tokens_.insert(candidate);
            ++task_suspend_count_;
            return candidate;
        }
    }
    return std::nullopt;
}

bool MachContext::consume_task_suspend_token(std::uint32_t port) noexcept {
    if (task_suspend_tokens_.erase(port) == 0U) return false;
    if (task_suspend_count_ > 0U) --task_suspend_count_;
    return true;
}

std::optional<std::uint32_t> MachContext::create_task_identity_token() {
    if (task_identity_tokens_.size() >= kMaxTaskIdentityTokens) return std::nullopt;
    for (std::size_t attempts = 0U; attempts < kMaxTaskIdentityTokens * 4U; ++attempts) {
        const std::uint32_t candidate = next_task_identity_token_port_;
        next_task_identity_token_port_ = (candidate + 4U < kFirstTaskIdentityTokenPort + 0x00100000U)
            ? (candidate + 4U) : kFirstTaskIdentityTokenPort;
        if (task_identity_tokens_.find(candidate) == task_identity_tokens_.end()) {
            task_identity_tokens_.insert(candidate);
            return candidate;
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> MachContext::create_fileport(std::shared_ptr<void> object) {
    if (!object) return std::nullopt;
    try {
        LocalPort port;
        port.kind = PortKind::fileport;
        port.refs = 1;
        port.fileport_object = std::move(object);
        return allocate_local_name(std::move(port));
    } catch (const std::bad_alloc&) {
        return std::nullopt;
    }
}

std::shared_ptr<void> MachContext::lookup_fileport(std::uint32_t name) const noexcept {
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind != PortKind::fileport || it->second.refs == 0U) {
        return nullptr;
    }
    return it->second.fileport_object;
}

bool MachContext::is_local_message_destination(std::uint32_t name) const noexcept {
    if (live_endpoint(name)) return true;
    const auto it = local_ports_.find(name);
    return it != local_ports_.end() && it->second.kind == PortKind::send_once &&
        live_endpoint(it->second.target);
}

bool MachContext::is_port_set(std::uint32_t name) const noexcept {
    const auto it = local_ports_.find(name);
    return it != local_ports_.end() && it->second.kind == PortKind::port_set;
}

MachPortResult MachContext::port_type(std::uint32_t name) const noexcept {
    constexpr auto send = 1U << 16, receive = 1U << 17, once = 1U << 18, set = 1U << 19, dead = 1U << 20,
                   dnreq = 0x80000000U;
    if (name == kMachPortDead) return {0, dead};
    if (const auto it = local_ports_.find(name); it != local_ports_.end()) {
        const std::uint32_t dn = it->second.dead_name_notify != 0U ? dnreq : 0U;
        switch (it->second.kind) {
        case PortKind::receive:
            if (it->second.receive_in_transit) return it->second.refs ? MachPortResult{0, send | dn} : MachPortResult{kMachKernInvalidName};
            return {0, receive | (it->second.refs ? send : 0U) | dn};
        case PortKind::send_once: return {0, once | dn};
        case PortKind::task_voucher:
        case PortKind::fileport: return {0, send | dn};
        case PortKind::dead_name: return {0, dead};
        case PortKind::port_set: return {0, set};
        case PortKind::reserved_send_once: return {kMachKernInvalidName};
        }
    }
    if (name == task_self_port_ || has_thread_port(name) || (name == host_self_port_ && has_host_self_send_right()) ||
        has_clock_send_right(name) || semaphore_status(name) == 0 || is_eventlink_port(name) || is_host_service_port(name) ||
        is_task_identity_token_port(name)) return {0, send};
    if (is_exception_reply_port(name) || is_task_suspend_token_port(name)) return {0, once};
    if (retired_thread_ports_.find(name) != retired_thread_ports_.end()) return {0, dead};
    return {kMachKernInvalidName};
}

MachPortResult MachContext::port_kobject_type(std::uint32_t name) const noexcept {
    // mach_debug/ipc_info.h exposes stable IPC_OTYPE values, distinct from
    // the kernel's private IKOT enumeration. Only send/receive rights qualify.
    if (!name || name == kMachPortDead) return {kMachKernInvalidName};
    const auto type = port_type(name);
    if (!type) return type;
    if (!(type.value & (3U << 16))) return {kMachKernInvalidRight};
    if (has_thread_port(name)) return {0, 1};
    if (name == task_self_port_) return {0, 2};
    if (name == host_self_port_) return {0, 3};
    if (const auto port = local_ports_.find(name); port != local_ports_.end()) {
        if (port->second.timer) return {0, 8};
        if (port->second.kind == PortKind::fileport) return {0, 34};
        if (port->second.kind == PortKind::task_voucher) return {0, 37};
    }
    if (name == io_main_port_) return {0, 19};
    if (semaphore_status(name) == 0) return {0, 23};
    if (clock_id(name)) return {0, 25};
    if (host_memory_entries_.contains(name) || guest_memory_entries_.contains(name)) return {0, 28};
    if (guest_iosurface_ports_.contains(name)) return {0, 30};
    if (is_eventlink_port(name)) return {0, 43};
    if (is_task_identity_token_port(name)) return {0, 50};
    return {0, UINT32_MAX}; // IPC_OTYPE_UNKNOWN, including ordinary user ports
}

std::uint32_t MachContext::assert_port_guard(std::uint32_t name, std::uint64_t guard) const noexcept {
    if (const auto error = receive_right_status(name)) return error;
    const auto& port = local_ports_.at(name);
    return (port.options & kMachPortOptionsStrict) && port.guard == guard
        ? kMachKernSuccess : kMachKernInvalidArgument;
}

std::uint32_t MachContext::set_port_importance(std::uint32_t name, bool temporary_owner) noexcept {
    if (const auto error = receive_right_status(name)) return error;
    auto& port = local_ports_.at(name);
    if (port.timer || port.special_reply_owner) return kMachKernInvalidArgument;
    port.options |= kMachPortOptionsImportanceReceiver;
    if (temporary_owner) port.options |= kMachPortOptionsTempOwner;
    return kMachKernSuccess;
}

MachPortResult MachContext::service_port_throttled(std::uint32_t name) const noexcept {
    if (const auto error = receive_right_status(name)) return {error};
    if (!is_bootstrap_service_port(name)) return {kMachKernInvalidCapability};
    return {0, local_ports_.at(name).service_throttled};
}

std::uint32_t MachContext::set_service_port_throttled(std::uint32_t name, bool throttled) noexcept {
    if (const auto status = service_port_throttled(name); !status) return status.result;
    local_ports_.at(name).service_throttled = throttled;
    return kMachKernSuccess;
}

MachPortResult MachContext::port_refs(std::uint32_t name, std::uint32_t right) const noexcept {
    if (right >= 6) return {kMachKernInvalidValue};
    if (name == 0 || name == kMachPortDead) {
        return right == kMachPortRightSend || right == kMachPortRightSendOnce ? MachPortResult{0, 1} : MachPortResult{kMachKernInvalidName};
    }
    const auto type = port_type(name);
    if (!type) return type;
    if ((type.value & (1U << (right + 16))) == 0) return {};
    if (const auto it = local_ports_.find(name); it != local_ports_.end()) {
        return {0, right == kMachPortRightSend || right == kMachPortRightDeadName ? it->second.refs : 1U};
    }
    if (name == host_self_port_) return {0, host_self_send_refs_};
    if (const auto id = clock_id(name)) return {0, clock_send_refs_[*id]};
    if (const auto it = host_services_.find(name); it != host_services_.end()) return {0, it->second.send_refs};
    if (const auto it = eventlinks_.find(name); it != eventlinks_.end()) return {0, it->second.refs};
    return {0, 1}; // Existing task/thread/semaphore capability models.
}

std::uint32_t MachContext::insert_port_right(std::uint32_t name, std::uint32_t source, std::uint32_t disposition) noexcept {
    if (disposition < 16 || disposition > 21) return kMachKernInvalidValue;
    if (name != source || (disposition != kMachMsgTypeMakeSend && disposition != kMachMsgTypeCopySend && disposition != kMachMsgTypeMoveSend)) {
        return kMachKernNotSupported;
    }
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind == PortKind::reserved_send_once) return kMachKernInvalidName;
    auto& port = it->second;
    if (port.kind == PortKind::dead_name) return kMachKernInvalidCapability;
    if (port.kind != PortKind::receive || (disposition != kMachMsgTypeMakeSend && port.refs == 0)) return kMachKernInvalidRight;
    if (disposition == kMachMsgTypeMakeSend && port.receive_in_transit) return kMachKernInvalidRight;
    if (disposition == kMachMsgTypeMakeSend) {
        ++port.make_send_count;
        port.awaiting_sender = false;
    }
    if (disposition != kMachMsgTypeMoveSend && port.refs < kMachPortUrefsMax) ++port.refs;
    return 0;
}

std::uint32_t MachContext::register_task_ports(std::uint32_t reply_port,
    const std::array<std::uint32_t, 3>& names, std::vector<std::byte> reply) {
    // Registered sends are kernel-held rights, independent of guest urefs.
    // Validate the whole replacement and reserve its reply before committing.
    decltype(registered_ports_) next{};
    for (std::size_t i = 0; i < names.size(); ++i) {
        const auto name = names[i];
        auto& grant = next[i];
        grant = {name, kMachMsgTypeMoveSend, 28U + 12U * i};
        if (!name || name == kMachPortDead) continue;
        const auto type = port_type(name);
        if (!type) return kMachSendInvalidRight;
        if (type.value & (1U << 20)) {
            grant.target = kMachPortDead;
            continue;
        }
        if (!(type.value & (1U << 16))) return kMachSendInvalidRight;
        if (name == task_self_port_ || has_thread_port(name)) return kMachKernInvalidRight;
        if (const auto port = local_ports_.find(name); port != local_ports_.end()) {
            if (port->second.kind == PortKind::fileport) grant.fileport_object = port->second.fileport_object;
            else if (port->second.kind != PortKind::receive) return kMachKernNotSupported;
        } else if (!is_host_service_port(name) && name != host_self_port_ && !clock_id(name)) {
            return kMachKernNotSupported;
        }
    }
    if (!enqueue_message(reply_port, std::move(reply))) return kMachSendNoBuffer;
    registered_ports_.swap(next);
    for (const auto& old : next) check_no_senders(old.target);
    return kMachKernSuccess;
}

bool MachContext::enqueue_registered_ports(std::uint32_t reply_port, std::vector<std::byte> reply) {
    if (!is_receive_port(reply_port) || reply.size() != 64) return false;
    auto& receiver = local_ports_.at(reply_port);
    if (receiver.messages.size() >= kMachMsgMaxQueueDepth) return false;
    QueuedMessage queued{std::move(reply), std::nullopt};
    write32(queued.bytes, 24, 3);
    for (std::size_t i = 0; i < registered_ports_.size(); ++i) {
        const auto& grant = registered_ports_[i];
        queued.bytes[38 + 12 * i] = std::byte{kMachMsgTypeMoveSend};
        if (grant.target) queued.port_grants.push_back(grant);
    }
    receiver.messages.push_back(std::move(queued));
    offer_receive_message(reply_port, receiver);
    return true;
}

std::uint32_t MachContext::enqueue_extracted_right(std::uint32_t reply_port, std::uint32_t name,
    std::uint32_t disposition, std::vector<std::byte> reply) {
    if (disposition < 16 || disposition > kMachMsgTypeMakeSendOnce) return kMachKernInvalidValue;
    if (name == 0 || name == kMachPortDead) return kMachKernInvalidRight;
    const auto type = port_type(name);
    if (!type) return type.result;
    const auto source = local_ports_.find(name);
    if (source == local_ports_.end() || disposition == 16) return kMachKernNotSupported;
    auto& port = source->second;
    const bool make = disposition == kMachMsgTypeMakeSend || disposition == kMachMsgTypeMakeSendOnce;
    std::uint32_t target;
    if (make && is_receive_port(name)) target = name;
    else if (!make && port.kind == PortKind::dead_name) target = kMachPortDead;
    else if (disposition == kMachMsgTypeMoveSendOnce && port.kind == PortKind::send_once) target = port.target;
    else if ((disposition == kMachMsgTypeCopySend || disposition == kMachMsgTypeMoveSend) &&
             port.kind == PortKind::receive && port.refs != 0) target = name;
    else return kMachKernInvalidRight;

    const auto receiver = local_ports_.find(reply_port);
    if (reply.size() != 40 || receiver == local_ports_.end() || receiver->second.kind != PortKind::receive ||
        receiver->second.messages.size() >= kMachMsgMaxQueueDepth) return kMachSendNoBuffer;
    constexpr std::size_t descriptor_name = 28;
    const auto delivered = delivered_type(disposition);
    write32(reply, 24, 1);
    reply[38] = std::byte{static_cast<std::uint8_t>(delivered)};
    receiver->second.messages.push_back({std::move(reply), std::nullopt, std::nullopt,
        QueuedMessage::ReplyRight{target, delivered, descriptor_name}});
    if (disposition == kMachMsgTypeMakeSend) {
        ++port.make_send_count;
        port.awaiting_sender = false;
    }
    if (moves(disposition)) consume_local_send(name);
    offer_receive_message(reply_port, receiver->second);
    return kMachKernSuccess;
}

std::uint32_t MachContext::port_membership_status(std::uint32_t member, std::uint32_t set) const noexcept {
    if (member == 0 || member == kMachPortDead || set == kMachPortDead) return kMachKernInvalidRight;
    // XNU resolves both names before checking their receive/set types.
    if (!port_type(member) || (set != 0 && !port_type(set))) return kMachKernInvalidName;
    if (!is_receive_port(member) || (set != 0 && !is_port_set(set))) return kMachKernInvalidRight;
    return 0;
}

std::uint32_t MachContext::insert_port_member(std::uint32_t member, std::uint32_t set) {
    if (set == 0) return kMachKernInvalidRight;
    if (const auto error = port_membership_status(member, set)) return error;
    auto& memberships = local_ports_.at(member).member_sets;
    if (std::find(memberships.begin(), memberships.end(), set) != memberships.end()) return kMachKernAlreadyInSet;
    if (port_set_memberships_ >= kMaxPortSetMemberships) return kMachKernResourceShortage;
    try { memberships.push_back(set); }
    catch (const std::bad_alloc&) { return kMachKernResourceShortage; }
    ++port_set_memberships_;
    offer_receive_message(member, local_ports_.at(member));
    return 0;
}

std::uint32_t MachContext::move_port_member(std::uint32_t member, std::uint32_t set) {
    if (const auto error = port_membership_status(member, set)) return error;
    auto& memberships = local_ports_.at(member).member_sets;
    if (memberships.empty()) return set == 0 ? kMachKernNotInSet : insert_port_member(member, set);
    port_set_memberships_ -= memberships.size();
    if (set == 0) memberships.clear();
    else {
        // Reuse an existing link slot so replacement is atomic even at the cap.
        memberships.front() = set;
        memberships.resize(1);
        ++port_set_memberships_;
        offer_receive_message(member, local_ports_.at(member));
    }
    return 0;
}

std::uint32_t MachContext::extract_port_member(std::uint32_t member, std::uint32_t set) noexcept {
    if (set == 0) return kMachKernInvalidRight;
    if (const auto error = port_membership_status(member, set)) return error;
    auto& memberships = local_ports_.at(member).member_sets;
    const auto found = std::find(memberships.begin(), memberships.end(), set);
    if (found == memberships.end()) return kMachKernNotInSet;
    memberships.erase(found);
    --port_set_memberships_;
    return 0;
}

std::uint32_t MachContext::port_set_members(std::uint32_t set, std::vector<std::byte>& names) const {
    if (set == 0 || set == kMachPortDead) return kMachKernInvalidRight;
    const auto type = port_type(set);
    if (!type) return type.result;
    if (!is_port_set(set)) return kMachKernInvalidRight;
    std::vector<std::uint32_t> members;
    for (const auto& [name, port] : local_ports_) {
        if (std::find(port.member_sets.begin(), port.member_sets.end(), set) != port.member_sets.end()) members.push_back(name);
    }
    std::sort(members.begin(), members.end());
    names.resize(members.size() * sizeof(std::uint32_t));
    for (std::size_t i = 0; i < members.size(); ++i) write32(names, i * sizeof(std::uint32_t), members[i]);
    return kMachKernSuccess;
}

template <class Visitor>
void MachContext::visit_port_names(Visitor&& visit) const {
    const auto add = [&](std::uint32_t name) {
        if (const auto type = port_type(name)) visit(name, type.value);
    };
    add(task_self_port_);
    add(thread_self_port_);
    add(host_self_port_);
    add(kSystemClockPort);
    add(kCalendarClockPort);
    for (const auto& thread : active_worker_threads_) {
        if (thread) add(thread->thread_self_port);
    }
    for (const auto& entry : local_ports_) add(entry.first);
    for (const auto& entry : semaphores_) add(entry.first);
    for (const auto& entry : eventlinks_) add(entry.first);
    for (const auto port : task_suspend_tokens_) add(port);
    for (const auto port : task_identity_tokens_) add(port);
    for (const auto& entry : host_services_) add(entry.first);
    for (const auto& entry : retired_thread_ports_) add(entry.first);
    for (const auto& entry : pending_exception_replies_) add(entry.first);
}

void MachContext::snapshot_port_names(std::vector<std::byte>& names, std::vector<std::byte>& types) const {
    std::vector<std::pair<std::uint32_t, std::uint32_t>> entries;
    entries.reserve(local_ports_.size() + semaphores_.size() + kMaxGuestThreads + 4);
    visit_port_names([&](auto name, auto type) { entries.emplace_back(name, type); });
    std::sort(entries.begin(), entries.end());
    names.resize(entries.size() * sizeof(std::uint32_t));
    types.resize(names.size());
    for (std::size_t i = 0; i < entries.size(); ++i) {
        write32(names, i * sizeof(std::uint32_t), entries[i].first);
        write32(types, i * sizeof(std::uint32_t), entries[i].second);
    }
}

std::uint32_t MachContext::receive_right_status(std::uint32_t name) const noexcept {
    if (name == 0 || name == kMachPortDead) return kMachKernInvalidRight;
    const auto type = port_type(name);
    if (!type) return type.result;
    return is_receive_port(name) ? kMachKernSuccess : kMachKernInvalidRight;
}

std::uint32_t MachContext::port_receive_status(std::uint32_t name, MachPortReceiveStatus& status) const noexcept {
    if (const auto error = receive_right_status(name)) return error;
    const auto& port = local_ports_.at(name);
    status = {!port.member_sets.empty(), port.receive_sequence, port.make_send_count,
        port.queue_limit, static_cast<std::uint32_t>(port.messages.size()), 0, port.refs != 0 || port.timer,
        port.destroyed_notify != 0, port.no_senders_notify != 0};
    // XNU mach_port_get_status_helper: report guard properties without exposing the guard value.
    if (port.guard) {
        status.flags |= 0x02U;
        if (port.options & kMachPortOptionsStrict) status.flags |= 0x04U;
        if (port.options & kMachPortOptionsImmovableReceive) status.flags |= 0x40U;
    }
    if (port.options & (kMachPortOptionsImportanceReceiver | kMachPortOptionsDenapReceiver | kMachPortOptionsTempOwner)) {
        status.flags |= 0x08U;
        if (port.options & kMachPortOptionsTempOwner) status.flags |= 0x01U;
    }
    for (const auto& grant : registered_ports_) status.has_send_rights |= grant.target == name;

    // A message owns its destination right until delivery and can also carry
    // a reply right targeting this port. Use the queues and names directly so
    // copyout retries, dropped queues and dead names cannot skew the counts.
    for (const auto& [queue_name, entry] : local_ports_) {
        if (entry.kind == PortKind::send_once && entry.target == name) ++status.send_once_rights;
        if (entry.destroyed_notify == name) ++status.send_once_rights;
        if (entry.no_senders_notify == name) ++status.send_once_rights;
        if (entry.dead_name_notify == name) ++status.send_once_rights;
        for (const auto& message : entry.messages) {
            if (queue_name == name && message.bytes.size() >= kMachMsgHeaderSize) {
                const auto destination_type = (read32(message.bytes, 0) & kMachMsgBitsLocalMask) >> 8;
                status.send_once_rights += destination_type == kMachMsgTypeMoveSendOnce;
                status.has_send_rights |= destination_type == kMachMsgTypeMoveSend;
            }
            if (message.reply_grant && message.reply_grant->target == name) {
                status.send_once_rights += message.reply_grant->type == kMachMsgTypeMoveSendOnce;
                status.has_send_rights |= message.reply_grant->type == kMachMsgTypeMoveSend;
            }
            for (const auto& grant : message.port_grants) {
                if (grant.target == name) {
                    status.send_once_rights += grant.type == kMachMsgTypeMoveSendOnce;
                    status.has_send_rights |= grant.type == kMachMsgTypeMoveSend;
                }
            }
            for (const auto& array : message.out_of_line_ports) {
                const auto count = std::count(array.targets.begin(), array.targets.end(), name);
                status.send_once_rights += array.disposition == kMachMsgTypeMoveSendOnce ? static_cast<std::uint32_t>(count) : 0;
                status.has_send_rights |= array.disposition == kMachMsgTypeMoveSend && count != 0;
            }
        }
    }
    return kMachKernSuccess;
}

std::uint32_t MachContext::set_port_make_send_count(std::uint32_t name, std::uint32_t count) noexcept {
    if (const auto error = receive_right_status(name)) return error;
    local_ports_.at(name).make_send_count = count;
    return kMachKernSuccess;
}

std::uint32_t MachContext::set_port_sequence(std::uint32_t name, std::uint32_t sequence) noexcept {
    if (const auto error = receive_right_status(name)) return error;
    local_ports_.at(name).receive_sequence = sequence;
    return kMachKernSuccess;
}

std::uint32_t MachContext::get_port_context(std::uint32_t name, std::uint64_t& value) const noexcept {
    if (const auto error = receive_right_status(name)) return error;
    const auto& port = local_ports_.at(name);
    // In XNU (osfmk/ipc/mach_port.c), strictly guarded ports hide ip_context,
    // while non-strict guarded ports expose the guard value as their context.
    value = (port.options & (kMachPortOptionsContextAsGuard | kMachPortOptionsStrict)) ==
            (kMachPortOptionsContextAsGuard | kMachPortOptionsStrict)
        ? 0ULL : port.guard.value_or(port.context);
    return kMachKernSuccess;
}

std::uint32_t MachContext::set_port_context(std::uint32_t name, std::uint64_t value) noexcept {
    if (const auto error = receive_right_status(name)) return error;
    if (local_ports_.at(name).guard) return kMachKernInvalidArgument;
    local_ports_.at(name).context = value;
    return kMachKernSuccess;
}

MachPortResult MachContext::port_queue_limit(std::uint32_t name) const noexcept {
    if (const auto error = receive_right_status(name)) return {error};
    return {0, local_ports_.at(name).queue_limit};
}

std::uint32_t MachContext::set_port_queue_limit(std::uint32_t name, std::uint32_t limit) noexcept {
    if (limit > kMachPortMaxQueueLimit) return kMachKernInvalidValue;
    if (const auto error = receive_right_status(name)) return error;
    if (limit > kMachMsgMaxQueueDepth) return kMachKernResourceShortage;
    auto& port = local_ports_.at(name);
    port.queue_limit = limit;
    offer_send_space(name, port);
    return kMachKernSuccess;
}

MachPortPeekResult MachContext::peek_port_message(std::uint32_t name, std::uint32_t sequence) const noexcept {
    if (const auto error = receive_right_status(name)) return {error};
    const auto& port = local_ports_.at(name);
    const std::size_t first = port.receive_reserved ? 1 : 0;
    const auto first_sequence = port.receive_sequence + static_cast<std::uint32_t>(first);
    if (sequence == 0) sequence = first_sequence;
    const auto offset = first + static_cast<std::uint64_t>(sequence - first_sequence);
    if (offset >= port.messages.size()) return {kMachKernFailure};
    const auto& queued = port.messages[static_cast<std::size_t>(offset)];
    const auto& bytes = queued.bytes;
    if (bytes.size() < kMachMsgHeaderSize) return {kMachKernFailure};
    // XNU reports the kernel message size. Its LP64 header adds eight
    // bytes, and each inline port descriptor expands by four. ARM64 OOL
    // descriptors are already the same size as their kernel representation.
    const auto extra_descriptors = static_cast<std::uint32_t>(queued.port_grants.size()) +
        static_cast<std::uint32_t>(queued.clock_grant.has_value() || queued.semaphore_grant.has_value()) +
        static_cast<std::uint32_t>(queued.reply_grant && queued.reply_grant->offset != 8) +
        static_cast<std::uint32_t>(queued.receive_grant != 0);
    return {0, sequence, static_cast<std::uint32_t>(bytes.size()) + 8U + extra_descriptors * 4U,
        read32(bytes, 20), queued.guest_sender};
}

void MachContext::drop_port_set(std::uint32_t name) noexcept {
    close_receive_waits(name);
    for (auto& [member, port] : local_ports_) {
        static_cast<void>(member);
        const auto old_size = port.member_sets.size();
        std::erase(port.member_sets, name);
        port_set_memberships_ -= old_size - port.member_sets.size();
    }
    local_ports_.erase(name);
}

std::uint32_t MachContext::request_port_destroyed(std::uint32_t name, std::uint32_t notify,
                                                  GuestAddressSpace& memory, std::uint64_t previous) {
    if (const auto error = receive_right_status(name)) return error;
    if (const auto error = receive_right_status(notify)) return error;
    auto& port = local_ports_.at(name);
    if (name == notify || (port.options & (kMachPortOptionsImmovableReceive | kMachPortOptionsReplyPort))) {
        return kMachKernInvalidRight;
    }
    if (port.destroyed_notify) return kMachKernFailure;
    // Keep local backup routes one hop deep, including outstanding handoffs.
    if (local_ports_.at(notify).destroyed_notify ||
        std::any_of(local_ports_.begin(), local_ports_.end(), [name](const auto& entry) {
            return entry.second.destroyed_notify == name;
        }) || std::any_of(port.messages.begin(), port.messages.end(), [](const auto& m) { return m.receive_grant != 0; })) {
        return kMachKernNotSupported;
    }
    if (!memory.write(previous, std::array<std::byte, 4>{})) return kMachKernInvalidAddress;
    port.destroyed_notify = notify;
    return kMachKernSuccess;
}

std::uint32_t MachContext::request_no_senders(std::uint32_t name, std::uint32_t sync, std::uint32_t notify,
                                              GuestAddressSpace& memory, std::uint64_t previous) {
    if (const auto error = receive_right_status(name)) return error;
    if (notify) {
        if (const auto error = receive_right_status(notify)) return error;
    }
    auto& port = local_ports_.at(name);
    if (port.options & kMachPortOptionsReplyPort) return kMachKernInvalidRight;
    std::optional<std::uint32_t> returned;
    try {
        if (port.no_senders_notify) {
            LocalPort once;
            once.kind = PortKind::send_once;
            once.target = port.no_senders_notify;
            once.refs = 1;
            returned = allocate_local_name(std::move(once));
            if (!returned) return kMachKernResourceShortage;
        }
        std::array<std::byte, 4> output{};
        write32(output, 0, returned.value_or(0));
        if (!memory.write(previous, output)) {
            if (returned) rollback_local_name(*returned);
            return kMachKernInvalidAddress;
        }
    } catch (const std::bad_alloc&) {
        if (returned) rollback_local_name(*returned);
        return kMachKernResourceShortage;
    }
    MachPortReceiveStatus status{};
    (void)port_receive_status(name, status);
    port.no_senders_notify = notify;
    // Sync gates immediate delivery only. A subsequent last-send transition
    // always fires, irrespective of the make-send count at that time.
    port.awaiting_sender = !status.has_send_rights && sync > port.make_send_count;
    check_no_senders(name);
    return 0;
}

std::uint32_t MachContext::request_dead_name(std::uint32_t name, std::uint32_t msgid, std::uint32_t sync,
                                             std::uint32_t notify, std::uint32_t notify_poly,
                                             std::uint32_t& previous_out) {
    previous_out = 0U;
    if (notify_poly != kMachMsgTypeMakeSendOnce && notify_poly != kMachMsgTypeMoveSendOnce) {
        return kMachKernInvalidValue;
    }
    if (name == 0U || name == kMachPortDead) return kMachKernInvalidArgument;
    if (notify == kMachPortDead) return kMachKernInvalidCapability;

    std::uint32_t resolved_notify = 0U;
    bool consume_notify_once = false;
    if (notify != 0U) {
        if (notify_poly == kMachMsgTypeMakeSendOnce) {
            if (const auto err = receive_right_status(notify)) return err;
            resolved_notify = notify;
        } else {
            const auto nit = local_ports_.find(notify);
            if (nit == local_ports_.end() || nit->second.kind != PortKind::send_once) {
                return kMachKernInvalidRight;
            }
            if (!is_receive_port(nit->second.target)) return kMachKernInvalidCapability;
            resolved_notify = nit->second.target;
            consume_notify_once = true;
        }
    }

    const auto it = local_ports_.find(name);
    if (it == local_ports_.end()) {
        // Host/task/service send rights are live immortal endpoints; allow registration/cancel.
        if (!port_type(name)) return kMachKernInvalidName;
        if (consume_notify_once) local_ports_.erase(notify);
        if (msgid == kMachNotifySendPossible && sync != 0U && resolved_notify != 0U) {
            try {
                std::vector<std::byte> msg(36U, std::byte{0});
                write32(msg, 0, kMachMsgTypeMoveSendOnce << 8);
                write32(msg, 4, 36U);
                write32(msg, 12, resolved_notify);
                write32(msg, 20, kMachNotifySendPossible);
                msg[28] = std::byte{1};
                write32(msg, 32, name);
                (void)enqueue_message(resolved_notify, std::move(msg));
            } catch (const std::bad_alloc&) {}
        }
        return kMachKernSuccess;
    }

    auto& port = it->second;
    if (port.kind == PortKind::reserved_send_once) return kMachKernInvalidName;
    if (resolved_notify == 0U && port.dead_name_notify == 0U) {
        return kMachKernSuccess;
    }
    if (port.kind == PortKind::port_set) return kMachKernInvalidRight;

    const auto send_immediate_notify = [&](std::uint32_t target_recv, std::uint32_t notif_id, std::uint32_t port_name) -> bool {
        try {
            std::vector<std::byte> msg(36U, std::byte{0});
            write32(msg, 0, kMachMsgTypeMoveSendOnce << 8);
            write32(msg, 4, 36U);
            write32(msg, 12, target_recv);
            write32(msg, 20, notif_id);
            msg[28] = std::byte{1}; // little-endian NDR
            write32(msg, 32, port_name);
            return enqueue_message(target_recv, std::move(msg));
        } catch (const std::bad_alloc&) {
            return false;
        }
    };

    if (port.kind == PortKind::dead_name) {
        if (msgid == kMachNotifySendPossible && resolved_notify != 0U) {
            if (consume_notify_once) local_ports_.erase(notify);
            if (port.refs < kMachPortUrefsMax) ++port.refs;
            (void)send_immediate_notify(resolved_notify, kMachNotifyDeadName, name);
            return kMachKernSuccess;
        }
        return kMachKernInvalidArgument;
    }

    if (port.dead_name_notify != 0U) {
        try {
            LocalPort once;
            once.kind = PortKind::send_once;
            once.target = port.dead_name_notify;
            once.refs = 1U;
            const auto prev = allocate_local_name(std::move(once));
            if (!prev) return kMachKernResourceShortage;
            previous_out = *prev;
        } catch (const std::bad_alloc&) {
            return kMachKernResourceShortage;
        }
    }
    // Re-lookup port after potential local_ports_ insertion above!
    auto& refreshed = local_ports_.at(name);
    if (consume_notify_once) local_ports_.erase(notify);

    if (msgid == kMachNotifySendPossible && sync != 0U && resolved_notify != 0U) {
        const bool can_send_now = (refreshed.kind != PortKind::receive) ||
                                  (refreshed.messages.size() < refreshed.queue_limit);
        if (can_send_now) {
            refreshed.dead_name_notify = 0U;
            (void)send_immediate_notify(resolved_notify, kMachNotifySendPossible, name);
            return kMachKernSuccess;
        }
    }
    refreshed.dead_name_notify = resolved_notify;
    return kMachKernSuccess;
}

void MachContext::check_no_senders(std::uint32_t name) noexcept {
    if (!is_receive_port(name)) return;
    auto& port = local_ports_.at(name);
    if (!port.no_senders_notify || port.refs || port.awaiting_sender) return;
    MachPortReceiveStatus status{};
    if (port_receive_status(name, status) || status.has_send_rights) return;
    const auto notify = port.no_senders_notify;
    try {
        std::vector<std::byte> message(36);
        write32(message, 0, kMachMsgTypeMoveSendOnce << 8);
        write32(message, 4, 36);
        write32(message, 12, notify);
        write32(message, 20, kMachNotifyNoSenders);
        message[28] = std::byte{1}; // little-endian NDR
        write32(message, 32, port.make_send_count);
        if (enqueue_message(notify, std::move(message))) port.no_senders_notify = 0;
    } catch (const std::bad_alloc&) {
        // Retain the request until queue space becomes available.
    }
}

void MachContext::drop_receive(std::uint32_t name, bool retain_dead_refs) noexcept {
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive) return;
    auto& port = it->second;
    close_receive_waits(name);
    for (auto& wait : waits_) {
        if (wait && wait->send_destination == name && !wait->continuation.result) {
            wait->continuation.result = kMachSendInvalidDest;
            wait->send = {};
        }
    }
    port.receive_reserved = false;
    port_set_memberships_ -= port.member_sets.size();
    port.member_sets.clear();
    const auto backup = std::exchange(port.destroyed_notify, 0U);
    if (backup && is_receive_port(backup)) {
        auto& receiver = local_ports_.at(backup);
        // The notification carries a receive descriptor. Keep the queue and
        // any outstanding sends alive until that descriptor is copied out.
        if (receiver.messages.size() < kMachMsgMaxQueueDepth) {
            try {
                QueuedMessage notification{};
                notification.bytes.resize(40);
                write32(notification.bytes, 0, kMachMsgBitsComplex | (kMachMsgTypeMoveSendOnce << 8));
                write32(notification.bytes, 4, 40);
                write32(notification.bytes, 12, backup);
                write32(notification.bytes, 20, kMachNotifyPortDestroyed);
                write32(notification.bytes, 24, 1);
                write32(notification.bytes, 28, name);
                notification.bytes[38] = std::byte{16}; // MACH_MSG_TYPE_PORT_RECEIVE
                notification.receive_grant = name;
                receiver.messages.push_back(std::move(notification));
                port.receive_in_transit = true;
                port.guard.reset();
                port.context = 0;
                port.make_send_count = port.receive_sequence = 0;
                if (!retain_dead_refs) port.refs = 0;
                offer_receive_message(backup, receiver);
                return;
            } catch (const std::bad_alloc&) {
                // An undeliverable right is destroyed with the notification.
            }
        }
    }
    // Retire all incoming routes before releasing queued rights. Dropping a
    // nested right can itself generate notifications, including to this port.
    const auto dn_notify = std::exchange(port.dead_name_notify, 0U);
    port.kind = PortKind::dead_name;
    port.timer_deadline.reset();
    port.timer = false;
    port.no_senders_notify = 0;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> dead_once_notifs;
    for (auto& [alias, other] : local_ports_) {
        if (other.destroyed_notify == name) other.destroyed_notify = 0;
        if (other.no_senders_notify == name) other.no_senders_notify = 0;
        if (other.dead_name_notify == name) other.dead_name_notify = 0;
        if (other.kind == PortKind::send_once && other.target == name) {
            const auto odn = std::exchange(other.dead_name_notify, 0U);
            other.kind = PortKind::dead_name;
            other.target = 0;
            other.refs = 1;
            if (odn != 0U && odn != name) {
                try { dead_once_notifs.emplace_back(alias, odn); } catch (const std::bad_alloc&) {}
            }
        }
    }
    const auto enqueue_dead_name = [&](std::uint32_t target_recv, std::uint32_t dead_port_name) noexcept -> bool {
        if (target_recv == 0U || target_recv == name || !is_receive_port(target_recv)) return false;
        try {
            std::vector<std::byte> msg(36U, std::byte{0});
            write32(msg, 0, kMachMsgTypeMoveSendOnce << 8);
            write32(msg, 4, 36U);
            write32(msg, 12, target_recv);
            write32(msg, 20, kMachNotifyDeadName);
            msg[28] = std::byte{1};
            write32(msg, 32, dead_port_name);
            return enqueue_message(target_recv, std::move(msg));
        } catch (const std::bad_alloc&) {
            return false;
        }
    };
    bool dn_fired = false;
    if (retain_dead_refs && dn_notify != 0U && enqueue_dead_name(dn_notify, name)) {
        if (port.refs < kMachPortUrefsMax) ++port.refs;
        dn_fired = true;
    }
    for (const auto& [alias, odn] : dead_once_notifs) {
        if (enqueue_dead_name(odn, alias)) {
            if (const auto oit = local_ports_.find(alias); oit != local_ports_.end() && oit->second.refs < kMachPortUrefsMax) {
                ++oit->second.refs;
            }
        }
    }
    for (const auto& message : port.messages) {
        if (message.receive_grant) drop_receive(message.receive_grant, true);
        if (message.clock_grant) --pending_clock_refs_[*message.clock_grant];
        if (message.semaphore_grant) {
            const auto semaphore = semaphores_.find(*message.semaphore_grant);
            if (semaphore != semaphores_.end() && semaphore->second.phase == SemaphorePhase::queued) semaphores_.erase(semaphore);
        }
    }
    port.messages.clear();
    port.guard.reset();
    port.receive_in_transit = false;
    port.special_reply_owner.reset();
    port.options = 0;
    if (!dn_fired && (!retain_dead_refs || !port.refs)) local_ports_.erase(it);
    for (const auto& [other, entry] : local_ports_) {
        if (entry.no_senders_notify) check_no_senders(other);
    }
}

std::uint32_t MachContext::port_destroy_status(std::uint32_t name) const noexcept {
    if (name == 0 || name == kMachPortDead) return 0;
    const auto it = local_ports_.find(name);
    if (it != local_ports_.end() && it->second.guard) return kMachKernInvalidArgument;
    if (it != local_ports_.end() && it->second.receive_in_transit && !it->second.refs) return kMachKernInvalidName;
    if (it != local_ports_.end() && it->second.kind != PortKind::reserved_send_once) return 0;
    return port_type(name) ? kMachKernInvalidRight : kMachKernInvalidName;
}

std::uint32_t MachContext::guard_port(std::uint32_t name, std::uint64_t guard, bool strict) noexcept {
    if (name == 0 || name == kMachPortDead) return kMachKernInvalidName;
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end()) return kMachKernInvalidName;
    auto& port = it->second;
    if (port.kind != PortKind::receive) return kMachKernInvalidRight;
    if (port.guard.has_value()) return kMachKernInvalidArgument;
    port.guard = guard;
    port.options |= kMachPortOptionsContextAsGuard;
    if (strict) port.options |= kMachPortOptionsStrict;
    return kMachKernSuccess;
}

std::uint32_t MachContext::unguard_port(std::uint32_t name, std::uint64_t guard) noexcept {
    if (name == 0 || name == kMachPortDead) return kMachKernInvalidName;
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end()) return kMachKernInvalidName;
    auto& port = it->second;
    if (port.kind != PortKind::receive) return kMachKernInvalidRight;
    if (!port.guard.has_value() || *port.guard != guard) return kMachKernInvalidArgument;
    port.guard.reset();
    port.options &= ~(kMachPortOptionsContextAsGuard | kMachPortOptionsStrict);
    return kMachKernSuccess;
}

std::uint32_t MachContext::swap_port_guard(std::uint32_t name, std::uint64_t old_guard, std::uint64_t new_guard) noexcept {
    if (name == 0 || name == kMachPortDead) return kMachKernInvalidName;
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end()) return kMachKernInvalidName;
    auto& port = it->second;
    if (port.kind != PortKind::receive) return kMachKernInvalidRight;
    if (!port.guard.has_value() || (port.options & kMachPortOptionsStrict) != 0U || *port.guard != old_guard) {
        return kMachKernInvalidArgument;
    }
    port.guard = new_guard;
    return kMachKernSuccess;
}

MachPortResult MachContext::port_send_rights(std::uint32_t name) const noexcept {
    if (const auto error = receive_right_status(name)) return {error};
    const auto& port = local_ports_.at(name);
    std::uint32_t srights = (port.refs != 0U ? 1U : 0U) + (port.timer ? 1U : 0U);
    for (const auto& grant : registered_ports_) srights += grant.target == name;
    for (const auto& [queue_name, entry] : local_ports_) {
        for (const auto& message : entry.messages) {
            if (queue_name == name && message.bytes.size() >= kMachMsgHeaderSize) {
                const auto destination_type = (read32(message.bytes, 0) & kMachMsgBitsLocalMask) >> 8;
                if (destination_type == kMachMsgTypeMoveSend) ++srights;
            }
            if (message.reply_grant && message.reply_grant->target == name &&
                message.reply_grant->type == kMachMsgTypeMoveSend) {
                ++srights;
            }
            for (const auto& grant : message.port_grants) {
                if (grant.target == name && grant.type == kMachMsgTypeMoveSend) ++srights;
            }
            for (const auto& array : message.out_of_line_ports) {
                if (array.disposition == kMachMsgTypeMoveSend) {
                    srights += static_cast<std::uint32_t>(std::count(array.targets.begin(), array.targets.end(), name));
                }
            }
        }
    }
    return {kMachKernSuccess, srights};
}

std::uint32_t MachContext::port_dnrequest_info(std::uint32_t name, std::uint32_t& total, std::uint32_t& used) const noexcept {
    if (const auto error = receive_right_status(name)) return error;
    std::uint32_t count = 0U;
    const auto& port = local_ports_.at(name);
    if (port.dead_name_notify != 0U) ++count;
    for (const auto& [alias, entry] : local_ports_) {
        static_cast<void>(alias);
        if (entry.kind == PortKind::send_once && entry.target == name && entry.dead_name_notify != 0U) ++count;
    }
    used = count;
    total = count > 0U ? std::max<std::uint32_t>(count, 16U) : 0U;
    return kMachKernSuccess;
}

MachPortSpaceBasicInfo MachContext::port_space_basic_info() const noexcept {
    std::uint32_t inuse = 0U;
    visit_port_names([&](auto, auto) { ++inuse; });
    return MachPortSpaceBasicInfo{
        0xffU, // MACH_PORT_NGEN(MACH_PORT_DEAD)
        std::max(static_cast<std::uint32_t>(kMaxReplyPorts), inuse + 1U),
        0U,
        inuse,
    };
}

MachPortSpaceBasicInfo MachContext::snapshot_port_space(std::vector<std::byte>& table) const {
    // mach_debug/ipc_info.h: seven natural_t fields per table entry. The
    // synthetic namespace has dense names and high kernel-object ranges.
    // Preserve the real index for explicit names and put collisions in free
    // slots without sizing an array from a guest-controlled name.
    constexpr std::size_t stride = 7 * sizeof(std::uint32_t);
    const auto info = port_space_basic_info();
    if (info.table_size > kMachMsgMaxOolSize / stride) throw std::bad_alloc{};
    table.assign(info.table_size * stride, std::byte{0});
    std::vector<std::byte> names, types;
    snapshot_port_names(names, types);
    std::vector<std::uint32_t> slots(info.table_size);
    for (std::size_t i = 0; i < names.size(); i += 4) {
        const auto index = read32(names, i) >> 8;
        if (index && index < slots.size() && !slots[index]) slots[index] = read32(names, i);
    }
    std::size_t free = 1;
    for (std::size_t i = 0; i < names.size(); i += 4) {
        const auto name = read32(names, i), type = read32(types, i);
        std::size_t index = name >> 8;
        if (!index || index >= slots.size() || slots[index] != name) {
            while (slots[free]) ++free;
            slots[free] = name;
            index = free;
        }
        const auto offset = index * stride;
        write32(table, offset, name);
        write32(table, offset + 8, type);
        // A receive right or port set alone has no user references in ie_bits.
        if (type & (1U << 16)) write32(table, offset + 12, port_refs(name, kMachPortRightSend).value);
        else if (type & (1U << 20)) write32(table, offset + 12, port_refs(name, kMachPortRightDeadName).value);
        else if (type & (1U << 18)) write32(table, offset + 12, 1);
        // iin_object is an opaque guest identifier. Never expose a host address.
        if (!(type & (1U << 20))) {
            const auto port = local_ports_.find(name);
            const auto object = port != local_ports_.end() && port->second.kind == PortKind::send_once
                ? port->second.target : name;
            write32(table, offset + 16, object);
        }
    }
    std::uint32_t next = 0;
    for (auto i = info.table_size; i-- > 0;) {
        if (slots[i]) continue;
        write32(table, i * stride, (i << 8) | info.genno_mask);
        write32(table, i * stride + 20, next);
        next = i;
    }
    return info;
}

std::uint32_t MachContext::destroy_port(std::uint32_t name) noexcept {
    const auto error = port_destroy_status(name);
    if (error || name == 0 || name == kMachPortDead) return error;
    if (is_receive_port(name)) drop_receive(name, false);
    else if (local_ports_.at(name).receive_in_transit) local_ports_.at(name).refs = 0;
    else if (is_port_set(name)) drop_port_set(name);
    else local_ports_.erase(name);
    return 0;
}

std::uint32_t MachContext::destruct_port(std::uint32_t name, std::int32_t send_delta, std::uint64_t guard) noexcept {
    if (name == 0 || name == kMachPortDead) return kMachKernInvalidName;
    if (const auto error = receive_right_status(name)) return error;
    const auto expected = local_ports_.at(name).guard;
    if (expected && *expected != guard) return kMachKernInvalidArgument;
    if (send_delta != 0) {
        if (local_ports_.at(name).refs == 0) return kMachKernInvalidRight;
        if (send_delta > 0) return kMachKernInvalidValue;
        if (const auto error = mod_port_refs(name, kMachPortRightSend, send_delta)) return error;
    }
    drop_receive(name, true);
    return kMachKernSuccess;
}

std::uint32_t MachContext::mod_port_refs(std::uint32_t name, std::uint32_t right, std::int32_t delta) noexcept {
    if (right >= 6) return kMachKernInvalidValue;
    if (name == 0 || name == kMachPortDead) return right == kMachPortRightSend || right == kMachPortRightSendOnce ? 0 : kMachKernInvalidName;
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end()) {
        if (const auto svc = host_services_.find(name); svc != host_services_.end()) {
            if (right != kMachPortRightSend) return kMachKernInvalidRight;
            if (delta < -static_cast<std::int32_t>(kMachPortUrefsMax) ||
                delta > static_cast<std::int32_t>(kMachPortUrefsMax)) return kMachKernInvalidValue;
            const auto next = static_cast<std::int64_t>(svc->second.send_refs) + delta;
            if (next < 0) return kMachKernInvalidValue;
            svc->second.send_refs = static_cast<std::uint32_t>(std::max<std::int64_t>(1, std::min<std::int64_t>(next, kMachPortUrefsMax)));
            return 0;
        }
        if (const auto el = eventlinks_.find(name); el != eventlinks_.end()) {
            if (right != kMachPortRightSend) return kMachKernInvalidRight;
            if (delta < -static_cast<std::int32_t>(kMachPortUrefsMax) ||
                delta > static_cast<std::int32_t>(kMachPortUrefsMax)) return kMachKernInvalidValue;
            const auto next = static_cast<std::int64_t>(el->second.refs) + delta;
            if (next < 0) return kMachKernInvalidValue;
            if (next == 0) {
                (void)release_eventlink(name);
            } else {
                el->second.refs = static_cast<std::uint32_t>(std::min<std::int64_t>(next, kMachPortUrefsMax));
            }
            return 0;
        }
        if (is_task_suspend_token_port(name)) {
            if (right != kMachPortRightSendOnce) return kMachKernInvalidRight;
            if (delta == 0) return 0;
            if (delta != -1) return kMachKernInvalidValue;
            (void)release_task_suspend_token(name);
            return 0;
        }
        if (is_task_identity_token_port(name)) {
            if (right != kMachPortRightSend) return kMachKernInvalidRight;
            if (delta == 0) return 0;
            if (delta == -1) {
                (void)release_task_identity_token(name);
                return 0;
            }
            if (delta < -static_cast<std::int32_t>(kMachPortUrefsMax) ||
                delta > static_cast<std::int32_t>(kMachPortUrefsMax)) return kMachKernInvalidValue;
            return 0;
        }
        if (name == task_self_port_ || has_thread_port(name)) {
            if (right != kMachPortRightSend) return kMachKernInvalidRight;
            if (delta < -static_cast<std::int32_t>(kMachPortUrefsMax) ||
                delta > static_cast<std::int32_t>(kMachPortUrefsMax)) return kMachKernInvalidValue;
            return 0;
        }
        return port_type(name) ? kMachKernInvalidRight : kMachKernInvalidName;
    }
    auto& port = it->second;
    const auto type = port_type(name);
    if (!type) return type.result;
    if ((type.value & (1U << (right + 16))) == 0) return kMachKernInvalidRight;
    if (right != kMachPortRightSend && right != kMachPortRightDeadName) {
        if (delta == 0) return 0;
        if (delta != -1) return kMachKernInvalidValue;
        if (port.guard) return kMachKernInvalidArgument;
        if (right == kMachPortRightReceive) drop_receive(name, true);
        else if (right == kMachPortRightPortSet) drop_port_set(name);
        else local_ports_.erase(it);
        return 0;
    }
    if (delta < -static_cast<std::int32_t>(kMachPortUrefsMax) || delta > static_cast<std::int32_t>(kMachPortUrefsMax)) return kMachKernInvalidValue;
    if (port.refs == kMachPortUrefsMax && delta != -static_cast<std::int32_t>(kMachPortUrefsMax)) return 0;
    const auto count = static_cast<std::int64_t>(port.refs) + delta;
    if (count < 0) return kMachKernInvalidValue;
    port.refs = static_cast<std::uint32_t>(std::min(count, static_cast<std::int64_t>(kMachPortUrefsMax)));
    if (right == kMachPortRightSend && !port.refs) check_no_senders(name);
    if (port.refs == 0 && (port.kind == PortKind::dead_name || port.kind == PortKind::task_voucher ||
                           port.kind == PortKind::fileport)) local_ports_.erase(it);
    return 0;
}

void MachContext::consume_local_send(std::uint32_t name) noexcept {
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end()) {
        if (const auto svc = host_services_.find(name); svc != host_services_.end() && svc->second.send_refs > 1U) {
            --svc->second.send_refs;
        }
        return;
    }
    auto& port = it->second;
    if (port.kind == PortKind::send_once) local_ports_.erase(it);
    else if (port.refs != kMachPortUrefsMax && port.refs != 0) {
        --port.refs;
        if (port.kind == PortKind::receive && !port.refs) check_no_senders(name);
        if ((port.kind == PortKind::dead_name || port.kind == PortKind::task_voucher ||
             port.kind == PortKind::fileport) && port.refs == 0) local_ports_.erase(it);
    }
}

std::uint32_t MachContext::deallocate_port(std::uint32_t name) noexcept {
    if (name == 0 || name == kMachPortDead) return 0;
    if (const auto it = local_ports_.find(name); it != local_ports_.end()) {
        if (it->second.kind == PortKind::reserved_send_once) return kMachKernInvalidName;
        if (it->second.kind == PortKind::port_set) { drop_port_set(name); return 0; }
        if (it->second.kind == PortKind::receive && it->second.refs == 0) return kMachKernInvalidRight;
        consume_local_send(name);
        return 0;
    }
    if (const auto svc = host_services_.find(name); svc != host_services_.end()) {
        if (svc->second.send_refs > 1U) --svc->second.send_refs;
        return 0;
    }
    if (is_exception_reply_port(name)) {
        (void)complete_exception_reply(name, {});
        return 0;
    }
    if (name == task_self_port_ || has_thread_port(name)) {
        return 0;
    }
    if (retired_thread_ports_.erase(name) > 0U) {
        return 0;
    }
    const bool released = name == host_self_port_ ? release_host_self_send_right()
        : (release_clock_send_right(name) || release_semaphore(name) || release_eventlink(name) ||
           release_task_suspend_token(name) || release_task_identity_token(name));
    return released ? 0 : kMachKernInvalidName;
}

std::uint32_t MachContext::register_host_service_at(
    std::uint32_t port, std::string name, HostMachServiceHandler handler) {
    if (port == 0U || !handler || host_services_.size() >= kMaxHostServices) return 0U;
    if (host_services_.find(port) != host_services_.end()) return 0U;
    if (!name.empty()) host_service_names_[name] = port;
    host_services_.emplace(port, HostServiceEntry{std::move(name), std::move(handler), 1U});
    return port;
}

bool MachContext::adopt_host_service_port(std::uint32_t port, HostMachServiceHandler handler) {
    if (port == 0U || !handler || host_services_.size() >= kMaxHostServices) return false;
    std::uint32_t refs = 1U;
    if (const auto it = local_ports_.find(port); it != local_ports_.end()) {
        refs = std::max<std::uint32_t>(1U, it->second.refs);
        local_ports_.erase(it);
    }
    host_services_[port] = HostServiceEntry{"", std::move(handler), refs};
    return true;
}

std::uint32_t MachContext::register_host_service(std::string name, HostMachServiceHandler handler) {
    if (!name.empty()) {
        if (const auto existing = host_service_names_.find(name); existing != host_service_names_.end()) {
            host_services_.at(existing->second).handler = std::move(handler);
            return existing->second;
        }
    }
    for (std::size_t tries = 0; tries < kMaxHostServices * 2U; ++tries) {
        if (next_host_service_port_ >= kFirstExceptionReplyPort) {
            next_host_service_port_ = kFirstHostServicePort;
        }
        const auto port = next_host_service_port_;
        next_host_service_port_ += 4U;
        if (host_services_.find(port) == host_services_.end()) {
            return register_host_service_at(port, std::move(name), std::move(handler));
        }
    }
    return 0U;
}

void MachContext::unregister_host_service(std::uint32_t port) noexcept {
    const auto it = host_services_.find(port);
    if (it == host_services_.end()) return;
    // A re-registered service may use the same name but has a different identity.
    for (auto& grant : registered_ports_) if (grant.target == port) grant.target = kMachPortDead;
    for (auto& entry : local_ports_) {
        for (auto& message : entry.second.messages) {
            for (auto& grant : message.port_grants) if (grant.target == port) grant.target = kMachPortDead;
        }
    }
    if (!it->second.name.empty()) {
        if (const auto nit = host_service_names_.find(it->second.name);
            nit != host_service_names_.end() && nit->second == port) {
            host_service_names_.erase(nit);
        }
    }
    host_memory_mapped_addresses_.erase(port);
    host_memory_entries_.erase(port);
    guest_memory_entries_.erase(port);
    host_services_.erase(it);
}

std::uint32_t MachContext::dispatch_iokit_trap(
    GuestAddressSpace& memory, std::uint32_t port, std::uint32_t index,
    std::span<const std::uint64_t, 6> args) {
    if (!iokit_trap_handler_) return kMachKernFailure;
    auto handler = iokit_trap_handler_;
    return handler(*this, memory, port, index, args);
}

std::uint32_t MachContext::register_host_memory_entry(std::vector<std::byte> bytes) {
    const auto port = register_host_service(
        {}, [](MachContext& ctx, const HostMachRequest& req) -> std::uint32_t {
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(36U, std::byte{0});
                write32(reply, 0U, kMachMsgTypeMoveSendOnce << 8U);
                write32(reply, 4U, 36U);
                write32(reply, 12U, req.reply_port);
                write32(reply, 20U, req.message_id + 100U);
                reply[28U] = std::byte{1}; // NDR little-endian
                write32(reply, 32U, kMachKernSuccess);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply));
            }
            return kMachMsgSuccess;
        });
    if (port == 0U) return 0U;
    host_memory_entries_[port] = std::move(bytes);
    return port;
}

const std::vector<std::byte>* MachContext::host_memory_entry(std::uint32_t port) const noexcept {
    const auto it = host_memory_entries_.find(port);
    return it != host_memory_entries_.end() ? &it->second : nullptr;
}

void MachContext::record_host_memory_mapping(std::uint32_t port, std::uint64_t base,
                                            const GuestAddressSpace& memory) {
    if (!base || !host_memory_entries_.contains(port)) return;
    if (const auto id = memory.allocation_id_at(base)) host_memory_mapped_addresses_[port] = {base, *id};
}

std::uint64_t MachContext::host_memory_mapped_address(std::uint32_t port,
                                                      const GuestAddressSpace& memory) const noexcept {
    const auto it = host_memory_mapped_addresses_.find(port);
    const auto* entry = host_memory_entry(port);
    if (!entry || entry->empty() || it == host_memory_mapped_addresses_.end()) return 0;
    const auto [base, id] = it->second;
    // A service may run long after mach_vm_map. A split keeps the allocation
    // ID; even a single deallocated and replaced page invalidates the view.
    if (entry->size() > UINT64_MAX - base) return 0;
    for (std::size_t off = 0; off < entry->size(); off += GuestAddressSpace::kPageSize) {
        if (memory.allocation_id_at(base + off) != id) return 0;
    }
    return base;
}

std::uint32_t MachContext::register_guest_memory_entry(
    std::uint64_t guest_address, std::uint64_t size, std::shared_ptr<MemoryBacking> backing,
    std::uint64_t backing_offset, std::uint32_t max_permission) {
    const auto port = register_host_service(
        {}, [](MachContext& ctx, const HostMachRequest& req) -> std::uint32_t {
            if (req.reply_port != 0U) {
                std::vector<std::byte> reply(36U, std::byte{0});
                write32(reply, 0U, kMachMsgTypeMoveSendOnce << 8U);
                write32(reply, 4U, 36U);
                write32(reply, 12U, req.reply_port);
                write32(reply, 20U, req.message_id + 100U);
                reply[28U] = std::byte{1}; // NDR little-endian
                write32(reply, 32U, kMachKernSuccess);
                (void)ctx.enqueue_host_reply(req.reply_port, std::move(reply));
            }
            return kMachMsgSuccess;
        });
    if (port == 0U) return 0U;
    guest_memory_entries_[port] = GuestMemoryEntry{
        guest_address, size, std::move(backing), backing_offset, max_permission};
    return port;
}

std::optional<MachContext::GuestMemoryEntry> MachContext::guest_memory_entry(std::uint32_t port) const noexcept {
    const auto it = guest_memory_entries_.find(port);
    if (it == guest_memory_entries_.end()) return std::nullopt;
    return it->second;
}

std::optional<std::uint32_t> MachContext::lookup_host_service(std::string_view name) const noexcept {
    for (const auto& [svc_name, port] : host_service_names_) {
        if (svc_name == name) return port;
    }
    return std::nullopt;
}

bool MachContext::register_guest_bootstrap_service(std::string name, std::uint32_t port) {
    if (name.empty() || port == 0U || port == kMachPortDead) return false;
    if (lookup_host_service(name).has_value()) return false;
    const auto it = local_ports_.find(port);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive) return false;
    if (it->second.refs < kMachPortUrefsMax) ++it->second.refs;
    ++it->second.make_send_count;
    it->second.awaiting_sender = false;
    guest_bootstrap_services_[std::move(name)] = port;
    return true;
}

std::optional<std::uint32_t> MachContext::checkin_guest_bootstrap_service(std::string name) {
    if (name.empty() || lookup_host_service(name).has_value()) return std::nullopt;
    if (guest_bootstrap_services_.find(name) != guest_bootstrap_services_.end()) {
        return std::nullopt;
    }
    const auto allocated = allocate_port(
        kMachPortRightReceive, kMachPortDefaultQueueLimit, /*insert_send=*/true);
    if (!allocated) return std::nullopt;
    guest_bootstrap_services_.emplace(std::move(name), allocated.value);
    return allocated.value;
}

std::optional<std::uint32_t> MachContext::lookup_bootstrap_service(std::string_view name) noexcept {
    if (const auto host_port = lookup_host_service(name)) {
        return host_port;
    }
    for (const auto& [svc_name, port] : guest_bootstrap_services_) {
        if (svc_name != name) continue;
        const auto it = local_ports_.find(port);
        if (it == local_ports_.end() || it->second.kind != PortKind::receive) {
            return std::nullopt;
        }
        // Grant the caller its own send right reference while retaining bootstrap's ref.
        if (it->second.refs < kMachPortUrefsMax) ++it->second.refs;
        ++it->second.make_send_count;
        it->second.awaiting_sender = false;
        return port;
    }
    return std::nullopt;
}

bool MachContext::is_bootstrap_service_port(std::uint32_t port) const noexcept {
    if (port == 0U) return false;
    if (is_host_service_port(port)) return true;
    for (const auto& [svc_name, svc_port] : guest_bootstrap_services_) {
        (void)svc_name;
        if (svc_port == port) return true;
    }
    return false;
}

void MachContext::set_port_connection_service(std::uint32_t port, std::uint32_t service_port) noexcept {
    if (const auto it = local_ports_.find(port); it != local_ports_.end()) {
        it->second.connection_service_port = service_port;
    }
}

bool MachContext::is_connection_for_service(std::uint32_t connection_port, std::uint32_t service_port) const noexcept {
    if (connection_port == 0U || service_port == 0U) return false;
    const auto it = local_ports_.find(connection_port);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive) return false;
    return it->second.connection_service_port == service_port;
}

bool MachContext::is_host_service_port(std::uint32_t port) const noexcept {
    return host_services_.find(port) != host_services_.end();
}

std::uint32_t MachContext::dispatch_host_service(const HostMachRequest& request) {
    const auto it = host_services_.find(request.destination_port);
    if (it == host_services_.end() || !it->second.handler) return kMachSendInvalidDest;
    auto handler = it->second.handler;
    return handler(*this, request);
}

bool MachContext::enqueue_host_reply(
    std::uint32_t reply_port, std::vector<std::byte> reply, std::optional<std::uint32_t> host_sender_pid) {
    const auto it = local_ports_.find(reply_port);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive ||
        it->second.messages.size() >= kMachMsgMaxQueueDepth) {
        return false;
    }
    QueuedMessage queued{std::move(reply), std::nullopt};
    queued.host_sender_pid = host_sender_pid;
    it->second.messages.push_back(std::move(queued));
    offer_receive_message(reply_port, it->second);
    return true;
}

void MachContext::set_exception_ports(
    std::optional<std::uint32_t> thread_port,
    std::uint32_t exception_mask, std::uint32_t port,
    std::uint32_t behavior, std::uint32_t flavor) {
    auto& table = thread_port ? thread_exception_handlers_[*thread_port] : task_exception_handlers_;
    for (std::uint32_t exc = 1U; exc < table.size(); ++exc) {
        if ((exception_mask & (1U << exc)) != 0U) {
            table[exc] = GuestExceptionHandler{port, behavior, flavor};
        }
    }
}

std::vector<MachContext::ExceptionPortSnapshot> MachContext::get_exception_ports(
    std::optional<std::uint32_t> thread_port, std::uint32_t exception_mask) const {
    const std::array<GuestExceptionHandler, 16>* table = &task_exception_handlers_;
    if (thread_port) {
        const auto it = thread_exception_handlers_.find(*thread_port);
        if (it == thread_exception_handlers_.end()) return {};
        table = &it->second;
    }
    std::vector<ExceptionPortSnapshot> out;
    for (std::uint32_t exc = 1U; exc < table->size(); ++exc) {
        if ((exception_mask & (1U << exc)) == 0U) continue;
        const auto& h = (*table)[exc];
        if (h.port == 0U) continue;
        bool merged = false;
        for (auto& entry : out) {
            if (entry.port == h.port && entry.behavior == h.behavior && entry.flavor == h.flavor) {
                entry.mask |= (1U << exc);
                merged = true;
                break;
            }
        }
        if (!merged) {
            out.push_back({1U << exc, h.port, h.behavior, h.flavor});
        }
    }
    return out;
}

std::optional<GuestExceptionHandler> MachContext::find_exception_handler(
    std::uint32_t thread_port, std::uint32_t exception_type) const noexcept {
    if (exception_type == 0U || exception_type >= task_exception_handlers_.size()) return std::nullopt;
    if (const auto it = thread_exception_handlers_.find(thread_port); it != thread_exception_handlers_.end()) {
        const auto& h = it->second[exception_type];
        if (h.port != 0U && is_receive_port(h.port)) return h;
    }
    const auto& h = task_exception_handlers_[exception_type];
    if (h.port != 0U && is_receive_port(h.port)) return h;
    return std::nullopt;
}

bool MachContext::has_other_live_thread(MachThreadIdentity thread) const noexcept {
    if (thread.thread_id != thread_id_) return true;
    for (const auto& worker : active_worker_threads_) {
        if (worker && worker->thread_id != thread.thread_id) return true;
    }
    return false;
}

bool MachContext::begin_exception_delivery(
    const CpuState& faulting_state,
    MachThreadIdentity thread,
    std::uint32_t exception_type,
    std::uint64_t code0,
    std::uint64_t code1,
    bool is_memory_fault,
    VmError vm_error,
    std::uint32_t fallback_signum,
    std::uint32_t fallback_si_code,
    std::uint32_t fallback_esr,
    std::uint64_t fallback_addr,
    std::uint64_t fallback_pc) {
    if (!has_other_live_thread(thread)) return false;
    const auto handler = find_exception_handler(thread.thread_self_port, exception_type);
    if (!handler) return false;
    const auto receiver = local_ports_.find(handler->port);
    if (receiver == local_ports_.end() || receiver->second.kind != PortKind::receive ||
        receiver->second.messages.size() >= kMachMsgMaxQueueDepth) {
        return false;
    }

    const std::uint32_t base_behavior = handler->behavior & 0x7fffffffU;
    if (base_behavior < 1U || base_behavior > 3U) return false;
    const bool wide_codes = (handler->behavior & 0x80000000U) != 0U;
    const bool with_identity = (base_behavior == 1U || base_behavior == 3U);
    const bool with_state = (base_behavior == 2U || base_behavior == 3U);
    const std::uint32_t msg_id = (wide_codes ? 2404U : 2400U) + base_behavior;

    while (pending_exception_replies_.find(next_exception_reply_port_) != pending_exception_replies_.end()) {
        next_exception_reply_port_ += 4U;
        if (next_exception_reply_port_ >= kFirstReplyPort) next_exception_reply_port_ = kFirstExceptionReplyPort;
    }
    const std::uint32_t reply_port = next_exception_reply_port_;
    next_exception_reply_port_ += 4U;
    if (next_exception_reply_port_ >= kFirstReplyPort) next_exception_reply_port_ = kFirstExceptionReplyPort;

    const std::size_t desc_bytes = with_identity ? (4U + 2U * 12U) : 0U;
    const std::size_t code_bytes = wide_codes ? 16U : 8U;
    const std::size_t state_bytes = with_state ? (8U + 68U * 4U) : 0U;
    const std::size_t total_size = kMachMsgHeaderSize + desc_bytes + 8U + 8U + code_bytes + state_bytes;
    std::vector<std::byte> msg(total_size, std::byte{0});

    const std::uint32_t bits =
        (with_identity ? kMachMsgBitsComplex : 0U) |
        kMachMsgTypeMoveSendOnce |
        (kMachMsgTypeMoveSend << 8U);
    write32(msg, 0, bits);
    write32(msg, 4, static_cast<std::uint32_t>(total_size));
    write32(msg, 8, reply_port);     // Receiver replies to msgh_remote_port
    write32(msg, 12, handler->port); // Receiver's local port
    write32(msg, 20, msg_id);

    std::size_t off = kMachMsgHeaderSize;
    if (with_identity) {
        write32(msg, off, 2U);
        off += 4U;
        write32(msg, off, thread.thread_self_port);
        msg[off + 10U] = std::byte{kMachMsgTypeMoveSend};
        msg[off + 11U] = std::byte{0};
        off += 12U;
        write32(msg, off, task_self_port_);
        msg[off + 10U] = std::byte{kMachMsgTypeMoveSend};
        msg[off + 11U] = std::byte{0};
        off += 12U;
    }
    // Little-endian NDR record (byte 4 = 1).
    msg[off + 4U] = std::byte{1};
    off += 8U;
    write32(msg, off, exception_type);
    write32(msg, off + 4U, 2U); // codeCnt = 2
    off += 8U;
    if (wide_codes) {
        write64(msg, off, code0);
        write64(msg, off + 8U, code1);
        off += 16U;
    } else {
        write32(msg, off, static_cast<std::uint32_t>(code0));
        write32(msg, off + 4U, static_cast<std::uint32_t>(code1));
        off += 8U;
    }
    if (with_state) {
        write32(msg, off, 6U);  // ARM_THREAD_STATE64
        write32(msg, off + 4U, 68U); // ARM_THREAD_STATE64_COUNT
        off += 8U;
        for (std::size_t i = 0; i < 29U; ++i) {
            write64(msg, off + i * 8U, faulting_state.x[i]);
        }
        write64(msg, off + 232U, faulting_state.x[29]); // fp
        write64(msg, off + 240U, faulting_state.x[30]); // lr
        write64(msg, off + 248U, faulting_state.sp);
        write64(msg, off + 256U, faulting_state.pc);
        write32(msg, off + 264U, faulting_state.pstate);
        write32(msg, off + 268U, 1U); // __DARWIN_ARM_THREAD_STATE64_FLAGS_NO_PTRAUTH
    }

    MachWaitContinuation cont{};
    cont.thread = thread;
    cont.resume_pc = faulting_state.pc;
    cont.kind = MachWaitKind::exception_reply;
    cont.exception_reply_port = reply_port;
    cont.exception_flavor = handler->flavor;
    cont.exception_is_memory_fault = is_memory_fault;
    cont.exception_vm_error = vm_error;
    cont.exception_fallback_signum = fallback_signum;
    cont.exception_fallback_code = fallback_si_code;
    cont.exception_fallback_esr = fallback_esr;
    cont.exception_fallback_exc = exception_type;
    cont.exception_fallback_addr = fallback_addr;
    cont.exception_fallback_pc = fallback_pc;

    if (register_wait(cont) != kMachKernSuccess) return false;
    pending_exception_replies_.emplace(reply_port, thread);
    if (!enqueue_host_reply(handler->port, std::move(msg), 0U)) {
        pending_exception_replies_.erase(reply_port);
        (void)discard_wait(thread);
        return false;
    }
    return true;
}

bool MachContext::is_exception_reply_port(std::uint32_t port) const noexcept {
    return pending_exception_replies_.find(port) != pending_exception_replies_.end();
}

std::uint32_t MachContext::complete_exception_reply(
    std::uint32_t reply_port, std::span<const std::byte> message) noexcept {
    const auto it = pending_exception_replies_.find(reply_port);
    if (it == pending_exception_replies_.end()) return kMachSendInvalidDest;
    const MachThreadIdentity target = it->second;
    pending_exception_replies_.erase(it);

    std::uint32_t ret_code = kMachKernFailure;
    bool has_state = false;
    std::array<std::uint32_t, 68> new_state{};
    if (message.size() >= 36U) {
        ret_code = read32(message, 32U);
        if (ret_code == kMachKernSuccess && message.size() >= 44U) {
            const std::uint32_t flavor = read32(message, 36U);
            const std::uint32_t count = read32(message, 40U);
            if (flavor == 6U && count == 68U && message.size() >= 44U + 68U * 4U) {
                for (std::size_t i = 0; i < 68U; ++i) {
                    new_state[i] = read32(message, 44U + i * 4U);
                }
                has_state = true;
            }
        }
    }
    for (auto& wait : waits_) {
        if (wait && wait->continuation.thread == target &&
            wait->continuation.kind == MachWaitKind::exception_reply && !wait->continuation.result) {
            wait->continuation.result = ret_code;
            wait->continuation.exception_state_valid = has_state;
            if (has_state) wait->continuation.exception_new_state = new_state;
            break;
        }
    }
    return kMachMsgSuccess;
}

bool MachContext::enqueue_message(std::uint32_t name, std::vector<std::byte> reply) {
    return enqueue_ool_reply(name, std::move(reply), {});
}

bool MachContext::enqueue_ool_reply(std::uint32_t name, std::vector<std::byte> reply,
    std::vector<MachMessageOolMemory> arrays) {
    std::size_t total = 0;
    for (const auto& array : arrays) {
        if (array.address_offset > reply.size() || reply.size() - array.address_offset < 16 ||
            array.bytes.size() > kMachMsgMaxOolSize - total) return false;
        total += array.bytes.size();
    }
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive || it->second.messages.size() >= kMachMsgMaxQueueDepth) return false;
    QueuedMessage queued{std::move(reply), std::nullopt};
    queued.out_of_line_memory = std::move(arrays);
    it->second.messages.push_back(std::move(queued));
    offer_receive_message(name, it->second);
    return true;
}

bool MachContext::enqueue_ool_ports_reply(std::uint32_t name, std::vector<std::byte> reply,
    std::size_t descriptor_offset, std::uint32_t disposition, std::vector<std::uint32_t> targets) {
    if (descriptor_offset > reply.size() || reply.size() - descriptor_offset < 16U) return false;
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive ||
        it->second.messages.size() >= kMachMsgMaxQueueDepth) {
        return false;
    }
    QueuedMessage queued{std::move(reply), std::nullopt};
    queued.out_of_line_ports.push_back({descriptor_offset, disposition, std::move(targets)});
    it->second.messages.push_back(std::move(queued));
    offer_receive_message(name, it->second);
    return true;
}

bool MachContext::enqueue_clock_reply(std::uint32_t reply, std::vector<std::byte> message, std::uint32_t id) {
    const auto it = local_ports_.find(reply);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive || it->second.messages.size() >= kMachMsgMaxQueueDepth || !can_reserve_clock_right(id)) return false;
    it->second.messages.push_back({std::move(message), id});
    ++pending_clock_refs_[id];
    offer_receive_message(reply, it->second);
    return true;
}

bool MachContext::enqueue_semaphore_reply(std::uint32_t reply, std::vector<std::byte> message, std::uint32_t name) {
    const auto queue = local_ports_.find(reply);
    const auto semaphore = semaphores_.find(name);
    if (queue == local_ports_.end() || queue->second.kind != PortKind::receive || queue->second.messages.size() >= kMachMsgMaxQueueDepth ||
        semaphore == semaphores_.end() || semaphore->second.phase != SemaphorePhase::reserved) return false;
    queue->second.messages.push_back({std::move(message), std::nullopt, name});
    semaphore->second.phase = SemaphorePhase::queued;
    offer_receive_message(reply, queue->second);
    return true;
}

const std::vector<std::byte>* MachContext::peek_message(std::uint32_t name) const noexcept {
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive || it->second.messages.empty()) return nullptr;
    return &it->second.messages.front().bytes;
}

bool MachContext::pop_message(std::uint32_t name) noexcept {
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive || it->second.receive_in_transit ||
        it->second.messages.empty() || it->second.receive_reserved) return false;
    const auto& message = it->second.messages.front();
    // Local reply rights require receive-side name publication, not a raw pop.
    if (message.receive_grant || message.reply_grant || !message.port_grants.empty() || !message.out_of_line_memory.empty() ||
        !message.out_of_line_ports.empty()) return false;
    if (message.clock_grant) {
        --pending_clock_refs_[*message.clock_grant];
        ++clock_send_refs_[*message.clock_grant];
    }
    if (message.semaphore_grant) {
        const auto semaphore = semaphores_.find(*message.semaphore_grant);
        if (semaphore != semaphores_.end()) semaphore->second.phase = SemaphorePhase::ready;
    }
    it->second.messages.pop_front();
    ++it->second.receive_sequence;
    check_no_senders(name);
    for (const auto& [other, entry] : local_ports_) {
        if (entry.no_senders_notify == name) check_no_senders(other);
    }
    offer_receive_message(name, it->second);
    offer_send_space(name, it->second);
    return true;
}

std::size_t MachContext::queued_message_count(std::uint32_t name) const noexcept {
    const auto it = local_ports_.find(name);
    return it == local_ports_.end() ? 0 : it->second.messages.size();
}

std::uint32_t MachContext::send_local_message(std::vector<std::byte> message, bool nonblocking) {
    MachMessageSend send{std::move(message)};
    std::uint32_t blocked_destination;
    return send_local_message(send, nonblocking, blocked_destination);
}

std::uint32_t MachContext::send_local_message(MachMessageSend& send, bool nonblocking,
    std::uint32_t& blocked_destination, GuestAddressSpace* memory) {
    blocked_destination = 0;
    if (!send.source_deallocations.empty() && memory == nullptr) return kMachSendInvalidMemory;
    auto& message = send.message;
    if (message.size() < kMachMsgHeaderSize || message.size() % 4 != 0) return kMachSendMsgTooSmall;
    if (message.size() > kMachMsgMaxInlineSize) return kMachSendTooLarge;
    if (!send.auxiliary.empty() && send.auxiliary.size() < kMachMsgAuxHeaderSize) return kMachSendAuxTooSmall;
    if (send.auxiliary.size() > kMachMsgMaxAuxSize) return kMachSendAuxTooLarge;
    const auto bits = read32(message, 0), remote = read32(message, 8), local = read32(message, 12);
    const auto remote_disposition = bits & kMachMsgBitsRemoteMask, local_disposition = (bits & kMachMsgBitsLocalMask) >> 8;
    const auto remote_type = delivered_type(remote_disposition), local_type = delivered_type(local_disposition);
    const auto voucher_disposition = (bits & kMachMsgBitsVoucherMask) >> 16;
    const auto voucher = read32(message, 16);
    if (voucher_disposition || voucher) {
        if (!voucher || (voucher_disposition != kMachMsgTypeCopySend && voucher_disposition != kMachMsgTypeMoveSend) ||
            voucher != task_voucher_name()) return kMachSendInvalidVoucher;
    }
    if ((bits & ~(kMachMsgBitsRemoteMask | kMachMsgBitsLocalMask | kMachMsgBitsVoucherMask | kMachMsgBitsComplex)) != 0 ||
        remote_type == 0 || (local_disposition != 0 && local_type == 0)) return kMachSendInvalidHeader;
    if (local != 0 && local_disposition == 0) return kMachSendInvalidReply;
    const auto resolve = [&](std::uint32_t name, std::uint32_t disposition, bool reply) -> std::optional<std::uint32_t> {
        if (reply && (name == 0 || name == kMachPortDead)) return name;
        const auto it = local_ports_.find(name);
        if (it == local_ports_.end()) {
            if (reply && (disposition == kMachMsgTypeCopySend || disposition == kMachMsgTypeMoveSend)) {
                if (const auto svc = host_services_.find(name); svc != host_services_.end() && svc->second.send_refs != 0U) {
                    return name;
                }
            }
            return std::nullopt;
        }
        const auto& port = it->second;
        if (reply && port.kind == PortKind::dead_name && (moves(disposition) || disposition == kMachMsgTypeCopySend)) return kMachPortDead;
        if (disposition == kMachMsgTypeMoveSendOnce) {
            if (port.kind == PortKind::send_once && live_endpoint(port.target)) return port.target;
        } else if (port.kind == PortKind::receive) {
            const bool make = disposition == kMachMsgTypeMakeSend || disposition == kMachMsgTypeMakeSendOnce;
            if (make ? !port.receive_in_transit : port.refs != 0) return name;
        } else if (port.kind == PortKind::fileport && reply &&
                   (disposition == kMachMsgTypeCopySend || disposition == kMachMsgTypeMoveSend) &&
                   port.refs != 0) {
            return name;
        }
        return std::nullopt;
    };
    const auto destination = resolve(remote, remote_disposition, false);
    if (!destination) return kMachSendInvalidDest;
    const auto reply = resolve(local, local_disposition, true);
    if (!reply) return kMachSendInvalidReply;
    if ((local_ports_.at(*destination).options & kMachPortOptionsEnforceReply) && local != 0 &&
        (local_type != kMachMsgTypeMoveSendOnce || !is_receive_port(*reply) ||
         !(local_ports_.at(*reply).options & kMachPortOptionsReplyPort))) return kMachSendInvalidReply;

    struct PortTransfer {
        std::uint32_t source{};
        std::uint32_t target{};
        std::uint32_t disposition{};
        std::uint32_t delivered{};
        std::size_t name_offset{};
    };
    std::vector<PortTransfer> transfers;
    std::uint32_t receive_grant = 0;
    std::vector<std::size_t> out_of_line_offsets;
    std::vector<QueuedMessage::OolPortGrant> out_of_line_port_grants;
    const bool complex = (bits & kMachMsgBitsComplex) != 0;
    if (!complex && (!send.out_of_line_memory.empty() || !send.out_of_line_ports.empty())) return kMachSendInvalidType;
    if (complex) {
        if (message.size() < kMachMsgHeaderSize + sizeof(std::uint32_t)) return kMachSendMsgTooSmall;
        const auto count = read32(message, kMachMsgHeaderSize);
        if (count > kMachMsgMaxDescriptors) return kMachSendTooLarge;
        try {
            transfers.reserve(count);
            out_of_line_offsets.reserve(count);
            out_of_line_port_grants.reserve(send.out_of_line_ports.size());
            std::size_t offset = kMachMsgHeaderSize + sizeof(std::uint32_t);
            std::size_t total_ool_ports = 0;
            for (std::uint32_t index = 0; index < count; ++index) {
                if (message.size() - offset < 12) return kMachSendMsgTooSmall;
                const auto type = std::to_integer<std::uint32_t>(message[offset + 11]);
                if (type == 0) {
                    const auto name = read32(message, offset);
                    const auto disposition = std::to_integer<std::uint32_t>(message[offset + 10]);
                    if (std::any_of(message.begin() + static_cast<std::ptrdiff_t>(offset + 4),
                            message.begin() + static_cast<std::ptrdiff_t>(offset + 10),
                            [](std::byte value) { return value != std::byte{0}; })) return kMachSendInvalidType;
                    if (disposition == kMachMsgTypeMoveReceive) {
                        // A single movable connection may be handed off in a
                        // local message. Exclude cycles and nested handoffs.
                        if (receive_grant || name == *destination || !is_receive_port(name) ||
                            !is_receive_port(*destination) || local_ports_.at(*destination).destroyed_notify) {
                            return kMachSendInvalidRight;
                        }
                        const auto& source = local_ports_.at(name);
                        if ((source.options & (kMachPortOptionsImmovableReceive | kMachPortOptionsReplyPort)) ||
                            (source.guard && !(source.options & kMachPortOptionsConnection)) ||
                            source.receive_reserved || !source.member_sets.empty() ||
                            std::any_of(source.messages.begin(), source.messages.end(), [](const auto& m) { return m.receive_grant != 0; })) {
                            return kMachSendInvalidRight;
                        }
                        receive_grant = name;
                        offset += 12;
                        continue;
                    }
                    const auto delivered = delivered_type(disposition);
                    if (delivered == 0) return kMachSendInvalidType;
                    if (name == 0) {
                        transfers.push_back({0, 0, disposition, delivered, offset});
                        offset += 12;
                        continue;
                    }
                    const auto target = resolve(name, disposition, true);
                    if (!target) return kMachSendInvalidRight;
                    transfers.push_back({name, *target, disposition, delivered, offset});
                    offset += 12;
                    continue;
                }
                if (type == 1 || type == 3) {
                    if (message.size() - offset < 16) return kMachSendMsgTooSmall;
                    if (std::to_integer<std::uint32_t>(message[offset + 8]) > 1 ||
                        std::to_integer<std::uint32_t>(message[offset + 9]) > 1) return kMachSendInvalidType;
                    const auto transfer = std::find_if(send.out_of_line_memory.begin(), send.out_of_line_memory.end(),
                        [offset](const auto& item) { return item.address_offset == offset; });
                    if (transfer == send.out_of_line_memory.end() || transfer->descriptor_type != type ||
                        read64(message, offset) != transfer->source_address ||
                        read32(message, offset + 12) != transfer->bytes.size()) return kMachSendInvalidMemory;
                    out_of_line_offsets.push_back(offset);
                    offset += 16;
                    continue;
                }
                if (type == 2) {
                    if (message.size() - offset < 16) return kMachSendMsgTooSmall;
                    const auto deallocate = std::to_integer<std::uint32_t>(message[offset + 8]);
                    const auto copy = std::to_integer<std::uint32_t>(message[offset + 9]);
                    const auto disposition = std::to_integer<std::uint32_t>(message[offset + 10]);
                    const auto delivered = delivered_type(disposition);
                    if (deallocate > 1 || copy > 1 || delivered == 0) return kMachSendInvalidType;
                    const auto name_count = read32(message, offset + 12);
                    if (name_count > kMachMsgMaxOolPortCount - total_ool_ports) return kMachSendTooLarge;
                    const auto array_index = out_of_line_port_grants.size();
                    if (array_index == send.out_of_line_ports.size()) return kMachSendInvalidMemory;
                    const auto& array = send.out_of_line_ports[array_index];
                    if (array.address_offset != offset || array.disposition != disposition ||
                        read64(message, offset) != array.source_address || name_count != array.names.size()) {
                        return kMachSendInvalidMemory;
                    }
                    QueuedMessage::OolPortGrant grant{offset, delivered, {}};
                    grant.targets.reserve(name_count);
                    for (const auto source : array.names) {
                        const auto target = source == 0 ? std::optional<std::uint32_t>{0} : resolve(source, disposition, true);
                        if (!target) return kMachSendInvalidRight;
                        grant.targets.push_back(*target);
                    }
                    out_of_line_port_grants.push_back(std::move(grant));
                    total_ool_ports += name_count;
                    offset += 16;
                    continue;
                }
                return kMachSendInvalidType;
            }
            if (out_of_line_offsets.size() != send.out_of_line_memory.size() ||
                out_of_line_port_grants.size() != send.out_of_line_ports.size()) return kMachSendInvalidMemory;
        } catch (const std::bad_alloc&) {
            return kMachSendNoBuffer;
        }
    }

    if (remote == local && moves(remote_disposition) && moves(local_disposition)) {
        const auto& port = local_ports_.at(remote);
        if (port.refs < 2 || port.kind == PortKind::send_once) return kMachSendInvalidReply;
    }
    std::vector<std::uint32_t> moved_names;
    try {
        const auto remember_move = [&](std::uint32_t source, std::uint32_t disposition) {
            if (source != 0 && source != kMachPortDead && moves(disposition)) moved_names.push_back(source);
        };
        moved_names.reserve(transfers.size() + 2);
        remember_move(remote, remote_disposition);
        remember_move(local, local_disposition);
        remember_move(voucher, voucher_disposition);
        for (const auto& transfer : transfers) {
            remember_move(transfer.source, transfer.disposition);
        }
        for (const auto& array : send.out_of_line_ports) {
            if (moves(array.disposition)) {
                for (const auto source : array.names) remember_move(source, array.disposition);
            }
        }
        std::sort(moved_names.begin(), moved_names.end());
    } catch (const std::bad_alloc&) {
        return kMachSendNoBuffer;
    }
    for (std::size_t first = 0; first < moved_names.size();) {
        auto last = first + 1;
        while (last < moved_names.size() && moved_names[last] == moved_names[first]) ++last;
        const auto source = local_ports_.find(moved_names[first]);
        if (source == local_ports_.end()) {
            const auto svc = host_services_.find(moved_names[first]);
            if (svc == host_services_.end() ||
                (svc->second.send_refs != kMachPortUrefsMax && svc->second.send_refs < last - first)) {
                return kMachSendInvalidRight;
            }
            first = last;
            continue;
        }
        if ((source->second.kind == PortKind::send_once && last - first != 1) ||
            ((source->second.kind == PortKind::receive || source->second.kind == PortKind::dead_name) &&
                source->second.refs != kMachPortUrefsMax &&
                source->second.refs < last - first)) return kMachSendInvalidRight;
        first = last;
    }
    auto& queue = local_ports_.at(*destination);
    const auto depth = queue.messages.size();
    const bool at_capacity = depth >= kMachMsgMaxQueueDepth;
    const bool queue_full = at_capacity || (remote_type != kMachMsgTypeMoveSendOnce && depth >= queue.queue_limit);
    if (queue_full) {
        if (nonblocking) return kMachSendTimedOut;
        if (!at_capacity) blocked_destination = *destination;
        return kMachSendNoBuffer;
    }
    for (const auto& page : send.deallocation_pages) {
        if (memory == nullptr || memory->allocation_id_at(page.address) != page.allocation_id) return kMachSendInvalidMemory;
    }
    std::vector<std::byte> queued_bytes;
    try {
        queued_bytes = message;
    } catch (const std::bad_alloc&) {
        return kMachSendNoBuffer;
    }
    write32(queued_bytes, 0, local_type | (remote_type << 8) | (bits & kMachMsgBitsComplex));
    write32(queued_bytes, 4, static_cast<std::uint32_t>(queued_bytes.size()));
    write32(queued_bytes, 8, *reply);
    write32(queued_bytes, 12, *destination);
    write32(queued_bytes, 16, 0);
    for (const auto& transfer : transfers) {
        queued_bytes[transfer.name_offset + 10] = std::byte{static_cast<std::uint8_t>(transfer.delivered)};
    }
    for (const auto offset : out_of_line_offsets) write64(queued_bytes, offset, 0);
    for (const auto& array : out_of_line_port_grants) write64(queued_bytes, array.address_offset, 0);
    std::optional<QueuedMessage::ReplyRight> grant;
    if (*reply != 0) grant = QueuedMessage::ReplyRight{*reply, local_type};
    std::vector<QueuedMessage::ReplyRight> port_grants;
    try {
        port_grants.reserve(transfers.size());
        for (const auto& transfer : transfers) {
            std::shared_ptr<void> fp_obj;
            if (const auto fit = local_ports_.find(transfer.target);
                fit != local_ports_.end() && fit->second.kind == PortKind::fileport) {
                fp_obj = fit->second.fileport_object;
            }
            port_grants.push_back({transfer.target, transfer.delivered, transfer.name_offset, std::move(fp_obj)});
        }
    } catch (const std::bad_alloc&) {
        return kMachSendNoBuffer;
    }
    if (!send.auxiliary.empty()) {
        write32(send.auxiliary, 0, static_cast<std::uint32_t>(send.auxiliary.size()));
        write32(send.auxiliary, 4, 0);
    }
    const bool deallocates_source = !send.source_deallocations.empty();
    try {
        // Reserve the queue slot before changing memory or consuming rights.
        queue.messages.push_back({std::move(queued_bytes), std::nullopt, std::nullopt, grant, true,
            {}, std::move(port_grants), {}, std::move(out_of_line_port_grants)});
    } catch (const std::bad_alloc&) {
        return kMachSendNoBuffer;
    }
    if (deallocates_source) {
        const auto result = memory->unmap_ranges(send.source_deallocations);
        if (!result) {
            queue.messages.pop_back();
            return result.error == VmError::resource_exhausted ? kMachSendNoBuffer : kMachSendInvalidMemory;
        }
        send.source_deallocations.clear();
        send.deallocation_pages.clear();
    }
    auto& queued = queue.messages.back();
    queued.task_voucher = voucher != 0;
    queued.receive_grant = receive_grant;
    queued.auxiliary = std::move(send.auxiliary);
    queued.out_of_line_memory = std::move(send.out_of_line_memory);
    const auto made_send = [](LocalPort& endpoint) {
        ++endpoint.make_send_count;
        endpoint.awaiting_sender = false;
    };
    if (remote_disposition == kMachMsgTypeMakeSend) made_send(queue);
    if (local_disposition == kMachMsgTypeMakeSend && is_receive_port(*reply)) made_send(local_ports_.at(*reply));
    for (const auto& transfer : transfers) {
        if (transfer.disposition == kMachMsgTypeMakeSend && is_receive_port(transfer.target)) {
            made_send(local_ports_.at(transfer.target));
        }
    }
    for (std::size_t index = 0; index < send.out_of_line_ports.size(); ++index) {
        if (send.out_of_line_ports[index].disposition != kMachMsgTypeMakeSend) continue;
        for (const auto target : queued.out_of_line_ports[index].targets) {
            if (is_receive_port(target)) made_send(local_ports_.at(target));
        }
    }
    if (receive_grant) {
        auto& port = local_ports_.at(receive_grant);
        close_receive_waits(receive_grant);
        port.receive_in_transit = true;
        port.guard.reset();
        port.context = 0;
        port.receive_sequence = port.make_send_count = 0;
        if (port.options & kMachPortOptionsConnection) port.options |= kMachPortOptionsImmovableReceive;
    }
    for (const auto name : moved_names) consume_local_send(name);
    send.out_of_line_ports.clear();
    offer_receive_message(*destination, queue);
    return 0;
}

void MachContext::offer_send_space(std::uint32_t name, LocalPort& port) noexcept {
    while (port.messages.size() < port.queue_limit) {
        WaitRecord* oldest = nullptr;
        for (auto& wait : waits_) {
            if (!wait || wait->send_destination != name || wait->continuation.result ||
                (oldest && wait->sequence >= oldest->sequence)) continue;
            oldest = &*wait;
        }
        if (!oldest) break;
        std::uint32_t blocked_destination;
        oldest->continuation.result = send_local_message(oldest->send, false, blocked_destination, oldest->memory);
        oldest->send = {};
    }
}

std::uint32_t MachContext::receive_message(std::uint32_t name, GuestAddressSpace& memory,
    std::uint64_t address, std::uint64_t capacity, std::uint32_t options, bool minimum_trailer) {
    return receive_message(name, memory, {{address, capacity}}, options, minimum_trailer);
}

std::optional<MachContext::PendingMessage> MachContext::pending_message(std::uint32_t name) const noexcept {
    const auto receiver = local_ports_.find(name);
    if (receiver == local_ports_.end()) return std::nullopt;
    const auto& endpoint = receiver->second;
    auto selected = name;
    if (endpoint.kind == PortKind::port_set) {
        // Rotate among ready members by monotonic name. Darwin does not promise
        // global FIFO across ports; direct receives retain each port's FIFO.
        std::optional<std::uint32_t> first, next;
        for (const auto& [member, port] : local_ports_) {
            if (port.kind != PortKind::receive || port.messages.empty() || port.receive_reserved ||
                std::find(port.member_sets.begin(), port.member_sets.end(), name) == port.member_sets.end()) continue;
            if (!first || member < *first) first = member;
            if (member > endpoint.target && (!next || member < *next)) next = member;
        }
        if (!first) return std::nullopt;
        selected = next.value_or(*first);
    } else if (endpoint.kind != PortKind::receive || endpoint.receive_in_transit || endpoint.messages.empty() || endpoint.receive_reserved) {
        return std::nullopt;
    }
    const auto& front = local_ports_.at(selected).messages.front();
    return PendingMessage{selected, front.bytes.size(), front.auxiliary.size()};
}

std::uint32_t MachContext::receive_message(std::uint32_t name, GuestAddressSpace& memory,
    const MachMessageReceiveBuffers& buffers, std::uint32_t options, bool minimum_trailer) {
    if (const auto pending = pending_message(name)) {
        return deliver_message(pending->member, name, memory, buffers, options, minimum_trailer);
    }
    return is_receive_port(name) || is_port_set(name) ? kMachRcvTimedOut : kMachRcvInvalidName;
}

void MachContext::offer_receive_message(std::uint32_t member, LocalPort& port) noexcept {
    if (port.receive_in_transit || port.receive_reserved || port.messages.empty()) return;
    WaitRecord* oldest = nullptr;
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.kind != MachWaitKind::message_receive || wait->continuation.result ||
            (oldest && wait->sequence >= oldest->sequence)) continue;
        const auto& receive = wait->continuation;
        const auto name = mach_message_receive(receive.call_number, receive.arguments).name;
        if (name == member || std::find(port.member_sets.begin(), port.member_sets.end(), name) != port.member_sets.end()) {
            oldest = &*wait;
        }
    }
    if (oldest == nullptr) return;
    port.receive_reserved = true;
    oldest->continuation.receive_member = member;
    oldest->continuation.result = kMachMsgSuccess;
}

void MachContext::close_receive_waits(std::uint32_t name) noexcept {
    for (auto& wait : waits_) {
        if (!wait || wait->continuation.kind != MachWaitKind::message_receive) continue;
        auto& receive = wait->continuation;
        if (receive.receive_member == name ||
            (!receive.result && mach_message_receive(receive.call_number, receive.arguments).name == name)) {
            receive.receive_member = 0;
            receive.result = kMachRcvPortDied;
        }
    }
}

void MachContext::release_receive_message(std::uint32_t member) noexcept {
    auto& port = local_ports_.at(member);
    port.receive_reserved = false;
    offer_receive_message(member, port);
}

std::uint32_t MachContext::deliver_message(std::uint32_t member, std::uint32_t receive_name,
    GuestAddressSpace& memory, const MachMessageReceiveBuffers& buffers, std::uint32_t options, bool minimum_trailer) {
    const auto [address, capacity] = buffers.message;
    auto& port = local_ports_.at(member);
    auto& front = port.messages.front();
    const bool with_trailer = minimum_trailer || (options & (kMachRcvTrailerMask | kMachRcvLarge)) != 0;
    const std::size_t trailer_size = with_trailer ? mach_trailer_size(options) : 0;
    const std::size_t message_size = front.bytes.size();
    const std::size_t trailer_offset = (message_size + 3) & ~std::size_t{3};
    const std::size_t copy_size = trailer_size ? trailer_offset + trailer_size : message_size;
    const auto auxiliary_capacity = buffers.auxiliary ? buffers.auxiliary->capacity : 0;
    if (copy_size > capacity || (buffers.vector && front.auxiliary.size() > auxiliary_capacity)) {
        return report_large_message(memory, buffers, options, static_cast<std::uint32_t>(message_size), member,
            static_cast<std::uint32_t>(front.auxiliary.size()));
    }
    if (!memory.probe_write(address, copy_size)) return kMachRcvInvalidData;
    constexpr std::array<std::byte, kMachMsgAuxHeaderSize> empty_auxiliary{};
    const auto auxiliary = front.auxiliary.empty() ? std::span<const std::byte>{empty_auxiliary} : std::span<const std::byte>{front.auxiliary};
    if (buffers.auxiliary && (auxiliary.size() > auxiliary_capacity ||
        !memory.probe_write(buffers.auxiliary->address, auxiliary.size()))) return kMachRcvInvalidData;
    std::optional<std::uint32_t> once_name;
    std::uint32_t voucher_name = 0;
    bool reserved_voucher = false;
    std::optional<std::uint32_t> send_target;
    std::vector<std::optional<std::uint32_t>> port_once_names;
    std::vector<std::optional<std::uint32_t>> port_fileport_names;
    std::vector<std::vector<std::optional<std::uint32_t>>> ool_port_once_names;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> out_of_line_mappings;
    const auto rollback_aliases = [&]() noexcept {
        // Unwind reservations newest-first to restore the name allocator.
        if (reserved_voucher) rollback_local_name(voucher_name);
        for (auto name = port_fileport_names.rbegin(); name != port_fileport_names.rend(); ++name) {
            if (*name) rollback_local_name(**name);
        }
        for (auto name = port_once_names.rbegin(); name != port_once_names.rend(); ++name) {
            if (*name) rollback_local_name(**name);
        }
        if (once_name) rollback_local_name(*once_name);
        for (auto array = ool_port_once_names.rbegin(); array != ool_port_once_names.rend(); ++array) {
            for (auto name = array->rbegin(); name != array->rend(); ++name) {
                if (*name) rollback_local_name(**name);
            }
        }
    };
    const auto rollback_out_of_line_mappings = [&]() noexcept {
        for (const auto& [base, size] : out_of_line_mappings) (void)memory.unmap(base, size);
    };
    try {
        auto bytes = front.bytes;
        port_once_names.resize(front.port_grants.size());
        port_fileport_names.resize(front.port_grants.size());
        out_of_line_mappings.reserve(front.out_of_line_memory.size() + front.out_of_line_ports.size());
        for (const auto& transfer : front.out_of_line_memory) {
            if (transfer.bytes.empty()) {
                write64(bytes, transfer.address_offset, 0);
                continue;
            }
            constexpr auto page_mask = GuestAddressSpace::kPageSize - 1;
            const auto source_offset = transfer.source_address & page_mask;
            if (transfer.bytes.size() > std::numeric_limits<std::uint64_t>::max() - source_offset) {
                rollback_aliases();
                rollback_out_of_line_mappings();
                return kMachRcvBodyError | kMachMsgVmSpace;
            }
            const auto mapped_size = round_to_page(source_offset + transfer.bytes.size());
            if (!mapped_size) {
                rollback_aliases();
                rollback_out_of_line_mappings();
                return kMachRcvBodyError | kMachMsgVmSpace;
            }
            const auto address = memory.find_free_range(MachContext::kVmAnywhereBase, *mapped_size);
            if (!address) {
                rollback_aliases();
                rollback_out_of_line_mappings();
                return kMachRcvBodyError | kMachMsgVmSpace;
            }
            const auto mapped = memory.map(*address, *mapped_size, Protection::read | Protection::write);
            if (!mapped) {
                rollback_aliases();
                rollback_out_of_line_mappings();
                return kMachRcvBodyError | kMachMsgVmKernel;
            }
            out_of_line_mappings.emplace_back(*address, *mapped_size);
            if (!memory.load_bytes(*address + source_offset, transfer.bytes)) {
                rollback_aliases();
                rollback_out_of_line_mappings();
                return kMachRcvBodyError | kMachMsgVmKernel;
            }
            write64(bytes, transfer.address_offset, *address + source_offset);
        }
        ool_port_once_names.resize(front.out_of_line_ports.size());
        for (std::size_t array_index = 0; array_index < front.out_of_line_ports.size(); ++array_index) {
            const auto& grant = front.out_of_line_ports[array_index];
            const auto byte_size = std::uint64_t{grant.targets.size()} * sizeof(std::uint32_t);
            bytes[grant.address_offset + 8] = std::byte{1};
            bytes[grant.address_offset + 9] = std::byte{1};
            bytes[grant.address_offset + 10] = std::byte{static_cast<std::uint8_t>(grant.disposition)};
            if (byte_size == 0) {
                write64(bytes, grant.address_offset, 0);
                continue;
            }
            const auto mapped_size = *round_to_page(byte_size); // Port count is bounded at copyin.
            const auto address = memory.find_free_range(MachContext::kVmAnywhereBase, mapped_size);
            if (!address) {
                rollback_aliases();
                rollback_out_of_line_mappings();
                return kMachRcvBodyError | kMachMsgVmSpace;
            }
            if (!memory.map(*address, mapped_size, Protection::read | Protection::write)) {
                rollback_aliases();
                rollback_out_of_line_mappings();
                return kMachRcvBodyError | kMachMsgVmKernel;
            }
            out_of_line_mappings.emplace_back(*address, mapped_size);
            ool_port_once_names[array_index].resize(grant.targets.size());
            std::vector<std::byte> names(byte_size, std::byte{0});
            for (std::size_t name_index = 0; name_index < grant.targets.size(); ++name_index) {
                const auto target = grant.targets[name_index];
                if (target == 0) {
                    write32(names, name_index * sizeof(std::uint32_t), 0);
                } else if ((is_host_service_port(target) || has_thread_port(target)) && grant.disposition == kMachMsgTypeMoveSend) {
                    write32(names, name_index * sizeof(std::uint32_t), target);
                } else if (!live_endpoint(target)) {
                    write32(names, name_index * sizeof(std::uint32_t), kMachPortDead);
                } else if (grant.disposition == kMachMsgTypeMoveSend) {
                    write32(names, name_index * sizeof(std::uint32_t), target);
                } else {
                    LocalPort once;
                    once.kind = PortKind::reserved_send_once;
                    once.target = target;
                    once.refs = 1;
                    ool_port_once_names[array_index][name_index] = allocate_local_name(std::move(once));
                    if (!ool_port_once_names[array_index][name_index]) {
                        rollback_aliases();
                        rollback_out_of_line_mappings();
                        return kMachRcvHeaderError | kMachMsgIpcSpace;
                    }
                    write32(names, name_index * sizeof(std::uint32_t), *ool_port_once_names[array_index][name_index]);
                }
            }
            if (!memory.load_bytes(*address, names)) {
                rollback_aliases();
                rollback_out_of_line_mappings();
                return kMachRcvBodyError | kMachMsgVmKernel;
            }
            write64(bytes, grant.address_offset, *address);
        }
        if (trailer_size != 0) {
            bytes.resize(copy_size, std::byte{0});
            // In XNU (osfmk/ipc/mach_msg.c), ip_context stores the guard when
            // MPO_CONTEXT_AS_GUARD is active and is still copied into msgh_context.
            const std::uint64_t trailer_context = port.guard.value_or(port.context);
            const std::optional<std::uint32_t> trailer_sender = front.host_sender_pid
                ? front.host_sender_pid
                : (front.guest_sender ? std::optional{process_id()} : std::nullopt);
            write_mach_trailer(std::span{bytes}.subspan(trailer_offset), static_cast<std::uint32_t>(trailer_size),
                port.receive_sequence, trailer_sender, trailer_context);
        }
        if (front.reply_grant) {
            const auto grant = *front.reply_grant;
            if (!live_endpoint(grant.target)) write32(bytes, grant.offset, kMachPortDead);
            else if (grant.type == kMachMsgTypeMoveSend) {
                send_target = grant.target;
                write32(bytes, grant.offset, grant.target);
            }
            else {
                LocalPort once;
                once.kind = PortKind::reserved_send_once;
                once.target = grant.target;
                once.refs = 1;
                once_name = allocate_local_name(std::move(once));
                if (!once_name) {
                    rollback_aliases();
                    rollback_out_of_line_mappings();
                    return kMachRcvHeaderError | kMachMsgIpcSpace;
                }
                write32(bytes, grant.offset, *once_name);
            }
        }
        for (std::size_t index = 0; index < front.port_grants.size(); ++index) {
            const auto& grant = front.port_grants[index];
            if (grant.target == 0) {
                write32(bytes, grant.offset, 0);
            } else if (grant.fileport_object != nullptr) {
                const auto fit = local_ports_.find(grant.target);
                if (fit != local_ports_.end() && fit->second.kind == PortKind::fileport) {
                    write32(bytes, grant.offset, grant.target);
                } else {
                    LocalPort fp;
                    fp.kind = PortKind::reserved_send_once;
                    fp.refs = 1;
                    fp.fileport_object = grant.fileport_object;
                    port_fileport_names[index] = allocate_local_name(std::move(fp));
                    if (!port_fileport_names[index]) {
                        rollback_aliases();
                        rollback_out_of_line_mappings();
                        return kMachRcvHeaderError | kMachMsgIpcSpace;
                    }
                    write32(bytes, grant.offset, *port_fileport_names[index]);
                }
            } else if ((is_host_service_port(grant.target) || grant.target == host_self_port_ || clock_id(grant.target)) &&
                       grant.type == kMachMsgTypeMoveSend) {
                write32(bytes, grant.offset, grant.target);
            } else if (!live_endpoint(grant.target)) {
                write32(bytes, grant.offset, kMachPortDead);
            } else if (grant.type == kMachMsgTypeMoveSend) {
                write32(bytes, grant.offset, grant.target);
            } else {
                LocalPort once;
                once.kind = PortKind::reserved_send_once;
                once.target = grant.target;
                once.refs = 1;
                port_once_names[index] = allocate_local_name(std::move(once));
                if (!port_once_names[index]) {
                    rollback_aliases();
                    rollback_out_of_line_mappings();
                    return kMachRcvHeaderError | kMachMsgIpcSpace;
                }
                write32(bytes, grant.offset, *port_once_names[index]);
            }
        }
        for (const auto& transfer : front.out_of_line_memory) {
            bytes[transfer.address_offset + 8] = bytes[transfer.address_offset + 9];
        }
        // The default bank attribute is a task value. Its send name may
        // have disappeared while this message was queued.
        if (front.task_voucher && (options & kMachRcvVoucher)) {
            voucher_name = task_voucher_name();
            if (!voucher_name) {
                LocalPort voucher;
                voucher.kind = PortKind::task_voucher;
                voucher_name = allocate_local_name(std::move(voucher)).value_or(0);
                if (!voucher_name) {
                    rollback_aliases();
                    rollback_out_of_line_mappings();
                    return kMachRcvHeaderError | kMachMsgIpcSpace;
                }
                reserved_voucher = true;
            }
            write32(bytes, 0, read32(bytes, 0) | (kMachMsgTypeMoveSend << 16));
            write32(bytes, 16, voucher_name);
        }
        // Complete auxiliary copyout before exposing any name in the message header.
        if (buffers.auxiliary && !memory.write(buffers.auxiliary->address, auxiliary)) {
            rollback_aliases();
            rollback_out_of_line_mappings();
            return kMachRcvInvalidData;
        }
        if (!memory.write(address, bytes)) {
            rollback_aliases();
            rollback_out_of_line_mappings();
            return kMachRcvInvalidData;
        }
    } catch (const std::bad_alloc&) {
        rollback_aliases();
        rollback_out_of_line_mappings();
        return kMachRcvHeaderError | kMachMsgIpcSpace;
    }
    if (voucher_name) {
        auto& refs = local_ports_.at(voucher_name).refs;
        if (refs < kMachPortUrefsMax) ++refs;
    }
    if (once_name) local_ports_.at(*once_name).kind = PortKind::send_once;
    if (send_target) {
        auto& refs = local_ports_.at(*send_target).refs;
        if (refs < kMachPortUrefsMax) ++refs;
    }
    for (std::size_t index = 0; index < front.port_grants.size(); ++index) {
        const auto& grant = front.port_grants[index];
        if (port_fileport_names[index]) {
            local_ports_.at(*port_fileport_names[index]).kind = PortKind::fileport;
        } else if (grant.fileport_object != nullptr) {
            auto& refs = local_ports_.at(grant.target).refs;
            if (refs < kMachPortUrefsMax) ++refs;
        } else if (port_once_names[index]) {
            local_ports_.at(*port_once_names[index]).kind = PortKind::send_once;
        } else if (grant.target == host_self_port_) {
            (void)acquire_host_self_send_right();
        } else if (const auto id = clock_id(grant.target)) {
            if (can_reserve_clock_right(*id)) ++clock_send_refs_[*id];
        } else if (const auto svc = host_services_.find(grant.target); svc != host_services_.end()) {
            if (svc->second.send_refs < kMachPortUrefsMax) ++svc->second.send_refs;
        } else if (live_endpoint(grant.target)) {
            auto& refs = local_ports_.at(grant.target).refs;
            if (refs < kMachPortUrefsMax) ++refs;
        }
    }
    for (std::size_t array_index = 0; array_index < front.out_of_line_ports.size(); ++array_index) {
        const auto& grant = front.out_of_line_ports[array_index];
        for (std::size_t name_index = 0; name_index < grant.targets.size(); ++name_index) {
            const auto target = grant.targets[name_index];
            if (ool_port_once_names[array_index][name_index]) {
                local_ports_.at(*ool_port_once_names[array_index][name_index]).kind = PortKind::send_once;
            } else if (const auto svc = host_services_.find(target); svc != host_services_.end()) {
                if (svc->second.send_refs < kMachPortUrefsMax) ++svc->second.send_refs;
            } else if (live_endpoint(target)) {
                auto& refs = local_ports_.at(target).refs;
                if (refs < kMachPortUrefsMax) ++refs;
            }
        }
    }
    if (front.receive_grant) {
        local_ports_.at(front.receive_grant).receive_in_transit = false;
        check_no_senders(front.receive_grant);
        front.receive_grant = 0;
    }
    front.reply_grant.reset();
    front.port_grants.clear();
    front.out_of_line_memory.clear();
    front.out_of_line_ports.clear();
    if (is_port_set(receive_name)) local_ports_.at(receive_name).target = member;
    (void)pop_message(member);
    return 0;
}

MachTrapDispatchResult dispatch_mach_port(CpuState& state, GuestAddressSpace& memory, MachContext& context, std::int64_t number) {
    const auto finish = [&](std::uint32_t code) { state.x[0] = code; return MachTrapDispatchResult{MachTrapDispatchError::none, number, 0}; };
    if (static_cast<std::uint32_t>(state.x[0]) != context.task_self_port()) return finish(kMachSendInvalidDest);
    const auto name = static_cast<std::uint32_t>(state.x[1]);
    if (number == kMachTrapPortRequestNotification) {
        const auto msgid = static_cast<std::uint32_t>(state.x[2]);
        const auto sync = static_cast<std::uint32_t>(state.x[3]);
        const auto notify = static_cast<std::uint32_t>(state.x[4]);
        const auto poly = static_cast<std::uint32_t>(state.x[5]);
        const std::uint64_t prev_addr = state.x[6];
        if (msgid == kMachNotifyDeadName || msgid == kMachNotifySendPossible) {
            if (!memory.probe_write(prev_addr, 4U)) return finish(kMachKernInvalidAddress);
            std::uint32_t prev_port = 0U;
            const auto kr = context.request_dead_name(name, msgid, sync, notify, poly, prev_port);
            if (kr != 0U) return finish(kr);
            std::array<std::byte, 4> out{};
            write32(out, 0, prev_port);
            if (!memory.write(prev_addr, out)) return finish(kMachKernInvalidAddress);
            return finish(0U);
        }
        if (poly != kMachMsgTypeMakeSendOnce && !(poly == kMachMsgTypeMoveSendOnce && notify == 0U)) {
            return finish(kMachKernNotSupported);
        }
        if (msgid == kMachNotifyNoSenders) {
            return finish(context.request_no_senders(name, sync, notify, memory, prev_addr));
        }
        if (msgid != kMachNotifyPortDestroyed) return finish(kMachKernNotSupported);
        if (sync != 0) return finish(kMachKernInvalidValue);
        return finish(context.request_port_destroyed(name, notify, memory, prev_addr));
    }
    if (number == kMachTrapPortDeallocate) return finish(context.deallocate_port(name));
    if (number == kMachTrapPortModRefs) return finish(context.mod_port_refs(name, static_cast<std::uint32_t>(state.x[2]),
        std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[3]))));
    if (number == kMachTrapPortDestruct) return finish(context.destruct_port(name,
        std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2])), state.x[3]));
    if (number == kMachTrapPortInsertRight) return finish(context.insert_port_right(name,
        static_cast<std::uint32_t>(state.x[2]), static_cast<std::uint32_t>(state.x[3])));
    if (number == kMachTrapPortMoveMember) return finish(context.move_port_member(name, static_cast<std::uint32_t>(state.x[2])));
    if (number == kMachTrapPortInsertMember) return finish(context.insert_port_member(name, static_cast<std::uint32_t>(state.x[2])));
    if (number == kMachTrapPortExtractMember) return finish(context.extract_port_member(name, static_cast<std::uint32_t>(state.x[2])));
    if (number == kMachTrapPortType) {
        const auto result = context.port_type(name);
        if (!result) return finish(result.result);
        std::array<std::byte, 4> bytes{};
        write32(bytes, 0, result.value);
        return finish(memory.write(state.x[2], bytes) ? 0 : kMachKernInvalidAddress);
    }
    const auto publish = [&](std::uint32_t right, std::uint32_t limit, std::uint32_t flags, std::uint64_t output, std::uint64_t port_context, std::uint32_t conn_service = 0U) {
        if (right != kMachPortRightReceive && right != kMachPortRightPortSet && right != kMachPortRightDeadName) return finish(kMachKernInvalidValue);
        if (!memory.probe_write(output, 4)) return finish(kMachKernInvalidAddress);
        const auto allocated = context.allocate_port(right, limit, (flags & kMachPortOptionsInsertSend) != 0, port_context, flags);
        if (!allocated) return finish(allocated.result);
        std::array<std::byte, 4> bytes{};
        write32(bytes, 0, allocated.value);
        if (!memory.write(output, bytes)) {
            if (!context.rollback_reply_port_allocation(allocated.value)) (void)context.destroy_port(allocated.value);
            return finish(kMachKernInvalidAddress);
        }
        if (conn_service != 0U) {
            context.set_port_connection_service(allocated.value, conn_service);
        }
        state.x[0] = 0;
        return MachTrapDispatchResult{MachTrapDispatchError::none, number, allocated.value};
    };
    if (number == kMachTrapPortAllocate) return publish(name, kMachPortDefaultQueueLimit, 0, state.x[2], 0);
    std::array<std::byte, kMachPortOptionsSize> options{};
    if (!memory.read(state.x[1], options)) return finish(kMachKernInvalidAddress);
    MachPortConstruction plan;
    if (const auto error = decode_port_options(context, options, plan)) return finish(error);
    return publish(kMachPortRightReceive, plan.limit, plan.flags, state.x[3], state.x[2], plan.service);
}

std::uint32_t decode_port_options(const MachContext& context,
    std::span<const std::byte, kMachPortOptionsSize> options, MachPortConstruction& result) noexcept {
    const auto flags = read32(options, 0);
    constexpr auto guarded = kMachPortOptionsContextAsGuard | kMachPortOptionsStrict;
    // Local receive rights cannot be transferred. Importance is advisory
    // in the single-priority guest scheduler.
    constexpr auto supported = kMachPortOptionsReplyPort | kMachPortOptionsProvisionalReplyPort |
        kMachPortOptionsExceptionPort | kMachPortOptionsQueueLimit | kMachPortOptionsInsertSend | guarded |
        kMachPortOptionsImportanceReceiver | kMachPortOptionsDenapReceiver |
        kMachPortOptionsFilterMsg | kMachPortOptionsTgBlockTracking | kMachPortOptionsEnforceReply |
        kMachPortOptionsImmovableReceive | kMachPortOptionsConnection | kMachPortOptionsTempOwner;
    const bool connection = (flags & kMachPortOptionsConnection) != 0;
    const bool is_reply = (flags & (kMachPortOptionsReplyPort | kMachPortOptionsProvisionalReplyPort)) != 0;
    if ((flags & ~supported) != 0 ||
        (is_reply && (flags & (kMachPortOptionsConnection | kMachPortOptionsEnforceReply)) != 0) ||
        std::any_of(options.begin() + (connection ? 12 : 8), options.end(), [](std::byte byte) { return byte != std::byte{0}; })) {
        return kMachKernInvalidArgument;
    }
    std::uint32_t connection_service = 0U;
    if (connection) {
        const auto service = read32(options, 8);
        if (!service) return kMachKernInvalidArgument;
        if (service != kMachPortAnonymousService) {
            const auto type = context.port_type(service);
            if (!type || service == kMachPortDead) return kMachKernInvalidName;
            if (!(type.value & (1U << (kMachPortRightSend + 16)))) return kMachKernInvalidRight;
            if (!context.is_bootstrap_service_port(service)) return kMachKernInvalidCapability;
            connection_service = service;
        }
    }
    const auto limit = flags & kMachPortOptionsQueueLimit ? read32(options, 4) : kMachPortDefaultQueueLimit;
    if (limit > kMachPortMaxQueueLimit) return kMachKernInvalidValue;
    result = {flags, limit, connection_service};
    return kMachKernSuccess;
}

} // namespace macosarm
