#include "mach_port.hpp"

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

} // namespace

std::optional<std::uint32_t> MachContext::allocate_local_name(LocalPort port) {
    // Keep local names disjoint from thread and semaphore names. Published
    // names never recycle; an unpublished reservation can be rolled back.
    if (local_ports_.size() >= kMaxReplyPorts || next_reply_port_ >= kFirstWorkerThreadPort) return std::nullopt;
    const auto name = next_reply_port_;
    if (!local_ports_.try_emplace(name, std::move(port)).second) return std::nullopt;
    ++next_reply_port_;
    return name;
}

void MachContext::rollback_local_name(std::uint32_t name) noexcept {
    local_ports_.erase(name);
    if (next_reply_port_ == name + 1U) next_reply_port_ = name;
}

MachPortResult MachContext::allocate_port(std::uint32_t right, std::uint32_t queue_limit, bool insert_send) {
    if (right != kMachPortRightReceive && right != kMachPortRightPortSet && right != kMachPortRightDeadName) return {kMachKernInvalidValue};
    if (insert_send && right != kMachPortRightReceive) return {kMachKernInvalidValue};
    if (queue_limit > kMachMsgMaxQueueDepth) return {kMachKernResourceShortage};
    try {
        LocalPort port;
        port.kind = right == kMachPortRightReceive ? PortKind::receive : right == kMachPortRightPortSet ? PortKind::port_set : PortKind::dead_name;
        port.refs = right == kMachPortRightDeadName || insert_send ? 1U : 0U;
        port.queue_limit = queue_limit;
        const auto name = allocate_local_name(std::move(port));
        return name ? MachPortResult{0, *name} : MachPortResult{kMachKernResourceShortage};
    } catch (const std::bad_alloc&) {
        return {kMachKernResourceShortage};
    }
}

std::optional<std::uint32_t> MachContext::allocate_reply_port() {
    const auto result = allocate_port(kMachPortRightReceive, static_cast<std::uint32_t>(kMachMsgMaxQueueDepth));
    return result ? std::optional{result.value} : std::nullopt;
}

bool MachContext::rollback_reply_port_allocation(std::uint32_t name) noexcept {
    const auto it = local_ports_.find(name);
    if (next_reply_port_ != name + 1U || it == local_ports_.end() || !it->second.messages.empty() || it->second.kind == PortKind::send_once) return false;
    rollback_local_name(name);
    return true;
}

bool MachContext::is_receive_port(std::uint32_t name) const noexcept {
    const auto it = local_ports_.find(name);
    return it != local_ports_.end() && it->second.kind == PortKind::receive;
}

bool MachContext::is_port_set(std::uint32_t name) const noexcept {
    const auto it = local_ports_.find(name);
    return it != local_ports_.end() && it->second.kind == PortKind::port_set;
}

MachPortResult MachContext::port_type(std::uint32_t name) const noexcept {
    constexpr auto send = 1U << 16, receive = 1U << 17, once = 1U << 18, set = 1U << 19, dead = 1U << 20;
    if (name == kMachPortDead) return {0, dead};
    if (const auto it = local_ports_.find(name); it != local_ports_.end()) {
        switch (it->second.kind) {
        case PortKind::receive: return {0, receive | (it->second.refs ? send : 0U)};
        case PortKind::send_once: return {0, once};
        case PortKind::dead_name: return {0, dead};
        case PortKind::port_set: return {0, set};
        case PortKind::reserved_send_once: return {kMachKernInvalidName};
        }
    }
    if (name == task_self_port_ || has_thread_port(name) || (name == host_self_port_ && has_host_self_send_right()) ||
        has_clock_send_right(name) || semaphore_status(name) == 0) return {0, send};
    return {kMachKernInvalidName};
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
    if (disposition != kMachMsgTypeMoveSend && port.refs < kMachPortUrefsMax) ++port.refs;
    return 0;
}

void MachContext::drop_receive(std::uint32_t name, bool retain_dead_refs) noexcept {
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive) return;
    auto& port = it->second;
    for (const auto& message : port.messages) {
        if (message.clock_grant) --pending_clock_refs_[*message.clock_grant];
        if (message.semaphore_grant) {
            const auto semaphore = semaphores_.find(*message.semaphore_grant);
            if (semaphore != semaphores_.end() && semaphore->second.phase == SemaphorePhase::queued) semaphores_.erase(semaphore);
        }
    }
    port.messages.clear();
    for (auto& [alias, other] : local_ports_) {
        static_cast<void>(alias);
        if (other.kind == PortKind::send_once && other.target == name) {
            other.kind = PortKind::dead_name;
            other.target = 0;
            other.refs = 1;
        }
    }
    if (retain_dead_refs && port.refs != 0) port.kind = PortKind::dead_name;
    else local_ports_.erase(it);
}

std::uint32_t MachContext::port_destroy_status(std::uint32_t name) const noexcept {
    if (name == 0 || name == kMachPortDead) return 0;
    const auto it = local_ports_.find(name);
    if (it != local_ports_.end() && it->second.kind != PortKind::reserved_send_once) return 0;
    return port_type(name) ? kMachKernInvalidRight : kMachKernInvalidName;
}

std::uint32_t MachContext::destroy_port(std::uint32_t name) noexcept {
    const auto error = port_destroy_status(name);
    if (error || name == 0 || name == kMachPortDead) return error;
    if (is_receive_port(name)) drop_receive(name, false);
    else local_ports_.erase(name);
    return 0;
}

std::uint32_t MachContext::mod_port_refs(std::uint32_t name, std::uint32_t right, std::int32_t delta) noexcept {
    if (right >= 6) return kMachKernInvalidValue;
    if (name == 0 || name == kMachPortDead) return right == kMachPortRightSend || right == kMachPortRightSendOnce ? 0 : kMachKernInvalidName;
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end()) return port_type(name) ? kMachKernInvalidRight : kMachKernInvalidName;
    auto& port = it->second;
    const auto type = port_type(name);
    if (!type) return type.result;
    if ((type.value & (1U << (right + 16))) == 0) return kMachKernInvalidRight;
    if (right != kMachPortRightSend && right != kMachPortRightDeadName) {
        if (delta == 0) return 0;
        if (delta != -1) return kMachKernInvalidValue;
        if (right == kMachPortRightReceive) drop_receive(name, true);
        else local_ports_.erase(it);
        return 0;
    }
    if (delta < -static_cast<std::int32_t>(kMachPortUrefsMax) || delta > static_cast<std::int32_t>(kMachPortUrefsMax)) return kMachKernInvalidValue;
    if (port.refs == kMachPortUrefsMax && delta != -static_cast<std::int32_t>(kMachPortUrefsMax)) return 0;
    const auto count = static_cast<std::int64_t>(port.refs) + delta;
    if (count < 0) return kMachKernInvalidValue;
    port.refs = static_cast<std::uint32_t>(std::min(count, static_cast<std::int64_t>(kMachPortUrefsMax)));
    if (port.refs == 0 && port.kind == PortKind::dead_name) local_ports_.erase(it);
    return 0;
}

void MachContext::consume_local_send(std::uint32_t name) noexcept {
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end()) return;
    auto& port = it->second;
    if (port.kind == PortKind::send_once) local_ports_.erase(it);
    else if (port.refs != kMachPortUrefsMax && port.refs != 0) {
        --port.refs;
        if (port.kind == PortKind::dead_name && port.refs == 0) local_ports_.erase(it);
    }
}

std::uint32_t MachContext::deallocate_port(std::uint32_t name) noexcept {
    if (name == 0 || name == kMachPortDead) return 0;
    if (const auto it = local_ports_.find(name); it != local_ports_.end()) {
        if (it->second.kind == PortKind::reserved_send_once) return kMachKernInvalidName;
        if (it->second.kind == PortKind::port_set) { local_ports_.erase(it); return 0; }
        if (it->second.kind == PortKind::receive && it->second.refs == 0) return kMachKernInvalidRight;
        consume_local_send(name);
        return 0;
    }
    const bool released = name == host_self_port_ ? release_host_self_send_right() : release_clock_send_right(name) || release_semaphore(name);
    return released ? 0 : kMachKernInvalidName;
}

bool MachContext::enqueue_message(std::uint32_t name, std::vector<std::byte> message) {
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive || it->second.messages.size() >= kMachMsgMaxQueueDepth) return false;
    it->second.messages.push_back({std::move(message), std::nullopt});
    return true;
}

bool MachContext::enqueue_clock_reply(std::uint32_t reply, std::vector<std::byte> message, std::uint32_t id) {
    const auto it = local_ports_.find(reply);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive || it->second.messages.size() >= kMachMsgMaxQueueDepth || !can_reserve_clock_right(id)) return false;
    it->second.messages.push_back({std::move(message), id});
    ++pending_clock_refs_[id];
    return true;
}

bool MachContext::enqueue_semaphore_reply(std::uint32_t reply, std::vector<std::byte> message, std::uint32_t name) {
    const auto queue = local_ports_.find(reply);
    const auto semaphore = semaphores_.find(name);
    if (queue == local_ports_.end() || queue->second.kind != PortKind::receive || queue->second.messages.size() >= kMachMsgMaxQueueDepth ||
        semaphore == semaphores_.end() || semaphore->second.phase != SemaphorePhase::reserved) return false;
    queue->second.messages.push_back({std::move(message), std::nullopt, name});
    semaphore->second.phase = SemaphorePhase::queued;
    return true;
}

const std::vector<std::byte>* MachContext::peek_message(std::uint32_t name) const noexcept {
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive || it->second.messages.empty()) return nullptr;
    return &it->second.messages.front().bytes;
}

bool MachContext::pop_message(std::uint32_t name) noexcept {
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive || it->second.messages.empty()) return false;
    const auto& message = it->second.messages.front();
    // Local reply rights require receive-side name publication, not a raw pop.
    if (message.reply_grant) return false;
    if (message.clock_grant) {
        --pending_clock_refs_[*message.clock_grant];
        ++clock_send_refs_[*message.clock_grant];
    }
    if (message.semaphore_grant) {
        const auto semaphore = semaphores_.find(*message.semaphore_grant);
        if (semaphore != semaphores_.end()) semaphore->second.phase = SemaphorePhase::ready;
    }
    it->second.messages.pop_front();
    return true;
}

std::size_t MachContext::queued_message_count(std::uint32_t name) const noexcept {
    const auto it = local_ports_.find(name);
    return it == local_ports_.end() ? 0 : it->second.messages.size();
}

std::uint32_t MachContext::send_local_message(std::vector<std::byte> message, bool nonblocking) {
    if (message.size() < kMachMsgHeaderSize || message.size() % 4 != 0) return kMachSendMsgTooSmall;
    if (message.size() > kMachMsgMaxInlineSize) return kMachSendTooLarge;
    const auto bits = read32(message, 0), remote = read32(message, 8), local = read32(message, 12);
    const auto remote_disposition = bits & kMachMsgBitsRemoteMask, local_disposition = (bits & kMachMsgBitsLocalMask) >> 8;
    const auto remote_type = delivered_type(remote_disposition), local_type = delivered_type(local_disposition);
    if (bits & kMachMsgBitsComplex) return kMachSendInvalidType;
    if ((bits & 0x001f0000U) != 0 || read32(message, 16) != 0) return kMachSendInvalidVoucher;
    if ((bits & ~(kMachMsgBitsRemoteMask | kMachMsgBitsLocalMask)) != 0 || remote_type == 0 || (local_disposition != 0 && local_type == 0)) return kMachSendInvalidHeader;
    if (local != 0 && local_disposition == 0) return kMachSendInvalidReply;
    const auto resolve = [&](std::uint32_t name, std::uint32_t disposition, bool reply) -> std::optional<std::uint32_t> {
        if (reply && (name == 0 || name == kMachPortDead)) return name;
        const auto it = local_ports_.find(name);
        if (it == local_ports_.end()) return std::nullopt;
        const auto& port = it->second;
        if (reply && port.kind == PortKind::dead_name && (moves(disposition) || disposition == kMachMsgTypeCopySend)) return kMachPortDead;
        if (disposition == kMachMsgTypeMoveSendOnce) {
            if (port.kind == PortKind::send_once && is_receive_port(port.target)) return port.target;
        } else if (port.kind == PortKind::receive &&
                   (disposition == kMachMsgTypeMakeSend || disposition == kMachMsgTypeMakeSendOnce || port.refs != 0)) return name;
        return std::nullopt;
    };
    const auto destination = resolve(remote, remote_disposition, false);
    if (!destination) return kMachSendInvalidDest;
    const auto reply = resolve(local, local_disposition, true);
    if (!reply) return kMachSendInvalidReply;
    if (remote == local && moves(remote_disposition) && moves(local_disposition)) {
        const auto& port = local_ports_.at(remote);
        if (port.refs < 2 || port.kind == PortKind::send_once) return kMachSendInvalidReply;
    }
    auto& queue = local_ports_.at(*destination);
    if (queue.messages.size() >= kMachMsgMaxQueueDepth) return kMachSendNoBuffer;
    if (remote_type != kMachMsgTypeMoveSendOnce && queue.messages.size() >= queue.queue_limit) return nonblocking ? kMachSendTimedOut : kMachSendNoBuffer;
    write32(message, 0, local_type | (remote_type << 8));
    write32(message, 4, static_cast<std::uint32_t>(message.size()));
    write32(message, 8, *reply);
    write32(message, 12, *destination);
    std::optional<QueuedMessage::ReplyRight> grant;
    if (*reply != 0) grant = QueuedMessage::ReplyRight{*reply, local_type};
    try {
        queue.messages.push_back({std::move(message), std::nullopt, std::nullopt, grant});
    } catch (const std::bad_alloc&) {
        return kMachSendNoBuffer;
    }
    if (moves(remote_disposition)) consume_local_send(remote);
    if (moves(local_disposition)) consume_local_send(local);
    return 0;
}

std::uint32_t MachContext::receive_message(std::uint32_t name, GuestAddressSpace& memory, std::uint64_t address, std::uint64_t capacity) {
    if (is_port_set(name)) return kMachRcvTimedOut; // Empty sets; membership operations remain unsupported.
    const auto it = local_ports_.find(name);
    if (it == local_ports_.end() || it->second.kind != PortKind::receive) return kMachRcvInvalidName;
    if (it->second.messages.empty()) return kMachRcvTimedOut;
    auto& front = it->second.messages.front();
    if (front.bytes.size() > capacity) return kMachRcvTooLarge;
    if (!memory.probe_write(address, front.bytes.size())) return kMachRcvInvalidData;
    std::optional<std::uint32_t> once_name;
    std::optional<std::uint32_t> send_target;
    try {
        auto bytes = front.bytes;
        if (front.reply_grant) {
            const auto grant = *front.reply_grant;
            if (!is_receive_port(grant.target)) write32(bytes, 8, kMachPortDead);
            else if (grant.type == kMachMsgTypeMoveSend) send_target = grant.target;
            else {
                LocalPort once;
                once.kind = PortKind::reserved_send_once;
                once.target = grant.target;
                once.refs = 1;
                once_name = allocate_local_name(std::move(once));
                if (!once_name) return kMachRcvHeaderError | kMachMsgIpcSpace;
                write32(bytes, 8, *once_name);
            }
        }
        if (!memory.write(address, bytes)) {
            if (once_name) rollback_local_name(*once_name);
            return kMachRcvInvalidData;
        }
    } catch (const std::bad_alloc&) {
        if (once_name) rollback_local_name(*once_name);
        return kMachRcvHeaderError | kMachMsgIpcSpace;
    }
    if (once_name) local_ports_.at(*once_name).kind = PortKind::send_once;
    if (send_target) {
        auto& refs = local_ports_.at(*send_target).refs;
        if (refs < kMachPortUrefsMax) ++refs;
    }
    front.reply_grant.reset();
    (void)pop_message(name);
    return 0;
}

MachTrapDispatchResult dispatch_mach_port(CpuState& state, GuestAddressSpace& memory, MachContext& context, std::int64_t number) {
    const auto finish = [&](std::uint32_t code) { state.x[0] = code; return MachTrapDispatchResult{MachTrapDispatchError::none, number, 0}; };
    if (static_cast<std::uint32_t>(state.x[0]) != context.task_self_port()) return finish(kMachSendInvalidDest);
    const auto name = static_cast<std::uint32_t>(state.x[1]);
    if (number == kMachTrapPortDeallocate) return finish(context.deallocate_port(name));
    if (number == kMachTrapPortModRefs) return finish(context.mod_port_refs(name, static_cast<std::uint32_t>(state.x[2]),
        std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[3]))));
    if (number == kMachTrapPortInsertRight) return finish(context.insert_port_right(name,
        static_cast<std::uint32_t>(state.x[2]), static_cast<std::uint32_t>(state.x[3])));
    if (number == kMachTrapPortType) {
        const auto result = context.port_type(name);
        if (!result) return finish(result.result);
        std::array<std::byte, 4> bytes{};
        write32(bytes, 0, result.value);
        return finish(memory.write(state.x[2], bytes) ? 0 : kMachKernInvalidAddress);
    }
    const auto publish = [&](std::uint32_t right, std::uint32_t limit, bool send, std::uint64_t output) {
        if (right != kMachPortRightReceive && right != kMachPortRightPortSet && right != kMachPortRightDeadName) return finish(kMachKernInvalidValue);
        if (!memory.probe_write(output, 4)) return finish(kMachKernInvalidAddress);
        const auto allocated = context.allocate_port(right, limit, send);
        if (!allocated) return finish(allocated.result);
        std::array<std::byte, 4> bytes{};
        write32(bytes, 0, allocated.value);
        if (!memory.write(output, bytes)) {
            if (!context.rollback_reply_port_allocation(allocated.value)) (void)context.destroy_port(allocated.value);
            return finish(kMachKernInvalidAddress);
        }
        state.x[0] = 0;
        return MachTrapDispatchResult{MachTrapDispatchError::none, number, allocated.value};
    };
    if (number == kMachTrapPortAllocate) return publish(name, kMachPortDefaultQueueLimit, false, state.x[2]);
    std::array<std::byte, kMachPortOptionsSize> options{};
    if (!memory.read(state.x[1], options)) return finish(kMachKernInvalidAddress);
    const auto flags = read32(options, 0);
    constexpr auto supported = kMachPortOptionsReplyPort | kMachPortOptionsQueueLimit | kMachPortOptionsInsertSend;
    if ((flags & ~supported) != 0 || ((flags & kMachPortOptionsReplyPort) != 0 && flags != kMachPortOptionsReplyPort) || state.x[2] != 0 ||
        std::any_of(options.begin() + 8, options.end(), [](std::byte byte) { return byte != std::byte{0}; })) return finish(kMachKernInvalidArgument);
    const auto limit = flags & kMachPortOptionsQueueLimit ? read32(options, 4) : kMachPortDefaultQueueLimit;
    if (limit > 1024) return finish(kMachKernInvalidValue);
    return publish(kMachPortRightReceive, limit, (flags & kMachPortOptionsInsertSend) != 0, state.x[3]);
}

} // namespace macosarm
