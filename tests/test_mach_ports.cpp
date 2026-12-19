#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <vector>

namespace {
using namespace macosarm;
constexpr std::uint64_t base = 0x600000000ULL, fault = base + 2 * GuestAddressSpace::kPageSize;
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
void put(std::span<std::byte> bytes, std::size_t offset, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) bytes[offset + i] = std::byte((value >> (8U * i)) & 255U);
}
std::uint32_t get(std::span<const std::byte> bytes, std::size_t offset) {
    std::uint32_t value{};
    for (unsigned i = 0; i < 4; ++i) value |= std::to_integer<std::uint32_t>(bytes[offset + i]) << (8U * i);
    return value;
}
std::vector<std::byte> message(std::uint32_t remote, std::uint32_t disposition = 20,
                               std::uint32_t local = 0, std::uint32_t local_disposition = 0) {
    std::vector<std::byte> bytes(32);
    put(bytes, 0, disposition | (local_disposition << 8)); put(bytes, 4, 32);
    put(bytes, 8, remote); put(bytes, 12, local); put(bytes, 20, 0x1234);
    put(bytes, 24, 0x11223344); put(bytes, 28, 0x55667788);
    return bytes;
}
struct Fixture {
    GuestAddressSpace memory;
    MachContext context;
    CpuState state;
    Fixture() { expect(static_cast<bool>(memory.map(base, memory.kPageSize, Protection::read | Protection::write)), "port fixture maps"); }
    std::uint32_t call(std::int64_t number, std::array<std::uint64_t, 7> args) {
        state = {}; state.pstate = 0xb0000000U; state.x[16] = static_cast<std::uint32_t>(number);
        std::copy(args.begin(), args.end(), state.x.begin());
        const auto result = dispatch_mach_trap(state, memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, context);
        expect(result && state.pstate == 0xb0000000U, "Mach port calls preserve NZCV and dispatch normally");
        return static_cast<std::uint32_t>(state.x[0]);
    }
    std::uint32_t port(bool send = false, std::uint32_t limit = 5) {
        const auto created = context.allocate_port(1, limit, send);
        expect(static_cast<bool>(created), "local port allocates");
        return created.value;
    }
    std::uint32_t word(std::uint64_t address) {
        std::array<std::byte, 4> bytes{};
        expect(static_cast<bool>(memory.read(address, bytes)), "port output reads");
        return get(bytes, 0);
    }
    std::vector<std::byte> request(std::uint32_t reply, std::uint32_t id, std::uint32_t name, std::uint32_t argument = 0) {
        const bool short_request = id == 3201 || id == 3204 || id == 3205 || id == 3206 || id == 3211 || id == 3228 || id == 3409;
        std::vector<std::byte> bytes(short_request ? 36 : 40);
        put(bytes, 0, 19 | (21U << 8)); put(bytes, 4, static_cast<std::uint32_t>(bytes.size()));
        put(bytes, 8, context.task_self_port()); put(bytes, 12, reply); put(bytes, 20, id);
        bytes[28] = std::byte{1}; put(bytes, 32, name);
        if (bytes.size() == 40) put(bytes, 36, argument);
        return bytes;
    }
    std::uint32_t send_request(std::span<const std::byte> bytes, std::uint32_t reply, bool receive, std::uint64_t capacity = 64) {
        expect(static_cast<bool>(memory.write(base, bytes)), "port RPC request writes");
        state = {}; state.x[16] = static_cast<std::uint32_t>(kMachTrapMessage); state.pstate = 0xb0000000U;
        state.x[0] = base; state.x[1] = receive ? 3U : 1U; state.x[2] = bytes.size(); state.x[3] = capacity; state.x[4] = reply;
        expect(static_cast<bool>(dispatch_mach_trap(state, memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, context)),
               "port MIG request dispatches");
        expect(state.pstate == 0xb0000000U, "port MIG requests preserve NZCV");
        return static_cast<std::uint32_t>(state.x[0]);
    }
    std::uint32_t rpc(std::uint32_t reply, std::uint32_t id, std::uint32_t name, std::uint32_t argument = 0, bool receive = true) {
        return send_request(request(reply, id, name, argument), reply, receive);
    }
};
struct FailedCopyout final : MemoryBacking {
    VmResult probe(std::uint64_t, std::uint64_t, bool) const noexcept override { return {}; }
    VmResult read(std::uint64_t, std::span<std::byte> out) const noexcept override { std::fill(out.begin(), out.end(), std::byte{0xa5}); return {}; }
    VmResult write(std::uint64_t, std::span<const std::byte>) noexcept override { return {VmError::backing_unavailable}; }
    VmResult sync(std::uint64_t, std::uint64_t, bool, bool) noexcept override { return {}; }
};

void lifecycle_tests() {
    Fixture f;
    const auto task = f.context.task_self_port();
    expect(f.call(-16, {0xdead, 1, base}) == kMachSendInvalidDest && f.call(-16, {task, 0, fault}) == 18,
           "target and right validation precede allocation or output access");
    expect(f.call(-16, {task, 1, fault}) == 1 && f.context.allocate_port(1).value == MachContext::kFirstReplyPort,
           "bad output pointers do not consume a local name");
    expect(f.call(-16, {(1ULL << 40) | task, (1ULL << 40) | 1, base}) == 0, "allocation arguments use their declared low 32 bits");
    const auto name = f.word(base);
    expect(f.call(-76, {task, (1ULL << 40) | name, base + 8}) == 0 && f.word(base + 8) == 0x20000 &&
               f.call(-18, {task, name}) == 17, "a new receive right has no implicit send reference to deallocate");
    expect(f.call(-21, {task, name, name, 20}) == 0 && f.call(-21, {task, name, name, 19}) == 0 &&
               f.context.port_refs(name, 0).value == 2 && f.context.port_type(name).value == 0x30000,
           "same-name MAKE_SEND and COPY_SEND create counted send references alongside receive");
    expect(f.call(-19, {task, name, 0, (1ULL << 40) | 0xffffffffU}) == 0 && f.context.port_refs(name, 0).value == 1 &&
               f.call(-19, {task, name, 0, 0xfffffffeU}) == 18 && f.call(-19, {task, name, 1, 1}) == 18,
           "signed low-word deltas work and underflow/non-shareable-right increments are rejected");
    expect(f.call(-19, {task, name, 0, 65535}) == 0 && f.context.port_refs(name, 0).value == 65535 &&
               f.call(-18, {task, name}) == 0 && f.context.port_refs(name, 0).value == 65535,
           "overflow pegs user references and ordinary deallocation cannot decrement a pegged count");
    expect(f.call(-19, {task, name, 1, 0xffffffffU}) == 0 && f.context.port_type(name).value == 0x100000 &&
               f.context.port_refs(name, 4).value == 65535 && f.context.port_refs(name, 0).value == 0,
           "dropping receive converts surviving send references into dead-name references");
    expect(f.call(-19, {task, name, 4, 0xffff0001U}) == 0 && f.context.port_type(name).result == 15,
           "one full negative delta removes all pegged dead-name references");
    expect(f.call(-18, {task, 0}) == 0 && f.call(-18, {task, kMachPortDead}) == 0 &&
               f.context.port_refs(0, 0).value == 1 && f.context.port_type(0).result == 15 &&
               f.context.port_type(kMachPortDead).value == 0x100000,
           "null/dead pseudo-names follow the operation-specific Darwin contracts");
    const auto set = f.context.allocate_port(3);
    expect(set && f.context.port_refs(set.value, 3).value == 1 && f.context.receive_message(set.value, f.memory, base, 32) == kMachRcvTimedOut &&
               f.context.deallocate_port(set.value) == 0 && !f.context.port_type(set.value), "empty port sets allocate, report one ref and deallocate");

    std::array<std::byte, 24> options{}; put(options, 0, 0x12); put(options, 4, 1);
    expect(static_cast<bool>(f.memory.write(base, options)) && f.call(-24, {task, base, 0, base + 64}) == 0,
           "construct supports an inserted send reference and a bounded queue limit");
    const auto limited = f.word(base + 64);
    expect(f.context.send_local_message(message(limited, 19), true) == 0 &&
               f.context.send_local_message(message(limited, 17), true) == kMachSendTimedOut && f.context.port_refs(limited, 0).value == 1,
           "full zero-timeout send queues preserve the caller's move-send reference");
    put(options, 0, kMachPortOptionsStrict | kMachPortOptionsImmovableReceive | kMachPortOptionsDenapReceiver);
    expect(static_cast<bool>(f.memory.write(base, options)), "SkyLight strict-without-guard options write");
    expect(f.call(-24, {task, base, 0x99ULL, base + 64}) == 0 && f.context.destroy_port(f.word(base + 64)) == 0,
           "MPO_STRICT without MPO_CONTEXT_AS_GUARD is accepted like XNU");
    put(options, 0, kMachPortOptionsContextAsGuard); expect(static_cast<bool>(f.memory.write(base, options)), "non-strict guard options write");
    expect(f.call(-24, {task, base, 0x42ULL, base + 64}) == 0 && f.call(-25, {task, f.word(base + 64), 0, 0x42ULL}) == 0,
           "a non-strict context guard is accepted and destructible with its guard");
    constexpr auto guard = 0x12345678abcdef01ULL;
    put(options, 0, 0x203b); put(options, 4, 16);
    expect(f.memory.write(base, options) && f.call(-24, {task, base, guard, base + 64}) == 0,
           "libxpc constructs a strict port with send right and reply enforcement");
    const auto endpoint = f.word(base + 64);
    std::uint64_t visible = 99;
    expect(f.context.port_queue_limit(endpoint).value == 16 && f.context.get_port_context(endpoint, visible) == 0 &&
               visible == 0 && f.context.set_port_context(endpoint, 42) != 0,
           "a strict guard is private and immutable");
    expect(f.call(-25, {task, endpoint, 0xffffffffU, guard ^ (1ULL << 40)}) != 0 &&
               f.context.destroy_port(endpoint) != 0 && f.context.mod_port_refs(endpoint, 1, -1) != 0 &&
               f.context.port_refs(endpoint, 0).value == 1 && f.context.is_receive_port(endpoint),
           "wrong high guard bits and unguarded removal preserve the endpoint and all its rights");
    put(options, 0, kMachPortOptionsReplyPort); put(options, 4, 0);
    expect(f.memory.write(base, options) && f.call(-24, {task, base, 0, base + 64}) == 0,
           "a designated reply port can be constructed");
    const auto designated = f.word(base + 64);
    expect(f.context.send_local_message(message(endpoint, 19, limited, 21), true) == kMachSendInvalidReply &&
               f.context.send_local_message(message(endpoint, 19, designated, 21), true) == 0,
           "reply enforcement accepts a send-once grant to a designated reply port");
    expect(f.call(-25, {task, endpoint, 0xffffffffU, guard}) == 0 && !f.context.port_type(endpoint),
           "the full guard authorizes atomic destruction of the receive and send rights");
    put(options, 0, 0x28ab); put(options, 4, 6);
    expect(f.memory.write(base, options) && f.call(-24, {task, base, guard, base + 64}) == kMachKernInvalidArgument,
           "connection ports require a service name");
    put(options, 8, limited);
    expect(f.memory.write(base, options) && f.call(-24, {task, base, guard, base + 64}) == kMachKernInvalidCapability &&
               f.word(base + 64) == designated, "an ordinary send right cannot stand in for a service port");
    put(options, 8, 0xfffffffeU);
    expect(f.memory.write(base, options) && f.call(-24, {task, base, guard, base + 64}) == 0,
           "libxpc can construct a guarded anonymous connection");
    const auto connection = f.word(base + 64);
    expect(f.context.port_queue_limit(connection).value == 6 && f.context.port_refs(connection, 0).value == 0 &&
               f.context.destroy_port(connection) == kMachKernInvalidArgument && f.call(-25, {task, connection, 0, guard}) == 0,
           "anonymous connections preserve receive-only construction, queue limits and strict guards");
    put(options, 0, 0x283f);
    expect(f.memory.write(base, options) && f.call(-24, {task, base, guard, base + 64}) == 0 &&
               f.context.port_refs(f.word(base + 64), 0).value == 1 &&
               f.call(-25, {task, f.word(base + 64), 0xffffffffU, guard}) == 0,
           "libxpc's temporary owner connection includes its initial send right");
    expect(f.context.insert_port_right(limited + 7, limited, 17) == 46 && f.context.port_refs(limited, 0).value == 1,
           "unimplemented cross-name insertion fails before consuming a right");

    Fixture late;
    expect(static_cast<bool>(late.memory.map_backed(fault, late.memory.kPageSize, Protection::read | Protection::write,
                                                   Protection::read | Protection::write, std::make_shared<FailedCopyout>(), 0)), "late copyout fault maps");
    expect(late.call(-16, {late.context.task_self_port(), 4, fault}) == 1 &&
               late.context.allocate_port(4).value == MachContext::kFirstReplyPort,
           "a post-preflight copyout failure rolls back the unpublished dead-name allocation");
}

void notification_tests() {
    Fixture f;
    const auto task = f.context.task_self_port();
    const auto first = f.call(-50, {});
    expect(f.context.is_special_reply_port(first) && f.context.port_type(first).value == 0x30000,
           "a special reply port binds with both send and receive rights");
    const auto current = f.call(-50, {});
    expect(current != first && f.context.is_special_reply_port(current) && !f.context.is_special_reply_port(first) &&
               f.context.is_receive_port(first), "replacing a special reply binding preserves the earlier rights");
    const auto sync_receive = [&](std::uint32_t port) {
        return f.call(-47, {base, 0x40700420eULL, 0, 0, 0, std::uint64_t{port} << 32, 128});
    };
    expect(sync_receive(first) == kMachRcvInvalidArguments &&
               f.context.enqueue_message(current, message(0)) && sync_receive(current) == 0 && f.word(base + 36) == 68 &&
               f.context.destruct_port(current, 0) == 0 && sync_receive(current) == kMachRcvInvalidName,
           "synchronous receives require a bound reply port and distinguish a removed receive right");
    const auto backup = f.port(), watched = f.port(true);
    const auto request = [&](std::uint32_t name, std::uint64_t output) {
        return f.call(-77, {task, name, 69, 0, backup, 21, output});
    };
    MachPortReceiveStatus status{};
    expect(request(watched, fault) == kMachKernInvalidAddress &&
               f.context.port_receive_status(watched, status) == 0 && !status.port_destroyed_requested,
           "a failed previous-right copyout leaves the notification unregistered");
    expect(request(watched, base) == 0 && f.word(base) == 0 && request(watched, base) == kMachKernFailure &&
               f.context.port_receive_status(backup, status) == 0 && status.send_once_rights == 1,
           "a single port-destroyed request holds a send-once right to the backup");
    expect(f.context.send_local_message(message(watched, 19), true) == 0 &&
               f.context.mod_port_refs(watched, kMachPortRightReceive, -1) == 0 &&
               !f.context.is_receive_port(watched) && f.context.port_type(watched).value == 0x10000 &&
               f.context.send_local_message(message(watched, 19), true) == 0 &&
               f.context.send_local_message(message(watched, 20), true) == kMachSendInvalidDest &&
               f.context.receive_message(watched, f.memory, base, 32) == kMachRcvInvalidName,
           "the receive right is in transit while existing sends still queue messages");
    expect(!f.context.pop_message(backup) && f.context.receive_message(backup, f.memory, fault, 40) == kMachRcvInvalidData &&
               !f.context.is_receive_port(watched) && f.context.receive_message(backup, f.memory, base, 40) == 0 &&
               f.word(base) == 0x80001200U && f.word(base + 4) == 40 && f.word(base + 12) == backup &&
               f.word(base + 20) == 69 && f.word(base + 24) == 1 && f.word(base + 28) == watched &&
               f.word(base + 36) == (16U << 16) && f.context.is_receive_port(watched),
           "successful notification delivery publishes exactly one receive descriptor");
    expect(f.context.queued_message_count(watched) == 2 && f.context.destroy_port(watched) == 0 &&
               !f.context.port_type(watched) && !f.context.queued_message_count(backup),
           "the recovered queue survives and the backup request fires once");
    const auto abandoned = f.port(true);
    expect(request(abandoned, base) == 0 && f.context.destruct_port(abandoned, 0) == 0 &&
               f.context.destroy_port(backup) == 0 && f.context.port_type(abandoned).value == 0x100000,
           "dropping an unread notification destroys its receive right and leaves dead-name references");
}

void no_senders_tests() {
    Fixture f;
    const auto task = f.context.task_self_port();
    const auto receiver = f.port(), target = f.port(true);
    const auto request = [&](std::uint32_t sync, std::uint32_t notify, std::uint64_t previous) {
        return f.call(-77, {task, target, 70, sync, notify, 21, previous});
    };
    MachPortReceiveStatus status{};
    expect(request(0, receiver, base) == 0 && !f.word(base) && request(0, target, fault) == kMachKernInvalidAddress &&
               f.context.port_receive_status(receiver, status) == 0 && status.send_once_rights == 1,
           "a failed replacement preserves the previous no-senders request");
    expect(f.context.send_local_message(message(target, 17), true) == 0 && f.context.queued_message_count(receiver) == 0 &&
               f.context.receive_message(target, f.memory, fault, 32) == kMachRcvInvalidData &&
               f.context.queued_message_count(receiver) == 0 && f.context.receive_message(target, f.memory, base, 32) == 0 &&
               f.context.receive_message(receiver, f.memory, base, 36) == 0 && f.word(base) == 0x1200 &&
               f.word(base + 20) == 70 && f.word(base + 28) == 1 && f.word(base + 32) == 1,
           "a queued destination right postpones MACH_NOTIFY_NO_SENDERS until successful delivery");
    expect(request(99, receiver, base) == 0 && !f.context.queued_message_count(receiver) &&
               request(99, target, base) == 0 && f.context.port_type(f.word(base)).value == 0x40000 &&
               f.context.deallocate_port(f.word(base)) == 0 && f.context.insert_port_right(target, target, 20) == 0 &&
               f.context.deallocate_port(target) == 0 && f.context.receive_message(target, f.memory, base, 36) == 0 &&
               f.word(base + 32) == 2 && !f.context.queued_message_count(receiver),
           "replacement returns the old send-once right and sync gates only the initial notification");
    expect(request(2, receiver, base) == 0 && f.context.queued_message_count(receiver) == 1 &&
               f.context.port_receive_status(target, status) == 0 && !status.no_senders_requested,
           "an idle port at the requested make-send count fires once immediately");
}

void connection_handoff_tests() {
    Fixture f;
    const auto listener = f.port(true), client = f.port();
    const auto peer = f.context.allocate_port(kMachPortRightReceive, 6, true, 123,
        kMachPortOptionsConnection | kMachPortOptionsContextAsGuard | kMachPortOptionsStrict).value;
    const auto host = f.call(-29, {});
    std::array<std::byte, 16> recipe{};
    put(recipe, 0, 3); put(recipe, 4, 610);
    expect(f.memory.write(base, recipe) && f.call(-70, {host, base, 16, base + 32}) == 0, "bank voucher for handoff");
    const auto voucher = f.word(base + 32);
    std::vector<std::byte> checkin(52);
    put(checkin, 0, 0x80130013); put(checkin, 4, 52); put(checkin, 8, listener); put(checkin, 16, voucher);
    put(checkin, 24, 2); put(checkin, 28, peer); put(checkin, 36, 16U << 16);
    put(checkin, 40, client); put(checkin, 48, 20U << 16);
    auto bad = checkin;
    put(bad, 16, listener);
    expect(f.context.send_local_message(bad, true) == kMachSendInvalidVoucher && f.context.is_receive_port(peer),
           "a non-voucher send right fails before moving the peer");
    put(bad, 16, voucher); put(bad, 40, peer); put(bad, 48, 16U << 16);
    expect(f.context.send_local_message(bad, true) == kMachSendInvalidRight && f.context.is_receive_port(peer),
           "duplicate receive descriptors leave the peer with its original owner");
    expect(f.context.send_local_message(checkin, true) == 0 && !f.context.is_receive_port(peer) &&
               f.context.send_local_message(message(peer, 19), true) == 0 && !f.context.pop_message(peer) &&
               f.context.deallocate_port(voucher) == 0 && !f.context.port_type(voucher),
           "XPC check-in carries a receive right and a task voucher while the client can send");
    expect(f.context.receive_message(listener, f.memory, fault, 52, kMachRcvVoucher) == kMachRcvInvalidData &&
               !f.context.is_receive_port(peer) && f.context.port_refs(client, 0).value == 0 &&
               f.context.receive_message(listener, f.memory, base, 52, kMachRcvVoucher) == 0 &&
               f.word(base) == 0x80111100 && f.word(base + 28) == peer && f.word(base + 40) == client &&
               f.word(base + 48) == (17U << 16) && f.context.port_refs(f.word(base + 16), 0).value == 1 &&
               f.context.is_receive_port(peer) && f.context.port_refs(client, 0).value == 1 &&
               f.context.receive_message(peer, f.memory, base, 32) == 0,
           "retry publishes the receive right, queued data, voucher and return endpoint together");
    put(checkin, 0, 0x80000013); put(checkin, 16, 0);
    expect(f.context.send_local_message(checkin, true) == kMachSendInvalidRight && f.context.is_receive_port(peer),
           "an anonymous connection's receive right can only move once");
    const auto pending = f.port(true);
    put(checkin, 28, pending);
    expect(f.call(-77, {f.context.task_self_port(), pending, 69, 0, listener, 21, base}) == 0 &&
               f.context.send_local_message(checkin, true) == 0 && !f.context.rollback_reply_port_allocation(pending) &&
               f.context.destroy_port(listener) == 0 && f.context.port_type(pending).value == 0x100000 &&
               f.context.port_refs(client, 0).value == 1 && !f.context.port_type(listener),
           "destroying a listener discards an unread handoff and cancels its route back to that listener");
}

void message_tests() {
    Fixture f;
    const auto destination = f.port(true), reply = f.port();
    expect(f.context.send_local_message(message(reply, 19), true) == kMachSendInvalidDest,
           "COPY_SEND cannot use a receive-only endpoint");
    expect(f.context.send_local_message(message(destination, 17, 0xdead, 21), true) == kMachSendInvalidReply &&
               f.context.port_refs(destination, 0).value == 1, "bad reply validation preserves the remote move-send reference");
    expect(f.context.send_local_message(message(destination, 19, reply, 21), true) == 0 && f.context.port_refs(reply, 0).value == 0 &&
               !f.context.pop_message(destination), "a queued send-once reply capability is not published by raw queue popping");
    expect(f.context.receive_message(destination, f.memory, base, 24) == kMachRcvTooLarge &&
               f.context.receive_message(destination, f.memory, fault, 32) == kMachRcvInvalidData &&
               f.context.queued_message_count(destination) == 1, "short/protected receives retain the message and its in-transit right");
    expect(f.context.receive_message(destination, f.memory, base, 32) == 0 && f.word(base) == (18U | (17U << 8)) &&
               f.word(base + 12) == destination && f.word(base + 24) == 0x11223344, "received headers use delivered-right types and preserve the inline payload");
    const auto once = f.word(base + 8);
    expect(once != reply && f.context.port_type(once).value == 0x40000 && f.context.port_refs(once, 2).value == 1 &&
               f.context.send_local_message(message(once, 18), true) == 0 && !f.context.port_type(once) &&
               f.context.send_local_message(message(once, 18), true) == kMachSendInvalidDest,
           "a received send-once name is distinct and consumed by exactly one reply");
    expect(f.context.receive_message(reply, f.memory, base, 32) == 0 && f.word(base) == (18U << 8) && f.word(base + 12) == reply,
           "send-once routing delivers to the underlying receive object");

    for (const auto disposition : {17U, 19U, 20U}) {
        if (f.context.port_refs(reply, 0).value == 0) expect(f.context.insert_port_right(reply, reply, 20) == 0, "reply send ref creates");
        const auto initial = f.context.port_refs(reply, 0).value;
        expect(f.context.send_local_message(message(destination, 19, reply, disposition), true) == 0 &&
                   f.context.port_refs(reply, 0).value == initial - (disposition == 17 ? 1U : 0U), "local send dispositions apply their copyin reference effects once");
        expect(f.context.receive_message(destination, f.memory, base, 32) == 0 && f.word(base + 8) == reply &&
                   f.word(base) == (17U | (17U << 8)) && f.context.port_refs(reply, 0).value == initial + (disposition == 17 ? 0U : 1U),
               "send reply rights coalesce only after successful receive copyout");
    }
    const auto one = f.port(true);
    expect(f.context.send_local_message(message(one, 17, one, 17), true) == kMachSendInvalidReply && f.context.port_refs(one, 0).value == 1,
           "two move-send header slots cannot consume the same single user reference");
    expect(f.context.insert_port_right(one, one, 19) == 0 && f.context.send_local_message(message(one, 17, one, 17), true) == 0 &&
               f.context.port_refs(one, 0).value == 0 && f.context.receive_message(one, f.memory, base, 32) == 0 && f.context.port_refs(one, 0).value == 1,
           "atomic two-reference copyin followed by one reply copyout has the correct net count");
    const auto dying = f.port();
    expect(f.context.send_local_message(message(destination, 19, dying, 21), true) == 0 && f.context.destroy_port(dying) == 0 &&
               f.context.receive_message(destination, f.memory, base, 32) == 0 && f.word(base + 8) == kMachPortDead,
           "an in-transit reply right to a destroyed receiver becomes MACH_PORT_DEAD");
    const auto alive = f.port();
    expect(f.context.send_local_message(message(destination, 19, alive, 21), true) == 0 && f.context.receive_message(destination, f.memory, base, 32) == 0,
           "a second send-once capability publishes");
    const auto alias = f.word(base + 8);
    expect(f.context.destroy_port(alive) == 0 && f.context.port_type(alias).value == 0x100000 && f.context.port_refs(alias, 4).value == 1 &&
               f.context.deallocate_port(alias) == 0, "published send-once aliases become deallocatable dead names after receive destruction");

    const auto rendezvous = f.port(true, 0);
    expect(f.context.send_local_message(message(rendezvous, 19), true) == kMachSendTimedOut &&
               f.context.send_local_message(message(destination, 19, rendezvous, 21), true) == 0 && f.context.receive_message(destination, f.memory, base, 32) == 0,
           "zero-limit queues reject ordinary nonblocking sends but can vend reply capabilities");
    expect(f.context.send_local_message(message(f.word(base + 8), 18), true) == 0 && f.context.queued_message_count(rendezvous) == 1,
           "send-once replies bypass configured queue limits within the hard resource cap");
}

void publication_tests() {
    Fixture f;
    const auto dest = f.port(true), reply = f.port();
    expect(static_cast<bool>(f.memory.map_backed(fault, f.memory.kPageSize, Protection::read | Protection::write,
                                                Protection::read | Protection::write, std::make_shared<FailedCopyout>(), 0)), "failed reply copyout maps");
    expect(f.context.send_local_message(message(dest, 19, reply, 21), true) == 0 &&
               f.context.receive_message(dest, f.memory, fault, 32) == kMachRcvInvalidData &&
               !f.context.port_type(reply + 1) && f.context.queued_message_count(dest) == 1,
           "late reply-header faults roll back the reserved alias and retain the grant");
    std::vector<std::uint32_t> fillers;
    for (std::size_t i = 2; i < MachContext::kMaxReplyPorts; ++i) {
        const auto allocated = f.context.allocate_port(4);
        if (!allocated) { expect(false, "publication capacity fills"); return; }
        fillers.push_back(allocated.value);
    }
    expect(f.context.receive_message(dest, f.memory, base, 32) == (kMachRcvHeaderError | kMachMsgIpcSpace) &&
               f.context.queued_message_count(dest) == 1 && f.context.deallocate_port(fillers.back()) == 0 &&
               f.context.receive_message(dest, f.memory, base, 32) == 0,
           "namespace exhaustion yields a retryable receive resource error without losing the message");

    Fixture auxiliary;
    const auto auxiliary_dest = auxiliary.port(true), auxiliary_reply = auxiliary.port();
    constexpr auto auxiliary_output = base + 64;
    MachMessageSend send{message(auxiliary_dest, 19, auxiliary_reply, 21), std::vector<std::byte>(12)};
    put(send.auxiliary, 8, 0x87654321U);
    std::uint32_t blocked_destination{};
    expect(auxiliary.context.send_local_message(send, true, blocked_destination) == 0 &&
               auxiliary.memory.map_backed(fault, GuestAddressSpace::kPageSize, Protection::read | Protection::write,
                   Protection::read | Protection::write, std::make_shared<FailedCopyout>(), 0),
           "an auxiliary message carrying a send-once reply right queues before the copyout fault");
    const MachMessageReceiveBuffers failed{{base, 40}, MachMessageBuffer{fault, 12}, true};
    const MachMessageReceiveBuffers retry{{base, 40}, MachMessageBuffer{auxiliary_output, 12}, true};
    expect(auxiliary.context.receive_message(auxiliary_dest, auxiliary.memory, failed, 0, true) == kMachRcvInvalidData &&
               auxiliary.word(base + 8) == 0 && !auxiliary.context.port_type(auxiliary_reply + 1) &&
               auxiliary.context.queued_message_count(auxiliary_dest) == 1 &&
               auxiliary.context.receive_message(auxiliary_dest, auxiliary.memory, retry, 0, true) == 0 &&
               auxiliary.word(base + 8) == auxiliary_reply + 1 && auxiliary.word(auxiliary_output + 8) == 0x87654321U &&
               auxiliary.context.port_type(auxiliary_reply + 1).value == (1U << 18),
           "a late auxiliary write fault keeps the reply right unpublished until the retry succeeds");

    Fixture rpc;
    const auto service_reply = rpc.port(), object = rpc.port(true);
    expect(rpc.rpc(service_reply, 3201, object) == 0 && rpc.word(base + 20) == 3301 && rpc.word(base + 32) == 0 && rpc.word(base + 36) == 0x30000,
           "Mach port type MIG reports the same composite rights as the fast trap");
    expect(rpc.rpc(service_reply, 3207, object, 0, false) == 0 && rpc.context.insert_port_right(object, object, 19) == 0 &&
               rpc.context.receive_message(service_reply, rpc.memory, base, 64) == 0 && rpc.word(base + 36) == 1,
           "get_refs replies retain their send-time observation across delayed receive");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) expect(rpc.context.enqueue_message(service_reply, std::vector<std::byte>(24)), "service reply queue fills");
    expect(rpc.rpc(service_reply, 3205, object, 0, false) == kMachSendNoBuffer && rpc.context.is_receive_port(object) &&
               rpc.context.pop_message(service_reply) && rpc.rpc(service_reply, 3205, object, 0, false) == 0 && !rpc.context.port_type(object),
           "destruction commits after reply staging and erases all rights at the name");
    Fixture abandoned;
    const auto sink = abandoned.port();
    const auto sem = abandoned.context.allocate_semaphore(0);
    expect(sem && abandoned.context.enqueue_semaphore_reply(sink, std::vector<std::byte>(40), *sem) &&
               abandoned.context.enqueue_clock_reply(sink, std::vector<std::byte>(40), 0) && abandoned.context.destroy_port(sink) == 0 &&
               !abandoned.context.has_clock_send_right(MachContext::kSystemClockPort) && abandoned.context.semaphore_status(*sem) == 15,
           "destroyed receive queues discard undelivered clock and semaphore grants");
    for (std::size_t i = 0; i < MachContext::kMaxSemaphores; ++i) expect(abandoned.context.allocate_semaphore(0).has_value(),
                                                                   "abandoned semaphore grants release object capacity");
    MachContext names;
    for (std::uint32_t name = MachContext::kFirstReplyPort; name < MachContext::kFirstWorkerThreadPort; ++name) {
        const auto allocated = names.allocate_port(4);
        if (!allocated || allocated.value != name || names.destroy_port(name) != 0) { expect(false, "published names never recycle"); return; }
    }
    expect(!names.allocate_port(4) && names.allocate_worker_thread_identity().has_value(),
           "local-name exhaustion cannot collide with the worker identity range");
}

void task_identity_tests() {
    Fixture f;
    Fixture other;
    const auto host = f.call(-29, {});
    std::array<std::byte, 16> recipe{};
    put(recipe, 0, 3); put(recipe, 4, 610);
    expect(f.memory.write(base, recipe) && f.call(-70, {host, base, 16, base + 32}) == 0,
           "create a voucher for the current task's default bank attribute");
    const auto voucher = f.word(base + 32);
    expect(f.context.port_type(voucher).value == 0x10000 && !f.context.is_receive_port(voucher) &&
               f.call(-70, {host, base, 16, fault}) == kMachKernInvalidAddress &&
               f.call(-70, {host, base, 16, base + 36}) == 0 && f.word(base + 36) == voucher &&
               f.context.port_refs(voucher, 0).value == 2 && f.context.deallocate_port(voucher) == 0 &&
               f.context.deallocate_port(voucher) == 0 && !f.context.port_type(voucher),
           "task vouchers coalesce and count only successfully published send references");
    put(recipe, 12, 1);
    expect(f.memory.write(base, recipe) && f.call(-70, {host, base, 16, base + 32}) == kMachKernInvalidArgument &&
               f.word(base + 32) == voucher, "a truncated voucher payload leaves the output untouched");
    expect(f.call(-43, {f.context.task_self_port(), 16, base}) == 0, "reserve a range of activity IDs");
    const auto first_id = f.word(base) | (std::uint64_t{f.word(base + 4)} << 32);
    expect(first_id && f.call(-43, {0, 0, base}) == kMachKernInvalidArgument &&
               f.call(-43, {0, 17, base}) == kMachKernInvalidArgument && f.call(-43, {0, 2, fault}) == 14 &&
               other.call(-43, {other.context.task_self_port(), 1, base}) == 0 &&
               (other.word(base) | (std::uint64_t{other.word(base + 4)} << 32)) == first_id + 18,
           "activity IDs are shared across tasks and failed copyout still consumes its range");
    const auto reply = f.port();
    const auto request = f.request(reply, 3405, 15, 0xffffffffU);
    expect(f.send_request(request, reply, true, 72) == 0 && f.word(base + 4) == 72 &&
               f.word(base + 20) == 3505 && f.word(base + 32) == 0 && f.word(base + 36) == 8 &&
               f.word(base + 40) == 0xffffffffU && f.word(base + 60) == f.context.process_id() &&
               f.word(base + 64) == 0 && f.word(base + 68) == 1,
           "TASK_AUDIT_TOKEN returns eight words with the guest PID and version even for a large capacity");
    const auto dest = f.port();
    expect(f.context.send_local_message(message(dest), true) == 0 &&
               f.context.receive_message(dest, f.memory, base + 128, 84, kMachRcvTrailerAudit) == 0,
           "receive a message with the guest sender's audit trailer");
    for (std::size_t i = 0; i < 8; ++i) {
        expect(f.word(base + 40 + i * 4) == f.word(base + 128 + 32 + 20 + i * 4),
               "task_info and the Mach message trailer report the same audit identity");
    }
    expect(f.rpc(reply, 3405, 13, 2) == 0 && f.word(base + 4) == 48 && f.word(base + 36) == 2 &&
               f.word(base + 40) == kDarwinSyntheticUserId && f.word(base + 44) == kDarwinSyntheticGroupId,
           "TASK_SECURITY_TOKEN reports effective guest credentials");
    for (const auto flavor : {13U, 15U, 99U}) {
        const auto capacity = flavor == 13 ? 1U : flavor == 15 ? 7U : 8U;
        expect(f.rpc(reply, 3405, flavor, capacity) == 0 && f.word(base + 4) == 36 &&
                   f.word(base + 32) == kMachKernInvalidArgument,
               "short token counts and unknown task_info flavors return a simple error");
    }
}

void task_bootstrap_port_tests() {
    Fixture f;
    const auto reply = f.port();
    auto request = f.request(reply, 3409, 4);
    expect(f.send_request(request, reply, true, 36) == kMachRcvTooLarge &&
               f.context.receive_message(reply, f.memory, fault, 40) == kMachRcvInvalidData &&
               f.context.receive_message(reply, f.memory, base, 40) == 0,
           "task bootstrap reply survives short and faulting receive buffers");
    expect(f.word(base) == 0x80001200U && f.word(base + 4) == 40 && f.word(base + 12) == reply &&
               f.word(base + 20) == 3509 && f.word(base + 24) == 1 && f.word(base + 28) == 0 &&
               f.word(base + 32) == 0 && f.word(base + 36) == (17U << 16),
           "a standalone task reports a null bootstrap port in one send descriptor");
    expect(f.rpc(reply, 3409, 10) == 0 && f.word(base) == 0x80001200U && f.word(base + 4) == 40 &&
               f.word(base + 20) == 3509 && f.word(base + 24) == 1 && f.word(base + 28) == 0 &&
               f.word(base + 36) == (17U << 16),
           "libdispatch gets a null task debug control descriptor when none is installed");
    expect(f.rpc(reply, 3409, 99) == 0 && f.word(base + 4) == 36 && f.word(base + 32) == kMachKernInvalidArgument,
           "unknown task special port selectors receive a simple error reply");
    request[28] = std::byte{0};
    expect(f.send_request(request, reply, true) == 0 && f.word(base + 32) == static_cast<std::uint32_t>(-304),
           "task_get_special_port rejects malformed NDR");
}

void remap_rpc_tests() {
    Fixture f;
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto source = base + 8 * page, target = base + 16 * page;
    constexpr auto rx = Protection::read | Protection::execute;
    const auto reply = f.port();
    auto data = std::make_shared<std::byte[]>(2 * page);
    data[page] = std::byte{0x42};
    expect(f.memory.map_private_file(source, 2 * page, rx, rx, {data, data.get()}) &&
               f.memory.map(target - page, 2 * page, Protection::read | Protection::write),
           "remap fixture reserves a data page and a destination after it");
    std::vector<std::byte> request(92);
    put(request, 0, 0x80001513U); put(request, 4, 92);
    put(request, 8, f.context.task_self_port()); put(request, 12, reply);
    put(request, 20, 4813); put(request, 24, 1);
    put(request, 28, f.context.task_self_port()); put(request, 36, 19U << 16);
    request[44] = std::byte{1};
    const auto wide = [&](std::size_t at, std::uint64_t value) {
        put(request, at, static_cast<std::uint32_t>(value));
        put(request, at + 4, static_cast<std::uint32_t>(value >> 32));
    };
    wide(48, target); wide(56, page); put(request, 72, 0x4000); wide(76, source + page);
    const auto generation = f.memory.code_generation();
    expect(f.send_request(request, reply, true) == 0 && f.word(base + 4) == 36 &&
               f.word(base + 32) == kMachKernInvalidArgument, "shared remap cannot fall back to a private copy");
    put(request, 84, 1);
    put(request, 28, f.context.thread_self_port());
    expect(f.send_request(request, reply, true) == 0 && f.word(base + 32) == kMachKernInvalidArgument,
           "an unrelated source task cannot supply remap pages");
    put(request, 28, f.context.task_self_port());
    wide(76, target - page);
    expect(f.send_request(request, reply, true) == 0 && f.word(base + 32) == kMachKernProtectionFailure,
           "a writable anonymous page cannot be remapped as library text");
    wide(76, source + page);
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) {
        if (!f.context.enqueue_message(reply, std::vector<std::byte>(24))) break;
    }
    expect(f.send_request(request, reply, false) == kMachSendNoBuffer && f.memory.probe_write(target, page) &&
               f.memory.code_generation() == generation, "failed remaps preserve the reservation and code generation");
    while (f.context.pop_message(reply)) {}
    expect(f.send_request(request, reply, true) == 0 && f.word(base + 4) == 52 && f.word(base + 20) == 4913 &&
               f.word(base + 32) == 0 && (f.word(base + 36) | (std::uint64_t{f.word(base + 40)} << 32)) == target &&
               f.word(base + 44) == 5 && f.word(base + 48) == 5 && f.memory.code_generation() != generation,
           "mach_vm_remap returns the full 64-bit target and both RX protections");
    data.reset();
    std::array<std::byte, 1> byte{};
    expect(f.memory.unmap_range(source, 2 * page) && f.memory.fetch_code(target, byte) && byte[0] == std::byte{0x42} &&
               f.memory.probe_write(target - page, page) && !f.memory.probe_write(target, 1),
           "the text copy outlives its source and leaves the preceding data page writable");
}

void lifecycle_rpc_tests() {
    Fixture f;
    const auto reply = f.port();
    {
        constexpr auto page = GuestAddressSpace::kPageSize;
        std::vector<std::byte> request(100);
        put(request, 0, 0x80001513U);
        put(request, 4, static_cast<std::uint32_t>(request.size()));
        put(request, 8, f.context.task_self_port());
        put(request, 12, reply);
        put(request, 20, 4811);
        put(request, 24, 1);
        request[44] = std::byte{1};
        put(request, 56, 3 * page);
        put(request, 72, 0x01000001);
        put(request, 96, 1);

        for (std::size_t index = 0; index < kMachMsgMaxQueueDepth; ++index) {
            if (!f.context.enqueue_message(reply, std::vector<std::byte>(24))) break;
        }
        const auto mapping_count = f.memory.mappings().size();
        expect(f.send_request(request, reply, false) == kMachSendNoBuffer &&
                   f.memory.mappings().size() == mapping_count,
               "anonymous mach_vm_map RPC with a full reply queue leaves VM unchanged");
        while (f.context.pop_message(reply)) {}

        expect(f.send_request(request, reply, true) == 0 && f.word(base + 4) == 44 &&
                   f.word(base + 20) == 4911 && f.word(base + 32) == 0,
               "mach_vm_map RPC returns a successful 64-bit address reply");
        const auto address = f.word(base + 36) | (std::uint64_t{f.word(base + 40)} << 32);
        expect(address == MachContext::kVmAnywhereBase && f.memory.probe_mapped(address, 3 * page) &&
                   f.memory.protect_range(address, page, Protection::read).error == VmError::protection &&
                   f.call(kMachTrapVmDeallocate, {f.context.task_self_port(), address + page, page}) == 0 &&
                   f.memory.probe_mapped(address, page) && !f.memory.probe_mapped(address + page, page) &&
                   f.memory.probe_mapped(address + 2 * page, page),
               "PROT_NONE guard maximum is preserved when mach_vm_deallocate carves a hole");
    }
    const auto adjust = [&](std::uint32_t name, std::uint32_t right, std::uint32_t delta, bool receive = true) {
        auto bytes = f.request(reply, 3208, name, right);
        bytes.resize(44);
        put(bytes, 4, 44);
        put(bytes, 40, delta);
        return f.send_request(bytes, reply, receive);
    };

    auto malformed = f.request(reply, 3204, kMachPortRightReceive);
    malformed[28] = std::byte{0};
    expect(f.send_request(malformed, reply, true) == 0 && f.word(base + 4) == 36 && f.word(base + 20) == 3304 &&
               f.word(base + 32) == static_cast<std::uint32_t>(-304) &&
               f.rpc(reply, 3204, kMachPortRightSend) == 0 && f.word(base + 32) == kMachKernInvalidValue,
           "allocation RPC validates NDR and right type before reserving a name");
    expect(f.rpc(reply, 3204, kMachPortRightDeadName, 0, false) == 0 &&
               f.context.receive_message(reply, f.memory, base, 36) == kMachRcvTooLarge &&
               f.context.receive_message(reply, f.memory, base, 40) == 0 && f.word(base + 20) == 3304 &&
               f.word(base + 32) == 0 && f.word(base + 36) == reply + 1,
           "allocation returns one stable name across a receive retry");
    const auto dead = f.word(base + 36);
    expect(adjust(dead, kMachPortRightDeadName, 2) == 0 && f.word(base + 20) == 3308 && f.word(base + 32) == 0 &&
               f.context.port_refs(dead, kMachPortRightDeadName).value == 3 &&
               f.rpc(reply, 3206, dead) == 0 && f.word(base + 20) == 3306 && f.word(base + 32) == 0 &&
               f.context.port_refs(dead, kMachPortRightDeadName).value == 2,
           "reference mutation and deallocation operate on the same rights as their traps");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) {
        expect(f.context.enqueue_message(reply, std::vector<std::byte>(24)), "lifecycle RPC reply queue fills");
    }
    expect(f.rpc(reply, 3204, kMachPortRightPortSet, false) == kMachSendNoBuffer &&
               f.rpc(reply, 3206, dead, 0, false) == kMachSendNoBuffer &&
               adjust(dead, kMachPortRightDeadName, 0xfffffffeU, false) == kMachSendNoBuffer &&
               f.context.port_refs(dead, kMachPortRightDeadName).value == 2,
           "a full reply queue prevents allocation and reference side effects");
    while (f.context.pop_message(reply)) {}
    expect(f.rpc(reply, 3204, kMachPortRightPortSet) == 0 && f.word(base + 36) == dead + 1 &&
               f.context.is_port_set(dead + 1) && adjust(dead, kMachPortRightDeadName, 0xfffffffeU) == 0 &&
               f.word(base + 32) == 0 && !f.context.port_type(dead),
           "freed reply space permits allocation and signed reference removal");
    expect(adjust(reply, kMachPortRightReceive, 0xffffffffU, false) == 0 && !f.context.port_type(reply) &&
               f.context.queued_message_count(reply) == 0,
           "removing the RPC reply endpoint also discards its staged response");
}

void destruct_tests() {
    Fixture f;
    const auto task = f.context.task_self_port();
    const auto port = f.port(true), reply = f.port();
    const auto set = f.context.allocate_port(kMachPortRightPortSet).value;
    expect(f.context.insert_port_member(port, set) == 0 &&
               f.context.insert_port_right(port, port, kMachMsgTypeCopySend) == 0 &&
               f.context.send_local_message(message(port, 19), true) == 0,
           "destruct fixture starts with a queued message, membership and two send references");
    expect(f.call(-25, {0xbeef, port, 0, 0}) == kMachSendInvalidDest &&
               f.call(-25, {task, 0, 0, 0}) == kMachKernInvalidName &&
               f.call(-25, {task, kMachPortDead, 0, 0}) == kMachKernInvalidName &&
               f.call(-25, {task, set, 0, 0}) == kMachKernInvalidRight &&
               f.call(-25, {task, reply, 0xffffffffU, 0}) == kMachKernInvalidRight &&
               f.call(-25, {task, port, 1, 0}) == kMachKernInvalidValue &&
               f.call(-25, {task, port, 0xfffffffdU, 0}) == kMachKernInvalidValue &&
               f.context.port_refs(port, kMachPortRightSend).value == 2 && f.context.queued_message_count(port) == 1,
           "invalid destruct requests preserve the receive right, queue and send references");
    expect(f.call(-25, {(1ULL << 40) | task, (1ULL << 40) | port, (1ULL << 40) | 0xffffffffU, 0x1122334455667788ULL}) == 0 &&
               f.context.port_refs(port, kMachPortRightDeadName).value == 1 &&
               f.context.receive_message(set, f.memory, base, 32) == kMachRcvTimedOut &&
               f.context.queued_message_count(port) == 0,
           "unguarded destruct applies the signed low-word delta before detaching and closing the endpoint");

    const auto remote = f.port(true);
    auto request = f.request(reply, 3232, remote, 0xffffffffU);
    request.resize(48);
    put(request, 4, 48);
    put(request, 40, 0x11223344);
    put(request, 44, 0x55667788);
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) {
        expect(f.context.enqueue_message(reply, std::vector<std::byte>(24)), "destruct RPC reply queue fills");
    }
    expect(f.send_request(request, reply, false) == kMachSendNoBuffer && f.context.is_receive_port(remote) &&
               f.context.port_refs(remote, kMachPortRightSend).value == 1,
           "destruct RPC needs reply space before reducing references or destroying receive");
    while (f.context.pop_message(reply)) {}
    expect(f.send_request(request, reply, true) == 0 && f.word(base + 20) == 3332 && f.word(base + 32) == 0 &&
               !f.context.port_type(remote), "destruct RPC removes the name when the delta consumes its last send reference");
    put(request, 32, reply);
    put(request, 36, 0);
    expect(f.send_request(request, reply, false) == 0 && !f.context.port_type(reply),
           "destruct RPC can close its own reply endpoint and discard the response");
}

void extract_right_tests() {
    Fixture f;
    const auto service = f.port(), endpoint = f.port(true);
    const auto extract = [&](std::uint32_t name, std::uint32_t type, bool receive = true) {
        return f.rpc(service, 3215, name, type, receive);
    };
    expect(extract(endpoint, 0) == 0 && f.word(base + 32) == kMachKernInvalidValue &&
               extract(kMachPortDead, kMachMsgTypeCopySend) == 0 && f.word(base + 32) == kMachKernInvalidRight &&
               extract(endpoint, kMachMsgTypeMoveSendOnce) == 0 && f.word(base + 32) == kMachKernInvalidRight,
           "extract_right returns simple MIG errors for invalid names and dispositions");

    expect(extract(endpoint, kMachMsgTypeMoveSend, false) == 0 &&
               f.context.port_refs(endpoint, kMachPortRightSend).value == 0 && !f.context.pop_message(service) &&
               f.context.peek_port_message(service, 0).size == 52 &&
               f.context.receive_message(service, f.memory, base, 36) == kMachRcvTooLarge &&
               f.context.receive_message(service, f.memory, fault, 40) == kMachRcvInvalidData &&
               f.context.port_refs(endpoint, kMachPortRightSend).value == 0 &&
               f.context.receive_message(service, f.memory, base, 40) == 0 && f.word(base + 20) == 3315 &&
               f.word(base) == (kMachMsgBitsComplex | (18U << 8)) && f.word(base + 24) == 1 &&
               f.word(base + 28) == endpoint && f.word(base + 36) == (17U << 16) &&
               f.context.port_refs(endpoint, kMachPortRightSend).value == 1,
           "a moved send right leaves its name at enqueue and returns through a descriptor after successful copyout");
    expect(extract(endpoint, kMachMsgTypeCopySend) == 0 && f.word(base + 28) == endpoint &&
               f.context.port_refs(endpoint, kMachPortRightSend).value == 2 &&
               extract(endpoint, kMachMsgTypeMakeSend) == 0 && f.context.port_refs(endpoint, kMachPortRightSend).value == 3,
           "copied and made send rights coalesce with the original local name");

    expect(extract(endpoint, kMachMsgTypeMakeSendOnce, false) == 0 && !f.context.port_type(endpoint + 1) &&
               f.context.receive_message(service, f.memory, base, 40) == 0 && f.word(base + 36) == (18U << 16),
           "an extracted send-once right becomes visible only when the descriptor is received");
    const auto once = f.word(base + 28);
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) {
        expect(f.context.enqueue_message(service, std::vector<std::byte>(24)), "extract_right reply queue fills");
    }
    expect(extract(once, kMachMsgTypeMoveSendOnce, false) == kMachSendNoBuffer && f.context.port_type(once).value == (1U << 18),
           "full reply queue preserves the original send-once name");
    while (f.context.pop_message(service)) {}
    expect(extract(once, kMachMsgTypeMoveSendOnce) == 0 && !f.context.port_type(once) &&
               f.context.send_local_message(message(f.word(base + 28), 18), true) == 0 &&
               f.context.receive_message(endpoint, f.memory, base, 32) == 0,
           "the moved send-once descriptor returns a distinct one-use name that routes to the same endpoint");
    expect(extract(endpoint, kMachMsgTypeCopySend, false) == 0 && f.context.destroy_port(endpoint) == 0 &&
               f.context.receive_message(service, f.memory, base, 40) == 0 && f.word(base + 28) == kMachPortDead,
           "an extracted right whose endpoint dies in transit copies out as MACH_PORT_DEAD");
}

void port_set_tests() {
    Fixture f;
    const auto task = f.context.task_self_port();
    const auto one = f.port(true), two = f.port(true), reply = f.port();
    const auto first = f.context.allocate_port(kMachPortRightPortSet).value;
    const auto second = f.context.allocate_port(kMachPortRightPortSet).value;
    const auto dead = f.context.allocate_port(kMachPortRightDeadName).value;
    expect(f.call(-22, {0xdead, one, first}) == kMachSendInvalidDest &&
               f.call(-22, {task, 0, first}) == kMachKernInvalidRight &&
               f.call(-22, {task, one, 0}) == kMachKernInvalidRight &&
               f.call(-20, {task, one, kMachPortDead}) == kMachKernInvalidRight &&
               f.call(-23, {task, kMachPortDead, second}) == kMachKernInvalidRight,
           "membership traps validate task and pseudo-names before mutation");
    expect(f.call(-22, {task, 0xdead, first}) == kMachKernInvalidName &&
               f.call(-22, {task, dead, first}) == kMachKernInvalidRight &&
               f.call(-22, {task, one, two}) == kMachKernInvalidRight &&
               f.call(-22, {task, dead, 0xdead}) == kMachKernInvalidName &&
               f.call(-22, {task, task, first}) == kMachKernInvalidRight &&
               f.call(-23, {task, first, second}) == kMachKernInvalidRight,
           "membership resolves both live names before checking receive and set types");
    expect(f.call(-20, {task, one, 0}) == kMachKernNotInSet &&
               f.call(-23, {task, one, first}) == kMachKernNotInSet &&
               f.call(-22, {(1ULL << 40) | task, (1ULL << 40) | one, (1ULL << 40) | first}) == 0 &&
               f.call(-22, {task, one, first}) == kMachKernAlreadyInSet &&
               f.call(-22, {task, one, second}) == 0,
           "low-word membership ABI supports multiple sets and reports duplicate or absent links");
    expect(f.context.send_local_message(message(one, 19), true) == 0 &&
               f.context.receive_message(first, f.memory, base, 32) == 0 && f.word(base + 12) == one &&
               f.context.receive_message(second, f.memory, base, 32) == kMachRcvTimedOut,
           "sets share the underlying queue and receive headers identify the member port");
    expect(f.call(-23, {task, one, first}) == 0 && f.context.send_local_message(message(one, 19), true) == 0 &&
               f.context.receive_message(first, f.memory, base, 32) == kMachRcvTimedOut &&
               f.context.receive_message(second, f.memory, base, 32) == 0,
           "extract removes only the named membership without destroying the queue");
    expect(f.call(-22, {task, one, first}) == 0 && f.call(-20, {task, one, first}) == 0 &&
               f.call(-23, {task, one, second}) == kMachKernNotInSet &&
               f.call(-20, {task, one, second}) == 0 &&
               f.call(-23, {task, one, first}) == kMachKernNotInSet,
           "move to an existing or new set removes all other memberships");
    expect(f.call(-20, {task, one, 0}) == 0 && f.call(-20, {task, one, 0}) == kMachKernNotInSet,
           "move to null detaches all memberships exactly once");
    expect(f.context.send_local_message(message(one, 19), true) == 0 &&
               f.context.insert_port_member(one, first) == 0 && f.context.insert_port_member(two, first) == 0 &&
               f.context.send_local_message(message(one, 19), true) == 0 &&
               f.context.send_local_message(message(two, 19), true) == 0 &&
               f.context.send_local_message(message(two, 19), true) == 0,
           "adding a member exposes messages queued before insertion");
    expect(f.context.receive_message(first, f.memory, base, 32) == 0 && f.word(base + 12) == two &&
               f.context.receive_message(first, f.memory, base, 32) == 0 && f.word(base + 12) == one &&
               f.context.receive_message(first, f.memory, base, 32) == 0 && f.word(base + 12) == two &&
               f.context.receive_message(first, f.memory, base, 32) == 0 && f.word(base + 12) == one,
           "set receives rotate ready members and wrap without starving a busy higher name");
    expect(f.context.send_local_message(message(one, 19), true) == 0 &&
               f.context.receive_message(one, f.memory, base, 32) == 0 &&
               f.context.receive_message(first, f.memory, base, 32) == kMachRcvTimedOut,
           "direct receive remains available on a member and cannot duplicate delivery");

    expect(f.context.send_local_message(message(two, 19, reply, 21), true) == 0 &&
               f.context.receive_message(first, f.memory, base, 24) == kMachRcvTooLarge &&
               f.context.receive_message(first, f.memory, fault, 32) == kMachRcvInvalidData &&
               f.context.queued_message_count(two) == 1 && f.context.port_refs(reply, 0).value == 0,
           "short and unmapped set receives retain the message and unpublished reply right");
    expect(static_cast<bool>(f.memory.map_backed(fault, f.memory.kPageSize, Protection::read | Protection::write,
                                                Protection::read | Protection::write, std::make_shared<FailedCopyout>(), 0)),
           "late set-receive copyout failure maps");
    expect(f.context.receive_message(first, f.memory, fault, 32) == kMachRcvInvalidData &&
               f.context.receive_message(first, f.memory, base, 32) == 0 && f.word(base + 12) == two &&
               f.context.port_type(f.word(base + 8)).value == 0x40000,
           "retry through a set publishes a one-use reply capability only after copyout");
    const auto once = f.word(base + 8);
    expect(f.context.insert_port_member(once, second) == kMachKernInvalidRight &&
               f.context.send_local_message(message(once, 18), true) == 0 &&
               f.context.receive_message(reply, f.memory, base, 32) == 0,
           "set-delivered send-once replies route correctly and cannot be set members");
    expect(f.context.send_local_message(message(one, 19), true) == 0 && f.context.destroy_port(first) == 0 &&
               f.context.move_port_member(one, 0) == kMachKernNotInSet &&
               f.context.receive_message(one, f.memory, base, 32) == 0 &&
               f.context.receive_message(first, f.memory, base, 32) == kMachRcvInvalidName,
           "destroying a set detaches members while preserving their messages and rights");
    expect(f.context.insert_port_member(one, second) == 0 && f.context.mod_port_refs(one, 1, -1) == 0 &&
               f.context.port_type(one).value == 0x100000 &&
               f.context.receive_message(second, f.memory, base, 32) == kMachRcvTimedOut &&
               f.context.insert_port_member(two, second) == 0 && f.context.deallocate_port(second) == 0 &&
               f.context.move_port_member(two, 0) == kMachKernNotInSet,
           "receive removal and set deallocation clear memberships without stale links");

    Fixture grants;
    const auto receiver = grants.port();
    const auto set = grants.context.allocate_port(kMachPortRightPortSet).value;
    const auto semaphore = grants.context.allocate_semaphore(0);
    expect(semaphore && grants.context.insert_port_member(receiver, set) == 0 &&
               grants.context.enqueue_clock_reply(receiver, std::vector<std::byte>(40), 0) &&
               grants.context.enqueue_semaphore_reply(receiver, std::vector<std::byte>(40), *semaphore) &&
               grants.context.receive_message(set, grants.memory, fault, 40) == kMachRcvInvalidData &&
               !grants.context.has_clock_send_right(MachContext::kSystemClockPort) &&
               grants.context.receive_message(set, grants.memory, base, 40) == 0 &&
               grants.context.has_clock_send_right(MachContext::kSystemClockPort) &&
               grants.context.semaphore_status(*semaphore) == kMachKernInvalidName &&
               grants.context.receive_message(set, grants.memory, base, 40) == 0 && grants.context.semaphore_status(*semaphore) == 0,
           "set receives publish server-issued clock and semaphore grants through their member queues");
}

void port_set_capacity_tests() {
    Fixture f;
    std::array<std::uint32_t, 65> sets{}, members{};
    for (auto& set : sets) set = f.context.allocate_port(kMachPortRightPortSet).value;
    for (auto& member : members) member = f.port();
    for (std::size_t i = 0; i < 64; ++i) {
        for (std::size_t j = 0; j < 64; ++j) {
            if (f.context.insert_port_member(members[i], sets[j]) != 0) { expect(false, "membership capacity fills"); return; }
        }
    }
    expect(f.context.insert_port_member(members[64], sets[64]) == kMachKernResourceShortage &&
               f.context.insert_port_member(members[0], sets[0]) == kMachKernAlreadyInSet &&
               f.context.move_port_member(members[0], sets[64]) == 0 &&
               f.context.extract_port_member(members[0], sets[0]) == kMachKernNotInSet &&
               f.context.insert_port_member(members[64], sets[64]) == 0,
           "the membership cap rejects growth but permits atomic replacement and reclaims removed links");
    expect(f.context.mod_port_refs(sets[1], kMachPortRightPortSet, -1) == 0,
           "typed set-right removal detaches all of its members");
    for (std::size_t i = 1; i < 64; ++i) expect(f.context.extract_port_member(members[i], sets[1]) == kMachKernInvalidName,
                                               "removed set names are invalid for every former member");
    for (const auto set : sets) if (f.context.is_port_set(set)) expect(f.context.destroy_port(set) == 0, "capacity set cleanup");
    const auto replacement = f.context.allocate_port(kMachPortRightPortSet).value;
    for (const auto member : members) expect(f.context.insert_port_member(member, replacement) == 0, "set destruction reclaims membership capacity");
    for (const auto member : members) expect(f.context.destroy_port(member) == 0, "receive destruction reclaims membership capacity");
}

void port_set_rpc_tests() {
    Fixture f;
    const auto reply = f.port(), member = f.port(true);
    const auto first = f.context.allocate_port(kMachPortRightPortSet).value;
    const auto second = f.context.allocate_port(kMachPortRightPortSet).value;
    const auto response = [&](std::uint32_t id, std::uint32_t code) {
        return f.word(base) == (18U << 8) && f.word(base + 4) == 36 && f.word(base + 8) == 0 &&
               f.word(base + 12) == reply && f.word(base + 16) == 0 && f.word(base + 20) == id + 100 &&
               f.word(base + 24) == 0 && f.word(base + 28) == 1 && f.word(base + 32) == code;
    };
    auto malformed = f.request(reply, 3226, member, first);
    malformed[28] = std::byte{0};
    expect(f.send_request(malformed, reply, true) == 0 && response(3226, static_cast<std::uint32_t>(-304)),
           "invalid membership RPC NDR returns MIG_BAD_ARGUMENTS");
    malformed.resize(36);
    put(malformed, 4, 36);
    malformed[28] = std::byte{1};
    expect(f.send_request(malformed, reply, true) == 0 && response(3226, static_cast<std::uint32_t>(-304)) &&
               f.context.extract_port_member(member, first) == kMachKernNotInSet,
           "missing membership RPC arguments leave the set unchanged");
    expect(f.rpc(reply, 3226, member, first) == 0 && response(3226, 0) &&
               f.rpc(reply, 3226, member, first) == 0 && response(3226, kMachKernAlreadyInSet) &&
               f.rpc(reply, 3226, member, second) == 0 && response(3226, 0),
           "insert RPC uses the same multi-membership and duplicate rules as the trap");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) {
        expect(f.context.enqueue_message(reply, std::vector<std::byte>(24)), "membership RPC reply queue fills");
    }
    expect(f.rpc(reply, 3212, member, 0, false) == kMachSendNoBuffer &&
               f.rpc(reply, 3227, member, first, false) == kMachSendNoBuffer &&
               f.context.insert_port_member(member, first) == kMachKernAlreadyInSet &&
               f.context.insert_port_member(member, second) == kMachKernAlreadyInSet,
           "a full reply queue prevents membership mutation");
    while (f.context.pop_message(reply)) {}
    expect(f.send_request(f.request(reply, 3212, member, second), reply, true, 24) == kMachRcvTooLarge &&
               f.context.extract_port_member(member, first) == kMachKernNotInSet &&
               f.context.receive_message(reply, f.memory, base, 36) == 0 && response(3212, 0),
           "move RPC commits once and its staged result survives a short receive");
    expect(f.rpc(reply, 3227, member, second) == 0 && response(3227, 0) &&
               f.rpc(reply, 3227, member, second) == 0 && response(3227, kMachKernNotInSet),
           "extract RPC returns success and then KERN_NOT_IN_SET");
}

void receive_wait_tests() {
    Fixture f;
    const auto main = f.context.main_thread_identity();
    const auto worker = f.context.allocate_worker_thread_identity().value();
    const auto member = f.port(true), reply = f.port();
    const auto set = f.context.allocate_port(kMachPortRightPortSet).value;
    struct Clock final : DarwinHostServices {
        std::uint64_t now = 1;
        HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
        HostMonotonicTimeResult monotonic_time() override { return {now, 0}; }
    } clock;
    const auto park = [&](MachThreadIdentity thread, std::uint32_t name, std::uint64_t output, std::uint64_t size,
                          std::uint64_t timeout = 0, std::uint32_t options = 0) {
        CpuState state{};
        state.x[0] = output;
        state.x[1] = kMachRcvMsg | options | (timeout != 0 ? kMachRcvTimeout : 0);
        state.x[3] = size;
        state.x[4] = name;
        state.x[5] = timeout;
        state.x[16] = static_cast<std::uint32_t>(kMachTrapMessage);
        return dispatch_mach_trap(state, f.memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none},
                                  f.context, &thread, &clock, true).blocked;
    };
    const auto complete = [&](MachThreadIdentity thread) -> std::optional<std::uint32_t> {
        const auto completed = f.context.take_wait_completion(thread, &f.memory);
        return completed ? completed->result : std::nullopt;
    };
    expect(park(main, set, fault, 32) && f.context.send_local_message(message(member, 19, reply, 21), true) == 0 &&
               !f.context.wait_continuation(main)->result && f.context.insert_port_member(member, set) == 0 &&
               f.context.wait_continuation(main)->result == 0,
           "adding a queued endpoint wakes a blocked set receiver");
    expect(park(worker, member, base, 32) && !f.context.interrupt_wait(main) &&
               f.context.receive_message(member, f.memory, base, 32) == kMachRcvTimedOut &&
               !f.context.pop_message(member) && !f.context.port_type(set + 1) &&
               f.context.queued_message_count(member) == 1 &&
               complete(main) == kMachRcvInvalidData && !f.context.port_type(set + 1) &&
               complete(worker) == kMachMsgSuccess && f.word(base + 12) == member &&
               f.context.port_type(f.word(base + 8)).value == (1U << 18),
           "a reserved message cannot be stolen and a fault hands it to the next waiter without publishing its right early");
    expect(park(main, set, base, 32, 0, kMachRcvLarge | kMachRcvLargeIdentity | kMachRcvTrailerSeqno) &&
               park(worker, member, base, 44, 0, kMachRcvTrailerSeqno) &&
               f.context.send_local_message(message(member, 19), true) == 0 &&
               !f.context.wait_continuation(worker)->result && complete(main) == kMachRcvTooLarge &&
               f.word(base + 4) == 32 && f.word(base + 12) == member && complete(worker) == kMachMsgSuccess &&
               f.word(base + 32) == 0 && f.word(base + 36) == 12 && f.word(base + 40) == 1,
           "a parked large receive reports size and identity, then hands the message to the next waiter with its original sequence");
    expect(park(main, set, base, 32) && f.context.interrupt_wait(main) && !f.context.interrupt_wait(main) &&
               complete(main) == kMachRcvInterrupted && !complete(main),
           "interrupting a pending receive produces a one-shot Mach status");
    expect(park(main, member, base, 32) && park(worker, set, base, 32) &&
               f.context.send_local_message(message(member, 19), true) == 0 && f.context.discard_wait(main) &&
               complete(worker) == kMachMsgSuccess,
           "discarding a ready waiter releases its reservation to a sibling");
    expect(park(main, member, base, 32, (1ULL << 40) | 2) && f.context.next_wait_deadline() == 2'000'001,
           "positive receive timeouts use the ABI's low 32 bits in milliseconds");
    f.context.expire_waits(2'000'000);
    expect(!complete(main) && f.context.send_local_message(message(member, 19), true) == 0,
           "one tick before expiry the receive is still pending and can reserve a message");
    clock.now = 2'000'001;
    f.context.expire_waits(clock.now);
    expect(!f.context.next_wait_deadline() && complete(main) == kMachMsgSuccess,
           "an already assigned message wins over later expiry");
    expect(park(main, set, base, 32, 1) && f.context.next_wait_deadline() == 3'000'001,
           "a finite receive can park on a set");
    clock.now = 3'000'001;
    f.context.expire_waits(clock.now);
    expect(f.context.send_local_message(message(member, 19), true) == 0 && complete(main) == kMachRcvTimedOut &&
               f.context.receive_message(set, f.memory, base, 32) == kMachMsgSuccess,
           "a message queued after expiry remains available to the next receive");
    expect(park(main, set, base, 32) && f.context.send_local_message(message(member, 19), true) == 0 &&
               f.context.destroy_port(set) == 0 && complete(main) == kMachMsgSuccess,
           "a reservation survives destruction of the set used to select it");
    const auto packed_set = f.context.allocate_port(kMachPortRightPortSet).value;
    CpuState packed{};
    packed.x[0] = base;
    packed.x[1] = kMachRcvMsg | kMachRcvTimeout | kMachRcvTrailerSeqno;
    packed.x[4] = reply; // The receive name comes from x5, regardless of x4.
    packed.x[5] = std::uint64_t{packed_set} << 32;
    packed.x[6] = (1ULL << 40) | 44;
    packed.x[7] = (1ULL << 40) | 2;
    packed.x[16] = static_cast<std::uint32_t>(kMachTrapMessage2);
    expect(f.context.insert_port_member(member, packed_set) == 0 &&
               dispatch_mach_trap(packed, f.memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none},
                                  f.context, &main, &clock, true).blocked && f.context.next_wait_deadline() == 5'000'001 &&
               f.context.send_local_message(message(member, 19), true) == 0 && complete(main) == kMachMsgSuccess &&
               f.word(base + 12) == member && f.word(base + 36) == 12,
           "packed receives preserve the set, output capacity and trailer across a wakeup and use a low-word timeout");
    constexpr auto vector_address = base + 64, saved_output = base + 128;
    std::array<std::byte, 24> vector{};
    put(vector, 8, static_cast<std::uint32_t>(saved_output));
    put(vector, 12, static_cast<std::uint32_t>(saved_output >> 32));
    put(vector, 20, 40);
    packed.x[0] = vector_address;
    packed.x[1] = (1ULL << 32) | kMachRcvMsg;
    packed.x[6] = 1;
    expect(f.memory.write(vector_address, vector) &&
               dispatch_mach_trap(packed, f.memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none},
                                  f.context, &main, &clock, true).blocked,
           "a vector receive can park on a set with a separate output address");
    vector.fill(std::byte{0});
    expect(f.memory.write(vector_address, vector) && f.context.send_local_message(message(member, 19), true) == 0 &&
               complete(main) == kMachMsgSuccess && f.word(saved_output + 12) == member && f.word(saved_output + 36) == 8 &&
               f.word(vector_address + 4) == 0,
           "a parked vector receive uses the original buffer and capacity after the descriptor changes");
    const auto empty = f.context.allocate_port(kMachPortRightPortSet).value;
    expect(park(main, empty, base, 32) && park(worker, member, base, 32) &&
               f.context.send_local_message(message(member, 19), true) == 0 && f.context.destroy_port(member) == 0 &&
               f.context.destroy_port(empty) == 0 && complete(worker) == kMachRcvPortDied && complete(main) == kMachRcvPortDied,
           "destroying a receiving endpoint or an empty set completes affected waits with MACH_RCV_PORT_DIED");
}

void send_wait_tests() {
    Fixture f;
    const auto main = f.context.main_thread_identity();
    const auto worker = f.context.allocate_worker_thread_identity().value();
    const auto dest = f.port(true, 1), reply = f.port(true);
    struct Clock final : DarwinHostServices {
        std::uint64_t now = 1;
        HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
        HostMonotonicTimeResult monotonic_time() override { return {now, 0}; }
    } clock;
    const auto send = [&](MachThreadIdentity thread, std::vector<std::byte> bytes, std::uint32_t id,
                          bool timed = false, std::uint64_t timeout = 0) {
        put(bytes, 20, id);
        expect(static_cast<bool>(f.memory.write(base, bytes)), "cooperative send buffer writes");
        CpuState state{};
        state.x[0] = base;
        state.x[1] = kMachSendMsg | (timed ? kMachSendTimeout : 0);
        state.x[2] = bytes.size();
        state.x[5] = timeout;
        state.x[16] = static_cast<std::uint32_t>(kMachTrapMessage);
        const auto dispatch = dispatch_mach_trap(state, f.memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none},
                                                f.context, &thread, &clock, true);
        expect(static_cast<bool>(dispatch), "cooperative send trap dispatches");
        return dispatch.blocked ? std::nullopt : std::optional{static_cast<std::uint32_t>(state.x[0])};
    };
    const auto result = [&](MachThreadIdentity thread) -> std::optional<std::uint32_t> {
        const auto completed = f.context.take_wait_completion(thread);
        return completed ? completed->result : std::nullopt;
    };
    const auto receive = [&] { return f.context.receive_message(dest, f.memory, base, 32); };
    expect(send(main, message(dest, 19), 100) == 0 &&
               send(main, message(dest, 19, reply, 17), 101, true) == kMachSendTimedOut &&
               !send(main, message(dest, 19, reply, 17), 101, true, (1ULL << 40) | 2) &&
               !send(worker, message(dest, 19), 102) && f.context.next_wait_deadline() == 2'000'001,
           "a full queue polls or parks according to the timeout and preserves the original input");
    expect(f.context.port_refs(reply, 0).value == 1 && f.context.receive_message(dest, f.memory, fault, 32) == kMachRcvInvalidData &&
               !result(main) && !result(worker) && receive() == 0 && f.word(base + 20) == 100 && !result(worker) &&
               f.context.port_refs(reply, 0).value == 0 && send(worker, message(dest, 19), 105, true) == kMachSendTimedOut,
           "only successful copyout frees space and the oldest waiter takes it before a new sender");
    clock.now = 2'000'001;
    f.context.expire_waits(clock.now);
    expect(result(main) == 0 && receive() == 0 && f.word(base + 20) == 101 && f.word(base + 8) == reply &&
               result(worker) == 0 && receive() == 0 && f.word(base + 20) == 102 && !f.context.next_wait_deadline(),
           "woken sends commit once with snapshotted bytes and keep FIFO order across guest threads");

    expect(f.context.set_port_queue_limit(dest, 0) == 0 && !send(main, message(dest, 19, reply, 17), 103, true, 1) &&
               !send(worker, message(dest, 19, reply, 17), 104) && f.context.interrupt_wait(worker) &&
               result(worker) == kMachSendInterrupted, "send interruption completes a waiter without a queue slot");
    clock.now += 1'000'000;
    f.context.expire_waits(clock.now);
    expect(result(main) == kMachSendTimedOut && f.context.port_refs(reply, 0).value == 1 && !f.context.queued_message_count(dest),
           "expiry and interruption leave send rights and the queue unchanged");
    expect(!send(main, message(dest, 19), 106) && f.context.discard_wait(main) &&
               !send(worker, message(dest, 19), 107) && f.context.set_port_queue_limit(dest, 1) == 0 &&
               result(worker) == 0 && receive() == 0 && f.word(base + 20) == 107,
           "increasing a queue limit wakes a live sender and skips discarded waits");
    expect(send(main, message(dest, 19), 108) == 0 && !send(worker, message(dest, 19), 109) &&
               f.context.destroy_port(dest) == 0 && result(worker) == kMachSendInvalidDest,
            "receive-right teardown wakes a waiting sender with MACH_SEND_INVALID_DEST");

    const auto ool_dest = f.port(true, 1);
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto source = base + 4 * page;
    constexpr auto rw = Protection::read | Protection::write;
    std::vector<std::byte> ool(60);
    put(ool, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMoveSend << 8));
    put(ool, 4, static_cast<std::uint32_t>(ool.size()));
    put(ool, 8, ool_dest);
    put(ool, 12, reply);
    put(ool, 24, 2);
    for (std::uint32_t i = 0; i < 2; ++i) {
        const auto descriptor = 28 + i * 16;
        const auto address = source + i * page;
        put(ool, descriptor, static_cast<std::uint32_t>(address));
        put(ool, descriptor + 4, static_cast<std::uint32_t>(address >> 32));
        put(ool, descriptor + 8, 0x01000101U);
        put(ool, descriptor + 12, 4);
    }
    std::array<std::byte, 4> payload{};
    put(payload, 0, 0x11223344);
    expect(f.memory.map(source, 2 * page, rw) && f.memory.write(source, payload) && f.memory.write(source + page, payload) &&
               send(main, message(ool_dest, 19), 112) == 0 && !send(worker, ool, 113) &&
               f.memory.probe_mapped(source, 2 * page), "parked OOL send retains both source pages and its move right");
    expect(f.memory.unmap_range(source + page, page) && f.memory.map(source + page, page, rw) &&
               f.context.receive_message(ool_dest, f.memory, base, 32) == 0 && result(worker) == kMachSendInvalidMemory &&
               f.memory.probe_mapped(source, 2 * page) && f.context.port_refs(reply, kMachPortRightSend).value == 1 &&
               f.context.queued_message_count(ool_dest) == 0,
           "replacing one source page before admission leaves both pages and the move right intact");

    expect(f.memory.write(source + page, payload) && send(main, message(ool_dest, 19), 114) == 0 &&
               !send(worker, ool, 115), "retry captures the current source allocations");
    expect(f.memory.protect_range(source + page, page, Protection::read) &&
               f.context.receive_message(ool_dest, f.memory, base, 32) == 0 && result(worker) == 0 &&
               !f.memory.probe_mapped(source, 1) && !f.memory.probe_mapped(source + page, 1) &&
               f.context.port_refs(reply, kMachPortRightSend).value == 0,
           "permission changes preserve allocation identity and allow the deferred send to commit");
    expect(f.context.receive_message(ool_dest, f.memory, base, ool.size()) == 0 &&
               f.word(base + 20) == 115 && f.word(base + 8) == reply, "admitted OOL send delivers its original record");
    for (std::uint64_t offset : {28U, 44U}) {
        const auto address = f.word(base + offset) | (std::uint64_t{f.word(base + offset + 4)} << 32);
        expect(address != 0 && f.word(address) == 0x11223344 && f.memory.unmap(address, page),
               "deferred OOL send maps and delivers each snapshot");
    }

    const auto capped = f.port(true, kMachMsgMaxQueueDepth);
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) {
        expect(send(main, message(capped, 19), 110) == 0, "guest send fills the queue to the hard cap");
    }
    expect(send(main, message(capped, 17), 111, true) == kMachSendTimedOut &&
               send(main, message(capped, 17), 111, true, 1) == kMachSendNoBuffer &&
               !f.context.wait_continuation(main) && f.context.port_refs(capped, kMachPortRightSend).value == 1,
           "a capped queue distinguishes a timeout poll from a send requiring more resources");
}

void receive_report_tests() {
    Fixture f;
    const auto member = f.port(true), reply = f.port(), service = f.port();
    const auto set = f.context.allocate_port(kMachPortRightPortSet).value;
    std::array<std::byte, 48> marker;
    marker.fill(std::byte{0xa5});
    constexpr auto marked = 0xa5a5a5a5U;
    constexpr auto large = kMachRcvLarge | kMachRcvLargeIdentity;
    const auto receive = [&](std::uint32_t name, std::uint64_t address, std::uint64_t capacity, std::uint32_t options) {
        CpuState state{};
        state.x[0] = address;
        state.x[1] = kMachRcvMsg | options;
        state.x[3] = capacity;
        state.x[4] = name;
        state.x[16] = static_cast<std::uint32_t>(kMachTrapMessage);
        const auto result = dispatch_mach_trap(state, f.memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, f.context);
        expect(static_cast<bool>(result), "receive reporting trap dispatches");
        return state.x[0];
    };
    expect(f.context.insert_port_member(member, set) == 0 &&
               f.rpc(service, 3216, member, 0xffffffffU) == 0 && f.word(base + 20) == 3316 && f.word(base + 32) == 0 &&
               f.rpc(service, 3216, set, 81) == 0 && f.word(base + 32) == kMachKernInvalidRight &&
               f.context.send_local_message(message(member, 19, reply, 21), true) == 0,
           "set_seqno programs the receive endpoint and rejects the set name");
    expect(f.memory.write(base, marker) && receive(set, base, 7, large) == kMachRcvTooLarge &&
               f.word(base + 4) == marked && f.word(base + 12) == marked &&
               receive(set, base, 15, large) == kMachRcvTooLarge && f.word(base + 4) == 32 && f.word(base + 12) == marked &&
               receive(set, base, 16, large) == kMachRcvTooLarge && f.word(base + 12) == member &&
               f.word(base) == marked && f.word(base + 8) == marked && f.word(base + 16) == marked,
           "large reporting updates exactly the available fields at the 8- and 16-byte thresholds");
    expect(f.memory.write(base, marker) && receive(set, base, 32, kMachRcvLarge) == kMachRcvTooLarge &&
               f.word(base + 4) == 32 && f.word(base + 12) == marked &&
               receive(set, base, 16, kMachRcvLargeIdentity) == kMachRcvTooLarge && f.word(base + 12) == marked &&
               receive(set, fault, 16, large) == kMachRcvInvalidData &&
               f.context.queued_message_count(member) == 1 && !f.context.port_type(set + 1),
           "large reporting counts the minimum trailer, requires LARGE to report identity and retains an unpublished right");
    const auto edge = base + GuestAddressSpace::kPageSize - 8;
    expect(receive(set, edge, 16, large) == kMachRcvInvalidData && f.word(edge + 4) == 32,
           "identity copyout failure still attempts size copyout");
    expect(receive(set, base, 44, large | kMachRcvTrailerSeqno) == 0 && f.word(base + 4) == 32 &&
               f.word(base + 12) == member && f.word(base + 32) == 0 && f.word(base + 36) == 12 &&
               f.word(base + 40) == 0xffffffffU && f.context.port_type(f.word(base + 8)).value == (1U << 18),
           "retry through a set emits the endpoint sequence trailer and publishes the send-once right");
    expect(f.context.send_local_message(message(member, 19), true) == 0 &&
               receive(member, base, 44, kMachRcvTrailerSeqno) == 0 && f.word(base + 40) == 0 &&
               f.context.send_local_message(message(member, 19), true) == 0 && receive(member, base, 40, large) == 0 &&
               f.word(base + 32) == 0 && f.word(base + 36) == 8,
           "the port sequence wraps and large-only delivery includes a minimum-format trailer");
}

void port_peek_tests() {
    Fixture f;
    const auto member = f.port(true), reply = f.port(), service = f.port();
    const auto set = f.context.allocate_port(kMachPortRightPortSet).value;
    const auto peek = [&](std::uint32_t name, std::uint32_t sequence, std::uint32_t trailer,
                          std::uint32_t capacity, bool receive = true) {
        auto request = f.request(service, 3209, name, trailer);
        request.resize(48);
        put(request, 4, 48);
        put(request, 40, sequence);
        put(request, 44, capacity);
        return f.send_request(request, service, receive);
    };
    auto second = message(member, 19);
    put(second, 20, 0x5678);
    expect(peek(member, 0, 0, 8) == 0 && f.word(base + 32) == kMachKernFailure &&
               peek(set, 0, 0, 8) == 0 && f.word(base + 32) == kMachKernInvalidRight &&
               peek(member, 0, kMachRcvTrailerSeqno, 11) == 0 && f.word(base + 32) == kMachKernInvalidValue &&
               peek(member, 0, kMachRcvTrailerContext, 68) == 0 && f.word(base + 32) == kMachKernInvalidValue,
           "peek returns simple MIG errors for empty queues, set rights and unsupported or undersized trailers");
    expect(f.rpc(service, 3216, member, 70) == 0 && f.word(base + 32) == 0 &&
               f.context.send_local_message(message(member, 19, reply, 21), true) == 0 &&
               f.context.send_local_message(std::move(second), true) == 0 &&
               peek(member, 0, 0, 8) == 0 && f.word(base + 4) == 60 && f.word(base + 20) == 3309 &&
               f.word(base + 32) == 0 && f.word(base + 36) == 70 && f.word(base + 40) == 40 &&
               f.word(base + 44) == 0x1234 && f.word(base + 48) == 8 && f.word(base + 56) == 8,
           "head peek reports the original minimum trailer and the LP64 kernel message size");
    expect(peek(member, 71, kMachRcvTrailerSeqno, 0xffffffffU, false) == 0 &&
               f.context.queued_message_count(member) == 2 && !f.context.port_type(set + 1) &&
               f.context.receive_message(member, f.memory, base, 44, kMachRcvTrailerSeqno) == 0 &&
               f.word(base + 40) == 70 && f.context.set_port_sequence(member, 100) == 0 &&
               f.context.receive_message(service, f.memory, base, 64) == 0 &&
               f.word(base + 4) == 64 && f.word(base + 36) == 71 && f.word(base + 44) == 0x5678 &&
               f.word(base + 48) == 12 && f.word(base + 56) == 8 && f.word(base + 60) == 71,
           "an explicit sequence selects a later message and preserves the send-time observation across receive and reset");
    expect(peek(member, 71, 0, 8) == 0 && f.word(base + 32) == kMachKernFailure &&
               f.context.receive_message(member, f.memory, base, 44, kMachRcvTrailerSeqno) == 0 &&
               f.word(base + 40) == 100 && f.context.queued_message_count(member) == 0,
           "peek preserves message ordering and rejects stale sequence numbers");
}

void receive_identity_tests() {
    Fixture f;
    const auto service = f.port();
    const auto set = f.context.allocate_port(kMachPortRightPortSet).value;
    const auto task = f.context.task_self_port();
    constexpr std::uint64_t initial = 0x1122334455667788ULL;
    constexpr std::uint64_t updated = 0x8877665544332211ULL;
    constexpr auto uid = kDarwinSyntheticUserId, gid = kDarwinSyntheticGroupId;
    const auto wide = [&](std::uint64_t address) {
        return f.word(address) | (static_cast<std::uint64_t>(f.word(address + 4)) << 32);
    };
    std::array<std::byte, 24> options{};
    put(options, 0, kMachPortOptionsInsertSend);
    expect(f.memory.write(base, options) && f.call(kMachTrapPortConstruct, {task, base, initial, base + 32}) == 0,
           "an unguarded port can be constructed with a full-width context");
    const auto member = f.word(base + 32);
    expect(f.context.insert_port_member(member, set) == 0 && f.rpc(service, 3228, set) == 0 &&
               f.word(base + 4) == 36 && f.word(base + 32) == kMachKernInvalidRight &&
               f.rpc(service, 3228, member, 0, false) == 0,
           "the context query snapshots receive rights and rejects port sets");
    auto change = f.request(service, 3229, member, static_cast<std::uint32_t>(updated));
    change.resize(44);
    put(change, 4, 44);
    put(change, 40, static_cast<std::uint32_t>(updated >> 32));
    expect(f.context.send_local_message(message(member, 19), true) == 0 && f.send_request(change, service, false) == 0 &&
               f.context.receive_message(service, f.memory, base, 44) == 0 && f.word(base + 20) == 3328 && wide(base + 36) == initial &&
               f.context.receive_message(service, f.memory, base, 36) == 0 && f.word(base + 20) == 3329 && f.word(base + 32) == 0,
           "the set-context MIG commits after staging its reply and leaves the earlier query intact");

    auto peek = f.request(service, 3209, member, kMachRcvTrailerAudit);
    peek.resize(48);
    put(peek, 4, 48);
    put(peek, 44, 52);
    expect(f.send_request(peek, service, true, 104) == 0 && f.word(base + 48) == 52 && f.word(base + 56) == 8 &&
               f.word(base + 64) == uid && f.word(base + 68) == gid && f.word(base + 92) == f.context.process_id(),
           "peek captures synthetic guest credentials and PID with the queued trailer size");
    expect(f.context.receive_message(set, f.memory, base, 91, kMachRcvTrailerContext | kMachRcvLarge) == kMachRcvTooLarge &&
               f.word(base + 4) == 32 && f.context.receive_message(set, f.memory, base, 92, kMachRcvTrailerContext) == 0 &&
               f.word(base + 4) == 32 && f.word(base + 12) == member && f.word(base + 36) == 60 && f.word(base + 40) == 0 &&
               f.word(base + 44) == uid && f.word(base + 48) == gid && f.word(base + 52) == 0xffffffffU &&
               f.word(base + 56) == uid && f.word(base + 60) == gid && f.word(base + 64) == uid && f.word(base + 68) == gid &&
               f.word(base + 72) == f.context.process_id() && f.word(base + 76) == 0 && f.word(base + 80) == 1 && wide(base + 84) == updated,
           "context delivery includes all audit words and the member's current 64-bit context");
    expect(f.rpc(service, 3228, member, 0, false) == 0 &&
               f.context.receive_message(service, f.memory, base, 96, kMachRcvTrailerAudit) == 0 &&
               wide(base + 36) == updated && f.word(base + 48) == 52 && f.word(base + 56) == 0 && f.word(base + 60) == 1 &&
               wide(base + 64) == 0 && wide(base + 72) == 0 && wide(base + 80) == 0 && wide(base + 88) == 0,
           "service replies carry XNU's kernel token values without guest or host credentials");
}

void queue_limit_tests() {
    Fixture f;
    const auto service = f.port(), member = f.port(true);
    const auto set = f.context.allocate_port(kMachPortRightPortSet).value;
    const auto get_limit = [&](std::uint32_t name, std::uint32_t capacity, bool receive = true) {
        auto request = f.request(service, 3217, name, 1);
        request.resize(44);
        put(request, 4, 44);
        put(request, 40, capacity);
        return f.send_request(request, service, receive);
    };
    const auto set_limit = [&](std::uint32_t limit, std::uint32_t count = 1) {
        auto request = f.request(service, 3218, member, 1);
        request.resize(48);
        put(request, 4, 48);
        put(request, 40, count);
        put(request, 44, limit);
        return f.send_request(request, service, true);
    };
    const auto error = [&] { return f.word(base + 32); };
    expect(get_limit(member, 0) == 0 && error() == kMachKernFailure &&
               get_limit(set, 1) == 0 && error() == kMachKernInvalidRight &&
               get_limit(0, 1) == 0 && f.word(base + 4) == 40 && error() == 0 && f.word(base + 36) == 0,
           "queue-limit query validates capacity and types, and returns an empty result for null");
    expect(get_limit(member, 0xffffffffU, false) == 0 &&
               f.context.send_local_message(message(member, 19), true) == 0 &&
               f.context.send_local_message(message(member, 19), true) == 0 &&
               set_limit(1) == 0 && f.word(base + 20) == 3317 && f.word(base + 36) == 1 &&
               f.word(base + 40) == kMachPortDefaultQueueLimit &&
               f.context.receive_message(service, f.memory, base, 36) == 0 && f.word(base + 20) == 3318 && error() == 0,
           "query snapshots its value before a queued limit update commits");
    expect(f.context.queued_message_count(member) == 2 &&
               f.context.send_local_message(message(member, 17), true) == kMachSendTimedOut &&
               f.context.port_refs(member, kMachPortRightSend).value == 1 &&
               f.context.receive_message(member, f.memory, base, 32) == 0 &&
               f.context.send_local_message(message(member, 19), true) == kMachSendTimedOut &&
               f.context.receive_message(member, f.memory, base, 32) == 0 &&
               f.context.send_local_message(message(member, 19), true) == 0,
           "lowering the limit keeps queued messages and blocks sends until the queue drains below the new limit");
    expect(set_limit(2, 17) == 0 && error() == static_cast<std::uint32_t>(-304) &&
               set_limit(kMachPortMaxQueueLimit + 1) == 0 && error() == kMachKernInvalidValue &&
               set_limit(kMachMsgMaxQueueDepth + 1) == 0 && error() == kMachKernResourceShortage &&
               get_limit(member, 1) == 0 && error() == 0 && f.word(base + 40) == 1,
           "malformed and excessive limit updates preserve the existing value");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) {
        expect(f.context.enqueue_message(service, std::vector<std::byte>(24)), "limit mutation reply queue fills");
    }
    expect(set_limit(0) == kMachSendNoBuffer && f.context.port_queue_limit(member).value == 1,
           "limit changes require reply staging capacity");
}

void port_receive_status_tests() {
    Fixture f;
    const auto service = f.port(), receiver = f.port(true, 1), reply = f.port();
    const auto set = f.context.allocate_port(kMachPortRightPortSet).value;
    const auto second_set = f.context.allocate_port(kMachPortRightPortSet).value;
    const auto query = [&](std::uint32_t name, std::uint32_t capacity = 10, bool receive = true) {
        auto request = f.request(service, 3217, name, 2);
        request.resize(44);
        put(request, 4, 44);
        put(request, 40, capacity);
        return f.send_request(request, service, receive, 80);
    };
    const auto status = [&](const std::array<std::uint32_t, 10>& expected) {
        if (f.word(base + 4) != 80 || f.word(base + 20) != 3317 || f.word(base + 32) != 0 || f.word(base + 36) != 10) return false;
        for (std::size_t i = 0; i < expected.size(); ++i) if (f.word(base + 40 + i * 4) != expected[i]) return false;
        return true;
    };
    expect(query(receiver, 9) == 0 && f.word(base + 4) == 36 && f.word(base + 32) == kMachKernFailure &&
               query(0) == 0 && f.word(base + 32) == kMachKernInvalidRight &&
               query(set) == 0 && f.word(base + 32) == kMachKernInvalidRight &&
               query(0xdead) == 0 && f.word(base + 32) == kMachKernInvalidName,
           "receive status requires a receive right and enough space for all ten words");
    expect(query(service) == 0 && f.word(base + 60) == 1 && f.word(base + 56) == 0,
           "querying the response port counts the current RPC reply right before the reply is queued");
    expect(query(receiver) == 0 && status({0, 0, 1, 1, 0, 0, 1, 0, 0, 0}) &&
               f.context.insert_port_member(receiver, set) == 0 && f.context.insert_port_member(receiver, second_set) == 0 &&
               f.rpc(service, 3210, receiver, 0xffffffffU) == 0 && f.word(base + 20) == 3310 && f.word(base + 32) == 0 &&
               f.context.insert_port_right(receiver, receiver, kMachMsgTypeMakeSend) == 0 &&
               f.context.insert_port_right(receiver, receiver, kMachMsgTypeCopySend) == 0 &&
               f.context.send_local_message(message(receiver, 20, reply, 21), true) == 0 &&
               f.context.send_local_message(message(receiver, 20), true) == kMachSendTimedOut &&
               query(receiver, 0xffffffffU, false) == 0,
            "make-send count starts at insertion, wraps at 32 bits and advances for accepted makes only");
    expect(query(reply) == 0 && status({1, 0, 1, 1, 1, 0, 1, 0, 0, 0}) &&
               f.context.receive_message(service, f.memory, base, 80) == 0 && status({0, 0, 0, 5, 0, 1, 0, 0, 0, 0}),
            "status snapshots queue depth, Boolean membership and a queued send-once reply");
    {
        auto request = f.request(service, 3217, receiver, 7);
        request.resize(44);
        put(request, 4, 44);
        put(request, 40, 16);
        expect(f.send_request(request, service, true, 108) == 0 && f.word(base + 4) == 36 &&
                   f.word(base + 32) == kMachKernFailure, "extended port info requires capacity for all seventeen words");
        put(request, 40, 17);
        expect(f.send_request(request, service, true, 108) == 0 && f.word(base + 4) == 108 &&
                   f.word(base + 20) == 3317 && f.word(base + 32) == 0 && f.word(base + 36) == 17,
               "extended port info reports its full LP64 MIG reply and word count");
        const std::array<std::uint32_t, 17> expected{1, 0, 1, 1, 1, 0, 1};
        for (std::size_t index = 0; index < expected.size(); ++index) {
            expect(f.word(base + 40 + index * 4) == expected[index],
                   "extended info preserves receive status and zeros the boost and reserved fields");
        }
        put(request, 32, set);
        expect(f.send_request(request, service, true, 108) == 0 && f.word(base + 4) == 36 &&
                   f.word(base + 32) == kMachKernInvalidRight, "extended port info rejects port-set names");
    }
    expect(f.context.receive_message(receiver, f.memory, fault, 32) == kMachRcvInvalidData &&
               query(reply) == 0 && status({0, 0, 0, 5, 0, 1, 0, 0, 0, 0}) &&
               f.context.receive_message(receiver, f.memory, base, 32) == 0,
           "failed copyout leaves the queued right visible in status");
    const auto once = f.word(base + 8);
    expect(query(reply) == 0 && status({0, 0, 0, 5, 0, 1, 0, 0, 0, 0}) &&
               f.context.send_local_message(message(once, 18), true) == 0 &&
               query(reply) == 0 && status({0, 0, 0, 5, 1, 1, 0, 0, 0, 0}) &&
               f.context.receive_message(reply, f.memory, base, 32) == 0 &&
               query(reply) == 0 && status({0, 1, 0, 5, 0, 0, 0, 0, 0, 0}),
           "the send-once right counts through publication and queued destination use, then disappears on delivery");
    expect(f.context.send_local_message(message(receiver, 19, reply, 20), true) == 0 &&
               query(reply, 10, false) == 0 && f.context.destroy_port(receiver) == 0 &&
               f.context.receive_message(service, f.memory, base, 80) == 0 && status({0, 1, 1, 5, 0, 0, 1, 0, 0, 0}) &&
               query(reply) == 0 && status({0, 1, 1, 5, 0, 0, 0, 0, 0, 0}),
           "discarding a queued send right updates live status and preserves earlier snapshots");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) {
        expect(f.context.enqueue_message(service, std::vector<std::byte>(24)), "make-send mutation reply queue fills");
    }
    MachPortReceiveStatus current;
    expect(f.rpc(service, 3210, reply, 42) == kMachSendNoBuffer &&
               f.context.port_receive_status(reply, current) == 0 && current.make_send_count == 1,
           "make-send count changes require reply staging capacity");
}

void port_set_status_tests() {
    Fixture f;
    const auto reply = f.port(), low = f.port(), high = f.port();
    const auto set = f.context.allocate_port(kMachPortRightPortSet).value;
    const auto reply_set = f.context.allocate_port(kMachPortRightPortSet).value;
    constexpr auto anywhere = MachContext::kVmAnywhereBase;
    constexpr auto page = GuestAddressSpace::kPageSize;
    const auto address = [&] { return f.word(base + 28) | (static_cast<std::uint64_t>(f.word(base + 32)) << 32); };
    const auto descriptor = [&](std::uint32_t count) {
        return f.word(base) == (kMachMsgBitsComplex | (18U << 8)) && f.word(base + 4) == 56 &&
               f.word(base + 12) == reply && f.word(base + 20) == 3311 && f.word(base + 24) == 1 &&
               f.word(base + 36) == 0x01000101U && f.word(base + 40) == count * 4 &&
               f.word(base + 44) == 0 && f.word(base + 48) == 1 && f.word(base + 52) == count;
    };
    expect(f.rpc(reply, 3211, set) == 0 && descriptor(0) && address() == 0 && !f.memory.probe_mapped(anywhere, page),
           "an empty set returns a zero-length LP64 descriptor without allocating memory");
    expect(f.rpc(reply, 3211, reply) == 0 && f.word(base + 4) == 36 && f.word(base + 32) == kMachKernInvalidRight &&
               f.rpc(reply, 3211, 0xdead) == 0 && f.word(base + 32) == kMachKernInvalidName &&
               f.rpc(reply, 3211, 0) == 0 && f.word(base + 32) == kMachKernInvalidRight,
           "invalid set names return simple MIG errors");
    expect(f.context.insert_port_member(high, set) == 0 && f.context.insert_port_member(low, set) == 0 &&
               f.context.insert_port_member(reply, reply_set) == 0 &&
               f.rpc(reply, 3211, set, 0, false) == 0 && f.context.destroy_port(set) == 0 &&
               !f.memory.probe_mapped(anywhere, page) && !f.context.pop_message(reply),
           "a status snapshot is staged before set destruction and requires receive-side mapping");
    expect(f.context.receive_message(reply_set, f.memory, base, 55) == kMachRcvTooLarge &&
               !f.memory.probe_mapped(anywhere, page) &&
               f.memory.map_backed(fault, page, Protection::read | Protection::write, Protection::read | Protection::write,
                                   std::make_shared<FailedCopyout>(), 0) &&
               f.context.receive_message(reply_set, f.memory, fault, 56) == kMachRcvInvalidData &&
               !f.memory.probe_mapped(anywhere, page) && f.context.queued_message_count(reply) == 1,
           "short and failed inline copyout keep the snapshot queued and leave no OOL mapping");
    expect(f.memory.map(anywhere, page, Protection::read) &&
               f.context.receive_message(reply_set, f.memory, base, 56) == 0 && descriptor(2) && address() == anywhere + page &&
               f.word(address()) == low && f.word(address() + 4) == high && f.word(address() + 8) == 0,
           "set receive delivers a mapped, sorted send-time snapshot with zero padding");
    const auto names = address();
    expect(f.call(kMachTrapVmDeallocate, {f.context.task_self_port(), names, 8}) == 0 &&
               !f.memory.probe_mapped(names, page) && f.memory.probe_mapped(anywhere, page),
           "guest mach_vm_deallocate frees only the returned array mapping");
}

void port_names_tests() {
    Fixture f;
    const auto reply = f.port();
    const auto receive = f.port(true);
    const auto set = f.context.allocate_port(kMachPortRightPortSet).value;
    const auto dead = f.context.allocate_port(kMachPortRightDeadName).value;
    const auto hidden = f.context.allocate_semaphore(0);
    const auto worker = f.context.allocate_worker_thread_identity();
    expect(hidden && worker && f.context.acquire_host_self_send_right(), "port namespace fixture includes live and unpublished names");
    if (!hidden || !worker) return;

    auto request = f.request(reply, 3200, 0);
    expect(f.send_request(request, reply, true) == 0 && f.word(base + 4) == 36 &&
               f.word(base + 32) == static_cast<std::uint32_t>(-304), "port_names rejects a body in the header-only request");
    request.resize(kMachMsgHeaderSize);
    put(request, 4, kMachMsgHeaderSize);
    const std::array expected_names{f.context.task_self_port(), f.context.host_self_port(), f.context.thread_self_port(),
        reply, receive, set, dead, worker->thread_self_port};
    const std::array<std::uint32_t, expected_names.size()> expected_types{
        0x10000, 0x10000, 0x10000, 0x20000, 0x30000, 0x80000, 0x100000, 0x10000};

    constexpr auto anywhere = MachContext::kVmAnywhereBase;
    constexpr auto page = GuestAddressSpace::kPageSize;
    expect(f.send_request(request, reply, false) == 0 && !f.context.pop_message(reply) &&
               f.context.peek_port_message(reply, 0).size == 84 && f.context.destroy_port(dead) == 0 &&
               f.context.retire_worker_thread_identity(*worker), "port_names queues a snapshot with both OOL descriptors");
    expect(f.context.receive_message(reply, f.memory, base, 75) == kMachRcvTooLarge &&
               f.memory.map_backed(fault, page, Protection::read | Protection::write, Protection::read | Protection::write,
                                   std::make_shared<FailedCopyout>(), 0) &&
               f.context.receive_message(reply, f.memory, fault, 76) == kMachRcvInvalidData &&
               !f.memory.probe_mapped(anywhere, 1) && !f.memory.probe_mapped(anywhere + page, 1) &&
               f.context.queued_message_count(reply) == 1, "failed port_names copyout rolls back both mappings and retains the snapshot");
    expect(f.context.receive_message(reply, f.memory, base, 76) == 0 && f.word(base) == 0x80001200U &&
               f.word(base + 4) == 76 && f.word(base + 12) == reply && f.word(base + 20) == 3300 &&
               f.word(base + 24) == 2 && f.word(base + 36) == 0x01000101U && f.word(base + 52) == 0x01000101U &&
               f.word(base + 40) == expected_names.size() * 4 && f.word(base + 56) == expected_names.size() * 4 &&
               f.word(base + 60) == 0 && f.word(base + 64) == 1 &&
               f.word(base + 68) == expected_names.size() && f.word(base + 72) == expected_names.size(),
           "port_names returns the LP64 complex MIG reply with separate sizes and counts");
    const auto names = f.word(base + 28) | (std::uint64_t{f.word(base + 32)} << 32);
    const auto types = f.word(base + 44) | (std::uint64_t{f.word(base + 48)} << 32);
    expect(names == anywhere && types == anywhere + page, "port_names arrays have distinct aligned mappings");
    for (std::size_t i = 0; i < expected_names.size(); ++i) {
        expect(f.word(names + i * 4) == expected_names[i] && f.word(types + i * 4) == expected_types[i],
               "port_names preserves sorted name and type pairs from request time");
    }
    expect(f.call(kMachTrapVmDeallocate, {f.context.task_self_port(), names, expected_names.size() * 4}) == 0 &&
               f.memory.probe_mapped(types, page) &&
               f.call(kMachTrapVmDeallocate, {f.context.task_self_port(), types, expected_types.size() * 4}) == 0,
           "each port_names array can be freed independently with its returned size");
}
}

int main() {
    lifecycle_tests();
    notification_tests();
    no_senders_tests();
    connection_handoff_tests();
    message_tests();
    publication_tests();
    task_identity_tests();
    task_bootstrap_port_tests();
    lifecycle_rpc_tests();
    remap_rpc_tests();
    destruct_tests();
    extract_right_tests();
    port_set_tests();
    port_set_capacity_tests();
    port_set_rpc_tests();
    receive_wait_tests();
    send_wait_tests();
    receive_report_tests();
    port_peek_tests();
    receive_identity_tests();
    queue_limit_tests();
    port_receive_status_tests();
    port_set_status_tests();
    port_names_tests();
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
