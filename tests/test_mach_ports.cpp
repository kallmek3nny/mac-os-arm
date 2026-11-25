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
    std::uint32_t call(std::int64_t number, std::array<std::uint64_t, 4> args) {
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
    std::uint32_t rpc(std::uint32_t reply, std::uint32_t id, std::uint32_t name, std::uint32_t right = 0, bool receive = true) {
        std::vector<std::byte> bytes(id == 3207 ? 40 : 36);
        put(bytes, 0, 19 | (21U << 8)); put(bytes, 4, static_cast<std::uint32_t>(bytes.size()));
        put(bytes, 8, context.task_self_port()); put(bytes, 12, reply); put(bytes, 20, id);
        bytes[28] = std::byte{1}; put(bytes, 32, name);
        if (id == 3207) put(bytes, 36, right);
        expect(static_cast<bool>(memory.write(base, bytes)), "port RPC request writes");
        state = {}; state.x[16] = static_cast<std::uint32_t>(kMachTrapMessage);
        state.x[0] = base; state.x[1] = receive ? 3U : 1U; state.x[2] = bytes.size(); state.x[3] = 64; state.x[4] = reply;
        expect(static_cast<bool>(dispatch_mach_trap(state, memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, context)),
               "port MIG request dispatches");
        return static_cast<std::uint32_t>(state.x[0]);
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
    put(options, 0, 1); expect(static_cast<bool>(f.memory.write(base, options)), "guard options write");
    expect(f.call(-24, {task, base, 0, base + 64}) == 4, "guarded construction remains explicitly unsupported");
    expect(f.context.insert_port_right(limited + 7, limited, 17) == 46 && f.context.port_refs(limited, 0).value == 1,
           "unimplemented cross-name insertion fails before consuming a right");

    Fixture late;
    expect(static_cast<bool>(late.memory.map_backed(fault, late.memory.kPageSize, Protection::read | Protection::write,
                                                   Protection::read | Protection::write, std::make_shared<FailedCopyout>(), 0)), "late copyout fault maps");
    expect(late.call(-16, {late.context.task_self_port(), 4, fault}) == 1 &&
               late.context.allocate_port(4).value == MachContext::kFirstReplyPort,
           "a post-preflight copyout failure rolls back the unpublished dead-name allocation");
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
}

int main() {
    lifecycle_tests();
    message_tests();
    publication_tests();
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
