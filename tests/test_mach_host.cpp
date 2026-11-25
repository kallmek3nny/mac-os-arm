#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <vector>

namespace {
constexpr std::uint64_t base = 0x100000000ULL;
constexpr auto page = macosarm::GuestAddressSpace::kPageSize;
constexpr std::uint32_t request_bits = 19U | (21U << 8U);
int failures = 0;
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
void put(std::span<std::byte> bytes, std::size_t offset, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) bytes[offset + i] = std::byte((value >> (8 * i)) & 255);
}
std::uint64_t word(std::span<const std::byte> bytes, std::size_t offset, unsigned width = 4) {
    std::uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i) value |= std::to_integer<std::uint64_t>(bytes[offset + i]) << (8 * i);
    return value;
}
struct Host final : macosarm::DarwinHostServices {
    std::uint64_t bytes = (1ULL << 35) + 12345;
    std::uint32_t error{};
    unsigned queries{};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostPhysicalMemoryResult physical_memory() override { ++queries; return {bytes, error}; }
};
struct Fixture {
    macosarm::GuestAddressSpace memory;
    macosarm::MachContext context;
    macosarm::CpuState state;
    Host host;
    std::uint32_t reply{};

    Fixture() {
        expect(static_cast<bool>(memory.map(base, 2 * page, macosarm::Protection::read | macosarm::Protection::write)), "host message pages map");
        const auto allocated = context.allocate_reply_port();
        expect(allocated.has_value(), "host reply queue allocates");
        reply = allocated.value_or(0);
    }
    macosarm::MachTrapDispatchResult invoke(std::uint32_t options, std::uint64_t send_size, std::uint64_t receive_size = 256,
                                           std::uint64_t address = base, bool with_host = true) {
        state = {}; state.x[16] = std::bit_cast<std::uint64_t>(macosarm::kMachTrapMessage);
        state.x[0] = address; state.x[1] = options; state.x[2] = send_size; state.x[3] = receive_size; state.x[4] = reply;
        state.pstate = macosarm::kA64PstateCarry | 0x10000000U;
        return macosarm::dispatch_mach_trap(state, memory,
            {macosarm::StopReason::supervisor_call, 1, macosarm::kDarwinSvcImmediate, macosarm::VmError::none},
            context, nullptr, with_host ? &host : nullptr);
    }
    std::vector<std::byte> request(std::uint32_t id = 200, std::uint32_t flavor = 1, std::uint32_t capacity = 12) const {
        std::vector<std::byte> bytes(id == 202 ? 24 : 40, std::byte{0});
        put(bytes, 0, request_bits); put(bytes, 4, static_cast<std::uint32_t>(bytes.size()));
        put(bytes, 8, context.host_self_port()); put(bytes, 12, reply); put(bytes, 20, id);
        if (bytes.size() == 40) { bytes[28] = std::byte{1}; put(bytes, 32, flavor); put(bytes, 36, capacity); }
        return bytes;
    }
    bool call(std::vector<std::byte> bytes, std::uint64_t receive_size = 256, bool with_host = true) {
        return memory.write(base, bytes) && invoke(3, bytes.size(), receive_size, base, with_host);
    }
    std::vector<std::byte> read(std::size_t count = 128, std::uint64_t address = base) const {
        std::vector<std::byte> bytes(count);
        expect(static_cast<bool>(memory.read(address, bytes)), "host reply bytes are readable");
        return bytes;
    }
    bool response(std::uint32_t id, std::uint32_t result, std::uint32_t size) const {
        const auto bytes = read();
        return state.x[0] == 0 && word(bytes, 0) == (18U << 8U) && word(bytes, 4) == size && word(bytes, 8) == 0 &&
            word(bytes, 12) == reply && word(bytes, 16) == 0 && word(bytes, 20) == id + 100U &&
            word(bytes, 24, 8) == (1ULL << 32) && word(bytes, 32) == result && context.queued_message_count(reply) == 0 &&
            state.pstate == (macosarm::kA64PstateCarry | 0x10000000U);
    }
};
}

int main() {
    using namespace macosarm;
    Fixture f;
    expect(f.call(f.request()) && f.state.x[0] == kMachSendInvalidDest && f.context.queued_message_count(f.reply) == 0 && f.host.queries == 0,
           "knowing a host port number does not grant a send right or permit a native query");
    expect(f.context.acquire_host_self_send_right(), "host send right acquires");
    for (const auto capacity : {12U, 68U, std::numeric_limits<std::uint32_t>::max()}) {
        expect(f.call(f.request(200, 1, capacity)) && f.response(200, 0, 88), "modern HOST_BASIC_INFO emits a precise MIG reply without changing NZCV");
        const auto bytes = f.read();
        expect(word(bytes, 36) == 12 && word(bytes, 40) == 1 && word(bytes, 44) == 1 && word(bytes, 48) == 0x80000000U &&
                   word(bytes, 52) == 0x0100000c && word(bytes, 56) == 0 && word(bytes, 60) == 0 && word(bytes, 64) == 1 &&
                   word(bytes, 68) == 1 && word(bytes, 72) == 1 && word(bytes, 76) == 1 && word(bytes, 80, 8) == f.host.bytes,
               "packed basic info describes guest topology and preserves full-width native physical RAM");
    }
    for (std::uint32_t capacity = 5; capacity < 12; ++capacity) {
        expect(f.call(f.request(200, 1, capacity)) && f.response(200, 0, 60) && word(f.read(), 36) == 5,
               "intermediate basic-info capacities select the complete old five-word structure, not a truncated modern record");
    }
    const auto queried = f.host.queries;
    for (std::uint32_t capacity = 0; capacity < 5; ++capacity) {
        expect(f.call(f.request(200, 1, capacity)) && f.response(200, kMachKernFailure, 36) && f.host.queries == queried,
               "undersized basic-info requests send a MIG error without observing the host");
    }
    f.host.bytes = 123456;
    expect(f.call(f.request()) && f.response(200, 0, 88) && word(f.read(), 48) == 123456 && word(f.read(), 80, 8) == 123456,
           "small memory snapshots are not artificially raised to the legacy ceiling");
    f.host.bytes = (1ULL << 35) + 12345;
    expect(f.call(f.request(), 256, false) && f.response(200, kMachKernFailure, 36), "basic-info requests without a host adapter fail closed");
    for (const auto native_error : {kDarwinErrnoEio, kDarwinErrnoEnomem}) {
        f.host.error = native_error;
        expect(f.call(f.request()) && f.response(200, native_error == kDarwinErrnoEnomem ? kMachKernResourceShortage : kMachKernFailure, 36),
               "native observation failure becomes an explicit Mach RPC error, not a fabricated memory size");
    }
    f.host.error = 0;
    for (const auto bad : {std::uint64_t{0}, std::numeric_limits<std::uint64_t>::max()}) {
        f.host.bytes = bad;
        const auto request = f.request();
        expect(f.memory.write(base, request) && f.invoke(3, request.size()).error == MachTrapDispatchError::host_contract_violation &&
                   f.context.queued_message_count(f.reply) == 0 && f.read(request.size()) == request,
               "invalid adapter snapshots stop dispatch before a reply or guest output is published");
    }
    expect(mach_trap_dispatch_error_name(MachTrapDispatchError::host_contract_violation) == "host_contract_violation",
           "host contract failures have a stable process diagnostic");
    f.host.bytes = (1ULL << 35) + 12345;
    const auto before_static = f.host.queries;
    f.host.error = kDarwinErrnoEio;
    expect(f.call(f.request(200, 12, 2)) && f.response(200, 0, 48) && word(f.read(), 36) == 2 &&
               word(f.read(), 40) == 0x0100000c && word(f.read(), 44) == 0,
           "preferred user architecture reports base ARM64 without a native observation");
    expect(f.call(f.request(200, 12, 1)) && f.response(200, kMachKernFailure, 36) &&
               f.call(f.request(200, 5, 7)) && f.response(200, kMachKernFailure, 36), "short preferred-architecture and priority arrays use KERN_FAILURE");
    expect(f.call(f.request(200, 5, 8)) && f.response(200, 0, 72) && word(f.read(), 36) == 8,
           "the existing priority-info startup contract retains its exact reply size");
    const std::array<std::uint32_t, 8> priorities{80, 80, 64, 31, 0, 0, 0, 79};
    for (unsigned i = 0; i < priorities.size(); ++i) expect(word(f.read(), 40 + i * 4) == priorities[i], "priority values retain XNU order");
    expect(f.call(f.request(202)) && f.response(202, 0, 44) && word(f.read(), 36, 8) == page && f.host.queries == before_static,
           "host_page_size returns a four-byte-packed LP64 vm_size_t without accessing the host");
    f.host.error = 0;
    expect(f.call(f.request(200, 999)) && f.response(200, kMachKernInvalidArgument, 36) &&
               f.call(f.request(0xfffffff0U)) && f.response(0xfffffff0U, static_cast<std::uint32_t>(-303), 36),
           "unknown flavors and unknown routine IDs have distinct kernel/MIG error replies");
    auto malformed = f.request(); malformed.resize(36); put(malformed, 4, 36);
    expect(f.call(malformed) && f.response(200, static_cast<std::uint32_t>(-304), 36), "short host_info payloads receive MIG_BAD_ARGUMENTS");
    malformed = f.request(); malformed[28] = std::byte{0};
    expect(f.call(malformed) && f.response(200, static_cast<std::uint32_t>(-304), 36), "foreign NDR byte order is rejected rather than misdecoded");
    malformed = f.request(202); malformed.resize(32); put(malformed, 4, 32);
    expect(f.call(malformed) && f.response(202, static_cast<std::uint32_t>(-304), 36), "page-size RPCs reject unexpected inline arguments");
    const auto before_invalid = f.host.queries;
    for (unsigned kind = 0; kind < 5; ++kind) {
        auto invalid = f.request();
        const std::array<std::uint32_t, 5> expected{kMachSendInvalidHeader, kMachSendInvalidVoucher, kMachSendInvalidReply,
                                                 kMachSendInvalidData, kMachSendInvalidType};
        if (kind == 0) put(invalid, 0, 17U | (21U << 8U));
        if (kind == 1) put(invalid, 16, 1);
        if (kind == 2) put(invalid, 12, 0xdead);
        if (kind == 3) put(invalid, 4, 44);
        if (kind == 4) put(invalid, 0, request_bits | kMachMsgBitsComplex);
        expect(f.call(invalid) && f.state.x[0] == expected[kind] && f.context.queued_message_count(f.reply) == 0 &&
                   f.host.queries == before_invalid && f.read(invalid.size()) == invalid,
               "invalid transport headers fail without native observation, queued messages or guest mutation");
    }
    const auto request = f.request();
    expect(f.call(request, 60) && f.state.x[0] == kMachRcvTooLarge && f.context.queued_message_count(f.reply) == 1 &&
               f.read(request.size()) == request, "a small receive preserves both the request bytes and queued reply");
    expect(f.invoke(kMachRcvMsg, 0) && f.response(200, 0, 88), "receive-only retry obtains the original response");
    expect(f.memory.write(base, request) && f.invoke(kMachSendMsg, request.size()) && f.state.x[0] == 0,
           "send-only queues the entire staged host reply");
    std::array<std::byte, 88> marker{}; marker.fill(std::byte{0xa5});
    expect(f.memory.write(base + page - 4, marker) && f.memory.protect_range(base + page, page, Protection::read) &&
               f.invoke(kMachRcvMsg, 0, 128, base + page - 4) && f.state.x[0] == kMachRcvInvalidData &&
               f.context.queued_message_count(f.reply) == 1 && f.read(marker.size(), base + page - 4) == std::vector<std::byte>(marker.begin(), marker.end()) &&
               f.memory.protect_range(base + page, page, Protection::read | Protection::write),
           "a cross-fragment receive fault writes no valid prefix and retains the whole reply");
    expect(f.context.release_host_self_send_right() && f.invoke(kMachRcvMsg, 0) && f.response(200, 0, 88),
           "already queued replies outlive the host send right that created them");
    expect(f.call(f.request(202)) && f.state.x[0] == kMachSendInvalidDest && f.context.acquire_host_self_send_right(),
           "new RPCs reject a released host send right");
    const auto small_request = f.request(202);
    expect(static_cast<bool>(f.memory.write(base, small_request)), "page-size request loads for queue-bound test");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) {
        expect(f.invoke(kMachSendMsg, small_request.size()) && f.state.x[0] == 0, "host replies fit below the shared queue bound");
    }
    expect(f.invoke(kMachSendMsg, small_request.size()) && f.state.x[0] == kMachSendNoBuffer &&
               f.context.queued_message_count(f.reply) == kMachMsgMaxQueueDepth,
           "a full queue rejects a staged reply without evicting existing messages");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) {
        expect(f.invoke(kMachRcvMsg, 0) && f.state.x[0] == 0 && word(f.read(), 36, 8) == page, "bounded queued replies drain intact");
    }
    expect(f.context.queued_message_count(f.reply) == 0, "host queue drains completely");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
