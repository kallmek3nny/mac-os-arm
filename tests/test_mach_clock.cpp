#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <vector>

namespace {
constexpr std::uint64_t base = 0x100000000ULL;
constexpr auto page = macosarm::GuestAddressSpace::kPageSize;
constexpr auto request_bits = 19U | (21U << 8U);
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
void put(std::span<std::byte> bytes, unsigned offset, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) bytes[offset + i] = std::byte((value >> (8 * i)) & 255);
}
std::uint32_t word(std::span<const std::byte> bytes, unsigned offset) {
    std::uint32_t result{};
    for (unsigned i = 0; i < 4; ++i) result |= std::to_integer<std::uint32_t>(bytes[offset + i]) << (8 * i);
    return result;
}
struct Host final : macosarm::DarwinHostServices {
    unsigned monotonic_reads{}, wall_reads{};
    std::uint64_t ticks = 1234567890123ULL;
    std::int64_t seconds = 1700000000;
    std::uint32_t microseconds = 999999, error{};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostWallClockResult wall_clock() override { ++wall_reads; return {seconds, microseconds, error}; }
    macosarm::HostMonotonicTimeResult monotonic_time() override { ++monotonic_reads; return {ticks, error}; }
};
}

int main() {
    using namespace macosarm;
    GuestAddressSpace memory;
    MachContext context;
    CpuState state;
    Host host;
    expect(static_cast<bool>(memory.map(base, 2 * page, Protection::read | Protection::write)), "clock RPC memory maps");
    const auto allocated = context.allocate_reply_port();
    if (!allocated) return EXIT_FAILURE;
    const auto reply = *allocated;
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    const auto invoke = [&](unsigned options, unsigned size, unsigned capacity = 256, std::uint64_t address = base, bool attached = true) {
        state = {}; state.x[16] = static_cast<std::uint32_t>(kMachTrapMessage);
        state.x[0] = address; state.x[1] = options; state.x[2] = size; state.x[3] = capacity; state.x[4] = reply;
        state.pstate = 0xb0000000U;
        return dispatch_mach_trap(state, memory, svc, context, nullptr, attached ? &host : nullptr);
    };
    const auto request = [&](std::uint32_t port, std::uint32_t id, unsigned size = 24, std::uint32_t clock = 0) {
        std::vector<std::byte> bytes(size);
        put(bytes, 0, request_bits); put(bytes, 4, size); put(bytes, 8, port); put(bytes, 12, reply); put(bytes, 20, id);
        if (size >= 36) { bytes[28] = std::byte{1}; put(bytes, 32, clock); }
        return bytes;
    };
    const auto call = [&](const std::vector<std::byte>& bytes, unsigned capacity = 256, bool attached = true) {
        return memory.write(base, bytes) && invoke(3, static_cast<unsigned>(bytes.size()), capacity, base, attached);
    };
    const auto data = [&]() {
        std::array<std::byte, 64> bytes{};
        expect(static_cast<bool>(memory.read(base, bytes)), "clock response is readable");
        return bytes;
    };
    const auto rpc_error = [&](std::uint32_t id, std::uint32_t code) {
        const auto bytes = data();
        return state.x[0] == 0 && state.pstate == 0xb0000000U && word(bytes, 4) == 36 && word(bytes, 20) == id + 100 &&
            word(bytes, 28) == 1 && word(bytes, 32) == code;
    };
    const auto system = MachContext::kSystemClockPort, calendar = MachContext::kCalendarClockPort;
    expect(call(request(system, 1000)) && state.x[0] == kMachSendInvalidDest && host.monotonic_reads == 0,
           "a well-known clock name grants no authority by itself");
    expect(context.acquire_host_self_send_right(), "host-self send right acquires");
    auto resolve = request(context.host_self_port(), 206, 36, 0);
    expect(memory.write(base, resolve) && invoke(kMachSendMsg, 36) && state.x[0] == 0 &&
               !context.has_clock_send_right(system) && context.queued_message_count(reply) == 1,
           "clock-service replies reserve a send right in transit without granting it early");
    expect(call(request(system, 1000)) && state.x[0] == kMachSendInvalidDest && context.queued_message_count(reply) == 1,
           "requests cannot use an undelivered clock right");
    expect(invoke(kMachRcvMsg, 0, 39) && state.x[0] == kMachRcvTooLarge && !context.has_clock_send_right(system),
           "short descriptor receives retain the pending right");
    std::array<std::byte, 40> sentinel{}; sentinel.fill(std::byte{0xa5});
    expect(memory.write(base + page - 4, sentinel) && memory.protect_range(base + page, page, Protection::read) &&
               invoke(kMachRcvMsg, 0, 40, base + page - 4) && state.x[0] == kMachRcvInvalidData &&
               !context.has_clock_send_right(system) && context.queued_message_count(reply) == 1 &&
               memory.protect_range(base + page, page, Protection::read | Protection::write),
           "failed descriptor copyout neither activates nor loses an in-transit right");
    expect(context.release_host_self_send_right() && invoke(kMachRcvMsg, 0, 40) && state.x[0] == 0 && context.has_clock_send_right(system),
           "receiving a queued clock right needs no remaining host-self reference");
    auto bytes = data();
    expect(word(bytes, 0) == (kMachMsgBitsComplex | (18U << 8U)) && word(bytes, 4) == 40 && word(bytes, 8) == 0 &&
               word(bytes, 12) == reply && word(bytes, 16) == 0 && word(bytes, 20) == 306 && word(bytes, 24) == 1 &&
               word(bytes, 28) == system && word(bytes, 32) == 0 && word(bytes, 36) == 0x00110000U,
           "port-only MIG success replies contain a received PORT_SEND descriptor and no NDR/RetCode");
    expect(call(request(system, 1000)) && state.x[0] == 0 && word(data(), 4) == 44 && word(data(), 20) == 1100 &&
               word(data(), 32) == 0 && word(data(), 36) == 1234 && word(data(), 40) == 567890123 && host.monotonic_reads == 1,
           "SYSTEM_CLOCK converts the shared absolute-time domain to a Mach timespec");
    const auto count = host.monotonic_reads;
    expect(call(request(system, 1000), 36) && state.x[0] == kMachRcvTooLarge && invoke(kMachRcvMsg, 0, 44) &&
               state.x[0] == 0 && host.monotonic_reads == count + 1,
           "retrying a queued time reply does not resample the clock");
    expect(context.acquire_host_self_send_right() && call(request(context.host_self_port(), 206, 36, 1)) &&
               context.has_clock_send_right(calendar) && call(request(calendar, 1000)) && state.x[0] == 0 &&
               word(data(), 36) == 1700000000 && word(data(), 40) == 999999000 && host.wall_reads == 1,
           "CALENDAR_CLOCK reports native-backed Unix time at the adapter's microsecond precision");
    for (const auto seconds : {std::int64_t{-1}, std::int64_t{0x100000005LL}}) {
        host.seconds = seconds;
        expect(call(request(calendar, 1000)) && word(data(), 36) == static_cast<std::uint32_t>(seconds),
               "the legacy Mach clock seconds field wraps through uint32 exactly as XNU does");
    }
    host.ticks = std::numeric_limits<std::uint64_t>::max();
    expect(call(request(system, 1000)) && word(data(), 36) == static_cast<std::uint32_t>(host.ticks / 1000000000U) &&
               word(data(), 40) == host.ticks % 1000000000U, "full-width monotonic nanoseconds split without overflow");
    for (const auto port : {system, calendar}) {
        host.error = kDarwinErrnoEio;
        expect(call(request(port, 1000)) && rpc_error(1000, kMachKernFailure), "clock host errors become MIG error replies");
        host.error = kDarwinErrnoEnomem;
        expect(call(request(port, 1000)) && rpc_error(1000, kMachKernResourceShortage), "clock memory failures become KERN_RESOURCE_SHORTAGE");
        expect(call(request(port, 1000), 256, false) && rpc_error(1000, kMachKernFailure), "adapter-free clock RPCs fail closed");
    }
    host.error = 0; host.microseconds = 1000000;
    const auto invalid_time = request(calendar, 1000);
    expect(memory.write(base, invalid_time) && invoke(3, 24).error == MachTrapDispatchError::host_contract_violation &&
               context.queued_message_count(reply) == 0, "invalid wall fractions stop before a clock reply is published");
    host.microseconds = 1;
    expect(call(request(context.host_self_port(), 206, 36, 2)) && rpc_error(206, kMachKernInvalidArgument) &&
               call(request(context.host_self_port(), 206, 36, 0xffffffffU)) && rpc_error(206, kMachKernInvalidArgument),
           "clock-service IDs are a bounded signed enum");
    resolve[28] = std::byte{0};
    expect(call(resolve) && rpc_error(206, static_cast<std::uint32_t>(-304)) &&
               call(request(system, 1000, 28)) && rpc_error(1000, static_cast<std::uint32_t>(-304)) &&
               call(request(calendar, 1001)) && rpc_error(1001, static_cast<std::uint32_t>(-304)) &&
               call(request(calendar, 1002)) && rpc_error(1002, static_cast<std::uint32_t>(-303)),
           "malformed service requests and unsupported clock routines have precise MIG errors");
    expect(call(request(context.host_self_port(), 206, 36, 0)) && context.release_clock_send_right(system) &&
               context.has_clock_send_right(system) && context.release_clock_send_right(system) && !context.has_clock_send_right(system) &&
               !context.release_clock_send_right(system), "repeated service discovery grants separately deallocatable send references");

    // Ordinary queue bytes cannot forge the out-of-band grant metadata.
    std::vector<std::byte> forged(40); put(forged, 0, kMachMsgBitsComplex); put(forged, 28, system);
    expect(context.enqueue_message(reply, std::move(forged)) && invoke(kMachRcvMsg, 0, 40) && !context.has_clock_send_right(system),
           "forged port-descriptor bytes do not create a send right");
    resolve = request(context.host_self_port(), 206, 36, 0);
    expect(static_cast<bool>(memory.write(base, resolve)), "clock queue-bound request loads");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) expect(invoke(kMachSendMsg, 36) && state.x[0] == 0, "clock grants queue below the cap");
    expect(invoke(kMachSendMsg, 36) && state.x[0] == kMachSendNoBuffer && !context.has_clock_send_right(system),
           "full reply queues cannot activate or silently add clock grants");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) expect(invoke(kMachRcvMsg, 0, 40) && state.x[0] == 0, "queued clock grants deliver");
    for (std::size_t i = 0; i < kMachMsgMaxQueueDepth; ++i) expect(context.release_clock_send_right(system), "each delivered grant owns one reference");
    expect(!context.has_clock_send_right(system) && !context.release_clock_send_right(system), "failed enqueue leaves no extra clock reference");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
