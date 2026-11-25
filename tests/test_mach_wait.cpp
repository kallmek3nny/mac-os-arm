#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <bit>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <vector>

namespace {
constexpr std::uint64_t base = 0x600000000ULL;
constexpr auto page = macosarm::GuestAddressSpace::kPageSize;
constexpr auto output = base + 128, unmapped = base + 2 * page;
constexpr std::uint64_t marker = 0xa5a5a5a5a5a5a5a5ULL;
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : macosarm::DarwinHostServices {
    std::uint64_t now = 100200000000ULL, deadline{};
    macosarm::HostWaitResult result{macosarm::HostWaitStatus::reached, 103100000077ULL};
    unsigned clock_reads{}, waits{};
    std::uint32_t clock_error{};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostMonotonicTimeResult monotonic_time() override { ++clock_reads; return {now, clock_error}; }
    macosarm::HostWaitResult wait_until(std::uint64_t value) override { ++waits; deadline = value; return result; }
};
}

int main() {
    using namespace macosarm;
    GuestAddressSpace memory;
    MachContext context;
    CpuState state;
    Host host;
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    expect(static_cast<bool>(memory.map(base, 2 * page, Protection::read | Protection::write)), "wait output pages map");
    const auto load = [&](std::uint64_t address, std::uint64_t value) {
        std::array<std::byte, 8> bytes{};
        for (unsigned i = 0; i < 8; ++i) bytes[i] = std::byte((value >> (8 * i)) & 255);
        return static_cast<bool>(memory.write(address, bytes));
    };
    const auto word = [&](std::uint64_t address) {
        std::array<std::byte, 8> bytes{};
        expect(static_cast<bool>(memory.read(address, bytes)), "wait output is readable");
        std::uint64_t value{};
        for (unsigned i = 0; i < 8; ++i) value |= std::to_integer<std::uint64_t>(bytes[i]) << (8 * i);
        return value;
    };
    const auto encoded = [](std::uint32_t seconds, std::uint32_t nanos) { return seconds | (static_cast<std::uint64_t>(nanos) << 32); };
    const auto invoke = [&](std::int64_t number, std::array<std::uint64_t, 5> args, bool attached = true) {
        state = {}; state.x[16] = static_cast<std::uint32_t>(number); state.pstate = 0xb0000000U;
        for (unsigned i = 0; i < args.size(); ++i) state.x[i] = args[i];
        return dispatch_mach_trap(state, memory, svc, context, nullptr, attached ? &host : nullptr);
    };
    const auto wait = [&](std::uint64_t deadline, bool attached = true) {
        return invoke(kMachTrapWaitUntil, {deadline, 0, 0, 0, 0}, attached);
    };
    const auto sleep = [&](std::uint64_t port, std::uint64_t type, std::uint64_t seconds, std::uint64_t nanos,
                           std::uint64_t address = output, bool attached = true) {
        return invoke(kMachTrapClockSleep, {port, type, seconds, nanos, address}, attached);
    };
    const auto returned = [&](std::uint32_t code) { return state.x[0] == code && state.pstate == 0xb0000000U; };

    constexpr auto far_deadline = (1ULL << 60) + 12345;
    host.result = {HostWaitStatus::reached, far_deadline + 99};
    expect(wait(far_deadline) && returned(0) && host.deadline == far_deadline && host.waits == 1 && host.clock_reads == 0,
           "mach_wait_until preserves a full-width deadline and native Mach return flags");
    host.result = {HostWaitStatus::interrupted, 42};
    expect(wait(far_deadline) && returned(kMachKernAborted) && wait(0) && returned(kMachKernAborted),
           "interruption returns KERN_ABORTED, including the indefinite zero-deadline form");
    host.result = {HostWaitStatus::reached, far_deadline - 1};
    expect(wait(far_deadline).error == MachTrapDispatchError::host_contract_violation && state.x[0] == far_deadline,
           "an early successful wakeup is rejected without publishing success");
    host.result = {HostWaitStatus::reached, 123};
    expect(wait(0).error == MachTrapDispatchError::host_contract_violation, "zero means indefinite, not an already-passed deadline");
    host.result = {HostWaitStatus::budget_exhausted, 0};
    expect(wait(far_deadline).error == MachTrapDispatchError::wait_budget_exhausted && state.x[0] == far_deadline,
           "runner wait-budget exhaustion is a dispatch stop rather than a fake guest interruption");
    host.result = {HostWaitStatus::unavailable, 0};
    expect(wait(1).error == MachTrapDispatchError::host_wait_failure && wait(1, false).error == MachTrapDispatchError::host_wait_failure,
           "unavailable wait sources fail explicitly");
    host.result.status = static_cast<HostWaitStatus>(99);
    expect(wait(1).error == MachTrapDispatchError::host_contract_violation, "unknown adapter wait outcomes are rejected");
    host.result = {HostWaitStatus::reached, std::numeric_limits<std::uint64_t>::max()};
    expect(wait(std::numeric_limits<std::uint64_t>::max()) && returned(0) && host.deadline == std::numeric_limits<std::uint64_t>::max(),
           "the wait trap does not sign-narrow a maximum uint64 deadline");

    host.result = {HostWaitStatus::reached, 103100000077ULL};
    expect(load(output, marker) && sleep(0, 1, 2, 900000000) && returned(0) && host.deadline == 103100000000ULL &&
               word(output) == encoded(103, 100000077), "relative sleep normalizes nanoseconds and returns the observed successful wake time");
    host.result = {HostWaitStatus::interrupted, 100500000000ULL};
    expect(sleep(0, 1, 2, 900000000) && returned(kMachKernAborted) && word(output) == encoded(103, 100000000),
           "interrupted clock_sleep returns the converted target rather than the early observation");
    auto waits = host.waits;
    expect(sleep(0, 0, 99, 0) && returned(0) && word(output) == encoded(100, 200000000) &&
               sleep(0, 1, 0, 0) && returned(0) && host.waits == waits,
           "absolute past and zero-duration relative sleeps complete without invoking a blocking wait");
    expect(sleep(0, 0, 100, 200000000) && returned(0) && host.waits == waits, "an equal clock deadline is an immediate success");

    const auto reply = context.allocate_reply_port();
    if (!reply) return EXIT_FAILURE;
    expect(context.enqueue_clock_reply(*reply, std::vector<std::byte>(40), 0) && context.pop_message(*reply) &&
               context.enqueue_clock_reply(*reply, std::vector<std::byte>(40), 1) && context.pop_message(*reply),
           "named clock rights are delivered for sleep tests");
    auto reads = host.clock_reads;
    expect(load(output, marker) && sleep(MachContext::kCalendarClockPort, 7, 1, 0xffffffffU) && returned(kMachKernFailure) &&
               word(output) == marker && host.clock_reads == reads && host.waits == waits,
           "valid calendar clocks are rejected before parameter checks or output writes");
    expect(sleep(0xdead, 0, 0, 0) && returned(kMachKernInvalidArgument) && context.release_clock_send_right(MachContext::kCalendarClockPort) &&
               sleep(MachContext::kCalendarClockPort, 0, 0, 0) && returned(kMachKernInvalidArgument) && host.clock_reads == reads &&
               word(output) == marker, "unknown and undelivered clock rights fail before observations and copyout");
    host.result = {HostWaitStatus::reached, 103100000077ULL};
    expect(sleep((1ULL << 50) | MachContext::kSystemClockPort, (1ULL << 40) | 1, (1ULL << 40) | 2, (1ULL << 40) | 900000000) &&
               returned(0) && host.deadline == 103100000000ULL && word(output) == encoded(103, 100000077),
           "clock port, type, seconds and nanoseconds use only their declared low 32 bits");
    expect(context.release_clock_send_right(MachContext::kSystemClockPort) && sleep(MachContext::kSystemClockPort, 1, 0, 0) &&
               returned(kMachKernInvalidArgument), "released named system clocks cannot be reused");

    reads = host.clock_reads;
    waits = host.waits;
    for (const auto nanos : {1000000000U, 0xffffffffU}) {
        expect(sleep(0, 1, 5, nanos) && returned(kMachKernInvalidValue) && word(output) == encoded(5, nanos),
               "invalid nanoseconds are returned unchanged with KERN_INVALID_VALUE");
    }
    expect(sleep(0, 0x100, 7, 123) && returned(kMachKernInvalidValue) && word(output) == encoded(7, 123) &&
               host.clock_reads == reads + 3 && host.waits == waits,
           "type validation follows the clock read and includes original-value copyout");
    expect(sleep(0, 2, 7, 123, unmapped) && returned(kMachKernInvalidValue), "invalid-parameter copyout faults do not replace the Mach result");
    expect(sleep(0, 1, 0, 0, unmapped) && returned(0), "successful immediate sleep ignores a bad wakeup pointer");
    host.result = {HostWaitStatus::reached, 101000000012ULL};
    expect(sleep(0, 0, 101, 0, unmapped) && returned(0) && host.deadline == 101000000000ULL,
           "a bad output pointer does not prevent a valid future wait");
    expect(load(base + page - 4, marker) && memory.protect_range(base + page, page, Protection::read) &&
               sleep(0, 0, 99, 0, base + page - 4) && returned(0) && word(base + page - 4) == marker &&
               memory.protect_range(base + page, page, Protection::read | Protection::write),
           "ignored cross-fragment copyout failures preserve the writable prefix");

    host.clock_error = kDarwinErrnoEio;
    expect(load(output, marker) && sleep(0, 2, 0, 0).error == MachTrapDispatchError::host_clock_failure && word(output) == marker &&
               sleep(0, 0, 0, 0, output, false).error == MachTrapDispatchError::host_clock_failure,
           "clock errors precede sleep validation without publishing the input structure");
    host.clock_error = 0;
    for (const auto status : {HostWaitStatus::unavailable, HostWaitStatus::budget_exhausted}) {
        host.result = {status, host.now};
        expect(sleep(0, 0, 101, 0).error == (status == HostWaitStatus::unavailable ? MachTrapDispatchError::host_wait_failure :
                                                                                              MachTrapDispatchError::wait_budget_exhausted) &&
                   word(output) == marker, "failed waits publish no wakeup record");
    }
    host.result = {HostWaitStatus::interrupted, host.now - 1};
    expect(sleep(0, 0, 101, 0).error == MachTrapDispatchError::host_contract_violation && word(output) == marker,
           "clock sleep rejects an interrupted wakeup that precedes its initial observation");
    host.result = {HostWaitStatus::reached, 100999999999ULL};
    expect(sleep(0, 0, 101, 0).error == MachTrapDispatchError::host_contract_violation && word(output) == marker,
           "clock sleep rejects an allegedly successful early wakeup");

    host.now = 0xffffffffULL * kGuestCounterFrequency + 900000000;
    waits = host.waits;
    expect(sleep(0, 1, 1, 200000000) && returned(0) && word(output) == encoded(0xffffffffU, 900000000) && host.waits == waits,
           "relative seconds/carry wrap in the legacy uint32 Mach clock domain before comparison");
    host.now = 100200000000ULL;
    expect(sleep(0, 1, 0xffffffffU, 0) && returned(0) && word(output) == encoded(100, 200000000) && host.waits == waits,
           "seconds retain unsigned Mach timespec interpretation rather than rejecting the signed high bit");
    host.now = std::numeric_limits<std::uint64_t>::max() - 5;
    const auto wrapped_seconds = static_cast<std::uint32_t>(host.now / kGuestCounterFrequency);
    expect(load(output, marker) && sleep(0, 0, wrapped_seconds + 1, 0).error == MachTrapDispatchError::wait_budget_exhausted &&
               word(output) == marker, "unrepresentable reconstructed deadlines stop before wrapping the native clock");
    expect(mach_trap_dispatch_error_name(MachTrapDispatchError::host_wait_failure) == "host_wait_failure" &&
               mach_trap_dispatch_error_name(MachTrapDispatchError::wait_budget_exhausted) == "wait_budget_exhausted",
           "wait dispatch stops have stable diagnostic names");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
