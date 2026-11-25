#include "macosarm/darwin_commpage.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <vector>

namespace {
using namespace macosarm;
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host : DarwinHostServices {
    std::uint64_t active = (1ULL << 60) + 17, sleep = 12345;
    std::uint32_t active_error{}, continuous_error{};
    unsigned active_reads{}, continuous_reads{}, base_reads{};
    bool throws{};
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    HostMonotonicTimeResult monotonic_time() override { ++active_reads; return {active, active_error}; }
    HostMonotonicTimeResult continuous_time() override { ++continuous_reads; return {active + sleep, continuous_error}; }
    HostMonotonicTimeResult continuous_time_base() override {
        ++base_reads;
        if (throws) throw 1;
        return {sleep, continuous_error};
    }
};
struct BracketHost final : DarwinHostServices {
    std::vector<HostMonotonicTimeResult> active;
    HostMonotonicTimeResult continuous;
    unsigned reads{}, continuous_reads{};
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    HostMonotonicTimeResult monotonic_time() override { return active.at(reads++); }
    HostMonotonicTimeResult continuous_time() override { ++continuous_reads; return continuous; }
    HostMonotonicTimeResult sample(std::uint64_t first, std::uint64_t middle, std::uint64_t last) {
        active = {{first, 0}, {last, 0}}; continuous = {middle, 0}; reads = continuous_reads = 0;
        return continuous_time_base();
    }
};
std::uint64_t word(GuestAddressSpace& memory, std::uint64_t address, unsigned size = 8) {
    std::array<std::byte, 8> bytes{};
    expect(static_cast<bool>(memory.read(address, std::span(bytes).first(size))), "clock word reads");
    std::uint64_t value{};
    for (unsigned i = 0; i < size; ++i) value |= std::to_integer<std::uint64_t>(bytes[i]) << (8U * i);
    return value;
}

void domain_tests() {
    GuestAddressSpace memory;
    MachContext context;
    Host host;
    CpuState state{};
    state.x.fill(0xdeadbeef); state.pstate = 0xb0000000U;
    state.x[16] = static_cast<std::uint32_t>(kMachTrapContinuousTime);
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    const auto result = dispatch_mach_trap(state, memory, svc, context, nullptr, &host);
    expect(result && state.x[0] == host.active + host.sleep && state.x[1] == 0xdeadbeef && state.pstate == 0xb0000000U &&
               host.continuous_reads == 1 && host.active_reads == 0, "continuous fast trap returns full-width suspend-inclusive time and preserves registers/flags");
    for (const auto value : {0ULL, std::numeric_limits<unsigned long long>::max()}) {
        host.active = value; host.sleep = 0;
        expect(dispatch_mach_trap(state, memory, svc, context, nullptr, &host) && state.x[0] == value,
               "zero and maximum continuous values remain successful samples");
    }
    state.x[0] = 777; host.continuous_error = kDarwinErrnoEio;
    expect(dispatch_mach_trap(state, memory, svc, context, nullptr, &host).error == MachTrapDispatchError::host_clock_failure && state.x[0] == 777 &&
               dispatch_mach_trap(state, memory, svc, context).error == MachTrapDispatchError::host_clock_failure,
           "failed and unavailable continuous services do not publish a synthetic timestamp");
    host.continuous_error = 0; host.active = 1000; host.sleep = 100000;
    const auto identity = context.main_thread_identity();
    state.x[16] = static_cast<std::uint32_t>(kMachTrapWaitUntil); state.x[0] = 1500;
    expect(dispatch_mach_trap(state, memory, svc, context, &identity, &host, true).blocked,
           "a deadline ahead of active time stays pending even when continuous time is far past it");
    host.sleep += 50000;
    expect(refresh_wait_deadlines(context, &host) == MachTrapDispatchError::none && !context.wait_continuation(identity)->result,
           "suspend time alone does not expire an active-time wait");
    host.active = 1500;
    expect(refresh_wait_deadlines(context, &host) == MachTrapDispatchError::none && context.take_wait_completion(identity)->result == 0,
           "active progress completes the deadline in its own domain");
}

void bracket_tests() {
    BracketHost host;
    expect(host.sample(100, 620, 120).nanoseconds == 500, "bracketing establishes a lower bound without adding query latency to sleep time");
    expect(host.sample(200, 730, 240).nanoseconds == 500, "a noisier sample cannot move the published suspend offset backwards");
    expect(host.sample(300, 815, 310).nanoseconds == 505, "a tighter sample can improve the offset bound");
    expect(host.sample(400, 1410, 410).nanoseconds == 1000, "new suspend time advances the offset while active time remains independent");
    expect(!host.sample(500, 599, 510) && !host.sample(600, 1700, 599), "decreasing suspend offset or active clock is rejected");
    expect(host.sample(600, 1600, 600).nanoseconds == 1000, "invalid observations leave the last valid bound available for recovery");
    host.active = {{0, kDarwinErrnoEio}}; host.reads = host.continuous_reads = 0;
    expect(!host.continuous_time_base() && host.reads == 1 && host.continuous_reads == 0, "first active-clock failure avoids further sampling");
    host.active = {{700, 0}}; host.continuous = {0, kDarwinErrnoEnosys}; host.reads = host.continuous_reads = 0;
    expect(!host.continuous_time_base() && host.reads == 1 && host.continuous_reads == 1, "unsupported continuous time does not fall back to active time");
    BracketHost limits;
    expect(limits.sample(0, 0, 0) && limits.sample(0, std::numeric_limits<std::uint64_t>::max(), 0).nanoseconds ==
               std::numeric_limits<std::uint64_t>::max(), "offset arithmetic preserves the complete unsigned range");
}

void commpage_tests() {
    GuestAddressSpace memory;
    Host host;
    expect(static_cast<bool>(materialize_darwin_commpage(memory)), "clock commpage materializes");
    const auto generation = memory.code_generation();
    const auto backing = memory.backing_at(kDarwinCommpageDataAddress);
    std::array<std::byte, 56> output;
    output.fill(std::byte{0xa5});
    const auto sentinel = output;
    expect(memory.read(kDarwinCommpageContinuousBaseAddress, output).error == VmError::backing_unavailable && output == sentinel,
           "unbound clock fields fail instead of exposing zero or a dangling clock adapter");
    expect(word(memory, kDarwinCommpageUserTimebaseAddress, 1) == 1 && word(memory, kDarwinCommpageContinuousHardwareAddress, 1) == 0 &&
               word(memory, kDarwinCommpageApproximateSupportedAddress, 1) == 1 && word(memory, kDarwinCommpageTimebaseOffsetAddress) == 0 &&
               word(memory, kDarwinCommpageDataAddress + 0x25, 1) == 14 && word(memory, kDarwinCommpageUserPageShift64Address, 1) == 14,
           "static clock selection and legacy/current page shifts describe the virtual ARM64 machine");
    {
        DarwinCommpageClockScope scope(memory, &host);
        expect(word(memory, kDarwinCommpageContinuousBaseAddress) == host.sleep && host.active_reads == 0 && host.base_reads == 1,
               "timebase reads ask only for the bound suspend offset");
        expect(word(memory, kDarwinCommpageApproximateTimeAddress) == host.active && host.active_reads == 1,
               "approximate reads expose a current active sample through the same clock source");
        expect(word(memory, kDarwinCommpageApproximateTimeAddress + 2, 3) == ((host.active >> 16) & 0xffffff),
               "partial clock-field reads retain little-endian byte semantics");
        Host other; other.active = 12; other.sleep = 99;
        {
            DarwinCommpageClockScope nested(memory, &other);
            expect(word(memory, kDarwinCommpageApproximateTimeAddress) == 12 && word(memory, kDarwinCommpageContinuousBaseAddress) == 99,
                   "nested execution uses its own adapter");
        }
        expect(word(memory, kDarwinCommpageApproximateTimeAddress) == host.active, "leaving nested execution restores the outer adapter");
        {
            DarwinCommpageClockScope absent(memory, nullptr);
            expect(memory.read(kDarwinCommpageContinuousBaseAddress, output).error == VmError::backing_unavailable,
                   "adapter-free nested execution cannot reuse a preceding adapter");
        }
        host.continuous_error = kDarwinErrnoEio;
        const auto reads = host.active_reads;
        expect(memory.read(kDarwinCommpageContinuousBaseAddress, output).error == VmError::backing_unavailable && output == sentinel &&
                   host.active_reads == reads, "a failing broad clock read is staged before touching output or sampling later fields");
        host.continuous_error = 0; host.active_error = kDarwinErrnoEio;
        expect(memory.read(kDarwinCommpageContinuousBaseAddress, output).error == VmError::backing_unavailable && output == sentinel,
               "failure of the second clock field still preserves the complete caller buffer");
        host.active_error = 0; host.throws = true;
        expect(memory.read(kDarwinCommpageContinuousBaseAddress, output).error == VmError::backing_unavailable,
               "throwing adapters cannot escape a memory-backing callback");
        host.throws = false;
        expect(memory.protect_range(kDarwinCommpageDataAddress, memory.kPageSize, Protection::read | Protection::write).error == VmError::protection &&
                   memory.protect_range(kDarwinCommpageReadOnlyAddress, memory.kPageSize, Protection::read | Protection::execute).error == VmError::protection,
               "guest permission changes cannot make commpages writable or executable");
        expect(memory.protect_range(kDarwinCommpageDataAddress, memory.kPageSize, Protection::none) &&
                   memory.read(kDarwinCommpageContinuousBaseAddress, output).error == VmError::protection &&
                   memory.protect_range(kDarwinCommpageDataAddress, memory.kPageSize, Protection::read), "guest read protection precedes clock callbacks");
        expect(memory.unmap(kDarwinCommpageDataAddress, memory.kPageSize) &&
                   memory.map(kDarwinCommpageDataAddress, memory.kPageSize, Protection::read | Protection::write) &&
                   memory.write(kDarwinCommpageContinuousBaseAddress, sentinel), "guest replacement commpage mapping creates ordinary independent memory");
        {
            DarwinCommpageClockScope replacement(memory, &other);
            expect(memory.read(kDarwinCommpageContinuousBaseAddress, output) && output == sentinel,
                   "clock binding never overlays a guest replacement allocation");
        }
    }
    expect(backing && backing->read(0x98, output).error == VmError::backing_unavailable,
           "retaining old backing does not retain an execution adapter after scope teardown");
    expect(memory.code_generation() == generation, "clock observations and data-only replacement leave executable translations valid");
}
}

int main() {
    domain_tests();
    bracket_tests();
    commpage_tests();
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
