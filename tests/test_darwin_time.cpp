#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <bit>
#include <cstdlib>
#include <iostream>
#include <limits>

namespace {
constexpr std::uint64_t base = 0x100000000ULL;
constexpr auto page = macosarm::GuestAddressSpace::kPageSize;
constexpr auto tv = base + 128, tz = base + 160, absolute = base + 176, end = base + 2 * page;
constexpr auto marker = 0xa5a5a5a5a5a5a5a5ULL;
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : macosarm::DarwinHostServices {
    std::int64_t seconds = -31536000;
    std::uint32_t microseconds = 123456, error{};
    std::uint64_t counter = (1ULL << 60) + 123;
    unsigned wall_reads{}, pairs{}, counter_reads{};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostWallClockResult wall_clock() override { ++wall_reads; return {seconds, microseconds, error}; }
    macosarm::HostClockPairResult wall_clock_with_absolute_time() override { ++pairs; return {{seconds, microseconds, error}, counter}; }
    macosarm::HostMonotonicTimeResult monotonic_time() override { ++counter_reads; return {counter, error}; }
};
}

int main() {
    using namespace macosarm;
    GuestAddressSpace memory;
    MachContext context;
    CpuState state;
    Host host;
    const ExecutionResult svc{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    expect(static_cast<bool>(memory.map(base, 2 * page, Protection::read | Protection::write)), "time result pages map");
    const auto load = [&](std::uint64_t address, std::uint64_t value) {
        std::array<std::byte, 8> bytes{};
        for (unsigned i = 0; i < 8; ++i) bytes[i] = std::byte((value >> (i * 8)) & 255);
        return static_cast<bool>(memory.write(address, bytes));
    };
    const auto word = [&](std::uint64_t address, unsigned width = 8) {
        std::array<std::byte, 8> bytes{};
        expect(static_cast<bool>(memory.read(address, std::span{bytes}.first(width))), "time bytes are readable");
        std::uint64_t value{};
        for (unsigned i = 0; i < width; ++i) value |= std::to_integer<std::uint64_t>(bytes[i]) << (i * 8);
        return value;
    };
    const auto bsd = [&](std::uint64_t time, std::uint64_t zone, std::uint64_t ticks) {
        state = {}; state.x[16] = kDarwinSysGettimeofday | (1ULL << 50);
        state.x[0] = time; state.x[1] = zone; state.x[2] = ticks;
        state.pstate = 0xb0000000U;
        return dispatch_darwin_syscall(state, memory, svc, host);
    };
    const auto mach = [&](std::uint64_t number, std::uint64_t pointer = absolute, bool attached = true) {
        state = {}; state.x[16] = number; state.x[0] = pointer; state.pstate = 0xb0000000U;
        return dispatch_mach_trap(state, memory, svc, context, nullptr, attached ? &host : nullptr);
    };
    expect(bsd(tv, tz, absolute) && state.x[0] == 0 && state.pstate == 0x90000000U && host.pairs == 1 &&
               host.wall_reads == 0 && host.counter_reads == 0 && word(tv) == static_cast<std::uint64_t>(host.seconds) &&
               word(tv + 8, 4) == host.microseconds && word(tv + 12, 4) == 0 && word(tz) == 0 && word(absolute) == host.counter,
           "gettimeofday stages one paired sample and encodes full-width wall/counter values with BSD carry semantics");
    host.seconds = 0x100000005LL;
    expect(bsd(tv, 0, absolute) && word(tv) == static_cast<std::uint64_t>(host.seconds), "paired wall seconds retain post-2106 values");
    expect(bsd(0, 0, absolute) && state.x[0] == 0 && word(absolute) == host.counter && host.pairs == 3,
           "absolute-only requests still sample the clock pair");
    const auto pair_count = host.pairs;
    expect(bsd(tv, tz, 0) && host.wall_reads == 1 && host.pairs == pair_count && bsd(0, tz, 0) && host.wall_reads == 1 &&
               bsd(0, 0, 0) && host.pairs == pair_count, "wall-only and timezone-only calls select exactly the necessary observations");
    expect(load(tv, marker) && load(tz, marker) && load(absolute, marker) && bsd(end, tz, absolute) &&
               state.x[0] == kDarwinErrnoEfault && host.pairs == pair_count && word(tz) == marker && word(absolute) == marker,
           "invalid initial timeval prevents sampling or later output");
    expect(bsd(tv, end, absolute) && state.x[0] == kDarwinErrnoEfault && word(tv) == static_cast<std::uint64_t>(host.seconds) &&
               word(absolute) == marker, "timezone faults follow timeval output and stop absolute-time copyout");
    expect(load(tz, marker) && bsd(tv, tz, end) && state.x[0] == kDarwinErrnoEfault && word(tz) == 0,
           "absolute-time faults retain earlier wall and timezone outputs");
    expect(load(end - 4, marker) == false, "overflowing sentinel write is rejected");
    expect(load(base + page - 4, marker) && memory.protect_range(base + page, page, Protection::read) &&
               bsd(tv, 0, base + page - 4) && state.x[0] == kDarwinErrnoEfault && word(base + page - 4) == marker &&
               memory.protect_range(base + page, page, Protection::read | Protection::write),
           "a protected later absolute-time fragment prevents prefix modification");
    expect(bsd(tv, tv, tv) && state.x[0] == 0 && word(tv) == host.counter && word(tv + 8, 4) == host.microseconds,
           "overlapping outputs follow timeval, timezone, then absolute-time order");
    for (const auto error : {kDarwinErrnoEio, kDarwinErrnoEnosys}) {
        host.error = error;
        expect(load(tv, marker) && load(tz, marker) && load(absolute, marker) && bsd(tv, tz, absolute) &&
                   state.x[0] == error && (state.pstate & kA64PstateCarry) && word(tv) == marker && word(tz) == marker && word(absolute) == marker,
               "failed pair reads expose neither half of the observation");
    }
    host.error = 0; host.microseconds = 1000000;
    expect(bsd(tv, tz, absolute).error == SyscallDispatchError::host_contract_violation && word(tv) == marker && word(absolute) == marker,
           "invalid paired microseconds are a host contract violation");
    host.microseconds = 1;
    for (const auto ticks : {std::uint64_t{0}, std::numeric_limits<std::uint64_t>::max()}) {
        host.counter = ticks;
        expect(mach(static_cast<std::uint32_t>(-3)) && state.x[0] == ticks && state.pstate == 0xb0000000U,
               "w16-encoded absolute-time traps preserve every counter bit and NZCV");
        expect(mach(std::bit_cast<std::uint64_t>(kMachTrapAbsoluteTime)) && state.x[0] == ticks &&
                   mach(0x87654321fffffffdULL) && state.x[0] == ticks,
               "trap dispatch reads the signed low word for both sign-extended and arbitrary upper bits");
    }
    host.error = kDarwinErrnoEio;
    expect(mach(static_cast<std::uint32_t>(-3)).error == MachTrapDispatchError::host_clock_failure && state.x[0] == absolute &&
               mach(static_cast<std::uint32_t>(-3), absolute, false).error == MachTrapDispatchError::host_clock_failure && state.x[0] == absolute,
           "failed or absent absolute-time sources stop without inventing a timestamp");
    const auto counter_reads = host.counter_reads;
    expect(mach(static_cast<std::uint32_t>(-89)) && state.x[0] == 0 && state.pstate == 0xb0000000U &&
               word(absolute) == 0x100000001ULL && host.counter_reads == counter_reads,
           "timebase trap returns the invariant nanosecond ratio without reading a clock");
    expect(mach(static_cast<std::uint32_t>(-89), end) && state.x[0] == 0,
           "XNU timebase trap ignores copyout faults and still returns success");
    expect(load(base + page - 4, marker) && memory.protect_range(base + page, page, Protection::read) &&
               mach(static_cast<std::uint32_t>(-89), base + page - 4) && state.x[0] == 0 && word(base + page - 4) == marker &&
               memory.protect_range(base + page, page, Protection::read | Protection::write),
           "ignored timebase copyout failure still preserves the valid prefix of a protected span");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
