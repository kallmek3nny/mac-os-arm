#pragma once

#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <limits>
#include <vector>

namespace semaphore_test {

inline int failures{};
inline void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
inline void put(std::span<std::byte> bytes, unsigned offset, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) bytes[offset + i] = std::byte((value >> (i * 8)) & 255U);
}
inline std::uint32_t word(std::span<const std::byte> bytes, unsigned offset) {
    std::uint32_t value{};
    for (unsigned i = 0; i < 4; ++i) value |= std::to_integer<std::uint32_t>(bytes[offset + i]) << (i * 8);
    return value;
}

struct Host final : macosarm::DarwinHostServices {
    std::uint64_t now = 1000000000000ULL, last_deadline{}, wakeup{};
    std::int64_t wall_seconds = 1700000000;
    std::uint32_t wall_microseconds = 200000, clock_error{}, wall_error{};
    unsigned clock_reads{}, wall_reads{}, waits{};
    bool explicit_wakeup{};
    macosarm::HostWaitStatus status{macosarm::HostWaitStatus::reached};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostMonotonicTimeResult monotonic_time() override { ++clock_reads; return {now, clock_error}; }
    macosarm::HostWallClockResult wall_clock() override { ++wall_reads; return {wall_seconds, wall_microseconds, wall_error}; }
    macosarm::HostWaitResult wait_until(std::uint64_t deadline) override {
        ++waits; last_deadline = deadline;
        return {status, explicit_wakeup ? wakeup : std::max(now, deadline)};
    }
};

struct Fixture {
    static constexpr std::uint64_t base = 0x100000000ULL;
    static constexpr auto page = macosarm::GuestAddressSpace::kPageSize;
    macosarm::GuestAddressSpace memory;
    macosarm::MachContext context;
    macosarm::CpuState state;
    Host host;
    std::uint32_t reply{};

    Fixture() {
        expect(static_cast<bool>(memory.map(base, 2 * page, macosarm::Protection::read | macosarm::Protection::write)), "semaphore memory maps");
        const auto port = context.allocate_reply_port();
        expect(port.has_value(), "semaphore reply queue allocates");
        reply = port.value_or(0);
    }
    macosarm::MachTrapDispatchResult mach(std::int64_t number, std::array<std::uint64_t, 7> args = {}, bool attached = true) {
        state = {}; state.x[16] = static_cast<std::uint32_t>(number); state.pstate = 0xb0000000U;
        std::copy(args.begin(), args.end(), state.x.begin());
        return macosarm::dispatch_mach_trap(state, memory,
            {macosarm::StopReason::supervisor_call, 1, macosarm::kDarwinSvcImmediate, macosarm::VmError::none},
            context, nullptr, attached ? &host : nullptr);
    }
    macosarm::SyscallDispatchResult bsd(std::uint64_t number, std::array<std::uint64_t, 6> args) {
        state = {}; state.x[16] = number; state.pstate = 0xb0000000U;
        std::copy(args.begin(), args.end(), state.x.begin());
        return macosarm::dispatch_darwin_syscall(state, memory,
            {macosarm::StopReason::supervisor_call, 1, macosarm::kDarwinSvcImmediate, macosarm::VmError::none}, host, context);
    }
    std::vector<std::byte> create_request(std::int32_t count, std::uint32_t policy = 0) const {
        std::vector<std::byte> bytes(40);
        put(bytes, 0, 19U | (21U << 8)); put(bytes, 4, 40); put(bytes, 8, context.task_self_port());
        put(bytes, 12, reply); put(bytes, 20, 3418); bytes[28] = std::byte{1};
        put(bytes, 32, policy); put(bytes, 36, static_cast<std::uint32_t>(count));
        return bytes;
    }
    std::vector<std::byte> destroy_request(std::uint32_t port) const {
        std::vector<std::byte> bytes(40);
        put(bytes, 0, 0x80000000U | 19U | (21U << 8)); put(bytes, 4, 40); put(bytes, 8, context.task_self_port());
        put(bytes, 12, reply); put(bytes, 20, 3419); put(bytes, 24, 1); put(bytes, 28, port); bytes[38] = std::byte{17};
        return bytes;
    }
    macosarm::MachTrapDispatchResult receive(std::uint32_t capacity = 256, std::uint64_t address = base) {
        return mach(-31, {address, 2, 0, capacity, reply, 0, 0});
    }
    bool send(const std::vector<std::byte>& bytes, std::uint32_t options = 3, std::uint32_t capacity = 256) {
        return memory.write(base, bytes) && mach(-31, {base, options, bytes.size(), capacity, reply, 0, 0});
    }
    std::array<std::byte, 64> read() const {
        std::array<std::byte, 64> bytes{};
        expect(static_cast<bool>(memory.read(base, bytes)), "semaphore result bytes read");
        return bytes;
    }
    bool kernel(std::uint32_t code) const { return state.x[0] == code && state.pstate == 0xb0000000U; }
    bool posix(std::uint32_t code) const { return state.x[0] == code && state.pstate == (code == 0 ? 0x90000000U : 0xb0000000U); }
    bool reply_error(std::uint32_t id, std::uint32_t code) const {
        const auto bytes = read();
        return kernel(0) && word(bytes, 0) == (18U << 8) && word(bytes, 4) == 36 && word(bytes, 20) == id + 100 &&
            word(bytes, 24) == 0 && word(bytes, 28) == 1 && word(bytes, 32) == code;
    }
    std::uint32_t create(std::int32_t count = 0, std::uint32_t policy = 0) {
        expect(send(create_request(count, policy)), "semaphore create request dispatches");
        const auto bytes = read();
        if (!kernel(0) || word(bytes, 4) != 40 || (word(bytes, 0) & 0x80000000U) == 0) return 0;
        return word(bytes, 28);
    }
};

} // namespace semaphore_test
