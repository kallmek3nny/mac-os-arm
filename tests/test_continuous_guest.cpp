#include "macosarm/darwin_commpage.hpp"
#include "macosarm/dynarmic_backend.hpp"
#include "macosarm/session.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>

namespace {
using namespace macosarm;
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : DarwinHostServices {
    std::uint64_t active = 1000000000000ULL, sleep = 20000;
    unsigned base_reads{};
    bool fail_base{};
    std::vector<std::byte> output;
    HostWriteResult write(std::int32_t fd, std::span<const std::byte> bytes) override {
        if (fd != 1) return {0, 9};
        output.insert(output.end(), bytes.begin(), bytes.end());
        return {bytes.size(), 0};
    }
    HostMonotonicTimeResult monotonic_time() override {
        const auto value = active;
        active += 100;
        return {value, 0};
    }
    HostMonotonicTimeResult continuous_time() override {
        auto time = monotonic_time();
        time.nanoseconds += sleep;
        return time;
    }
    HostMonotonicTimeResult continuous_time_base() override {
        if (++base_reads == 2) sleep += 5000; // Suspend between the wrapper's two base reads.
        return {sleep, fail_base ? kDarwinErrnoEio : 0};
    }
};
struct Trace final : ProcessTraceSink {
    std::vector<ProcessTrapTrace> events;
    void on_supervisor_call(const ProcessTrapTrace& event) override { events.push_back(event); }
};
}

int main(int argc, char** argv) {
    if (argc != 2) return EXIT_FAILURE;
    std::ifstream stream(argv[1], std::ios::binary);
    const std::vector<char> raw{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    std::vector<std::byte> image;
    for (const auto byte : raw) image.push_back(static_cast<std::byte>(static_cast<unsigned char>(byte)));
    DynarmicBackend backend;
    Host host;
    Trace trace;
    SessionConfig config;
    config.instruction_budget = 100000;
    config.trace_sink = &trace;
    const auto result = run_macho_session(image, backend, host, config);
    if (!result || result.process.reason != ProcessStopReason::exited || result.process.exit_status != 0) {
        std::cerr << "session=" << session_error_name(result.error) << " process=" << process_stop_reason_name(result.process.reason)
                  << " vm=" << vm_error_name(result.process.vm_error) << " exit=" << result.process.exit_status << '\n';
    }
    expect(result && result.process.reason == ProcessStopReason::exited && result.process.exit_status == 0 && host.output.size() == 80,
           "compiled continuous and approximate wrappers execute through the real process entry path");
    if (host.output.size() == 80) {
        const auto word = [&](std::size_t offset, unsigned size = 8) {
            std::uint64_t value{};
            for (unsigned i = 0; i < size; ++i) value |= std::to_integer<std::uint64_t>(host.output[offset + i]) << (8U * i);
            return value;
        };
        expect(word(64, 4) == 1 && word(68, 4) == 0x10001 && word(56) == 25000 && host.base_reads >= 6,
               "a suspend-offset change triggers exactly one compiled retry before publishing a coherent continuous sample");
        expect(word(32) > word(16) + 5000 && word(48) > word(40) + 25000 && word(72) > word(8),
               "continuous clocks include suspend progress while approximate copyin uses live active time after backend return");
    }
    const auto count = [&](std::int64_t number) {
        return std::count_if(trace.events.begin(), trace.events.end(), [number](const auto& event) { return event.number == number; });
    };
    expect(count(-4) == 2 && count(-3) == 0 && count(4) == 2 && count(1) == 1,
           "commpage wrappers run their load/MRS paths without fabricated time syscalls");
    Host failed; failed.fail_base = true;
    const auto unavailable = run_macho_session(image, backend, failed);
    expect(unavailable && unavailable.process.reason == ProcessStopReason::memory_fault &&
               unavailable.process.vm_error == VmError::backing_unavailable && failed.output.empty(),
           "a failed commpage clock stops compiled execution without stale zero data");

    GuestAddressSpace memory;
    constexpr std::uint64_t code = 0x100000000ULL;
    expect(materialize_darwin_commpage(memory) && memory.map(code, memory.kPageSize, Protection::read | Protection::execute),
           "standalone backend clock memory maps");
    const std::array<std::byte, 4> load{std::byte{0x20}, std::byte{0x00}, std::byte{0x40}, std::byte{0xf9}}; // LDR X0,[X1]
    expect(static_cast<bool>(memory.load_bytes(code, load)), "standalone clock instruction loads");
    CpuState state{}; state.pc = code; state.x[1] = kDarwinCommpageApproximateTimeAddress;
    const auto expected = host.active;
    expect(backend.run_with_counter(state, memory, 1, host).reason == StopReason::instruction_budget && state.x[0] == expected,
           "standalone counter-backed execution binds the commpage for data loads");
    state.pc = code;
    const auto detached = backend.run(state, memory, 1);
    expect(detached.reason == StopReason::memory_fault && detached.vm_error == VmError::backing_unavailable,
           "the backend releases its commpage adapter before returning to its caller");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
