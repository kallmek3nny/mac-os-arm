#include "macosarm/dynarmic_backend.hpp"
#include "macosarm/guest_threads.hpp"
#include "macosarm/image_loader.hpp"
#include "macosarm/macho.hpp"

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
    unsigned writes{}, waits{};
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { ++writes; return {0, 9}; }
    HostWaitResult wait_until(std::uint64_t) override { ++waits; return {}; }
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
    const auto parsed = macho::parse(image);
    if (!parsed) return EXIT_FAILURE;
    GuestAddressSpace memory;
    const auto loaded = load_executable(parsed.image, image, memory);
    if (!loaded) return EXIT_FAILURE;
    constexpr std::uint64_t shared = 0x200000000ULL, stack = 0x210000000ULL, budget = 100000;
    expect(memory.map(shared, memory.kPageSize, Protection::read | Protection::write) &&
               memory.map(stack, memory.kPageSize, Protection::read | Protection::write), "compiled IPC memory maps");
    MachContext context;
    GuestThreadGroup group(memory, context, budget);
    CpuState state{};
    expect(static_cast<bool>(initialize_cpu(state, loaded.image, stack + memory.kPageSize)), "compiled IPC entry initializes");
    state.x[0] = 0xffffffffU; state.x[1] = shared;
    const auto client = group.add_main(state);
    state.x[0] = 0xfffffffeU;
    const auto server = group.add_owned_worker(state, memory.kPageSize);
    if (!client || !server) return EXIT_FAILURE;
    Host host;
    Trace trace;
    DynarmicBackend backend;
    const auto result = group.run_scheduled(backend, host, {11, 20000, true}, &trace);
    if (result.stop != GuestScheduleStop::complete) {
        std::cerr << "scheduler=" << guest_schedule_stop_name(result.stop) << " instructions=" << result.instructions_executed;
        if (result.process) std::cerr << " process=" << process_stop_reason_name(result.process->reason)
                                     << " vm=" << vm_error_name(result.process->vm_error);
        std::cerr << '\n';
    }
    expect(result.stop == GuestScheduleStop::complete && result.dispatches > 2 && result.idle_waits == 0 &&
               result.instructions_executed == budget - group.remaining_budget() && !group.stopped(),
           "compiled request/reply contexts complete with bounded scheduling and exact CPU accounting");
    std::array<std::byte, 20> output{};
    expect(static_cast<bool>(memory.read(shared, output)), "compiled IPC state reads");
    const auto word = [&](unsigned offset) {
        std::uint32_t value{};
        for (unsigned i = 0; i < 4; ++i) value |= std::to_integer<std::uint32_t>(output[offset + i]) << (8U * i);
        return value;
    };
    expect(word(0) != 0 && word(4) == 1 && word(8) == 1 && word(12) == 0 && word(16) == 0 &&
               context.port_type(word(0)).result == kMachKernInvalidName && host.waits == 0 && host.writes == 0,
           "the guest creates, uses and destroys its own endpoints and consumes a one-use reply right");
    const auto count = [&](std::int64_t number) {
        return std::count_if(trace.events.begin(), trace.events.end(), [number](const auto& event) { return event.number == number; });
    };
    expect(count(-16) == 2 && count(-26) == 1 && count(-21) == 1 && count(-19) == 1 && count(kDarwinSysBsdthreadTerminate) == 2,
           "endpoint creation and teardown are real guest traps rather than host fixture setup");
    expect(group.find(client.thread_id)->instructions_executed + group.find(server.thread_id)->instructions_executed == result.instructions_executed &&
               group.reap_stopped_worker(server.thread_id), "thread counters reconcile and the server stack can be reaped");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
