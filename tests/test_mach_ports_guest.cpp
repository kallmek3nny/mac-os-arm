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
    std::uint64_t now = 1'000'000;
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { ++writes; return {0, 9}; }
    HostMonotonicTimeResult monotonic_time() override { return {now, 0}; }
    HostWaitResult wait_until(std::uint64_t deadline) override {
        ++waits;
        now = deadline;
        return {HostWaitStatus::reached, now};
    }
};
struct Trace final : ProcessTraceSink {
    std::vector<ProcessTrapTrace> events;
    void on_supervisor_call(const ProcessTrapTrace& event) override { events.push_back(event); }
};
}

bool run_exchange(std::span<const std::byte> image, bool vector) {
    const auto parsed = macho::parse(image);
    if (!parsed) return false;
    GuestAddressSpace memory;
    const auto loaded = load_executable(parsed.image, image, memory);
    if (!loaded) return false;
    constexpr std::uint64_t shared = 0x200000000ULL, stack = 0x210000000ULL, budget = 100000;
    expect(memory.map(shared, memory.kPageSize, Protection::read | Protection::write) &&
               memory.map(stack, memory.kPageSize, Protection::read | Protection::write), "compiled IPC memory maps");
    MachContext context;
    GuestThreadGroup group(memory, context, budget);
    CpuState state{};
    expect(static_cast<bool>(initialize_cpu(state, loaded.image, stack + memory.kPageSize)), "compiled IPC entry initializes");
    state.x[0] = vector ? 0xfffffffdU : 0xffffffffU;
    state.x[1] = shared;
    const auto client = group.add_main(state);
    state.x[0] = vector ? 0xfffffffcU : 0xfffffffeU;
    const auto server = group.add_owned_worker(state, memory.kPageSize);
    if (!client || !server) return false;
    Host host;
    Trace trace;
    DynarmicBackend backend;
    const auto combined_trap = vector ? kMachTrapMessage2 : kMachTrapMessageOverwrite;
    const auto combined_options = vector ? 0x500000803ULL : 3ULL;
    const auto is_combined = [&](const ProcessTrapTrace& event) {
        return event.number == combined_trap && event.arguments[1] == combined_options;
    };
    const auto client_waits_for = [&](MachWaitKind kind) {
        const auto* wait = context.wait_continuation(context.main_thread_identity());
        return wait && wait->kind == kind && wait->call_number == combined_trap && !wait->result &&
               group.find(client.thread_id)->status == GuestThreadStatus::blocked &&
               std::none_of(trace.events.begin(), trace.events.end(), is_combined);
    };
    const auto parked = group.run_slice(client.thread_id, backend, host, 1000, &trace);
    if (!parked || parked.process.reason != ProcessStopReason::blocked || !client_waits_for(MachWaitKind::message_send)) {
        expect(false, "a combined call parks on a full send queue and defers its trace");
        return false;
    }
    const auto combined_data = context.wait_continuation(context.main_thread_identity())->arguments[0];
    if (vector) {
        std::array<std::byte, 8> pointer{};
        if (!memory.read(combined_data + 24, pointer)) return false;
        std::uint64_t auxiliary_address{};
        for (std::size_t i = 0; i < pointer.size(); ++i) {
            auxiliary_address |= std::to_integer<std::uint64_t>(pointer[i]) << (i * 8);
        }
        const std::array<std::byte, 48> cleared{};
        expect(memory.write(combined_data, cleared) && memory.write(auxiliary_address + 8, pointer),
               "guest memory can change the parked vectors and source auxiliary payload");
    }
    const auto drained = group.run_slice(server.thread_id, backend, host, 1000, &trace);
    const auto receiving = group.run_slice(client.thread_id, backend, host, 1000, &trace);
    expect(drained && drained.process.reason == ProcessStopReason::yielded && receiving &&
               receiving.process.reason == ProcessStopReason::blocked && receiving.process.instructions_executed == 0 &&
               client_waits_for(MachWaitKind::message_receive),
           "draining the full queue advances the same trap into a port-set receive without executing guest instructions");
    const auto result = group.run_scheduled(backend, host, {11, 20000, true}, &trace);
    if (result.stop != GuestScheduleStop::complete) {
        std::cerr << "scheduler=" << guest_schedule_stop_name(result.stop) << " instructions=" << result.instructions_executed;
        if (result.process) std::cerr << " process=" << process_stop_reason_name(result.process->reason)
                                     << " vm=" << vm_error_name(result.process->vm_error);
        std::cerr << '\n';
    }
    const auto total = parked.process.instructions_executed + drained.process.instructions_executed +
        receiving.process.instructions_executed + result.instructions_executed;
    expect(result.stop == GuestScheduleStop::complete && result.dispatches > 2 && result.idle_waits == 1 &&
               total == budget - group.remaining_budget() && !group.stopped(),
           "compiled request/reply contexts complete with bounded scheduling and exact CPU accounting");
    std::array<std::byte, 20> output{};
    expect(static_cast<bool>(memory.read(shared, output)), "compiled IPC state reads");
    const auto word = [&](unsigned offset) {
        std::uint32_t value{};
        for (unsigned i = 0; i < 4; ++i) value |= std::to_integer<std::uint32_t>(output[offset + i]) << (8U * i);
        return value;
    };
    expect(word(0) != 0 && word(4) == 1 && word(8) == 1 && word(12) == 0 && word(16) == 0 &&
               context.port_type(word(0)).result == kMachKernInvalidName && host.waits == 1 && host.now == 6'000'000 && host.writes == 0,
           "the guest creates, uses and destroys its own endpoints and consumes a one-use reply right");
    const auto count = [&](std::int64_t number) {
        return std::count_if(trace.events.begin(), trace.events.end(), [number](const auto& event) { return event.number == number; });
    };
    expect(count(-16) == 2 && count(-24) == 1 && count(-26) == 1 && count(-19) == 1 && count(-22) == 1 && count(-18) == 1 &&
               count(kDarwinSysBsdthreadTerminate) == 2,
           "endpoint and port-set creation, membership and teardown execute as real guest traps");
    const auto combined = std::find_if(trace.events.begin(), trace.events.end(), is_combined);
    expect(std::count_if(trace.events.begin(), trace.events.end(), is_combined) == 1 && combined != trace.events.end() &&
               combined->result == 0 && combined->arguments[0] == combined_data &&
               (vector || (combined->arguments[7] != 0 && combined->arguments[7] != combined_data)),
           "the combined call traces once with its original arguments after two parks");
    expect(std::count_if(trace.events.begin(), trace.events.end(), [](const auto& event) {
               return event.number == kMachTrapMessage && event.arguments[1] == 3 && event.result == 0;
           }) == 2, "both destruction RPCs complete and trace once");
    const auto packed_count = [&](std::uint64_t options, std::uint32_t status) {
        return std::count_if(trace.events.begin(), trace.events.end(), [&](const auto& event) {
            return event.number == kMachTrapMessage2 && event.arguments[1] == options && event.result == status;
        });
    };
    const auto receive_options = vector ? 0x100000802ULL : kMachRcvMsg;
    const auto send_options = vector ? 0x500000011ULL : 0x400000011ULL;
    expect(count(kMachTrapMessage2) == (vector ? 4 : 3) && packed_count(receive_options, 0) == 1 && packed_count(send_options, 0) == 1,
           "packed receives and the packed send-once reply each trace once");
    expect(std::count_if(trace.events.begin(), trace.events.end(), [](const auto& event) {
               return event.number == kMachTrapMessage2 && event.arguments[1] == (kMachRcvMsg | kMachRcvTimeout) &&
                   (event.arguments[5] >> 32) != 0 && static_cast<std::uint32_t>(event.arguments[7]) == 5 &&
                   event.result == kMachRcvTimedOut;
           }) == 1, "packed timeout traces its original receive name and five-millisecond timeout");
    expect(group.find(client.thread_id)->instructions_executed + group.find(server.thread_id)->instructions_executed == total &&
               group.reap_stopped_worker(server.thread_id), "thread counters reconcile and the server stack can be reaped");
    return true;
}

int main(int argc, char** argv) {
    if (argc != 2) return EXIT_FAILURE;
    std::ifstream stream(argv[1], std::ios::binary);
    const std::vector<char> raw{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    std::vector<std::byte> image;
    for (const auto byte : raw) image.push_back(static_cast<std::byte>(static_cast<unsigned char>(byte)));
    const bool overwrite = run_exchange(image, false);
    const bool vector = run_exchange(image, true);
    return overwrite && vector && failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
