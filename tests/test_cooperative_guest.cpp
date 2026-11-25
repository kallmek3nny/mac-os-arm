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
#include <string_view>
#include <vector>

namespace {
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : macosarm::DarwinHostServices {
    std::uint64_t now = 5000000000ULL;
    unsigned waits{}, writes{};
    bool advance_on_wait{};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { ++writes; return {0, 9}; }
    macosarm::HostMonotonicTimeResult monotonic_time() override { return {now, 0}; }
    macosarm::HostWaitResult wait_until(std::uint64_t deadline) override {
        ++waits;
        if (!advance_on_wait) return {};
        now = std::max(now, deadline);
        return {macosarm::HostWaitStatus::reached, now};
    }
};
struct Trace final : macosarm::ProcessTraceSink {
    std::vector<macosarm::ProcessTrapTrace> events;
    void on_supervisor_call(const macosarm::ProcessTrapTrace& event) override { events.push_back(event); }
};
}

int main(int argc, char** argv) {
    using namespace macosarm;
    const bool automatic = argc == 3 && std::string_view(argv[2]) == "automatic";
    if (argc != 2 && !automatic) return EXIT_FAILURE;
    std::ifstream stream(argv[1], std::ios::binary);
    const std::vector<char> raw{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    if (raw.empty()) return EXIT_FAILURE;
    std::vector<std::byte> image;
    image.reserve(raw.size());
    for (const auto byte : raw) image.push_back(static_cast<std::byte>(static_cast<unsigned char>(byte)));
    const auto parsed = macho::parse(image);
    if (!parsed) return EXIT_FAILURE;
    GuestAddressSpace memory;
    const auto loaded = load_executable(parsed.image, image, memory);
    if (!loaded) return EXIT_FAILURE;
    constexpr std::uint64_t shared = 0x200000000ULL, stack = 0x210000000ULL;
    expect(memory.map(shared, memory.kPageSize, Protection::read | Protection::write) &&
               memory.map(stack, memory.kPageSize, Protection::read | Protection::write), "compiled cooperative memory maps");
    MachContext context;
    const auto reply = context.allocate_reply_port();
    const auto first = context.allocate_semaphore(0), second = context.allocate_semaphore(0);
    if (!reply || !first || !second) return EXIT_FAILURE;
    expect(context.enqueue_semaphore_reply(*reply, std::vector<std::byte>(40), *first) && context.pop_message(*reply) &&
               context.enqueue_semaphore_reply(*reply, std::vector<std::byte>(40), *second) && context.pop_message(*reply),
           "host-managed fixture delivers its two semaphore rights");
    GuestThreadGroup group(memory, context, 100000);
    CpuState state{};
    expect(static_cast<bool>(initialize_cpu(state, loaded.image, stack + memory.kPageSize)), "compiled entry initializes");
    state.x[0] = 0; state.x[1] = *first; state.x[2] = *second; state.x[3] = shared;
    const auto main_thread = group.add_main(state);
    state.x[0] = 1;
    const auto signaler = group.add_owned_worker(state, memory.kPageSize);
    state.x[0] = 2;
    const auto timed = group.add_owned_worker(state, memory.kPageSize);
    if (!main_thread || !signaler || !timed) return EXIT_FAILURE;
    DynarmicBackend backend;
    Host host;
    Trace trace;
    if (automatic) {
        host.advance_on_wait = true;
        const auto scheduled = group.run_scheduled(backend, host, {8, 10000, true}, &trace);
        if (scheduled.stop != GuestScheduleStop::complete) {
            std::cerr << "scheduler stop=" << guest_schedule_stop_name(scheduled.stop)
                      << " dispatches=" << scheduled.dispatches << " instructions=" << scheduled.instructions_executed
                      << " waits=" << scheduled.idle_waits << " error=" << mach_trap_dispatch_error_name(scheduled.wait_error);
            if (scheduled.process) std::cerr << " process=" << process_stop_reason_name(scheduled.process->reason)
                                            << " vm=" << vm_error_name(scheduled.process->vm_error);
            if (const auto* failed = group.find(scheduled.last_thread_id)) {
                std::uint32_t instruction{};
                (void)fetch_instruction(memory, failed->cpu.pc, instruction);
                std::cerr << " pc=0x" << std::hex << failed->cpu.pc << " instruction=0x" << instruction << std::dec;
            }
            std::cerr << '\n';
        }
        expect(scheduled.stop == GuestScheduleStop::complete && scheduled.dispatches > 3 && scheduled.idle_waits == 1 &&
                   scheduled.instructions_executed == 100000 - group.remaining_budget() && !group.stopped(),
               "automatic eight-instruction scheduling completes handoffs and an idle timer with exact aggregate accounting");
    } else {
        const auto run = [&](std::uint64_t thread) { return group.run_slice(thread, backend, host, 10000, &trace); };
        const auto waiting_main = run(main_thread.thread_id);
        const auto before_poll = group.remaining_budget();
        const auto pending_main = run(main_thread.thread_id);
        expect(waiting_main && waiting_main.process.reason == ProcessStopReason::blocked && pending_main &&
                   pending_main.process.reason == ProcessStopReason::blocked && pending_main.process.instructions_executed == 0 &&
                   group.remaining_budget() == before_poll, "compiled BSD waiter parks without replay or polling instruction charges");
        const auto waiting_signaler = run(signaler.thread_id);
        expect(waiting_signaler && waiting_signaler.process.reason == ProcessStopReason::blocked &&
                   group.find(main_thread.thread_id)->status == GuestThreadStatus::runnable,
               "compiled targeted signal wakes the main waiter before parking on a second semaphore");
        expect(group.reap_stopped_worker(signaler.thread_id).error == GuestThreadReapError::still_running,
               "blocked compiled workers retain their owned stack until completion");
        const auto finished_main = run(main_thread.thread_id);
        const auto finished_signaler = run(signaler.thread_id);
        expect(finished_main && finished_signaler && finished_main.process.reason == ProcessStopReason::thread_exited &&
                   finished_signaler.process.reason == ProcessStopReason::thread_exited && !group.stopped(),
               "compiled contexts hand off and return through independent thread termination");
        const auto waiting_timed = run(timed.thread_id);
        expect(waiting_timed && waiting_timed.process.reason == ProcessStopReason::blocked && group.next_wait_deadline() == host.now + 1000000,
               "compiled nocancel wait publishes its absolute scheduler deadline");
        host.now += 1000000;
        expect(group.poll_waits(host) == MachTrapDispatchError::none && run(timed.thread_id).process.reason == ProcessStopReason::thread_exited,
               "compiled timed waiter resumes with a BSD timeout");
    }
    std::array<std::byte, 24> result{};
    expect(static_cast<bool>(memory.read(shared, result)), "compiled shared-state results read");
    const auto word = [&](unsigned offset) {
        std::uint32_t value{};
        for (unsigned i = 0; i < 4; ++i) value |= std::to_integer<std::uint32_t>(result[offset + i]) << (8 * i);
        return value;
    };
    expect(word(0) == 3 && word(4) == context.thread_self_port() && word(8) == 1 && word(12) == 1 && word(16) == 60 && word(20) == 0 &&
               host.waits == (automatic ? 1U : 0U) && host.writes == 0,
           "compiled guest observes single completion, target identity, exact errno and the expected idle wait count");
    const auto count_call = [&](std::int64_t call) {
        return std::count_if(trace.events.begin(), trace.events.end(), [call](const auto& event) { return event.number == call; });
    };
    expect(count_call(334) == 1 && count_call(423) == 1 && count_call(-36) == 1 &&
               (automatic ? count_call(-35) >= 1 : count_call(-35) == 1),
           "compiled suspended calls each emit one completed trace event");
    expect(group.reap_stopped_worker(signaler.thread_id) && group.reap_stopped_worker(timed.thread_id),
           "terminated compiled workers release their owned stacks and identities");
    if (failures) return EXIT_FAILURE;
    std::cout << (automatic ? "automatically scheduled" : "manually scheduled") << " compiled semaphore handoff, targeted wakeup and BSD timeout passed\n";
    return EXIT_SUCCESS;
}
