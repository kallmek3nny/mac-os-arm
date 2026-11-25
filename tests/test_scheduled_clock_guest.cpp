#include "macosarm/dynarmic_backend.hpp"
#include "macosarm/guest_threads.hpp"
#include "macosarm/image_loader.hpp"
#include "macosarm/macho.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <string_view>
#include <vector>

namespace {
using namespace macosarm;
constexpr std::uint64_t epoch = 5000000000ULL, shared_address = 0x200000000ULL, stack = 0x210000000ULL;
constexpr std::uint64_t marker = 0xa5a5a5a5a5a5a5a5ULL;
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : DarwinHostServices {
    std::uint64_t now = epoch;
    std::uint32_t clock_error{};
    unsigned writes{};
    bool decline_next{};
    std::vector<std::uint64_t> waits;
    std::function<void(std::uint64_t)> before_wait;
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { ++writes; return {0, 9}; }
    HostMonotonicTimeResult monotonic_time() override { return {now, clock_error}; }
    HostWaitResult wait_until(std::uint64_t deadline) override {
        waits.push_back(deadline);
        if (before_wait) before_wait(deadline);
        if (decline_next) {
            decline_next = false;
            return {HostWaitStatus::budget_exhausted, now};
        }
        now = deadline + 17;
        return {HostWaitStatus::reached, now};
    }
};
struct Trace final : ProcessTraceSink {
    std::vector<ProcessTrapTrace> events;
    void on_supervisor_call(const ProcessTrapTrace& event) override { events.push_back(event); }
    std::size_t count(std::int64_t number) const {
        return static_cast<std::size_t>(std::count_if(events.begin(), events.end(), [number](const auto& event) { return event.number == number; }));
    }
};
void diagnose(const GuestScheduleResult& result) {
    if (result.stop == GuestScheduleStop::complete) return;
    std::cerr << "scheduler stop=" << guest_schedule_stop_name(result.stop) << " dispatches=" << result.dispatches
              << " instructions=" << result.instructions_executed << " waits=" << result.idle_waits
              << " error=" << mach_trap_dispatch_error_name(result.wait_error);
    if (result.process) std::cerr << " process=" << process_stop_reason_name(result.process->reason)
                                 << " vm=" << vm_error_name(result.process->vm_error);
    std::cerr << '\n';
}
}

int main(int argc, char** argv) {
    if (argc != 3) return EXIT_FAILURE;
    const bool interrupted = std::string_view(argv[2]) == "interrupt";
    if (!interrupted && std::string_view(argv[2]) != "expiry") return EXIT_FAILURE;
    std::ifstream stream(argv[1], std::ios::binary);
    const std::vector<char> raw{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    std::vector<std::byte> image;
    for (const auto byte : raw) image.push_back(static_cast<std::byte>(static_cast<unsigned char>(byte)));
    const auto parsed = macho::parse(image);
    if (!parsed) return EXIT_FAILURE;
    GuestAddressSpace memory;
    const auto loaded = load_executable(parsed.image, image, memory);
    if (!loaded) return EXIT_FAILURE;
    expect(memory.map(shared_address, memory.kPageSize, Protection::read | Protection::write) &&
               memory.map(stack, memory.kPageSize, Protection::read | Protection::write), "compiled clock memory maps");
    MachContext context;
    const auto reply = context.allocate_reply_port(), first = context.allocate_semaphore(0), second = context.allocate_semaphore(0);
    if (!reply || !first || !second) return EXIT_FAILURE;
    expect(context.enqueue_semaphore_reply(*reply, std::vector<std::byte>(40), *first) && context.pop_message(*reply) &&
               context.enqueue_semaphore_reply(*reply, std::vector<std::byte>(40), *second) && context.pop_message(*reply) &&
               context.enqueue_clock_reply(*reply, std::vector<std::byte>(40), 0) && context.pop_message(*reply),
           "host-managed clock fixture delivers semaphore and system-clock rights");
    std::array<std::byte, 16> header{};
    const auto encode = [&](std::size_t offset, std::uint64_t value, unsigned size) {
        for (unsigned i = 0; i < size; ++i) header[offset + i] = std::byte((value >> (8 * i)) & 255U);
    };
    encode(0, epoch, 8); encode(8, MachContext::kSystemClockPort, 4); encode(12, interrupted ? 1U : 0U, 4);
    expect(static_cast<bool>(memory.write(shared_address, header)), "compiled clock inputs publish");
    const auto read = [&](std::size_t offset, unsigned size) {
        std::array<std::byte, 8> bytes{};
        expect(static_cast<bool>(memory.read(shared_address + offset, std::span(bytes).first(size))), "compiled clock result reads");
        std::uint64_t value{};
        for (unsigned i = 0; i < size; ++i) value |= std::to_integer<std::uint64_t>(bytes[i]) << (8 * i);
        return value;
    };
    constexpr std::uint64_t budget = 100000;
    GuestThreadGroup group(memory, context, budget);
    CpuState initial{};
    expect(static_cast<bool>(initialize_cpu(initial, loaded.image, stack + memory.kPageSize)), "compiled clock entry initializes");
    initial.x[1] = *first; initial.x[2] = *second; initial.x[3] = shared_address;
    std::vector<std::uint64_t> identities;
    const unsigned count = interrupted ? 3U : 5U;
    for (unsigned role = 0; role < count; ++role) {
        initial.x[0] = role;
        const auto added = role == 0 ? group.add_main(initial) : group.add_owned_worker(initial, memory.kPageSize);
        if (!added) return EXIT_FAILURE;
        identities.push_back(added.thread_id);
    }
    DynarmicBackend backend;
    Host host;
    Trace trace;
    host.before_wait = [&](std::uint64_t deadline) {
        expect(deadline > host.now && group.next_wait_deadline() == deadline, "native idle calls use the earliest future deadline");
        for (const auto id : identities) expect(group.find(id)->status != GuestThreadStatus::runnable,
                                               "clock traps do not call the native waiter while a peer is runnable");
    };
    const auto pending_outputs = [&]() {
        for (unsigned role = 0; role < count; ++role) {
            const auto offset = 16U + role * 32U;
            expect(read(offset, 4) == 1 && read(offset + 4, 4) == 0 && read(offset + 8, 4) == 0xcccccccc &&
                       read(offset + 24, 8) == marker, "parked compiled calls have no return value or premature wake-time output");
        }
    };
    const auto parked = group.run_scheduled(backend, host, {7, 10000, false}, &trace);
    expect(parked.stop == GuestScheduleStop::waiting && parked.instructions_executed > 0 && parked.idle_waits == 0 &&
               parked.next_deadline == epoch + (interrupted ? 20000U : 10000U) && host.waits.empty() && trace.events.empty(),
           "small-quanta scheduling parks the mixed cohort before any native wait or completed-call trace");
    if (parked.stop != GuestScheduleStop::waiting) { diagnose(parked); return EXIT_FAILURE; }
    pending_outputs();
    expect(context.release_clock_send_right(MachContext::kSystemClockPort), "accepted clock sleeps survive release of their clock name");

    if (interrupted) host.clock_error = kDarwinErrnoEio;
    else host.decline_next = true;
    const auto declined = group.run_scheduled(backend, host, {7, 10000, true}, &trace);
    expect(declined.stop == GuestScheduleStop::host_error && declined.instructions_executed == 0 && declined.dispatches == 0 &&
               declined.wait_error == (interrupted ? MachTrapDispatchError::host_clock_failure : MachTrapDispatchError::wait_budget_exhausted) &&
               trace.events.empty() && !group.stopped(), "idle clock and budget errors leave compiled calls available for recovery");
    pending_outputs();
    host.clock_error = 0;
    if (interrupted) {
        for (const auto id : identities) expect(group.interrupt_wait(id) && !group.interrupt_wait(id), "each wait accepts only one interrupt completion");
        host.now = epoch + 90000;
        context.expire_waits(host.now);
        pending_outputs();
    }
    const auto completed = group.run_scheduled(backend, host, {7, 10000, true}, &trace);
    diagnose(completed);
    expect(completed.stop == GuestScheduleStop::complete && completed.idle_waits == (interrupted ? 0U : 4U) &&
               parked.instructions_executed + completed.instructions_executed == budget - group.remaining_budget() && !group.stopped(),
           "mixed compiled waits complete automatically with exact lifetime instruction accounting");
    const std::vector<std::uint64_t> expected_waits = interrupted ? std::vector<std::uint64_t>{}
        : std::vector<std::uint64_t>{epoch + 10000, epoch + 10000, epoch + 20000, epoch + 30000, epoch + 40000};
    expect(host.waits == expected_waits && host.writes == 0, "only actual idle deadlines reach the host wait adapter, including one declined attempt");
    constexpr std::array<std::uint64_t, 5> offsets{10000, 20000, 10000, 30000, 40000};
    std::uint64_t total_instructions{};
    for (unsigned role = 0; role < count; ++role) {
        const auto offset = 16U + role * 32U;
        const auto expected_result = interrupted ? (role == 2 ? 4U : 14U) : (role == 3 ? 60U : 0U);
        const auto observed = interrupted ? epoch + 90000 : epoch + offsets[role] + 17;
        expect(read(offset + 4, 4) == 1 && read(offset + 8, 4) == expected_result && read(offset + 12, 4) == 0 &&
                   read(offset + 16, 8) == observed, "compiled contexts observe distinct Mach success/abort and BSD timeout/interruption results");
        if (role == 1 || role == 4) {
            const auto wake = interrupted ? epoch + 20000 : observed;
            expect(read(offset + 24, 4) == wake / kGuestCounterFrequency && read(offset + 28, 4) == wake % kGuestCounterFrequency,
                   "compiled clock sleepers receive expiry samples or their converted interruption target");
        } else expect(read(offset + 24, 8) == marker, "other wait kinds cannot publish a clock-sleep output");
        const auto* thread = group.find(identities[role]);
        expect(thread->status == GuestThreadStatus::stopped && !context.wait_continuation(thread->identity),
               "completed compiled contexts leave no stale continuation");
        total_instructions += thread->instructions_executed;
    }
    expect(total_instructions == budget - group.remaining_budget(), "per-context counts equal scheduler aggregate counts");
    expect(trace.count(-90) == 1 && trace.count(-62) == (interrupted ? 1U : 2U) && trace.count(334) == 1 &&
               trace.count(423) == (interrupted ? 0U : 1U) && trace.count(-33) == (interrupted ? 0U : 1U) &&
               trace.count(-3) == count && trace.count(kDarwinSysBsdthreadTerminate) == count,
           "each compiled suspended call produces exactly one completed trace, with no replayed signals");
    if (!interrupted) {
        const auto position = [&](std::int64_t number) {
            return std::find_if(trace.events.begin(), trace.events.end(), [number](const auto& event) { return event.number == number; });
        };
        expect(position(-90) < position(-33) && position(-33) < position(334), "deadline completion precedes the signal that resumes the BSD waiter");
    }
    for (std::size_t i = 1; i < identities.size(); ++i) expect(static_cast<bool>(group.reap_stopped_worker(identities[i])),
                                                            "compiled timer workers release owned stacks after completion");
    if (failures) return EXIT_FAILURE;
    std::cout << "compiled mixed clock waits, deferred copyout and " << (interrupted ? "interruption" : "idle recovery") << " passed\n";
    return EXIT_SUCCESS;
}
