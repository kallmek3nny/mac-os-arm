#include "macosarm/guest_threads.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <vector>

namespace {
using namespace macosarm;
constexpr std::uint64_t code = 0xa00000000ULL, data = 0xb00000000ULL, stack = 0xc00000000ULL;
constexpr auto page = GuestAddressSpace::kPageSize;
constexpr auto output = data + 128;
constexpr std::uint64_t marker = 0xa5a5a5a5a5a5a5a5ULL;
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
std::uint64_t record(std::uint64_t ticks) {
    return static_cast<std::uint32_t>(ticks / kGuestCounterFrequency) | ((ticks % kGuestCounterFrequency) << 32U);
}
struct Host final : DarwinHostServices {
    std::uint64_t now = 100200000000ULL;
    std::uint32_t error{};
    unsigned reads{}, waits{};
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    HostMonotonicTimeResult monotonic_time() override { ++reads; return {now, error}; }
    HostWaitResult wait_until(std::uint64_t deadline) override { ++waits; now = deadline; return {HostWaitStatus::reached, now}; }
};
struct Backend final : ExecutionBackend {
    unsigned calls{};
    std::uint64_t returned{};
    std::uint32_t flags{};
    ExecutionResult run(CpuState& cpu, GuestAddressSpace&, std::uint64_t) override {
        ++calls;
        if (cpu.pc == code + 4) {
            returned = cpu.x[0]; flags = cpu.pstate;
            cpu.x[16] = kDarwinSysBsdthreadTerminate;
            cpu.x[0] = cpu.x[1] = cpu.x[2] = cpu.x[3] = 0;
        }
        cpu.pc += 4;
        return {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    }
};
struct Trace final : ProcessTraceSink {
    std::vector<ProcessTrapTrace> calls;
    void on_supervisor_call(const ProcessTrapTrace& trace) override { calls.push_back(trace); }
};
struct Fixture {
    GuestAddressSpace memory;
    MachContext context;
    CpuState state;
    Host host;
    Backend backend;
    Fixture() {
        expect(memory.map(code, page, Protection::read | Protection::execute) &&
                   memory.map(data, 2 * page, Protection::read | Protection::write) &&
                   memory.map(stack, page, Protection::read | Protection::write), "cooperative clock memory maps");
    }
    bool store(std::uint64_t address, std::uint64_t value) {
        std::array<std::byte, 8> bytes{};
        for (unsigned i = 0; i < 8; ++i) bytes[i] = std::byte((value >> (8 * i)) & 255U);
        return static_cast<bool>(memory.write(address, bytes));
    }
    std::uint64_t word(std::uint64_t address) {
        std::array<std::byte, 8> bytes{};
        expect(static_cast<bool>(memory.read(address, bytes)), "clock result reads");
        std::uint64_t value{};
        for (unsigned i = 0; i < 8; ++i) value |= std::to_integer<std::uint64_t>(bytes[i]) << (8 * i);
        return value;
    }
    CpuState initial(std::int64_t number, std::array<std::uint64_t, 5> args) const {
        CpuState cpu{}; cpu.pc = code; cpu.sp = stack + page; cpu.pstate = 0xb0000000U;
        cpu.x[16] = static_cast<std::uint32_t>(number);
        std::copy(args.begin(), args.end(), cpu.x.begin());
        return cpu;
    }
    MachTrapDispatchResult call(std::int64_t number, std::array<std::uint64_t, 5> args, bool attached = true) {
        state = initial(number, args); state.pc += 4;
        const auto thread = context.main_thread_identity();
        return dispatch_mach_trap(state, memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none},
                                  context, &thread, attached ? &host : nullptr, true);
    }
    ProcessResult resume(Trace* trace = nullptr, std::uint64_t budget = 10) {
        const auto thread = context.main_thread_identity();
        return run_process(state, memory, backend, host, context, budget, &thread, trace, true);
    }
};

void deadline_tests() {
    Fixture f;
    const auto thread = f.context.main_thread_identity();
    const auto deadline = f.host.now + 500;
    expect(f.call(-90, {deadline}).blocked && f.host.waits == 0 && f.state.x[0] == deadline && f.state.pstate == 0xb0000000U &&
               f.context.wait_continuation(thread)->kind == MachWaitKind::absolute_deadline && f.context.next_wait_deadline() == deadline,
           "finite Mach deadlines park without native waiting or an early return");
    expect(f.resume().reason == ProcessStopReason::blocked && f.backend.calls == 0, "rescheduling a future timer consumes no CPU");
    f.context.expire_waits(deadline - 1);
    expect(!f.context.wait_continuation(thread)->result, "timers remain pending before the deadline");
    f.context.expire_waits(deadline + 11);
    Trace trace;
    const auto resumed = f.resume(&trace);
    expect(resumed.reason == ProcessStopReason::thread_exited && resumed.instructions_executed == 1 && f.backend.returned == 0 &&
               f.backend.flags == 0xb0000000U && !f.context.wait_continuation(thread) && trace.calls.size() == 2 &&
               trace.calls[0].number == -90 && trace.calls[0].arguments[0] == deadline && trace.calls[0].pc == code,
           "expired Mach waits resume once with success, original flags and a deferred trace");
    expect(f.call(-90, {0}, false).blocked && !f.context.next_wait_deadline(), "zero-deadline cooperative waits park indefinitely without a clock adapter");
    f.host.error = kDarwinErrnoEio;
    expect(f.resume().reason == ProcessStopReason::blocked && f.context.interrupt_wait(thread), "indefinite waits can be interrupted without sampling a failed clock");
    expect(f.resume().reason == ProcessStopReason::thread_exited && f.backend.returned == 14, "interrupted indefinite waits return KERN_ABORTED");
    f.host.error = 0;
    expect(!f.call(-90, {f.host.now}).blocked && f.state.x[0] == 0 && !f.context.wait_continuation(thread), "already-reached deadlines need no continuation");
    f.host.error = kDarwinErrnoEio;
    expect(f.call(-90, {deadline}).error == MachTrapDispatchError::host_clock_failure && !f.context.wait_continuation(thread),
           "failed deadline observations publish no wait record");
    f.host.error = 0;
    expect(f.call(-90, {std::numeric_limits<std::uint64_t>::max()}).blocked, "deadline copy retains all 64 bits");
    f.context.expire_waits(std::numeric_limits<std::uint64_t>::max());
    expect(f.resume().reason == ProcessStopReason::thread_exited && f.backend.returned == 0, "the largest finite deadline completes without signed narrowing");
}

void sleep_tests() {
    Fixture f;
    const auto thread = f.context.main_thread_identity();
    constexpr std::uint64_t target = 103100000000ULL;
    expect(f.store(output, marker) && f.call(-62, {0, 1, 2, 900000000, output}).blocked && f.word(output) == marker &&
               f.context.wait_continuation(thread)->kind == MachWaitKind::clock_sleep && f.context.next_wait_deadline() == target,
           "relative clock sleeps stage a deadline and defer their guest-memory output");
    f.context.expire_waits(target + 77);
    f.context.expire_waits(target + 999);
    expect(f.word(output) == marker && f.context.wait_continuation(thread)->wakeup_nanoseconds == target + 77,
           "expiry selects a stable wake timestamp without copying into another context's buffer");
    Trace trace;
    expect(f.resume(&trace, 0).reason == ProcessStopReason::instruction_budget && f.word(output) == marker &&
               f.context.wait_continuation(thread) && trace.calls.empty(), "zero CPU allowance cannot consume a completed sleep or publish its output");
    f.state.pc += 4;
    expect(f.resume(&trace).reason == ProcessStopReason::backend_error && f.word(output) == marker && trace.calls.empty(),
           "a mismatched resume PC is rejected before clock-sleep copyout");
    f.state.pc -= 4;
    expect(run_process(f.state, f.memory, f.backend, f.host, f.context, 10, &thread, &trace, false).reason == ProcessStopReason::backend_error &&
               f.word(output) == marker && trace.calls.empty(), "switching to native mode cannot bypass a pending cooperative return");
    expect(f.store(output + 16, marker), "alternate output sentinel loads");
    f.state.x[4] = output + 16;
    f.host.now = target + 5000;
    expect(f.resume(&trace).reason == ProcessStopReason::thread_exited && f.backend.returned == 0 && f.backend.flags == 0xb0000000U &&
               f.word(output) == record(target + 77) && f.word(output + 16) == marker && trace.calls[0].arguments[4] == output,
           "resumption uses the captured destination and expiry time rather than live arguments or a later clock read");

    f.host.now = 100200000000ULL;
    expect(f.store(output, marker) && f.call(-62, {0, 1, 2, 900000000, output}).blocked && f.context.interrupt_wait(thread) &&
               f.word(output) == marker, "clock interruption defers its return and output too");
    f.context.expire_waits(target + 100);
    expect(f.resume().reason == ProcessStopReason::thread_exited && f.backend.returned == 14 && f.word(output) == record(target),
           "an interrupted clock sleep returns its converted target rather than an expiry timestamp");
    expect(f.store(output, marker) && !f.call(-62, {0, 2, 7, 0xffffffffU, output}).blocked && f.state.x[0] == 18 &&
               f.word(output) == (7ULL | (0xffffffffULL << 32)) && !f.context.wait_continuation(thread),
           "invalid clock-sleep parameters retain immediate source-defined copyout behavior");
    expect(!f.call(-62, {0, 1, 0, 0, output}).blocked && f.state.x[0] == 0 && f.word(output) == record(f.host.now),
           "zero relative intervals still return the current time immediately");

    const auto reply = f.context.allocate_reply_port();
    expect(reply && f.context.enqueue_clock_reply(*reply, std::vector<std::byte>(40), 0) && f.context.pop_message(*reply), "named clock right delivers");
    expect(f.call(-62, {MachContext::kSystemClockPort, 1, 0, 100, output}).blocked &&
               f.context.release_clock_send_right(MachContext::kSystemClockPort), "sleep retains its accepted clock independently of the send name");
    f.context.expire_waits(f.host.now + 101);
    expect(f.resume().reason == ProcessStopReason::thread_exited && f.backend.returned == 0 &&
               f.call(-62, {MachContext::kSystemClockPort, 1, 0, 0, output}) && f.state.x[0] == 4,
           "closing a clock name does not invalidate an existing sleep, but rejects new calls through that name");

    const auto crossing = data + page - 4;
    expect(f.store(crossing, marker) && f.call(-62, {0, 1, 0, 100, crossing}).blocked &&
               f.memory.protect_range(data + page, page, Protection::read), "sleep output can lose permissions while parked");
    f.context.expire_waits(f.host.now + 100);
    expect(f.resume().reason == ProcessStopReason::thread_exited && f.backend.returned == 0 && f.word(crossing) == marker &&
               f.memory.protect_range(data + page, page, Protection::read | Protection::write),
           "late protected copyout preserves the writable prefix and does not replace the ignored-error Mach return");
    expect(f.call(-62, {0, 1, 0, 100, data + 2 * page}).blocked, "an initially unmapped output does not prevent a future clock sleep");
    f.context.expire_waits(f.host.now + 100);
    expect(f.resume().reason == ProcessStopReason::thread_exited && f.backend.returned == 0, "unmapped deferred copyout is ignored exactly once");
    const auto replaced = data + page + 64;
    expect(f.call(-62, {0, 1, 0, 100, replaced}).blocked && f.memory.unmap(data + page, page) &&
               f.memory.map(data + page, page, Protection::read | Protection::write) && f.store(replaced, marker),
           "a sleeping output pointer can refer to a replaced guest mapping");
    f.context.expire_waits(f.host.now + 200);
    expect(f.resume().reason == ProcessStopReason::thread_exited && f.word(replaced) == record(f.host.now + 200),
           "copyout resolves the current mapping at return time instead of retaining old backing");

    expect(f.store(output, marker), "discard sentinel loads");
    {
        GuestThreadGroup group(f.memory, f.context, 10);
        const auto main = group.add_main(f.initial(-62, {0, 1, 0, 100, output}));
        expect(main && group.run_slice(main.thread_id, f.backend, f.host, 5).process.reason == ProcessStopReason::blocked, "group-owned sleep parks");
        f.host.now += 100;
        expect(group.poll_waits(f.host) == MachTrapDispatchError::none && f.word(output) == marker, "a completed but unresumed sleep still owns no output write");
    }
    expect(f.word(output) == marker && !f.context.wait_continuation(thread), "destroying a group discards staged clock outputs without late writes");
    expect(f.host.waits == 0, "direct cooperative waits never invoke the host's blocking waiter");
}

void clock_boundary_tests() {
    Fixture f;
    const auto identity = f.context.main_thread_identity();
    f.host.now += (1ULL << 32) * kGuestCounterFrequency;
    const auto start = f.host.now;
    const auto target = start + 2900000000ULL;
    expect(f.store(output, marker) && f.call(-62, {1ULL << 50, (1ULL << 40) | 1, (1ULL << 40) | 2,
                                                 (1ULL << 40) | 900000000, output}).blocked && f.context.next_wait_deadline() == target,
           "cooperative sleep keeps low-width arguments while reconstructing a deadline after the legacy seconds wrap");
    f.context.expire_waits(target + 33);
    expect(f.resume().reason == ProcessStopReason::thread_exited && f.word(output) == record(103100000033ULL),
           "deferred clock output wraps only the legacy seconds field");
    expect(f.call(-62, {0, 1, 2, 900000000, output}).blocked && f.context.interrupt_wait(identity) &&
               f.resume().reason == ProcessStopReason::thread_exited && f.word(output) == record(103100000000ULL),
           "interruption also converts a full-width deadline back to legacy clock time");
    f.host.now = std::numeric_limits<std::uint64_t>::max() - 5;
    const auto seconds = static_cast<std::uint32_t>(f.host.now / kGuestCounterFrequency);
    expect(f.store(output, marker) && f.call(-62, {0, 0, seconds + 1U, 0, output}).error == MachTrapDispatchError::wait_budget_exhausted &&
               f.word(output) == marker && !f.context.wait_continuation(identity), "unrepresentable deadlines publish neither a wait nor a clock output");

    Fixture exiting;
    expect(exiting.store(output, marker), "exit fixture output initializes");
    GuestThreadGroup group(exiting.memory, exiting.context, 10);
    const auto main = group.add_main(exiting.initial(kDarwinSysExit, {7}));
    const auto sleeper = group.add_owned_worker(exiting.initial(-62, {0, 1, 0, 100, output}), page);
    expect(main && sleeper && group.run_slice(sleeper.thread_id, exiting.backend, exiting.host, 5).process.reason == ProcessStopReason::blocked,
           "a worker can sleep while the main context remains runnable");
    exiting.host.now += 100;
    expect(group.poll_waits(exiting.host) == MachTrapDispatchError::none &&
               group.run_slice(main.thread_id, exiting.backend, exiting.host, 5).process.reason == ProcessStopReason::exited &&
               !exiting.context.wait_continuation(group.find(sleeper.thread_id)->identity) && exiting.word(output) == marker,
           "process exit discards a sibling's completed sleep without publishing its staged output");
}

void mixed_table_tests() {
    MachContext context;
    const auto reply = context.allocate_reply_port(), sem = context.allocate_semaphore(0);
    if (!reply || !sem) { expect(false, "mixed wait fixture allocates"); return; }
    expect(context.enqueue_semaphore_reply(*reply, std::vector<std::byte>(40), *sem) && context.pop_message(*reply), "mixed semaphore delivers");
    std::vector<MachThreadIdentity> identities{context.main_thread_identity()};
    for (std::size_t i = 1; i < MachContext::kMaxGuestThreads; ++i) {
        const auto thread = context.allocate_worker_thread_identity();
        if (!thread) { expect(false, "mixed waiter identities allocate"); return; }
        identities.push_back(*thread);
    }
    for (std::size_t i = 0; i < identities.size(); ++i) {
        MachWaitContinuation saved{}; saved.thread = identities[i]; saved.deadline = 100;
        saved.kind = i % 3 == 0 ? MachWaitKind::semaphore : i % 3 == 1 ? MachWaitKind::absolute_deadline : MachWaitKind::clock_sleep;
        saved.call_number = i % 3 == 0 ? -38 : i % 3 == 1 ? -90 : -62;
        saved.semaphore = *sem; // Deadline registration must clear irrelevant semaphore identity.
        expect(i % 3 == 0 ? context.begin_semaphore_wait(*sem, std::nullopt, false, &saved).needs_wait
                          : context.begin_deadline_wait(saved) == 0, "all wait kinds share the bounded 64-thread table");
    }
    MachWaitContinuation duplicate{}; duplicate.thread = identities[0]; duplicate.kind = MachWaitKind::absolute_deadline; duplicate.call_number = -90;
    expect(context.begin_deadline_wait(duplicate) == 30, "one thread cannot register a second wait of a different kind");
    expect(context.signal_semaphore_thread(*sem, identities[1].thread_self_port) == 48 && context.signal_semaphore(*sem, true) == 0,
           "semaphore wakeups target only semaphore records");
    for (std::size_t i = 0; i < identities.size(); ++i) {
        const auto* wait = context.wait_continuation(identities[i]);
        expect(wait && (i % 3 == 0 ? wait->result == 0 : !wait->result), "broadcast does not complete timer or sleep records");
    }
    expect(context.destroy_semaphore(*sem), "mixed semaphore destroys");
    context.expire_waits(150);
    for (const auto thread : identities) {
        const auto result = context.take_wait_completion(thread);
        expect(result && result->result == 0, "typed expiry succeeds for timer waits and preserves earlier semaphore wakeups");
    }
    duplicate.thread = identities[0]; duplicate.kind = MachWaitKind::clock_sleep; duplicate.call_number = -62;
    expect(context.begin_deadline_wait(duplicate) == 4, "clock sleeps cannot register an indefinite zero target");
    duplicate.kind = MachWaitKind::semaphore;
    expect(context.begin_deadline_wait(duplicate) == 4, "timer registration rejects semaphore-shaped continuations");
    duplicate.thread = identities.back(); duplicate.kind = MachWaitKind::absolute_deadline; duplicate.call_number = -90;
    expect(context.begin_deadline_wait(duplicate) == 0 && context.retire_worker_thread_identity(identities.back()) &&
               !context.wait_continuation(identities.back()), "retiring a worker identity removes indefinite timer continuations");
}
}

int main() {
    deadline_tests();
    sleep_tests();
    clock_boundary_tests();
    mixed_table_tests();
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
