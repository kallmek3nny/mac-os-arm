#include "macosarm/guest_threads.hpp"

#include <array>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <vector>

namespace {
using namespace macosarm;
constexpr std::uint64_t code = 0x900000000ULL, stack = 0x910000000ULL;
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : DarwinHostServices {
    std::uint64_t now = 1000, overshoot{};
    unsigned clock_reads{};
    std::uint32_t clock_error{};
    HostWaitStatus status{HostWaitStatus::reached};
    std::vector<std::uint64_t> waits;
    std::function<HostWaitResult(std::uint64_t)> on_wait;
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    HostMonotonicTimeResult monotonic_time() override { ++clock_reads; return {now, clock_error}; }
    HostWaitResult wait_until(std::uint64_t deadline) override {
        waits.push_back(deadline);
        if (on_wait) return on_wait(deadline);
        if (status == HostWaitStatus::reached) now = deadline + overshoot;
        return {status, now};
    }
};
struct WorkBackend final : ExecutionBackend {
    std::vector<std::uint64_t> turns;
    bool no_progress{};
    ExecutionResult run(CpuState& state, GuestAddressSpace&, std::uint64_t budget) override {
        turns.push_back(state.x[19]);
        if (no_progress) return {StopReason::instruction_budget, 0, 0, VmError::none};
        if (state.x[20] == 0) {
            state.x[16] = kDarwinSysBsdthreadTerminate;
            state.x[0] = state.x[1] = state.x[2] = state.x[3] = 0;
            state.pc += 4;
            return {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
        }
        const auto used = std::min(state.x[20], budget);
        state.x[20] -= used; state.pc += 4 * used;
        return {StopReason::instruction_budget, used, 0, VmError::none};
    }
};
struct CallBackend final : ExecutionBackend {
    unsigned calls{};
    std::array<std::uint64_t, 4> returns{};
    std::array<std::uint32_t, 4> flags{};
    ExecutionResult run(CpuState& state, GuestAddressSpace&, std::uint64_t) override {
        ++calls;
        if ((state.pc & 255) == 4) {
            returns[state.x[19]] = state.x[0]; flags[state.x[19]] = state.pstate;
            state.x[16] = kDarwinSysBsdthreadTerminate;
            state.x[0] = state.x[1] = state.x[2] = state.x[3] = 0;
        }
        state.pc += 4;
        return {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    }
};
struct Fixture {
    GuestAddressSpace memory;
    MachContext context;
    Host host;
    Fixture() {
        expect(memory.map(code, memory.kPageSize, Protection::read | Protection::execute) &&
                   memory.map(stack, memory.kPageSize, Protection::read | Protection::write), "scheduler fixture maps");
    }
    CpuState state(std::uint64_t label, std::int64_t call = 0, std::array<std::uint64_t, 6> args = {}) const {
        CpuState cpu{}; cpu.pc = code + label * 0x100; cpu.sp = stack + memory.kPageSize;
        cpu.x[19] = label; cpu.x[16] = static_cast<std::uint32_t>(call); cpu.pstate = 0x90000000U;
        std::copy(args.begin(), args.end(), cpu.x.begin());
        return cpu;
    }
    std::uint32_t semaphore() {
        const auto reply = context.allocate_reply_port(), sem = context.allocate_semaphore(0);
        if (!reply || !sem || !context.enqueue_semaphore_reply(*reply, std::vector<std::byte>(40), *sem) || !context.pop_message(*reply)) {
            expect(false, "scheduler semaphore creates"); return 0;
        }
        return *sem;
    }
};

void selection_tests() {
    Fixture f;
    WorkBackend backend;
    GuestThreadGroup group(f.memory, f.context, 100);
    auto main = f.state(0); main.x[20] = 100;
    auto worker = f.state(1); worker.x[20] = 100;
    const auto main_id = group.add_main(main), worker_id = group.add_owned_worker(worker, f.memory.kPageSize);
    expect(main_id && worker_id, "round-robin contexts allocate");
    const GuestScheduleConfig config{2, 3, false};
    const auto first = group.run_scheduled(backend, f.host, config);
    expect(first.stop == GuestScheduleStop::dispatch_limit && first.dispatches == 3 && first.instructions_executed == 6 &&
               first.last_thread_id == main_id.thread_id && backend.turns == std::vector<std::uint64_t>{0, 1, 0},
           "ready threads alternate within a bounded dispatch invocation");
    const auto second = group.run_scheduled(backend, f.host, config);
    expect(second.stop == GuestScheduleStop::dispatch_limit && second.instructions_executed == 6 &&
               backend.turns == std::vector<std::uint64_t>{0, 1, 0, 1, 0, 1} && group.remaining_budget() == 88,
           "resuming the driver preserves round-robin position and lifetime instruction accounting");
    expect(group.run_slice(main_id.thread_id, backend, f.host, 2) &&
               group.run_scheduled(backend, f.host, {2, 1, false}).last_thread_id == worker_id.thread_id &&
               f.host.clock_reads == 0 && f.host.waits.empty(), "manual slices update the cursor without requiring idle clocks");
    const auto before = backend.turns.size();
    expect(group.run_scheduled(backend, f.host, {0, 1, true}).stop == GuestScheduleStop::invalid_config &&
               group.run_scheduled(backend, f.host, {1, 0, true}).stop == GuestScheduleStop::invalid_config && backend.turns.size() == before,
           "zero quantum or dispatch bounds fail without running a context");

    Fixture churn;
    WorkBackend ends;
    GuestThreadGroup growing(churn.memory, churn.context, 20);
    expect(static_cast<bool>(growing.add_main(churn.state(0))), "churn main allocates");
    const auto one = growing.add_owned_worker(churn.state(1), churn.memory.kPageSize);
    expect(one && growing.add_owned_worker(churn.state(2), churn.memory.kPageSize), "churn workers allocate");
    expect(growing.run_scheduled(ends, churn.host, {1, 2, false}).stop == GuestScheduleStop::dispatch_limit &&
               growing.reap_stopped_worker(one.thread_id) && growing.add_owned_worker(churn.state(3), churn.memory.kPageSize),
           "a previously selected worker can be reaped and replaced between driver calls");
    const auto done = growing.run_scheduled(ends, churn.host, {1, 10, false});
    expect(done.stop == GuestScheduleStop::complete && done.instructions_executed == 2 &&
               ends.turns == std::vector<std::uint64_t>{0, 1, 2, 3}, "identity-based selection avoids index shifts and skipped workers");
    expect(growing.run_scheduled(ends, churn.host).stop == GuestScheduleStop::complete &&
               growing.add_owned_worker(churn.state(4), churn.memory.kPageSize) &&
               growing.run_scheduled(ends, churn.host).instructions_executed == 1,
           "completed cohorts can admit a new host-managed worker without resetting the scheduler");

    Fixture limited;
    WorkBackend work;
    GuestThreadGroup bounded(limited.memory, limited.context, 3);
    auto a = limited.state(0); a.x[20] = 10;
    auto b = limited.state(1); b.x[20] = 10;
    expect(bounded.add_main(a) && bounded.add_owned_worker(b, limited.memory.kPageSize), "budget contexts allocate");
    const auto budget = bounded.run_scheduled(work, limited.host, {2, 10, true});
    expect(budget.stop == GuestScheduleStop::instruction_budget && budget.instructions_executed == 3 && budget.dispatches == 2 &&
               bounded.run_scheduled(work, limited.host).instructions_executed == 0,
           "the last runnable quantum is clipped to the remaining lifetime instruction budget");
    Fixture empty;
    GuestThreadGroup no_threads(empty.memory, empty.context, 1);
    expect(no_threads.run_scheduled(work, empty.host).stop == GuestScheduleStop::no_threads, "empty groups do not call clocks or CPUs");
}

void idle_tests() {
    for (const bool oversleep : {false, true}) {
        Fixture f;
        const auto a = f.semaphore(), b = f.semaphore();
        CallBackend backend;
        GuestThreadGroup group(f.memory, f.context, 20);
        expect(group.add_main(f.state(0, -38, {a, 0, 10})) &&
                   group.add_owned_worker(f.state(1, 423, {b, 0, 1, 1, 0, 20}), f.memory.kPageSize), "timed cohorts allocate");
        if (oversleep) f.host.overshoot = 20;
        const auto done = group.run_scheduled(backend, f.host);
        expect(done.stop == GuestScheduleStop::complete && done.instructions_executed == 4 && done.dispatches == 4 &&
                   done.idle_waits == (oversleep ? 1U : 2U) && backend.returns[0] == 49 && backend.returns[1] == 60 &&
                   backend.flags[1] == 0xb0000000U && group.remaining_budget() == 16,
               "idle waits select the earliest deadline and preserve Mach/BSD timeout return contracts");
        expect(f.host.waits == (oversleep ? std::vector<std::uint64_t>{1010} : std::vector<std::uint64_t>{1010, 1020}),
               "one oversleep can satisfy multiple deadlines without duplicate waits");
    }
    Fixture f;
    const auto sem = f.semaphore();
    CallBackend backend;
    GuestThreadGroup group(f.memory, f.context, 10);
    const auto thread = group.add_main(f.state(0, -38, {sem, 0, 10}));
    expect(static_cast<bool>(thread), "nonblocking-driver context allocates");
    const auto paused = group.run_scheduled(backend, f.host, {10, 10, false});
    expect(paused.stop == GuestScheduleStop::waiting && paused.next_deadline == 1010 && paused.instructions_executed == 1 &&
               f.host.waits.empty(), "nonblocking mode returns the pending deadline without a host wait");
    f.host.now = 1010;
    expect(group.run_scheduled(backend, f.host, {10, 10, false}).stop == GuestScheduleStop::complete && f.host.waits.empty(),
           "an externally elapsed deadline resumes automatically without waiting again");

    Fixture forever;
    const auto condition = forever.semaphore();
    GuestThreadGroup blocked(forever.memory, forever.context, 10);
    expect(static_cast<bool>(blocked.add_main(forever.state(0, -36, {condition}))), "indefinite context allocates");
    const auto waiting = blocked.run_scheduled(backend, forever.host);
    expect(waiting.stop == GuestScheduleStop::waiting && !waiting.next_deadline && waiting.dispatches == 1 &&
               forever.host.waits.empty() && forever.host.clock_reads == 0 && !blocked.stopped(),
           "all-indefinite waits return control without spinning, native blocking or fabricated timeouts");
    expect(forever.context.signal_semaphore(condition) == 0 && blocked.run_scheduled(backend, forever.host).stop == GuestScheduleStop::complete &&
               backend.returns[0] == 0, "an external signal makes an idle cohort resumable");

    Fixture budget;
    const auto semaphore = budget.semaphore();
    GuestThreadGroup exhausted(budget.memory, budget.context, 1);
    expect(static_cast<bool>(exhausted.add_main(budget.state(0, -38, {semaphore, 0, 10}))), "idle-budget context allocates");
    const auto stopped = exhausted.run_scheduled(backend, budget.host);
    expect(stopped.stop == GuestScheduleStop::instruction_budget && stopped.idle_waits == 0 && budget.host.waits.empty(),
           "an exhausted CPU allowance prevents an idle wait that could not be resumed");
}

void failure_tests() {
    for (const auto status : {HostWaitStatus::unavailable, HostWaitStatus::budget_exhausted}) {
        Fixture f;
        const auto sem = f.semaphore();
        CallBackend backend;
        GuestThreadGroup group(f.memory, f.context, 10);
        const auto thread = group.add_main(f.state(0, -38, {sem, 0, 10}));
        f.host.status = status;
        const auto failed = group.run_scheduled(backend, f.host);
        expect(failed.stop == GuestScheduleStop::host_error && failed.wait_error ==
                   (status == HostWaitStatus::unavailable ? MachTrapDispatchError::host_wait_failure : MachTrapDispatchError::wait_budget_exhausted) &&
                   failed.instructions_executed == 1 && failed.idle_waits == 1 && !group.stopped() &&
                   !f.context.semaphore_continuation(group.find(thread.thread_id)->identity)->result,
               "idle adapter failures preserve the blocked syscall and group for retry");
        f.host.status = HostWaitStatus::reached;
        expect(group.run_scheduled(backend, f.host).stop == GuestScheduleStop::complete && backend.returns[0] == 49,
               "a corrected idle adapter can resume the same cohort");
    }
    Fixture f;
    const auto sem = f.semaphore();
    CallBackend backend;
    GuestThreadGroup group(f.memory, f.context, 10);
    expect(static_cast<bool>(group.add_main(f.state(0, -38, {sem, 0, 10}))), "idle error context allocates");
    expect(group.run_scheduled(backend, f.host, {10, 10, false}).stop == GuestScheduleStop::waiting, "error fixture parks");
    const auto calls = backend.calls;
    f.host.clock_error = kDarwinErrnoEio;
    const auto bad_clock = group.run_scheduled(backend, f.host);
    expect(bad_clock.stop == GuestScheduleStop::host_error && bad_clock.wait_error == MachTrapDispatchError::host_clock_failure &&
               backend.calls == calls && f.host.waits.empty() && !group.stopped(), "clock failure while idle does not destroy guest continuations");
    f.host.clock_error = 0;
    f.host.on_wait = [](std::uint64_t deadline) { return HostWaitResult{HostWaitStatus::reached, deadline - 1}; };
    expect(group.run_scheduled(backend, f.host).wait_error == MachTrapDispatchError::host_contract_violation,
           "the driver rejects an allegedly reached deadline with an early wake sample");
    f.host.on_wait = [&](std::uint64_t) { return HostWaitResult{HostWaitStatus::interrupted, f.host.now}; };
    const auto interrupted = group.run_scheduled(backend, f.host);
    expect(interrupted.stop == GuestScheduleStop::interrupted && interrupted.dispatches == 0 && !group.stopped(),
           "host idle interruption returns control without aborting every guest wait");
    f.host.on_wait = [&](std::uint64_t) {
        expect(f.context.signal_semaphore(sem) == 0, "idle event signals a guest semaphore");
        return HostWaitResult{HostWaitStatus::interrupted, f.host.now};
    };
    expect(group.run_scheduled(backend, f.host).stop == GuestScheduleStop::complete && backend.returns[0] == 0,
           "an actual guest wakeup delivered with an idle interruption continues scheduling");

    Fixture terminal;
    const auto waiting_on = terminal.semaphore();
    GuestThreadGroup stopped(terminal.memory, terminal.context, 20);
    const auto main = stopped.add_main(terminal.state(0, kDarwinSysExit, {7}));
    const auto worker = stopped.add_owned_worker(terminal.state(1, -36, {waiting_on}), terminal.memory.kPageSize);
    expect(main && worker && stopped.run_slice(worker.thread_id, backend, terminal.host, 10).process.reason == ProcessStopReason::blocked,
           "fatal-exit fixture parks its sibling");
    const auto exited = stopped.run_scheduled(backend, terminal.host);
    const auto again = stopped.run_scheduled(backend, terminal.host);
    expect(exited.stop == GuestScheduleStop::process_stopped && exited.process && exited.process->reason == ProcessStopReason::exited &&
               exited.process->exit_status == 7 && again.process && again.process->exit_status == 7 && again.instructions_executed == 0 &&
               !terminal.context.semaphore_continuation(stopped.find(worker.thread_id)->identity),
           "process termination preserves its cause and cleans sibling waits across repeated driver calls");
    Fixture stalled;
    WorkBackend broken; broken.no_progress = true;
    GuestThreadGroup stalled_group(stalled.memory, stalled.context, 10);
    expect(static_cast<bool>(stalled_group.add_main(stalled.state(0))), "stalled fixture allocates");
    const auto no_progress = stalled_group.run_scheduled(broken, stalled.host);
    expect(no_progress.stop == GuestScheduleStop::process_stopped && no_progress.process &&
               no_progress.process->reason == ProcessStopReason::backend_error && no_progress.dispatches == 1 &&
               no_progress.instructions_executed == 0, "a zero-progress backend cannot spin inside the driver");
}
}

int main() {
    selection_tests();
    idle_tests();
    failure_tests();
    expect(macosarm::guest_schedule_stop_name(macosarm::GuestScheduleStop::waiting) == "waiting", "scheduler stop names are stable");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
