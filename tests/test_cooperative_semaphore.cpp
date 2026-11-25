#include "mach_semaphore_fixture.hpp"
#include "macosarm/guest_threads.hpp"

#include <cstdlib>

namespace {
using namespace macosarm;
using namespace semaphore_test;

struct Trace final : ProcessTraceSink {
    std::vector<ProcessTrapTrace> events;
    void on_supervisor_call(const ProcessTrapTrace& event) override { events.push_back(event); }
};

// Each context has one preconfigured SVC followed by a thread-exit SVC. The
// second instruction records the completed call's result before overwriting it.
struct Backend final : ExecutionBackend {
    unsigned calls{};
    std::array<std::uint64_t, 4> returns{};
    std::array<std::uint32_t, 4> flags{};
    ExecutionResult run(CpuState& state, GuestAddressSpace&, std::uint64_t budget) override {
        ++calls;
        if (budget == 0) return {StopReason::backend_error, 0, 0, VmError::none};
        if ((state.pc & 255U) == 4) {
            const auto index = static_cast<std::size_t>(state.x[19]);
            returns[index] = state.x[0]; flags[index] = state.pstate;
            state.x[16] = kDarwinSysBsdthreadTerminate;
            state.x[0] = state.x[1] = state.x[2] = state.x[3] = 0;
        }
        state.pc += 4;
        return {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    }
};

std::uint32_t create(MachContext& context, std::int32_t count = 0, std::uint32_t policy = 0) {
    const auto reply = context.allocate_reply_port(), sem = context.allocate_semaphore(count, policy);
    if (!reply || !sem || !context.enqueue_semaphore_reply(*reply, std::vector<std::byte>(40), *sem) || !context.pop_message(*reply)) {
        expect(false, "cooperative fixture semaphore creates"); return 0;
    }
    return *sem;
}

void queue_tests() {
    Fixture f;
    const auto main = f.context.main_thread_identity();
    const auto one = f.context.allocate_worker_thread_identity(), two = f.context.allocate_worker_thread_identity();
    if (!one || !two) { expect(false, "cooperative worker identities allocate"); return; }
    const auto park = [&](MachThreadIdentity thread, std::uint32_t sem, std::int64_t call = -36,
                          std::array<std::uint64_t, 3> rest = {}) {
        f.state = {}; f.state.pc = Fixture::base + 4; f.state.pstate = 0xb0000000U;
        f.state.x[16] = static_cast<std::uint32_t>(call); f.state.x[0] = sem;
        std::copy(rest.begin(), rest.end(), f.state.x.begin() + 1);
        return dispatch_mach_trap(f.state, f.memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none},
                                  f.context, &thread, &f.host, true);
    };
    const auto pending = [&](MachThreadIdentity thread) {
        const auto* wait = f.context.semaphore_continuation(thread);
        return wait && !wait->result;
    };
    const auto completed = [&](MachThreadIdentity thread, std::uint32_t result) {
        const auto* wait = f.context.semaphore_continuation(thread);
        return wait && wait->result && *wait->result == result;
    };
    const auto clear = [&](MachThreadIdentity thread) { expect(f.context.discard_semaphore_wait(thread), "wait record retires"); };
    const auto fifo = f.create();
    expect(park(main, fifo).blocked && f.state.x[0] == fifo && f.state.pstate == 0xb0000000U &&
               park(*one, fifo).blocked && park(*two, fifo).blocked && f.host.waits == 0,
           "empty waits park without publishing success or invoking native blocking");
    expect(f.mach(-33, {fifo}) && f.kernel(0) && completed(main, 0) && pending(*one) && pending(*two),
           "FIFO signal wakes exactly the oldest registered waiter");
    expect(f.mach(-35, {fifo, two->thread_self_port}) && f.kernel(0) && completed(*two, 0) && pending(*one),
           "targeted signal selects the named waiting guest thread");
    expect(f.mach(-35, {fifo, main.thread_self_port}) && f.kernel(48) && f.mach(-34, {fifo}) && f.kernel(0) && completed(*one, 0),
           "already-woken targets report NOT_WAITING and broadcast wakes the remaining waiter");
    expect(f.mach(-38, {fifo, 0, 0}) && f.kernel(49), "wakeups transfer tokens directly rather than creating stealable credits");
    expect(f.context.take_semaphore_completion(main).has_value() && !f.context.take_semaphore_completion(main).has_value(),
           "completion delivery is one-shot");
    clear(*one); clear(*two);

    const auto lifo = f.create(0, 2);
    expect(park(main, lifo).blocked && park(*one, lifo).blocked && park(*two, lifo).blocked &&
               f.mach(-33, {lifo}) && completed(*two, 0) && pending(main), "LIFO policy reverses wakeup order");
    expect(f.mach(-34, {lifo}) && completed(main, 0) && completed(*one, 0), "broadcast completes every pending LIFO waiter");
    clear(main); clear(*one); clear(*two);

    expect(park(main, fifo).blocked && park(*one, fifo, -37, {fifo, 0, 0}).blocked && completed(main, 0) && pending(*one),
           "FIFO wait-and-signal registers before posting, so an older waiter can win the token");
    clear(main);
    expect(f.mach(-33, {fifo}) && completed(*one, 0), "the paired FIFO caller remains wakeable");
    clear(*one);
    expect(park(main, lifo).blocked && !park(*one, lifo, -37, {lifo, 0, 0}).blocked && f.kernel(0) && pending(main) &&
               !f.context.semaphore_continuation(*one), "LIFO self-signal completes immediately without leaking a continuation");
    clear(main);
    expect(park(main, fifo).blocked && !park(main, fifo, -37, {lifo, 0, 0}).blocked && f.kernel(kMachKernAlreadyWaiting) &&
               f.mach(-38, {lifo, 0, 0}) && f.kernel(49), "duplicate registration is rejected before a paired signal changes state");
    clear(main);
    expect(f.mach(-35, {0, 0xdead}) && f.kernel(4) && f.mach(-35, {fifo, 0}) && f.kernel(48),
           "target validation precedes semaphore lookup and nil-target signals never prepost");

    const auto started = f.host.now;
    expect(park(main, fifo, -38, {0, 100, 0}).blocked && park(*one, fifo).blocked && f.context.next_semaphore_deadline() == started + 100,
           "timed and untimed waits share a queue with a discoverable next deadline");
    f.host.now = started + 100;
    expect(f.mach(-33, {fifo}) && f.kernel(0) && completed(main, 49) && completed(*one, 0),
           "deadline equality expires a waiter before a later signal chooses its recipient");
    clear(main); clear(*one);
    expect(park(main, fifo, -38, {0, 100, 0}).blocked && f.mach(-33, {fifo}) && completed(main, 0), "signal before expiry completes the waiter");
    f.context.expire_semaphore_waits(f.host.now + 200);
    expect(completed(main, 0), "a late timer cannot overwrite successful completion");
    clear(main);
    expect(park(main, fifo, -38, {0, 100, 0}).blocked && f.context.interrupt_semaphore_wait(main) &&
               !f.context.interrupt_semaphore_wait(main) && f.mach(-33, {fifo}) && completed(main, 14),
           "interruption removes the waiter once and preserves its abort result against later signals");
    clear(main);
    expect(f.mach(-38, {fifo, 0, 0}) && f.kernel(0) && f.mach(-38, {fifo, 0, 0}) && f.kernel(49),
           "a signal after interruption leaves one reusable token");

    const auto doomed = f.create();
    expect(park(main, doomed).blocked && park(*one, doomed).blocked && f.send(f.destroy_request(doomed)) &&
               f.reply_error(3419, 0) && completed(main, 37) && completed(*one, 37),
           "MOVE_SEND destruction terminates queued waiters while preserving their pending returns");
    clear(main); clear(*one);
    const auto timed_destroy = f.create();
    expect(park(main, timed_destroy, -38, {0, 50, 0}).blocked && park(*one, timed_destroy).blocked, "mixed destroy fixture parks");
    f.host.clock_error = kDarwinErrnoEio;
    expect(!f.send(f.destroy_request(timed_destroy)) && f.context.semaphore_status(timed_destroy) == 0 && pending(main),
           "clock failure before destroy preserves the semaphore and queued waits");
    f.host.clock_error = 0; f.host.now += 50;
    expect(f.send(f.destroy_request(timed_destroy)) && f.reply_error(3419, 0) && completed(main, 49) && completed(*one, 37),
           "expiry and destruction choose the correct one-shot result for each waiter");
    clear(main); clear(*one);

    const auto orphan = f.create();
    expect(park(main, orphan, -38, {0, 10, 0}).blocked && f.context.release_semaphore(orphan) &&
               f.context.semaphore_status(orphan) == 15 && pending(main), "last-right close retains a waiting object without exposing its old name");
    f.context.expire_semaphore_waits(f.host.now + 10);
    expect(completed(main, 49), "an orphaned timed wait still completes");
    clear(main);
    expect(park(*two, fifo).blocked && f.context.retire_worker_thread_identity(*two) && !f.context.semaphore_continuation(*two) &&
               f.mach(-33, {fifo}) && f.mach(-38, {fifo, 0, 0}) && f.kernel(0),
           "retired worker identities cannot retain wait records or steal later signals");
    expect(f.host.waits == 0, "all cooperative queue operations remain nonblocking to the host");
}

void process_tests() {
    constexpr std::uint64_t code = 0x800000000ULL, stack = 0x810000000ULL;
    for (const bool bsd : {false, true}) {
        GuestAddressSpace vm;
        expect(vm.map(code, vm.kPageSize, Protection::read | Protection::execute) &&
                   vm.map(stack, vm.kPageSize, Protection::read | Protection::write), "cooperative process maps code and stack");
        MachContext context;
        const auto sem = create(context);
        Host host;
        Backend backend;
        Trace trace;
        GuestThreadGroup group(vm, context, 10);
        CpuState main{}; main.pc = code; main.sp = stack + vm.kPageSize; main.pstate = 0xb0000000U; main.tpidrro_el0 = 0x1230;
        main.x[0] = sem; main.x[16] = bsd ? kDarwinSysSemwaitSignal : static_cast<std::uint32_t>(-36);
        const auto first = group.add_main(main);
        CpuState worker = main; worker.pc += 0x100; worker.x[16] = static_cast<std::uint32_t>(-33); worker.x[19] = 1;
        const auto second = group.add_owned_worker(worker, vm.kPageSize);
        expect(first && second, "cooperative process identities allocate");
        const auto blocked = group.run_slice(first.thread_id, backend, host, 5, &trace);
        expect(blocked && blocked.process.reason == ProcessStopReason::blocked && blocked.process.instructions_executed == 1 &&
                   group.find(first.thread_id)->status == GuestThreadStatus::blocked && group.remaining_budget() == 9 && trace.events.empty(),
               "parking consumes the SVC instruction but defers its return and trace");
        const auto calls = backend.calls;
        const auto still = group.run_slice(first.thread_id, backend, host, 5, &trace);
        expect(still && still.process.reason == ProcessStopReason::blocked && still.process.instructions_executed == 0 &&
                   backend.calls == calls && group.remaining_budget() == 9, "rescheduling a blocked context executes no CPU or duplicate signal");
        const auto signaled = group.run_slice(second.thread_id, backend, host, 5, &trace);
        expect(signaled && signaled.process.reason == ProcessStopReason::thread_exited &&
                   group.find(first.thread_id)->status == GuestThreadStatus::runnable && trace.events.size() == 2,
               "a different guest context wakes the waiter and can terminate independently");
        auto copy = group.find(first.thread_id)->cpu;
        const auto identity = group.find(first.thread_id)->identity;
        const auto empty_budget = run_process(copy, vm, backend, host, context, 0, &identity, &trace, true);
        expect(empty_budget.reason == ProcessStopReason::instruction_budget && context.semaphore_continuation(identity) && trace.events.size() == 2,
               "zero instruction budgets do not consume completed returns");
        const auto wrong_mode = run_process(copy, vm, backend, host, context, 1);
        expect(wrong_mode.reason == ProcessStopReason::backend_error && context.semaphore_continuation(identity) && backend.calls == calls + 2,
               "an adapter-free default-main execution path cannot bypass a suspended call");
        copy.pc += 4;
        const auto wrong_pc = run_process(copy, vm, backend, host, context, 1, &identity, &trace, true);
        expect(wrong_pc.reason == ProcessStopReason::backend_error && context.semaphore_continuation(identity),
               "a changed resume PC is rejected without losing the completion");
        const auto resumed = group.run_slice(first.thread_id, backend, host, 5, &trace);
        expect(resumed && resumed.process.reason == ProcessStopReason::thread_exited && resumed.process.instructions_executed == 1 &&
                   backend.returns[0] == 0 && backend.flags[0] == (bsd ? 0x90000000U : 0xb0000000U) &&
                   group.remaining_budget() == 6 && group.find(first.thread_id)->cpu.tpidrro_el0 == 0x1230 && host.waits == 0,
               "Mach/BSD continuations resume once with the correct flags, TLS and shared instruction accounting");
        expect(trace.events.size() == 4 && trace.events[2].pc == code && trace.events[2].arguments[0] == sem &&
                   trace.events[2].number == (bsd ? 334 : -36) && trace.events[2].result == 0,
               "delayed trace retains the original trap PC, arguments and final result");
    }

    GuestAddressSpace vm;
    expect(vm.map(code, vm.kPageSize, Protection::read | Protection::execute) && vm.map(stack, vm.kPageSize, Protection::read | Protection::write),
           "timeout process maps");
    MachContext context;
    Host host;
    Backend backend;
    const auto sem = create(context);
    CpuState main{}; main.pc = code; main.sp = stack + vm.kPageSize; main.x[16] = kDarwinSysSemwaitSignalNocancel;
    main.x[0] = sem; main.x[2] = main.x[3] = 1; main.x[5] = 100; main.pstate = 0x90000000U;
    {
        GuestThreadGroup group(vm, context, 10);
        const auto thread = group.add_main(main);
        expect(group.run_slice(thread.thread_id, backend, host, 5).process.reason == ProcessStopReason::blocked &&
                   group.next_wait_deadline() == host.now + 100, "BSD timed waits expose the scheduler deadline");
        host.now += 100;
        expect(group.poll_waits(host) == MachTrapDispatchError::none && group.find(thread.thread_id)->status == GuestThreadStatus::runnable &&
                   group.run_slice(thread.thread_id, backend, host, 5).process.reason == ProcessStopReason::thread_exited &&
                   backend.returns[0] == 60 && backend.flags[0] == 0xb0000000U && group.remaining_budget() == 8,
               "cooperative timeout publishes ETIMEDOUT without charging a synthetic CPU instruction");
    }
    {
        const auto doomed = create(context);
        CpuState destroyed = main; destroyed.x[0] = doomed; destroyed.x[2] = 0;
        GuestThreadGroup group(vm, context, 10);
        const auto thread = group.add_main(destroyed);
        expect(group.run_slice(thread.thread_id, backend, host, 5).process.reason == ProcessStopReason::blocked &&
                   context.destroy_semaphore(doomed) && group.run_slice(thread.thread_id, backend, host, 5).process.reason == ProcessStopReason::thread_exited &&
                   backend.returns[0] == 22 && backend.flags[0] == 0xb0000000U,
               "destroyed semaphore continuations translate KERN_TERMINATED to BSD EINVAL");
    }
    main.x[16] = static_cast<std::uint32_t>(-36); main.x[1] = main.x[2] = main.x[3] = 0;
    {
        GuestThreadGroup group(vm, context, 10);
        const auto thread = group.add_main(main);
        expect(group.run_slice(thread.thread_id, backend, host, 5).process.reason == ProcessStopReason::blocked && group.interrupt_wait(thread.thread_id) &&
                   !group.interrupt_wait(thread.thread_id) && group.run_slice(thread.thread_id, backend, host, 5).process.reason == ProcessStopReason::thread_exited &&
                   backend.returns[0] == 14, "host interruption wakes a managed blocked context once");
    }
    {
        GuestThreadGroup group(vm, context, 10);
        const auto thread = group.add_main(main);
        CpuState exiting = main; exiting.pc += 0x100; exiting.x[16] = kDarwinSysExit; exiting.x[0] = 7;
        const auto worker = group.add_owned_worker(exiting, vm.kPageSize);
        expect(group.run_slice(thread.thread_id, backend, host, 5).process.reason == ProcessStopReason::blocked &&
                   group.run_slice(worker.thread_id, backend, host, 5).process.reason == ProcessStopReason::exited && group.stopped() &&
                   !context.semaphore_continuation(context.main_thread_identity()), "process exit cancels sibling wait registrations");
    }
    {
        GuestThreadGroup group(vm, context, 10);
        const auto thread = group.add_main(main);
        expect(group.run_slice(thread.thread_id, backend, host, 5).process.reason == ProcessStopReason::blocked,
               "destructor fixture parks its main context");
    }
    expect(!context.semaphore_continuation(context.main_thread_identity()) && context.signal_semaphore(sem) == 0 &&
               context.begin_semaphore_wait(sem, std::nullopt, true).result == 0,
           "destroyed groups cannot leave stale waiters that consume future tokens");
}

void retention_tests() {
    MachContext context;
    const auto sem = create(context);
    std::vector<MachThreadIdentity> identities{context.main_thread_identity()};
    for (std::size_t i = 1; i < MachContext::kMaxGuestThreads; ++i) {
        const auto thread = context.allocate_worker_thread_identity();
        if (!thread) { expect(false, "all bounded worker identities allocate"); return; }
        identities.push_back(*thread);
    }
    for (const auto thread : identities) {
        MachSemaphoreContinuation wait{}; wait.thread = thread; wait.resume_pc = 0x100000004ULL; wait.call_number = -36;
        expect(context.begin_semaphore_wait(sem, std::nullopt, false, &wait).needs_wait,
               "the complete bounded guest cohort can park without native allocation");
    }
    expect(!context.allocate_worker_thread_identity(), "wait cohort remains limited by the guest thread table");
    expect(context.signal_semaphore(sem, true) == 0, "broadcast wakes a full guest cohort");
    for (const auto thread : identities) {
        const auto completed = context.take_semaphore_completion(thread);
        expect(completed && completed->result == 0, "each member receives its own broadcast completion");
    }
    expect(context.begin_semaphore_wait(sem, std::nullopt, true).result == 49,
           "broadcast to the full cohort leaves no unowned credits");

    MachContext retained;
    const auto orphan = create(retained);
    MachSemaphoreContinuation wait{}; wait.thread = retained.main_thread_identity(); wait.deadline = 100; wait.call_number = -38;
    expect(retained.begin_semaphore_wait(orphan, std::nullopt, false, &wait).needs_wait && retained.release_semaphore(orphan),
           "last-right close orphans a bounded timed wait");
    std::vector<std::uint32_t> reservations;
    for (std::size_t i = 1; i < MachContext::kMaxSemaphores; ++i) {
        const auto port = retained.allocate_semaphore(0);
        if (!port) { expect(false, "remaining semaphore capacity reserves"); return; }
        reservations.push_back(*port);
    }
    expect(!retained.allocate_semaphore(0), "a waiting orphan retains its live object capacity");
    retained.expire_semaphore_waits(100);
    expect(retained.allocate_semaphore(0).has_value() && retained.semaphore_continuation(wait.thread)->result == 49,
           "resolving the last orphan wait reclaims its object while retaining the return value");
    for (const auto port : reservations) expect(retained.discard_reserved_semaphore(port), "unused capacity reservations release");
}

} // namespace

int main() {
    queue_tests();
    process_tests();
    retention_tests();
    return semaphore_test::failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
