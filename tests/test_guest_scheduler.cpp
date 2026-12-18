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

void workloop_tests() {
    // Each supervisor call consumes one instruction. The guest main waits
    // twice and a guest worker delivers a different reply on each turn.
    struct Backend final : ExecutionBackend {
        std::uint32_t service{}, reply{};
        unsigned calls{}, upcalls{};
        std::uint64_t worker_self{};
        ExecutionResult run(CpuState& state, GuestAddressSpace& memory, std::uint64_t budget) override {
            const auto word = [&](std::uint64_t address, unsigned size = 8) {
                std::array<std::byte, 8> bytes{};
                expect(static_cast<bool>(memory.read(address, std::span{bytes}.first(size))), "worker memory reads");
                std::uint64_t value = 0;
                for (unsigned i = 0; i < size; ++i) value |= std::to_integer<std::uint64_t>(bytes[i]) << (8 * i);
                return value;
            };
            expect(budget > 0, "the scheduler checks remaining workloop budget");
            ++calls;
            const auto pc = state.pc;
            state.pc += 4;
            if (pc == code || pc == code + 4 || pc == code + 8) {
                if (pc != code) {
                    expect(state.x[0] == 0 && word(stack + 20, 4) == upcalls && state.x[19] == 0,
                           "the main CPU resumes with the matching reply and its own registers");
                }
                if (pc == code + 8) {
                    state.x[16] = kDarwinSysExit;
                    state.x[0] = 43;
                } else {
                    state.x[16] = static_cast<std::uint32_t>(kMachTrapMessage);
                    state.x[0] = stack;
                    state.x[1] = kMachRcvMsg;
                    state.x[3] = 24;
                    state.x[4] = reply;
                }
            } else if (pc == code + 0x100) {
                const auto list = state.x[3];
                if (!upcalls) worker_self = state.x[0];
                expect(state.x[0] == worker_self && state.tpidrro_el0 == worker_self + 224 &&
                           word(state.tpidrro_el0 + 24) == state.x[1] && state.x[2] < state.sp && state.sp < list &&
                           state.x[5] == 1 && ((state.x[4] & 0x20000) != 0) == (upcalls != 0),
                       "the workloop upcall reuses a guarded stack, TLS and thread port");
                const auto message = word(list + 40);
                expect(word(list - 8) == 0x100000007ULL && word(list) == service && word(list + 24) == 0 &&
                           word(list + 48) == 32 && message > state.sp && message + 32 == list - 8 &&
                           word(message + 20, 4) == 10 + upcalls && word(message + 28, 4) == 8,
                       "workloop ID, message, and trailer reach the guest worker stack in FIFO order");
                std::array<std::byte, 24> response{};
                response[0] = std::byte{kMachMsgTypeMakeSend};
                response[4] = std::byte{24};
                for (unsigned i = 0; i < 4; ++i) response[8 + i] = std::byte(reply >> (8 * i));
                response[20] = std::byte(++upcalls);
                expect(static_cast<bool>(memory.write(stack + 128, response)), "worker response writes");
                state.x[16] = static_cast<std::uint32_t>(kMachTrapMessage);
                state.x[0] = stack + 128;
                state.x[1] = kMachSendMsg;
                state.x[2] = response.size();
                state.x[3] = state.x[4] = state.x[5] = 0;
                state.x[19] = 99;
            } else if (pc == code + 0x104) {
                expect(!state.x[0], "workloop reply queued");
                state.x[16] = kDarwinSysWorkqKernreturn;
                state.x[0] = 0x100;
                state.x[1] = state.x[2] = 0;
            } else return {StopReason::exception, 1};
            return {StopReason::supervisor_call, 1, kDarwinSvcImmediate};
        }
    };
    for (unsigned budget : {2U, 7U}) {
        Fixture f;
        Backend backend;
        backend.service = f.context.allocate_port(kMachPortRightReceive).value;
        backend.reply = f.context.allocate_port(kMachPortRightReceive).value;
        std::array<std::byte, 72> data{};
        const auto put = [&](unsigned offset, std::uint64_t value) {
            for (unsigned i = 0; i < 8; ++i) data[offset + i] = std::byte(value >> (8 * i));
        };
        const auto call = [&](std::uint64_t number, std::array<std::uint64_t, 8> args) {
            CpuState cpu{};
            cpu.x[16] = number;
            std::copy(args.begin(), args.end(), cpu.x.begin());
            return dispatch_darwin_syscall(cpu, f.memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate},
                                           f.host, f.context) && !(cpu.pstate & kA64PstateCarry);
        };
        put(0, 56); put(24, 224);
        expect(f.memory.write(stack, data) && call(kDarwinSysBsdthreadRegister, {code, code + 0x100, 16384, stack, 56}) &&
                   call(kDarwinSysWorkqOpen, {}), "register the worker entry and open its queue");
        put(0, backend.service); put(8, 0x000008ff0001fff8ULL); put(24, kMachRcvMsg);
        expect(f.memory.write(stack, data) && call(kDarwinSysKeventId, {0x100000007ULL, stack, 1, 0, 0, 0, 0, 0x403}),
               "register the Mach receive source on a named workloop");
        for (unsigned i = 0; i < 2; ++i) {
            std::vector<std::byte> request(24);
            request[4] = std::byte{24}; request[20] = std::byte(10 + i);
            expect(f.context.enqueue_message(backend.service, std::move(request)), "workloop request queues");
        }
        auto cpu = f.state(0);
        {
            GuestThreadGroup group(f.memory, f.context, budget);
            const auto result = group.run_with_workloops(cpu, backend, f.host, nullptr);
            expect(result.instructions_executed == budget && backend.calls == budget && !group.remaining_budget(),
                   "main and workloop worker share a single hard instruction budget");
            if (budget == 2) {
                expect(result.reason == ProcessStopReason::instruction_budget && cpu.pc == code + 0x104,
                       "a worker exhausting the budget reports its own PC");
            } else {
                expect(result.reason == ProcessStopReason::exited && result.exit_status == 43 && backend.upcalls == 2,
                       "the worker can park and service another synchronous request");
            }
        }
        expect(!f.memory.allocation_id_at(backend.worker_self) && !f.context.workqueue().worker_port &&
                   !f.context.wait_continuation(f.context.main_thread_identity()), "workloop exit releases the stack and waits");
    }
}

void pthread_tests() {
    constexpr auto page = GuestAddressSpace::kPageSize;
    constexpr auto base = stack + 2 * page;
    constexpr auto self = base + 2 * page + 0x3000;
    constexpr auto rw = Protection::read | Protection::write;
    struct Backend final : ExecutionBackend {
        MachContext& context;
        std::uint32_t sem, port{};
        bool replace;
        Backend(MachContext& mach, std::uint32_t signal, bool remap) : context(mach), sem(signal), replace(remap) {}
        ExecutionResult run(CpuState& cpu, GuestAddressSpace& vm, std::uint64_t) override {
            const auto pc = cpu.pc;
            cpu.pc += 4;
            const auto call = [&](std::uint64_t number, std::array<std::uint64_t, 5> args) {
                cpu.x[16] = number;
                std::copy(args.begin(), args.end(), cpu.x.begin());
                return ExecutionResult{StopReason::supervisor_call, 1, kDarwinSvcImmediate};
            };
            if (pc == code) return call(kDarwinSysBsdthreadCreate, {code + 512, 123, self, self, 0x290008ff});
            if (pc == code + 4) {
                expect((cpu.pstate & kA64PstateCarry) && cpu.x[0] == kDarwinErrnoEnotsup,
                       "a suspended pthread start cannot silently become runnable");
                return call(kDarwinSysBsdthreadCreate, {code + 512, 123, self, self + page, 0x090008ff});
            }
            if (pc == code + 8) {
                expect((cpu.pstate & kA64PstateCarry) && cpu.x[0] == kDarwinErrnoEfault,
                       "an incompletely mapped pthread structure fails before publishing a worker");
                // Exercise PTHREAD_START_SETSCHED (0x02000000) and PTHREAD_START_DETACHED (0x04000000)
                // used by CoreAudio real-time HALB_IOThread and libdispatch pthread root queues.
                return call(kDarwinSysBsdthreadCreate, {code + 512, 123, self, self, 0x0f0008ff});
            }
            if (pc == code + 12) {
                expect(!(cpu.pstate & kA64PstateCarry) && cpu.x[0] == self,
                       "the creator receives the guest pthread address");
                return call(static_cast<std::uint32_t>(kMachTrapSemaphoreWait), {sem});
            }
            if (pc == code + 0x100) {
                port = static_cast<std::uint32_t>(cpu.x[1]);
                std::array<std::byte, 32> slots{};
                expect(cpu.x[0] == self && cpu.x[2] == code + 512 && cpu.x[3] == 123 && cpu.x[4] == self &&
                           cpu.x[5] == 0x1f0008ff && cpu.sp == self && cpu.tpidrro_el0 == self + 224 &&
                           context.has_thread_port(port) && port != context.thread_self_port() && vm.read(self + 224, slots),
                       "threadstart receives the ARM64 call frame and registered TSD base");
                std::array<std::byte, 32> expected{};
                expected.fill(std::byte{0xa5});
                for (unsigned i = 0; i < 8; ++i) expected[24 + i] = std::byte(cpu.x[1] >> (8 * i));
                expect(slots == expected, "only the registered Mach port slot changes during creation");
                if (replace) expect(vm.unmap_range(base, page) && vm.map(base, page, rw), "replace a stack page");
                return call(kDarwinSysBsdthreadTerminate, {base, 2 * page, port, sem});
            }
            if (pc == code + 0x104 && replace) {
                const auto* waiter = context.wait_continuation(context.main_thread_identity());
                expect((cpu.pstate & kA64PstateCarry) && cpu.x[0] == kDarwinErrnoEinval &&
                           vm.probe_mapped(base, 4 * page) && waiter && !waiter->result,
                       "replaced stack rejects termination without releasing memory or waking a joiner");
                return call(kDarwinSysBsdthreadTerminate, {0, 0, port, sem});
            }
            if (pc == code + 16) {
                expect(cpu.x[0] == 0 && port && !context.has_thread_port(port) && vm.probe_write(self, page) &&
                           vm.allocation_id_at(base).has_value() == replace,
                       "the joiner sees a retired port and retained pthread data after the termination signal");
                return call(kDarwinSysExit, {43});
            }
            return {StopReason::exception, 1};
        }
    };
    for (const bool replace : {false, true}) {
        Fixture f;
        std::array<std::byte, 56> record{};
        record[0] = std::byte{56}; record[24] = std::byte{224}; record[32] = std::byte{24};
        std::array<std::byte, 32> slots{};
        slots.fill(std::byte{0xa5});
        auto registration = f.state(0, kDarwinSysBsdthreadRegister, {code + 0x100, code + 0x200, page, stack, 56});
        expect(f.memory.map(base, 4 * page, rw) && f.memory.protect_range(base, page, Protection::none) &&
                   f.memory.write(self + 224, slots) && f.memory.write(stack, record) &&
                   dispatch_darwin_syscall(registration, f.memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate},
                                           f.host, f.context) && f.context.pthread_registered(), "register guest pthread entry points");
        Backend backend(f.context, f.semaphore(), replace);
        auto main = f.state(0);
        GuestThreadGroup group(f.memory, f.context, 10);
        const auto result = group.run_with_workloops(main, backend, f.host, nullptr);
        expect(result.reason == ProcessStopReason::exited && result.exit_status == 43 && group.size() == 1 &&
                   result.instructions_executed == (replace ? 7U : 6U), "pthread lifecycle shares the session budget and releases the worker slot");
    }
}

void user_lock_tests() {
    Fixture f;
    CallBackend backend;
    GuestThreadGroup group(f.memory, f.context, 32);
    const auto owner = f.context.main_thread_identity();
    const auto lock = owner.thread_self_port & ~3U;
    std::array<std::byte, 4> bytes{};
    for (unsigned i = 0; i < bytes.size(); ++i) bytes[i] = std::byte(lock >> (8 * i));
    expect(f.memory.write(stack, bytes) && group.add_main(f.state(0, kDarwinSysUlockWake, {2, stack})),
           "unfair lock fixture holds a contended owner word");
    const auto first = group.add_worker(f.state(1, kDarwinSysUlockWait2, {0x1050002, stack, lock}));
    const auto second = group.add_worker(f.state(2, kDarwinSysUlockWait, {2, stack, lock}));
    const auto late = group.add_worker(f.state(3, kDarwinSysUlockWake, {2, stack}));
    expect(first && second && late && group.run_slice(first.thread_id, backend, f.host, 1).process.reason == ProcessStopReason::blocked &&
               group.run_slice(second.thread_id, backend, f.host, 1).process.reason == ProcessStopReason::blocked &&
               group.run_slice(late.thread_id, backend, f.host, 2) &&
               group.find(first.thread_id)->status == GuestThreadStatus::blocked,
           "a late non-owner wake cannot release either waiter");
    expect(group.run_slice(owner.thread_id, backend, f.host, 2) &&
               group.run_slice(first.thread_id, backend, f.host, 1) && backend.returns[1] == 1 &&
               !(backend.flags[1] & kA64PstateCarry) && group.find(second.thread_id)->status == GuestThreadStatus::blocked,
           "the owner wakes the oldest waiter and reports the remaining contender as a successful result");
    expect(group.interrupt_wait(second.thread_id) && group.run_slice(second.thread_id, backend, f.host, 1) &&
               backend.returns[2] == kDarwinErrnoEintr && (backend.flags[2] & kA64PstateCarry),
           "interrupted private waits resume with BSD errno and carry");

    Fixture timed;
    CallBackend time_backend;
    GuestThreadGroup timers(timed.memory, timed.context, 16);
    expect(timers.add_main(timed.state(0, kDarwinSysUlockWait, {1, stack, 0, 2})) &&
               timers.add_worker(timed.state(1, kDarwinSysUlockWait2, {0x3000005, stack + 8, 0, 1500})) &&
               timers.add_worker(timed.state(2, kDarwinSysUlockWait2, {1, stack, 1})) &&
               timers.add_worker(timed.state(3, kDarwinSysUlockWake, {0x1000001, stack + 16})) &&
               timers.run_scheduled(time_backend, timed.host).stop == GuestScheduleStop::complete &&
               timed.host.waits == std::vector<std::uint64_t>{1500, 3000} &&
               time_backend.returns[0] == 60 && (time_backend.flags[0] & kA64PstateCarry) &&
               time_backend.returns[1] == 0ULL - 60 && !(time_backend.flags[1] & kA64PstateCarry) &&
               time_backend.returns[2] == 0 && time_backend.returns[3] == 0ULL - 2 && !(time_backend.flags[3] & kA64PstateCarry),
           "user locks distinguish microseconds, absolute deadlines, compare misses and ULF_NO_ERRNO failures");
}

void timer_tests() {
    Fixture f;
    const auto trap = [&](std::int64_t number, std::array<std::uint64_t, 4> args) {
        CpuState cpu{};
        cpu.x[16] = static_cast<std::uint32_t>(number);
        std::copy(args.begin(), args.end(), cpu.x.begin());
        const auto result = dispatch_mach_trap(cpu, f.memory, {StopReason::supervisor_call, 1, kDarwinSvcImmediate},
                                               f.context, nullptr, &f.host);
        expect(static_cast<bool>(result), "timer trap dispatches");
        return static_cast<std::uint32_t>(cpu.x[0]);
    };
    const auto timer = trap(-91, {});
    const auto set = f.context.allocate_port(kMachPortRightPortSet);
    const auto plain = f.context.allocate_port(kMachPortRightReceive);
    expect(timer && set && plain && f.context.is_receive_port(timer) && !f.context.move_port_member(timer, set.value) &&
               trap(-93, {plain.value, 1001}) == kMachKernInvalidArgument && trap(-92, {set.value}) == kMachKernInvalidRight,
           "timer traps distinguish timers from ordinary receive rights and port sets");
    constexpr auto far = 0x12345678abcde000ULL;
    std::array<std::byte, 8> bytes{};
    expect(!trap(-93, {timer, 2000}) && !trap(-95, {timer, 1, far, 100}) && f.context.next_wait_deadline() == far &&
               !trap(-94, {timer, stack}) && !f.context.next_wait_deadline() && f.memory.read(stack, bytes),
           "rearming replaces the deadline, and cancellation copies the last absolute expiration");
    for (unsigned i = 0; i < bytes.size(); ++i) expect(bytes[i] == std::byte(far >> (8 * i)), "cancel time is LP64 little endian");
    expect(!trap(-93, {timer, 3000}) && trap(-94, {timer, 1}) == kMachKernFailure && !f.context.next_wait_deadline(),
           "copyout failure does not rearm a cancelled timer");
    expect(!trap(-93, {timer, 0}) && !trap(-93, {timer, f.host.now}) && f.context.queued_message_count(timer) == 1 &&
               f.context.pop_message(timer), "past deadlines expire immediately and coalesce while a message is queued");
    GuestThreadGroup group(f.memory, f.context, 4);
    CallBackend backend;
    expect(!trap(-93, {timer, 4500}) && group.add_main(f.state(0, kMachTrapMessage, {stack, kMachRcvMsg, 0, 64, set.value})),
           "start an indefinite port-set receive with a future timer");
    const auto done = group.run_scheduled(backend, f.host);
    std::array<std::byte, 48> message{}, expected{};
    expected[1] = std::byte{kMachMsgTypeMoveSend}; expected[4] = std::byte{48};
    for (unsigned i = 0; i < 4; ++i) expected[12 + i] = std::byte(timer >> (8 * i));
    expect(done.stop == GuestScheduleStop::complete && done.idle_waits == 1 && f.host.waits == std::vector<std::uint64_t>{4500} &&
               !backend.returns[0] && f.memory.read(stack, message) && message == expected && !f.context.next_wait_deadline(),
           "idle scheduler delivers the kernel timer message to the set exactly once");
    expect(!trap(-93, {timer, 6000}) && !trap(-92, {timer}) && !f.context.next_wait_deadline() &&
               trap(-92, {timer}) == kMachKernInvalidName, "destroying a timer releases the right and scheduled deadline");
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
    workloop_tests();
    pthread_tests();
    user_lock_tests();
    timer_tests();
    idle_tests();
    failure_tests();
    expect(macosarm::guest_schedule_stop_name(macosarm::GuestScheduleStop::waiting) == "waiting", "scheduler stop names are stable");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
