#include "macosarm/dynarmic_backend.hpp"
#include "macosarm/process.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : macosarm::DarwinHostServices {
    std::uint64_t ticks = (1ULL << 60) + 17;
    std::uint32_t error{};
    unsigned reads{};
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
    macosarm::HostMonotonicTimeResult monotonic_time() override { ++reads; return {ticks++, error}; }
};
struct Trace final : macosarm::ProcessTraceSink {
    std::vector<macosarm::ProcessTrapTrace> events;
    void on_supervisor_call(const macosarm::ProcessTrapTrace& event) override { events.push_back(event); }
};
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t code = 0x100000000ULL;
    GuestAddressSpace memory;
    DynarmicBackend backend;
    Host host;
    expect(static_cast<bool>(memory.map(code, GuestAddressSpace::kPageSize, Protection::read | Protection::execute)), "timer instruction page maps");
    const auto program = [&](std::initializer_list<std::uint32_t> instructions) {
        std::vector<std::byte> bytes;
        for (const auto instruction : instructions)
            for (unsigned i = 0; i < 4; ++i) bytes.push_back(std::byte((instruction >> (i * 8)) & 255));
        expect(static_cast<bool>(memory.load_bytes(code, bytes)), "timer instructions load unchanged");
    };
    CpuState state{};
    state.pc = code; state.sp = code + 0x3000; state.pstate = 0xb0000000U;
    // MRS X1,CNTFRQ; MRS X2,CNTPCT; MRS X3,CNTVCT; MRS XZR,CNTVCT; SVC #0x80.
    program({0xd53be001U, 0xd53be022U, 0xd53be043U, 0xd53be05fU, 0xd4001001U});
    const auto first = host.ticks;
    auto result = backend.run_with_counter(state, memory, 8, host);
    expect(result.reason == StopReason::supervisor_call && result.instructions_executed == 5 && state.pc == code + 20 &&
               state.x[1] == kGuestCounterFrequency && state.x[2] == first && state.x[3] == first + 1 && host.reads == 3 &&
               state.sp == code + 0x3000 && state.pstate == 0xb0000000U,
           "physical/virtual counter reads share a full-width host source, preserve NZCV/SP and consume exact instruction budgets");

    // Every architectural GPR destination and XZR is covered independently of
    // the compiler's register allocation for the end-to-end C probe.
    for (unsigned destination = 0; destination < 32; ++destination) {
        program({0xd53be040U | destination});
        state = {}; state.pc = code; state.sp = 0x1234; state.x.fill(0xdeadbeef); state.pstate = 0x60000000U;
        const auto current = host.ticks;
        result = backend.run_with_counter(state, memory, 1, host);
        bool registers_match = true;
        for (unsigned reg = 0; reg < 31; ++reg) registers_match &= state.x[reg] == (reg == destination ? current : 0xdeadbeef);
        expect(result.reason == StopReason::instruction_budget && result.instructions_executed == 1 && registers_match &&
                   state.pc == code + 4 && state.sp == 0x1234 && state.pstate == 0x60000000U,
               "CNTVCT emulation modifies only its architectural destination");
    }
    program({0xd53be041U});
    state = {}; state.pc = code;
    const auto reads = host.reads;
    result = backend.run_with_counter(state, memory, 0, host);
    expect(result.reason == StopReason::instruction_budget && result.instructions_executed == 0 && state.pc == code && host.reads == reads,
           "zero budgets do not sample the clock");
    result = backend.run(state, memory, 1);
    expect(result.reason == StopReason::backend_error && state.pc == code && host.reads == reads,
           "a later adapter-free run cannot reuse a previous process's clock pointer");
    host.error = kDarwinErrnoEio;
    result = backend.run_with_counter(state, memory, 1, host);
    expect(result.reason == StopReason::backend_error && result.instructions_executed == 1,
           "failed virtual counter observations stop execution");
    program({0xd53be021U});
    state.pc = code;
    result = backend.run_with_counter(state, memory, 1, host);
    expect(result.reason == StopReason::backend_error, "failed physical counter callbacks also stop execution");
    host.error = 0;
    Host other;
    other.ticks = 99;
    program({0xd53be041U}); state.pc = code;
    result = backend.run_with_counter(state, memory, 1, other);
    expect(result.reason == StopReason::instruction_budget && state.x[1] == 99 && other.reads == 1,
           "a shared backend obtains the next context's counter instead of retaining the former one");

    // Same register and code address, newly patched from virtual counter to
    // CNTFRQ: generation invalidation must also work across the emulated path.
    program({0xd53be001U}); state.pc = code;
    result = backend.run(state, memory, 1);
    expect(result.reason == StopReason::instruction_budget && state.x[1] == kGuestCounterFrequency,
           "code generation changes replace previously emulated counter instructions");

    // MRS X2,CNTVCT; MOV W16,#-3; SVC; MOV X3,X0; MOV X0,#0; MOV W16,#1; SVC.
    program({0xd53be042U, 0x12800050U, 0xd4001001U, 0xaa0003e3U, 0xd2800000U, 0x52800030U, 0xd4001001U});
    state = {}; state.pc = code;
    MachContext context;
    Trace trace;
    const auto current = host.ticks;
    const auto process = run_process(state, memory, backend, host, context, 20, nullptr, &trace);
    expect(process.reason == ProcessStopReason::exited && process.exit_status == 0 && process.instructions_executed == 7 &&
               state.x[2] == current && state.x[3] == current + 1 && trace.events.size() == 2 &&
               trace.events[0].number == -3 && trace.events[0].result == current + 1,
           "process execution shares the clock between CPU and w16-encoded Mach traps and traces the signed number");
    host.error = kDarwinErrnoEio;
    program({0x12800050U, 0xd4001001U}); state = {}; state.pc = code;
    const auto failed = run_process(state, memory, backend, host, context, 20);
    expect(failed.reason == ProcessStopReason::mach_trap_error && failed.mach_trap_error == MachTrapDispatchError::host_clock_failure &&
               failed.instructions_executed == 2, "a failed absolute-time trap reports a process clock failure rather than fake time");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
