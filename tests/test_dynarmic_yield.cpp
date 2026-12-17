#include "macosarm/dynarmic_backend.hpp"
#include "macosarm/dyld_initializer_execution.hpp"
#include "macosarm/process.hpp"

#include <cstdlib>
#include <iostream>
#include <vector>

namespace {
int failures{};
void expect(bool value, const char* label) {
    if (!value) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
}
struct Host final : macosarm::DarwinHostServices {
    macosarm::HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0, 9}; }
};
struct Trace final : macosarm::ProcessTraceSink {
    std::vector<macosarm::ProcessTrapTrace> calls;
    void on_supervisor_call(const macosarm::ProcessTrapTrace& call) override { calls.push_back(call); }
};
}

int main() {
    using namespace macosarm;
    constexpr std::uint64_t code = 0x100000000ULL, stack = 0x200000000ULL;
    GuestAddressSpace memory;
    expect(memory.map(code, memory.kPageSize, Protection::read | Protection::execute) &&
               memory.map(stack, memory.kPageSize, Protection::read | Protection::write), "yield test memory maps");
    const auto load = [&](std::initializer_list<std::uint32_t> words) {
        std::vector<std::byte> bytes;
        for (const auto word : words) for (unsigned i = 0; i < 4; ++i) bytes.push_back(std::byte((word >> (8 * i)) & 255U));
        expect(static_cast<bool>(memory.load_bytes(code, bytes)), "yield test code loads");
    };
    DynarmicBackend backend;
    Host host;
    CpuState state{};
    state.pc = code; state.sp = stack + memory.kPageSize; state.pstate = 0xb0000000U;
    state.x.fill(0xdeadbeef); state.fpcr = 0x400000U;
    load({0xd503201fU, 0xd503203fU, 0xd503201fU}); // NOP, YIELD, NOP
    const auto before = state;
    auto result = backend.run(state, memory, 10);
    expect(result.reason == StopReason::yielded && result.instructions_executed == 2 && state.pc == code + 8 &&
               state.x == before.x && state.sp == before.sp && state.pstate == before.pstate && state.fpcr == before.fpcr,
           "YIELD advances PC once, preserves architectural state and reports exact retired instructions");
    result = backend.run(state, memory, 1);
    expect(result.reason == StopReason::instruction_budget && result.instructions_executed == 1 && state.pc == code + 12,
           "execution resumes after the hint rather than replaying it");

    load({0xd28000e0U, 0xd503203fU, 0x91000400U, 0x52800030U, 0xd4001001U}); // x0=7; YIELD; ++x0; exit
    state = {}; state.pc = code; state.sp = stack + memory.kPageSize;
    MachContext context;
    Trace trace;
    const auto native = run_process(state, memory, backend, host, context, 10, nullptr, &trace);
    expect(native.reason == ProcessStopReason::exited && native.exit_status == 8 && native.instructions_executed == 5 &&
               trace.calls.size() == 1 && trace.calls[0].number == 1,
           "ordinary process execution treats YIELD as a charged hint without inventing a syscall");
    state = {}; state.pc = code; state.sp = stack + memory.kPageSize;
    const auto identity = context.main_thread_identity();
    const auto cooperative = run_process(state, memory, backend, host, context, 10, &identity, nullptr, true);
    expect(cooperative.reason == ProcessStopReason::yielded && cooperative.instructions_executed == 2 && state.pc == code + 8 && state.x[0] == 7,
           "cooperative process execution returns control at YIELD");
    const auto resumed = run_process(state, memory, backend, host, context, 10, &identity, nullptr, true);
    expect(resumed.reason == ProcessStopReason::exited && resumed.exit_status == 8 && resumed.instructions_executed == 3,
           "a yielded cooperative process continues from its saved CPU state");

    load({0xd503203fU, 0xd65f03c0U}); // YIELD; RET
    dyld::LoadedImageGraph graph; graph.images.resize(1);
    dyld::InitializerPlan plan; plan.image_order = {0};
    plan.calls.push_back({0, dyld::InitializerKind::routines64, code, 0, 0});
    dyld::InitializerExecutionConfig config;
    config.instructions_per_initializer = 10; config.total_instruction_budget = 10;
    state = {}; state.sp = stack + memory.kPageSize;
    const auto initialized = dyld::execute_initializers(graph, plan, state, memory, backend, host, config);
    expect(initialized && initialized.instructions_executed == 2 && state.pc == config.return_sentinel,
           "the initializer executor permits and charges architectural yield hints");
    config.total_instruction_budget = 1;
    state = {}; state.sp = stack + memory.kPageSize;
    const auto limited = dyld::execute_initializers(graph, plan, state, memory, backend, host, config);
    expect(limited.error == dyld::InitializerExecutionError::total_instruction_budget && limited.instructions_executed == 1,
           "YIELD cannot bypass an initializer's shared instruction budget");
    load({0xd4200000U}); // BRK
    state = {}; state.pc = code;
    expect(backend.run(state, memory, 1).reason == StopReason::exception, "real breakpoints remain exceptions");
    for (const std::uint32_t hint : {0xd503205fU, 0xd503207fU, 0xd503209fU, 0xd50320bfU}) { // WFE, WFI, SEV, SEVL
        load({hint, 0xd503201fU});
        state = {}; state.pc = code; state.sp = stack + memory.kPageSize;
        const auto hr = backend.run(state, memory, 4);
        expect(hr.reason == StopReason::yielded && hr.instructions_executed == 1 && state.pc == code + 4,
               "WFE/WFI/SEV/SEVL hints yield cooperatively and advance PC");
    }
    expect(stop_reason_name(StopReason::yielded) == "yielded" && process_stop_reason_name(ProcessStopReason::yielded) == "yielded",
           "yield stops have stable diagnostic names");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
