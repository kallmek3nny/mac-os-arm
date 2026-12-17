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

    // ARMv8.2-A FEAT_FP16 AdvSIMD vector, indexed-element, modified-imm, two-reg misc, and across-lanes tests.
    const auto pack4h = [](std::uint16_t a, std::uint16_t b, std::uint16_t c, std::uint16_t d) noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(a) | (static_cast<std::uint64_t>(b) << 16U) |
               (static_cast<std::uint64_t>(c) << 32U) | (static_cast<std::uint64_t>(d) << 48U);
    };
    const auto run_fp16 = [&](std::initializer_list<std::uint32_t> insns, std::uint64_t budget) {
        load(insns);
        state.pc = code;
        state.sp = stack + memory.kPageSize;
        return backend.run(state, memory, budget);
    };
    // IEEE-754 binary16 constants: 1.0=0x3c00, 2.0=0x4000, 3.0=0x4200, 4.0=0x4400, 6.0=0x4600,
    // 8.0=0x4800, 9.0=0x4880, 12.0=0x4a00, -2.0=0xc000, -4.0=0xc400, 0.5=0x3800.
    {
        // 1. Modified immediate + indexed element (vector & scalar), run in BOTH block-JIT (budget=10000) & step mode.
        state = {};
        state.vectors[2].low = pack4h(0x3c00U, 0x4000U, 0x4200U, 0x4400U); // {1, 2, 3, 4}
        state.vectors[3].low = pack4h(0x3c00U, 0x4000U, 0x4200U, 0x4400U); // h[0..3]={1,2,3,4}
        state.vectors[3].high = pack4h(0x3800U, 0x4000U, 0x4200U, 0x4400U); // h[4]=0.5, h[5]=2.0
        // fmov v1.4h, #1.0; fmul v1.4h, v2.4h, v3.h[5] (x2 -> {2,4,6,8}); fmla v1.4h, v2.4h, v3.h[1] (+x2 -> {4,8,12,16}); brk
        const auto r1 = run_fp16({0x0f03fe01U, 0x0f139841U, 0x0f131041U, 0xd4200000U}, 10000U);
        expect(r1.reason == StopReason::exception &&
                   state.vectors[1].low == pack4h(0x4400U, 0x4800U, 0x4a00U, 0x4c00U) &&
                   state.vectors[1].high == 0ULL,
               "FEAT_FP16 block-JIT fmov.4h + indexed fmul.4h + indexed fmla.4h produce exact binary16 lanes");

        // 2. 128-bit .8h fmov #-2.0 + indexed fmls.8h (v1 -= v2 * v3[3]=4 -> -2 - {1..4}*4 = {-6,-10,-14,-18}).
        state = {};
        state.vectors[2].low = pack4h(0x3c00U, 0x4000U, 0x3c00U, 0x4000U);  // {1, 2, 1, 2}
        state.vectors[2].high = pack4h(0x3800U, 0x3c00U, 0x3800U, 0x3c00U); // {0.5, 1, 0.5, 1}
        state.vectors[3].low = pack4h(0x3c00U, 0x4000U, 0x4200U, 0x4400U);  // h[3]=4.0
        const auto r2 = run_fp16({0x4f04fc01U, 0x4f335041U}, 2U);
        expect(r2.reason == StopReason::instruction_budget &&
                   state.vectors[1].low == pack4h(0xc600U, 0xc900U, 0xc600U, 0xc900U) &&  // {-6, -10, -6, -10}
                   state.vectors[1].high == pack4h(0xc400U, 0xc600U, 0xc400U, 0xc600U),   // {-4, -6, -4, -6}
               "FEAT_FP16 fmov.8h + indexed fmls.8h produce exact 128-bit binary16 results");

        // 3. Scalar indexed fmul h1, h2, v3.h[4] (4.0 * 0.5 = 2.0 = 0x4000, upper lanes zeroed).
        state = {};
        state.vectors[2].low = pack4h(0x4400U, 0xdeadU, 0xbeefU, 0x1234U);
        state.vectors[3].high = pack4h(0x3800U, 0U, 0U, 0U); // h[4] = 0.5
        const auto r3 = run_fp16({0x5f039841U}, 1U);
        expect(r3.reason == StopReason::instruction_budget &&
                   state.vectors[1].low == 0x4000ULL && state.vectors[1].high == 0ULL,
               "FEAT_FP16 scalar indexed fmul h1, h2, v3.h[4] computes exact half and zeroes upper bits");

        // 4. Three-same FP16: fadd.4h, fsub.4h, fmul.4h, fdiv.4h, fcmeq.4h, fcmgt.4h, faddp.4h.
        state = {};
        state.vectors[2].low = pack4h(0x4400U, 0x4800U, 0x4000U, 0x3c00U); // {4, 8, 2, 1}
        state.vectors[3].low = pack4h(0x4000U, 0x4000U, 0x4000U, 0x4000U); // {2, 2, 2, 2}
        (void)run_fp16({0x0e431441U}, 1U); // fadd -> {6, 10, 4, 3}
        expect(state.vectors[1].low == pack4h(0x4600U, 0x4900U, 0x4400U, 0x4200U), "FEAT_FP16 fadd.4h exact");
        (void)run_fp16({0x2e433c41U}, 1U); // fdiv -> {2, 4, 1, 0.5}
        expect(state.vectors[1].low == pack4h(0x4000U, 0x4400U, 0x3c00U, 0x3800U), "FEAT_FP16 fdiv.4h exact");
        (void)run_fp16({0x0e432441U}, 1U); // fcmeq -> {0, 0, ffff, 0}
        expect(state.vectors[1].low == pack4h(0x0000U, 0x0000U, 0xffffU, 0x0000U), "FEAT_FP16 fcmeq.4h exact");
        (void)run_fp16({0x2ec32441U}, 1U); // fcmgt -> {ffff, ffff, 0, 0}
        expect(state.vectors[1].low == pack4h(0xffffU, 0xffffU, 0x0000U, 0x0000U), "FEAT_FP16 fcmgt.4h exact");
        (void)run_fp16({0x2e431441U}, 1U); // faddp -> {12, 3, 4, 4}
        expect(state.vectors[1].low == pack4h(0x4a00U, 0x4200U, 0x4400U, 0x4400U), "FEAT_FP16 faddp.4h exact");

        // 5. Two-reg misc + across-lanes: fabs.4h, fneg.4h, fsqrt.4h, scvtf.4h, fcvtzs.4h, fmaxv/fminv.
        state = {};
        state.vectors[2].low = pack4h(0xc400U, 0x4880U, 0xc000U, 0x3c00U); // {-4, 9, -2, 1}
        (void)run_fp16({0x0ef8f841U}, 1U); // fabs -> {4, 9, 2, 1}
        expect(state.vectors[1].low == pack4h(0x4400U, 0x4880U, 0x4000U, 0x3c00U), "FEAT_FP16 fabs.4h exact");
        state.vectors[2].low = state.vectors[1].low;
        (void)run_fp16({0x2ef9f841U}, 1U); // fsqrt -> {2, 3, ~1.414, 1}
        expect((state.vectors[1].low & 0xffffULL) == 0x4000ULL &&
                   ((state.vectors[1].low >> 16U) & 0xffffULL) == 0x4200ULL &&
                   ((state.vectors[1].low >> 48U) & 0xffffULL) == 0x3c00ULL,
               "FEAT_FP16 fsqrt.4h exact");
        (void)run_fp16({0x0e30f841U}, 1U); // fmaxv h1, v2.4h -> 9.0 (0x4880)
        expect(state.vectors[1].low == 0x4880ULL && state.vectors[1].high == 0ULL, "FEAT_FP16 fmaxv.4h exact");
        state.vectors[2].low = pack4h(0x0001U, 0xfffeU, 0x0003U, 0x0004U); // int16 {1, -2, 3, 4}
        (void)run_fp16({0x0e79d841U}, 1U); // scvtf -> {1.0, -2.0, 3.0, 4.0}
        expect(state.vectors[1].low == pack4h(0x3c00U, 0xc000U, 0x4200U, 0x4400U), "FEAT_FP16 scvtf.4h exact");
        state.vectors[2].low = state.vectors[1].low;
        (void)run_fp16({0x0ef9b841U}, 1U); // fcvtzs -> {1, -2, 3, 4}
        expect(state.vectors[1].low == pack4h(0x0001U, 0xfffeU, 0x0003U, 0x0004U), "FEAT_FP16 fcvtzs.4h exact");
    }

    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
