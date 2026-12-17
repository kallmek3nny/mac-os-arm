#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>

int dynarmic_fp16_main() {
    using namespace macosarm;
    constexpr std::uint64_t code_base = 0x400000ULL;
    GuestAddressSpace vm;
    if (!vm.map(code_base, GuestAddressSpace::kPageSize, Protection::read | Protection::execute)) {
        std::cerr << "FAIL: fp16 code page map\n";
        return EXIT_FAILURE;
    }

    // ARMv8.2-A scalar FEAT_FP16 sequence (assembled with -march=armv8.2-a+fp16):
    //   fmov  h0, #2.0          (0x1ee01000) -> 0x4000
    //   scvtf h1, w0            (0x1ee20001) -> 3.0 (0x4200)
    //   fadd  h2, h0, h1        (0x1ee12802) -> 5.0 (0x4500)
    //   fmul  h3, h2, h0        (0x1ee00843) -> 10.0 (0x4900)
    //   fsub  h4, h3, h1        (0x1ee13864) -> 7.0 (0x4700)
    //   fdiv  h5, h4, h0        (0x1ee01885) -> 3.5 (0x4300)
    //   fcmp  h3, h2            (0x1ee22060) -> gt (C=1)
    //   fcsel h6, h3, h2, gt    (0x1ee2cc66) -> 10.0 (0x4900)
    //   fmov  w1, h6            (0x1ee600c1) -> w1 = 0x4900
    //   brk   #0                (0xd4200000)
    constexpr std::array<std::uint32_t, 10> insns{
        0x1ee01000U, 0x1ee20001U, 0x1ee12802U, 0x1ee00843U, 0x1ee13864U,
        0x1ee01885U, 0x1ee22060U, 0x1ee2cc66U, 0x1ee600c1U, 0xd4200000U,
    };
    std::array<std::byte, insns.size() * 4U> code{};
    for (std::size_t idx = 0U; idx < insns.size(); ++idx) {
        for (std::size_t b = 0U; b < 4U; ++b) {
            code[idx * 4U + b] = static_cast<std::byte>((insns[idx] >> (b * 8U)) & 0xffU);
        }
    }
    if (!vm.load_bytes(code_base, code)) {
        std::cerr << "FAIL: fp16 code load\n";
        return EXIT_FAILURE;
    }

    DynarmicBackend backend;
    CpuState state{};
    state.pc = code_base;
    state.x[0] = 3U;
    const auto res = backend.run(state, vm, 9U);
    if (res.reason != StopReason::instruction_budget || state.pc != code_base + 36U) {
        std::cerr << "FAIL: fp16 execution stop reason=" << static_cast<int>(res.reason)
                  << " pc=0x" << std::hex << state.pc << std::dec << '\n';
        return EXIT_FAILURE;
    }
    const auto check_h = [&](std::size_t reg, std::uint16_t expected, const char* name) {
        const auto got = static_cast<std::uint16_t>(state.vectors[reg].low & 0xffffU);
        if (got != expected) {
            std::cerr << "FAIL: fp16 " << name << " expected 0x" << std::hex << expected
                      << " got 0x" << got << std::dec << '\n';
            return false;
        }
        return true;
    };
    if (!check_h(0, 0x4000U, "h0 (2.0)") ||
        !check_h(1, 0x4200U, "h1 (3.0)") ||
        !check_h(2, 0x4500U, "h2 (5.0)") ||
        !check_h(3, 0x4900U, "h3 (10.0)") ||
        !check_h(4, 0x4700U, "h4 (7.0)") ||
        !check_h(5, 0x4300U, "h5 (3.5)") ||
        !check_h(6, 0x4900U, "h6 (fcsel)") ||
        state.x[1] != 0x4900U) {
        return EXIT_FAILURE;
    }

    std::cout << "Dynarmic scalar FEAT_FP16 tests passed\n";
    return EXIT_SUCCESS;
}
