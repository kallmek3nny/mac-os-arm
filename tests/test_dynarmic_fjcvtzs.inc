#include <bit>
#include <cmath>
#include <limits>

int dynarmic_fjcvtzs_main() {
    using namespace macosarm;
    constexpr std::uint64_t code_base = 0x400000ULL;
    GuestAddressSpace vm;
    if (!vm.map(code_base, GuestAddressSpace::kPageSize, Protection::read | Protection::execute)) {
        std::cerr << "FAIL: fjcvtzs code page map\n";
        return EXIT_FAILURE;
    }

    // fjcvtzs w10, d0  (0x1e7e000a)
    // brk #0           (0xd4200000)
    std::array<std::byte, 8> code{};
    const auto put32 = [&](std::size_t off, std::uint32_t insn) {
        for (std::size_t i = 0; i < 4; ++i) code[off + i] = static_cast<std::byte>((insn >> (i * 8U)) & 0xffU);
    };
    put32(0, 0x1e7e000aU);
    put32(4, 0xd4200000U);
    if (!vm.load_bytes(code_base, code)) {
        std::cerr << "FAIL: fjcvtzs load\n";
        return EXIT_FAILURE;
    }

    struct Case {
        std::uint64_t bits;
        std::uint32_t expected_w;
        bool expected_z;
        const char* label;
    };
    const std::array<Case, 12> cases{{
        {std::bit_cast<std::uint64_t>(0.0), 0U, true, "+0.0"},
        {std::bit_cast<std::uint64_t>(-0.0), 0U, false, "-0.0"},
        {std::bit_cast<std::uint64_t>(1.0), 1U, true, "+1.0"},
        {std::bit_cast<std::uint64_t>(-1.0), 0xffffffffU, true, "-1.0"},
        {std::bit_cast<std::uint64_t>(1.5), 1U, false, "+1.5"},
        {std::bit_cast<std::uint64_t>(-42.75), static_cast<std::uint32_t>(-42), false, "-42.75"},
        {std::bit_cast<std::uint64_t>(2147483647.0), 0x7fffffffU, true, "INT32_MAX"},
        {std::bit_cast<std::uint64_t>(-2147483648.0), 0x80000000U, true, "INT32_MIN"},
        {std::bit_cast<std::uint64_t>(2147483648.0), 0x80000000U, false, "2^31"},
        {std::bit_cast<std::uint64_t>(4294967297.0), 1U, false, "2^32+1"},
        {0x7ff0000000000000ULL, 0U, false, "+Inf"},
        {0x7ff8000000000000ULL, 0U, false, "NaN"},
    }};

    DynarmicBackend backend;
    for (const auto& c : cases) {
        CpuState state{};
        state.pc = code_base;
        state.x[10] = 0xdeadbeef12345678ULL;
        state.vectors[0] = {c.bits, 0ULL};
        state.pstate = 0xf0000000U; // Ensure N, C, V get cleared and Z reflects exactness
        const auto res = backend.run(state, vm, 1U);
        if (res.reason != StopReason::instruction_budget || state.pc != code_base + 4U) {
            std::cerr << "FAIL: fjcvtzs execution for " << c.label << '\n';
            return EXIT_FAILURE;
        }
        const std::uint32_t expected_nzcv = c.expected_z ? 0x40000000U : 0U;
        if (state.x[10] != c.expected_w || (state.pstate & 0xf0000000U) != expected_nzcv) {
            std::cerr << "FAIL: fjcvtzs mismatch for " << c.label
                      << " got x10=0x" << std::hex << state.x[10]
                      << " nzcv=0x" << (state.pstate & 0xf0000000U) << std::dec << '\n';
            return EXIT_FAILURE;
        }
    }
    std::cout << "Dynarmic FJCVTZS tests passed\n";
    return EXIT_SUCCESS;
}
