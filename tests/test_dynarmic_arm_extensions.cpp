#include "macosarm/dynarmic_backend.hpp"

#include <array>
#include <bit>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <span>

namespace {

using namespace macosarm;

constexpr std::uint64_t code = 0x400000;
constexpr std::uint64_t data = 0x500000;
constexpr auto page = GuestAddressSpace::kPageSize;
constexpr auto nzcv = 0xf0000000U;
int failures = 0;

void check(bool ok, const char* label) {
    if (!ok) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

Vector128 singles(float a, float b = 0, float c = 0, float d = 0) {
    return std::bit_cast<Vector128>(std::array{a, b, c, d});
}

Vector128 doubles(double a, double b = 0) {
    return std::bit_cast<Vector128>(std::array{a, b});
}

struct Fixture {
    GuestAddressSpace vm;
    DynarmicBackend backend;
    CpuState state{};

    ExecutionResult run(std::uint32_t opcode, bool block = false) {
        // End a translated block with SVC; a single step stops before it.
        const std::array instructions{opcode, 0xd4001001U};
        check(static_cast<bool>(vm.load_bytes(code, std::as_bytes(std::span{instructions}))), "load instructions");
        state.pc = code;
        return backend.run(state, vm, block ? 8192 : 1);
    }

    void execute(std::uint32_t opcode, bool block = false) {
        const auto result = run(opcode, block);
        if (result.reason != (block ? StopReason::supervisor_call : StopReason::instruction_budget) ||
            state.pc != code + (block ? 8 : 4)) {
            std::cerr << "FAIL: opcode 0x" << std::hex << opcode << " pc 0x" << state.pc << std::dec
                      << " reason " << stop_reason_name(result.reason) << '\n';
            ++failures;
        }
    }
};

void memory(Fixture& f) {
    auto& s = f.state;
    s.x[2] = 0xab00000000000000ULL | (data + 256);
    // Store using both ends of the signed imm9 range. Distinct adjacent
    // byte, halfword and word fields also catch oversized stores.
    s.x[1] = 0xfedcba98812380ffULL;
    f.execute(0xd9100041); // stlur x1, [x2, #-256]
    f.execute(0x190ff041); // stlurb w1, [x2, #255]
    f.execute(0x59004041); // stlurh w1, [x2, #4]
    f.execute(0x19003041); // stlurb w1, [x2, #3]
    f.execute(0x99008041, true); // stlur w1, [x2, #8]
    f.execute(0xd9500041); // ldapur x1, [x2, #-256]
    check(s.x[1] == 0xfedcba98812380ffULL, "tagged negative-offset 64-bit transfer");
    f.execute(0x194ff041); // ldapurb w1, [x2, #255]
    check(s.x[1] == 255, "unsigned byte");
    f.execute(0x19803041); // ldapursb x1, [x2, #3]
    check(s.x[1] == UINT64_MAX, "signed byte X");
    f.execute(0x19c03041); // ldapursb w1, [x2, #3]
    check(s.x[1] == UINT32_MAX, "signed byte W");
    f.execute(0x59404041);
    check(s.x[1] == 0x80ff, "unsigned half");
    f.execute(0x59804041);
    check(s.x[1] == 0xffffffffffff80ffULL, "signed half X");
    f.execute(0x59c04041);
    check(s.x[1] == 0xffff80ffU, "signed half W");
    f.execute(0x99808041, true);
    check(s.x[1] == 0xffffffff812380ffULL, "signed word X");
    f.execute(0x99408041);
    check(s.x[1] == 0x812380ffU, "unsigned word W");
    s.sp = data + 256;
    f.execute(0x990083ff); // stlur wzr, [sp, #8]
    f.execute(0x994083e1); // ldapur w1, [sp, #8]
    check(s.x[1] == 0 && s.sp == data + 256, "SP base and zero store");

    s.x[1] = 123;
    s.x[2] = data + page;
    const auto fault = f.run(0xd9400041, true);
    check(fault.reason == StopReason::memory_fault && fault.vm_error == VmError::unmapped &&
          fault.fault && fault.fault->address == data + page && fault.fault->pc == code &&
          s.x[1] == 123 && s.pc == code, "fault PC and destination preserved on block load");
    check(f.run(0x9940005f).vm_error == VmError::unmapped, "WZR load still accesses memory");
    s.x[2] = code;
    check(f.run(0xd9000041).vm_error == VmError::protection, "release store checks write permission");
    s.x[2] = data + 1;
    check(f.run(0x99400041).vm_error == VmError::unaligned, "misaligned effective address");
    s.sp = data + 8;
    check(f.run(0x194003e1).vm_error == VmError::unaligned, "misaligned SP with byte load");
}

void flags(Fixture& f) {
    auto& s = f.state;
    s.pstate = 0x60000000U;
    s.x[3] = 0x80;
    f.execute(0x3a00086d, true); // setf8 w3
    check((s.pstate & nzcv) == 0xb0000000U, "SETF8 sets N/V and preserves C");
    s.x[3] = 0x18000;
    f.execute(0x3a00486d); // setf16 w3
    check((s.pstate & nzcv) == 0xa0000000U, "SETF16 uses bits 15 and 16");
    s.pstate = 0x90000000U;
    s.x[3] = 0x100;
    f.execute(0x3a00086d);
    check((s.pstate & nzcv) == 0x50000000U, "SETF8 ignores high bits for Z");
    f.execute(0x3a004bed); // setf16 wzr
    check((s.pstate & nzcv) == 0x40000000U, "SETF16 WZR");
}

void rounding(Fixture& f) {
    auto& s = f.state;
    s = {};
    const auto test = [&](std::uint32_t op, Vector128 in, Vector128 out, std::uint32_t fpcr,
                          std::uint32_t flags, const char* label) {
        s.vectors[0] = {UINT64_MAX, UINT64_MAX};
        s.vectors[1] = in;
        s.fpcr = fpcr;
        s.fpsr = 2; // prior DZC must survive
        f.execute(op, op == 0x1e68c020 || op == 0x6e21e820);
        check(s.vectors[0] == out && s.fpsr == (flags | 2U), label);
    };
    test(0x1e284020, singles(-0.75f), singles(-0.0f), 2U << 22, 16, "FRINT32Z S ignores FPCR, preserves -0");
    test(0x1e28c020, singles(2.5f), singles(2), 0, 16, "FRINT32X S ties to even");
    test(0x1e294020, singles(0x1p32f), singles(0x1p32f), 0, 0, "FRINT64Z S accepts 2^32");
    test(0x1e29c020, singles(-2.25f), singles(-3), 2U << 22, 16, "FRINT64X S round down");
    test(0x1e684020, doubles(-0x1p31), doubles(-0x1p31), 0, 0, "FRINT32Z D inclusive lower bound");
    test(0x1e68c020, doubles(2147483647.25), doubles(-0x1p31), 1U << 22, 1, "FRINT32X D overflow suppresses IXC");
    test(0x1e694020, doubles(0x1p63), doubles(-0x1p63), 0, 1, "FRINT64Z D exclusive upper bound");
    test(0x1e69c020, doubles(-3.5), doubles(-3), 3U << 22, 16, "FRINT64X D truncate");
    test(0x1e69c020, {0x8000000000000001ULL, 0}, doubles(-0.0), 1U << 24, 128, "FPCR.FZ and FPSR.IDC");
    test(0x6e21e820, singles(3.5f, -1.5f, 0x1p31f, -0.0f), singles(4, -2, -0x1p31f, -0.0f), 0, 17,
         "FRINT32X 4S accumulates IOC and IXC");
    test(0x0e21f820, singles(2.9f, -2.9f, 0x1p63f), singles(2, -2), 0, 16, "FRINT64Z 2S clears high half");
    test(0x6e61f820, doubles(std::numeric_limits<double>::quiet_NaN(), std::numeric_limits<double>::infinity()),
         doubles(-0x1p63, -0x1p63), 0, 1, "FRINT64X 2D nonfinite inputs");
}

void widening(Fixture& f) {
    auto& s = f.state;
    s = {};
    s.vectors[1] = {0x4400420040003c00ULL, 0x4800470046004500ULL}; // 1..8
    s.vectors[2] = {0x4000400040004000ULL, 0x4400420042004200ULL}; // 2,2,2,2,3,3,3,4
    s.vectors[0] = singles(10, 10, 10, 10);
    f.execute(0x4e22ec20); // fmlal.4s
    check(s.vectors[0] == singles(12, 14, 16, 18), "low vector add");
    f.execute(0x6ea2cc20, true); // fmlsl2.4s
    check(s.vectors[0] == singles(-3, -4, -5, -14), "high vector subtract");
    f.execute(0x6fb28820); // fmlal2.4s v0, v1, v2[7]
    check(s.vectors[0] == singles(17, 20, 23, 18), "high by-element add");
    f.execute(0x0fb24020); // fmlsl.2s v0, v1, v2[3]
    check(s.vectors[0] == singles(15, 16), "low by-element subtract clears upper lanes");
    f.execute(0x2e22cc20); // fmlal2.2s
    check(s.vectors[0] == singles(21, 24), "2S high selects half lanes 2 and 3");
    s.vectors[1] = {0x0001, 0}; // half min subnormal = 2^-24
    s.vectors[2] = {0x3c00, 0};
    s.vectors[0] = singles(1);
    s.fpcr = 1U << 22;
    f.execute(0x0e22ec20);
    check(s.vectors[0] == singles(0x1.000002p0f) && (s.fpsr & 16U), "FHM guest rounding mode and IXC");
    s.fpcr = 1U << 19;
    s.vectors[0] = {};
    f.execute(0x0e22ec20);
    check(s.vectors[0] == Vector128{}, "half flush to zero");
    s.vectors[1] = {0x7c01, 0};
    s.fpcr = 1U << 25;
    f.execute(0x0e22ec20);
    check(s.vectors[0].low == 0x7fc00000 && (s.fpsr & 17U) == 17U, "FHM signaling NaN, DN and cumulative IOC");
}

} // namespace

int main() {
    Fixture f;
    if (!f.vm.map(code, page, Protection::read | Protection::execute) ||
        !f.vm.map(data, page, Protection::read | Protection::write)) return EXIT_FAILURE;
    memory(f);
    flags(f);
    rounding(f);
    widening(f);
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
