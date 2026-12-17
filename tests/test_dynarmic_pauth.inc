#include "macosarm/dynarmic_backend.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>

namespace {

int failures = 0;

void expect(bool condition, const std::string& label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

void put_instruction(
    std::array<std::byte, macosarm::GuestAddressSpace::kPageSize>& page,
    std::size_t offset,
    std::uint32_t instruction) {
    for (std::size_t i = 0; i < 4; ++i) {
        page.at(offset + i) = static_cast<std::byte>((instruction >> (i * 8)) & 0xffU);
    }
}

macosarm::PointerAuthKeySet test_keys() {
    macosarm::PointerAuthKeySet keys;
    keys.values[0] = {0x0123456789abcdefULL, 0xfedcba9876543210ULL};
    keys.values[1] = {0x1111222233334444ULL, 0x5555666677778888ULL};
    keys.values[2] = {0x1020304050607080ULL, 0x90a0b0c0d0e0f000ULL};
    keys.values[3] = {0x0f1e2d3c4b5a6978ULL, 0x8796a5b4c3d2e1f0ULL};
    return keys;
}

} // namespace

int main() {
    using macosarm::DynarmicBackend;
    using macosarm::GuestAddressSpace;
    using macosarm::PointerAuthenticator;
    using macosarm::Protection;
    using macosarm::StopReason;

    constexpr std::uint64_t code_base = 0x100000000ULL;
    constexpr std::uint64_t stack_pointer = 0x700000000ULL;
    constexpr std::uint64_t return_address = 0x100001234ULL;
    constexpr std::uint32_t paciasp = 0xd503233fU;
    constexpr std::uint32_t autiasp = 0xd50323bfU;
    constexpr std::uint32_t pacibsp = 0xd503237fU;
    constexpr std::uint32_t autibsp = 0xd50323ffU;
    constexpr std::uint32_t xpaclri = 0xd50320ffU;
    constexpr std::uint32_t pacia1716 = 0xd503211fU;
    constexpr std::uint32_t autia1716 = 0xd503219fU;
    constexpr std::uint32_t pacib1716 = 0xd503215fU;
    constexpr std::uint32_t autib1716 = 0xd50321dfU;

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(
                   code_base,
                   GuestAddressSpace::kPageSize,
                   Protection::read | Protection::execute)),
               "PAUTH default-rejection code page maps");
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, paciasp);
        expect(static_cast<bool>(vm.load_bytes(code_base, page)),
               "PAUTH default-rejection program loads");

        macosarm::CpuState state{};
        state.pc = code_base;
        state.sp = stack_pointer;
        state.x[30] = return_address;

        DynarmicBackend backend;
        const auto result = backend.run(state, vm, 1);
        expect(result.reason == StopReason::exception,
               "PAUTH instruction without explicit key policy traps");
        expect(result.instructions_executed == 1,
               "rejected PAUTH instruction consumes one execution slot");
        expect(state.pc == code_base,
               "rejected PAUTH instruction does not advance PC");
        expect(state.x[30] == return_address,
               "rejected PAUTH instruction leaves LR untouched");
    }

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(
                   code_base,
                   GuestAddressSpace::kPageSize,
                   Protection::read | Protection::execute)),
               "PACIASP/AUTIASP code page maps");
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, paciasp);
        put_instruction(page, 4, autiasp);
        expect(static_cast<bool>(vm.load_bytes(code_base, page)),
               "PACIASP/AUTIASP program loads");

        macosarm::CpuState state{};
        state.pc = code_base;
        state.sp = stack_pointer;
        state.x[30] = return_address;

        DynarmicBackend backend(test_keys());
        const auto signed_step = backend.run(state, vm, 1);
        expect(signed_step.reason == StopReason::instruction_budget,
               "PACIASP completes inside execution budget");
        expect(state.pc == code_base + 4,
               "PACIASP advances PC exactly one instruction");
        expect(state.x[30] != return_address,
               "PACIASP writes a signed LR rather than behaving as NOP");
        expect(PointerAuthenticator::strip(state.x[30]) == return_address,
               "PACIASP software signature preserves raw LR bits");

        const auto auth_step = backend.run(state, vm, 1);
        expect(auth_step.reason == StopReason::instruction_budget,
               "AUTIASP completes inside execution budget");
        expect(state.pc == code_base + 8,
               "AUTIASP advances PC exactly one instruction");
        expect(state.x[30] == return_address,
               "AUTIASP authenticates and restores LR");
    }

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(
                   code_base,
                   GuestAddressSpace::kPageSize,
                   Protection::read | Protection::execute)),
               "PACIBSP/AUTIBSP code page maps");
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, pacibsp);
        put_instruction(page, 4, autibsp);
        expect(static_cast<bool>(vm.load_bytes(code_base, page)),
               "PACIBSP/AUTIBSP program loads");

        macosarm::CpuState state{};
        state.pc = code_base;
        state.sp = stack_pointer;
        state.x[30] = return_address;

        DynarmicBackend backend(test_keys());
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget,
               "PACIBSP signs LR with IB and SP");
        expect(state.x[30] != return_address,
               "PACIBSP changes LR");
        expect(PointerAuthenticator::strip(state.x[30]) == return_address,
               "PACIBSP preserves raw LR bits under software PAC");
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget,
               "AUTIBSP authenticates LR with IB and SP");
        expect(state.x[30] == return_address,
               "AUTIBSP restores raw LR");
    }

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(
                   code_base,
                   GuestAddressSpace::kPageSize,
                   Protection::read | Protection::execute)),
               "tamper-detection code page maps");
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, paciasp);
        put_instruction(page, 4, autiasp);
        expect(static_cast<bool>(vm.load_bytes(code_base, page)),
               "tamper-detection program loads");

        macosarm::CpuState state{};
        state.pc = code_base;
        state.sp = stack_pointer;
        state.x[30] = return_address;
        DynarmicBackend backend(test_keys());
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget,
               "tamper test signs LR first");
        state.x[30] ^= 0x20U;
        const std::uint64_t tampered = state.x[30];

        const auto result = backend.run(state, vm, 1);
        expect(result.reason == StopReason::exception,
               "AUTIASP traps on tampered LR");
        expect(state.pc == code_base + 4,
               "failed AUTIASP leaves PC on failing instruction");
        expect(state.x[30] == tampered,
               "failed AUTIASP does not replace tampered LR");
    }

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(
                   code_base,
                   GuestAddressSpace::kPageSize,
                   Protection::read | Protection::execute)),
               "modifier-mismatch code page maps");
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, paciasp);
        put_instruction(page, 4, autiasp);
        expect(static_cast<bool>(vm.load_bytes(code_base, page)),
               "modifier-mismatch program loads");

        macosarm::CpuState state{};
        state.pc = code_base;
        state.sp = stack_pointer;
        state.x[30] = return_address;
        DynarmicBackend backend(test_keys());
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget,
               "modifier-mismatch test signs LR first");
        state.sp += 16;
        const auto result = backend.run(state, vm, 1);
        expect(result.reason == StopReason::exception,
               "AUTIASP rejects LR when SP discriminator changed");
    }

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(
                   code_base,
                   GuestAddressSpace::kPageSize,
                   Protection::read | Protection::execute)),
               "key-mismatch code page maps");
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, paciasp);
        put_instruction(page, 4, autibsp);
        expect(static_cast<bool>(vm.load_bytes(code_base, page)),
               "key-mismatch program loads");

        macosarm::CpuState state{};
        state.pc = code_base;
        state.sp = stack_pointer;
        state.x[30] = return_address;
        DynarmicBackend backend(test_keys());
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget,
               "key-mismatch test signs LR with IA");
        expect(backend.run(state, vm, 1).reason == StopReason::exception,
               "AUTIBSP rejects LR signed with IA key");
    }

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(
                   code_base,
                   GuestAddressSpace::kPageSize,
                   Protection::read | Protection::execute)),
               "XPACLRI code page maps");
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, paciasp);
        put_instruction(page, 4, xpaclri);
        expect(static_cast<bool>(vm.load_bytes(code_base, page)),
               "XPACLRI program loads");

        macosarm::CpuState state{};
        state.pc = code_base;
        state.sp = stack_pointer;
        state.x[30] = return_address;
        DynarmicBackend backend(test_keys());
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget,
               "XPACLRI test signs LR first");
        expect(state.x[30] != return_address,
               "XPACLRI test starts with signed LR");
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget,
               "XPACLRI executes under configured PAUTH policy");
        expect(state.x[30] == return_address,
               "XPACLRI strips software PAC from LR");
    }

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(
                   code_base,
                   GuestAddressSpace::kPageSize,
                   Protection::read | Protection::execute)),
               "IA 1716 PAUTH code page maps");
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, pacia1716);
        put_instruction(page, 4, autia1716);
        expect(static_cast<bool>(vm.load_bytes(code_base, page)),
               "IA 1716 PAUTH program loads");

        macosarm::CpuState state{};
        state.pc = code_base;
        state.sp = stack_pointer;
        state.x[16] = 0x12345678ULL;
        state.x[17] = return_address;
        DynarmicBackend backend(test_keys());
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget,
               "PACIA1716 signs X17 with X16 modifier");
        expect(state.x[17] != return_address,
               "PACIA1716 changes X17");
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget,
               "AUTIA1716 authenticates X17 with X16 modifier");
        expect(state.x[17] == return_address,
               "AUTIA1716 restores raw X17 pointer");
    }

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(
                   code_base,
                   GuestAddressSpace::kPageSize,
                   Protection::read | Protection::execute)),
               "IB 1716 PAUTH code page maps");
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, pacib1716);
        put_instruction(page, 4, autib1716);
        expect(static_cast<bool>(vm.load_bytes(code_base, page)),
               "IB 1716 PAUTH program loads");

        macosarm::CpuState state{};
        state.pc = code_base;
        state.sp = stack_pointer;
        state.x[16] = 0x87654321ULL;
        state.x[17] = return_address;
        DynarmicBackend backend(test_keys());
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget,
               "PACIB1716 signs X17 with X16 modifier");
        expect(state.x[17] != return_address,
               "PACIB1716 changes X17");
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget,
               "AUTIB1716 authenticates X17 with X16 modifier");
        expect(state.x[17] == return_address,
               "AUTIB1716 restores raw X17 pointer");
    }

    {
        GuestAddressSpace vm;
        expect(static_cast<bool>(vm.map(code_base, GuestAddressSpace::kPageSize,
                                        Protection::read | Protection::execute)), "authenticated branch page maps");
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, 0xdac123f0U); // paciza x16
        put_instruction(page, 4, 0xd63f0a1fU); // blraaz x16
        put_instruction(page, 16, pacibsp);
        put_instruction(page, 20, 0xd65f0fffU); // retab
        put_instruction(page, 24, 0xdac10a30U); // pacda x16, x17
        put_instruction(page, 28, 0xdac11a30U); // autda x16, x17
        put_instruction(page, 32, 0xdac10e11U); // pacdb x17, x16
        put_instruction(page, 36, 0xdac11e11U); // autdb x17, x16
        put_instruction(page, 40, 0xdac147f1U); // xpacd x17
        put_instruction(page, 44, 0xdac143f1U); // xpaci x17
        expect(static_cast<bool>(vm.load_bytes(code_base, page)), "load authenticated branch fixture");

        macosarm::CpuState state{};
        state.pc = code_base;
        state.sp = stack_pointer;
        state.x[16] = code_base + 16;
        DynarmicBackend backend(test_keys());
        const auto result = backend.run(state, vm, 4);
        expect(result.reason == StopReason::instruction_budget && result.instructions_executed == 4 &&
                   state.pc == code_base + 8 && state.x[30] != code_base + 8 &&
                   PointerAuthenticator::strip(state.x[30]) == code_base + 8,
               "zero-modifier authenticated call sets LR and RETAB authenticates it");

        state.pc = code_base + 4;
        state.x[16] ^= 0x10;
        state.x[30] = return_address;
        const auto rejected = backend.run(state, vm, 1);
        expect(rejected.reason == StopReason::exception && state.pc == code_base + 4 && state.x[30] == return_address,
               "failed authentication leaves branch PC and LR intact");

        state.pc = code_base + 24;
        state.x[16] = return_address;
        state.x[17] = 0x1234;
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget && state.x[16] != return_address,
               "register PACDA signs with the data key");
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget && state.x[16] == return_address,
               "register AUTDA restores the authenticated data address");

        constexpr auto tagged = 0x8000000100001235ULL;
        state.x[17] = tagged;
        state.x[16] = 0xc93a000100004000ULL;
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget && state.x[17] != tagged,
               "PACDB signs a tagged value with low flag bits");
        const auto signed_data = state.x[17];
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget && state.x[17] == tagged,
               "AUTDB recovers the data tag and low flags");
        state.x[17] = signed_data;
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget && state.x[17] == tagged,
               "XPACD preserves the top byte");
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget && state.x[17] == return_address + 1,
               "XPACI strips all sixteen instruction PAC bits");
    }

    {
        GuestAddressSpace vm;
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, 0x9aca3108U); // pacga x8, x8, x10
        put_instruction(page, 4, 0x9adf33e1U); // pacga x1, xzr, sp
        put_instruction(page, 8, 0x9aca311fU); // pacga xzr, x8, x10
        expect(vm.map(code_base, page.size(), Protection::read | Protection::execute) &&
                   vm.load_bytes(code_base, page), "PACGA program loads");
        macosarm::CpuState state{};
        state.pc = code_base;
        state.sp = stack_pointer;
        state.x[8] = 0xfedcba9876543210ULL;
        state.x[10] = 0x123456789abcdef0ULL;
        auto keys = test_keys();
        keys.generic = {1234, 5678};
        const PointerAuthenticator auth(keys);
        const auto code = auth.generic_code(state.x[8], state.x[10]);
        DynarmicBackend backend(keys);
        const auto result = backend.run(state, vm, 3);
        expect(result.reason == StopReason::instruction_budget && result.instructions_executed == 3 &&
                   state.pc == code_base + 12 && state.x[8] == code && state.x[10] == 0x123456789abcdef0ULL &&
                   state.x[1] == auth.generic_code(0, stack_pointer) && state.sp == stack_pointer,
               "PACGA reads aliased inputs before writing and distinguishes XZR from SP");
    }

    {
        GuestAddressSpace vm;
        std::array<std::byte, GuestAddressSpace::kPageSize> page{};
        put_instruction(page, 0, 0xf8204d09U);  // ldraa x9, [x8, #32]!
        put_instruction(page, 4, 0xf8fff509U);  // ldrab x9, [x8, #-8]
        put_instruction(page, 8, 0xf8ffffe1U);  // ldrab x1, [sp, #-8]!
        put_instruction(page, 12, 0xf820051fU); // ldraa xzr, [x8]
        put_instruction(page, 16, 0xf8204d08U); // constrained writeback overlap
        put_instruction(page, 32, 0x12345678U);
        put_instruction(page, 36, 0xfedcba98U);
        expect(vm.map(code_base, page.size(), Protection::read | Protection::execute) && vm.load_bytes(code_base, page),
               "authenticated load program and data map");
        const PointerAuthenticator auth(test_keys());
        DynarmicBackend backend(test_keys());
        macosarm::CpuState state{};
        state.pc = code_base;
        constexpr auto tagged = 0xab00000000000000ULL | code_base;
        constexpr auto value = 0xfedcba9812345678ULL;
        state.x[8] = auth.sign(tagged, macosarm::PointerAuthKey::data_a, 0).pointer;
        const auto first = backend.run(state, vm, 1);
        expect(first.reason == StopReason::instruction_budget && first.instructions_executed == 1 &&
                   state.x[9] == value && state.x[8] == tagged + 32 && state.pc == code_base + 4,
               "LDRAA authenticates before indexing and preserves the writeback tag");
        const auto signed_base = auth.sign(code_base + 40, macosarm::PointerAuthKey::data_b, 0).pointer;
        state.x[8] = signed_base;
        state.x[9] = 0;
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget && state.x[8] == signed_base &&
                   state.x[9] == value, "LDRAB sign-extends its immediate and leaves an unindexed base signed");
        state.sp = auth.sign(code_base + 48, macosarm::PointerAuthKey::data_b, 0).pointer;
        expect(backend.run(state, vm, 1).reason == StopReason::instruction_budget && state.sp == code_base + 40 &&
                   state.x[1] == 0, "authenticated pre-index can update SP");
        state.x[8] = auth.sign(stack_pointer, macosarm::PointerAuthKey::data_a, 0).pointer;
        const auto fault = backend.run(state, vm, 1);
        expect(fault.reason == StopReason::memory_fault && fault.fault && fault.fault->pc == code_base + 12 &&
                   fault.fault->address == stack_pointer && state.pc == code_base + 12, "XZR still performs a faulting load");
        state.pc = code_base;
        const auto original = state.x;
        expect(backend.run(state, vm, 1).reason == StopReason::memory_fault && state.x == original && state.pc == code_base,
               "an unmapped authenticated load suppresses writeback");
        state.x[8] = auth.sign(code_base, macosarm::PointerAuthKey::data_a, 0).pointer ^ (1ULL << 48);
        const auto bad = state.x;
        expect(backend.run(state, vm, 1).reason == StopReason::exception && state.x == bad && state.pc == code_base,
               "failed LDRAA authentication leaves registers and PC unchanged");
        state.pc = code_base + 16;
        state.x[8] = auth.sign(code_base, macosarm::PointerAuthKey::data_a, 0).pointer;
        expect(backend.run(state, vm, 1).reason == StopReason::exception && state.pc == code_base + 16,
               "an overlapping pre-indexed destination is rejected");
    }

    if (failures != 0) {
        std::cerr << failures << " Dynarmic PAUTH test(s) failed\n";
        return EXIT_FAILURE;
    }

    std::cout << "Dynarmic PAUTH tests passed\n";
    return EXIT_SUCCESS;
}
