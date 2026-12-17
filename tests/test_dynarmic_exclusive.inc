int dynarmic_exclusive_main() {
    using namespace macosarm;
    constexpr std::uint64_t code_base = 0x280000000ULL;
    constexpr std::uint64_t data_base = code_base + GuestAddressSpace::kPageSize;
    constexpr auto rw = Protection::read | Protection::write;
    constexpr auto rx = Protection::read | Protection::execute;
    constexpr std::array instructions{
        0x085f7c20U, 0x08037c22U, // ldxrb w0, [x1]; stxrb w3, w2, [x1]
        0x485f7c20U, 0x48037c22U, // ldxrh w0, [x1]; stxrh w3, w2, [x1]
        0x885f7c20U, 0x88037c22U, // ldxr w0, [x1]; stxr w3, w2, [x1]
        0xc85f7c20U, 0xc8037c22U, // ldxr x0, [x1]; stxr w3, x2, [x1]
        0xc87f1020U, 0xc8231422U, // ldxp x0, x4, [x1]; stxp w3, x2, x5, [x1]
        0xc85f7c20U, 0xd5033f5fU, 0xc8037c22U, // ldxr x0, [x1]; clrex; stxr w3, x2, [x1]
        0xf8280128U, 0x38e00041U, 0x88e0fc41U, // ldadd x8, x8, [x9]; ldaddalb w0, w1, [x2]; casal w0, w1, [x2]
        0x48207f62U, 0x4860ff62U, // casp / caspal x0, x1, x2, x3, [x27]
        0x08647fe6U, // caspa w4, w5, w6, w7, [sp]
        0x4820ff7eU, // caspl x0, x1, x30, xzr, [x27]
        0x483eff60U, // caspl x30, xzr, x0, x1, [x27]
        0x48217f62U, 0x48207f63U, // unallocated odd compare and replacement pairs
    };
    std::array<std::byte, instructions.size() * 4U> code{};
    for (std::size_t i = 0; i < instructions.size(); ++i) {
        for (std::size_t byte = 0; byte < 4U; ++byte) {
            code[i * 4U + byte] = static_cast<std::byte>((instructions[i] >> (byte * 8U)) & 0xffU);
        }
    }

    GuestAddressSpace vm;
    int failures = 0;
    const auto expect = [&failures](bool condition, const char* message) {
        if (!condition) {
            std::cerr << "FAIL: " << message << '\n';
            ++failures;
        }
        return condition;
    };
    if (!expect(vm.map(code_base, GuestAddressSpace::kPageSize, rx) && vm.load_bytes(code_base, code) &&
                    vm.map(data_base, GuestAddressSpace::kPageSize, rw),
                "exclusive instruction fixture maps")) {
        return EXIT_FAILURE;
    }

    DynarmicBackend backend;
    CpuState cpu{};
    cpu.x[1] = data_base;
    cpu.x[2] = 0x0807060504030201ULL;
    cpu.x[5] = 0x100f0e0d0c0b0a09ULL;
    const auto step = [&](CpuState& state) {
        const auto result = backend.run(state, vm, 1U);
        return result.reason == StopReason::instruction_budget && result.instructions_executed == 1U;
    };
    const std::array<std::byte, 16> zero{};
    std::array<std::byte, 16> observed{};
    for (std::size_t width = 1, pair = 0; width <= zero.size(); width *= 2, ++pair) {
        std::array<std::byte, 16> expected{};
        for (std::size_t i = 0; i < width; ++i) {
            expected[i] = static_cast<std::byte>(i + 1U);
        }
        cpu.pc = code_base + pair * 8U;
        cpu.x[3] = 99U;
        expect(vm.write(data_base, zero) && step(cpu) && cpu.x[0] == 0U &&
                   (width != 16U || cpu.x[4] == 0U) && step(cpu) && cpu.x[3] == 0U &&
                   vm.read(data_base, observed) && observed == expected,
               "exclusive load/store succeeds across instruction slices at each width");
    }

    constexpr auto load64 = code_base + 6U * 4U;
    cpu.pc = code_base + 10U * 4U;
    expect(vm.write(data_base, zero) && step(cpu) && step(cpu) && step(cpu) && cpu.x[3] == 1U &&
               vm.read(data_base, observed) && observed == zero,
           "CLREX discards the reservation before STXR");

    cpu.pc = load64;
    cpu.x[3] = 99U;
    if (expect(step(cpu), "first context reserves the lock word")) {
        CpuState other = cpu; // Same resume PC and registers, different context.
        expect(step(other) && other.x[3] == 1U && vm.read(data_base, observed) && observed == zero,
               "another context cannot use the original context's reservation");
        expect(step(cpu) && cpu.x[3] == 1U && vm.read(data_base, observed) && observed == zero,
               "returning to the original context does not restore its reservation");
    }

    cpu.pc = load64;
    auto changed = zero;
    changed.front() = std::byte{0xaa};
    expect(step(cpu) && vm.write(data_base, changed) && step(cpu) && cpu.x[3] == 1U &&
               vm.read(data_base, observed) && observed == changed,
           "STXR fails without overwriting a changed value");

    cpu.pc = load64;
    if (expect(vm.protect_range(data_base, GuestAddressSpace::kPageSize, Protection::read) && step(cpu),
               "LDXR can reserve read-only memory")) {
        const auto fault = backend.run(cpu, vm, 1U);
        expect(fault.reason == StopReason::memory_fault && fault.vm_error == VmError::protection &&
                   fault.instructions_executed == 1U && fault.fault &&
                   fault.fault->pc == load64 + 4U && fault.fault->address == data_base &&
                   vm.read(data_base, observed) && observed == changed,
               "STXR reports the faulting instruction and address and preserves the page data");
    }

    if (expect(vm.protect_range(data_base, GuestAddressSpace::kPageSize, rw) && vm.write(data_base, zero),
               "LSE fixture restores write access")) {
        cpu.pc = code_base + 13U * 4U;
        cpu.x[8] = 255;
        cpu.x[9] = data_base;
        cpu.x[0] = 3;
        cpu.x[2] = data_base;
        expect(step(cpu) && cpu.x[8] == 0 && step(cpu) && cpu.x[1] == 255 &&
                   vm.read(data_base, observed) && observed[0] == std::byte{2} && observed[1] == std::byte{0},
               "LDADD reads both overlapping operands before publishing and truncates byte stores");
        const auto cas_pc = cpu.pc;
        expect(step(cpu) && cpu.x[0] == 2 && vm.read(data_base, observed) && observed[0] == std::byte{2},
               "CASAL returns the old word and preserves memory on a failed comparison");
        cpu.pc = cas_pc;
        expect(step(cpu) && cpu.x[0] == 2 && vm.read(data_base, observed) && observed[0] == std::byte{255},
               "CASAL publishes the replacement when retried with the returned word");
        cpu.pc = cas_pc;
        ++cpu.x[2];
        const auto fault = backend.run(cpu, vm, 1);
        expect(fault.reason == StopReason::memory_fault && fault.vm_error == VmError::unaligned &&
                   fault.fault && fault.fault->pc == cas_pc && fault.fault->address == data_base + 1 && cpu.x[0] == 2,
               "unaligned CASAL reports a memory fault without changing its compare register");
    }

    constexpr auto casp_pc = code_base + 16U * 4U;
    cpu = {};
    cpu.pc = casp_pc;
    cpu.x[27] = data_base;
    cpu.x[1] = 1;
    cpu.x[2] = 0x0807060504030201ULL;
    cpu.x[3] = 0x100f0e0d0c0b0a09ULL;
    auto sequence = zero;
    for (std::size_t i = 0; i < sequence.size(); ++i) sequence[i] = static_cast<std::byte>(i + 1);
    expect(vm.write(data_base, zero) && step(cpu) && cpu.x[0] == 0 && cpu.x[1] == 0 &&
               vm.read(data_base, observed) && observed == zero,
           "CASP compares both 64-bit halves and returns both observed values on mismatch");
    expect(step(cpu) && cpu.pc == casp_pc + 8 && vm.read(data_base, observed) && observed == sequence,
           "CASPAL retries with the observed pair and publishes a 16-byte replacement");
    cpu.sp = data_base;
    cpu.x[4] = 0xffffffff04030201ULL;
    cpu.x[5] = 0xffffffff08070605ULL;
    cpu.x[6] = 0xffffeeee000000aaULL;
    cpu.x[7] = 0xffffffff000000bbULL;
    auto narrow = sequence;
    for (std::size_t i = 0; i < 8; ++i) narrow[i] = std::byte{};
    narrow[0] = std::byte{0xaa};
    narrow[4] = std::byte{0xbb};
    expect(step(cpu) && cpu.x[4] == 0x04030201 && cpu.x[5] == 0x08070605 &&
               vm.read(data_base, observed) && observed == narrow,
           "CASPA accepts SP, zero-extends W results and updates only the first eight bytes");
    cpu.x[0] = 0xbb000000aaULL;
    cpu.x[1] = cpu.x[3];
    cpu.x[30] = 0xaa;
    expect(step(cpu) && vm.read(data_base, observed) && observed == changed && step(cpu) &&
               cpu.x[30] == 0xaa && vm.read(data_base, observed) && observed == narrow,
           "CASPL reads XZR as zero and discards the second result of an X30 pair");
    for (const auto pc : {casp_pc + 20, casp_pc + 24}) {
        cpu.pc = pc;
        const auto invalid = backend.run(cpu, vm, 1);
        expect(invalid.reason == StopReason::exception && cpu.pc == pc && vm.read(data_base, observed) && observed == narrow,
               "CASP rejects odd register pairs before accessing memory");
    }
    cpu.pc = casp_pc;
    cpu.x[27] = data_base + 8;
    cpu.x[0] = 42;
    const auto unaligned = backend.run(cpu, vm, 1);
    expect(unaligned.reason == StopReason::memory_fault && unaligned.vm_error == VmError::unaligned &&
               unaligned.fault && unaligned.fault->address == data_base + 8 && cpu.x[0] == 42 && cpu.pc == casp_pc,
           "CASP requires pair alignment and faults without writing the compare registers");
    cpu.x[27] = data_base;
    if (expect(static_cast<bool>(vm.protect_range(data_base, GuestAddressSpace::kPageSize, Protection::read)),
               "CASP fixture is read only")) {
        const auto fault = backend.run(cpu, vm, 1);
        expect(fault.reason == StopReason::memory_fault && fault.vm_error == VmError::protection &&
                   fault.fault && fault.fault->pc == casp_pc && cpu.x[0] == 42 && vm.read(data_base, observed) && observed == narrow,
               "CASP checks write access even if the comparison would fail");
    }

    if (vm.protect_range(data_base, GuestAddressSpace::kPageSize, rw) && vm.write(data_base, zero)) {
        cpu = {};
        cpu.pc = code_base + 8U * 4U;
        cpu.x[1] = 0x8000000000000000ULL | data_base;
        cpu.x[2] = 0xaa;
        expect(step(cpu) && step(cpu) && cpu.x[3] == 0 && vm.read(data_base, observed) && observed == changed,
               "LDXP and STXP access a top-byte-tagged pair");
        cpu.pc = casp_pc;
        cpu.x[27] = 0x4200000000000000ULL | data_base;
        cpu.x[0] = 0xaa;
        cpu.x[1] = cpu.x[2] = 0;
        expect(step(cpu) && vm.read(data_base, observed) && observed == zero && cpu.x[27] >> 56 == 0x42,
               "CASP ignores the data tag and preserves the tagged base register");
        cpu.pc = casp_pc;
        cpu.x[27] |= 1ULL << 50;
        const auto fault = backend.run(cpu, vm, 1);
        expect(fault.reason == StopReason::memory_fault && fault.fault && fault.fault->address == cpu.x[27],
               "top-byte ignore preserves bits below the tag and reports the original fault address");
    } else {
        expect(false, "tagged data fixture restores write access");
    }

    if (failures != 0) {
        return EXIT_FAILURE;
    }
    std::cout << "real ARM64 exclusive instructions passed\n";
    return EXIT_SUCCESS;
}
