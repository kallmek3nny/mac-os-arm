#include "macosarm/darwin_syscall.hpp"
#include "macosarm/guest_threads.hpp"
#include "macosarm/mach_trap.hpp"
#include "macosarm/process.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <vector>

namespace {

using namespace macosarm;

struct FakeHost final : DarwinHostServices {
    HostWriteResult write(std::int32_t, std::span<const std::byte> data) override {
        return {data.size(), 0};
    }
    HostEntropyResult fill_entropy(std::span<std::byte> destination) override {
        for (std::size_t i = 0; i < destination.size(); ++i) {
            destination[i] = static_cast<std::byte>(0x5aU ^ (i * 17U + 3U));
        }
        return {0};
    }
};

constexpr std::uint32_t kSvc80 = 0xd4001001U;
constexpr std::uint32_t kNop = 0xd503201fU;

void write_u32(GuestAddressSpace& vm, std::uint64_t addr, std::uint32_t value) {
    std::array<std::byte, 4> bytes{};
    for (std::size_t i = 0; i < 4; ++i) bytes[i] = static_cast<std::byte>((value >> (i * 8U)) & 0xffU);
    if (!vm.write(addr, bytes)) std::abort();
}

void write_u64(GuestAddressSpace& vm, std::uint64_t addr, std::uint64_t value) {
    std::array<std::byte, 8> bytes{};
    for (std::size_t i = 0; i < 8; ++i) bytes[i] = static_cast<std::byte>((value >> (i * 8U)) & 0xffU);
    if (!vm.write(addr, bytes)) std::abort();
}

std::uint32_t read_u32(const GuestAddressSpace& vm, std::uint64_t addr) {
    std::array<std::byte, 4> bytes{};
    if (!vm.read(addr, bytes)) std::abort();
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) value |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[i])) << (i * 8U);
    return value;
}

std::uint64_t read_u64(const GuestAddressSpace& vm, std::uint64_t addr) {
    std::array<std::byte, 8> bytes{};
    if (!vm.read(addr, bytes)) std::abort();
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) value |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(bytes[i])) << (i * 8U);
    return value;
}

SyscallDispatchResult invoke(CpuState& state, GuestAddressSpace& vm, DarwinHostServices& host,
                             MachContext& mach, std::uint64_t number,
                             const MachThreadIdentity* thread = nullptr, bool cooperative = false) {
    state.x[16] = number;
    const ExecutionResult exec{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    return dispatch_darwin_syscall(state, vm, exec, host, mach, thread, cooperative);
}

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond << '\n';                           \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

// Minimal mock ExecutionBackend that runs scripted syscall instructions from memory.
struct ScriptedBackend final : ExecutionBackend {
    ExecutionResult run(CpuState& state, GuestAddressSpace& vm, std::uint64_t budget) override {
        std::uint64_t executed = 0;
        while (executed < budget) {
            std::uint32_t insn = 0;
            if (!fetch_instruction(vm, state.pc, insn)) {
                return {StopReason::memory_fault, executed, 0, VmError::unmapped};
            }
            state.pc += 4;
            ++executed;
            if (insn == kSvc80) {
                return {StopReason::supervisor_call, executed, kDarwinSvcImmediate, VmError::none};
            }
            if (insn == kNop) {
                continue;
            }
            // Custom hook: 0xfeed0001 copies x4->x0, sets x1=30, x5->x2, x16=sigreturn, traps!
            if (insn == 0xfeed0001U) {
                observed_handler = state.x[0];
                observed_infostyle = state.x[1];
                observed_sig = state.x[2];
                observed_sinfo = state.x[3];
                observed_uctx = state.x[4];
                observed_token = state.x[5];
                observed_sp = state.sp;
                // Clobber GP + vector registers inside handler to verify sigreturn restores them.
                state.x[7] = 0xdeadbeefULL;
                state.vectors[3] = {0x1111ULL, 0x2222ULL};
                // Prepare sigreturn(uctx, UC_FLAVOR, token).
                state.x[0] = observed_uctx;
                state.x[1] = kDarwinUcFlavor;
                state.x[2] = observed_token;
                state.x[16] = kDarwinSysSigreturn;
                return {StopReason::supervisor_call, executed, kDarwinSvcImmediate, VmError::none};
            }
            if (insn == 0xfeed0002U) {
                return {StopReason::memory_fault, executed, 0, VmError::protection,
                        ExecutionMemoryFault{state.pc - 4U, 0x400080ULL}};
            }
            if (insn == 0xfeed0003U) {
                observed_sig = state.x[2];
                observed_sinfo = state.x[3];
                observed_uctx = state.x[4];
                observed_token = state.x[5];
                const std::uint64_t mctx = read_u64(vm, observed_uctx + 48U);
                observed_far = read_u64(vm, mctx + 0U);
                observed_esr = read_u32(vm, mctx + 8U);
                // Advance saved PC past the faulting instruction and set recovery x0.
                write_u64(vm, mctx + 272U, read_u64(vm, mctx + 272U) + 4U);
                write_u64(vm, mctx + 16U, 0x99ULL);
                state.x[0] = observed_uctx;
                state.x[1] = kDarwinUcFlavor;
                state.x[2] = observed_token;
                state.x[16] = kDarwinSysSigreturn;
                return {StopReason::supervisor_call, executed, kDarwinSvcImmediate, VmError::none};
            }
            return {StopReason::exception, executed, 0, VmError::none};
        }
        return {StopReason::instruction_budget, executed, 0, VmError::none};
    }

    std::uint64_t observed_handler{};
    std::uint64_t observed_infostyle{};
    std::uint64_t observed_sig{};
    std::uint64_t observed_sinfo{};
    std::uint64_t observed_uctx{};
    std::uint64_t observed_token{};
    std::uint64_t observed_sp{};
    std::uint64_t observed_far{};
    std::uint32_t observed_esr{};
};

int test_sigaction_and_masks() {
    GuestAddressSpace vm;
    CHECK(vm.map(0x100000, 0x10000, Protection::read | Protection::write));
    CHECK(vm.map(0x200000, 0x4000, Protection::read | Protection::execute));
    FakeHost host;
    MachContext mach;
    CpuState state{};

    // Reject invalid signal numbers and SIGKILL / SIGSTOP.
    state.x[0] = 0;
    state.x[1] = 0;
    state.x[2] = 0;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigaction));
    CHECK((state.pstate & kA64PstateCarry) != 0 && state.x[0] == kDarwinErrnoEinval);

    state.x[0] = kDarwinSigkill;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigaction));
    CHECK((state.pstate & kA64PstateCarry) != 0 && state.x[0] == kDarwinErrnoEinval);

    state.x[0] = kDarwinSigstop;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigaction));
    CHECK((state.pstate & kA64PstateCarry) != 0 && state.x[0] == kDarwinErrnoEinval);

    // Install action for SIGUSR1 with SA_SIGINFO | SA_ONSTACK | SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP.
    const std::uint64_t nsa = 0x100000;
    const std::uint64_t osa = 0x100100;
    write_u64(vm, nsa + 0, 0x200100ULL);
    write_u64(vm, nsa + 8, 0x200000ULL);
    write_u32(vm, nsa + 16, (1U << (kDarwinSigusr2 - 1U)) | (1U << (kDarwinSigkill - 1U)));
    write_u32(vm, nsa + 20, kDarwinSaSiginfo | kDarwinSaOnstack | kDarwinSaValidateSigreturn | 0x8000U);

    state.x[0] = kDarwinSigusr1;
    state.x[1] = nsa;
    state.x[2] = osa;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigaction));
    CHECK((state.pstate & kA64PstateCarry) == 0 && state.x[0] == 0);
    CHECK(read_u64(vm, osa + 0) == kDarwinSigDfl);

    // Query back: SIGKILL stripped from mask, unknown flag bits stripped.
    state.x[0] = kDarwinSigusr1;
    state.x[1] = 0;
    state.x[2] = osa;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigaction));
    CHECK((state.pstate & kA64PstateCarry) == 0);
    CHECK(read_u64(vm, osa + 0) == 0x200100ULL);
    CHECK(read_u32(vm, osa + 8) == (1U << (kDarwinSigusr2 - 1U)));
    CHECK(read_u32(vm, osa + 12) == (kDarwinSaSiginfo | kDarwinSaOnstack));

    // sigprocmask block / query / unblock.
    const std::uint64_t set_addr = 0x100200;
    const std::uint64_t oset_addr = 0x100208;
    write_u32(vm, set_addr, (1U << (kDarwinSigusr1 - 1U)) | (1U << (kDarwinSigkill - 1U)));
    state.x[0] = kDarwinSigBlock;
    state.x[1] = set_addr;
    state.x[2] = oset_addr;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigprocmask));
    CHECK((state.pstate & kA64PstateCarry) == 0 && read_u32(vm, oset_addr) == 0);

    state.x[0] = kDarwinSigBlock;
    state.x[1] = 0;
    state.x[2] = oset_addr;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigprocmask));
    CHECK(read_u32(vm, oset_addr) == (1U << (kDarwinSigusr1 - 1U)));

    // kill while blocked -> visible in sigpending.
    state.x[0] = mach.process_id();
    state.x[1] = kDarwinSigusr1;
    CHECK(invoke(state, vm, host, mach, kDarwinSysKill));
    CHECK((state.pstate & kA64PstateCarry) == 0);

    state.x[0] = oset_addr;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigpending));
    CHECK((state.pstate & kA64PstateCarry) == 0);
    CHECK(read_u32(vm, oset_addr) == (1U << (kDarwinSigusr1 - 1U)));

    // Setting SIG_IGN clears pending signal.
    write_u64(vm, nsa + 0, kDarwinSigIgn);
    write_u64(vm, nsa + 8, 0);
    write_u32(vm, nsa + 16, 0);
    write_u32(vm, nsa + 20, 0);
    state.x[0] = kDarwinSigusr1;
    state.x[1] = nsa;
    state.x[2] = 0;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigaction));
    state.x[0] = oset_addr;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigpending));
    CHECK(read_u32(vm, oset_addr) == 0);

    // sigaltstack validation.
    const std::uint64_t nss = 0x100300;
    const std::uint64_t oss = 0x100340;
    write_u64(vm, nss + 0, 0x104000ULL);
    write_u64(vm, nss + 8, 4096ULL); // Too small (< 8192)
    write_u32(vm, nss + 16, 0);
    state.x[0] = nss;
    state.x[1] = oss;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigaltstack));
    CHECK((state.pstate & kA64PstateCarry) != 0 && state.x[0] == kDarwinErrnoEnomem);
    CHECK((read_u32(vm, oss + 16) & kDarwinSsDisable) != 0);

    write_u64(vm, nss + 8, 0x4000ULL);
    state.x[0] = nss;
    state.x[1] = 0;
    CHECK(invoke(state, vm, host, mach, kDarwinSysSigaltstack));
    CHECK((state.pstate & kA64PstateCarry) == 0);

    // kill invalid PID -> ESRCH, signal 0 -> success.
    state.x[0] = mach.process_id() + 99;
    state.x[1] = kDarwinSigusr1;
    CHECK(invoke(state, vm, host, mach, kDarwinSysKill));
    CHECK((state.pstate & kA64PstateCarry) != 0 && state.x[0] == kDarwinErrnoEsrch);

    state.x[0] = mach.process_id();
    state.x[1] = 0;
    CHECK(invoke(state, vm, host, mach, kDarwinSysKill));
    CHECK((state.pstate & kA64PstateCarry) == 0);

    return 0;
}

int test_delivery_trampoline_and_sigreturn() {
    GuestAddressSpace vm;
    CHECK(vm.map(0x100000, 0x20000, Protection::read | Protection::write));
    CHECK(vm.map(0x200000, 0x4000, Protection::read | Protection::write | Protection::execute));
    // Main code: svc #0x80 (kill self), nop, svc #0x80 (exit).
    write_u32(vm, 0x200000, kSvc80);
    write_u32(vm, 0x200004, kNop);
    write_u32(vm, 0x200008, kSvc80);
    // Trampoline at 0x200100: custom hook that checks args and calls sigreturn.
    write_u32(vm, 0x200100, 0xfeed0001U);
    CHECK(vm.protect_range(0x200000, 0x4000, Protection::read | Protection::execute));

    FakeHost host;
    MachContext mach;
    ScriptedBackend backend;

    // Register SIGUSR1 with SA_SIGINFO | SA_ONSTACK | SA_RESETHAND | SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP.
    CpuState setup{};
    write_u64(vm, 0x100000, 0x1234000000200200ULL); // PAC-tagged handler pointer preserved in x0
    write_u64(vm, 0x100008, 0xabcd000000200100ULL); // PAC-tagged trampoline stripped to 0x200100
    write_u32(vm, 0x100010, 0);
    write_u32(vm, 0x100014, kDarwinSaSiginfo | kDarwinSaOnstack | kDarwinSaResethand | kDarwinSaValidateSigreturn);
    setup.x[0] = kDarwinSigusr1;
    setup.x[1] = 0x100000;
    setup.x[2] = 0;
    CHECK(invoke(setup, vm, host, mach, kDarwinSysSigaction));
    CHECK((setup.pstate & kA64PstateCarry) == 0);

    // Configure altstack [0x110000, 0x118000).
    write_u64(vm, 0x100040, 0x110000ULL);
    write_u64(vm, 0x100048, 0x8000ULL);
    write_u32(vm, 0x100050, 0);
    setup.x[0] = 0x100040;
    setup.x[1] = 0;
    CHECK(invoke(setup, vm, host, mach, kDarwinSysSigaltstack));
    CHECK((setup.pstate & kA64PstateCarry) == 0);

    // Run process: first SVC is kill(pid, SIGUSR1), then after sigreturn returns to 0x200004 (nop),
    // wait: at 0x200008 x16 is still kDarwinSysKill unless we inspect before 0x200008!
    // Give budget of 3 instructions: 1 (kill svc) + 1 (trampoline sigreturn svc) + 1 (nop at 0x200004).
    CpuState state{};
    state.pc = 0x200000;
    state.sp = 0x10f000;
    state.x[0] = mach.process_id();
    state.x[1] = kDarwinSigusr1;
    state.x[7] = 0xcafebabe12345678ULL;
    state.x[16] = kDarwinSysKill;
    state.vectors[3] = {0x0123456789abcdefULL, 0xfedcba9876543210ULL};
    state.fpsr = 0x15U;
    state.fpcr = 0x02000000U;

    const ProcessResult result = run_process(state, vm, backend, host, mach, 3);
    CHECK(result.reason == ProcessStopReason::instruction_budget);
    CHECK(result.instructions_executed == 3);
    CHECK(backend.observed_handler == 0x1234000000200200ULL);
    CHECK(backend.observed_infostyle == kDarwinUcFlavor);
    CHECK(backend.observed_sig == kDarwinSigusr1);
    CHECK(backend.observed_sp >= 0x110000ULL && backend.observed_sp < 0x118000ULL);
    CHECK(read_u32(vm, backend.observed_sinfo + 0) == kDarwinSigusr1);
    CHECK(read_u32(vm, backend.observed_sinfo + 8) == kDarwinSiUser);
    CHECK(read_u32(vm, backend.observed_sinfo + 12) == mach.process_id());
    CHECK(read_u32(vm, backend.observed_sinfo + 16) == kDarwinSyntheticUserId);

    // Verify sigreturn restored x0 (0 from kill), x7, sp, pc (0x200008 after nop), vectors, fpsr, fpcr!
    CHECK(state.pc == 0x200008ULL);
    CHECK(state.sp == 0x10f000ULL);
    CHECK(state.x[0] == 0U);
    CHECK(state.x[7] == 0xcafebabe12345678ULL);
    CHECK(state.vectors[3].low == 0x0123456789abcdefULL);
    CHECK(state.vectors[3].high == 0xfedcba9876543210ULL);
    CHECK(state.fpsr == 0x15U);
    CHECK(state.fpcr == 0x02000000U);

    // SA_RESETHAND reset SIGUSR1 to SIG_DFL -> sending SIGUSR1 again terminates with 128 + SIGUSR1!
    state.pc = 0x200000;
    state.x[0] = mach.process_id();
    state.x[1] = kDarwinSigusr1;
    state.x[16] = kDarwinSysKill;
    const ProcessResult terminated = run_process(state, vm, backend, host, mach, 10);
    CHECK(terminated.reason == ProcessStopReason::exited);
    CHECK(terminated.terminating_signal == kDarwinSigusr1);
    CHECK(terminated.exit_status == 128 + static_cast<std::int32_t>(kDarwinSigusr1));
    return 0;
}

int test_cooperative_sigwait_and_sigsuspend() {
    GuestAddressSpace vm;
    CHECK(vm.map(0x100000, 0x20000, Protection::read | Protection::write));
    CHECK(vm.map(0x200000, 0x4000, Protection::read | Protection::write | Protection::execute));
    // Thread 0 (main): svc (sigwait), svc (exit)
    write_u32(vm, 0x200000, kSvc80);
    write_u32(vm, 0x200004, kSvc80);
    // Thread 1 (worker): svc (pthread_kill main SIGUSR2), svc (bsdthread_terminate)
    write_u32(vm, 0x200040, kSvc80);
    write_u32(vm, 0x200044, kSvc80);
    CHECK(vm.protect_range(0x200000, 0x4000, Protection::read | Protection::execute));

    FakeHost host;
    MachContext mach;
    ScriptedBackend backend;
    GuestThreadGroup group(vm, mach, 1000);

    // Write wait_set = SIGUSR2 at 0x100000, out_sig at 0x100010.
    write_u32(vm, 0x100000, 1U << (kDarwinSigusr2 - 1U));
    write_u32(vm, 0x100010, 0);

    CpuState main_cpu{};
    main_cpu.pc = 0x200000;
    main_cpu.sp = 0x10f000;
    main_cpu.x[0] = 0x100000;
    main_cpu.x[1] = 0x100010;
    main_cpu.x[16] = kDarwinSysSigwait;
    const auto main_added = group.add_main(main_cpu);
    CHECK(main_added);

    CpuState worker_cpu{};
    worker_cpu.pc = 0x200040;
    worker_cpu.sp = 0x11f000;
    worker_cpu.x[0] = mach.main_thread_identity().thread_self_port;
    worker_cpu.x[1] = kDarwinSigusr2;
    worker_cpu.x[16] = kDarwinSysPthreadKill;
    const auto worker_added = group.add_worker(worker_cpu);
    CHECK(worker_added);

    // Slice 1: main blocks in sigwait.
    const auto s1 = group.run_slice(main_added.thread_id, backend, host, 1);
    CHECK(s1 && s1.process.reason == ProcessStopReason::blocked);

    // Slice 2: worker sends pthread_kill(main, SIGUSR2).
    const auto s2 = group.run_slice(worker_added.thread_id, backend, host, 1);
    CHECK(s2 && s2.process.reason == ProcessStopReason::instruction_budget);

    // Slice 3: main resumes from sigwait with SIGUSR2 written to 0x100010!
    // Wait: next instruction at 0x200004 is another svc, give budget=1? No, resuming takes 0 insns
    // until executing 0x200004; let's check via state after executing 0x200004 as exit(0)!
    // Wait: main's x16 is still kDarwinSysSigwait, so budget=1 will resume sigwait completion
    // and execute 0x200004. Instead let's put kNop at 0x200004!
    CHECK(vm.protect_range(0x200000, 0x4000, Protection::read | Protection::write));
    write_u32(vm, 0x200004, kNop);
    CHECK(vm.protect_range(0x200000, 0x4000, Protection::read | Protection::execute));

    const auto s3 = group.run_slice(main_added.thread_id, backend, host, 1);
    CHECK(s3 && s3.process.reason == ProcessStopReason::instruction_budget);
    CHECK(read_u32(vm, 0x100010) == kDarwinSigusr2);
    const auto* main_after = group.find(main_added.thread_id);
    CHECK(main_after != nullptr && main_after->cpu.x[0] == 0U && (main_after->cpu.pstate & kA64PstateCarry) == 0U);
    return 0;
}

int test_synchronous_fault_delivery() {
    GuestAddressSpace vm;
    CHECK(vm.map(0x100000, 0x20000, Protection::read | Protection::write));
    CHECK(vm.map(0x200000, 0x4000, Protection::read | Protection::write | Protection::execute));
    // 0x200000: memory fault hook, 0x200004: brk #0x1234, 0x200008: nop
    write_u32(vm, 0x200000, 0xfeed0002U);
    write_u32(vm, 0x200004, 0xd4224680U); // brk #0x1234
    write_u32(vm, 0x200008, kNop);
    write_u32(vm, 0x200100, 0xfeed0003U);
    CHECK(vm.protect_range(0x200000, 0x4000, Protection::read | Protection::execute));

    FakeHost host;
    MachContext mach;
    ScriptedBackend backend;

    // Without a SIGSEGV handler, raw memory_fault is still returned.
    {
        CpuState st{};
        st.pc = 0x200000;
        st.sp = 0x10f000;
        const auto raw = run_process(st, vm, backend, host, mach, 10);
        CHECK(raw.reason == ProcessStopReason::memory_fault);
    }

    // Install SIGSEGV and SIGTRAP handlers with trampoline at 0x200100.
    CpuState setup{};
    write_u64(vm, 0x100000, 0x200200ULL);
    write_u64(vm, 0x100008, 0x200100ULL);
    write_u32(vm, 0x100010, 0);
    write_u32(vm, 0x100014, kDarwinSaSiginfo);
    setup.x[0] = kDarwinSigsegv;
    setup.x[1] = 0x100000;
    setup.x[2] = 0;
    CHECK(invoke(setup, vm, host, mach, kDarwinSysSigaction));
    setup.x[0] = kDarwinSigtrap;
    CHECK(invoke(setup, vm, host, mach, kDarwinSysSigaction));

    // Run 5 instructions: fault (1) + trampoline (1) + brk (1) + trampoline (1) + nop (1).
    CpuState st{};
    st.pc = 0x200000;
    st.sp = 0x10f000;
    const auto res = run_process(st, vm, backend, host, mach, 5);
    CHECK(res.reason == ProcessStopReason::instruction_budget);
    CHECK(st.pc == 0x20000cULL);
    CHECK(st.x[0] == 0x99ULL);
    CHECK(backend.observed_sig == kDarwinSigtrap);
    CHECK((backend.observed_esr & 0xffffU) == 0x1234U);
    CHECK(backend.observed_far == 0x200004ULL);
    return 0;
}

} // namespace

int main() {
    if (test_sigaction_and_masks() != 0) return 1;
    if (test_delivery_trampoline_and_sigreturn() != 0) return 1;
    if (test_cooperative_sigwait_and_sigsuspend() != 0) return 1;
    if (test_synchronous_fault_delivery() != 0) return 1;
    return 0;
}
