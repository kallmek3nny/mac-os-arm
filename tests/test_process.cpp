#include "macosarm/process.hpp"
#include "macosarm/guest_threads.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace {

int failures = 0;

void expect(bool condition, const std::string& label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

struct CaptureHost final : macosarm::DarwinHostServices {
    std::vector<std::byte> bytes;
    std::size_t calls{};
    HostExecResult replacement{macosarm::kDarwinErrnoEnosys, false, 0, 0};

    HostExecResult exec_image(const HostSpawnRequest&) override { return replacement; }

    macosarm::HostWriteResult write(
        std::int32_t,
        std::span<const std::byte> data) override {
        ++calls;
        bytes.insert(bytes.end(), data.begin(), data.end());
        return {data.size(), 0};
    }
};

struct CaptureTrace final : macosarm::ProcessTraceSink {
    std::vector<macosarm::ProcessTrapTrace> events;

    void on_supervisor_call(const macosarm::ProcessTrapTrace& trace) override {
        events.push_back(trace);
    }
};

struct ScriptStep {
    macosarm::ExecutionResult execution{};
    bool set_registers{};
    std::uint64_t x0{};
    std::uint64_t x1{};
    std::uint64_t x2{};
    std::uint64_t x16{};
};

class ScriptedBackend final : public macosarm::ExecutionBackend {
public:
    explicit ScriptedBackend(std::vector<ScriptStep> steps) : steps_(std::move(steps)) {}

    macosarm::ExecutionResult run(
        macosarm::CpuState& state,
        macosarm::GuestAddressSpace&,
        std::uint64_t instruction_budget) override {
        budgets.push_back(instruction_budget);
        if (cursor_ >= steps_.size()) {
            return {macosarm::StopReason::backend_error, 0, 0, macosarm::VmError::none};
        }

        const ScriptStep& step = steps_[cursor_++];
        if (step.set_registers) {
            state.x[0] = step.x0;
            state.x[1] = step.x1;
            state.x[2] = step.x2;
            state.x[16] = step.x16;
        }
        return step.execution;
    }

    [[nodiscard]] std::size_t calls() const noexcept { return cursor_; }

    std::vector<std::uint64_t> budgets;

private:
    std::vector<ScriptStep> steps_;
    std::size_t cursor_{};
};

macosarm::ExecutionResult svc(std::uint64_t instructions, std::uint32_t immediate = 0x80) {
    return {
        macosarm::StopReason::supervisor_call,
        instructions,
        immediate,
        macosarm::VmError::none,
    };
}

void load_message(
    macosarm::GuestAddressSpace& vm,
    std::uint64_t base,
    std::span<const std::byte> message) {
    expect(static_cast<bool>(vm.map(
               base,
               macosarm::GuestAddressSpace::kPageSize,
               macosarm::Protection::read)),
           "process test message page maps");
    expect(static_cast<bool>(vm.load_bytes(base, message)), "process test message loads");
}

} // namespace

#include "test_guest_threads_direct.inc"
#include "test_main_thread_errno_tsd.inc"
#include "test_owned_guest_stacks.inc"

int main() {
    constexpr std::uint64_t data_base = 0x200000000ULL;
    const std::vector<std::byte> message{
        std::byte{'h'}, std::byte{'e'}, std::byte{'l'}, std::byte{'l'}, std::byte{'o'}};

    {
        macosarm::GuestAddressSpace vm;
        load_message(vm, data_base, message);
        CaptureHost host;
        macosarm::CpuState state{};
        ScriptedBackend backend({
            {svc(2), true, 1, data_base, message.size(), macosarm::kDarwinSysWrite},
            {svc(3), true, 7, 0, 0, macosarm::kDarwinSysExit},
        });

        const auto result = macosarm::run_process(state, vm, backend, host, 10);
        expect(result.reason == macosarm::ProcessStopReason::exited, "runner reaches guest exit");
        expect(result.exit_status == 7, "runner preserves exit status");
        expect(result.instructions_executed == 5, "runner totals instructions across syscalls");
        expect(backend.calls() == 2, "runner resumes backend after write");
        expect(backend.budgets.size() == 2 && backend.budgets[0] == 10 && backend.budgets[1] == 8,
               "runner decreases the total instruction budget");
        expect(host.bytes == message, "runner dispatches write before exit");
    }

    {
        macosarm::GuestAddressSpace vm;
        load_message(vm, data_base, message);
        CaptureHost host;
        macosarm::CpuState state{};
        ScriptedBackend backend({
            {svc(2), true, 1, data_base, message.size(), macosarm::kDarwinSysWrite},
            {svc(1), true, 9, 0, 0, macosarm::kDarwinSysExit},
        });

        const auto result = macosarm::run_process(state, vm, backend, host, 2);
        expect(result.reason == macosarm::ProcessStopReason::instruction_budget,
               "total budget stops after a resumable syscall");
        expect(result.instructions_executed == 2, "budget result reports exact total");
        expect(backend.calls() == 1, "budget exhaustion prevents another backend run");
        expect(host.bytes == message, "syscall reached at budget edge still dispatches");
    }

    {
        macosarm::GuestAddressSpace vm;
        CaptureHost host;
        macosarm::CpuState state{};
        ScriptedBackend backend({
            {{macosarm::StopReason::memory_fault, 4, 0, macosarm::VmError::unmapped}, false, 0, 0, 0, 0},
        });

        const auto result = macosarm::run_process(state, vm, backend, host, 20);
        expect(result.reason == macosarm::ProcessStopReason::memory_fault,
               "runner preserves backend memory faults");
        expect(result.vm_error == macosarm::VmError::unmapped, "runner preserves VM error");
        expect(result.instructions_executed == 4, "fault includes executed instruction count");
    }

    {
        macosarm::GuestAddressSpace vm;
        CaptureHost host;
        macosarm::CpuState state{};
        ScriptedBackend backend({
            {svc(1, 0x42), true, 0, 0, 0, macosarm::kDarwinSysWrite},
        });

        const auto result = macosarm::run_process(state, vm, backend, host, 10);
        expect(result.reason == macosarm::ProcessStopReason::syscall_error,
               "runner reports syscall dispatcher failures");
        expect(result.syscall_error == macosarm::SyscallDispatchError::unsupported_svc,
               "runner preserves syscall dispatcher error");
    }

    {
        macosarm::GuestAddressSpace vm;
        CaptureHost host;
        macosarm::CpuState state{};
        ScriptedBackend backend({
            {svc(0), true, 0, 0, 0, 0xfeed},
        });

        const auto result = macosarm::run_process(state, vm, backend, host, 10);
        expect(result.reason == macosarm::ProcessStopReason::backend_error,
               "zero-progress resumable stop is rejected");
        expect(backend.calls() == 1, "zero-progress guard prevents an infinite loop");
    }

    {
        macosarm::GuestAddressSpace vm;
        CaptureHost host;
        macosarm::CpuState state{};
        ScriptedBackend backend({
            {{macosarm::StopReason::instruction_budget, 11, 0, macosarm::VmError::none}, false, 0, 0, 0, 0},
        });

        const auto result = macosarm::run_process(state, vm, backend, host, 10);
        expect(result.reason == macosarm::ProcessStopReason::backend_error,
               "backend cannot claim more instructions than remaining budget");
        expect(result.instructions_executed == 0, "invalid backend count is not accumulated");
    }

    {
        macosarm::GuestAddressSpace vm;
        CaptureHost host;
        macosarm::CpuState state{};
        ScriptedBackend backend({
            {svc(1), true, 0, 0, 0, macosarm::kDarwinSysExit},
        });

        const auto result = macosarm::run_process(state, vm, backend, host, 0);
        expect(result.reason == macosarm::ProcessStopReason::instruction_budget,
               "zero total budget exits immediately");
        expect(result.instructions_executed == 0, "zero budget executes nothing");
        expect(backend.calls() == 0, "zero budget never enters backend");
    }

    {
        macosarm::GuestAddressSpace vm;
        CaptureHost host;
        macosarm::MachContext mach_context;

        macosarm::CpuState first_state{};
        ScriptedBackend first_backend({
            {svc(1), true, 0, 0, 0,
             static_cast<std::uint64_t>(macosarm::kMachTrapReplyPort)},
        });
        const auto first = macosarm::run_process(
            first_state,
            vm,
            first_backend,
            host,
            mach_context,
            1);
        expect(first.reason == macosarm::ProcessStopReason::instruction_budget &&
                   first_state.x[0] == macosarm::MachContext::kFirstReplyPort,
               "caller-owned process Mach context allocates first reply port");

        macosarm::CpuState second_state{};
        ScriptedBackend second_backend({
            {svc(1), true, 0, 0, 0,
             static_cast<std::uint64_t>(macosarm::kMachTrapReplyPort)},
        });
        const auto second = macosarm::run_process(
            second_state,
            vm,
            second_backend,
            host,
            mach_context,
            1);
        expect(second.reason == macosarm::ProcessStopReason::instruction_budget &&
                   second_state.x[0] == macosarm::MachContext::kFirstReplyPort + 1U,
               "caller-owned process Mach context persists across process runs");
    }

    for (const auto signal : {0U, macosarm::kDarwinSigterm, macosarm::kDarwinNsig}) {
        macosarm::GuestAddressSpace vm;
        constexpr char path[] = "/bin/replacement";
        load_message(vm, data_base, std::as_bytes(std::span{path}));
        CaptureHost host;
        host.replacement = {0, true, signal ? 0 : 143, signal};
        CaptureTrace trace;
        macosarm::MachContext context;
        macosarm::CpuState state{};
        state.pc = 0x1004;
        ScriptedBackend backend({{svc(1), true, data_base, 0, 0, macosarm::kDarwinSysExecve}});
        const auto result = macosarm::run_process(state, vm, backend, host, context, 1, nullptr, &trace);
        if (signal == macosarm::kDarwinNsig) {
            expect(result.reason == macosarm::ProcessStopReason::syscall_error && !result.terminating_signal &&
                       result.syscall_error == macosarm::SyscallDispatchError::host_contract_violation,
                   "invalid exec signal fails the host contract");
        } else {
            expect(result.reason == macosarm::ProcessStopReason::exited && result.exit_status == 143 &&
                       result.terminating_signal == signal && trace.events.size() == 1 &&
                       trace.events[0].arguments[0] == data_base && trace.events[0].result == 143,
                   "exec retains the termination cause and traces the replacement status");
        }
    }

    {
        macosarm::GuestAddressSpace vm;
        load_message(vm, data_base, message);
        CaptureHost host;
        CaptureTrace trace;
        macosarm::MachContext context;
        macosarm::CpuState state{};
        state.pc = 0x100000204ULL; // Backend contract: PC is after the SVC.
        state.x[7] = 0x12345678;
        const std::vector<ScriptStep> steps{
            {svc(2), true, 1, data_base, message.size(), macosarm::kDarwinSysWrite},
            {svc(1), true, 42, 0xabcdef, 9, 65535},
            {svc(1), true, 0, 0, 0, static_cast<std::uint64_t>(macosarm::kMachTrapReplyPort)},
            {svc(1), true, 19, 0, 0, macosarm::kDarwinSysExit},
        };
        ScriptedBackend backend(steps);
        const auto result = macosarm::run_process(state, vm, backend, host, context, 5, nullptr, &trace);
        expect(result.reason == macosarm::ProcessStopReason::exited && result.exit_status == 19 &&
                   result.instructions_executed == 5 && trace.events.size() == 4,
               "trace observes every BSD/Mach dispatch including exit at the budget edge");
        if (trace.events.size() == 4) {
            const auto& write = trace.events[0];
            expect(write.pc == 0x100000200ULL && write.immediate == 0x80 &&
                       write.number == macosarm::kDarwinSysWrite && write.arguments[0] == 1 &&
                       write.arguments[1] == data_base && write.arguments[2] == message.size() &&
                       write.arguments[7] == 0x12345678 && write.result == 5 && !write.carry,
                   "trace preserves input registers separately from the syscall return value");
            const auto& unsupported = trace.events[1];
            expect(unsupported.number == 65535 && unsupported.arguments[0] == 42 &&
                       unsupported.result == macosarm::kDarwinErrnoEnosys && unsupported.carry &&
                       unsupported.syscall_error == macosarm::SyscallDispatchError::none,
                   "unsupported BSD call is traced as guest ENOSYS rather than a dispatch failure");
            expect(trace.events[2].number == macosarm::kMachTrapReplyPort &&
                       trace.events[2].result == macosarm::MachContext::kFirstReplyPort,
                   "trace preserves signed Mach trap numbers and their return values");
            expect(trace.events[3].action == macosarm::SyscallAction::exit_process &&
                       trace.events[3].result == 19,
                   "trace records the process exit action and status");
        }

        CaptureHost plain_host;
        macosarm::MachContext plain_context;
        macosarm::CpuState plain_state{};
        plain_state.pc = 0x100000204ULL;
        plain_state.x[7] = 0x12345678;
        ScriptedBackend plain_backend(steps);
        const auto plain = macosarm::run_process(plain_state, vm, plain_backend, plain_host, plain_context, 5);
        expect(plain.reason == result.reason && plain.exit_status == result.exit_status &&
                   plain.instructions_executed == result.instructions_executed &&
                   plain_state.x == state.x && plain_state.pstate == state.pstate &&
                   plain_host.bytes == host.bytes && plain_backend.budgets == backend.budgets,
               "tracing preserves guest state, output and execution budgets");
    }

    {
        macosarm::GuestAddressSpace vm;
        CaptureHost host;
        CaptureTrace trace;
        macosarm::MachContext context;
        macosarm::CpuState state{};
        state.pc = 0x1004;
        ScriptedBackend backend({{svc(1, 0x42), true, 1, 2, 3, macosarm::kDarwinSysWrite}});
        const auto result = macosarm::run_process(state, vm, backend, host, context, 1, nullptr, &trace);
        expect(result.reason == macosarm::ProcessStopReason::syscall_error && trace.events.size() == 1 &&
                   trace.events[0].syscall_error == macosarm::SyscallDispatchError::unsupported_svc &&
                   trace.events[0].immediate == 0x42,
               "failed dispatch produces an actionable trace event");
    }

    test_guest_threads_direct();
    test_main_thread_errno_tls_direct();
    test_owned_guest_stacks();

    if (failures != 0) {
        std::cerr << failures << " test(s) failed\n";
        return EXIT_FAILURE;
    }

    std::cout << "bounded process runner tests passed\n";
    return EXIT_SUCCESS;
}
