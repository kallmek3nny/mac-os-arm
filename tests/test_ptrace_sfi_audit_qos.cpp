#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_ptrace_sfi_audit_qos failed: " << msg << '\n';
    return 1;
}

std::uint32_t get_u32(std::span<const std::byte> b, std::size_t o) {
    std::uint32_t v = 0U;
    for (std::size_t i = 0; i < 4U; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

std::uint64_t get_u64(std::span<const std::byte> b, std::size_t o) {
    std::uint64_t v = 0U;
    for (std::size_t i = 0; i < 8U; ++i) v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

class MockHost final : public DarwinHostServices {
public:
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
};

SyscallDispatchResult run_sys(GuestAddressSpace& vm, DarwinHostServices& host, MachContext& ctx,
                              std::uint64_t num, std::initializer_list<std::uint64_t> args,
                              std::uint64_t& ret_out, bool& err_out) {
    CpuState st{};
    st.x[16] = num;
    std::size_t idx = 0U;
    for (const auto a : args) {
        if (idx < 8U) st.x[idx++] = a;
    }
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx);
    err_out = (st.pstate & kA64PstateCarry) != 0U;
    ret_out = st.x[0];
    return res;
}

} // namespace

int main() {
    GuestAddressSpace vm;
    const std::uint64_t base = 0x10000000ULL;
    if (!vm.map(base, 0x10000U, Protection::read | Protection::write)) return fail("map vm");

    MockHost host;
    MachContext ctx;
    std::uint64_t ret = 0U;
    bool err = false;
    const auto self = static_cast<std::uint64_t>(ctx.process_id());

    // 1. ptrace (#26) & setprivexec (#152)
    {
        if (ctx.deny_attach()) return fail("initial deny_attach");
        if (!run_sys(vm, host, ctx, kDarwinSysPtrace, {static_cast<std::uint64_t>(kDarwinPtDenyAttach), 0U, 0U, 0U}, ret, err) ||
            err || ret != 0U || !ctx.deny_attach()) {
            return fail("ptrace PT_DENY_ATTACH");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysPtrace, {static_cast<std::uint64_t>(kDarwinPtTraceMe), 0U, 0U, 0U}, ret, err) || err) {
            return fail("ptrace PT_TRACE_ME");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysPtrace, {static_cast<std::uint64_t>(kDarwinPtAttach), 1U, 0U, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEperm) {
            return fail("ptrace PT_ATTACH pid 1 EPERM");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysPtrace, {static_cast<std::uint64_t>(kDarwinPtAttach), 99999U, 0U, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEsrch) {
            return fail("ptrace PT_ATTACH unknown ESRCH");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysSetprivexec, {1U}, ret, err) || err || ret != 0U || !ctx.privexec()) {
            return fail("setprivexec(1)");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysSetprivexec, {0U}, ret, err) || err || ret != 1U || ctx.privexec()) {
            return fail("setprivexec(0)");
        }
    }

    // 2. audit_session_port (#432) & audit_session_join (#429)
    {
        const std::uint64_t pva = base + 0x100U;
        if (!run_sys(vm, host, ctx, kDarwinSysAuditSessionPort, {static_cast<std::uint64_t>(-1LL), pva}, ret, err) ||
            err || ret != 0U) {
            return fail("audit_session_port -1");
        }
        std::array<std::byte, 4> pb{};
        if (!vm.read(pva, pb) || get_u32(pb, 0U) != ctx.task_self_port()) return fail("audit_session_port value");
        if (!run_sys(vm, host, ctx, kDarwinSysAuditSessionJoin, {ctx.task_self_port()}, ret, err) ||
            err || ret != 100000U) {
            return fail("audit_session_join");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAuditSessionPort, {42U, pva}, ret, err) || !err || ret != kDarwinErrnoEsrch) {
            return fail("audit_session_port unknown asid");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAuditSessionJoin, {0U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("audit_session_join null");
        }
    }

    // 3. sfi_ctl (#456) & sfi_pidctl (#457)
    {
        const std::uint64_t tva = base + 0x200U;
        std::array<std::byte, 8> nonzero{};
        nonzero.fill(std::byte{0x55});
        if (!vm.write(tva, nonzero)) return fail("write sfi out");
        if (!run_sys(vm, host, ctx, kDarwinSysSfiCtl, {kDarwinSfiCtlGetWindow, 0U, 0U, tva}, ret, err) || err) {
            return fail("sfi_ctl GET_WINDOW");
        }
        std::array<std::byte, 8> got{};
        if (!vm.read(tva, got) || get_u64(got, 0U) != 0ULL) return fail("sfi_ctl GET_WINDOW zero");
        if (!run_sys(vm, host, ctx, kDarwinSysSfiCtl, {kDarwinSfiCtlSetWindow, 0U, 1000U, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEperm) {
            return fail("sfi_ctl SET_WINDOW EPERM");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysSfiCtl, {99U, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEnotsup) {
            return fail("sfi_ctl bad op ENOTSUP");
        }

        const std::uint64_t fva = base + 0x210U;
        if (!run_sys(vm, host, ctx, kDarwinSysSfiPidctl, {kDarwinSfiPidctlGetFlags, self, 0U, fva}, ret, err) || err) {
            return fail("sfi_pidctl GET_FLAGS");
        }
        std::array<std::byte, 4> fb{};
        if (!vm.read(fva, fb) || get_u32(fb, 0U) != kDarwinSfiProcessSetUnmanaged) return fail("sfi_pidctl UNMANAGED");
        if (!run_sys(vm, host, ctx, kDarwinSysSfiPidctl, {kDarwinSfiPidctlSetFlags, self, kDarwinSfiProcessSetManaged, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEperm) {
            return fail("sfi_pidctl SET_FLAGS EPERM");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysSfiPidctl, {kDarwinSfiPidctlGetFlags, self + 77U, 0U, fva}, ret, err) ||
            !err || ret != kDarwinErrnoEsrch) {
            return fail("sfi_pidctl bad pid ESRCH");
        }
    }

    // 4. net_qos_guideline (#525), terminate_with_payload (#520), objc_bp_assist_cfg_np (#535), privileged EPERM
    {
        const std::uint64_t qva = base + 0x300U;
        std::array<std::byte, kDarwinNetQosParamSize> qp{};
        if (!vm.write(qva, qp)) return fail("write qos param");
        if (!run_sys(vm, host, ctx, kDarwinSysNetQosGuideline, {qva, kDarwinNetQosParamSize}, ret, err) || err || ret != 0U) {
            return fail("net_qos_guideline");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysNetQosGuideline, {qva, 8U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("net_qos_guideline bad len");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysObjcBpAssistCfgNp, {0U, 0U}, ret, err) || !err || ret != 5U) {
            return fail("objc_bp_assist_cfg_np");
        }
        for (const auto sys : {kDarwinSysKasInfo, kDarwinSysUsrctl, kDarwinSysSystemOverride, kDarwinSysRecordSystemEvent}) {
            if (!run_sys(vm, host, ctx, sys, {0U, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEperm) {
                return fail("privileged syscall EPERM");
            }
        }
        if (!run_sys(vm, host, ctx, kDarwinSysTerminateWithPayload, {self + 55U, 1U, 1U, 0U, 0U, 0U, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEsrch) {
            return fail("terminate_with_payload other pid ESRCH");
        }
        const auto exit_res = run_sys(vm, host, ctx, kDarwinSysTerminateWithPayload, {self, 1U, 42U, 0U, 0U, 0U, 0U}, ret, err);
        if (exit_res.action != SyscallAction::exit_process || exit_res.exit_status != 134) {
            return fail("terminate_with_payload self exit");
        }
    }

    return 0;
}
