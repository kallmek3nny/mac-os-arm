#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_accessx_procinfo_traps failed: " << msg << '\n';
    return 1;
}

void put_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

std::uint32_t get_u32(std::span<const std::byte> b, std::size_t o) {
    std::uint32_t v = 0U;
    for (std::size_t i = 0; i < 4U; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

class MockHost final : public DarwinHostServices {
public:
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }

    HostPathOperationResult check_access(std::string_view path, std::uint32_t mode, std::uint32_t) override {
        if (path == "/ok.txt") return {(mode & kDarwinAccessExecute) != 0U ? kDarwinErrnoEacces : 0U};
        return {kDarwinErrnoEnoent};
    }

    HostStatResult path_status(std::string_view path) override {
        if (path == "/ok.txt") {
            HostFileStatus st{};
            st.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0644U);
            return {st, 0U};
        }
        return {{}, kDarwinErrnoEnoent};
    }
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

MachTrapDispatchResult run_mach(GuestAddressSpace& vm, MachContext& ctx, std::int64_t trap,
                                std::initializer_list<std::uint64_t> args, std::uint64_t& ret_out) {
    CpuState st{};
    st.x[16] = static_cast<std::uint64_t>(trap);
    std::size_t idx = 0U;
    for (const auto a : args) {
        if (idx < 8U) st.x[idx++] = a;
    }
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto res = dispatch_mach_trap(st, vm, exec, ctx);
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

    // 1. access_extended (#284): 3 descriptors (ok R_OK, reused ok X_OK -> EACCES, missing -> ENOENT)
    {
        const std::uint64_t tbl_va = base + 0x100U;
        const std::uint64_t res_va = base + 0x300U;
        // 3 * 16 = 48 bytes of descriptors, strings at offset 48 ("/ok.txt\0" = 8 bytes) and 56 ("/missing\0" = 9 bytes)
        std::vector<std::byte> tbl(65U, std::byte{0});
        put_u32(tbl, 0U, 48U);
        put_u32(tbl, 4U, kDarwinAccessRead);
        put_u32(tbl, 16U, 0U); // reuse previous path "/ok.txt"
        put_u32(tbl, 20U, kDarwinAccessExecute);
        put_u32(tbl, 32U, 56U);
        put_u32(tbl, 36U, kDarwinAccessRead);
        std::memcpy(tbl.data() + 48U, "/ok.txt", 7U);
        std::memcpy(tbl.data() + 56U, "/missing", 8U);
        if (!vm.write(tbl_va, tbl)) return fail("write accessx table");

        if (!run_sys(vm, host, ctx, kDarwinSysAccessExtended, {tbl_va, tbl.size(), res_va, 501U}, ret, err) || err || ret != 0U) {
            return fail("access_extended");
        }
        std::array<std::byte, 12> results{};
        if (!vm.read(res_va, results) ||
            get_u32(results, 0U) != 0U ||
            get_u32(results, 4U) != kDarwinErrnoEacces ||
            get_u32(results, 8U) != kDarwinErrnoEnoent) {
            return fail("access_extended results mismatch");
        }
        // Too small -> EINVAL; > 16 KiB -> ENOMEM
        if (!run_sys(vm, host, ctx, kDarwinSysAccessExtended, {tbl_va, 10U, res_va, 501U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("access_extended small EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAccessExtended, {tbl_va, 20000U, res_va, 501U}, ret, err) || !err || ret != kDarwinErrnoEnomem) {
            return fail("access_extended oversized ENOMEM");
        }
    }

    // 2. proc_info_extended_id (#545): PROC_PIDTBSDINFO (flavor 3) + conflicting flags EINVAL
    {
        const std::uint64_t bsd_va = base + 0x400U;
        if (!run_sys(vm, host, ctx, kDarwinSysProcInfoExtendedId, {2U /* PIDINFO */, self, 3U /* BSDINFO */, 0U, 0U, 0U, bsd_va, 136U}, ret, err) ||
            err || ret != 136U) {
            return fail("proc_info_extended_id BSDINFO");
        }
        std::array<std::byte, 136> info{};
        if (!vm.read(bsd_va, info) || get_u32(info, 12U) != ctx.process_id()) return fail("proc_info_extended_id pid mismatch");
        if (!run_sys(vm, host, ctx, kDarwinSysProcInfoExtendedId, {2U, self, 3U, 3U /* conflict */, 0U, 0U, bsd_va, 136U}, ret, err) ||
            !err || ret != kDarwinErrnoEinval) {
            return fail("proc_info_extended_id conflicting flags EINVAL");
        }
    }

    // 3. pid_suspend/resume/hibernate/shutdown_sockets, __mach_bridge_remote_time, sgroups/wgroups, proc_trace_log, log_data
    {
        if (!run_sys(vm, host, ctx, kDarwinSysPidSuspend, {self}, ret, err) || err) return fail("pid_suspend self");
        if (!run_sys(vm, host, ctx, kDarwinSysPidSuspend, {0U}, ret, err) || !err || ret != kDarwinErrnoEperm) return fail("pid_suspend 0 EPERM");
        if (!run_sys(vm, host, ctx, kDarwinSysPidResume, {self}, ret, err) || err) return fail("pid_resume self");
        if (!run_sys(vm, host, ctx, kDarwinSysPidHibernate, {static_cast<std::uint64_t>(-2)}, ret, err) || err) return fail("pid_hibernate -2");
        if (!run_sys(vm, host, ctx, kDarwinSysPidHibernate, {self}, ret, err) || !err || ret != kDarwinErrnoEnotsup) return fail("pid_hibernate self ENOTSUP");
        if (!run_sys(vm, host, ctx, kDarwinSysPidShutdownSockets, {self, 2U}, ret, err) || err) return fail("pid_shutdown_sockets");
        if (!run_sys(vm, host, ctx, kDarwinSysPidShutdownSockets, {self, 9U}, ret, err) || !err || ret != kDarwinErrnoEinval) return fail("pid_shutdown_sockets bad level");

        if (!run_sys(vm, host, ctx, kDarwinSysMachBridgeRemoteTime, {0x123456789abcULL}, ret, err) || err || ret != 0x123456789abcULL) {
            return fail("mach_bridge_remote_time echo");
        }
        for (const auto sys : {kDarwinSysSetsgroups, kDarwinSysGetsgroups, kDarwinSysSetwgroups, kDarwinSysGetwgroups}) {
            if (!run_sys(vm, host, ctx, sys, {0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEnotsup) return fail("sgroups/wgroups ENOTSUP");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysProcTraceLog, {self, 0U}, ret, err) || !err || ret != kDarwinErrnoEperm) return fail("proc_trace_log EPERM");
        if (!run_sys(vm, host, ctx, kDarwinSysLogData, {0U, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEperm) return fail("log_data EPERM");
    }

    // 4. Mach traps: -58 pfz_exit, -63 vm_reclaim_update, -72 voucher_extract_attr_recipe, -96 debug_control_port_for_pid
    {
        if (!run_mach(vm, ctx, kMachTrapPfzExit, {}, ret) || ret != kMachKernSuccess) return fail("pfz_exit");
        if (!run_mach(vm, ctx, kMachTrapVmReclaimUpdateAccounting, {ctx.task_self_port(), 0U}, ret) || ret != kMachKernSuccess) {
            return fail("vm_reclaim_update");
        }
        if (!run_mach(vm, ctx, kMachTrapDebugControlPortForPid, {ctx.task_self_port(), self, base + 0x500U}, ret) || ret != kMachKernFailure) {
            return fail("debug_control_port_for_pid");
        }
        // Create a real voucher via host_create_mach_voucher_trap (-70), then extract recipe via -72!
        if (!ctx.acquire_host_self_send_right()) return fail("acquire host_self");
        const std::uint64_t rva = base + 0x510U;
        const std::uint64_t vout = base + 0x520U;
        const std::uint64_t szva = base + 0x530U;
        std::array<std::byte, 16> recipe{};
        put_u32(recipe, 0U, 3U);   // MACH_VOUCHER_ATTR_KEY_BANK
        put_u32(recipe, 4U, 610U); // MACH_VOUCHER_ATTR_BANK_CREATE
        if (!vm.write(rva, recipe)) return fail("write recipe");
        if (!run_mach(vm, ctx, kMachTrapHostCreateVoucher, {ctx.host_self_port(), rva, 16U, vout}, ret) || ret != kMachKernSuccess) {
            return fail("create voucher");
        }
        std::array<std::byte, 4> vb{};
        if (!vm.read(vout, vb)) return fail("read voucher port");
        const std::uint32_t vport = get_u32(vb, 0U);
        std::array<std::byte, 4> szb{};
        put_u32(szb, 0U, 64U);
        if (!vm.write(szva, szb)) return fail("write recipe size");
        if (!run_mach(vm, ctx, kMachTrapVoucherExtractAttrRecipe, {vport, 1U, base + 0x540U, szva}, ret) || ret != kMachKernSuccess) {
            return fail("voucher_extract_attr_recipe");
        }
        if (!vm.read(szva, szb) || get_u32(szb, 0U) != 0U) return fail("voucher recipe out size != 0");
        // Invalid voucher port -> MACH_SEND_INVALID_DEST
        if (!run_mach(vm, ctx, kMachTrapVoucherExtractAttrRecipe, {0x99999U, 1U, base + 0x540U, szva}, ret) || ret != kMachSendInvalidDest) {
            return fail("voucher_extract bad port");
        }
    }

    return 0;
}
