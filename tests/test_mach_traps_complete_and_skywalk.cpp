#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_mach_traps_complete_and_skywalk failed: " << msg << '\n';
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
    std::string removed_path;
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
    HostPathOperationResult remove_file(std::string_view path) override {
        removed_path = std::string(path);
        return {0U};
    }
};

bool run_mach(GuestAddressSpace& vm, MachContext& ctx, std::int64_t trap,
              std::initializer_list<std::uint64_t> args, std::uint64_t& ret_out) {
    CpuState st{};
    st.x[16] = static_cast<std::uint64_t>(trap);
    std::size_t i = 0U;
    for (const auto a : args) {
        if (i < 8U) st.x[i++] = a;
    }
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto r = dispatch_mach_trap(st, vm, exec, ctx);
    ret_out = st.x[0];
    return r.error == MachTrapDispatchError::none;
}

bool run_sys(GuestAddressSpace& vm, DarwinHostServices& host, MachContext& ctx,
             std::uint64_t num, std::initializer_list<std::uint64_t> args,
             std::uint64_t& ret_out, bool& err_out) {
    CpuState st{};
    st.x[16] = num;
    std::size_t i = 0U;
    for (const auto a : args) {
        if (i < 8U) st.x[i++] = a;
    }
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto r = dispatch_darwin_syscall(st, vm, exec, host, ctx);
    err_out = (st.pstate & kA64PstateCarry) != 0U;
    ret_out = st.x[0];
    return r.error == SyscallDispatchError::none;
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

    // 1. task_dyld_process_info_notify_get_trap (-13)
    {
        const std::uint64_t names_va = base + 0x100U;
        const std::uint64_t cnt_va = base + 0x200U;
        std::array<std::byte, 4> cb{};
        put_u32(cb, 0U, 8U);
        if (!vm.write(cnt_va, cb)) return fail("write cnt 8");
        if (!run_mach(vm, ctx, kMachTrapTaskDyldProcessInfoNotifyGet, {names_va, cnt_va}, ret) || ret != kMachKernSuccess) {
            return fail("dyld notify get");
        }
        if (!vm.read(cnt_va, cb) || get_u32(cb, 0U) != 0U) return fail("dyld notify get count 0");
        // count == 0 -> KERN_NO_SPACE
        if (!run_mach(vm, ctx, kMachTrapTaskDyldProcessInfoNotifyGet, {names_va, cnt_va}, ret) || ret != kMachKernNoSpace) {
            return fail("dyld notify get zero count NO_SPACE");
        }
        // null args -> KERN_INVALID_ARGUMENT
        if (!run_mach(vm, ctx, kMachTrapTaskDyldProcessInfoNotifyGet, {0U, cnt_va}, ret) || ret != kMachKernInvalidArgument) {
            return fail("dyld notify get null INVALID_ARGUMENT");
        }
    }

    // 2. macx_* (-48/-49/-51/-52/-53) -> ENOTSUP (45), _exclaves_ctl_trap (-88) -> KERN_NOT_SUPPORTED (46)
    {
        for (const auto trap : {kMachTrapMacxSwapon, kMachTrapMacxSwapoff, kMachTrapMacxTriggers,
                                kMachTrapMacxBackingStoreSuspend, kMachTrapMacxBackingStoreRecovery}) {
            if (!run_mach(vm, ctx, trap, {0U, 0U, 0U, 0U}, ret) || ret != 45U) return fail("macx ENOTSUP");
        }
        if (!run_mach(vm, ctx, kMachTrapExclavesCtl, {0U, 0U, 0U, 0U}, ret) || ret != kMachKernNotSupported) {
            return fail("_exclaves_ctl_trap KERN_NOT_SUPPORTED");
        }
    }

    // 3. task_name_for_pid (-44), task_for_pid (-45), pid_for_task (-46) via named constants
    {
        const std::uint64_t out_va = base + 0x300U;
        if (!run_mach(vm, ctx, kMachTrapTaskNameForPid, {ctx.task_self_port(), ctx.process_id(), out_va}, ret) || ret != 0U) {
            return fail("task_name_for_pid");
        }
        std::array<std::byte, 4> ob{};
        if (!vm.read(out_va, ob) || get_u32(ob, 0U) != ctx.task_self_port()) return fail("task_name_for_pid port");
        if (!run_mach(vm, ctx, kMachTrapPidForTask, {ctx.task_self_port(), out_va}, ret) || ret != 0U) {
            return fail("pid_for_task");
        }
        if (!vm.read(out_va, ob) || get_u32(ob, 0U) != ctx.process_id()) return fail("pid_for_task pid");
    }

    // 4. delete (#226), undelete (#205), peeloff (#449), Skywalk (#503-#514), privileged (#161, #248, #293, #450, #451, #493, #546-#549, #555)
    {
        const std::uint64_t pva = base + 0x400U;
        constexpr std::string_view p = "/tmp/delme";
        std::array<std::byte, 32> pb{};
        for (std::size_t i = 0U; i < p.size(); ++i) pb[i] = static_cast<std::byte>(p[i]);
        if (!vm.write(pva, std::span<const std::byte>(pb.data(), p.size() + 1U))) return fail("write path");
        if (!run_sys(vm, host, ctx, kDarwinSysDelete, {pva}, ret, err) || err || host.removed_path != p) {
            return fail("delete #226");
        }
        for (const auto sys : {kDarwinSysUndelete, kDarwinSysPeeloff}) {
            if (!run_sys(vm, host, ctx, sys, {pva, 0U}, ret, err) || !err || ret != kDarwinErrnoEnotsup) {
                return fail("ENOTSUP syscall");
            }
        }
        for (const auto sys : {kDarwinSysNexusOpen, kDarwinSysChannelOpen, kDarwinSysSocketDelegate,
                               kDarwinSysTelemetry, kDarwinSysGetfh, kDarwinSysFhopen, kDarwinSysIdentitysvc,
                               kDarwinSysGrabPgoData, kDarwinSysTrackerAction, kDarwinSysDebugSyscallReject,
                               kDarwinSysDebugSyscallRejectConfig, kDarwinSysGraftdmg, kDarwinSysUngraftdmg}) {
            if (!run_sys(vm, host, ctx, sys, {0U, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEperm) {
                return fail("EPERM syscall");
            }
        }
        for (const auto sys : {kDarwinSysNexusRegister, kDarwinSysNexusCreate, kDarwinSysChannelGetInfo, kDarwinSysChannelSync}) {
            if (!run_sys(vm, host, ctx, sys, {5U, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEbadf) {
                return fail("Skywalk EBADF");
            }
        }
    }

    return 0;
}
