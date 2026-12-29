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
    std::cerr << "test_policy_fsctl_memstatus failed: " << msg << '\n';
    return 1;
}

void put_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

void put_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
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

    HostStatResult path_status(std::string_view path) override {
        if (path == "/tmp/reg.txt") {
            HostFileStatus st{};
            st.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0644U);
            return {st, 0U};
        }
        if (path == "/dev/null") {
            HostFileStatus st{};
            st.mode = static_cast<std::uint16_t>(kDarwinModeCharDevice | 0666U);
            return {st, 0U};
        }
        return {{}, kDarwinErrnoEnoent};
    }

    HostStatResult file_status(std::int32_t fd) override {
        if (fd == 3) {
            HostFileStatus st{};
            st.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0644U);
            return {st, 0U};
        }
        if (fd == 4) {
            HostFileStatus st{};
            st.mode = static_cast<std::uint16_t>(kDarwinModeCharDevice | 0666U);
            return {st, 0U};
        }
        return {{}, kDarwinErrnoEbadf};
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

    // 1. memorystatus_control (#440)
    {
        // Initially freezable=1, frozen=0
        if (!run_sys(vm, host, ctx, kDarwinSysMemorystatusControl, {kDarwinMemstatCmdGetFreezable, self, 0U, 0U, 0U}, ret, err) || err || ret != 1U) {
            return fail("get freezable initial");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysMemorystatusControl, {kDarwinMemstatCmdGetFrozen, self, 0U, 0U, 0U}, ret, err) || err || ret != 0U) {
            return fail("get frozen initial");
        }
        // Opt out of freezing -> 0, then get freezable == 0
        if (!run_sys(vm, host, ctx, kDarwinSysMemorystatusControl, {kDarwinMemstatCmdSetFreezable, self, 0U, 0U, 0U}, ret, err) || err) {
            return fail("set freezable 0");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysMemorystatusControl, {kDarwinMemstatCmdGetFreezable, self, 0U, 0U, 0U}, ret, err) || err || ret != 0U) {
            return fail("get freezable after opt-out");
        }
        // Re-enabling without entitlement -> EPERM; privileged command 1 -> EPERM; pid=0 -> EINVAL
        if (!run_sys(vm, host, ctx, kDarwinSysMemorystatusControl, {kDarwinMemstatCmdSetFreezable, self, 1U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEperm) {
            return fail("set freezable 1 EPERM");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysMemorystatusControl, {1U, self, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEperm) {
            return fail("priv memorystatus cmd EPERM");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysMemorystatusControl, {kDarwinMemstatCmdGetFreezable, 0U, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("pid=0 EINVAL");
        }
    }

    // 2. process_policy (#323)
    {
        const std::uint64_t attr_va = base + 0x100U;
        std::array<std::byte, 24> attr{};
        put_u32(attr, 0U, 1U);
        put_u32(attr, 4U, 80U);
        put_u64(attr, 8U, 60ULL);
        put_u64(attr, 16U, 0ULL);
        if (!vm.write(attr_va, attr)) return fail("write cpu attr");

        // SET + GET CPU usage policy roundtrip
        if (!run_sys(vm, host, ctx, kDarwinSysProcessPolicy,
                     {kDarwinProcPolicyScopeProcess, kDarwinProcPolicyActionSet, kDarwinProcPolicyResourceUsage,
                      kDarwinProcPolicyRusageCpu, attr_va, self, 0U}, ret, err) || err) {
            return fail("process_policy CPU SET");
        }
        std::array<std::byte, 24> zero{};
        if (!vm.write(attr_va, zero)) return fail("zero attr");
        if (!run_sys(vm, host, ctx, kDarwinSysProcessPolicy,
                     {kDarwinProcPolicyScopeProcess, kDarwinProcPolicyActionGet, kDarwinProcPolicyResourceUsage,
                      kDarwinProcPolicyRusageCpu, attr_va, self, 0U}, ret, err) || err) {
            return fail("process_policy CPU GET");
        }
        if (!vm.read(attr_va, attr) || get_u32(attr, 4U) != 80U || get_u64(attr, 8U) != 60ULL) {
            return fail("process_policy CPU roundtrip mismatch");
        }
        // RESTORE clears
        if (!run_sys(vm, host, ctx, kDarwinSysProcessPolicy,
                     {kDarwinProcPolicyScopeProcess, kDarwinProcPolicyActionRestore, kDarwinProcPolicyResourceUsage,
                      kDarwinProcPolicyRusageCpu, 0U, self, 0U}, ret, err) || err) {
            return fail("process_policy CPU RESTORE");
        }
        // NO_SMT & TECS on process and self thread
        if (!run_sys(vm, host, ctx, kDarwinSysProcessPolicy,
                     {kDarwinProcPolicyScopeProcess, kDarwinProcPolicyActionApply, kDarwinProcPolicyNoSmt, 0U, 0U, self, 0U}, ret, err) || err) {
            return fail("process_policy NO_SMT");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysProcessPolicy,
                     {kDarwinProcPolicyScopeThread, kDarwinProcPolicyActionApply, kDarwinProcPolicyTecs, 0U, 0U, 0U, ctx.thread_id()}, ret, err) || err) {
            return fail("process_policy TECS");
        }
        // BACKGROUND -> ENOTSUP
        if (!run_sys(vm, host, ctx, kDarwinSysProcessPolicy,
                     {kDarwinProcPolicyScopeProcess, kDarwinProcPolicyActionApply, kDarwinProcPolicyBackground, 0U, 0U, self, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEnotsup) {
            return fail("process_policy BACKGROUND ENOTSUP");
        }
    }

    // 3. fsctl (#242) & ffsctl (#245)
    {
        const std::uint64_t pva = base + 0x200U;
        const std::uint64_t dva = base + 0x280U;
        const std::string_view reg = "/tmp/reg.txt";
        std::vector<std::byte> pb(reg.size() + 1U, std::byte{0});
        std::memcpy(pb.data(), reg.data(), reg.size());
        if (!vm.write(pva, pb)) return fail("write reg path");
        std::array<std::byte, 4> d{};
        if (!vm.write(dva, d)) return fail("write data");

        // FSIOC_FD_ONLY_OPEN_ONCE rejected on fsctl (EINVAL), succeeds on ffsctl
        if (!run_sys(vm, host, ctx, kDarwinSysFsctl, {pva, kDarwinFsiocFdOnlyOpenOnce, dva, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEinval) {
            return fail("fsctl FD_ONLY_OPEN_ONCE EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysFfsctl, {3U, kDarwinFsiocFdOnlyOpenOnce, dva, 0U}, ret, err) || err ||
            !vm.read(dva, d) || get_u32(d, 0U) != 1U) {
            return fail("ffsctl FD_ONLY_OPEN_ONCE");
        }
        // FSIOC_SYNC_VOLUME ok; unknown fsctl -> ENOTSUP; char device -> ENOTTY
        if (!run_sys(vm, host, ctx, kDarwinSysFsctl, {pva, kDarwinFsiocSyncVolume, dva, 0U}, ret, err) || err) {
            return fail("fsctl SYNC_VOLUME");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysFfsctl, {3U, 0x40044199U, dva, 0U}, ret, err) || !err || ret != kDarwinErrnoEnotsup) {
            return fail("ffsctl unknown ENOTSUP");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysFfsctl, {4U, kDarwinFsiocSyncVolume, dva, 0U}, ret, err) || !err || ret != kDarwinErrnoEnotty) {
            return fail("ffsctl chardev ENOTTY");
        }
    }

    // 4. vm_pressure_monitor (#296), proc_uuid_policy (#452), vfs_purge (#455)
    {
        const std::uint64_t rva = base + 0x300U;
        std::array<std::byte, 4> marker{std::byte{0xaa}, std::byte{0xaa}, std::byte{0xaa}, std::byte{0xaa}};
        if (!vm.write(rva, marker)) return fail("write marker");
        if (!run_sys(vm, host, ctx, kDarwinSysVmPressureMonitor, {0U, 1U, rva}, ret, err) || err || ret != 0U ||
            !vm.read(rva, marker) || get_u32(marker, 0U) != 0U) {
            return fail("vm_pressure_monitor");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysProcUuidPolicy, {1U, base, 16U, 0U}, ret, err) || !err || ret != kDarwinErrnoEperm) {
            return fail("proc_uuid_policy EPERM");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysVfsPurge, {}, ret, err) || !err || ret != kDarwinErrnoEperm) {
            return fail("vfs_purge EPERM");
        }
    }

    return 0;
}
