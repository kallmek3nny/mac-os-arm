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
    std::cerr << "test_iopolicy_cancel_dprotected failed: " << msg << '\n';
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
    std::int32_t last_dirfd{0};
    std::string last_path;
    std::uint32_t last_flags{0};
    std::uint32_t last_mode{0};
    int fifo_calls{0};
    int mkdir_calls{0};

    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }

    HostOpenResult open_file(std::string_view path, std::uint32_t flags, std::uint32_t mode) override {
        last_dirfd = kDarwinAtFdcwd;
        last_path = std::string(path);
        last_flags = flags;
        last_mode = mode;
        return {9, 0U};
    }

    HostOpenResult open_file_at(std::int32_t dirfd, std::string_view path, std::uint32_t flags, std::uint32_t mode) override {
        last_dirfd = dirfd;
        last_path = std::string(path);
        last_flags = flags;
        last_mode = mode;
        return {10, 0U};
    }

    HostPathOperationResult make_directory(std::string_view path, std::uint32_t mode) override {
        ++mkdir_calls;
        last_path = std::string(path);
        last_mode = mode;
        return {0U};
    }

    HostPathOperationResult make_fifo(std::string_view path, std::uint32_t mode) override {
        ++fifo_calls;
        last_dirfd = kDarwinAtFdcwd;
        last_path = std::string(path);
        last_mode = mode;
        return {0U};
    }

    HostPathOperationResult make_fifo_at(std::int32_t dirfd, std::string_view path, std::uint32_t mode) override {
        ++fifo_calls;
        last_dirfd = dirfd;
        last_path = std::string(path);
        last_mode = mode;
        return {0U};
    }
};

SyscallDispatchResult run_sys(GuestAddressSpace& vm, DarwinHostServices& host, MachContext& ctx,
                              std::uint64_t num, std::initializer_list<std::uint64_t> args,
                              std::uint64_t& ret_out, bool& err_out,
                              const MachThreadIdentity* thread = nullptr) {
    CpuState st{};
    st.x[16] = num;
    std::size_t idx = 0U;
    for (const auto a : args) {
        if (idx < 8U) st.x[idx++] = a;
    }
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx, thread, false);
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

    const std::uint64_t pva = base + 0x100U;
    const std::string_view path = "/tmp/m58_item";
    std::vector<std::byte> pb(path.size() + 1U, std::byte{0});
    std::memcpy(pb.data(), path.data(), path.size());
    if (!vm.write(pva, pb)) return fail("write path");

    // 1. mknod (#14) & mknodat (#554): S_IFIFO succeeds with umask, S_IFCHR -> EPERM
    {
        if (!run_sys(vm, host, ctx, kDarwinSysMknod, {pva, kDarwinModeFifo | 0666U, 0U}, ret, err) ||
            err || host.fifo_calls != 1 || host.last_mode != 0644U) {
            return fail("mknod S_IFIFO");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysMknodat, {7U, pva, kDarwinModeFifo | 0660U, 0U}, ret, err) ||
            err || host.fifo_calls != 2 || host.last_dirfd != 7 || host.last_mode != 0640U) {
            return fail("mknodat S_IFIFO");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysMknod, {pva, kDarwinModeCharDevice | 0600U, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEperm) {
            return fail("mknod S_IFCHR EPERM");
        }
    }

    // 2. open_dprotected_np (#216), openat_dprotected_np (#218), open_extended (#277), mkdir_extended (#292), umask_extended (#278)
    {
        if (!run_sys(vm, host, ctx, kDarwinSysOpenDprotectedNp, {pva, 0x202U, 4U, 0U, 0640U}, ret, err) ||
            err || ret != 9U || host.last_mode != 0640U) {
            return fail("open_dprotected_np");
        }
        // O_DP_AUTHENTICATE forbidden on open_dprotected_np -> EINVAL
        if (!run_sys(vm, host, ctx, kDarwinSysOpenDprotectedNp, {pva, 0U, 4U, kDarwinOpenDpAuthenticate, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEinval) {
            return fail("open_dprotected_np O_DP_AUTHENTICATE EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysOpenatDprotectedNp, {12U, pva, 0x202U, 4U, 0U, 0600U, static_cast<std::uint64_t>(-1)}, ret, err) ||
            err || ret != 10U || host.last_dirfd != 12) {
            return fail("openat_dprotected_np");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysOpenatDprotectedNp, {12U, pva, kDarwinOpenCreate, 4U, kDarwinOpenDpAuthenticate, 0600U, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEinval) {
            return fail("openat_dprotected_np AUTH+CREAT EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysOpenExtended, {pva, 0x202U, 501U, 20U, 0644U, 0U}, ret, err) || err || ret != 9U) {
            return fail("open_extended");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysMkdirExtended, {pva, 501U, 20U, 0755U, 0U}, ret, err) || err || host.mkdir_calls != 1) {
            return fail("mkdir_extended");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysUmaskExtended, {0077U, 0U}, ret, err) || err || ret != 0022U || ctx.umask() != 0077U) {
            return fail("umask_extended");
        }
    }

    // 3. iopolicysys (#322): disk process/thread/darwin_bg + VFS atime + validation
    {
        const std::uint64_t arg_va = base + 0x200U;
        std::array<std::byte, 12> p{};
        const auto iopol = [&](std::int32_t cmd, std::int32_t scope, std::int32_t type, std::int32_t pol) -> bool {
            put_u32(p, 0U, static_cast<std::uint32_t>(scope));
            put_u32(p, 4U, static_cast<std::uint32_t>(type));
            put_u32(p, 8U, static_cast<std::uint32_t>(pol));
            return static_cast<bool>(vm.write(arg_va, p)) &&
                   static_cast<bool>(run_sys(vm, host, ctx, kDarwinSysIopolicysys,
                                             {static_cast<std::uint64_t>(cmd), arg_va}, ret, err));
        };
        // Default disk policy = IOPOL_IMPORTANT (1), BG default = IOPOL_UTILITY (4)
        if (!iopol(kDarwinIopolCmdGet, kDarwinIopolScopeProcess, kDarwinIopolTypeDisk, 0) || err ||
            !vm.read(arg_va, p) || get_u32(p, 8U) != static_cast<std::uint32_t>(kDarwinIopolImportant)) {
            return fail("iopol default process");
        }
        if (!iopol(kDarwinIopolCmdGet, kDarwinIopolScopeDarwinBg, kDarwinIopolTypeDisk, 0) || err ||
            !vm.read(arg_va, p) || get_u32(p, 8U) != static_cast<std::uint32_t>(kDarwinIopolUtility)) {
            return fail("iopol default darwin_bg");
        }
        // Set process disk to THROTTLE (3), thread disk to PASSIVE (2) -> independent!
        if (!iopol(kDarwinIopolCmdSet, kDarwinIopolScopeProcess, kDarwinIopolTypeDisk, kDarwinIopolThrottle) || err) {
            return fail("iopol set process throttle");
        }
        if (!iopol(kDarwinIopolCmdSet, kDarwinIopolScopeThread, kDarwinIopolTypeDisk, kDarwinIopolPassive) || err) {
            return fail("iopol set thread passive");
        }
        if (!iopol(kDarwinIopolCmdGet, kDarwinIopolScopeProcess, kDarwinIopolTypeDisk, 0) || err ||
            !vm.read(arg_va, p) || get_u32(p, 8U) != static_cast<std::uint32_t>(kDarwinIopolThrottle)) {
            return fail("iopol get process throttle");
        }
        if (!iopol(kDarwinIopolCmdGet, kDarwinIopolScopeThread, kDarwinIopolTypeDisk, 0) || err ||
            !vm.read(arg_va, p) || get_u32(p, 8U) != static_cast<std::uint32_t>(kDarwinIopolPassive)) {
            return fail("iopol get thread passive");
        }
        // IOPOL_IMPORTANT invalid for DARWIN_BG -> EINVAL
        if (!iopol(kDarwinIopolCmdSet, kDarwinIopolScopeDarwinBg, kDarwinIopolTypeDisk, kDarwinIopolImportant) ||
            !err || ret != kDarwinErrnoEinval) {
            return fail("iopol darwin_bg important EINVAL");
        }
        // VFS atime updates (iotype=2)
        if (!iopol(kDarwinIopolCmdSet, kDarwinIopolScopeProcess, 2, 1) || err) return fail("iopol vfs atime set");
        if (!iopol(kDarwinIopolCmdGet, kDarwinIopolScopeProcess, 2, 0) || err ||
            !vm.read(arg_va, p) || get_u32(p, 8U) != 1U) {
            return fail("iopol vfs atime get");
        }
    }

    // 4. __pthread_markcancel (#332) & __pthread_canceled (#333)
    {
        const auto main_id = ctx.main_thread_identity();
        // Not canceled yet -> EINVAL
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadCanceled, {0U}, ret, err, &main_id) || !err || ret != kDarwinErrnoEinval) {
            return fail("canceled initially EINVAL");
        }
        // Disable cancel -> markcancel -> test returns EINVAL -> re-enable -> test succeeds once -> second test EINVAL
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadCanceled, {2U}, ret, err, &main_id) || err) return fail("cancel disable");
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadMarkcancel, {main_id.thread_self_port}, ret, err, &main_id) || err) {
            return fail("markcancel");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadCanceled, {0U}, ret, err, &main_id) || !err || ret != kDarwinErrnoEinval) {
            return fail("canceled while disabled EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadCanceled, {1U}, ret, err, &main_id) || err) return fail("cancel enable");
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadCanceled, {0U}, ret, err, &main_id) || err || ret != 0U) {
            return fail("canceled consumed");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadCanceled, {0U}, ret, err, &main_id) || !err || ret != kDarwinErrnoEinval) {
            return fail("canceled second time EINVAL");
        }
        // Unknown thread port -> ESRCH
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadMarkcancel, {0x99999U}, ret, err, &main_id) || !err || ret != kDarwinErrnoEsrch) {
            return fail("markcancel bad port ESRCH");
        }
    }

    // 5. proc_rlimit_control (#446)
    {
        const auto self_pid = static_cast<std::uint64_t>(ctx.process_id());
        const auto neg1 = static_cast<std::uint64_t>(-1);
        if (!run_sys(vm, host, ctx, kDarwinSysProcRlimitControl, {neg1, kDarwinRlimitWakeupsMonitor, 0U}, ret, err) || err) {
            return fail("rlimit wakeups");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysProcRlimitControl, {self_pid, kDarwinRlimitCpuUsageMonitor, 0x1000U}, ret, err) || err) {
            return fail("rlimit cpumon fatal");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysProcRlimitControl, {self_pid, kDarwinRlimitCpuUsageMonitor, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEinval) {
            return fail("rlimit cpumon 0 EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysProcRlimitControl, {neg1, kDarwinRlimitThreadCpulimits, (100U << 8U) | 50U}, ret, err) || err) {
            return fail("rlimit thread cpulimits");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysProcRlimitControl, {self_pid, kDarwinRlimitThreadCpulimits, 50U}, ret, err) ||
            !err || ret != kDarwinErrnoEinval) {
            return fail("rlimit thread cpulimits non--1 EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysProcRlimitControl, {neg1, kDarwinRlimitFootprintInterval, 1U}, ret, err) || err) {
            return fail("rlimit footprint reset");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysProcRlimitControl, {self_pid + 5U, kDarwinRlimitWakeupsMonitor, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEsrch) {
            return fail("rlimit unknown pid ESRCH");
        }
    }

    return 0;
}
