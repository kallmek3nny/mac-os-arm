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
    std::cerr << "test_modern_bsd_syscalls failed: " << msg << '\n';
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

void put_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

class MockModernHost final : public DarwinHostServices {
public:
    std::int32_t last_fifo_dirfd{0};
    std::string last_fifo_path;
    std::uint32_t last_fifo_mode{0};

    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }

    HostMonotonicTimeResult monotonic_time() override { return {123456789ULL, 0U}; }

    HostPathOperationResult make_fifo(std::string_view path, std::uint32_t mode) override {
        last_fifo_dirfd = kDarwinAtFdcwd;
        last_fifo_path = std::string(path);
        last_fifo_mode = mode;
        return {0U};
    }

    HostPathOperationResult make_fifo_at(std::int32_t dirfd, std::string_view path, std::uint32_t mode) override {
        last_fifo_dirfd = dirfd;
        last_fifo_path = std::string(path);
        last_fifo_mode = mode;
        return {0U};
    }

    HostReadlinkResult read_link_fd(std::int32_t fd) override {
        if (fd == 7) return {"/usr/lib/target_link", 0U};
        if (fd == 8) return {{}, kDarwinErrnoEinval};
        return {{}, kDarwinErrnoEbadf};
    }

    HostDescriptorPathResult path_by_object_id(std::int32_t fsid0, std::int32_t fsid1, std::uint64_t objid) override {
        if (fsid0 == 11 && fsid1 == 22 && objid == 999U) return {"/tmp/ext_obj.txt", 0U};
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

} // namespace

int main() {
    GuestAddressSpace vm;
    const std::uint64_t base = 0x10000000ULL;
    if (!vm.map(base, 0x10000U, Protection::read | Protection::write)) return fail("map vm");

    MockModernHost host;
    MachContext ctx;
    std::uint64_t ret = 0U;
    bool err = false;

    // 1. freadlink (#551): full read, truncated read, non-symlink EINVAL, bad fd EBADF
    {
        const std::uint64_t out = base + 0x100U;
        if (!run_sys(vm, host, ctx, kDarwinSysFreadlink, {7U, out, 64U}, ret, err) || err || ret != 20U) {
            return fail("freadlink full");
        }
        std::array<char, 20> got{};
        if (!vm.read(out, std::as_writable_bytes(std::span{got}))) return fail("read freadlink out");
        if (std::string_view{got.data(), got.size()} != "/usr/lib/target_link") return fail("freadlink content");

        // Truncated to 8 bytes
        if (!run_sys(vm, host, ctx, kDarwinSysFreadlink, {7U, out + 0x40U, 8U}, ret, err) || err || ret != 8U) {
            return fail("freadlink trunc");
        }
        // Regular fd -> EINVAL
        if (!run_sys(vm, host, ctx, kDarwinSysFreadlink, {8U, out, 64U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("freadlink non-symlink EINVAL");
        }
        // Negative fd -> EBADF
        if (!run_sys(vm, host, ctx, kDarwinSysFreadlink, {static_cast<std::uint64_t>(-1), out, 64U}, ret, err) ||
            !err || ret != kDarwinErrnoEbadf) {
            return fail("freadlink -1 EBADF");
        }
    }

    // 2. mkfifoat (#553)
    {
        const std::uint64_t p_va = base + 0x200U;
        const std::string_view name = "sub/pipe_fifo";
        std::vector<std::byte> pb(name.size() + 1U, std::byte{0});
        std::memcpy(pb.data(), name.data(), name.size());
        if (!vm.write(p_va, pb)) return fail("write fifo path");
        if (!run_sys(vm, host, ctx, kDarwinSysMkfifoat, {12U, p_va, 0640U}, ret, err) || err || ret != 0U) {
            return fail("mkfifoat");
        }
        if (host.last_fifo_dirfd != 12 || host.last_fifo_path != name || host.last_fifo_mode != 0640U) {
            return fail("mkfifoat args mismatch");
        }
        // XNU masks the mode with the process umask, 022 by default.
        if (!run_sys(vm, host, ctx, kDarwinSysMkfifoat, {12U, p_va, 0666U}, ret, err) || err || host.last_fifo_mode != 0644U) {
            return fail("mkfifoat umask");
        }
    }

    // 3. fsgetpath_ext (#217)
    {
        const std::uint64_t fsid_va = base + 0x300U;
        const std::uint64_t out_va = base + 0x320U;
        std::array<std::byte, 8> fsid{};
        put_u32(fsid, 0U, 11U);
        put_u32(fsid, 4U, 22U);
        if (!vm.write(fsid_va, fsid)) return fail("write fsid");
        if (!run_sys(vm, host, ctx, kDarwinSysFsgetpathExt, {out_va, 64U, fsid_va, 999U, kDarwinFsoptNofirmlinkpath}, ret, err) ||
            err || ret != 17U) {
            return fail("fsgetpath_ext");
        }
        std::array<char, 17> pbuf{};
        if (!vm.read(out_va, std::as_writable_bytes(std::span{pbuf}))) return fail("read fsgetpath_ext");
        if (std::string_view{pbuf.data()} != "/tmp/ext_obj.txt") return fail("fsgetpath_ext path");
        // Invalid option bits -> EINVAL
        if (!run_sys(vm, host, ctx, kDarwinSysFsgetpathExt, {out_va, 64U, fsid_va, 999U, 1U}, ret, err) ||
            !err || ret != kDarwinErrnoEinval) {
            return fail("fsgetpath_ext bad opts EINVAL");
        }
        for (const std::uint64_t size : {0ULL, 8193ULL}) {
            if (!run_sys(vm, host, ctx, kDarwinSysFsgetpathExt, {out_va, size, fsid_va, 999U, 0U}, ret, err) ||
                !err || ret != kDarwinErrnoEinval) {
                return fail("fsgetpath_ext bufsize EINVAL");
            }
        }
        if (!run_sys(vm, host, ctx, kDarwinSysFsgetpathExt, {out_va, 16U, fsid_va, 999U, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEnospc) {
            return fail("fsgetpath_ext short buffer ENOSPC");
        }
    }

    // 4. thread_selfusage (#482) & thread_selfcounts (#186) report retired instructions, never uptime
    {
        ctx.set_slice_instructions(5000U);
        if (!run_sys(vm, host, ctx, kDarwinSysThreadSelfusage, {}, ret, err) || err || ret != 5000U) {
            return fail("thread_selfusage");
        }
        const std::uint64_t cnt_va = base + 0x400U;
        std::array<std::byte, 64> cbuf{};
        const auto reset = [&] {
            cbuf.fill(std::byte{0xa5});
            return static_cast<bool>(vm.write(cnt_va, cbuf));
        };
        // THSC_TIME_ENERGY_CPI (5) -> 40 bytes; system time and energy are unmeasured
        if (!reset() || !run_sys(vm, host, ctx, kDarwinSysThreadSelfcounts, {5U, cnt_va, 40U}, ret, err) || err || ret != 0U) {
            return fail("thread_selfcounts THSC_TIME_ENERGY_CPI");
        }
        if (!vm.read(cnt_va, cbuf)) return fail("read thsc");
        if (get_u64(cbuf, 0U) != 5000U || get_u64(cbuf, 8U) != 5000U || get_u64(cbuf, 16U) != 5000U ||
            get_u64(cbuf, 24U) != 0U || get_u64(cbuf, 32U) != 0U) {
            return fail("thread_selfcounts fields");
        }
        // THSC_TIME_CPI_PER_PERF_LEVEL (4) -> one 32-byte record, because hw.nperflevels is 1
        if (!reset() || !run_sys(vm, host, ctx, kDarwinSysThreadSelfcounts, {4U, cnt_va, 64U}, ret, err) || err || ret != 0U) {
            return fail("thread_selfcounts per perf level");
        }
        if (!vm.read(cnt_va, cbuf) || get_u64(cbuf, 16U) != 5000U || get_u64(cbuf, 32U) != 0xa5a5a5a5a5a5a5a5ULL) {
            return fail("thread_selfcounts per perf level size");
        }
        // Invalid kind -> ENOTSUP
        if (!run_sys(vm, host, ctx, kDarwinSysThreadSelfcounts, {99U, cnt_va, 40U}, ret, err) ||
            !err || ret != kDarwinErrnoEnotsup) {
            return fail("thread_selfcounts unknown ENOTSUP");
        }
    }

    // 5. memorystatus_get_level (#453) & memorystatus_available_memory (#534)
    {
        const std::uint64_t lvl_va = base + 0x500U;
        if (!run_sys(vm, host, ctx, kDarwinSysMemorystatusGetLevel, {lvl_va}, ret, err) || err || ret != 0U) {
            return fail("memorystatus_get_level");
        }
        // The 8 GiB default leaves everything but 16384 wired pages of 524288 available.
        std::array<std::byte, 4> lvl{};
        if (!vm.read(lvl_va, lvl) || get_u32(lvl, 0U) != 96U) return fail("memorystatus level != 96");
        if (!run_sys(vm, host, ctx, kDarwinSysMemorystatusGetLevel, {0U}, ret, err) || !err || ret != kDarwinErrnoEfault) {
            return fail("memorystatus_get_level EFAULT");
        }
        // No jetsam limit -> 0 on macOS
        if (!run_sys(vm, host, ctx, kDarwinSysMemorystatusAvailableMemory, {}, ret, err) || err || ret != 0U) {
            return fail("memorystatus_available_memory");
        }
    }

    // 6. os_fault_with_payload (#529): five per process, then EQFULL; abort_with_payload (#521)
    {
        for (int i = 0; i < 5; ++i) {
            const std::uint64_t payload = i == 0 ? 0x10U : base; // an unreadable payload is not an error
            if (!run_sys(vm, host, ctx, kDarwinSysOsFaultWithPayload, {1U, 2U, payload, 16U, 0U, 0U}, ret, err) || err || ret != 0U) {
                return fail("os_fault_with_payload");
            }
        }
        if (!run_sys(vm, host, ctx, kDarwinSysOsFaultWithPayload, {1U, 2U, base, 16U, 0U, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEqfull) {
            return fail("os_fault_with_payload EQFULL");
        }
        const auto ab = run_sys(vm, host, ctx, kDarwinSysAbortWithPayload, {1U, 2U, 0U, 0U, 0U, 0U}, ret, err);
        if (ab.action != SyscallAction::exit_process || ab.exit_status != 134) {
            return fail("abort_with_payload exit_process 134");
        }
    }

    // 7. task_inspect_for_pid (#538) & task_read_for_pid (#539)
    {
        const std::uint64_t out_va = base + 0x600U;
        std::array<std::byte, 4> pbytes{};
        for (const std::uint64_t sys : {kDarwinSysTaskInspectForPid, kDarwinSysTaskReadForPid}) {
            if (!run_sys(vm, host, ctx, sys, {ctx.task_self_port(), ctx.process_id(), out_va}, ret, err) || err || ret != 0U) {
                return fail("task_*_for_pid self");
            }
            if (!vm.read(out_va, pbytes) || get_u32(pbytes, 0U) != ctx.task_self_port()) {
                return fail("task_*_for_pid port mismatch");
            }
            if (!run_sys(vm, host, ctx, sys, {ctx.task_self_port(), 0U, out_va}, ret, err) || !err || ret != kDarwinErrnoEperm) {
                return fail("task_*_for_pid pid=0 EPERM");
            }
            if (!run_sys(vm, host, ctx, sys, {0x9999U, ctx.process_id(), out_va}, ret, err) || !err || ret != kDarwinErrnoEinval) {
                return fail("task_*_for_pid bad port EINVAL");
            }
            if (!run_sys(vm, host, ctx, sys, {ctx.task_self_port(), ctx.process_id() + 99U, out_va}, ret, err) ||
                !err || ret != kDarwinErrnoEsrch) {
                return fail("task_*_for_pid unknown pid ESRCH");
            }
        }
    }

    return 0;
}
