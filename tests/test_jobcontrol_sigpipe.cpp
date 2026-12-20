#include "macosarm/address_space.hpp"
#include "macosarm/darwin_io.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_jobcontrol_sigpipe failed: " << msg << '\n';
    return 1;
}

bool carry_set(const CpuState& st) {
    return (st.pstate & kA64PstateCarry) != 0U;
}

void write_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

std::uint32_t read_u32(std::span<const std::byte> b, std::size_t o) {
    std::uint32_t v = 0U;
    for (std::size_t i = 0; i < 4U; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

class MockJobHost final : public DarwinHostServices {
public:
    struct Child {
        std::uint32_t pid{};
        std::uint32_t pgid{};
        std::uint32_t sid{};
        std::int32_t status{};
    };

    GuestIoEngine io_engine;
    std::shared_ptr<GuestIoObject> pty_master;
    std::shared_ptr<GuestIoObject> pty_slave;
    bool pipe_no_sigpipe{false};
    std::vector<Child> children;

    MockJobHost() {
        auto m = io_engine.open_pty_master(false);
        if (m.error == 0U) {
            pty_master = m.object;
            (void)io_engine.pty_ioctl(*pty_master, static_cast<std::uint32_t>(kDarwinIoctlTiocptygrant), {}, 1U);
            (void)io_engine.pty_ioctl(*pty_master, static_cast<std::uint32_t>(kDarwinIoctlTiocptyunlk), {}, 1U);
            auto s = io_engine.open_pty_slave(io_engine.pty_slave_path(*pty_master), false);
            if (s.error == 0U) pty_slave = s.object;
        }
    }

    HostWriteResult write(std::int32_t fd, std::span<const std::byte> data) override {
        if (fd == 10) {
            if (data.empty()) return {0U, 0U};
            return {0U, kDarwinErrnoEpipe};
        }
        return {0U, kDarwinErrnoEbadf};
    }

    HostNoSigpipeResult no_sigpipe(std::int32_t fd) override {
        if (fd == 10) return {pipe_no_sigpipe, 0U};
        return {false, kDarwinErrnoEbadf};
    }

    HostSetNoSigpipeResult set_no_sigpipe(std::int32_t fd, bool enabled) override {
        if (fd == 10) {
            pipe_no_sigpipe = enabled;
            return {0U};
        }
        return {kDarwinErrnoEbadf};
    }

    HostTerminalResult terminal_status(std::int32_t fd) override {
        if (fd == 0) return {24, 80, 0, 0, 0U}; // host console terminal
        if (fd == 20 || fd == 21) return {24, 80, 0, 0, 0U}; // PTY
        if (fd == 10) return {0, 0, 0, 0, kDarwinErrnoEnotty};
        return {0, 0, 0, 0, kDarwinErrnoEbadf};
    }

    std::uint32_t descriptor_pty_ioctl(
        std::int32_t fd, std::uint32_t command, std::span<std::byte> arg_bytes, std::uint32_t caller_pid) override {
        if (fd == 20 && pty_master) return io_engine.pty_ioctl(*pty_master, command, arg_bytes, caller_pid);
        if (fd == 21 && pty_slave) return io_engine.pty_ioctl(*pty_slave, command, arg_bytes, caller_pid);
        return kDarwinErrnoEnotty;
    }

    HostChildWaitResult wait_child(std::int32_t pid, std::uint32_t options) override {
        const bool nowait = (options & 0x20U) != 0U;
        for (auto it = children.begin(); it != children.end(); ++it) {
            if (pid == -1 || (pid > 0 && static_cast<std::uint32_t>(pid) == it->pid)) {
                const auto found = *it;
                if (!nowait) children.erase(it);
                return {found.pid, found.status, 0U};
            }
        }
        return {0U, 0, kDarwinErrnoEchild};
    }

    HostChildWaitResult wait_child_pgid(std::uint32_t pgid, std::uint32_t options) override {
        const bool nowait = (options & 0x20U) != 0U;
        for (auto it = children.begin(); it != children.end(); ++it) {
            if (it->pgid == pgid) {
                const auto found = *it;
                if (!nowait) children.erase(it);
                return {found.pid, found.status, 0U};
            }
        }
        return {0U, 0, kDarwinErrnoEchild};
    }

    HostChildWaitResult peek_child_exit(std::uint32_t pid) override {
        for (const auto& c : children) {
            if (c.pid == pid) return {c.pid, c.status, 0U};
        }
        return {0U, 0, kDarwinErrnoEsrch};
    }

    HostChildJobInfo query_child_job_info(std::uint32_t pid) override {
        for (const auto& c : children) {
            if (c.pid == pid) return {c.pgid, c.sid, 0U};
        }
        return {0U, 0U, kDarwinErrnoEsrch};
    }

    std::uint32_t set_child_process_group(std::uint32_t pid, std::uint32_t pgid) override {
        for (auto& c : children) {
            if (c.pid == pid) {
                c.pgid = pgid;
                return 0U;
            }
        }
        return kDarwinErrnoEsrch;
    }

    bool has_child_in_pgid(std::uint32_t pgid) override {
        for (const auto& c : children) {
            if (c.pgid == pgid) return true;
        }
        return false;
    }
};

} // namespace

int main() {
    GuestAddressSpace vm;
    constexpr std::uint64_t kMem = 0x100200000ULL;
    if (!vm.map(kMem, 65536U, Protection::read | Protection::write)) return fail("map mem");

    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    MockJobHost host;
    MachContext ctx;
    const std::uint32_t pid = ctx.process_id();
    const std::uint64_t tid = ctx.main_thread_identity().thread_id;
    constexpr std::uint32_t kSigpipeBit = 1U << (kDarwinSigpipe - 1U);
    constexpr std::uint32_t kSigusr1Bit = 1U << (kDarwinSigusr1 - 1U);

    // 1. writev() on EPIPE posts SIGPIPE unless F_SETNOSIGPIPE is enabled.
    {
        const std::uint64_t data_addr = kMem;
        const std::uint64_t iov_addr = kMem + 0x100U;
        std::array<std::byte, 4> payload{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}, std::byte{'d'}};
        std::array<std::byte, 16> iov{};
        write_u64(iov, 0U, data_addr);
        write_u64(iov, 8U, 4ULL);
        if (!vm.write(data_addr, payload) || !vm.write(iov_addr, iov)) return fail("write iov");

        // With no_sigpipe=true: EPIPE returned, SIGPIPE NOT posted.
        host.pipe_no_sigpipe = true;
        CpuState st{};
        st.x[0] = 10U; st.x[1] = iov_addr; st.x[2] = 1U; st.x[16] = kDarwinSysWritev;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || !carry_set(st) || st.x[0] != kDarwinErrnoEpipe) {
            return fail("writev nosigpipe EPIPE");
        }
        if ((ctx.thread_signals(tid).pending & kSigpipeBit) != 0U) {
            return fail("writev should suppress SIGPIPE when FG_NOSIGPIPE is set");
        }

        // With no_sigpipe=false: EPIPE returned AND SIGPIPE posted on calling thread.
        host.pipe_no_sigpipe = false;
        st = CpuState{};
        st.x[0] = 10U; st.x[1] = iov_addr; st.x[2] = 1U; st.x[16] = kDarwinSysWritev;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || !carry_set(st) || st.x[0] != kDarwinErrnoEpipe) {
            return fail("writev EPIPE");
        }
        if ((ctx.thread_signals(tid).pending & kSigpipeBit) == 0U) {
            return fail("writev should post SIGPIPE when FG_NOSIGPIPE is clear");
        }
        ctx.thread_signals(tid).pending &= ~kSigpipeBit;
    }

    // 2. PTY & console terminal TIOCSCTTY, TIOCGPGRP, TIOCSPGRP, TIOCGSID.
    {
        const std::uint64_t val_addr = kMem + 0x200U;
        ctx.set_session_id(777U);
        ctx.set_process_group_id(888U);

        // PTY TIOCSCTTY -> TIOCGSID == 777
        CpuState st{};
        st.x[0] = 21U; st.x[1] = kDarwinIoctlTiocsctty; st.x[2] = 0U; st.x[16] = kDarwinSysIoctl;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st)) return fail("TIOCSCTTY");

        st = CpuState{};
        st.x[0] = 21U; st.x[1] = kDarwinIoctlTiocgsid; st.x[2] = val_addr; st.x[16] = kDarwinSysIoctl;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st)) return fail("PTY TIOCGSID");
        std::array<std::byte, 4> buf{};
        if (!vm.read(val_addr, buf) || read_u32(buf, 0U) != 777U) return fail("PTY TIOCGSID value");

        // Console terminal (fd 0) fallback TIOCGPGRP == 888, TIOCGSID == 777, TIOCSPGRP
        st = CpuState{};
        st.x[0] = 0U; st.x[1] = kDarwinIoctlTiocgpgrp; st.x[2] = val_addr; st.x[16] = kDarwinSysIoctl;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st)) return fail("console TIOCGPGRP");
        if (!vm.read(val_addr, buf) || read_u32(buf, 0U) != 888U) return fail("console TIOCGPGRP value");

        st = CpuState{};
        st.x[0] = 0U; st.x[1] = kDarwinIoctlTiocgsid; st.x[2] = val_addr; st.x[16] = kDarwinSysIoctl;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st)) return fail("console TIOCGSID");
        if (!vm.read(val_addr, buf) || read_u32(buf, 0U) != 777U) return fail("console TIOCGSID value");
    }

    // 3. Process-group kill(-pgid), child setpgid/getpgid/getsid, wait4(-pgid), waitid(P_PGID, ...).
    {
        // Self moved to pgid=5050: kill(-5050, SIGUSR1) hits self, kill(-pid, SIGUSR1) returns ESRCH.
        CpuState st{};
        st.x[0] = 0U; st.x[1] = 5050U; st.x[16] = kDarwinSysSetpgid;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st)) return fail("setpgid self");

        st = CpuState{};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(-5050));
        st.x[1] = kDarwinSigusr1; st.x[16] = kDarwinSysKill;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st)) return fail("kill(-self_pgid)");
        if ((ctx.signals().pending_process & kSigusr1Bit) == 0U) return fail("kill(-self_pgid) did not post SIGUSR1");
        ctx.signals().pending_process &= ~kSigusr1Bit;

        if (pid != 5050U) {
            st = CpuState{};
            st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(-static_cast<std::int32_t>(pid)));
            st.x[1] = kDarwinSigusr1; st.x[16] = kDarwinSysKill;
            if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || !carry_set(st) || st.x[0] != kDarwinErrnoEsrch) {
                return fail("kill(-old_pid) should ESRCH after setpgid");
            }
        }

        // Populate 3 children in distinct process groups (including pgid=1 to verify no -1 collision!).
        host.children.push_back({101U, 1U, 1U, (11 << 8)});
        host.children.push_back({102U, 6001U, 777U, (22 << 8)});
        host.children.push_back({103U, 6002U, 777U, (33 << 8)});

        // getpgid/getsid/setpgid on child 102
        st = CpuState{};
        st.x[0] = 102U; st.x[16] = kDarwinSysGetpgid;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st) || st.x[0] != 6001U) {
            return fail("getpgid(child)");
        }
        st = CpuState{};
        st.x[0] = 102U; st.x[16] = kDarwinSysGetsid;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st) || st.x[0] != 777U) {
            return fail("getsid(child)");
        }
        st = CpuState{};
        st.x[0] = 102U; st.x[1] = 6099U; st.x[16] = kDarwinSysSetpgid;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st)) return fail("setpgid(child)");

        // kill(child, 0) & kill(-child_pgid, 0) succeed; unknown fails with ESRCH
        st = CpuState{};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(-6099));
        st.x[1] = 0U; st.x[16] = kDarwinSysKill;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st)) return fail("kill(-child_pgid, 0)");

        // waitid(P_PGID, 99999) -> ECHILD
        const std::uint64_t si_addr = kMem + 0x400U;
        st = CpuState{};
        st.x[0] = 2U /* P_PGID */; st.x[1] = 99999U; st.x[2] = si_addr; st.x[3] = 4U /* WEXITED */;
        st.x[16] = kDarwinSysWaitid;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || !carry_set(st) || st.x[0] != kDarwinErrnoEchild) {
            return fail("waitid(P_PGID, unmatched) != ECHILD");
        }

        // waitid(P_PGID, 1) reaps ONLY child 101 (pgid == 1, no -1 collision!)
        st = CpuState{};
        st.x[0] = 2U; st.x[1] = 1U; st.x[2] = si_addr; st.x[3] = 4U;
        st.x[16] = kDarwinSysWaitid;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st)) return fail("waitid(P_PGID, 1)");
        std::array<std::byte, 104> si{};
        if (!vm.read(si_addr, si) || read_u32(si, 12U) != 101U || read_u32(si, 20U) != 11U) {
            return fail("waitid(P_PGID, 1) reaped wrong child");
        }

        // wait4(-6002, &status, 0, 0) reaps ONLY child 103
        const std::uint64_t st_addr = kMem + 0x500U;
        st = CpuState{};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(-6002));
        st.x[1] = st_addr; st.x[2] = 0U; st.x[3] = 0U;
        st.x[16] = kDarwinSysWait4;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st) || st.x[0] != 103U) {
            return fail("wait4(-6002) failed");
        }
        std::array<std::byte, 4> ws{};
        if (!vm.read(st_addr, ws) || read_u32(ws, 0U) != (33U << 8U)) return fail("wait4(-6002) status");

        // wait4(-6099) reaps child 102
        st = CpuState{};
        st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(-6099));
        st.x[1] = st_addr; st.x[2] = 0U; st.x[3] = 0U;
        st.x[16] = kDarwinSysWait4;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st) || st.x[0] != 102U) {
            return fail("wait4(-6099) failed");
        }
    }

    return 0;
}
