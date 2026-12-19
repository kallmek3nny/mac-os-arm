#include "macosarm/darwin_io.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/host_file_meta.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace macosarm;

int g_failures = 0;

void expect(bool cond, std::string_view msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << '\n';
        ++g_failures;
    }
}

std::uint32_t read_u32_le(std::span<const std::byte> b, std::size_t off) {
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 0U])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 1U])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 2U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 3U])) << 24U);
}

void write_u32_le(std::span<std::byte> b, std::size_t off, std::uint32_t v) {
    b[off + 0U] = static_cast<std::byte>(v & 0xffU);
    b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    b[off + 2U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    b[off + 3U] = static_cast<std::byte>((v >> 24U) & 0xffU);
}

void write_u64_le(std::span<std::byte> b, std::size_t off, std::uint64_t v) {
    write_u32_le(b, off, static_cast<std::uint32_t>(v & 0xffffffffULL));
    write_u32_le(b, off + 4U, static_cast<std::uint32_t>(v >> 32U));
}

void test_vnode_event_log_and_kqueue() {
    HostFileMetaStore meta;
    GuestIoEngine io;
    auto kq = io.create_kqueue(false, 0U, 0U);
    expect(kq.error == 0U && kq.object != nullptr, "create_kqueue succeeded");
    if (!kq.object) return;

    std::map<std::int32_t, std::string> open_files{{10, "/work/a.txt"}};
    std::map<std::uint32_t, std::int32_t> exited_children{{777U, (19 << 8)}};

    GuestIoDescriptorBridge bridge{};
    bridge.query_readiness = [&](std::span<DarwinHostServices::HostPollQuery> qs) -> std::uint32_t {
        for (auto& q : qs) {
            q.revents = open_files.count(q.fd) ? kDarwinPollIn : kDarwinPollNval;
        }
        return 0U;
    };
    bridge.query_vnode_events = [&](std::int32_t fd, std::uint64_t since) -> DarwinHostServices::HostVnodeEventResult {
        const auto it = open_files.find(fd);
        if (it == open_files.end()) return {0U, 0ULL, true, kDarwinErrnoEbadf};
        const auto [notes, latest] = meta.query_vnode_events(it->second, since);
        return {notes, latest, false, 0U};
    };
    bridge.peek_child_exit = [&](std::uint32_t pid) -> DarwinHostServices::HostChildWaitResult {
        const auto it = exited_children.find(pid);
        if (it == exited_children.end()) return {0U, 0, kDarwinErrnoEsrch};
        return {pid, it->second, 0U};
    };

    // Pre-existing write before EV_ADD must NOT fire retroactively.
    meta.record_vnode_event("/work/a.txt", kDarwinNoteWrite);

    DarwinHostServices::DarwinKevent add_vnode{};
    add_vnode.ident = 10U;
    add_vnode.filter = kDarwinEvfiltVnode;
    add_vnode.flags = kDarwinEvAdd | kDarwinEvEnable | kDarwinEvClear;
    add_vnode.fflags = kDarwinNoteWrite | kDarwinNoteExtend | kDarwinNoteAttrib | kDarwinNoteRename | kDarwinNoteDelete;
    std::array<DarwinHostServices::DarwinKevent, 4> out{};

    auto r0 = io.poll_kqueue(*kq.object, std::span{&add_vnode, 1U}, out, 0ULL, 0U, bridge);
    expect(r0 && r0.event_count == 0U, "EVFILT_VNODE does not fire pre-existing events");

    // Mutate file: write + extend + attrib.
    meta.record_vnode_event("/work/a.txt", kDarwinNoteWrite | kDarwinNoteExtend);
    meta.record_vnode_event("/work/a.txt", kDarwinNoteAttrib);
    auto r1 = io.poll_kqueue(*kq.object, {}, out, 0ULL, 0U, bridge);
    expect(r1 && r1.event_count == 1U &&
           out[0].filter == kDarwinEvfiltVnode &&
           out[0].fflags == (kDarwinNoteWrite | kDarwinNoteExtend | kDarwinNoteAttrib),
           "EVFILT_VNODE delivered WRITE|EXTEND|ATTRIB");

    // EV_CLEAR edge-triggered: immediate re-poll sees 0 events.
    auto r2 = io.poll_kqueue(*kq.object, {}, out, 0ULL, 0U, bridge);
    expect(r2 && r2.event_count == 0U, "EVFILT_VNODE cleared after EV_CLEAR delivery");

    // Rename moves event log and records NOTE_RENAME.
    meta.move_path("/work/a.txt", "/work/b.txt", false);
    open_files[10] = "/work/b.txt";
    auto r3 = io.poll_kqueue(*kq.object, {}, out, 0ULL, 0U, bridge);
    expect(r3 && r3.event_count == 1U && (out[0].fflags & kDarwinNoteRename) != 0U,
           "EVFILT_VNODE observed NOTE_RENAME across move_path");

    // Unlink detaches open fd key with NOTE_DELETE.
    const std::uint64_t ofd = meta.allocate_ofd_id();
    meta.detach_unlinked_xattrs("/work/b.txt", ofd);
    open_files[10] = HostFileMetaStore::unlinked_ofd_key(ofd);
    auto r4 = io.poll_kqueue(*kq.object, {}, out, 0ULL, 0U, bridge);
    expect(r4 && r4.event_count == 1U && (out[0].fflags & kDarwinNoteDelete) != 0U,
           "EVFILT_VNODE observed NOTE_DELETE on detached unlinked fd");

    // EVFILT_PROC: unknown PID fails with ESRCH receipt; exited PID 777 fires NOTE_EXIT|NOTE_EXITSTATUS once.
    DarwinHostServices::DarwinKevent add_bad_proc{};
    add_bad_proc.ident = 9999U;
    add_bad_proc.filter = kDarwinEvfiltProc;
    add_bad_proc.flags = kDarwinEvAdd | kDarwinEvReceipt;
    add_bad_proc.fflags = kDarwinNoteExit | kDarwinNoteExitStatus;
    auto rp_bad = io.poll_kqueue(*kq.object, std::span{&add_bad_proc, 1U}, out, 0ULL, 0U, bridge);
    expect(rp_bad && rp_bad.event_count == 1U &&
           (out[0].flags & kDarwinEvError) != 0U && out[0].data == static_cast<std::int64_t>(kDarwinErrnoEsrch),
           "EVFILT_PROC unknown PID reports ESRCH");

    DarwinHostServices::DarwinKevent add_proc{};
    add_proc.ident = 777U;
    add_proc.filter = kDarwinEvfiltProc;
    add_proc.flags = kDarwinEvAdd | kDarwinEvEnable;
    add_proc.fflags = kDarwinNoteExit | kDarwinNoteExitStatus;
    auto rp = io.poll_kqueue(*kq.object, std::span{&add_proc, 1U}, out, 0ULL, 0U, bridge);
    expect(rp && rp.event_count == 1U &&
           out[0].filter == kDarwinEvfiltProc &&
           out[0].fflags == (kDarwinNoteExit | kDarwinNoteExitStatus) &&
           out[0].data == (19 << 8),
           "EVFILT_PROC delivered NOTE_EXIT|NOTE_EXITSTATUS with exit code 19");

    // Auto-oneshot: second poll returns 0 events.
    auto rp2 = io.poll_kqueue(*kq.object, {}, out, 0ULL, 0U, bridge);
    expect(rp2 && rp2.event_count == 0U, "EVFILT_PROC auto-removed after firing once");
}

class WorkqWaitidHost final : public DarwinHostServices {
public:
    HostFileMetaStore meta;
    std::map<std::int32_t, std::string> fds{{5, "/work/wq.txt"}};
    std::vector<std::pair<std::uint32_t, std::int32_t>> children{
        {301U, (42 << 8)},
        {302U, 9}, // killed by SIGKILL
    };

    HostWriteResult write(std::int32_t, std::span<const std::byte> data) override {
        return {data.size(), 0U};
    }

    HostVnodeEventResult query_vnode_events(std::int32_t fd, std::uint64_t since) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {0U, 0ULL, true, kDarwinErrnoEbadf};
        const auto [notes, latest] = meta.query_vnode_events(it->second, since);
        return {notes, latest, false, 0U};
    }

    HostChildWaitResult wait_child(std::int32_t pid, std::uint32_t options) override {
        const bool nowait = (options & 0x20U) != 0U;
        for (auto it = children.begin(); it != children.end(); ++it) {
            if (pid == -1 || pid == 0 || static_cast<std::uint32_t>(pid) == it->first) {
                const auto found = *it;
                if (!nowait) children.erase(it);
                return {found.first, found.second, 0U};
            }
        }
        return {0U, 0, kDarwinErrnoEchild};
    }
};

void test_workq_vnode_and_waitid_syscalls() {
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(0x100000ULL, 0x10000ULL, Protection::read | Protection::write)), "map vm");
    WorkqWaitidHost host;
    MachContext mach;
    mach.workqueue().open = true;

    const auto call = [&](CpuState& st, std::uint64_t num) {
        st.x[16] = num;
        const ExecutionResult exec{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
        return dispatch_darwin_syscall(st, vm, exec, host, mach);
    };

    // Register EVFILT_VNODE on workqueue via kevent_qos (#374).
    std::array<std::byte, 72> chg{};
    write_u64_le(chg, 0U, 5U); // ident = fd 5
    const std::uint32_t kind = static_cast<std::uint32_t>(GuestWorkqueue::vnode_filter) |
                               (static_cast<std::uint32_t>(kDarwinEvAdd | kDarwinEvEnable | kDarwinEvClear) << 16U);
    write_u32_le(chg, 8U, kind);
    write_u32_le(chg, 24U, kDarwinNoteWrite | kDarwinNoteAttrib);
    expect(static_cast<bool>(vm.write(0x100000ULL, chg)), "write kevent_qos change");

    CpuState st{};
    st.x[0] = static_cast<std::uint64_t>(-1);
    st.x[1] = 0x100000ULL;
    st.x[2] = 1U;
    st.x[3] = 0x100100ULL;
    st.x[4] = 1U;
    st.x[7] = 0x21U; // KEVENT_FLAG_WORKQ | KEVENT_FLAG_IMMEDIATE
    expect(static_cast<bool>(call(st, kDarwinSysKeventQos)) && (st.pstate & kA64PstateCarry) == 0U && st.x[0] == 0U,
           "kevent_qos EVFILT_VNODE registered quietly");

    // Mutate file and poll kevent_qos -> receives NOTE_WRITE | NOTE_ATTRIB.
    host.meta.record_vnode_event("/work/wq.txt", kDarwinNoteWrite | kDarwinNoteAttrib);
    st = {};
    st.x[0] = static_cast<std::uint64_t>(-1);
    st.x[3] = 0x100100ULL;
    st.x[4] = 1U;
    st.x[7] = 0x21U;
    expect(static_cast<bool>(call(st, kDarwinSysKeventQos)) && (st.pstate & kA64PstateCarry) == 0U && st.x[0] == 1U,
           "kevent_qos EVFILT_VNODE fired 1 event");
    std::array<std::byte, 72> ev{};
    expect(static_cast<bool>(vm.read(0x100100ULL, ev)) &&
           read_u32_le(ev, 24U) == (kDarwinNoteWrite | kDarwinNoteAttrib),
           "kevent_qos EVFILT_VNODE fflags == NOTE_WRITE|NOTE_ATTRIB");

    // waitid(P_PID, 301, &si, WEXITED | WNOWAIT) peeks without reaping.
    st = {};
    st.x[0] = 1U;          // P_PID
    st.x[1] = 301U;
    st.x[2] = 0x100200ULL; // siginfo_t
    st.x[3] = 0x24U;       // WEXITED | WNOWAIT
    expect(static_cast<bool>(call(st, kDarwinSysWaitid)) && (st.pstate & kA64PstateCarry) == 0U && st.x[0] == 0U,
           "waitid(P_PID, WNOWAIT) succeeded");
    std::array<std::byte, 104> si{};
    expect(static_cast<bool>(vm.read(0x100200ULL, si)) &&
           read_u32_le(si, 0U) == 20U &&   // SIGCHLD
           read_u32_le(si, 8U) == 1U &&    // CLD_EXITED
           read_u32_le(si, 12U) == 301U && // si_pid
           read_u32_le(si, 16U) == kDarwinSyntheticUserId &&
           read_u32_le(si, 20U) == 42U,    // si_status = exit code 42
           "waitid siginfo_t matches CLD_EXITED pid=301 status=42");
    expect(host.children.size() == 2U, "WNOWAIT preserved child in table");

    // Now reap 301 via waitid_nocancel without WNOWAIT.
    st = {};
    st.x[0] = 1U;
    st.x[1] = 301U;
    st.x[2] = 0x100200ULL;
    st.x[3] = 0x04U; // WEXITED
    expect(static_cast<bool>(call(st, kDarwinSysWaitidNocancel)) && (st.pstate & kA64PstateCarry) == 0U,
           "waitid_nocancel reaped pid=301");
    expect(host.children.size() == 1U, "reaped pid=301 removed");

    // Reap 302 (killed by SIGKILL=9) via P_ALL -> CLD_KILLED (2), si_status = 9.
    st = {};
    st.x[0] = 0U; // P_ALL
    st.x[1] = 0U;
    st.x[2] = 0x100200ULL;
    st.x[3] = 0x04U;
    expect(static_cast<bool>(call(st, kDarwinSysWaitid)) && (st.pstate & kA64PstateCarry) == 0U,
           "waitid(P_ALL) reaped signaled child 302");
    expect(static_cast<bool>(vm.read(0x100200ULL, si)) &&
           read_u32_le(si, 8U) == 2U &&    // CLD_KILLED
           read_u32_le(si, 12U) == 302U &&
           read_u32_le(si, 20U) == 9U,     // SIGKILL
           "waitid siginfo_t matches CLD_KILLED pid=302 signal=9");

    // Subsequent waitid returns ECHILD.
    st = {};
    st.x[0] = 0U;
    st.x[2] = 0x100200ULL;
    st.x[3] = 0x04U;
    expect(static_cast<bool>(call(st, kDarwinSysWaitid)) &&
           (st.pstate & kA64PstateCarry) != 0U && st.x[0] == kDarwinErrnoEchild,
           "waitid with no children returns ECHILD");
}

} // namespace

int main() {
    test_vnode_event_log_and_kqueue();
    test_workq_vnode_and_waitid_syscalls();
    if (g_failures != 0) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "kqueue vnode/proc and waitid tests passed\n";
    return 0;
}
