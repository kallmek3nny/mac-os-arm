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
    std::optional<std::uint32_t> full_exit_code;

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
                return {found.first, found.second, 0U, full_exit_code};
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

    const auto wait_for = [&](std::uint32_t pid, std::uint32_t options, std::uint64_t info, std::uint32_t error) {
        CpuState c{};
        c.x[0] = 1;
        c.x[1] = pid;
        c.x[2] = info;
        c.x[3] = options;
        return call(c, kDarwinSysWaitid) && ((c.pstate & kA64PstateCarry) != 0) == (error != 0) && c.x[0] == error;
    };
    std::array<std::byte, 104> sentinel{}, unchanged{};
    sentinel.fill(std::byte{0x73});
    expect(vm.write(0x100200, sentinel) && wait_for(301, 0x09, 0x100200, 0) && wait_for(301, 0x11, 0x100200, 0) &&
           wait_for(301, 1, 0, 0) && vm.read(0x100200, unchanged) && unchanged == sentinel && host.children.size() == 2,
           "waitid WNOHANG without an eligible event leaves siginfo and child untouched");
    expect(wait_for(301, 0x06, 0x100200, kDarwinErrnoEinval) && wait_for(301, 0, 0, kDarwinErrnoEinval) &&
           wait_for(0, 4, 0, kDarwinErrnoEchild) && wait_for(UINT32_MAX, 4, 0, kDarwinErrnoEinval) &&
           wait_for(301, 4, 0x10fffc, kDarwinErrnoEfault) && host.children.size() == 2,
           "waitid validates flags and IDs and never reaps on failed copyout");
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
           read_u32_le(si, 16U) == 0U &&   // XNU zero-initializes the waitid record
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

    for (const auto [ws, options, code, status] : std::array<std::array<unsigned, 4>, 3>{{
             {0x8b, 4, 3, 11}, {(17 << 8) | 0x7f, 8, 5, 17}, {(19 << 8) | 0x7f, 16, 6, 19}}}) {
        host.children.emplace_back(303, static_cast<std::int32_t>(ws));
        expect(wait_for(303, options, 0x100200, 0) && vm.read(0x100200, si) && read_u32_le(si, 8) == code &&
               read_u32_le(si, 20) == status && host.children.empty(), "waitid distinguishes dumped, stopped and continued events");
    }
    host.children.emplace_back(304, 0x12341b00);
    host.full_exit_code = 0x6712341bU;
    expect(wait_for(304, 0x24, 0x100200, 0) && vm.read(0x100200, si) && read_u32_le(si, 20) == 0x6712341bU,
           "waitid reports all 32 exit bits");
    st = {};
    st.x[0] = 0x80000000U;
    expect(call(st, kDarwinSysWait4Nocancel) && (st.pstate & kA64PstateCarry) && st.x[0] == kDarwinErrnoEinval,
           "wait4 rejects INT_MIN without negating it");
    st = {};
    st.x[0] = 304;
    st.x[1] = 0x100200;
    st.x[2] = 0x20;
    expect(call(st, kDarwinSysWait4) && !(st.pstate & kA64PstateCarry) && st.x[0] == 304 && vm.read(0x100200, si) &&
           read_u32_le(si, 0) == 0x1b00 && host.children.empty(), "wait4 returns 16 legacy bits and always consumes an exit");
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
