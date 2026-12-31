#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/guest_threads.hpp"
#include "macosarm/mach_trap.hpp"
#include "macosarm/posix_shm.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_posix_sem_and_proc_info failed: " << msg << '\n';
    return 1;
}

std::uint32_t read_u32(std::span<const std::byte> in, std::size_t off) {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4U; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(in[off + i])) << (i * 8U);
    }
    return v;
}

std::uint64_t read_u64(std::span<const std::byte> in, std::size_t off) {
    return static_cast<std::uint64_t>(read_u32(in, off)) |
           (static_cast<std::uint64_t>(read_u32(in, off + 4U)) << 32U);
}

class MockSemProcHost final : public DarwinHostServices {
public:
    std::vector<HostChildExit> children;
    std::span<const HostChildExit> unreaped_children() const noexcept override { return children; }
    PosixShmRegistry shm;
    struct OpenSem {
        std::shared_ptr<PosixSemState> state;
        std::uint32_t refs{1U};
    };
    std::unordered_map<std::uint64_t, OpenSem> sems;
    std::uint64_t next_handle{0x2000ULL};
    std::string cwd{"/workspace"};

    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }

    HostPosixSemOpenResult open_posix_sem(
        std::string_view name, std::uint32_t flags, std::uint32_t, std::uint32_t value) override {
        const auto res = shm.semaphores().open_semaphore(name, flags, value);
        if (res.error != 0U) return {0U, 0U, res.error};
        for (auto& [h, e] : sems) {
            if (e.state->id == res.state->id) {
                ++e.refs;
                return {h, e.state->id, 0U};
            }
        }
        const std::uint64_t h = next_handle++;
        const std::uint64_t id = res.state->id;
        sems.emplace(h, OpenSem{res.state, 1U});
        return {h, id, 0U};
    }

    HostPathOperationResult close_posix_sem(std::uint64_t handle) override {
        const auto it = sems.find(handle);
        if (it == sems.end()) return {kDarwinErrnoEinval};
        if (it->second.refs > 1U) --it->second.refs;
        else sems.erase(it);
        return {0U};
    }

    HostPathOperationResult unlink_posix_sem(std::string_view name) override {
        return {shm.semaphores().unlink_semaphore(name)};
    }

    HostPosixSemOpResult trywait_posix_sem(std::uint64_t handle) override {
        const auto it = sems.find(handle);
        if (it == sems.end()) return {0U, false, kDarwinErrnoEinval};
        auto& st = *it->second.state;
        if (st.value > 0U) {
            --st.value;
            return {st.id, true, 0U};
        }
        return {st.id, false, kDarwinErrnoEagain};
    }

    std::optional<std::uint64_t> resolve_posix_sem_id(std::uint64_t handle) override {
        const auto it = sems.find(handle);
        return it == sems.end() ? std::nullopt : std::optional<std::uint64_t>{it->second.state->id};
    }

    HostPosixSemOpResult post_posix_sem(std::uint64_t handle, bool consumed) override {
        const auto it = sems.find(handle);
        if (it == sems.end()) return {0U, false, kDarwinErrnoEinval};
        auto& st = *it->second.state;
        if (!consumed) {
            if (st.value >= PosixSemRegistry::kSemValueMax) return {st.id, false, kDarwinErrnoEoverflow};
            ++st.value;
        }
        return {st.id, true, 0U};
    }

    std::string current_working_directory() override { return cwd; }

    HostStatResult path_status(std::string_view path) override {
        HostStatResult r{};
        r.status.mode = static_cast<std::uint16_t>(kDarwinModeDirectory | 0755U);
        r.status.inode = (path == "/") ? 2U : 42U;
        return r;
    }

    std::vector<HostProcFdEntry> list_open_descriptors() override {
        return {{0, 1U}, {3, 1U}, {4, 6U}, {5, 2U}};
    }

    HostProcFdVnodeInfo describe_descriptor_vnode(std::int32_t fd) override {
        if (fd != 3) return {0U, 0, 0U, {}, {}, kDarwinErrnoEbadf};
        HostProcFdVnodeInfo info{};
        info.open_flags = kDarwinOpenReadWrite;
        info.offset = 17;
        info.status.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0644U);
        info.status.size = 100;
        info.status.inode = 777U;
        info.path = "/workspace/demo.txt";
        return info;
    }
};

SyscallDispatchResult run_sys(
    CpuState& st, GuestAddressSpace& vm, DarwinHostServices& host, MachContext& mach,
    std::uint64_t num, const MachThreadIdentity& caller, bool coop = true) {
    st.x[16] = num;
    st.pstate = 0U;
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    return dispatch_darwin_syscall(st, vm, exec, host, mach, &caller, coop);
}

int check_process_list() {
    MockSemProcHost host;
    GuestAddressSpace vm;
    MachContext mach;
    mach.set_parent_process_id(707);
    mach.set_process_group_id(809);
    mach.set_process_priority(-3);
    const auto me = mach.process_id();
    const auto main = mach.main_thread_identity();
    constexpr std::uint64_t buffer = 0x100000;
    if (!vm.map(buffer, vm.kPageSize, Protection::read | Protection::write)) return fail("map process list");
    host.children = {{1101, 809, 800, 0x1b00, 0x6712341bU, 7}, {1102, 900, 900, 15}};
    host.children[0].uuid[4] = 0x55;
    std::memcpy(host.children[0].name.data(), "child", 6);
    const auto query = [&](unsigned call, unsigned pid, unsigned flavor, std::uint64_t arg, std::uint64_t addr,
                           unsigned size, int expected, unsigned flags = 0, std::uint64_t ext = 0) {
        CpuState st{};
        st.x[0] = call;
        st.x[1] = pid;
        st.x[2] = flavor;
        const auto index = flags ? 5 : 3;
        st.x[3] = flags;
        st.x[4] = ext;
        st.x[index] = arg;
        st.x[index + 1] = addr;
        st.x[index + 2] = size;
        return run_sys(st, vm, host, mach, flags ? kDarwinSysProcInfoExtendedId : kDarwinSysProcInfo, main) &&
               ((st.pstate & kA64PstateCarry) != 0) == (expected < 0) &&
               st.x[0] == static_cast<unsigned>(expected < 0 ? -expected : expected);
    };
    const auto list = [&](unsigned type, unsigned value, unsigned size, std::initializer_list<unsigned> expected) {
        std::array<std::byte, 16> bytes{};
        bytes.fill(std::byte{0x71});
        if (!vm.write(buffer, bytes) || !query(1, type, value, 0, buffer, size, static_cast<int>(expected.size()) * 4) ||
            !vm.read(buffer, bytes)) return false;
        std::size_t used = 0;
        for (auto pid : expected) {
            if (read_u32(bytes, used) != pid) return false;
            used += 4;
        }
        for (; used < bytes.size(); ++used) if (bytes[used] != std::byte{0x71}) return false;
        return true;
    };
    if (!query(1, 1, 0, 0, 0, 0, 92) || !query(1, 6, 0, 0, 0, 0, 92) ||
        !query(1, 1, 0, 0, buffer, 3, -12) || !query(1, 1, 0, 0, buffer + vm.kPageSize - 4, 8, -14)) {
        return fail("listpids estimate, short buffer and failed copyout");
    }
    if (!list(1, 0, 16, {me, 1101, 1102}) || !list(1, 0, 11, {me, 1101}) ||
        !list(2, 809, 16, {me, 1101}) || !list(2, 900, 16, {1102}) || !list(2, me, 16, {}) ||
        !list(6, me, 7, {1101}) || !list(6, me, 16, {1101, 1102}) || !list(6, 707, 16, {me}) ||
        !list(6, 1, 16, {}) || !list(7, 0, 16, {}) || !list(4, 501, 16, {me, 1101, 1102}) ||
        !list(5, 0, 16, {}) || !list(1, 0, UINT32_MAX, {me, 1101, 1102})) return fail("listpids filters and bounds");

    std::array<std::byte, 192> record{};
    if (!query(2, 1101, 3, 0, buffer, 136, -3) || !query(2, 1101, 4, 1, buffer, 96, -3) ||
        !query(2, 1101, 3, 1, buffer, 135, -12) || !query(2, 1101, 18, 1, buffer, 192, 192, 2, 1101) ||
        !vm.read(buffer, record) || read_u32(record, 4) != 5 || read_u32(record, 8) != 0x12341b00U ||
        read_u32(record, 12) != 1101 || read_u32(record, 16) != me || read_u32(record, 100) != 809 ||
        read_u32(record, 116) != 7 || std::memcmp(record.data() + 64, "child", 6) ||
        record[140] != std::byte{0x55} || read_u64(record, 152) != 1101 || read_u64(record, 160) != me) {
        return fail("unreaped child opt-in, BSD identity, exit status and unique fields");
    }
    std::array<std::byte, 56> unique{};
    if (!query(2, 1101, 17, 1, buffer, 56, 56, 1, 1) || !vm.read(buffer, unique) ||
        std::memcmp(unique.data(), record.data() + 136, unique.size()) ||
        !query(2, 1101, 17, 1, buffer, 56, -3, 2, (1ULL << 32) | 1101) ||
        !query(2, me, 3, 0, buffer, 136, -3, 1, 2) || !query(2, me, 17, 0, buffer, 56, 56) ||
        !vm.read(buffer, unique) || read_u64(unique, 24) != 707 ||
        !query(2, me, 3, 0, buffer, 136, 136) || !vm.read(buffer, record) || read_u32(record, 116) != 0xfffffffdU ||
        !query(2, 1102, 13, 1, buffer, 64, 64) || !vm.read(buffer, record) || read_u32(record, 0) != 1102 ||
        read_u32(record, 4) != me || read_u32(record, 8) != 900 || read_u32(record, 12) != 5 ||
        !query(2, 1102, 3, 1, buffer, 136, 136) || !vm.read(buffer, record) || read_u32(record, 8) != 15) {
        return fail("libproc ID comparison, short records and signal status");
    }
    host.children.clear();
    if (!list(6, me, 16, {}) || !query(2, 1101, 3, 1, buffer, 136, -3)) return fail("reaped child still visible");
    return 0;
}

} // namespace

int main() {
    if (check_process_list()) return 1;
    MockSemProcHost host;
    GuestAddressSpace vm;
    MachContext mach;
    mach.set_executable_path("/usr/bin/demo_app");
    const std::uint64_t scratch = 0x100000ULL;
    if (!vm.map(scratch, 0x8000U, Protection::read | Protection::write)) return fail("map scratch");
    const std::uint64_t code_base = 0x200000ULL;
    if (!vm.map(code_base, 0x4000U, Protection::read | Protection::execute)) return fail("map code");
    std::array<std::byte, 4> nop{std::byte{0x1f}, std::byte{0x20}, std::byte{0x03}, std::byte{0xd5}};
    if (!vm.load_bytes(code_base, nop)) return fail("load nop");
    if (!vm.map(0x210000ULL, 0x4000U, Protection::read | Protection::write)) return fail("map stack");

    GuestThreadGroup group(vm, mach, 1000000ULL);
    CpuState main_cpu{};
    main_cpu.pc = code_base;
    main_cpu.sp = 0x213000ULL;
    if (!group.add_main(main_cpu)) return fail("add_main");
    CpuState worker_cpu{};
    worker_cpu.pc = code_base;
    const auto worker_add = group.add_owned_worker(worker_cpu, 0x4000U);
    if (!worker_add) return fail("add_worker");
    const auto main_id = mach.main_thread_identity();
    const auto worker_id = group.find(worker_add.thread_id)->identity;

    // 1. POSIX named semaphores: open, EEXIST, dedup, trywait, blocking wait + FIFO post, unlink, close
    {
        const std::string sname = "/unit_sem";
        if (!vm.write(scratch, std::as_bytes(std::span{sname.c_str(), sname.size() + 1U}))) return fail("write sname");

        CpuState st{};
        st.x[0] = scratch;
        st.x[1] = kDarwinOpenCreate | kDarwinOpenExclusive;
        st.x[2] = 0644U;
        st.x[3] = 0U; // initial value 0
        if (!run_sys(st, vm, host, mach, kDarwinSysSemOpen, main_id) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("sem_open create");
        }
        const std::uint64_t handle = st.x[0];
        if (handle == 0U) return fail("sem_open zero handle");

        // Duplicate O_CREAT | O_EXCL -> EEXIST
        st = {};
        st.x[0] = scratch;
        st.x[1] = kDarwinOpenCreate | kDarwinOpenExclusive;
        st.x[2] = 0644U;
        st.x[3] = 0U;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemOpen, main_id) ||
            (st.pstate & kA64PstateCarry) == 0U || st.x[0] != kDarwinErrnoEexist) {
            return fail("sem_open EEXIST");
        }

        // trywait on 0 -> EAGAIN
        st = {};
        st.x[0] = handle;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemTrywait, main_id) ||
            (st.pstate & kA64PstateCarry) == 0U || st.x[0] != kDarwinErrnoEagain) {
            return fail("sem_trywait EAGAIN");
        }

        // Cooperative sem_wait on worker -> blocks
        st = {};
        st.x[0] = handle;
        st.pc = code_base + 4U;
        const auto wait_res = run_sys(st, vm, host, mach, kDarwinSysSemWait, worker_id, true);
        if (!wait_res || wait_res.action != SyscallAction::block_thread) return fail("sem_wait did not block");
        if (!mach.wait_continuation(worker_id)) return fail("worker wait continuation missing");

        // sem_post from main -> wakes worker directly (count remains 0!)
        st = {};
        st.x[0] = handle;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemPost, main_id) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("sem_post wake");
        }
        const auto done = mach.take_wait_completion(worker_id, &vm);
        if (!done || !done->result || *done->result != 0U) return fail("worker not woken with 0");

        // Count stayed 0 because token transferred directly to waiter
        st = {};
        st.x[0] = handle;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemTrywait, main_id) ||
            (st.pstate & kA64PstateCarry) == 0U || st.x[0] != kDarwinErrnoEagain) {
            return fail("sem count should be 0 after direct wakeup");
        }

        // Unlink while open -> still usable, then close -> ENOENT on reopen
        st = {};
        st.x[0] = scratch;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemUnlink, main_id) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("sem_unlink");
        }
        st = {};
        st.x[0] = handle;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemPost, main_id) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("sem_post after unlink");
        }
        st = {};
        st.x[0] = handle;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemTrywait, main_id) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("sem_trywait after unlink");
        }
        st = {};
        st.x[0] = handle;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemClose, main_id) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("sem_close");
        }
        // Double close -> EINVAL
        st = {};
        st.x[0] = handle;
        if (!run_sys(st, vm, host, mach, kDarwinSysSemClose, main_id) ||
            (st.pstate & kA64PstateCarry) == 0U || st.x[0] != kDarwinErrnoEinval) {
            return fail("sem_close double EINVAL");
        }
    }

    // 2. Expanded proc_info (#336)
    {
        const std::uint64_t out_addr = scratch + 0x1000U;

        // PROC_INFO_CALL_LISTPIDS (callnum=1, type=PROC_ALL_PIDS=1)
        CpuState st{};
        st.x[0] = 1U;
        st.x[1] = 1U;
        st.x[2] = 0U;
        st.x[3] = 0U;
        st.x[4] = out_addr;
        st.x[5] = 32U;
        if (!run_sys(st, vm, host, mach, kDarwinSysProcInfo, main_id) || st.x[0] != 4U) return fail("LISTPIDS");
        std::array<std::byte, 4> pbuf{};
        if (!vm.read(out_addr, pbuf) || read_u32(pbuf, 0U) != mach.process_id()) return fail("LISTPIDS value");

        // PROC_PIDLISTFDS (callnum=2, flavor=1)
        st = {};
        st.x[0] = 2U;
        st.x[1] = mach.process_id();
        st.x[2] = 1U;
        st.x[4] = out_addr;
        st.x[5] = 64U;
        if (!run_sys(st, vm, host, mach, kDarwinSysProcInfo, main_id) || st.x[0] != 32U) return fail("PIDLISTFDS");
        std::array<std::byte, 32> fds{};
        if (!vm.read(out_addr, fds) || read_u32(fds, 16U) != 4U || read_u32(fds, 20U) != 6U) return fail("PIDLISTFDS entry");

        // PROC_PIDTASKINFO (flavor=4) & PROC_PIDTASKALLINFO (flavor=2)
        const auto sibling = vm.clone();
        if (!vm.write(out_addr, fds) || !vm.page_events().cow_faults || sibling.page_events().faults()) {
            return fail("prepare COW proc_info counters");
        }
        st = {};
        st.x[0] = 2U;
        st.x[1] = mach.process_id();
        st.x[2] = 4U;
        st.x[4] = out_addr;
        st.x[5] = 96U;
        if (!run_sys(st, vm, host, mach, kDarwinSysProcInfo, main_id) || st.x[0] != 96U) return fail("PIDTASKINFO");
        std::array<std::byte, 96> ti{};
        if (!vm.read(out_addr, ti) || read_u64(ti, 0U) != vm.virtual_bytes() || read_u64(ti, 8U) != vm.resident_bytes() ||
            read_u64(ti, 8U) >= read_u64(ti, 0U) || read_u32(ti, 52U) != vm.page_events().faults() ||
            read_u32(ti, 56U) || read_u32(ti, 60U) != vm.page_events().cow_faults ||
            read_u32(ti, 84U) != 2U) return fail("PIDTASKINFO fields");

        st = {};
        st.x[0] = 2U;
        st.x[1] = mach.process_id();
        st.x[2] = 2U;
        st.x[4] = out_addr;
        st.x[5] = 232U;
        if (!run_sys(st, vm, host, mach, kDarwinSysProcInfo, main_id) || st.x[0] != 232U) return fail("PIDTASKALLINFO");
        std::array<std::byte, 232> tai{};
        if (!vm.read(out_addr, tai) || read_u32(tai, 12U) != mach.process_id() || read_u32(tai, 136U + 84U) != 2U ||
            read_u64(tai, 136U) != read_u64(ti, 0U) || read_u64(tai, 144U) != read_u64(ti, 8U) ||
            read_u32(tai, 136U + 52U) != read_u32(ti, 52U) || read_u32(tai, 136U + 60U) != read_u32(ti, 60U)) {
            return fail("PIDTASKALLINFO fields");
        }

        // PROC_PIDLISTTHREADS (flavor=6)
        st = {};
        st.x[0] = 2U;
        st.x[1] = mach.process_id();
        st.x[2] = 6U;
        st.x[4] = out_addr;
        st.x[5] = 64U;
        if (!run_sys(st, vm, host, mach, kDarwinSysProcInfo, main_id) || st.x[0] != 16U) return fail("PIDLISTTHREADS");
        std::array<std::byte, 16> tids{};
        if (!vm.read(out_addr, tids) || read_u64(tids, 0U) != main_id.thread_id || read_u64(tids, 8U) != worker_id.thread_id) {
            return fail("PIDLISTTHREADS ids");
        }

        // PROC_PIDVNODEPATHINFO (flavor=9)
        st = {};
        st.x[0] = 2U;
        st.x[1] = mach.process_id();
        st.x[2] = 9U;
        st.x[4] = out_addr;
        st.x[5] = 2352U;
        if (!run_sys(st, vm, host, mach, kDarwinSysProcInfo, main_id) || st.x[0] != 2352U) return fail("PIDVNODEPATHINFO");
        std::vector<std::byte> vpi(2352U);
        if (!vm.read(out_addr, vpi)) return fail("read vpi");
        if (std::strcmp(reinterpret_cast<const char*>(vpi.data() + 0x98U), "/workspace") != 0 ||
            std::strcmp(reinterpret_cast<const char*>(vpi.data() + 1176U + 0x98U), "/") != 0) {
            return fail("PIDVNODEPATHINFO paths");
        }

        // PROC_INFO_CALL_PIDFDINFO (callnum=3, fd=3, flavor=2 PROC_PIDFDVNODEPATHINFO)
        st = {};
        st.x[0] = 3U;
        st.x[1] = mach.process_id();
        st.x[2] = 2U;
        st.x[3] = 3U;
        st.x[4] = out_addr;
        st.x[5] = 1200U;
        if (!run_sys(st, vm, host, mach, kDarwinSysProcInfo, main_id) || st.x[0] != 1200U) return fail("PIDFDVNODEPATHINFO");
        std::vector<std::byte> fvp(1200U);
        if (!vm.read(out_addr, fvp)) return fail("read fvp");
        if (read_u64(fvp, 8U) != 17ULL || read_u64(fvp, 24U + 0x58U) != 100ULL ||
            std::strcmp(reinterpret_cast<const char*>(fvp.data() + 24U + 0x98U), "/workspace/demo.txt") != 0) {
            return fail("PIDFDVNODEPATHINFO fields");
        }
    }

    return 0;
}
