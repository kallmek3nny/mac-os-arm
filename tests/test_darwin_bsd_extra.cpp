#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

using namespace macosarm;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond << '\n';                           \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

struct ExtraTestHost final : DarwinHostServices {
    struct FdState {
        std::uint64_t guard{};
        std::uint32_t guard_flags{};
        bool guarded{};
        std::string data;
        std::uint32_t mode{0644};
        std::uint32_t uid{kDarwinSyntheticUserId};
        std::uint32_t gid{kDarwinSyntheticGroupId};
        std::uint32_t flags{};
        HostFileTimeUpdate times{};
    };
    std::unordered_map<std::int32_t, FdState> fds;
    std::int32_t next_fd{10};
    std::uint32_t last_spawn_pid{0x20001U};
    std::string last_spawn_path;
    std::vector<std::string> last_spawn_argv;
    bool child_pending{false};
    std::string last_rename_from;
    std::string last_rename_to;
    std::uint32_t last_rename_flags{};
    std::uint32_t path_mode{0644};
    std::uint32_t path_uid{kDarwinSyntheticUserId};
    std::uint32_t path_gid{kDarwinSyntheticGroupId};
    std::uint32_t path_flags{};
    HostFileTimeUpdate path_times{};

    HostSyncResult synchronize_file(std::int32_t fd, bool) override {
        return {fds.find(fd) == fds.end() ? kDarwinErrnoEbadf : 0U};
    }
    HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        if (fds.find(fd) == fds.end()) return {0U, 0U, kDarwinErrnoEbadf};
        return {0U, kDarwinOpenReadWrite, 0U};
    }
    HostWriteResult write(std::int32_t fd, std::span<const std::byte> data) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {0U, kDarwinErrnoEbadf};
        it->second.data.append(reinterpret_cast<const char*>(data.data()), data.size());
        return {data.size(), 0U};
    }
    HostRandomAccessResult random_access_status(std::int32_t fd, bool) override {
        if (fds.find(fd) == fds.end()) return {false, kDarwinErrnoEbadf};
        return {false, 0U};
    }
    HostReadResult read_at(std::int32_t fd, std::span<std::byte> out, std::int64_t offset) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {0U, kDarwinErrnoEbadf};
        if (offset < 0) return {0U, kDarwinErrnoEinval};
        const auto pos = static_cast<std::size_t>(offset);
        if (pos >= it->second.data.size()) return {0U, 0U};
        const std::size_t take = std::min(out.size(), it->second.data.size() - pos);
        for (std::size_t i = 0; i < take; ++i) {
            out[i] = static_cast<std::byte>(static_cast<unsigned char>(it->second.data[pos + i]));
        }
        return {take, 0U};
    }
    HostWriteResult write_at(std::int32_t fd, std::span<const std::byte> data, std::int64_t offset) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {0U, kDarwinErrnoEbadf};
        if (offset < 0) return {0U, kDarwinErrnoEinval};
        const auto pos = static_cast<std::size_t>(offset);
        if (pos + data.size() > it->second.data.size()) {
            it->second.data.resize(pos + data.size(), '\0');
        }
        for (std::size_t i = 0; i < data.size(); ++i) {
            it->second.data[pos + i] = static_cast<char>(std::to_integer<unsigned char>(data[i]));
        }
        return {data.size(), 0U};
    }
    HostOpenResult open_file(std::string_view, std::uint32_t, std::uint32_t mode) override {
        const std::int32_t fd = next_fd++;
        fds[fd] = FdState{0U, 0U, false, {}, mode};
        return {fd, 0U};
    }
    HostCloseResult set_descriptor_guard(std::int32_t fd, std::uint64_t guard,
                                         std::uint32_t guard_flags) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        it->second.guard = guard;
        it->second.guard_flags = guard_flags;
        it->second.guarded = true;
        return {0U};
    }
    HostCloseResult check_descriptor_guard(std::int32_t fd, std::uint64_t guard,
                                           std::uint32_t required_flag) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        if (!it->second.guarded || it->second.guard != guard ||
            (required_flag != 0U && (it->second.guard_flags & required_flag) == 0U)) {
            return {kDarwinErrnoEperm};
        }
        return {0U};
    }
    HostCloseResult close(std::int32_t fd) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        if (it->second.guarded) return {kDarwinErrnoEperm};
        fds.erase(it);
        return {0U};
    }
    HostCloseResult guarded_close(std::int32_t fd, std::uint64_t guard) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        if (!it->second.guarded || it->second.guard != guard) return {kDarwinErrnoEperm};
        fds.erase(it);
        return {0U};
    }
    HostCloseResult change_fd_mode(std::int32_t fd, std::uint32_t mode) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        it->second.mode = mode & 07777U;
        return {0U};
    }
    HostCloseResult change_path_mode(std::int32_t, std::string_view, std::uint32_t mode, std::uint32_t) override {
        path_mode = mode & 07777U;
        return {0U};
    }
    HostCloseResult change_path_owner(std::int32_t, std::string_view, std::uint32_t uid, std::uint32_t gid, std::uint32_t) override {
        if (uid != 0xffffffffU && uid != kDarwinSyntheticUserId) return {kDarwinErrnoEperm};
        if (gid != 0xffffffffU && gid != kDarwinSyntheticGroupId) return {kDarwinErrnoEperm};
        if (uid != 0xffffffffU) path_uid = uid;
        if (gid != 0xffffffffU) path_gid = gid;
        return {0U};
    }
    HostCloseResult change_fd_owner(std::int32_t fd, std::uint32_t uid, std::uint32_t gid) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        if (uid != 0xffffffffU && uid != kDarwinSyntheticUserId) return {kDarwinErrnoEperm};
        if (gid != 0xffffffffU && gid != kDarwinSyntheticGroupId) return {kDarwinErrnoEperm};
        if (uid != 0xffffffffU) it->second.uid = uid;
        if (gid != 0xffffffffU) it->second.gid = gid;
        return {0U};
    }
    HostCloseResult change_path_flags(std::string_view, std::uint32_t flags, bool) override {
        path_flags = flags;
        return {0U};
    }
    HostCloseResult change_fd_flags(std::int32_t fd, std::uint32_t flags) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        it->second.flags = flags;
        return {0U};
    }
    HostStatResult path_status(std::string_view) override {
        HostFileStatus st{};
        st.mode = static_cast<std::uint16_t>(kDarwinModeRegular | path_mode);
        st.user_id = path_uid;
        st.group_id = path_gid;
        st.flags = path_flags;
        return {st, 0U};
    }
    HostStatResult file_status(std::int32_t fd) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {{}, kDarwinErrnoEbadf};
        HostFileStatus st{};
        st.mode = static_cast<std::uint16_t>(kDarwinModeRegular | it->second.mode);
        st.user_id = it->second.uid;
        st.group_id = it->second.gid;
        st.flags = it->second.flags;
        return {st, 0U};
    }
    HostPathOperationResult set_path_times(std::string_view, const HostFileTimeUpdate& upd) override {
        path_times = upd;
        return {0U};
    }
    HostPathOperationResult set_file_times(std::int32_t fd, const HostFileTimeUpdate& upd) override {
        auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        it->second.times = upd;
        return {0U};
    }
    HostPathOperationResult rename_path_at_ex(
        std::int32_t, std::string_view from, std::int32_t, std::string_view to, std::uint32_t flags) override {
        last_rename_from = std::string(from);
        last_rename_to = std::string(to);
        last_rename_flags = flags;
        if ((flags & kDarwinRenameExcl) != 0U && to == "/exists") return {17U}; // EEXIST
        return {0U};
    }
    HostDescriptorPathResult path_by_object_id(std::int32_t fsid0, std::int32_t fsid1, std::uint64_t objid) override {
        if (fsid0 == 1 && fsid1 == 0 && objid == 42U) return {"/resolved/by_inode.txt", 0U};
        return {{}, kDarwinErrnoEnoent};
    }
    HostSpawnResult spawn_process(const HostSpawnRequest& req) override {
        last_spawn_path = req.path;
        last_spawn_argv = req.arguments;
        child_pending = true;
        return {last_spawn_pid, 0U};
    }
    HostChildWaitResult wait_child(std::int32_t pid, std::uint32_t) override {
        if (!child_pending || (pid != -1 && static_cast<std::uint32_t>(pid) != last_spawn_pid)) {
            return {0U, 0, kDarwinErrnoEchild};
        }
        child_pending = false;
        return {last_spawn_pid, 43 << 8, 0U};
    }
    HostChildWaitResult peek_child_exit(std::uint32_t pid) override {
        if (child_pending && pid == last_spawn_pid) return {last_spawn_pid, 43 << 8, 0U};
        return {0U, 0, kDarwinErrnoEsrch};
    }
};

void write_bytes(GuestAddressSpace& vm, std::uint64_t addr, const void* src, std::size_t len) {
    const auto* p = static_cast<const std::byte*>(src);
    if (!vm.write(addr, std::span<const std::byte>(p, len))) std::abort();
}

std::uint32_t read_u32(const GuestAddressSpace& vm, std::uint64_t addr) {
    std::array<std::byte, 4> b{};
    if (!vm.read(addr, b)) std::abort();
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[i])) << (i * 8U);
    return v;
}

std::uint64_t read_u64(const GuestAddressSpace& vm, std::uint64_t addr) {
    std::array<std::byte, 8> b{};
    if (!vm.read(addr, b)) std::abort();
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[i])) << (i * 8U);
    return v;
}

SyscallDispatchResult call_bsd(CpuState& state, GuestAddressSpace& vm, DarwinHostServices& host,
                               MachContext& mach, std::uint64_t number) {
    state.x[16] = number;
    state.pstate = 0;
    const ExecutionResult exec{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    return dispatch_darwin_syscall(state, vm, exec, host, mach);
}

MachTrapDispatchResult call_mach(CpuState& state, GuestAddressSpace& vm, DarwinHostServices& host,
                                 MachContext& mach, std::int64_t trap) {
    state.x[16] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(static_cast<std::int32_t>(trap)));
    const ExecutionResult exec{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    return dispatch_mach_trap(state, vm, exec, mach, nullptr, &host, false);
}

bool has_carry(const CpuState& state) noexcept {
    return (state.pstate & kA64PstateCarry) != 0U;
}

int test_guarded_fds_and_locks() {
    GuestAddressSpace vm;
    CHECK(vm.map(0x100000ULL, 0x10000ULL, Protection::read | Protection::write));
    ExtraTestHost host;
    MachContext mach;

    const char path[] = "/tmp/db.sqlite";
    write_bytes(vm, 0x100000ULL, path, sizeof(path));
    const std::uint64_t guard = 0x1122334455667788ULL;
    const std::uint64_t wrong_guard = 0xdeadbeefcafebabeULL;
    write_bytes(vm, 0x100100ULL, &guard, sizeof(guard));
    write_bytes(vm, 0x100108ULL, &wrong_guard, sizeof(wrong_guard));
    const char payload[] = "SQLite!";
    write_bytes(vm, 0x100200ULL, payload, 7U);

    // guarded_open_np (#441)
    CpuState st{};
    st.x[0] = 0x100000ULL;
    st.x[1] = 0x100100ULL;
    st.x[2] = 0x1U; // GUARD_CLOSE
    st.x[3] = 0x0202U; // O_RDWR | O_CREAT
    st.x[4] = 0644U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGuardedOpenNp));
    CHECK(!has_carry(st));
    const auto fd = static_cast<std::int32_t>(st.x[0]);
    CHECK(fd >= 10);

    // Unguarded close() must fail with EPERM.
    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysClose));
    CHECK(has_carry(st) && st.x[0] == kDarwinErrnoEperm);

    // guarded_write_np with wrong guard fails with EPERM; matching guard succeeds.
    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = 0x100108ULL;
    st.x[2] = 0x100200ULL;
    st.x[3] = 7U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGuardedWriteNp));
    CHECK(has_carry(st) && st.x[0] == kDarwinErrnoEperm);

    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = 0x100100ULL;
    st.x[2] = 0x100200ULL;
    st.x[3] = 7U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGuardedWriteNp));
    CHECK(!has_carry(st) && st.x[0] == 7U && host.fds[fd].data == "SQLite!");

    // guarded_pwrite_np succeeds on a guarded fd even without GUARD_WRITE (SQLite WAL -shm uses 0x0f).
    st = {};
    st.x[0] = 0x100000ULL;
    st.x[1] = 0x100100ULL;
    st.x[2] = 0x0fU; // GUARD_CLOSE | GUARD_DUP | GUARD_SOCKET_IPC | GUARD_FILEPORT (no GUARD_WRITE)
    st.x[3] = 0x0202U;
    st.x[4] = 0644U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGuardedOpenNp) && !has_carry(st));
    const auto wal_fd = static_cast<std::int32_t>(st.x[0]);
    const char wal_byte[] = "W";
    write_bytes(vm, 0x100220ULL, wal_byte, 1U);
    st = {};
    st.x[0] = static_cast<std::uint64_t>(wal_fd);
    st.x[1] = 0x100100ULL;
    st.x[2] = 0x100220ULL;
    st.x[3] = 1U;
    st.x[4] = 4U; // offset 4
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGuardedPwriteNp) && !has_carry(st) && st.x[0] == 1U);
    CHECK(host.fds[wal_fd].data.size() == 5U && host.fds[wal_fd].data[4] == 'W');
    st = {};
    st.x[0] = static_cast<std::uint64_t>(wal_fd);
    st.x[1] = 0x100100ULL;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGuardedCloseNp) && !has_carry(st));

    // pwritev (#541) + preadv (#540) scatter/gather at explicit offset (used by CoreMedia/AVFoundation .mov).
    const char pv1[] = "ftyp";
    const char pv2[] = "qt  ";
    write_bytes(vm, 0x100400ULL, pv1, 4U);
    write_bytes(vm, 0x100410ULL, pv2, 4U);
    std::array<std::uint64_t, 4> iov_w{0x100400ULL, 4ULL, 0x100410ULL, 4ULL};
    write_bytes(vm, 0x100420ULL, iov_w.data(), sizeof(iov_w));
    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = 0x100420ULL;
    st.x[2] = 2U;
    st.x[3] = 4U; // write at offset 4
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysPwritev) && !has_carry(st) && st.x[0] == 8U);
    CHECK(host.fds[fd].data.substr(4, 8) == "ftypqt  ");

    std::array<std::uint64_t, 4> iov_r{0x100440ULL, 4ULL, 0x100450ULL, 4ULL};
    write_bytes(vm, 0x100460ULL, iov_r.data(), sizeof(iov_r));
    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = 0x100460ULL;
    st.x[2] = 2U;
    st.x[3] = 4U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysPreadv) && !has_carry(st) && st.x[0] == 8U);
    std::array<std::byte, 4> rd1{}, rd2{};
    CHECK(vm.read(0x100440ULL, rd1) && vm.read(0x100450ULL, rd2));
    CHECK(std::string(reinterpret_cast<const char*>(rd1.data()), 4U) == "ftyp");
    CHECK(std::string(reinterpret_cast<const char*>(rd2.data()), 4U) == "qt  ");

    // fcntl POSIX / OFD locks & sync flags
    std::array<std::byte, 24> fl{};
    fl[20] = std::byte{3}; // F_WRLCK
    CHECK(vm.write(0x100300ULL, fl));
    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlOfdSetlk);
    st.x[2] = 0x100300ULL;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysFcntl));
    CHECK(!has_carry(st) && st.x[0] == 0U);

    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlOfdGetlk);
    st.x[2] = 0x100300ULL;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysFcntl));
    CHECK(!has_carry(st));
    std::array<std::byte, 24> fl_out{};
    CHECK(vm.read(0x100300ULL, fl_out));
    CHECK(static_cast<std::uint8_t>(fl_out[20]) == 2U); // F_UNLCK

    for (const auto cmd : {kDarwinFcntlFullfsync, kDarwinFcntlBarrierfsync, kDarwinFcntlNocache, kDarwinFcntlSingleWriter}) {
        st = {};
        st.x[0] = static_cast<std::uint64_t>(fd);
        st.x[1] = static_cast<std::uint64_t>(cmd);
        st.x[2] = 1U;
        CHECK(call_bsd(st, vm, host, mach, kDarwinSysFcntl));
        CHECK(!has_carry(st));
    }

    // change_fdguard_np rotates the descriptor guard to the second guard value at 0x100108.
    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = 0x100100ULL;
    st.x[2] = kDarwinGuardClose;
    st.x[3] = 0x100108ULL;
    st.x[4] = kDarwinGuardClose;
    st.x[5] = 0U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysChangeFdguardNp));
    CHECK(!has_carry(st));

    // Old guard must now be rejected by guarded_close_np; rotated guard succeeds.
    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = 0x100100ULL;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGuardedCloseNp));
    CHECK(has_carry(st) && st.x[0] == kDarwinErrnoEperm);

    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = 0x100108ULL;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGuardedCloseNp));
    CHECK(!has_carry(st) && host.fds.empty());
    return 0;
}

int test_misc_bsd_and_spawn() {
    GuestAddressSpace vm;
    CHECK(vm.map(0x200000ULL, 0x10000ULL, Protection::read | Protection::write));
    ExtraTestHost host;
    MachContext mach;
    mach.set_executable_path("/usr/bin/probe");

    // umask
    CpuState st{};
    st.x[0] = 0077U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysUmask));
    CHECK(!has_carry(st) && st.x[0] == 0022U);
    st = {};
    st.x[0] = 0022U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysUmask));
    CHECK(!has_carry(st) && st.x[0] == 0077U);

    // csops
    st = {};
    st.x[0] = mach.process_id();
    st.x[1] = 0U; // CS_OPS_STATUS
    st.x[2] = 0x200000ULL;
    st.x[3] = 4U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysCsops));
    CHECK(!has_carry(st) && (read_u32(vm, 0x200000ULL) & 0x1U) != 0U);

    // csops XML & DER entitlements blobs include allow-jit and allow-vorbis-decode
    st = {};
    st.x[0] = mach.process_id();
    st.x[1] = 7U; // CS_OPS_ENTITLEMENTS_BLOB
    st.x[2] = 0x201000ULL;
    st.x[3] = 512U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysCsops) && !has_carry(st));
    {
        std::array<std::byte, 512> ent{};
        CHECK(vm.read(0x201000ULL, ent));
        CHECK(ent[0] == std::byte{0xfa} && ent[1] == std::byte{0xde} && ent[2] == std::byte{0x71} && ent[3] == std::byte{0x71});
        const std::string xml(reinterpret_cast<const char*>(ent.data() + 8U), 400U);
        CHECK(xml.find("com.apple.security.cs.allow-jit") != std::string::npos);
        CHECK(xml.find("com.apple.coreaudio.allow-vorbis-decode") != std::string::npos);
    }
    st = {};
    st.x[0] = mach.process_id();
    st.x[1] = 16U; // CS_OPS_DER_ENTITLEMENTS_BLOB
    st.x[2] = 0x201400ULL;
    st.x[3] = 256U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysCsops) && !has_carry(st));
    {
        std::array<std::byte, 256> der{};
        CHECK(vm.read(0x201400ULL, der));
        CHECK(der[0] == std::byte{0xfa} && der[1] == std::byte{0xde} && der[2] == std::byte{0x71} && der[3] == std::byte{0x72});
        const std::string raw(reinterpret_cast<const char*>(der.data() + 8U), 120U);
        CHECK(raw.find("com.apple.coreaudio.allow-vorbis-decode") != std::string::npos);
        CHECK(raw.find("com.apple.security.cs.allow-jit") != std::string::npos);
    }

    // gethostuuid (#142)
    st = {};
    st.x[0] = 0ULL; // NULL -> EFAULT
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGethostuuid) && has_carry(st) && st.x[0] == kDarwinErrnoEfault);
    st = {};
    st.x[0] = 0x201800ULL;
    st.x[1] = 0ULL;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGethostuuid) && !has_carry(st) && st.x[0] == 0U);
    std::array<std::byte, 16> uuid1{}, uuid2{};
    CHECK(vm.read(0x201800ULL, uuid1));
    CHECK(uuid1[0] != std::byte{0});
    std::array<std::byte, 16> ts_zero{};
    CHECK(vm.write(0x201820ULL, ts_zero));
    st = {};
    st.x[0] = 0x201840ULL;
    st.x[1] = 0x201820ULL;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGethostuuid) && !has_carry(st));
    CHECK(vm.read(0x201840ULL, uuid2) && uuid1 == uuid2);

    // __mac_syscall (#381): Sandbox check-policy (2) -> 0, container-path (4) -> ENOENT, unknown -> ENOSYS
    const char sb_name[] = "Sandbox";
    const char amfi_name[] = "AMFI";
    write_bytes(vm, 0x201900ULL, sb_name, sizeof(sb_name));
    write_bytes(vm, 0x201920ULL, amfi_name, sizeof(amfi_name));
    st = {};
    st.x[0] = 0x201900ULL;
    st.x[1] = 2U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysMacSyscall) && !has_carry(st) && st.x[0] == 0U);
    st = {};
    st.x[0] = 0x201900ULL;
    st.x[1] = 4U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysMacSyscall) && has_carry(st) && st.x[0] == kDarwinErrnoEnoent);
    st = {};
    st.x[0] = 0x201900ULL;
    st.x[1] = 99U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysMacSyscall) && has_carry(st) && st.x[0] == kDarwinErrnoEnosys);
    st = {};
    st.x[0] = 0x201920ULL;
    st.x[1] = 2U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysMacSyscall) && has_carry(st) && st.x[0] == kDarwinErrnoEnosys);

    // gettid -> ESRCH; csrctl(GET_ACTIVE_CONFIG) -> 0
    st = {};
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGettid));
    CHECK(has_carry(st) && st.x[0] == kDarwinErrnoEsrch);

    st = {};
    st.x[0] = 1U; // CSR_SYSCALL_GET_ACTIVE_CONFIG
    st.x[1] = 0x200010ULL;
    st.x[2] = 4U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysCsrctl));
    CHECK(!has_carry(st) && read_u32(vm, 0x200010ULL) == 0U);

    // getauid, getaudit_addr, audit_session_self
    st = {};
    st.x[0] = 0x200020ULL;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGetauid));
    CHECK(!has_carry(st) && read_u32(vm, 0x200020ULL) == kDarwinSyntheticUserId);

    st = {};
    st.x[0] = 0x200100ULL;
    st.x[1] = 48U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysGetauditAddr));
    CHECK(!has_carry(st) && read_u32(vm, 0x200100ULL) == kDarwinSyntheticUserId);

    st = {};
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysAuditSessionSelf));
    CHECK(!has_carry(st) && st.x[0] == mach.task_self_port());

    // proc_info PROC_PIDPATHINFO (callnum=2, flavor=11; requires bufsize >= 1024)
    st = {};
    st.x[0] = 2U;
    st.x[1] = mach.process_id();
    st.x[2] = 11U; // PROC_PIDPATHINFO
    st.x[4] = 0x200200ULL;
    st.x[5] = 256U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysProcInfo));
    CHECK(has_carry(st) && st.x[0] == kDarwinErrnoEnomem);
    st = {};
    st.x[0] = 2U;
    st.x[1] = mach.process_id();
    st.x[2] = 11U;
    st.x[4] = 0x200200ULL;
    st.x[5] = 1024U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysProcInfo));
    CHECK(!has_carry(st) && st.x[0] == 14U);
    std::array<std::byte, 15> path_out{};
    CHECK(vm.read(0x200200ULL, path_out));
    CHECK(std::string(reinterpret_cast<const char*>(path_out.data())) == "/usr/bin/probe");

    // mmap with VM_MAKE_TAG (0x40000000) + MAP_NORESERVE + PROT_NONE sparse reservation (>256MB)
    st = {};
    st.x[0] = 0U;
    st.x[1] = 1024ULL * 1024ULL * 1024ULL; // 1 GiB PROT_NONE reservation
    st.x[2] = 0U;                          // PROT_NONE
    st.x[3] = kDarwinMapPrivate | kDarwinMapAnonymous | 0x0040U;
    st.x[4] = 0x40000000U;                 // VM_MAKE_TAG(VM_MEMORY_JAVASCRIPT_CORE)
    st.x[5] = 0U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysMmap));
    CHECK(!has_carry(st) && st.x[0] != 0U);

    // posix_spawn + wait4
    const char prog[] = "/usr/bin/uname";
    const char arg1[] = "-m";
    write_bytes(vm, 0x201000ULL, prog, sizeof(prog));
    write_bytes(vm, 0x201020ULL, arg1, sizeof(arg1));
    const std::array<std::uint64_t, 3> argv_ptrs{0x201000ULL, 0x201020ULL, 0ULL};
    const std::array<std::uint64_t, 1> envp_ptrs{0ULL};
    write_bytes(vm, 0x201100ULL, argv_ptrs.data(), sizeof(argv_ptrs));
    write_bytes(vm, 0x201140ULL, envp_ptrs.data(), sizeof(envp_ptrs));

    st = {};
    st.x[0] = 0x201200ULL; // pid_out
    st.x[1] = 0x201000ULL; // path
    st.x[2] = 0U;          // adesc
    st.x[3] = 0x201100ULL; // argv
    st.x[4] = 0x201140ULL; // envp
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysPosixSpawn));
    CHECK(!has_carry(st) && st.x[0] == 0U);
    CHECK(read_u32(vm, 0x201200ULL) == host.last_spawn_pid);
    CHECK(host.last_spawn_path == "/usr/bin/uname" && host.last_spawn_argv.size() == 2U);

    st = {};
    st.x[0] = host.last_spawn_pid;
    st.x[1] = 0x201204ULL;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysWait4));
    CHECK(!has_carry(st) && st.x[0] == host.last_spawn_pid);
    CHECK(read_u32(vm, 0x201204ULL) == (43U << 8U));
    return 0;
}

int test_new_mach_traps_and_rpcs() {
    GuestAddressSpace vm;
    CHECK(vm.map(0x300000ULL, 0x10000ULL, Protection::read | Protection::write));
    ExtraTestHost host;
    MachContext mach;

    // 1) swtch_pri / swtch / thread_switch traps (-59, -60, -61)
    for (const auto trap : {kMachTrapSwtchPri, kMachTrapSwtch, kMachTrapThreadSwitch}) {
        CpuState st{};
        CHECK(call_mach(st, vm, host, mach, trap) && st.x[0] == 0U);
    }

    // 2) mach_port_guard (-41) and mach_port_unguard (-42)
    const auto port = mach.allocate_port(kMachPortRightReceive);
    CHECK(port);
    constexpr std::uint64_t kGuard = 0xaabbccddeeff0011ULL;
    {
        CpuState st{};
        st.x[0] = mach.task_self_port();
        st.x[1] = port.value;
        st.x[2] = kGuard;
        st.x[3] = 1U; // strict
        CHECK(call_mach(st, vm, host, mach, kMachTrapPortGuard) && st.x[0] == kMachKernSuccess);
        // Double guard fails, wrong unguard fails, right unguard succeeds.
        st.x[0] = mach.task_self_port();
        CHECK(call_mach(st, vm, host, mach, kMachTrapPortGuard) && st.x[0] == kMachKernInvalidArgument);

        st.x[0] = mach.task_self_port();
        st.x[2] = kGuard ^ 1ULL;
        CHECK(call_mach(st, vm, host, mach, kMachTrapPortUnguard) && st.x[0] == kMachKernInvalidArgument);

        st.x[0] = mach.task_self_port();
        st.x[2] = kGuard;
        CHECK(call_mach(st, vm, host, mach, kMachTrapPortUnguard) && st.x[0] == kMachKernSuccess);
    }

    // 3) VM_FLAGS_PURGABLE + mach_vm_purgable_control (-11) + mach_vm_protect(set_maximum=TRUE)
    {
        CpuState st{};
        st.x[0] = mach.task_self_port();
        st.x[1] = 0x300000ULL;
        st.x[2] = GuestAddressSpace::kPageSize;
        st.x[3] = kMachVmFlagsAnywhere | kMachVmFlagsPurgable;
        CHECK(call_mach(st, vm, host, mach, kMachTrapVmAllocate) && st.x[0] == kMachKernSuccess);
        const std::uint64_t addr = read_u64(vm, 0x300000ULL);
        CHECK(addr != 0U);

        const std::uint32_t volatile_state = 1U;
        write_bytes(vm, 0x300010ULL, &volatile_state, 4U);
        st = {};
        st.x[0] = mach.task_self_port();
        st.x[1] = addr;
        st.x[2] = 0U; // VM_PURGABLE_SET_STATE
        st.x[3] = 0x300010ULL;
        CHECK(call_mach(st, vm, host, mach, kMachTrapVmPurgableControl) && st.x[0] == kMachKernSuccess);
        CHECK(read_u32(vm, 0x300010ULL) == 0U); // previous was NONVOLATILE

        // Permanent freeze via set_maximum = TRUE to VM_PROT_READ
        st = {};
        st.x[0] = mach.task_self_port();
        st.x[1] = addr;
        st.x[2] = GuestAddressSpace::kPageSize;
        st.x[3] = 1U; // set_maximum = TRUE
        st.x[4] = kMachVmProtRead;
        CHECK(call_mach(st, vm, host, mach, kMachTrapVmProtect) && st.x[0] == kMachKernSuccess);
        // Attempting to re-enable write via BSD mprotect or protect_range must fail!
        CHECK(vm.protect_range(addr, GuestAddressSpace::kPageSize, Protection::read | Protection::write).error == VmError::protection);
        st = {};
        st.x[0] = addr;
        st.x[1] = GuestAddressSpace::kPageSize;
        st.x[2] = kMachVmProtRead | kMachVmProtWrite;
        CHECK(call_bsd(st, vm, host, mach, kDarwinSysMprotect));
        CHECK(has_carry(st) && st.x[0] == kDarwinErrnoEacces);
    }

    // 4) task_info(TASK_DYLD_INFO = 17) via MIG 3405
    {
        const auto reply = mach.allocate_reply_port();
        CHECK(reply.has_value());
        std::array<std::byte, 40> req{};
        auto put32 = [&](std::size_t off, std::uint32_t val) {
            for (std::size_t i = 0; i < 4; ++i) req[off + i] = static_cast<std::byte>((val >> (i * 8U)) & 0xffU);
        };
        put32(0, 0x00001513U); // COPY_SEND remote, MAKE_SEND_ONCE local
        put32(4, 40U);
        put32(8, mach.task_self_port());
        put32(12, *reply);
        put32(20, 3405U); // task_info
        req[28] = std::byte{1}; // NDR little endian
        put32(32, 17U);         // TASK_DYLD_INFO
        put32(36, 5U);          // TASK_DYLD_INFO_COUNT
        CHECK(vm.write(0x301000ULL, req));

        CpuState st{};
        st.x[0] = 0x301000ULL;
        st.x[1] = kMachSendMsg | kMachRcvMsg;
        st.x[2] = 40U;
        st.x[3] = 128U;
        st.x[4] = *reply;
        CHECK(call_mach(st, vm, host, mach, kMachTrapMessage) && st.x[0] == kMachMsgSuccess);
        CHECK(read_u32(vm, 0x301000ULL + 20U) == 3505U);
        CHECK(read_u32(vm, 0x301000ULL + 32U) == 0U);
        CHECK(read_u32(vm, 0x301000ULL + 36U) == 5U);
        CHECK(read_u32(vm, 0x301000ULL + 56U) == 1U); // TASK_DYLD_ALL_IMAGE_INFO_64
    }

    return 0;
}

int test_address_space_clone_and_fork_exec() {
    GuestAddressSpace parent;
    CHECK(parent.map(0x400000ULL, GuestAddressSpace::kPageSize, Protection::read | Protection::write));
    const std::uint32_t init_val = 0x11223344U;
    write_bytes(parent, 0x400000ULL, &init_val, 4U);

    GuestAddressSpace child = parent.clone();
    CHECK(read_u32(child, 0x400000ULL) == 0x11223344U);
    const std::uint32_t child_val = 0x55667788U;
    write_bytes(child, 0x400000ULL, &child_val, 4U);
    CHECK(read_u32(child, 0x400000ULL) == 0x55667788U);
    CHECK(read_u32(parent, 0x400000ULL) == 0x11223344U);

    struct ForkExecHost final : DarwinHostServices {
        HostWriteResult write(std::int32_t, std::span<const std::byte> data) override { return {data.size(), 0U}; }
        HostForkResult fork_process(const CpuState&, const GuestAddressSpace&, const MachContext&) override {
            return {77777U, 0U};
        }
        HostExecResult exec_image(const HostSpawnRequest& req) override {
            last_exec_path = req.path;
            if (req.path == "/missing") return {kDarwinErrnoEnoent, false, 0, 0};
            return {0U, true, 43, 0U};
        }
        std::string last_exec_path;
    };

    ForkExecHost host;
    MachContext parent_mach;
    MachContext child_mach;
    child_mach.copy_fork_state_from(parent_mach);
    CHECK(child_mach.parent_process_id() == parent_mach.process_id());

    // getppid in forked child returns parent PID.
    CpuState st{};
    CHECK(call_bsd(st, child, host, child_mach, kDarwinSysGetppid));
    CHECK(!has_carry(st) && st.x[0] == parent_mach.process_id());

    // fork returns x0 = child_pid, x1 = 0 in parent.
    st = {};
    st.x[1] = 99U;
    CHECK(call_bsd(st, parent, host, parent_mach, kDarwinSysFork));
    CHECK(!has_carry(st) && st.x[0] == 77777U && st.x[1] == 0U);

    // execve error resumes with ENOENT; execve success exits with target status.
    const char missing[] = "/missing";
    write_bytes(parent, 0x400100ULL, missing, sizeof(missing));
    st = {};
    st.x[0] = 0x400100ULL;
    CHECK(call_bsd(st, parent, host, parent_mach, kDarwinSysExecve));
    CHECK(has_carry(st) && st.x[0] == kDarwinErrnoEnoent);

    const char ok_path[] = "/usr/bin/true";
    write_bytes(parent, 0x400200ULL, ok_path, sizeof(ok_path));
    st = {};
    st.x[0] = 0x400200ULL;
    st.x[16] = kDarwinSysExecve;
    const auto exec_res = dispatch_darwin_syscall(
        st, parent, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, host, parent_mach);
    CHECK(exec_res && exec_res.action == SyscallAction::exit_process && exec_res.exit_status == 43);
    CHECK(host.last_exec_path == "/usr/bin/true");
    return 0;
}

int test_filesystem_metadata_swap_and_fsgetpath() {
    GuestAddressSpace vm;
    CHECK(vm.map(0x500000ULL, 0x10000ULL, Protection::read | Protection::write));
    ExtraTestHost host;
    MachContext mach;
    const std::int32_t fd = host.open_file("/f", 0, 0600).descriptor;

    const char p1[] = "/alpha";
    const char p2[] = "/beta";
    const char pex[] = "/exists";
    write_bytes(vm, 0x500100ULL, p1, sizeof(p1));
    write_bytes(vm, 0x500120ULL, p2, sizeof(p2));
    write_bytes(vm, 0x500140ULL, pex, sizeof(pex));

    // chown / lchown / fchown / fchownat: synthetic owner succeeds, foreign uid -> EPERM.
    CpuState st{};
    st.x[0] = 0x500100ULL;
    st.x[1] = kDarwinSyntheticUserId;
    st.x[2] = kDarwinSyntheticGroupId;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysChown) && !has_carry(st));

    st = {};
    st.x[0] = 0x500100ULL;
    st.x[1] = 0U; // root -> EPERM
    st.x[2] = 0xffffffffU;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysLchown) && has_carry(st) && st.x[0] == kDarwinErrnoEperm);

    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = kDarwinSyntheticUserId;
    st.x[2] = 0xffffffffU;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysFchown) && !has_carry(st));

    st = {};
    st.x[0] = static_cast<std::uint64_t>(kDarwinAtFdcwd);
    st.x[1] = 0x500100ULL;
    st.x[2] = 0xffffffffU;
    st.x[3] = kDarwinSyntheticGroupId;
    st.x[4] = kDarwinAtSymlinkNofollow;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysFchownat) && !has_carry(st));

    // chflags / fchflags: user flags succeed, superuser SF_* flags -> EPERM.
    st = {};
    st.x[0] = 0x500100ULL;
    st.x[1] = 0x00008000U; // UF_HIDDEN
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysChflags) && !has_carry(st) && host.path_flags == 0x8000U);

    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = 0x00020000U; // SF_IMMUTABLE -> EPERM
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysFchflags) && has_carry(st) && st.x[0] == kDarwinErrnoEperm);

    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = 0x00000001U; // UF_NODUMP
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysFchflags) && !has_carry(st) && host.fds[fd].flags == 1U);

    // renameatx_np (RENAME_SWAP, RENAME_EXCL, invalid SWAP|EXCL -> EINVAL) & exchangedata.
    st = {};
    st.x[0] = static_cast<std::uint64_t>(kDarwinAtFdcwd);
    st.x[1] = 0x500100ULL;
    st.x[2] = static_cast<std::uint64_t>(kDarwinAtFdcwd);
    st.x[3] = 0x500120ULL;
    st.x[4] = kDarwinRenameSwap | kDarwinRenameExcl;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysRenameatxNp) && has_carry(st) && st.x[0] == kDarwinErrnoEinval);

    st = {};
    st.x[0] = static_cast<std::uint64_t>(kDarwinAtFdcwd);
    st.x[1] = 0x500100ULL;
    st.x[2] = static_cast<std::uint64_t>(kDarwinAtFdcwd);
    st.x[3] = 0x500140ULL;
    st.x[4] = kDarwinRenameExcl;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysRenameatxNp) && has_carry(st) && st.x[0] == 17U);

    st = {};
    st.x[0] = 0x500100ULL;
    st.x[1] = 0x500120ULL;
    st.x[2] = 0U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysExchangedata) && !has_carry(st));
    CHECK(host.last_rename_from == "/alpha" && host.last_rename_to == "/beta" &&
          host.last_rename_flags == kDarwinRenameSwap);

    // setattrlist & fsetattrlist: modtime + mode + flags packed in XNU bit order.
    std::array<std::uint32_t, 6> alist{5U, kDarwinAttrCmnModtime | kDarwinAttrCmnAccessmask | kDarwinAttrCmnFlags, 0U, 0U, 0U, 0U};
    write_bytes(vm, 0x500200ULL, alist.data(), sizeof(alist));
    struct PackedAttrs {
        std::int64_t mod_sec;
        std::int64_t mod_nsec;
        std::uint32_t mode;
        std::uint32_t flags;
    } attrs{1700000000LL, 123456789LL, 0751U, 0x00008001U};
    write_bytes(vm, 0x500240ULL, &attrs, sizeof(attrs));
    st = {};
    st.x[0] = 0x500100ULL;
    st.x[1] = 0x500200ULL;
    st.x[2] = 0x500240ULL;
    st.x[3] = sizeof(attrs);
    st.x[4] = 0U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysSetattrlist) && !has_carry(st));
    CHECK(host.path_mode == 0751U && host.path_flags == 0x8001U &&
          host.path_times.modification_time.seconds == 1700000000LL);

    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd);
    st.x[1] = 0x500200ULL;
    st.x[2] = 0x500240ULL;
    st.x[3] = sizeof(attrs);
    st.x[4] = 0U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysFsetattrlist) && !has_carry(st));
    CHECK(host.fds[fd].mode == 0751U && host.fds[fd].flags == 0x8001U);

    // fsgetpath: fsid={1,0}, objid=42 -> "/resolved/by_inode.txt", short buffer -> ERANGE.
    const std::array<std::int32_t, 2> fsid{1, 0};
    write_bytes(vm, 0x500300ULL, fsid.data(), sizeof(fsid));
    st = {};
    st.x[0] = 0x500400ULL;
    st.x[1] = 8U; // too short
    st.x[2] = 0x500300ULL;
    st.x[3] = 42U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysFsgetpath) && has_carry(st) && st.x[0] == kDarwinErrnoErange);

    st = {};
    st.x[0] = 0x500400ULL;
    st.x[1] = 128U;
    st.x[2] = 0x500300ULL;
    st.x[3] = 42U;
    CHECK(call_bsd(st, vm, host, mach, kDarwinSysFsgetpath) && !has_carry(st) && st.x[0] == 23U);
    std::array<std::byte, 23> got_path{};
    CHECK(vm.read(0x500400ULL, got_path));
    CHECK(std::string(reinterpret_cast<const char*>(got_path.data())) == "/resolved/by_inode.txt");
    return 0;
}

} // namespace

int main() {
    if (test_guarded_fds_and_locks() != 0) return 1;
    if (test_misc_bsd_and_spawn() != 0) return 1;
    if (test_new_mach_traps_and_rpcs() != 0) return 1;
    if (test_address_space_clone_and_fork_exec() != 0) return 1;
    if (test_filesystem_metadata_swap_and_fsgetpath() != 0) return 1;
    std::cout << "Darwin extra BSD and Mach tests passed\n";
    return 0;
}
