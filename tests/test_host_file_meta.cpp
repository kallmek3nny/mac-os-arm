#include "macosarm/darwin_syscall.hpp"
#include "macosarm/host_file_meta.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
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

std::vector<std::byte> to_bytes(std::string_view s) {
    std::vector<std::byte> out(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    }
    return out;
}

std::string from_bytes(std::span<const std::byte> b) {
    return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

void write_u32_le(std::vector<std::byte>& b, std::size_t off, std::uint32_t v) {
    b[off + 0U] = static_cast<std::byte>(v & 0xffU);
    b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    b[off + 2U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    b[off + 3U] = static_cast<std::byte>((v >> 24U) & 0xffU);
}

std::uint32_t read_u32_le(std::span<const std::byte> b, std::size_t off) {
    if (off + 4U > b.size()) return 0U;
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 0U])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 1U])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 2U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 3U])) << 24U);
}

std::int64_t read_i64_le(std::span<const std::byte> b, std::size_t off) {
    const std::uint64_t lo = read_u32_le(b, off);
    const std::uint64_t hi = read_u32_le(b, off + 4U);
    return static_cast<std::int64_t>(lo | (hi << 32U));
}

void test_xattr_store_semantics() {
    HostFileMetaStore store;
    const auto v1 = to_bytes("alpha");
    const auto v2 = to_bytes("beta123");

    // CREATE / REPLACE / EEXIST / ENOATTR / ERANGE
    expect(store.set_xattr("/doc.txt", "user.tag", v1, 0U, kHostXattrReplace) == kDarwinErrnoEnoattr,
           "REPLACE on missing xattr returns ENOATTR");
    expect(store.set_xattr("/doc.txt", "user.tag", v1, 0U, kHostXattrCreate) == 0U,
           "CREATE on new xattr succeeds");
    expect(store.set_xattr("/doc.txt", "user.tag", v2, 0U, kHostXattrCreate) == kDarwinErrnoEexist,
           "CREATE on existing xattr returns EEXIST");
    expect(store.set_xattr("/doc.txt", "user.tag", v2, 0U, kHostXattrCreate | kHostXattrReplace) == kDarwinErrnoEinval,
           "CREATE|REPLACE returns EINVAL");
    expect(store.set_xattr("/doc.txt", "", v1, 0U, 0U) == kDarwinErrnoEinval,
           "empty xattr name returns EINVAL");
    expect(store.set_xattr("/doc.txt", std::string(128U, 'a'), v1, 0U, 0U) == kDarwinErrnoEnametoolong,
           "xattr name > 127 returns ENAMETOOLONG");
    expect(store.set_xattr("/doc.txt", "user.tag", v2, 4U, 0U) == kDarwinErrnoEinval,
           "non-zero position on non-ResourceFork returns EINVAL");
    expect(store.set_xattr("/doc.txt", "user.tag", v2, 0U, kHostXattrReplace) == 0U,
           "REPLACE on existing xattr succeeds");

    const auto sz = store.get_xattr("/doc.txt", "user.tag", 0U, true, 0U);
    expect(sz && sz.total_size == 7U, "get_xattr size query returns 7");
    const auto small = store.get_xattr("/doc.txt", "user.tag", 0U, false, 3U);
    expect(!small && small.error == kDarwinErrnoErange, "get_xattr too-small buffer returns ERANGE");
    const auto got = store.get_xattr("/doc.txt", "user.tag", 0U, false, 16U);
    expect(got && from_bytes(got.bytes) == "beta123", "get_xattr returns updated bytes");

    // com.apple.ResourceFork position offset
    const auto rf = to_bytes("RSRC");
    expect(store.set_xattr("/doc.txt", "com.apple.ResourceFork", rf, 8U, 0U) == 0U,
           "ResourceFork write at position 8 succeeds");
    const auto rf_got = store.get_xattr("/doc.txt", "com.apple.ResourceFork", 8U, false, 16U);
    expect(rf_got && from_bytes(rf_got.bytes) == "RSRC", "ResourceFork read at position 8 matches");

    // list_xattr
    const auto lsz = store.list_xattr("/doc.txt", true, 0U);
    expect(lsz && lsz.total_size == (std::string("com.apple.ResourceFork").size() + 1U +
                                     std::string("user.tag").size() + 1U),
           "list_xattr size matches sum of NUL-terminated names");
    const auto lsmall = store.list_xattr("/doc.txt", false, 4U);
    expect(!lsmall && lsmall.error == kDarwinErrnoErange, "list_xattr tiny buffer returns ERANGE");
    const auto listed = store.list_xattr("/doc.txt", false, 128U);
    expect(listed && listed.bytes.size() == lsz.total_size, "list_xattr returns encoded names");

    // clone_xattrs independence + move_path + swap_xattrs + detach_unlinked_xattrs
    store.clone_xattrs("/doc.txt", "/clone.txt", false);
    expect(store.set_xattr("/clone.txt", "user.tag", v1, 0U, 0U) == 0U, "mutate cloned xattr");
    const auto orig_after_clone = store.get_xattr("/doc.txt", "user.tag", 0U, false, 16U);
    expect(orig_after_clone && from_bytes(orig_after_clone.bytes) == "beta123",
           "original xattr unaffected by clone mutation");

    store.move_path("/clone.txt", "/moved.txt", false);
    expect(!store.get_xattr("/clone.txt", "user.tag", 0U, true, 0U), "old path cleared after move");
    const auto moved_got = store.get_xattr("/moved.txt", "user.tag", 0U, false, 16U);
    expect(moved_got && from_bytes(moved_got.bytes) == "alpha", "new path retains xattr after move");

    store.swap_xattrs("/doc.txt", "/moved.txt");
    const auto doc_swapped = store.get_xattr("/doc.txt", "user.tag", 0U, false, 16U);
    expect(doc_swapped && from_bytes(doc_swapped.bytes) == "alpha", "swap_xattrs exchanged xattrs");

    const std::uint64_t ofd = store.allocate_ofd_id();
    store.detach_unlinked_xattrs("/doc.txt", ofd);
    store.remove_xattrs("/doc.txt", false);
    expect(!store.get_xattr("/doc.txt", "user.tag", 0U, true, 0U), "removed path has no xattrs");
    const auto detached = store.get_xattr(HostFileMetaStore::unlinked_ofd_key(ofd), "user.tag", 0U, false, 16U);
    expect(detached && from_bytes(detached.bytes) == "alpha", "unlinked open fd retains detached xattrs");
    store.release_ofd(ofd);
    expect(!store.get_xattr(HostFileMetaStore::unlinked_ofd_key(ofd), "user.tag", 0U, true, 0U),
           "release_ofd clears unlinked xattrs");

    expect(store.remove_xattr("/moved.txt", "user.tag") == 0U, "remove_xattr succeeds");
    expect(store.remove_xattr("/moved.txt", "user.tag") == kDarwinErrnoEnoattr, "second remove returns ENOATTR");
}

void test_advisory_locks_semantics() {
    std::int64_t s = 0, e = 0;
    expect(normalize_flock_range(10, 20, 0, 0, 100, s, e) == 0U && s == 10 && e == 29, "SEEK_SET positive len");
    expect(normalize_flock_range(30, -20, 0, 0, 100, s, e) == 0U && s == 10 && e == 29, "SEEK_SET negative len");
    expect(normalize_flock_range(5, 0, 1, 15, 100, s, e) == 0U && s == 20 && e == std::numeric_limits<std::int64_t>::max(),
           "SEEK_CUR len=0 -> EOF");
    expect(normalize_flock_range(-10, 5, 2, 0, 100, s, e) == 0U && s == 90 && e == 94, "SEEK_END negative offset");
    expect(normalize_flock_range(-5, 10, 0, 0, 100, s, e) == kDarwinErrnoEinval, "negative start -> EINVAL");

    HostFileMetaStore store;
    const std::string key = "/work/db.lock";

    // PID 100 takes WRLCK on [0, 99], then carves out [30, 59] -> leaves [0, 29] and [60, 99].
    expect(store.set_lock(key, {FileLockKind::posix_pid, 100U, 100, 3, 0, 99}) == 0U, "PID 100 locks [0,99]");
    expect(store.set_lock(key, {FileLockKind::posix_pid, 100U, 100, 2, 30, 59}) == 0U, "PID 100 unlocks [30,59]");

    // PID 200 queries [40, 49] (hole) -> no conflict; [10, 19] -> conflict [0, 29]; [70, 79] -> conflict [60, 99].
    const auto q_hole = store.test_lock(key, {FileLockKind::posix_pid, 200U, 200, 3, 40, 49});
    expect(!q_hole.conflict && q_hole.type == 2, "PID 200 sees hole [40,49] unlocked");
    const auto q_left = store.test_lock(key, {FileLockKind::posix_pid, 200U, 200, 1, 10, 19});
    expect(q_left.conflict && q_left.type == 3 && q_left.pid == 100 && q_left.start == 0 && q_left.len == 30,
           "PID 200 sees left fragment [0,29] held by PID 100");
    const auto q_right = store.test_lock(key, {FileLockKind::posix_pid, 200U, 200, 1, 70, 79});
    expect(q_right.conflict && q_right.type == 3 && q_right.pid == 100 && q_right.start == 60 && q_right.len == 40,
           "PID 200 sees right fragment [60,99] held by PID 100");
    expect(store.set_lock(key, {FileLockKind::posix_pid, 200U, 200, 3, 10, 19}) == kDarwinErrnoEagain,
           "PID 200 overlapping WRLCK fails with EAGAIN");
    expect(store.set_lock(key, {FileLockKind::posix_pid, 200U, 200, 3, 35, 55}) == 0U,
           "PID 200 non-overlapping WRLCK in hole succeeds");

    // Releasing PID 100's locks on key unblocks PID 200 everywhere.
    store.release_posix_locks_for_file(key, 100U);
    expect(store.set_lock(key, {FileLockKind::posix_pid, 200U, 200, 3, 0, 99}) == 0U,
           "PID 200 acquires full range after PID 100 closes fd");
    store.release_all_posix_locks(200U);

    // OFD / flock locks: distinct OFD IDs conflict even within the same PID.
    const std::uint64_t ofd1 = store.allocate_ofd_id();
    const std::uint64_t ofd2 = store.allocate_ofd_id();
    expect(store.set_lock(key, {FileLockKind::bsd_flock, ofd1, -1, 1, 0, std::numeric_limits<std::int64_t>::max()}) == 0U,
           "ofd1 takes LOCK_SH");
    expect(store.set_lock(key, {FileLockKind::bsd_flock, ofd2, -1, 1, 0, std::numeric_limits<std::int64_t>::max()}) == 0U,
           "ofd2 co-holds LOCK_SH");
    expect(store.set_lock(key, {FileLockKind::bsd_flock, ofd1, -1, 3, 0, std::numeric_limits<std::int64_t>::max()}) == kDarwinErrnoEagain,
           "ofd1 upgrade to LOCK_EX fails while ofd2 holds LOCK_SH");
    store.release_ofd(ofd2);
    expect(store.set_lock(key, {FileLockKind::bsd_flock, ofd1, -1, 3, 0, std::numeric_limits<std::int64_t>::max()}) == 0U,
           "ofd1 upgrade to LOCK_EX succeeds after ofd2 closes");
    store.release_ofd(ofd1);
}

class SyscallMetaHost final : public DarwinHostServices {
public:
    HostFileMetaStore store;
    struct FdInfo {
        std::string path;
        std::uint64_t ofd_id;
        std::uint32_t flags{kDarwinOpenReadWrite};
    };
    std::map<std::int32_t, FdInfo> fds;
    std::string last_clone_src;
    std::string last_clone_dst;
    std::uint32_t last_clone_flags{};

    std::int32_t add_fd(std::string path) {
        const std::int32_t fd = static_cast<std::int32_t>(fds.size() + 3U);
        fds.emplace(fd, FdInfo{std::move(path), store.allocate_ofd_id(), kDarwinOpenReadWrite});
        return fd;
    }

    HostWriteResult write(std::int32_t, std::span<const std::byte> data) override {
        return {data.size(), 0U};
    }

    HostStatResult path_status(std::string_view) override {
        HostFileStatus st{};
        st.mode = kDarwinModeRegular | 0644U;
        st.size = 16;
        return {st, 0U};
    }
    HostStatResult file_status(std::int32_t fd) override {
        if (fds.find(fd) == fds.end()) return {{}, kDarwinErrnoEbadf};
        HostFileStatus st{};
        st.mode = kDarwinModeRegular | 0644U;
        st.size = 16;
        return {st, 0U};
    }
    HostCloseResult change_fd_mode(std::int32_t fd, std::uint32_t) override {
        return {fds.find(fd) == fds.end() ? kDarwinErrnoEbadf : 0U};
    }

    HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {false, 0U, kDarwinErrnoEbadf};
        return {false, it->second.flags, 0U};
    }

    HostXattrDataResult get_xattr_path(
        std::string_view p, std::string_view n, std::uint32_t pos,
        std::uint32_t, bool sz, std::size_t max) override {
        const auto r = store.get_xattr(p, n, pos, sz, max);
        return {r.bytes, r.total_size, r.error};
    }
    HostXattrDataResult get_xattr_fd(
        std::int32_t fd, std::string_view n, std::uint32_t pos,
        std::uint32_t, bool sz, std::size_t max) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {{}, 0U, kDarwinErrnoEbadf};
        const auto r = store.get_xattr(it->second.path, n, pos, sz, max);
        return {r.bytes, r.total_size, r.error};
    }
    HostPathOperationResult set_xattr_path(
        std::string_view p, std::string_view n, std::span<const std::byte> v,
        std::uint32_t pos, std::uint32_t opts) override {
        return {store.set_xattr(p, n, v, pos, opts)};
    }
    HostPathOperationResult set_xattr_fd(
        std::int32_t fd, std::string_view n, std::span<const std::byte> v,
        std::uint32_t pos, std::uint32_t opts) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        return {store.set_xattr(it->second.path, n, v, pos, opts)};
    }
    HostPathOperationResult remove_xattr_path(
        std::string_view p, std::string_view n, std::uint32_t) override {
        return {store.remove_xattr(p, n)};
    }
    HostPathOperationResult remove_xattr_fd(
        std::int32_t fd, std::string_view n, std::uint32_t) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        return {store.remove_xattr(it->second.path, n)};
    }
    HostXattrDataResult list_xattr_path(
        std::string_view p, std::uint32_t, bool sz, std::size_t max) override {
        const auto r = store.list_xattr(p, sz, max);
        return {r.bytes, r.total_size, r.error};
    }
    HostXattrDataResult list_xattr_fd(
        std::int32_t fd, std::uint32_t, bool sz, std::size_t max) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {{}, 0U, kDarwinErrnoEbadf};
        const auto r = store.list_xattr(it->second.path, sz, max);
        return {r.bytes, r.total_size, r.error};
    }
    HostPathOperationResult clone_file_at(
        std::int32_t, std::string_view src, std::int32_t, std::string_view dst, std::uint32_t flags) override {
        last_clone_src = std::string(src);
        last_clone_dst = std::string(dst);
        last_clone_flags = flags;
        store.clone_xattrs(src, dst, false);
        return {0U};
    }
    HostPathOperationResult clone_file_fd(
        std::int32_t fd, std::int32_t, std::string_view dst, std::uint32_t flags) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        last_clone_src = it->second.path;
        last_clone_dst = std::string(dst);
        last_clone_flags = flags;
        store.clone_xattrs(it->second.path, dst, false);
        return {0U};
    }
    HostAdvisoryLockResult advisory_lock_fcntl(
        std::int32_t fd, std::uint32_t caller_pid, bool ofd, bool query_only,
        std::int16_t type, std::int16_t whence, std::int64_t start, std::int64_t len) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {false, 2, 0, 0, 0, kDarwinErrnoEbadf};
        std::int64_t ns = 0, ne = 0;
        if (const auto err = normalize_flock_range(start, len, whence, 0, 1024, ns, ne); err != 0U) {
            return {false, 2, 0, 0, 0, err};
        }
        FileLockRequest req{
            ofd ? FileLockKind::ofd : FileLockKind::posix_pid,
            ofd ? it->second.ofd_id : static_cast<std::uint64_t>(caller_pid),
            ofd ? -1 : static_cast<std::int32_t>(caller_pid),
            type, ns, ne};
        if (query_only) {
            const auto q = store.test_lock(it->second.path, req);
            return {q.conflict, q.type, q.pid, q.start, q.len, 0U};
        }
        return {false, 2, 0, 0, 0, store.set_lock(it->second.path, req)};
    }
    HostPathOperationResult advisory_lock_flock(std::int32_t fd, std::uint32_t op) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        const std::int16_t t = (op & kDarwinFlockLockUn) ? 2 : ((op & kDarwinFlockLockEx) ? 3 : 1);
        return {store.set_lock(it->second.path,
            {FileLockKind::bsd_flock, it->second.ofd_id, -1, t, 0, std::numeric_limits<std::int64_t>::max()})};
    }
};

void test_syscall_dispatch() {
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(0x100000ULL, 0x10000ULL, Protection::read | Protection::write)), "map guest memory");
    SyscallMetaHost host;
    MachContext mach;
    const auto call = [&](CpuState& st, std::uint64_t num) {
        st.x[16] = num;
        const ExecutionResult exec{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
        return dispatch_darwin_syscall(st, vm, exec, host, mach);
    };
    const auto write_str = [&](std::uint64_t addr, std::string_view s) {
        std::vector<std::byte> b = to_bytes(s);
        b.push_back(std::byte{0});
        expect(static_cast<bool>(vm.write(addr, b)), "write guest cstr");
    };

    write_str(0x100000ULL, "/a.txt");
    write_str(0x100100ULL, "user.k");
    write_str(0x100200ULL, "hello");
    write_str(0x100300ULL, "/b.txt");

    // setxattr + getxattr + clonefileat
    CpuState st{};
    st.x[0] = 0x100000ULL;
    st.x[1] = 0x100100ULL;
    st.x[2] = 0x100200ULL;
    st.x[3] = 5U;
    st.x[4] = 0U;
    st.x[5] = kDarwinXattrCreate;
    expect(static_cast<bool>(call(st, kDarwinSysSetxattr)) && (st.pstate & kA64PstateCarry) == 0U,
           "setxattr syscall succeeded");

    st = {};
    st.x[0] = static_cast<std::uint64_t>(kDarwinAtFdcwd);
    st.x[1] = 0x100000ULL;
    st.x[2] = static_cast<std::uint64_t>(kDarwinAtFdcwd);
    st.x[3] = 0x100300ULL;
    st.x[4] = 0U;
    expect(static_cast<bool>(call(st, kDarwinSysClonefileat)) && (st.pstate & kA64PstateCarry) == 0U,
           "clonefileat syscall succeeded");
    expect(host.last_clone_src == "/a.txt" && host.last_clone_dst == "/b.txt", "clonefileat paths recorded");

    st = {};
    st.x[0] = 0x100300ULL;
    st.x[1] = 0x100100ULL;
    st.x[2] = 0x100400ULL;
    st.x[3] = 32U;
    expect(static_cast<bool>(call(st, kDarwinSysGetxattr)) && (st.pstate & kA64PstateCarry) == 0U && st.x[0] == 5U,
           "getxattr on cloned path returned 5 bytes");
    std::array<std::byte, 5> got{};
    expect(vm.read(0x100400ULL, got) && from_bytes(got) == "hello", "cloned xattr bytes match");

    // fclonefileat
    const std::int32_t fd1 = host.add_fd("/a.txt");
    const std::int32_t fd2 = host.add_fd("/a.txt");
    write_str(0x100500ULL, "/c.txt");
    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd1);
    st.x[1] = static_cast<std::uint64_t>(kDarwinAtFdcwd);
    st.x[2] = 0x100500ULL;
    st.x[3] = 0U;
    expect(static_cast<bool>(call(st, kDarwinSysFclonefileat)) && (st.pstate & kA64PstateCarry) == 0U &&
           host.last_clone_dst == "/c.txt",
           "fclonefileat syscall succeeded");

    // fcntl F_OFD_SETLK on fd1 -> F_OFD_GETLK on fd2 observes conflict
    std::vector<std::byte> fl(24U, std::byte{0});
    write_u32_le(fl, 0U, 16U);  // l_start = 16
    write_u32_le(fl, 8U, 32U);  // l_len = 32
    fl[20] = std::byte{3};      // F_WRLCK
    expect(static_cast<bool>(vm.write(0x100600ULL, fl)), "write flock struct");

    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd1);
    st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlOfdSetlk);
    st.x[2] = 0x100600ULL;
    expect(static_cast<bool>(call(st, kDarwinSysFcntl)) && (st.pstate & kA64PstateCarry) == 0U,
           "F_OFD_SETLK on fd1 succeeded");

    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd2);
    st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlOfdGetlk);
    st.x[2] = 0x100600ULL;
    expect(static_cast<bool>(call(st, kDarwinSysFcntl)) && (st.pstate & kA64PstateCarry) == 0U,
           "F_OFD_GETLK on fd2 succeeded");
    std::vector<std::byte> fl_out(24U, std::byte{0});
    expect(static_cast<bool>(vm.read(0x100600ULL, fl_out)), "read flock output");
    expect(static_cast<std::uint8_t>(fl_out[20]) == 3U &&
           read_i64_le(fl_out, 0U) == 16 && read_i64_le(fl_out, 8U) == 32 &&
           static_cast<std::int32_t>(read_u32_le(fl_out, 16U)) == -1,
           "F_OFD_GETLK on fd2 reported exact conflicting OFD WRLCK range");

    // flock contention across fd1 and fd2
    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd1);
    st.x[1] = kDarwinFlockLockEx | kDarwinFlockLockNb;
    expect(static_cast<bool>(call(st, kDarwinSysFlock)) && (st.pstate & kA64PstateCarry) == 0U,
           "flock LOCK_EX on fd1 succeeded");
    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd2);
    st.x[1] = kDarwinFlockLockEx | kDarwinFlockLockNb;
    expect(static_cast<bool>(call(st, kDarwinSysFlock)) &&
           (st.pstate & kA64PstateCarry) != 0U && st.x[0] == kDarwinErrnoEagain,
           "flock LOCK_EX|LOCK_NB on fd2 fails with EAGAIN");

    // fstat64_extended (#343) writes stat64 and clears *xsecurity_size to 0; fchmod_extended (#283) succeeds.
    std::array<std::byte, 8> xsec_sz{};
    xsec_sz.fill(std::byte{0x7f});
    expect(static_cast<bool>(vm.write(0x100800ULL, xsec_sz)), "seed xsecurity_size");
    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd1);
    st.x[1] = 0x100700ULL;
    st.x[2] = 0x100900ULL;
    st.x[3] = 0x100800ULL;
    expect(static_cast<bool>(call(st, kDarwinSysFstat64Extended)) && (st.pstate & kA64PstateCarry) == 0U,
           "fstat64_extended succeeded");
    std::array<std::byte, 8> xsec_out{};
    expect(static_cast<bool>(vm.read(0x100800ULL, xsec_out)) && read_i64_le(xsec_out, 0U) == 0,
           "fstat64_extended wrote xsecurity_size == 0");

    st = {};
    st.x[0] = static_cast<std::uint64_t>(fd1);
    st.x[1] = 0xffffffffULL; // KAUTH_UID_NONE
    st.x[2] = 0xffffffffULL; // KAUTH_GID_NONE
    st.x[3] = 0640U;
    st.x[4] = 0U;
    expect(static_cast<bool>(call(st, kDarwinSysFchmodExtended)) && (st.pstate & kA64PstateCarry) == 0U,
           "fchmod_extended succeeded");
}

void test_shared_multiprocess_pasteboard() {
    auto pboard_store = create_host_pasteboard_store();
    MachContext parent;
    MachContext child;
    install_host_bootstrap(parent);
    install_host_bootstrap(child);
    const auto sync_parent = install_host_pasteboard(parent, pboard_store);
    install_host_pasteboard(child, pboard_store);

    const auto p_port = parent.lookup_host_service("com.apple.pasteboard.1");
    const auto c_port = child.lookup_host_service("com.apple.pasteboard.1");
    expect(p_port && c_port, "pasteboard service registered in both processes");
    if (!p_port || !c_port) return;

    const auto send_xpc = [](MachContext& ctx, std::uint32_t port, const XpcDictionary& req_dict)
        -> std::optional<XpcDictionary> {
        const auto rep = ctx.allocate_reply_port();
        if (!rep) return std::nullopt;
        auto msg = build_xpc_mach_message(*rep, kXpcMessageIdRequest, req_dict);
        MachContext::HostMachRequest req{};
        req.destination_port = port;
        req.reply_port = *rep;
        req.message_id = kXpcMessageIdRequest;
        req.complex = (read_u32_le(msg, 0U) & 0x80000000U) != 0U;
        req.bytes = msg;
        if (ctx.dispatch_host_service(req) != kMachMsgSuccess) return std::nullopt;
        const auto* raw = ctx.peek_message(*rep);
        if (!raw) return std::nullopt;
        std::vector<std::byte> copy = *raw;
        (void)ctx.pop_message(*rep);
        const bool complex = (read_u32_le(copy, 0U) & 0x80000000U) != 0U;
        const auto off = mach_inline_body_offset(copy, complex);
        if (!off) return std::nullopt;
        return parse_xpc_dictionary(std::span<const std::byte>(copy).subspan(*off));
    };

    auto xstr = [](std::string s) {
        XpcValue v{XpcValue::Kind::string};
        v.string_value = std::move(s);
        return v;
    };
    auto xi64 = [](std::int64_t n) {
        XpcValue v{XpcValue::Kind::int64};
        v.int64_value = n;
        return v;
    };

    const auto xu64 = [](std::uint64_t n) {
        XpcValue v{XpcValue::Kind::uint64};
        v.uint64_value = n;
        return v;
    };
    const auto request = [&](const char* operation) {
        XpcDictionary req{};
        req.entries.push_back({"com.apple.pboard.message", xstr(operation)});
        req.entries.push_back({"com.apple.pboard.pboardName", xstr("Apple CFPasteboard general")});
        return req;
    };
    const auto initial = send_xpc(parent, *p_port, request("com.apple.pboard.begin-generation"));
    expect(initial && initial->get_uint64("com.apple.pboard.generation") == 2U,
           "parent begins a new generation before publishing items");
    std::uint64_t generation = 2U;
    const auto write = [&](const char* flavor, XpcValue id, std::string_view text, const XpcValue* uuid = nullptr,
                           bool publishes_type = false) {
        XpcValue entry{XpcValue::Kind::dictionary};
        entry.dict_value = std::make_shared<XpcDictionary>();
        entry.dict_value->entries.push_back({"flavorName", xstr(flavor)});
        entry.dict_value->entries.push_back({"identifier", std::move(id)});
        if (uuid) entry.dict_value->entries.push_back({"uuid", *uuid});
        XpcValue data{XpcValue::Kind::data};
        data.data_value = to_bytes(text);
        entry.dict_value->entries.push_back({"data", std::move(data)});
        XpcValue array{XpcValue::Kind::array};
        array.array_value.push_back(std::move(entry));
        auto reg = request("com.apple.pboard.register-entries");
        reg.entries.push_back({"com.apple.pboard.generation", xu64(generation)});
        reg.entries.push_back({"com.apple.pboard.entry-array", std::move(array)});
        const auto rep = send_xpc(parent, *p_port, reg);
        expect(rep && rep->get_int64("com.apple.pboard.error") == 0, "parent register-entries succeeded");
        if (publishes_type) ++generation;
        expect(rep && rep->get_uint64("com.apple.pboard.generation") == generation,
               "pasteboard generation reflects the published types");
    };
    const auto read = [&](const char* flavor, XpcValue id) -> std::optional<std::string> {
        auto req = request("com.apple.pboard.request-data");
        req.entries.push_back({"flavorName", xstr(flavor)});
        req.entries.push_back({"com.apple.pboard.itemIdentifier", std::move(id)});
        const auto rep = send_xpc(child, *c_port, req);
        const auto data = rep ? rep->get_data("data") : std::nullopt;
        expect(rep && rep->get_int64("com.apple.pboard.error") == (data ? 0 : -1), "child request-data status");
        if (!data) return std::nullopt;
        return from_bytes(*data);
    };

    constexpr auto utf8 = "public.utf8-plain-text";
    constexpr auto legacy = "NSStringPboardType";
    write(utf8, xi64(1), "SHARED_CLIPBOARD_43");
    expect(read(utf8, xi64(1)) == "SHARED_CLIPBOARD_43", "child pasteboard reads parent's clipboard entry");
    expect(read(legacy, xi64(1)) == "SHARED_CLIPBOARD_43", "child reads the legacy text alias");
    write(utf8, xi64(1), "updated");
    expect(read(legacy, xi64(1)) == "updated", "replacing text refreshes its generated alias");
    write(legacy, xu64(2), "second");
    expect(read(utf8, xu64(2)) == "second", "unsigned item lookup selects the second text item");
    expect(!read(utf8, xi64(3)) && !read(utf8, xu64(3)), "a missing item never falls back to another item");
    write(legacy, xi64(2), "revised");
    expect(read(utf8, xi64(2)) == "revised", "signed and unsigned encodings of item two share an alias");
    write(legacy, xi64(1), "explicit");
    write(utf8, xu64(1), "latest");
    expect(read(utf8, xi64(1)) == "latest" && read(legacy, xi64(1)) == "explicit",
           "explicitly registered flavors take precedence over generated aliases");
    const auto refresh = send_xpc(child, *c_port, request("com.apple.pboard.refresh-cache"));
    const auto* items = refresh ? refresh->find("com.apple.pboard.entry-array") : nullptr;
    expect(items && items->array_value.size() == 4, "two items have two representations each after updates");
    write(utf8, xu64(UINT64_MAX), "high");
    expect(read(legacy, xu64(UINT64_MAX)) == "high" && !read(legacy, xi64(-1)),
           "negative identifiers do not wrap to the largest unsigned item");
    XpcValue uuid{XpcValue::Kind::uuid};
    uuid.data_value.assign(16, std::byte{0x42});
    write(utf8, xi64(4), "uuid-selected", &uuid);
    auto by_uuid = request("com.apple.pboard.request-data");
    by_uuid.entries.push_back({"flavorName", xstr(utf8)});
    by_uuid.entries.push_back({"com.apple.pboard.entry-uuid", uuid});
    const auto selected = send_xpc(child, *c_port, by_uuid);
    const auto bytes = selected ? selected->get_data("data") : std::nullopt;
    expect(bytes && from_bytes(*bytes) == "uuid-selected", "exact entry UUID wins over a previous flavor match");
    const auto begin = send_xpc(parent, *p_port, request("com.apple.pboard.begin-generation"));
    ++generation;
    expect(begin && begin->get_uint64("com.apple.pboard.generation") == generation,
           "clearing the pasteboard starts a new generation");
    expect(begin && !read(utf8, xi64(1)) && !read(legacy, xu64(2)), "a new generation clears items and aliases");
    write(utf8, xi64(1), "new");
    expect(read(legacy, xi64(1)) == "new", "prior explicit flavors do not leak into the next generation");
    constexpr auto dynamic_text = "dyn.ah62d4rv4gu8y6y4xsv3gw5xhnbvg82pwqvnhw6df";
    write(dynamic_text, xi64(1), "other");
    expect(read(utf8, xi64(1)) == "new", "a dynamic text import preserves explicit UTF-8 data");
    write(dynamic_text, xi64(7), "converted", nullptr, true);
    expect(read(utf8, xu64(7)) == "converted" && read(dynamic_text, xi64(7)) == "converted",
           "publish public UTF-8 alongside the dynamic text type used by stock AppKit");
    write("dyn.unrelated", xi64(9), "opaque");
    expect(!read(utf8, xi64(9)), "unrecognized dynamic types do not publish text");

    // Register a receive right in the parent's port namespace. The child runs
    // synchronously and its writes must only wake the parent when it resumes.
    const auto peer = parent.allocate_reply_port();
    const auto notify = parent.allocate_reply_port();
    expect(peer && notify, "parent pasteboard connection ports");
    if (!peer || !notify) return;
    std::vector<std::byte> connect(52);
    write_u32_le(connect, 24, 2);
    write_u32_le(connect, 28, *peer);
    connect[38] = std::byte{16}; // MOVE_RECEIVE
    write_u32_le(connect, 40, *notify);
    connect[50] = std::byte{20}; // MAKE_SEND
    MachContext::HostMachRequest handshake{};
    handshake.destination_port = *p_port;
    handshake.message_id = kXpcMessageIdW00t;
    handshake.complex = true;
    handshake.bytes = connect;
    expect(parent.dispatch_host_service(handshake) == kMachMsgSuccess, "connect parent for invalidations");
    const auto observed = send_xpc(parent, *peer, request("com.apple.pboard.refresh-cache"));
    expect(observed && observed->get_uint64("com.apple.pboard.generation") == generation, "parent observes current board");
    sync_parent(parent);
    expect(!parent.peek_message(*notify), "unchanged boards produce no notification");
    const auto replaced = send_xpc(child, *c_port, request("com.apple.pboard.begin-generation"));
    expect(replaced && replaced->get_uint64("com.apple.pboard.generation") == generation + 1U,
           "child takes ownership in a fresh generation");
    sync_parent(child);
    expect(!parent.peek_message(*notify), "another process cannot drain the parent's pending notification");
    sync_parent(parent);
    const auto* notification = parent.peek_message(*notify);
    const auto decoded = notification ? parse_xpc_mach_message(*notification, false) : std::nullopt;
    expect(decoded && decoded->get_string("com.apple.pboard.message") == "com.apple.pboard.invalidate-cache" &&
           decoded->get_string("com.apple.pboard.pboardName") == "Apple CFPasteboard general" &&
           decoded->get_uint64("com.apple.pboard.generation") == generation + 1U,
           "resuming parent receives its own invalidation with the child's new generation");
    if (notification) (void)parent.pop_message(*notify);
    sync_parent(parent);
    expect(!parent.peek_message(*notify), "resuming twice never repeats an invalidation");
}

} // namespace

int main() {
    test_xattr_store_semantics();
    test_advisory_locks_semantics();
    test_syscall_dispatch();
    test_shared_multiprocess_pasteboard();
    if (g_failures != 0) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "host file meta and pasteboard tests passed\n";
    return 0;
}
