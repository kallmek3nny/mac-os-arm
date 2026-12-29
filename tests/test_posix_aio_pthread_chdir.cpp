#include "macosarm/address_space.hpp"
#include "macosarm/darwin_io.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_posix_aio_pthread_chdir failed: " << msg << '\n';
    return 1;
}

void put_u16(std::span<std::byte> b, std::size_t o, std::uint16_t v) {
    b[o] = static_cast<std::byte>(v & 0xffU);
    b[o + 1] = static_cast<std::byte>((v >> 8U) & 0xffU);
}

void put_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

void put_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

std::uint16_t get_u16(std::span<const std::byte> b, std::size_t o) {
    return static_cast<std::uint16_t>(
        std::to_integer<unsigned char>(b[o]) |
        (static_cast<std::uint16_t>(std::to_integer<unsigned char>(b[o + 1])) << 8U));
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

class MockAioHost final : public DarwinHostServices {
public:
    struct FileRec {
        std::vector<std::byte> data;
        bool readable{true};
        bool writable{true};
        bool append{false};
        bool directory{false};
        std::string path;
        int sync_count{0};
        int dsync_count{0};
    };

    std::map<std::int32_t, FileRec> files;
    std::map<std::int32_t, std::shared_ptr<GuestIoObject>> io_fds;
    GuestIoEngine io_engine{false};
    std::string proc_cwd{"/"};
    std::unordered_map<std::uint64_t, std::string> thread_cwds;
    std::uint64_t active_tid{0U};
    std::uint64_t last_cleared_tid{0U};

    MockAioHost() {
        files[3] = {std::vector<std::byte>(32U, std::byte{0}), true, true, false, false, "/file3", 0, 0};
        files[4] = {std::vector<std::byte>{std::byte{'A'}, std::byte{'B'}}, true, true, true, false, "/append4", 0, 0};
        files[5] = {{}, true, false, false, false, "/ro5", 0, 0};
        files[6] = {{}, true, false, false, true, "/dir6", 0, 0};
        auto pipe = io_engine.create_pipe();
        io_fds[10] = std::move(pipe.read_end);
        io_fds[11] = std::move(pipe.write_end);
    }

    std::int32_t alloc_io_fd(std::shared_ptr<GuestIoObject> obj) {
        std::int32_t fd = 20;
        while (files.count(fd) || io_fds.count(fd)) ++fd;
        io_fds.emplace(fd, std::move(obj));
        return fd;
    }

    void set_active_thread_id(std::uint64_t tid) noexcept override { active_tid = tid; }
    void clear_thread_directory(std::uint64_t tid) noexcept override {
        last_cleared_tid = tid;
        thread_cwds.erase(tid);
    }

    HostDirectoryChangeResult change_directory(std::string_view path) override {
        proc_cwd = std::string(path);
        return {0U};
    }

    HostDirectoryChangeResult change_directory_fd(std::int32_t fd) override {
        const auto it = files.find(fd);
        if (it == files.end()) return {kDarwinErrnoEbadf};
        if (!it->second.directory) return {kDarwinErrnoEnotdir};
        proc_cwd = it->second.path;
        return {0U};
    }

    HostDirectoryChangeResult change_thread_directory(std::string_view path) override {
        thread_cwds[active_tid] = std::string(path);
        return {0U};
    }

    HostDirectoryChangeResult change_thread_directory_fd(std::int32_t fd) override {
        if (fd == -1) return {thread_cwds.erase(active_tid) != 0U ? 0U : kDarwinErrnoEbadf};
        const auto it = files.find(fd);
        if (it == files.end()) return {kDarwinErrnoEbadf};
        if (!it->second.directory) return {kDarwinErrnoEnotdir};
        thread_cwds[active_tid] = it->second.path;
        return {0U};
    }

    HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        if (const auto it = files.find(fd); it != files.end()) {
            std::uint32_t fl = it->second.readable && it->second.writable ? kDarwinOpenReadWrite
                : (it->second.writable ? kDarwinOpenWriteOnly : kDarwinOpenReadOnly);
            if (it->second.append) fl |= kDarwinOpenAppend;
            return {false, fl, 0U};
        }
        return {false, 0U, kDarwinErrnoEbadf};
    }

    HostStatResult file_status(std::int32_t fd) override {
        if (const auto it = files.find(fd); it != files.end()) {
            HostFileStatus st{};
            st.mode = static_cast<std::uint16_t>((it->second.directory ? kDarwinModeDirectory : kDarwinModeRegular) | 0644U);
            st.size = static_cast<std::int64_t>(it->second.data.size());
            return {st, 0U};
        }
        if (const auto it = io_fds.find(fd); it != io_fds.end()) {
            HostFileStatus st{};
            st.mode = it->second->darwin_mode();
            return {st, 0U};
        }
        return {{}, kDarwinErrnoEbadf};
    }

    HostRandomAccessResult random_access_status(std::int32_t fd, bool for_write) override {
        if (io_fds.count(fd)) return {false, kDarwinErrnoEspipe};
        const auto it = files.find(fd);
        if (it == files.end()) return {false, kDarwinErrnoEbadf};
        if (for_write && !it->second.writable) return {false, kDarwinErrnoEbadf};
        if (!for_write && !it->second.readable) return {false, kDarwinErrnoEbadf};
        if (it->second.directory) return {false, kDarwinErrnoEisdir};
        return {false, 0U};
    }

    HostReadResult read_at(std::int32_t fd, std::span<std::byte> out, std::int64_t offset) override {
        const auto it = files.find(fd);
        if (it == files.end()) return {0U, kDarwinErrnoEbadf};
        if (it->second.directory) return {0U, kDarwinErrnoEisdir};
        if (offset < 0) return {0U, kDarwinErrnoEinval};
        const auto off = static_cast<std::size_t>(offset);
        if (off >= it->second.data.size()) return {0U, 0U};
        const std::size_t n = std::min(out.size(), it->second.data.size() - off);
        std::memcpy(out.data(), it->second.data.data() + off, n);
        return {n, 0U};
    }

    HostWriteResult write_at(std::int32_t fd, std::span<const std::byte> data, std::int64_t offset) override {
        const auto it = files.find(fd);
        if (it == files.end() || !it->second.writable) return {0U, kDarwinErrnoEbadf};
        if (offset < 0) return {0U, kDarwinErrnoEinval};
        const auto off = static_cast<std::size_t>(offset);
        if (off + data.size() > it->second.data.size()) it->second.data.resize(off + data.size(), std::byte{0});
        if (!data.empty()) std::memcpy(it->second.data.data() + off, data.data(), data.size());
        return {data.size(), 0U};
    }

    HostWriteResult write(std::int32_t fd, std::span<const std::byte> data) override {
        const auto it = files.find(fd);
        if (it == files.end() || !it->second.writable) return {0U, kDarwinErrnoEbadf};
        it->second.data.insert(it->second.data.end(), data.begin(), data.end());
        return {data.size(), 0U};
    }

    HostSyncResult synchronize_file(std::int32_t fd, bool data_only) override {
        const auto it = files.find(fd);
        if (it == files.end()) return {kDarwinErrnoEbadf};
        if (data_only) ++it->second.dsync_count;
        else ++it->second.sync_count;
        return {0U};
    }

    HostKqueueResult create_kqueue(bool guarded, std::uint64_t guard, std::uint32_t guard_flags) override {
        auto res = io_engine.create_kqueue(guarded, guard, guard_flags);
        if (res.error != 0U) return {-1, res.error};
        return {alloc_io_fd(std::move(res.object)), 0U};
    }

    HostKeventResult poll_kqueue(
        std::int32_t kq_fd,
        std::span<const DarwinKevent> changes,
        std::span<DarwinKevent> events,
        std::uint64_t now_nanoseconds,
        std::uint32_t pending_signals) override {
        const auto it = io_fds.find(kq_fd);
        if (it == io_fds.end()) return {0U, kDarwinErrnoEbadf, std::nullopt, false};
        GuestIoDescriptorBridge bridge{};
        return io_engine.poll_kqueue(*it->second, changes, events, now_nanoseconds, pending_signals, bridge);
    }

    HostMonotonicTimeResult monotonic_time() override { return {1000000ULL, 0U}; }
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

bool write_aiocb(GuestAddressSpace& vm, std::uint64_t va, std::int32_t fd, std::int64_t offset,
                 std::uint64_t buf, std::uint64_t nbytes,
                 std::int32_t notify = 0, std::int32_t signo = 0, std::uint64_t val = 0U,
                 std::int32_t opcode = 0) {
    std::array<std::byte, 80> raw{};
    put_u32(raw, 0U, static_cast<std::uint32_t>(fd));
    put_u64(raw, 8U, static_cast<std::uint64_t>(offset));
    put_u64(raw, 16U, buf);
    put_u64(raw, 24U, nbytes);
    put_u32(raw, 40U, static_cast<std::uint32_t>(notify));
    put_u32(raw, 44U, static_cast<std::uint32_t>(signo));
    put_u64(raw, 48U, val);
    put_u32(raw, 72U, static_cast<std::uint32_t>(opcode));
    return static_cast<bool>(vm.write(va, raw));
}

} // namespace

int main() {
    GuestAddressSpace vm;
    const std::uint64_t base = 0x10000000ULL;
    if (!vm.map(base, 0x10000U, Protection::read | Protection::write)) return fail("map vm");

    MockAioHost host;
    MachContext ctx;
    std::uint64_t ret = 0U;
    bool err = false;

    // 1. aio_write + aio_error + aio_suspend + aio_cancel + aio_return + aio_read
    {
        const std::uint64_t cb_w = base + 0x100U;
        const std::uint64_t cb_r = base + 0x180U;
        const std::uint64_t wbuf = base + 0x200U;
        const std::uint64_t rbuf = base + 0x240U;
        const std::uint64_t list = base + 0x280U;
        const std::string_view msg = "hello-aio";
        if (!vm.write(wbuf, std::as_bytes(std::span{msg.data(), msg.size()}))) return fail("write wbuf");
        if (!write_aiocb(vm, cb_w, 3, 4, wbuf, msg.size())) return fail("write cb_w");

        // Empty queue: aio_cancel -> AIO_ALLDONE, aio_suspend -> EINVAL, aio_error -> EINVAL
        if (!run_sys(vm, host, ctx, kDarwinSysAioCancel, {3U, 0U}, ret, err) || err || ret != kDarwinAioAlldone) {
            return fail("empty aio_cancel");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioSuspend, {list, 1U, 0U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("empty aio_suspend EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioError, {cb_w}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("empty aio_error EINVAL");
        }

        if (!run_sys(vm, host, ctx, kDarwinSysAioWrite, {cb_w}, ret, err) || err || ret != 0U) {
            return fail("aio_write");
        }
        // Duplicate submit of same aiocbp before aio_return -> EAGAIN
        if (!run_sys(vm, host, ctx, kDarwinSysAioWrite, {cb_w}, ret, err) || !err || ret != kDarwinErrnoEagain) {
            return fail("duplicate aio_write EAGAIN");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioError, {cb_w}, ret, err) || err || ret != 0U) {
            return fail("aio_error write");
        }
        // aio_cancel on completed request -> AIO_ALLDONE; mismatched fd -> EBADF
        if (!run_sys(vm, host, ctx, kDarwinSysAioCancel, {3U, cb_w}, ret, err) || err || ret != kDarwinAioAlldone) {
            return fail("aio_cancel done");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioCancel, {4U, cb_w}, ret, err) || !err || ret != kDarwinErrnoEbadf) {
            return fail("aio_cancel mismatch EBADF");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cb_w}, ret, err) || err || ret != msg.size()) {
            return fail("aio_return write");
        }
        // Second aio_return -> EINVAL
        if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cb_w}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("second aio_return EINVAL");
        }

        // aio_read back with SIGEV_SIGNAL (SIGUSR1)
        if (!write_aiocb(vm, cb_r, 3, 4, rbuf, msg.size(), kDarwinSigevSignal, static_cast<std::int32_t>(kDarwinSigusr1))) {
            return fail("write cb_r");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioRead, {cb_r}, ret, err) || err || ret != 0U) {
            return fail("aio_read");
        }
        if ((ctx.signals().pending_process & (1U << (kDarwinSigusr1 - 1U))) == 0U) {
            return fail("aio_read SIGEV_SIGNAL not posted");
        }
        ctx.signals().pending_process = 0U;

        // aio_suspend with {NULL, cb_r} returns 0 immediately
        std::array<std::byte, 16> lbytes{};
        put_u64(lbytes, 0U, 0U);
        put_u64(lbytes, 8U, cb_r);
        if (!vm.write(list, lbytes)) return fail("write list");
        if (!run_sys(vm, host, ctx, kDarwinSysAioSuspendNocancel, {list, 2U, 0U}, ret, err) || err || ret != 0U) {
            return fail("aio_suspend_nocancel");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cb_r}, ret, err) || err || ret != msg.size()) {
            return fail("aio_return read");
        }
        std::array<char, 9> got{};
        if (!vm.read(rbuf, std::as_writable_bytes(std::span{got}))) return fail("read rbuf");
        if (std::string_view{got.data(), got.size()} != msg) return fail("aio_read content mismatch");
    }

    // 2. O_APPEND aio_write + aio_fsync (O_SYNC, 0, O_DSYNC, invalid)
    {
        const std::uint64_t cb = base + 0x300U;
        const std::uint64_t buf = base + 0x380U;
        const std::string_view tail = "CD";
        if (!vm.write(buf, std::as_bytes(std::span{tail.data(), tail.size()}))) return fail("write tail");
        if (!write_aiocb(vm, cb, 4, 0, buf, 2U)) return fail("write append cb");
        if (!run_sys(vm, host, ctx, kDarwinSysAioWrite, {cb}, ret, err) || err || ret != 0U) return fail("aio_write append");
        if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cb}, ret, err) || err || ret != 2U) return fail("aio_return append");
        if (host.files[4].data.size() != 4U ||
            std::string_view{reinterpret_cast<const char*>(host.files[4].data.data()), 4U} != "ABCD") {
            return fail("O_APPEND aio_write did not append");
        }

        if (!run_sys(vm, host, ctx, kDarwinSysAioFsync, {0x1234U, cb}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("aio_fsync bad op EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioFsync, {kDarwinOpenFsync, cb}, ret, err) || err || ret != 0U) {
            return fail("aio_fsync O_SYNC");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cb}, ret, err) || err || ret != 0U || host.files[4].sync_count != 1) {
            return fail("aio_fsync O_SYNC return");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioFsync, {kDarwinOpenDsync, cb}, ret, err) || err || ret != 0U) {
            return fail("aio_fsync O_DSYNC");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cb}, ret, err) || err || ret != 0U || host.files[4].dsync_count != 1) {
            return fail("aio_fsync O_DSYNC return");
        }
    }

    // 3. EVFILT_AIO kqueue integration: userspace EV_ADD -> EPERM; SIGEV_KEVENT delivers ext[0]/ext[1] and auto-reaps
    {
        if (!run_sys(vm, host, ctx, kDarwinSysKqueue, {}, ret, err) || err) return fail("kqueue");
        const auto kq = static_cast<std::int32_t>(ret);

        const std::uint64_t ch = base + 0x400U;
        const std::uint64_t ev = base + 0x480U;
        std::array<std::byte, 48> kch{};
        put_u64(kch, 0U, base + 0x500U);
        put_u16(kch, 8U, static_cast<std::uint16_t>(kDarwinEvfiltAio));
        put_u16(kch, 10U, kDarwinEvAdd | kDarwinEvFlag0 /* must be stripped by kernel */);
        if (!vm.write(ch, kch)) return fail("write evfilt_aio change");
        if (!run_sys(vm, host, ctx, kDarwinSysKevent64,
                     {static_cast<std::uint64_t>(kq), ch, 1U, ev, 1U, 0U, 0U}, ret, err) || err || ret != 1U) {
            return fail("userspace EVFILT_AIO kevent64");
        }
        std::array<std::byte, 48> kev{};
        if (!vm.read(ev, kev) || (get_u16(kev, 10U) & kDarwinEvError) == 0U || get_u64(kev, 16U) != kDarwinErrnoEperm) {
            return fail("userspace EVFILT_AIO must report EPERM");
        }

        const std::uint64_t cb_k = base + 0x500U;
        const std::uint64_t kbuf = base + 0x580U;
        const std::string_view kmsg = "kevent";
        if (!vm.write(kbuf, std::as_bytes(std::span{kmsg.data(), kmsg.size()}))) return fail("write kbuf");
        if (!write_aiocb(vm, cb_k, 3, 0, kbuf, kmsg.size(), kDarwinSigevKevent, kq, 0xfeedfaceULL)) {
            return fail("write cb_k");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioWrite, {cb_k}, ret, err) || err || ret != 0U) {
            return fail("aio_write SIGEV_KEVENT");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysKevent64,
                     {static_cast<std::uint64_t>(kq), 0U, 0U, ev, 1U, 0U, 0U}, ret, err) || err || ret != 1U) {
            return fail("kevent64 receive EVFILT_AIO");
        }
        if (!vm.read(ev, kev) ||
            get_u64(kev, 0U) != cb_k ||
            static_cast<std::int16_t>(get_u16(kev, 8U)) != kDarwinEvfiltAio ||
            get_u32(kev, 12U) != 1U ||
            get_u64(kev, 24U) != 0xfeedfaceULL ||
            get_u64(kev, 32U) != 0U ||
            get_u64(kev, 40U) != kmsg.size()) {
            return fail("EVFILT_AIO payload mismatch");
        }
        // Delivering EVFILT_AIO reaped the entry (XNU filt_aioprocess).
        if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cb_k}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("EVFILT_AIO did not auto-reap");
        }
    }

    // 4. lio_listio (LIO_WAIT + LIO_NOWAIT with SIGEV_SIGNAL and LIO_NOP)
    {
        const std::uint64_t cb0 = base + 0x600U;
        const std::uint64_t cb1 = base + 0x680U;
        const std::uint64_t cb2 = base + 0x700U;
        const std::uint64_t b0 = base + 0x780U;
        const std::uint64_t b1 = base + 0x7a0U;
        const std::uint64_t list = base + 0x800U;
        const std::uint64_t sigp = base + 0x840U;
        const std::string_view m0 = "LISTIO";
        if (!vm.write(b0, std::as_bytes(std::span{m0.data(), m0.size()}))) return fail("write b0");
        if (!write_aiocb(vm, cb0, 3, 16, b0, m0.size(), 0, 0, 0, kDarwinLioWrite)) return fail("write lio cb0");
        if (!write_aiocb(vm, cb1, 3, 16, b1, m0.size(), 0, 0, 0, kDarwinLioRead)) return fail("write lio cb1");
        if (!write_aiocb(vm, cb2, -1, 0, 0, 0, 0, 0, 0, kDarwinLioNop)) return fail("write lio cb2");

        std::array<std::byte, 32> lptrs{};
        put_u64(lptrs, 0U, cb0);
        put_u64(lptrs, 8U, 0U);
        put_u64(lptrs, 16U, cb1);
        put_u64(lptrs, 24U, cb2);
        if (!vm.write(list, lptrs)) return fail("write lio list");

        std::array<std::byte, 32> sigev{};
        put_u32(sigev, 0U, static_cast<std::uint32_t>(kDarwinSigevSignal));
        put_u32(sigev, 4U, static_cast<std::uint32_t>(kDarwinSigusr2));
        if (!vm.write(sigp, sigev)) return fail("write lio sigp");

        if (!run_sys(vm, host, ctx, kDarwinSysLioListio, {kDarwinLioNowait, list, 4U, sigp}, ret, err) || err || ret != 0U) {
            return fail("lio_listio LIO_NOWAIT");
        }
        if ((ctx.signals().pending_process & (1U << (kDarwinSigusr2 - 1U))) == 0U) {
            return fail("lio_listio SIGEV_SIGNAL not posted");
        }
        ctx.signals().pending_process = 0U;

        if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cb0}, ret, err) || err || ret != 6U) return fail("lio cb0 ret");
        if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cb1}, ret, err) || err || ret != 6U) return fail("lio cb1 ret");
        if (!run_sys(vm, host, ctx, kDarwinSysAioError, {cb2}, ret, err) || err || ret != kDarwinErrnoEinval) return fail("lio nop err");
        if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cb2}, ret, err) || err || ret != 0U) return fail("lio nop ret");
        std::array<char, 6> got{};
        if (!vm.read(b1, std::as_writable_bytes(std::span{got})) || std::string_view{got.data(), 6U} != m0) {
            return fail("lio readback mismatch");
        }
    }

    // 5. Limits & validation: 16 per-process limit, pipe -> EAGAIN, unmapped read buffer -> EFAULT errorval
    {
        const std::uint64_t cbs = base + 0x1000U;
        const std::uint64_t buf = base + 0x2000U;
        for (std::size_t i = 0U; i < 16U; ++i) {
            if (!write_aiocb(vm, cbs + i * 80U, 3, 0, buf, 1U)) return fail("write limit cb");
            if (!run_sys(vm, host, ctx, kDarwinSysAioRead, {cbs + i * 80U}, ret, err) || err || ret != 0U) {
                return fail("limit fill");
            }
        }
        if (!write_aiocb(vm, cbs + 16U * 80U, 3, 0, buf, 1U)) return fail("write 17th cb");
        if (!run_sys(vm, host, ctx, kDarwinSysAioRead, {cbs + 16U * 80U}, ret, err) || !err || ret != kDarwinErrnoEagain) {
            return fail("17th aio_read should fail EAGAIN");
        }
        for (std::size_t i = 0U; i < 16U; ++i) {
            if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cbs + i * 80U}, ret, err) || err) return fail("reap limit");
        }
        // Pipe fd -> EAGAIN; read-only fd on aio_write -> EAGAIN; SIGEV_THREAD -> EAGAIN
        if (!write_aiocb(vm, cbs, 10, 0, buf, 1U)) return fail("pipe cb");
        if (!run_sys(vm, host, ctx, kDarwinSysAioRead, {cbs}, ret, err) || !err || ret != kDarwinErrnoEagain) {
            return fail("pipe aio_read EAGAIN");
        }
        if (!write_aiocb(vm, cbs, 5, 0, buf, 1U)) return fail("ro cb");
        if (!run_sys(vm, host, ctx, kDarwinSysAioWrite, {cbs}, ret, err) || !err || ret != kDarwinErrnoEagain) {
            return fail("ro aio_write EAGAIN");
        }
        if (!write_aiocb(vm, cbs, 3, 0, buf, 1U, kDarwinSigevThread, 0)) return fail("sigev_thread cb");
        if (!run_sys(vm, host, ctx, kDarwinSysAioRead, {cbs}, ret, err) || !err || ret != kDarwinErrnoEagain) {
            return fail("SIGEV_THREAD EAGAIN");
        }
        // Unmapped user buffer -> completes with errorval=EFAULT, returnval=0
        if (!write_aiocb(vm, cbs, 3, 0, 0xdeadbeef00ULL, 4U)) return fail("fault cb");
        if (!run_sys(vm, host, ctx, kDarwinSysAioRead, {cbs}, ret, err) || err || ret != 0U) return fail("fault submit");
        if (!run_sys(vm, host, ctx, kDarwinSysAioError, {cbs}, ret, err) || err || ret != kDarwinErrnoEfault) {
            return fail("fault aio_error EFAULT");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysAioReturn, {cbs}, ret, err) || err || ret != 0U) return fail("fault aio_return 0");
    }

    // 6. kern.aiomax / kern.aioprocmax / kern.aiothreads sysctls
    {
        const auto check_sysctl = [&](std::string_view name, std::uint32_t expected) -> bool {
            const std::uint64_t nva = base + 0x3000U;
            const std::uint64_t ova = base + 0x3100U;
            const std::uint64_t lva = base + 0x3120U;
            std::vector<std::byte> nb(name.size() + 1U, std::byte{0});
            std::memcpy(nb.data(), name.data(), name.size());
            std::array<std::byte, 8> lb{};
            put_u64(lb, 0U, 4U);
            if (!vm.write(nva, nb) || !vm.write(lva, lb)) return false;
            if (!run_sys(vm, host, ctx, kDarwinSysSysctlbyname, {nva, name.size(), ova, lva, 0U, 0U}, ret, err) || err) return false;
            std::array<std::byte, 4> out{};
            return static_cast<bool>(vm.read(ova, out)) && get_u32(out, 0U) == expected;
        };
        if (!check_sysctl("kern.aiomax", 90U) ||
            !check_sysctl("kern.aioprocmax", 16U) ||
            !check_sysctl("kern.aiothreads", 4U)) {
            return fail("kern.aio* sysctls");
        }
    }

    // 7. Per-thread CWD: __pthread_chdir (#348) & __pthread_fchdir (#349) + clear on bsdthread_terminate
    {
        const std::uint64_t pva = base + 0x4000U;
        const std::string_view dir_a = "/thread/dirA";
        std::vector<std::byte> pb(dir_a.size() + 1U, std::byte{0});
        std::memcpy(pb.data(), dir_a.data(), dir_a.size());
        if (!vm.write(pva, pb)) return fail("write dir_a");

        const MachThreadIdentity t1 = ctx.main_thread_identity();
        const MachThreadIdentity t2{0x200000002ULL, 0x10003U};

        // Revert without per-thread CWD -> EBADF
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadFchdir, {static_cast<std::uint64_t>(-1)}, ret, err, &t2) ||
            !err || ret != kDarwinErrnoEbadf) {
            return fail("pthread_fchdir(-1) without CWD EBADF");
        }
        // Set per-thread CWD on t2
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadChdir, {pva}, ret, err, &t2) || err || ret != 0U) {
            return fail("pthread_chdir");
        }
        if (host.proc_cwd != "/" || host.thread_cwds[t2.thread_id] != dir_a) {
            return fail("pthread_chdir mutated wrong CWD");
        }
        // Switch t2 via __pthread_fchdir(dirfd=6)
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadFchdir, {6U}, ret, err, &t2) || err || ret != 0U ||
            host.thread_cwds[t2.thread_id] != "/dir6") {
            return fail("pthread_fchdir(6)");
        }
        // Non-directory fd -> ENOTDIR
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadFchdir, {3U}, ret, err, &t2) || !err || ret != kDarwinErrnoEnotdir) {
            return fail("pthread_fchdir non-dir ENOTDIR");
        }
        // Revert via -1 -> 0, second -1 -> EBADF
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadFchdir, {static_cast<std::uint64_t>(-1)}, ret, err, &t2) || err || ret != 0U) {
            return fail("pthread_fchdir(-1) clear");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadFchdir, {static_cast<std::uint64_t>(-1)}, ret, err, &t2) ||
            !err || ret != kDarwinErrnoEbadf) {
            return fail("pthread_fchdir(-1) second EBADF");
        }
        // Set again on t2 and verify bsdthread_terminate clears it
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadChdir, {pva}, ret, err, &t2) || err) return fail("re-set thread cwd");
        const auto term = run_sys(vm, host, ctx, kDarwinSysBsdthreadTerminate, {0U, 0U, 0U, 0U}, ret, err, &t2);
        if (term.action != SyscallAction::exit_thread || host.last_cleared_tid != t2.thread_id || host.thread_cwds.count(t2.thread_id)) {
            return fail("bsdthread_terminate did not clear thread cwd");
        }
        // Main thread t1 remained untouched
        if (!run_sys(vm, host, ctx, kDarwinSysPthreadFchdir, {static_cast<std::uint64_t>(-1)}, ret, err, &t1) ||
            !err || ret != kDarwinErrnoEbadf) {
            return fail("main thread should not have thread cwd");
        }
    }

    return 0;
}
