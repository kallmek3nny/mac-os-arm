#include "macosarm/darwin_io.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <vector>

namespace {

using namespace macosarm;

class TestIoHost final : public DarwinHostServices {
public:
    explicit TestIoHost(bool allow_ext = false) : io_engine_(allow_ext) {}

    struct Entry {
        bool cloexec{};
        std::shared_ptr<GuestIoObject> io;
    };

    std::int32_t alloc_fd(std::shared_ptr<GuestIoObject> io) {
        std::int32_t fd = 3;
        while (fds_.contains(fd)) ++fd;
        fds_.emplace(fd, Entry{false, std::move(io)});
        return fd;
    }

    GuestIoDescriptorBridge bridge() {
        return {
            [this](std::int32_t fd) -> std::shared_ptr<void> {
                const auto it = fds_.find(fd);
                if (it == fds_.end()) return nullptr;
                return std::make_shared<Entry>(Entry{false, it->second.io});
            },
            [this](std::shared_ptr<void> boxed) -> std::int32_t {
                auto e = std::static_pointer_cast<Entry>(std::move(boxed));
                return e ? alloc_fd(e->io) : -1;
            },
            [this](std::span<HostPollQuery> q) -> std::uint32_t {
                return query_descriptor_readiness(q);
            },
        };
    }

    HostWriteResult write(std::int32_t fd, std::span<const std::byte> data) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, kDarwinErrnoEbadf};
        return io_engine_.write(*it->second.io, data);
    }
    HostReadResult read(std::int32_t fd, std::span<std::byte> out) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, kDarwinErrnoEbadf};
        return io_engine_.read(*it->second.io, out);
    }
    HostCloseResult close(std::int32_t fd) override {
        return {fds_.erase(fd) ? 0U : kDarwinErrnoEbadf};
    }
    HostStatResult file_status(std::int32_t fd) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {{}, kDarwinErrnoEbadf};
        HostFileStatus st{};
        st.mode = it->second.io->darwin_mode();
        st.link_count = 1;
        return {st, 0};
    }
    HostOpenResult open_file(std::string_view path, std::uint32_t flags, std::uint32_t) override {
        const bool nb = (flags & kDarwinOpenNonblock) != 0U;
        if (path == "/dev/ptmx") {
            auto r = io_engine_.open_pty_master(nb);
            if (r.error != 0U) return {0, r.error};
            return {alloc_fd(std::move(r.object)), 0};
        }
        if (path.starts_with("/dev/ttys")) {
            auto r = io_engine_.open_pty_slave(path, nb);
            if (r.error != 0U) return {0, r.error};
            return {alloc_fd(std::move(r.object)), 0};
        }
        return {0, kDarwinErrnoEnoent};
    }
    std::uint32_t descriptor_pty_ioctl(
        std::int32_t fd, std::uint32_t command, std::span<std::byte> arg_bytes, std::uint32_t caller_pid) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return kDarwinErrnoEbadf;
        return io_engine_.pty_ioctl(*it->second.io, command, arg_bytes, caller_pid);
    }
    HostTerminalResult terminal_status(std::int32_t fd) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, 0, 0, 0, kDarwinErrnoEbadf};
        if (it->second.io->kind() == GuestIoKind::pty_master || it->second.io->kind() == GuestIoKind::pty_slave) {
            return {24, 80, 0, 0, 0};
        }
        return {0, 0, 0, 0, kDarwinErrnoEnotty};
    }
    HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {false, 0, kDarwinErrnoEbadf};
        return {it->second.cloexec, it->second.io->status_flags(), 0};
    }
    HostSetStatusFlagsResult set_status_flags(std::int32_t fd, std::uint32_t flags) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {kDarwinErrnoEbadf};
        it->second.io->set_nonblocking((flags & kDarwinOpenNonblock) != 0U);
        return {0};
    }
    HostFileModeResult set_nonblocking_io(std::int32_t fd, bool nb) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {kDarwinErrnoEbadf};
        it->second.io->set_nonblocking(nb);
        return {0};
    }
    HostSetNoSigpipeResult set_no_sigpipe(std::int32_t fd, bool enabled) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {kDarwinErrnoEbadf};
        it->second.io->set_no_sigpipe(enabled);
        return {0};
    }
    HostNoSigpipeResult no_sigpipe(std::int32_t fd) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {false, kDarwinErrnoEbadf};
        return {it->second.io->no_sigpipe(), 0};
    }
    HostMonotonicTimeResult monotonic_time() override {
        return {now_ns_, 0};
    }
    HostPipeResult create_pipe() override {
        auto pair = io_engine_.create_pipe();
        if (pair.error) return {-1, -1, pair.error};
        const auto r = alloc_fd(std::move(pair.read_end));
        const auto w = alloc_fd(std::move(pair.write_end));
        return {r, w, 0};
    }
    std::uint32_t query_descriptor_readiness(std::span<HostPollQuery> queries) override {
        for (auto& q : queries) {
            q.revents = 0;
            if (q.fd < 0) continue;
            const auto it = fds_.find(q.fd);
            if (it == fds_.end()) { q.revents = kDarwinPollNval; continue; }
            io_engine_.query_object_readiness(*it->second.io, q);
        }
        return 0;
    }
    std::uint32_t descriptor_bytes_available(std::int32_t fd, std::uint32_t& bytes) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return kDarwinErrnoEbadf;
        return io_engine_.bytes_available(*it->second.io, bytes);
    }
    HostKqueueResult create_kqueue(bool guarded, std::uint64_t guard, std::uint32_t guard_flags) override {
        auto created = io_engine_.create_kqueue(guarded, guard, guard_flags);
        if (created.error) return {-1, created.error};
        return {alloc_fd(std::move(created.object)), 0};
    }
    HostKeventResult poll_kqueue(std::int32_t kq_fd, std::span<const DarwinKevent> changes,
                                 std::span<DarwinKevent> events, std::uint64_t now_ns,
                                 std::uint32_t pending_signals) override {
        const auto it = fds_.find(kq_fd);
        if (it == fds_.end()) return {0, kDarwinErrnoEbadf, std::nullopt, false};
        return io_engine_.poll_kqueue(*it->second.io, changes, events, now_ns, pending_signals, bridge());
    }
    HostSocketResult create_socket(std::int32_t d, std::int32_t t, std::int32_t p) override {
        auto res = io_engine_.create_socket(d, t, p);
        if (res.error) return {-1, res.error};
        return {alloc_fd(std::move(res.object)), 0};
    }
    HostSocketPairResult create_socketpair(std::int32_t d, std::int32_t t, std::int32_t p) override {
        auto res = io_engine_.create_socketpair(d, t, p);
        if (res.error) return {-1, -1, res.error};
        const auto a = alloc_fd(std::move(res.first));
        const auto b = alloc_fd(std::move(res.second));
        return {a, b, 0};
    }
    HostCloseResult bind_socket(std::int32_t fd, std::span<const std::byte> a) override {
        const auto it = fds_.find(fd);
        return {it == fds_.end() ? kDarwinErrnoEbadf : io_engine_.bind(*it->second.io, a)};
    }
    HostCloseResult listen_socket(std::int32_t fd, std::int32_t b) override {
        const auto it = fds_.find(fd);
        return {it == fds_.end() ? kDarwinErrnoEbadf : io_engine_.listen(*it->second.io, b)};
    }
    HostSocketTransferResult accept_socket(std::int32_t fd, bool nb) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, -1, 0, {}, {}, {}, kDarwinErrnoEbadf};
        auto res = io_engine_.accept(*it->second.io, nb);
        if (res.error) return {0, -1, 0, {}, {}, {}, res.error};
        return {0, alloc_fd(std::move(res.client)), 0, std::move(res.peer_address), {}, {}, 0};
    }
    HostCloseResult connect_socket(std::int32_t fd, std::span<const std::byte> a, bool nb) override {
        const auto it = fds_.find(fd);
        return {it == fds_.end() ? kDarwinErrnoEbadf : io_engine_.connect(*it->second.io, a, nb)};
    }
    HostSocketTransferResult send_socket(std::int32_t fd, std::span<const std::byte> d, std::uint32_t f,
                                         std::span<const std::byte> dest, std::span<const std::int32_t> fds) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, -1, 0, {}, {}, {}, kDarwinErrnoEbadf};
        return io_engine_.send(*it->second.io, d, f, dest, fds, bridge());
    }
    HostSocketTransferResult recv_socket(std::int32_t fd, std::span<std::byte> buf, std::uint32_t f,
                                         bool wa, bool wf) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, -1, 0, {}, {}, {}, kDarwinErrnoEbadf};
        return io_engine_.recv(*it->second.io, buf, f, wa, wf, bridge());
    }
    HostCloseResult shutdown_socket(std::int32_t fd, std::int32_t how) override {
        const auto it = fds_.find(fd);
        return {it == fds_.end() ? kDarwinErrnoEbadf : io_engine_.shutdown(*it->second.io, how)};
    }
    HostSocketTransferResult socket_address(std::int32_t fd, bool peer) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, -1, 0, {}, {}, {}, kDarwinErrnoEbadf};
        return io_engine_.address(*it->second.io, peer);
    }
    HostCloseResult set_socket_option(std::int32_t fd, std::int32_t l, std::int32_t o,
                                      std::span<const std::byte> v) override {
        const auto it = fds_.find(fd);
        return {it == fds_.end() ? kDarwinErrnoEbadf : io_engine_.set_option(*it->second.io, l, o, v)};
    }
    HostSocketTransferResult get_socket_option(std::int32_t fd, std::int32_t l, std::int32_t o,
                                               std::size_t m) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, -1, 0, {}, {}, {}, kDarwinErrnoEbadf};
        return io_engine_.get_option(*it->second.io, l, o, m);
    }

    std::uint64_t now_ns_{1000000000ULL};

private:
    GuestIoEngine io_engine_;
    std::map<std::int32_t, Entry> fds_;
};

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond << '\n';                           \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

SyscallDispatchResult call(CpuState& s, GuestAddressSpace& vm, DarwinHostServices& host,
                           MachContext& mach, std::uint64_t num) {
    s.x[16] = num;
    return dispatch_darwin_syscall(s, vm, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, host, mach);
}

void put_u16(GuestAddressSpace& vm, std::uint64_t a, std::uint16_t v) {
    std::array<std::byte, 2> b{std::byte(v & 0xffU), std::byte((v >> 8U) & 0xffU)};
    if (!vm.write(a, b)) std::abort();
}
void put_u32(GuestAddressSpace& vm, std::uint64_t a, std::uint32_t v) {
    std::array<std::byte, 4> b{};
    for (std::size_t i = 0; i < 4; ++i) b[i] = std::byte((v >> (i * 8U)) & 0xffU);
    if (!vm.write(a, b)) std::abort();
}
void put_u64(GuestAddressSpace& vm, std::uint64_t a, std::uint64_t v) {
    std::array<std::byte, 8> b{};
    for (std::size_t i = 0; i < 8; ++i) b[i] = std::byte((v >> (i * 8U)) & 0xffU);
    if (!vm.write(a, b)) std::abort();
}
std::uint16_t get_u16(const GuestAddressSpace& vm, std::uint64_t a) {
    std::array<std::byte, 2> b{};
    if (!vm.read(a, b)) std::abort();
    return static_cast<std::uint16_t>(std::to_integer<unsigned char>(b[0]) | (std::to_integer<unsigned char>(b[1]) << 8U));
}
std::uint32_t get_u32(const GuestAddressSpace& vm, std::uint64_t a) {
    std::array<std::byte, 4> b{};
    if (!vm.read(a, b)) std::abort();
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[i])) << (i * 8U);
    return v;
}
std::uint64_t get_u64(const GuestAddressSpace& vm, std::uint64_t a) {
    std::array<std::byte, 8> b{};
    if (!vm.read(a, b)) std::abort();
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[i])) << (i * 8U);
    return v;
}

int test_pipe_poll_select_kqueue() {
    GuestAddressSpace vm;
    CHECK(vm.map(0x100000, 0x20000, Protection::read | Protection::write));
    TestIoHost host;
    MachContext mach;
    CpuState s{};

    // pipe() -> x0=rfd, x1=wfd
    CHECK(call(s, vm, host, mach, kDarwinSysPipe));
    CHECK((s.pstate & kA64PstateCarry) == 0);
    const auto rfd = static_cast<std::int32_t>(s.x[0]);
    const auto wfd = static_cast<std::int32_t>(s.x[1]);
    CHECK(rfd >= 3 && wfd >= 3 && rfd != wfd);

    // Write "hello" to pipe.
    const std::array<std::byte, 5> msg{std::byte{'h'}, std::byte{'e'}, std::byte{'l'}, std::byte{'l'}, std::byte{'o'}};
    CHECK(vm.write(0x100000, msg));
    s.x[0] = static_cast<std::uint64_t>(wfd);
    s.x[1] = 0x100000;
    s.x[2] = 5;
    CHECK(call(s, vm, host, mach, kDarwinSysWrite));
    CHECK((s.pstate & kA64PstateCarry) == 0 && s.x[0] == 5);

    // ioctl(rfd, FIONREAD) -> 5
    s.x[0] = static_cast<std::uint64_t>(rfd);
    s.x[1] = kDarwinIoctlFionread;
    s.x[2] = 0x100100;
    CHECK(call(s, vm, host, mach, kDarwinSysIoctl));
    CHECK((s.pstate & kA64PstateCarry) == 0 && get_u32(vm, 0x100100) == 5);

    // poll({rfd, POLLIN}, {999, POLLIN}) -> 2 ready (rfd POLLIN, 999 POLLNVAL)
    put_u32(vm, 0x100200, static_cast<std::uint32_t>(rfd));
    put_u16(vm, 0x100204, static_cast<std::uint16_t>(kDarwinPollIn));
    put_u16(vm, 0x100206, 0);
    put_u32(vm, 0x100208, 999U);
    put_u16(vm, 0x10020c, static_cast<std::uint16_t>(kDarwinPollIn));
    put_u16(vm, 0x10020e, 0);
    s.x[0] = 0x100200;
    s.x[1] = 2;
    s.x[2] = 0;
    CHECK(call(s, vm, host, mach, kDarwinSysPoll));
    CHECK((s.pstate & kA64PstateCarry) == 0 && s.x[0] == 2);
    CHECK((get_u16(vm, 0x100206) & kDarwinPollIn) != 0);
    CHECK((get_u16(vm, 0x10020e) & kDarwinPollNval) != 0);

    // select on rfd (read) and wfd (write) -> 2 bits set
    put_u32(vm, 0x100300, 1U << static_cast<unsigned>(rfd));
    put_u32(vm, 0x100304, 1U << static_cast<unsigned>(wfd));
    put_u64(vm, 0x100310, 0);
    put_u32(vm, 0x100318, 0);
    s.x[0] = static_cast<std::uint64_t>(std::max(rfd, wfd) + 1);
    s.x[1] = 0x100300;
    s.x[2] = 0x100304;
    s.x[3] = 0;
    s.x[4] = 0x100310;
    CHECK(call(s, vm, host, mach, kDarwinSysSelect));
    CHECK((s.pstate & kA64PstateCarry) == 0 && s.x[0] == 2);
    CHECK(get_u32(vm, 0x100300) == (1U << static_cast<unsigned>(rfd)));
    CHECK(get_u32(vm, 0x100304) == (1U << static_cast<unsigned>(wfd)));

    // kqueue + EVFILT_READ + EVFILT_USER + EVFILT_TIMER
    CHECK(call(s, vm, host, mach, kDarwinSysKqueue));
    CHECK((s.pstate & kA64PstateCarry) == 0);
    const auto kq = static_cast<std::int32_t>(s.x[0]);

    // Register 3 filters: READ on rfd, USER id=77 triggered, TIMER id=88 10ms
    const std::uint64_t ch = 0x101000;
    const std::uint64_t ev = 0x102000;
    // [0] EVFILT_READ rfd
    put_u64(vm, ch + 0, static_cast<std::uint64_t>(rfd));
    put_u16(vm, ch + 8, static_cast<std::uint16_t>(kDarwinEvfiltRead));
    put_u16(vm, ch + 10, kDarwinEvAdd);
    put_u32(vm, ch + 12, 0);
    put_u64(vm, ch + 16, 0);
    put_u64(vm, ch + 24, 0x1111ULL);
    // [1] EVFILT_USER 77 with NOTE_TRIGGER | NOTE_FFOR | 0x42
    put_u64(vm, ch + 32, 77ULL);
    put_u16(vm, ch + 40, static_cast<std::uint16_t>(kDarwinEvfiltUser));
    put_u16(vm, ch + 42, kDarwinEvAdd | kDarwinEvClear);
    put_u32(vm, ch + 44, kDarwinNoteTrigger | kDarwinNoteFfOr | 0x42U);
    put_u64(vm, ch + 48, 0);
    put_u64(vm, ch + 56, 0x2222ULL);
    // [2] EVFILT_TIMER 88 10ms ONESHOT
    put_u64(vm, ch + 64, 88ULL);
    put_u16(vm, ch + 72, static_cast<std::uint16_t>(kDarwinEvfiltTimer));
    put_u16(vm, ch + 74, kDarwinEvAdd | kDarwinEvOneshot);
    put_u32(vm, ch + 76, 0);
    put_u64(vm, ch + 80, 10ULL);
    put_u64(vm, ch + 88, 0x3333ULL);

    put_u64(vm, 0x100400, 0);
    put_u64(vm, 0x100408, 0);
    s.x[0] = static_cast<std::uint64_t>(kq);
    s.x[1] = ch;
    s.x[2] = 3;
    s.x[3] = ev;
    s.x[4] = 8;
    s.x[5] = 0x100400;
    CHECK(call(s, vm, host, mach, kDarwinSysKevent));
    CHECK((s.pstate & kA64PstateCarry) == 0 && s.x[0] == 2); // READ + USER ready, TIMER not yet
    CHECK(get_u64(vm, ev + 0) == static_cast<std::uint64_t>(rfd) && get_u64(vm, ev + 16) == 5);
    CHECK(get_u64(vm, ev + 32) == 77ULL && get_u32(vm, ev + 44) == 0x42U);

    // Advance time 15ms -> TIMER fires!
    host.now_ns_ += 15000000ULL;
    // Drain pipe first so only timer fires.
    s.x[0] = static_cast<std::uint64_t>(rfd);
    s.x[1] = 0x100500;
    s.x[2] = 16;
    CHECK(call(s, vm, host, mach, kDarwinSysRead));
    CHECK((s.pstate & kA64PstateCarry) == 0 && s.x[0] == 5);

    s.x[0] = static_cast<std::uint64_t>(kq);
    s.x[1] = 0;
    s.x[2] = 0;
    s.x[3] = ev;
    s.x[4] = 8;
    s.x[5] = 0x100400;
    CHECK(call(s, vm, host, mach, kDarwinSysKevent));
    CHECK((s.pstate & kA64PstateCarry) == 0 && s.x[0] == 1);
    CHECK(get_u64(vm, ev + 0) == 88ULL && get_u64(vm, ev + 16) == 1);

    // Close read end -> write returns EPIPE and posts SIGPIPE!
    s.x[0] = static_cast<std::uint64_t>(rfd);
    CHECK(call(s, vm, host, mach, kDarwinSysClose));
    s.x[0] = static_cast<std::uint64_t>(wfd);
    s.x[1] = 0x100000;
    s.x[2] = 1;
    CHECK(call(s, vm, host, mach, kDarwinSysWrite));
    CHECK((s.pstate & kA64PstateCarry) != 0 && s.x[0] == kDarwinErrnoEpipe);
    CHECK((mach.thread_signals(mach.main_thread_identity().thread_id).pending & (1U << (kDarwinSigpipe - 1U))) != 0U);
    return 0;
}

int test_unix_and_inet_sockets() {
    GuestAddressSpace vm;
    CHECK(vm.map(0x100000, 0x20000, Protection::read | Protection::write));
    TestIoHost host(false); // loopback only
    MachContext mach;
    CpuState s{};

    // 1. AF_UNIX socketpair + SCM_RIGHTS passing a live pipe read fd!
    s.x[0] = kDarwinAfUnix;
    s.x[1] = kDarwinSockStream;
    s.x[2] = 0;
    s.x[3] = 0x100000;
    CHECK(call(s, vm, host, mach, kDarwinSysSocketpair));
    CHECK((s.pstate & kA64PstateCarry) == 0);
    const auto sv0 = static_cast<std::int32_t>(get_u32(vm, 0x100000));
    const auto sv1 = static_cast<std::int32_t>(get_u32(vm, 0x100004));

    CHECK(call(s, vm, host, mach, kDarwinSysPipe));
    const auto pr = static_cast<std::int32_t>(s.x[0]);
    const auto pw = static_cast<std::int32_t>(s.x[1]);
    const std::array<std::byte, 4> token{std::byte{'P'}, std::byte{'A'}, std::byte{'S'}, std::byte{'S'}};
    CHECK(vm.write(0x100020, token));
    s.x[0] = static_cast<std::uint64_t>(pw);
    s.x[1] = 0x100020;
    s.x[2] = 4;
    CHECK(call(s, vm, host, mach, kDarwinSysWrite));

    // Build msghdr for sendmsg with 1 byte + SCM_RIGHTS(pr)
    const std::array<std::byte, 1> bang{std::byte{'!'}};
    CHECK(vm.write(0x100040, bang));
    put_u64(vm, 0x100060, 0x100040); // iov_base
    put_u64(vm, 0x100068, 1);        // iov_len
    // cmsghdr (16 bytes): len=16, level=SOL_SOCKET, type=SCM_RIGHTS, fd=pr
    put_u32(vm, 0x100080, 16);
    put_u32(vm, 0x100084, static_cast<std::uint32_t>(kDarwinSolSocket));
    put_u32(vm, 0x100088, static_cast<std::uint32_t>(kDarwinScmRights));
    put_u32(vm, 0x10008c, static_cast<std::uint32_t>(pr));
    // msghdr (48 bytes @ 0x100100)
    put_u64(vm, 0x100100, 0);
    put_u32(vm, 0x100108, 0);
    put_u64(vm, 0x100110, 0x100060);
    put_u32(vm, 0x100118, 1);
    put_u64(vm, 0x100120, 0x100080);
    put_u32(vm, 0x100128, 16);
    put_u32(vm, 0x10012c, 0);
    s.x[0] = static_cast<std::uint64_t>(sv0);
    s.x[1] = 0x100100;
    s.x[2] = 0;
    CHECK(call(s, vm, host, mach, kDarwinSysSendmsg));
    CHECK((s.pstate & kA64PstateCarry) == 0 && s.x[0] == 1);

    // Close original pr, receive passed fd on sv1, and read "PASS" from it!
    s.x[0] = static_cast<std::uint64_t>(pr);
    CHECK(call(s, vm, host, mach, kDarwinSysClose));

    put_u64(vm, 0x100200, 0x100240); // recv iov_base
    put_u64(vm, 0x100208, 8);
    put_u64(vm, 0x100260, 0);
    put_u32(vm, 0x100268, 0);
    put_u64(vm, 0x100270, 0x100200);
    put_u32(vm, 0x100278, 1);
    put_u64(vm, 0x100280, 0x1002c0);
    put_u32(vm, 0x100288, 32);
    put_u32(vm, 0x10028c, 0);
    s.x[0] = static_cast<std::uint64_t>(sv1);
    s.x[1] = 0x100260;
    s.x[2] = 0;
    CHECK(call(s, vm, host, mach, kDarwinSysRecvmsg));
    CHECK((s.pstate & kA64PstateCarry) == 0 && s.x[0] == 1);
    CHECK(get_u32(vm, 0x100288) == 16);
    const auto passed_fd = static_cast<std::int32_t>(get_u32(vm, 0x1002cc));
    CHECK(passed_fd >= 3);

    s.x[0] = static_cast<std::uint64_t>(passed_fd);
    s.x[1] = 0x100300;
    s.x[2] = 4;
    CHECK(call(s, vm, host, mach, kDarwinSysRead));
    CHECK((s.pstate & kA64PstateCarry) == 0 && s.x[0] == 4);
    std::array<std::byte, 4> got{};
    CHECK(vm.read(0x100300, got));
    CHECK(got == token);

    // 2. AF_INET UDP loopback + security policy denying external IP (8.8.8.8) with EACCES!
    s.x[0] = kDarwinAfInet;
    s.x[1] = kDarwinSockDgram;
    s.x[2] = 0;
    CHECK(call(s, vm, host, mach, kDarwinSysSocket));
    CHECK((s.pstate & kA64PstateCarry) == 0);
    const auto udp_srv = static_cast<std::int32_t>(s.x[0]);

    // Bind 127.0.0.1:0
    std::array<std::byte, 16> sin{};
    sin[0] = std::byte{16};
    sin[1] = static_cast<std::byte>(kDarwinAfInet);
    sin[4] = std::byte{127};
    sin[7] = std::byte{1};
    CHECK(vm.write(0x100400, sin));
    s.x[0] = static_cast<std::uint64_t>(udp_srv);
    s.x[1] = 0x100400;
    s.x[2] = 16;
    CHECK(call(s, vm, host, mach, kDarwinSysBind));
    CHECK((s.pstate & kA64PstateCarry) == 0);

    // getsockname -> ephemeral port
    put_u32(vm, 0x100420, 16);
    s.x[0] = static_cast<std::uint64_t>(udp_srv);
    s.x[1] = 0x100430;
    s.x[2] = 0x100420;
    CHECK(call(s, vm, host, mach, kDarwinSysGetsockname));
    CHECK((s.pstate & kA64PstateCarry) == 0);
    std::array<std::byte, 16> bound_sin{};
    CHECK(vm.read(0x100430, bound_sin));
    CHECK(bound_sin[1] == static_cast<std::byte>(kDarwinAfInet));
    CHECK(bound_sin[2] != std::byte{0} || bound_sin[3] != std::byte{0});

    // External IP 8.8.8.8:53 must fail with EACCES when allow_external_network == false!
    std::array<std::byte, 16> ext_sin{};
    ext_sin[0] = std::byte{16};
    ext_sin[1] = static_cast<std::byte>(kDarwinAfInet);
    ext_sin[3] = std::byte{53};
    ext_sin[4] = ext_sin[5] = ext_sin[6] = ext_sin[7] = std::byte{8};
    CHECK(vm.write(0x100450, ext_sin));
    s.x[0] = static_cast<std::uint64_t>(udp_srv);
    s.x[1] = 0x100020;
    s.x[2] = 4;
    s.x[3] = 0;
    s.x[4] = 0x100450;
    s.x[5] = 16;
    CHECK(call(s, vm, host, mach, kDarwinSysSendto));
    CHECK((s.pstate & kA64PstateCarry) != 0 && s.x[0] == kDarwinErrnoEacces);

    // Loopback sendto -> recvfrom succeeds!
    s.x[0] = kDarwinAfInet;
    s.x[1] = kDarwinSockDgram;
    s.x[2] = 0;
    CHECK(call(s, vm, host, mach, kDarwinSysSocket));
    const auto udp_cli = static_cast<std::int32_t>(s.x[0]);
    s.x[0] = static_cast<std::uint64_t>(udp_cli);
    s.x[1] = 0x100020;
    s.x[2] = 4;
    s.x[3] = 0;
    s.x[4] = 0x100430;
    s.x[5] = 16;
    CHECK(call(s, vm, host, mach, kDarwinSysSendto));
    CHECK((s.pstate & kA64PstateCarry) == 0 && s.x[0] == 4);

    // Poll briefly until loopback datagram arrives.
    bool recvd_ok = false;
    for (int attempt = 0; attempt < 50; ++attempt) {
        put_u32(vm, 0x100470, 16);
        s.x[0] = static_cast<std::uint64_t>(udp_srv);
        s.x[1] = 0x100500;
        s.x[2] = 16;
        s.x[3] = 0;
        s.x[4] = 0x100480;
        s.x[5] = 0x100470;
        CHECK(call(s, vm, host, mach, kDarwinSysRecvfrom));
        if ((s.pstate & kA64PstateCarry) == 0) {
            CHECK(s.x[0] == 4);
            std::array<std::byte, 4> udp_got{};
            CHECK(vm.read(0x100500, udp_got));
            CHECK(udp_got == token);
            recvd_ok = true;
            break;
        }
    }
    CHECK(recvd_ok);

    return 0;
}

int test_pty_termios_and_job_control() {
    GuestAddressSpace vm;
    CHECK(vm.map(0x100000, GuestAddressSpace::kPageSize, Protection::read | Protection::write));
    TestIoHost host;
    MachContext mach;
    CpuState s{};

    // 1. Open /dev/ptmx (posix_openpt).
    const char ptmx[] = "/dev/ptmx";
    CHECK(vm.write(0x100000, std::as_bytes(std::span{ptmx})));
    s.x[0] = 0x100000;
    s.x[1] = kDarwinOpenReadWrite | kDarwinOpenNonblock;
    s.x[2] = 0;
    CHECK(call(s, vm, host, mach, kDarwinSysOpen));
    CHECK((s.pstate & kA64PstateCarry) == 0);
    const auto master = static_cast<std::int32_t>(s.x[0]);

    // 2. TIOCPTYGNAME returns "/dev/ttys000"; opening before TIOCPTYUNLK returns EACCES.
    s = {};
    s.x[0] = static_cast<std::uint64_t>(master);
    s.x[1] = kDarwinIoctlTiocptygname;
    s.x[2] = 0x100100;
    CHECK(call(s, vm, host, mach, kDarwinSysIoctl));
    CHECK((s.pstate & kA64PstateCarry) == 0);
    std::array<std::byte, 16> name_buf{};
    CHECK(vm.read(0x100100, name_buf));
    CHECK(std::string(reinterpret_cast<const char*>(name_buf.data())) == "/dev/ttys000");

    s = {};
    s.x[0] = 0x100100;
    s.x[1] = kDarwinOpenReadWrite | kDarwinOpenNonblock;
    CHECK(call(s, vm, host, mach, kDarwinSysOpen));
    CHECK((s.pstate & kA64PstateCarry) != 0 && s.x[0] == kDarwinErrnoEacces);

    // 3. TIOCPTYGRANT + TIOCPTYUNLK allow opening slave /dev/ttys000.
    s = {};
    s.x[0] = static_cast<std::uint64_t>(master);
    s.x[1] = kDarwinIoctlTiocptygrant;
    CHECK(call(s, vm, host, mach, kDarwinSysIoctl) && (s.pstate & kA64PstateCarry) == 0);
    s = {};
    s.x[0] = static_cast<std::uint64_t>(master);
    s.x[1] = kDarwinIoctlTiocptyunlk;
    CHECK(call(s, vm, host, mach, kDarwinSysIoctl) && (s.pstate & kA64PstateCarry) == 0);

    s = {};
    s.x[0] = 0x100100;
    s.x[1] = kDarwinOpenReadWrite | kDarwinOpenNonblock;
    CHECK(call(s, vm, host, mach, kDarwinSysOpen));
    CHECK((s.pstate & kA64PstateCarry) == 0);
    const auto slave = static_cast<std::int32_t>(s.x[0]);

    // 4. Canonical line editing: write "ab\x7fc\n" on master -> slave reads "ac\n", master reads echo!
    const std::array<std::byte, 5> in_line{
        std::byte{'a'}, std::byte{'b'}, std::byte{0x7f}, std::byte{'c'}, std::byte{'\n'}};
    CHECK(vm.write(0x100200, in_line));
    s = {};
    s.x[0] = static_cast<std::uint64_t>(master);
    s.x[1] = 0x100200;
    s.x[2] = in_line.size();
    CHECK(call(s, vm, host, mach, kDarwinSysWrite) && (s.pstate & kA64PstateCarry) == 0 && s.x[0] == 5);

    s = {};
    s.x[0] = static_cast<std::uint64_t>(slave);
    s.x[1] = 0x100240;
    s.x[2] = 16;
    CHECK(call(s, vm, host, mach, kDarwinSysRead) && (s.pstate & kA64PstateCarry) == 0 && s.x[0] == 3);
    std::array<std::byte, 3> slave_got{};
    CHECK(vm.read(0x100240, slave_got));
    CHECK(slave_got[0] == std::byte{'a'} && slave_got[1] == std::byte{'c'} && slave_got[2] == std::byte{'\n'});

    // 5. Slave write "ok\n" expands NL -> CRLF on master (OPOST|ONLCR).
    // Drain echo first.
    s = {};
    s.x[0] = static_cast<std::uint64_t>(master);
    s.x[1] = 0x100280;
    s.x[2] = 64;
    CHECK(call(s, vm, host, mach, kDarwinSysRead) && (s.pstate & kA64PstateCarry) == 0 && s.x[0] >= 5);

    const std::array<std::byte, 3> ok_nl{std::byte{'o'}, std::byte{'k'}, std::byte{'\n'}};
    CHECK(vm.write(0x100300, ok_nl));
    s = {};
    s.x[0] = static_cast<std::uint64_t>(slave);
    s.x[1] = 0x100300;
    s.x[2] = 3;
    CHECK(call(s, vm, host, mach, kDarwinSysWrite) && (s.pstate & kA64PstateCarry) == 0 && s.x[0] == 3);

    s = {};
    s.x[0] = static_cast<std::uint64_t>(master);
    s.x[1] = 0x100340;
    s.x[2] = 16;
    CHECK(call(s, vm, host, mach, kDarwinSysRead) && (s.pstate & kA64PstateCarry) == 0 && s.x[0] == 4);
    std::array<std::byte, 4> crlf{};
    CHECK(vm.read(0x100340, crlf));
    CHECK(crlf[0] == std::byte{'o'} && crlf[1] == std::byte{'k'} &&
          crlf[2] == std::byte{'\r'} && crlf[3] == std::byte{'\n'});

    // 6. TIOCSWINSZ / TIOCGWINSZ + TIOCGETA / TIOCSETA raw mode + setpgid / setsid / TIOCSPGRP / TIOCGPGRP.
    const std::array<std::uint16_t, 4> ws_in{42U, 132U, 800U, 600U};
    CHECK(vm.write(0x100400, std::as_bytes(std::span{ws_in})));
    s = {};
    s.x[0] = static_cast<std::uint64_t>(slave);
    s.x[1] = kDarwinIoctlTiocswinsz;
    s.x[2] = 0x100400;
    CHECK(call(s, vm, host, mach, kDarwinSysIoctl) && (s.pstate & kA64PstateCarry) == 0);
    s = {};
    s.x[0] = static_cast<std::uint64_t>(master);
    s.x[1] = kDarwinIoctlTiocgwinsz;
    s.x[2] = 0x100420;
    CHECK(call(s, vm, host, mach, kDarwinSysIoctl) && (s.pstate & kA64PstateCarry) == 0);
    std::array<std::uint16_t, 4> ws_out{};
    CHECK(vm.read(0x100420, std::as_writable_bytes(std::span{ws_out})));
    CHECK(ws_out == ws_in);

    s = {};
    CHECK(call(s, vm, host, mach, kDarwinSysSetsid) && (s.pstate & kA64PstateCarry) == 0 && s.x[0] == mach.process_id());
    put_u32(vm, 0x100440, mach.process_id());
    s = {};
    s.x[0] = static_cast<std::uint64_t>(slave);
    s.x[1] = kDarwinIoctlTiocspgrp;
    s.x[2] = 0x100440;
    CHECK(call(s, vm, host, mach, kDarwinSysIoctl) && (s.pstate & kA64PstateCarry) == 0);
    s = {};
    s.x[0] = static_cast<std::uint64_t>(slave);
    s.x[1] = kDarwinIoctlTiocgpgrp;
    s.x[2] = 0x100444;
    CHECK(call(s, vm, host, mach, kDarwinSysIoctl) && (s.pstate & kA64PstateCarry) == 0);
    CHECK(get_u32(vm, 0x100444) == mach.process_id());

    return 0;
}

} // namespace

int main() {
    if (test_pipe_poll_select_kqueue() != 0) return 1;
    if (test_unix_and_inet_sockets() != 0) return 1;
    if (test_pty_termios_and_job_control() != 0) return 1;
    return 0;
}
