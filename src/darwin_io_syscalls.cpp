#include "darwin_io_syscalls.hpp"
#include "darwin_signal.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <span>
#include <vector>

namespace macosarm {
namespace {

constexpr std::size_t kMaxPollFds = 1024;
constexpr std::size_t kMaxSelectFds = 1024;
constexpr std::size_t kMaxKeventBatch = 256;
constexpr std::size_t kMaxSocketIoChunk = 64 * 1024;
constexpr std::size_t kMaxSockaddrSize = 256;
constexpr std::size_t kMaxControlSize = 1024;
constexpr std::size_t kMaxOptionSize = 256;
constexpr std::size_t kMaxIovCount = 1024; // UIO_MAXIOV
constexpr std::uint32_t kMaxRecvmsgXCount = 256; // kern.ipc.somaxrecvmsgx

void set_success(CpuState& state, std::uint64_t value) noexcept {
    state.x[0] = value;
    state.pstate &= ~kA64PstateCarry;
}

void set_error(CpuState& state, std::uint32_t error) noexcept {
    state.x[0] = error;
    state.pstate |= kA64PstateCarry;
}

[[nodiscard]] std::uint16_t read_u16_le(std::span<const std::byte> b, std::size_t off) noexcept {
    return static_cast<std::uint16_t>(
        std::to_integer<unsigned char>(b[off]) |
        (static_cast<std::uint16_t>(std::to_integer<unsigned char>(b[off + 1])) << 8U));
}

[[nodiscard]] std::uint32_t read_u32_le(std::span<const std::byte> b, std::size_t off) noexcept {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + i])) << (i * 8U);
    }
    return v;
}

[[nodiscard]] std::uint64_t read_u64_le(std::span<const std::byte> b, std::size_t off) noexcept {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[off + i])) << (i * 8U);
    }
    return v;
}

void write_u16_le(std::span<std::byte> b, std::size_t off, std::uint16_t v) noexcept {
    b[off] = static_cast<std::byte>(v & 0xffU);
    b[off + 1] = static_cast<std::byte>((v >> 8U) & 0xffU);
}

void write_u32_le(std::span<std::byte> b, std::size_t off, std::uint32_t v) noexcept {
    for (std::size_t i = 0; i < 4; ++i) b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

void write_u64_le(std::span<std::byte> b, std::size_t off, std::uint64_t v) noexcept {
    for (std::size_t i = 0; i < 8; ++i) b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

[[nodiscard]] MachThreadIdentity active_identity(const MachContext& context,
                                                 const MachThreadIdentity* current_thread) noexcept {
    return current_thread != nullptr ? *current_thread : context.main_thread_identity();
}

[[nodiscard]] bool fd_is_nonblocking(DarwinHostServices& host, std::int32_t fd) {
    const auto flags = host.descriptor_flags(fd);
    return flags && (flags.status_flags & kDarwinOpenNonblock) != 0U;
}

[[nodiscard]] std::uint64_t current_time_ns(DarwinHostServices& host) {
    const auto t = host.monotonic_time();
    return t ? t.nanoseconds : 0ULL;
}

[[nodiscard]] std::uint64_t add_saturated(std::uint64_t a, std::uint64_t b) noexcept {
    constexpr auto max_u64 = std::numeric_limits<std::uint64_t>::max();
    return a > max_u64 - b ? max_u64 : a + b;
}

[[nodiscard]] SyscallDispatchResult park_io(
    CpuState& state,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    std::uint64_t syscall_number,
    GuestIoWaitSpec spec,
    std::uint64_t deadline = 0,
    std::optional<std::array<std::uint64_t, 8>> override_args = std::nullopt) {

    MachWaitContinuation saved{};
    saved.thread = active_identity(context, current_thread);
    saved.resume_pc = state.pc;
    saved.call_number = static_cast<std::int64_t>(syscall_number);
    saved.deadline = deadline;
    if (override_args) {
        saved.arguments = *override_args;
    } else {
        for (std::size_t i = 0; i < saved.arguments.size(); ++i) saved.arguments[i] = state.x[i];
    }
    saved.kind = MachWaitKind::io_wait;
    spec.active = true;
    saved.io_wait = std::move(spec);
    if (const auto err = context.begin_io_wait(saved)) {
        set_error(state, err);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    return {SyscallDispatchError::none, SyscallAction::block_thread, syscall_number, 0};
}

[[nodiscard]] bool copyout_sockaddr(
    GuestAddressSpace& vm,
    std::uint64_t addr_ptr,
    std::uint64_t len_ptr,
    std::span<const std::byte> darwin_addr,
    std::uint32_t& error_out) {

    error_out = 0;
    if (addr_ptr == 0U || len_ptr == 0U) return true;
    std::array<std::byte, 4> len_bytes{};
    if (!vm.read(len_ptr, len_bytes)) { error_out = kDarwinErrnoEfault; return false; }
    const std::uint32_t capacity = read_u32_le(len_bytes, 0);
    const std::size_t to_copy = std::min<std::size_t>(capacity, darwin_addr.size());
    if (to_copy > 0 && !vm.write(addr_ptr, darwin_addr.first(to_copy))) {
        error_out = kDarwinErrnoEfault;
        return false;
    }
    write_u32_le(len_bytes, 0, static_cast<std::uint32_t>(darwin_addr.size()));
    if (!vm.write(len_ptr, len_bytes)) { error_out = kDarwinErrnoEfault; return false; }
    return true;
}

[[nodiscard]] bool parse_scm_rights(
    std::span<const std::byte> control,
    std::vector<std::int32_t>& pass_fds,
    std::uint32_t& error_out) {

    error_out = 0;
    std::size_t offset = 0;
    while (offset < control.size()) {
        if (control.size() - offset < 12U) { error_out = kDarwinErrnoEinval; return false; }
        const std::uint32_t cmsg_len = read_u32_le(control, offset);
        const auto cmsg_level = static_cast<std::int32_t>(read_u32_le(control, offset + 4));
        const auto cmsg_type = static_cast<std::int32_t>(read_u32_le(control, offset + 8));
        if (cmsg_len < 12U || cmsg_len > control.size() - offset) {
            error_out = kDarwinErrnoEinval;
            return false;
        }
        if (cmsg_level == kDarwinSolSocket && cmsg_type == kDarwinScmRights) {
            const std::size_t data_len = cmsg_len - 12U;
            if ((data_len % 4U) != 0U) { error_out = kDarwinErrnoEinval; return false; }
            for (std::size_t i = 0; i < data_len; i += 4U) {
                pass_fds.push_back(static_cast<std::int32_t>(read_u32_le(control, offset + 12U + i)));
            }
        }
        const std::size_t step = (static_cast<std::size_t>(cmsg_len) + 3U) & ~std::size_t{3};
        if (step == 0 || step > control.size() - offset) break;
        offset += step;
    }
    return true;
}

[[nodiscard]] DarwinHostServices::DarwinKevent decode_kevent(std::span<const std::byte> bytes, bool is64) noexcept {
    DarwinHostServices::DarwinKevent ev{};
    ev.ident = read_u64_le(bytes, 0);
    ev.filter = static_cast<std::int16_t>(read_u16_le(bytes, 8));
    ev.flags = read_u16_le(bytes, 10);
    ev.fflags = read_u32_le(bytes, 12);
    ev.data = static_cast<std::int64_t>(read_u64_le(bytes, 16));
    ev.udata = read_u64_le(bytes, 24);
    if (is64) {
        ev.ext[0] = read_u64_le(bytes, 32);
        ev.ext[1] = read_u64_le(bytes, 40);
    }
    return ev;
}

void encode_kevent(std::span<std::byte> bytes, const DarwinHostServices::DarwinKevent& ev, bool is64) noexcept {
    write_u64_le(bytes, 0, ev.ident);
    write_u16_le(bytes, 8, static_cast<std::uint16_t>(ev.filter));
    write_u16_le(bytes, 10, ev.flags);
    write_u32_le(bytes, 12, ev.fflags);
    write_u64_le(bytes, 16, static_cast<std::uint64_t>(ev.data));
    write_u64_le(bytes, 24, ev.udata);
    if (is64) {
        write_u64_le(bytes, 32, ev.ext[0]);
        write_u64_le(bytes, 40, ev.ext[1]);
    }
}

[[nodiscard]] bool read_timeout_timeval(
    GuestAddressSpace& vm, std::uint64_t tv_addr, std::uint64_t& duration_ns, std::uint32_t& error_out) {
    error_out = 0;
    std::array<std::byte, 16> bytes{};
    if (!vm.read(tv_addr, bytes)) { error_out = kDarwinErrnoEfault; return false; }
    const auto sec = static_cast<std::int64_t>(read_u64_le(bytes, 0));
    const auto usec = static_cast<std::int32_t>(read_u32_le(bytes, 8));
    if (sec < 0 || usec < 0 || usec >= 1000000) { error_out = kDarwinErrnoEinval; return false; }
    constexpr auto max_u64 = std::numeric_limits<std::uint64_t>::max();
    const auto sec_u = static_cast<std::uint64_t>(sec);
    const auto sec_ns = sec_u > max_u64 / 1000000000ULL ? max_u64 : sec_u * 1000000000ULL;
    duration_ns = add_saturated(sec_ns, static_cast<std::uint64_t>(usec) * 1000ULL);
    return true;
}

[[nodiscard]] bool read_timeout_timespec(
    GuestAddressSpace& vm, std::uint64_t ts_addr, std::uint64_t& duration_ns, std::uint32_t& error_out) {
    error_out = 0;
    std::array<std::byte, 16> bytes{};
    if (!vm.read(ts_addr, bytes)) { error_out = kDarwinErrnoEfault; return false; }
    const auto sec = static_cast<std::int64_t>(read_u64_le(bytes, 0));
    const auto nsec = static_cast<std::int64_t>(read_u64_le(bytes, 8));
    if (sec < 0 || nsec < 0 || nsec >= 1000000000LL) { error_out = kDarwinErrnoEinval; return false; }
    constexpr auto max_u64 = std::numeric_limits<std::uint64_t>::max();
    const auto sec_u = static_cast<std::uint64_t>(sec);
    const auto sec_ns = sec_u > max_u64 / 1000000000ULL ? max_u64 : sec_u * 1000000000ULL;
    duration_ns = add_saturated(sec_ns, static_cast<std::uint64_t>(nsec));
    return true;
}

// XNU bsd/sys/signal.h user64_sigevent (32 bytes) & bsd/sys/aio.h user64_aiocb (80 bytes).
struct GuestSigevent {
    std::int32_t notify{};
    std::int32_t signo{};
    std::uint64_t value{};
};

struct GuestAiocb {
    std::int32_t fd{-1};
    std::int64_t offset{};
    std::uint64_t buf{};
    std::uint64_t nbytes{};
    std::int32_t reqprio{};
    GuestSigevent sigev{};
    std::int32_t lio_opcode{};
};

enum class AioOp { read, write, fsync, dsync, nop };

[[nodiscard]] bool read_guest_sigevent(const GuestAddressSpace& vm, std::uint64_t addr, GuestSigevent& out) {
    std::array<std::byte, 32> raw{};
    if (!vm.read(addr, raw)) return false;
    out.notify = static_cast<std::int32_t>(read_u32_le(raw, 0U));
    out.signo = static_cast<std::int32_t>(read_u32_le(raw, 4U));
    out.value = read_u64_le(raw, 8U);
    return true;
}

[[nodiscard]] bool read_guest_aiocb(const GuestAddressSpace& vm, std::uint64_t addr, GuestAiocb& out) {
    std::array<std::byte, 80> raw{};
    if (!vm.read(addr, raw)) return false;
    out.fd = static_cast<std::int32_t>(read_u32_le(raw, 0U));
    out.offset = static_cast<std::int64_t>(read_u64_le(raw, 8U));
    out.buf = read_u64_le(raw, 16U);
    out.nbytes = read_u64_le(raw, 24U);
    out.reqprio = static_cast<std::int32_t>(read_u32_le(raw, 32U));
    out.sigev.notify = static_cast<std::int32_t>(read_u32_le(raw, 40U));
    out.sigev.signo = static_cast<std::int32_t>(read_u32_le(raw, 44U));
    out.sigev.value = read_u64_le(raw, 48U);
    out.lio_opcode = static_cast<std::int32_t>(read_u32_le(raw, 72U));
    return true;
}

[[nodiscard]] std::uint32_t validate_aio_sigevent(const GuestSigevent& sev) noexcept {
    switch (sev.notify) {
    case kDarwinSigevNone:
        return 0U;
    case kDarwinSigevSignal:
        if (sev.signo <= 0 || static_cast<std::uint32_t>(sev.signo) >= kDarwinNsig ||
            static_cast<std::uint32_t>(sev.signo) == kDarwinSigkill ||
            static_cast<std::uint32_t>(sev.signo) == kDarwinSigstop) {
            return kDarwinErrnoEinval;
        }
        return 0U;
    case kDarwinSigevKevent:
        return sev.signo > 0 ? 0U : kDarwinErrnoEinval;
    case kDarwinSigevThread:
    default:
        return kDarwinErrnoEinval;
    }
}

[[nodiscard]] std::uint32_t validate_aio_entry(DarwinHostServices& host, const GuestAiocb& cb, AioOp op) {
    if (op == AioOp::nop) return 0U;
    if (op == AioOp::read || op == AioOp::write) {
        if (cb.nbytes > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max()) ||
            cb.buf == 0U || cb.offset < 0) {
            return kDarwinErrnoEinval;
        }
    }
    if (const auto err = validate_aio_sigevent(cb.sigev); err != 0U) return err;
    if (cb.fd < 0) return kDarwinErrnoEbadf;
    const bool for_write = (op != AioOp::read);
    const auto desc = host.random_access_status(cb.fd, for_write);
    if (!desc) {
        // Directories are vnodes in XNU (aio_validate allows them; read fails later with EISDIR).
        if (!for_write && desc.error == kDarwinErrnoEisdir) return 0U;
        return desc.error;
    }
    return 0U;
}

void execute_aio_op(
    GuestAddressSpace& vm,
    DarwinHostServices& host,
    const GuestAiocb& cb,
    AioOp op,
    std::uint32_t& error_out,
    std::int64_t& return_out) {

    error_out = 0U;
    return_out = 0;
    if (op == AioOp::nop) {
        // XNU kern_aio.c workq_aio_process_entry: LIO_NOP completes with EINVAL, returnval=0.
        error_out = kDarwinErrnoEinval;
        return;
    }
    if (op == AioOp::fsync || op == AioOp::dsync) {
        const auto synced = host.synchronize_file(cb.fd, op == AioOp::dsync);
        if (!synced) {
            error_out = synced.error;
            return_out = -1;
        }
        return;
    }

    constexpr std::int64_t kMaxOff = std::numeric_limits<std::int64_t>::max();
    if (op == AioOp::read) {
        std::uint64_t remaining = std::min<std::uint64_t>(cb.nbytes, static_cast<std::uint64_t>(kMaxOff - cb.offset));
        std::uint64_t total = 0U;
        std::array<std::byte, kMaxSocketIoChunk> chunk{};
        while (remaining != 0U) {
            const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, chunk.size()));
            if (!vm.probe_write(cb.buf + total, want)) {
                error_out = kDarwinErrnoEfault;
                break;
            }
            const auto rr = host.read_at(cb.fd, std::span{chunk}.first(want), cb.offset + static_cast<std::int64_t>(total));
            if (!rr) {
                if (total == 0U || (rr.error != kDarwinErrnoEintr && rr.error != kDarwinErrnoEagain)) {
                    error_out = rr.error;
                }
                break;
            }
            const auto got = static_cast<std::size_t>(std::min<std::uint64_t>(rr.bytes_read, want));
            if (got == 0U) break;
            if (!vm.write(cb.buf + total, std::span<const std::byte>{chunk.data(), got})) {
                error_out = kDarwinErrnoEfault;
                break;
            }
            total += got;
            remaining -= got;
            if (got < want) break;
        }
        return_out = static_cast<std::int64_t>(total);
        return;
    }

    // AioOp::write
    const auto dflags = host.descriptor_flags(cb.fd);
    const bool append = dflags && (dflags.status_flags & kDarwinOpenAppend) != 0U;
    if (!append && cb.offset == kMaxOff) {
        error_out = kDarwinErrnoEfbig;
        return;
    }
    std::uint64_t remaining = append
        ? cb.nbytes
        : std::min<std::uint64_t>(cb.nbytes, static_cast<std::uint64_t>(kMaxOff - cb.offset));
    std::uint64_t total = 0U;
    std::array<std::byte, kMaxSocketIoChunk> chunk{};
    while (remaining != 0U) {
        const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, chunk.size()));
        if (!vm.read(cb.buf + total, std::span{chunk}.first(want))) {
            error_out = kDarwinErrnoEfault;
            break;
        }
        const auto wr = append
            ? host.write(cb.fd, std::span<const std::byte>{chunk.data(), want})
            : host.write_at(cb.fd, std::span<const std::byte>{chunk.data(), want}, cb.offset + static_cast<std::int64_t>(total));
        if (!wr) {
            if (total == 0U || (wr.error != kDarwinErrnoEintr && wr.error != kDarwinErrnoEagain)) {
                error_out = wr.error;
            }
            break;
        }
        const auto wrote = static_cast<std::size_t>(std::min<std::uint64_t>(wr.bytes_written, want));
        total += wrote;
        remaining -= wrote;
        if (wrote < want) break;
    }
    return_out = static_cast<std::int64_t>(total);
}

[[nodiscard]] bool register_aio_kevent(
    DarwinHostServices& host,
    std::int32_t kq_fd,
    std::uint64_t aiocbp,
    std::uint64_t udata,
    std::uint32_t error_val,
    std::int64_t return_val) {
    DarwinHostServices::DarwinKevent kev{};
    kev.ident = aiocbp;
    kev.filter = kDarwinEvfiltAio;
    kev.flags = kDarwinEvAdd | kDarwinEvEnable | kDarwinEvClear | kDarwinEvOneshot | kDarwinEvFlag0;
    kev.fflags = 1U;
    kev.data = 0;
    kev.udata = udata;
    kev.ext = {error_val, static_cast<std::uint64_t>(return_val)};
    const auto reg = host.poll_kqueue(kq_fd, std::span<const DarwinHostServices::DarwinKevent>{&kev, 1U}, {}, 0ULL, 0U);
    return static_cast<bool>(reg);
}

[[nodiscard]] bool fd_is_vnode_for_aio_cancel(DarwinHostServices& host, std::int32_t fd) {
    if (fd < 0) return false;
    const auto st = host.file_status(fd);
    if (st) {
        const auto type = static_cast<std::uint16_t>(st.status.mode & kDarwinModeTypeMask);
        return type == kDarwinModeRegular || type == kDarwinModeDirectory ||
               type == kDarwinModeSymlink || type == kDarwinModeCharDevice ||
               type == kDarwinModeBlockDevice;
    }
    if (st.error == kDarwinErrnoEnosys) {
        const auto rd = host.random_access_status(fd, false);
        if (rd || rd.error == kDarwinErrnoEisdir) return true;
        if (rd.error == kDarwinErrnoEspipe) return false;
        const auto wr = host.random_access_status(fd, true);
        return static_cast<bool>(wr) || wr.error == kDarwinErrnoEisdir;
    }
    return false;
}

} // namespace

void post_sigpipe_if_enabled(
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    std::int32_t fd,
    bool msg_nosignal) {

    if (msg_nosignal) return;
    const auto nosig = host.no_sigpipe(fd);
    if (nosig && nosig.no_sigpipe) return;
    const auto identity = active_identity(context, current_thread);
    auto& signals = context.signals();
    const auto& action = signals.actions[kDarwinSigpipe];
    if (action.handler == kDarwinSigIgn) return;
    bool consumed = false;
    (void)context.wake_signal_waiters(kDarwinSigpipe, identity.thread_id, consumed);
    if (!consumed) {
        auto& tstate = context.thread_signals(identity.thread_id);
        tstate.pending |= (1U << (kDarwinSigpipe - 1U));
        signals.pending_info[kDarwinSigpipe] = {0U, context.process_id(), kDarwinSyntheticUserId};
    }
}

SyscallDispatchResult dispatch_darwin_io_or_socket(
    CpuState& state,
    GuestAddressSpace& address_space,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* current_thread,
    bool cooperative,
    std::uint64_t syscall_number,
    bool from_io_resume) {

    const auto finish = [&]() {
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto reject = [&](std::uint32_t error) {
        set_error(state, error);
        return finish();
    };

    switch (syscall_number) {
    case kDarwinSysPipe: {
        // XNU ARM64 _pipe returns read_fd in x0 and write_fd in x1.
        const auto created = host.create_pipe();
        if (!created) return reject(created.error);
        if (created.read_fd < 0 || created.write_fd < 0 || created.read_fd == created.write_fd) {
            return {SyscallDispatchError::host_contract_violation, SyscallAction::resume, syscall_number, 0};
        }
        state.x[0] = static_cast<std::uint64_t>(created.read_fd);
        state.x[1] = static_cast<std::uint64_t>(created.write_fd);
        state.pstate &= ~kA64PstateCarry;
        return finish();
    }

    case kDarwinSysPoll:
    case kDarwinSysPollNocancel: {
        const std::uint64_t fds_addr = state.x[0];
        const auto nfds = static_cast<std::uint32_t>(state.x[1]);
        const auto timeout_ms = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2]));
        if (nfds > kMaxPollFds) return reject(kDarwinErrnoEinval);
        std::vector<DarwinHostServices::HostPollQuery> queries;
        std::vector<std::byte> raw;
        try {
            queries.resize(nfds);
            raw.resize(static_cast<std::size_t>(nfds) * 8U);
        } catch (const std::bad_alloc&) {
            return reject(kDarwinErrnoEnomem);
        }
        if (nfds > 0 && !address_space.read(fds_addr, raw)) return reject(kDarwinErrnoEfault);
        for (std::size_t i = 0; i < nfds; ++i) {
            queries[i].fd = static_cast<std::int32_t>(read_u32_le(raw, i * 8U));
            queries[i].events = static_cast<std::int16_t>(read_u16_le(raw, i * 8U + 4U));
            queries[i].revents = 0;
        }
        if (nfds > 0) {
            if (const auto err = host.query_descriptor_readiness(queries)) return reject(err);
        }
        std::uint32_t ready_count = 0;
        bool has_host_socket = false;
        for (const auto& q : queries) {
            if (q.revents != 0) ++ready_count;
            if (q.is_host_socket) has_host_socket = true;
        }
        if (ready_count == 0 && timeout_ms != 0 && !from_io_resume && cooperative) {
            std::uint64_t deadline = 0;
            if (timeout_ms > 0) {
                const auto now = current_time_ns(host);
                deadline = add_saturated(now, static_cast<std::uint64_t>(timeout_ms) * 1000000ULL);
            }
            GuestIoWaitSpec spec{};
            spec.mode = GuestIoWaitMode::poll_set;
            spec.has_host_socket = has_host_socket;
            for (const auto& q : queries) {
                if (q.fd >= 0) spec.poll_fds.emplace_back(q.fd, q.events);
            }
            return park_io(state, context, current_thread, syscall_number, std::move(spec), deadline);
        }
        for (std::size_t i = 0; i < nfds; ++i) {
            write_u16_le(raw, i * 8U + 6U, static_cast<std::uint16_t>(queries[i].revents));
        }
        if (nfds > 0 && !address_space.write(fds_addr, raw)) return reject(kDarwinErrnoEfault);
        set_success(state, ready_count);
        return finish();
    }

    case kDarwinSysSelect:
    case kDarwinSysSelectNocancel:
    case kDarwinSysPselect:
    case kDarwinSysPselectNocancel: {
        const bool is_pselect = (syscall_number == kDarwinSysPselect || syscall_number == kDarwinSysPselectNocancel);
        const auto nfds = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t in_addr = state.x[1];
        const std::uint64_t out_addr = state.x[2];
        const std::uint64_t ex_addr = state.x[3];
        const std::uint64_t time_addr = state.x[4];
        const std::uint64_t sigmask_addr = is_pselect ? state.x[5] : 0U;
        if (nfds < 0 || static_cast<std::size_t>(nfds) > kMaxSelectFds) return reject(kDarwinErrnoEinval);

        bool has_timeout = (time_addr != 0U);
        std::uint64_t duration_ns = 0;
        if (has_timeout) {
            std::uint32_t err = 0;
            const bool ok = is_pselect
                ? read_timeout_timespec(address_space, time_addr, duration_ns, err)
                : read_timeout_timeval(address_space, time_addr, duration_ns, err);
            if (!ok) return reject(err);
        }

        const std::size_t word_count = (static_cast<std::size_t>(nfds) + 31U) / 32U;
        const std::size_t byte_count = word_count * 4U;
        std::vector<std::byte> in_bits(byte_count), out_bits(byte_count), ex_bits(byte_count);
        if (byte_count > 0) {
            if (in_addr && !address_space.read(in_addr, in_bits)) return reject(kDarwinErrnoEfault);
            if (out_addr && !address_space.read(out_addr, out_bits)) return reject(kDarwinErrnoEfault);
            if (ex_addr && !address_space.read(ex_addr, ex_bits)) return reject(kDarwinErrnoEfault);
        }

        const auto test_bit = [](const std::vector<std::byte>& bits, std::int32_t fd) {
            const auto word = read_u32_le(bits, static_cast<std::size_t>(fd / 32) * 4U);
            return ((word >> static_cast<unsigned>(fd % 32)) & 1U) != 0U;
        };
        const auto set_bit = [](std::vector<std::byte>& bits, std::int32_t fd) {
            const auto off = static_cast<std::size_t>(fd / 32) * 4U;
            const auto word = read_u32_le(bits, off) | (1U << static_cast<unsigned>(fd % 32));
            write_u32_le(bits, off, word);
        };

        std::vector<DarwinHostServices::HostPollQuery> queries;
        for (std::int32_t fd = 0; fd < nfds; ++fd) {
            std::int16_t ev = 0;
            if (in_addr && test_bit(in_bits, fd)) ev |= kDarwinPollIn;
            if (out_addr && test_bit(out_bits, fd)) ev |= kDarwinPollOut;
            if (ex_addr && test_bit(ex_bits, fd)) ev |= kDarwinPollPri;
            if (ev != 0) {
                DarwinHostServices::HostPollQuery q{};
                q.fd = fd;
                q.events = ev;
                queries.push_back(q);
            }
        }
        if (!queries.empty()) {
            if (const auto err = host.query_descriptor_readiness(queries)) return reject(err);
        }
        for (const auto& q : queries) {
            if (q.revents & kDarwinPollNval) return reject(kDarwinErrnoEbadf);
        }

        std::vector<std::byte> res_in(byte_count), res_out(byte_count), res_ex(byte_count);
        std::uint32_t total_bits = 0;
        bool has_host_socket = false;
        for (const auto& q : queries) {
            if (q.is_host_socket) has_host_socket = true;
            if ((q.events & kDarwinPollIn) && (q.revents & (kDarwinPollIn | kDarwinPollHup | kDarwinPollErr))) {
                set_bit(res_in, q.fd);
                ++total_bits;
            }
            if ((q.events & kDarwinPollOut) && (q.revents & (kDarwinPollOut | kDarwinPollHup | kDarwinPollErr))) {
                set_bit(res_out, q.fd);
                ++total_bits;
            }
            if ((q.events & kDarwinPollPri) && (q.revents & (kDarwinPollPri | kDarwinPollErr))) {
                set_bit(res_ex, q.fd);
                ++total_bits;
            }
        }

        if (total_bits == 0 && (!has_timeout || duration_ns > 0) && !from_io_resume && cooperative) {
            std::uint64_t deadline = 0;
            if (has_timeout) deadline = add_saturated(current_time_ns(host), duration_ns);
            GuestIoWaitSpec spec{};
            spec.mode = GuestIoWaitMode::poll_set;
            spec.has_host_socket = has_host_socket;
            for (const auto& q : queries) spec.poll_fds.emplace_back(q.fd, q.events);
            if (is_pselect && sigmask_addr != 0U) {
                std::array<std::byte, 4> mask_bytes{};
                if (!address_space.read(sigmask_addr, mask_bytes)) return reject(kDarwinErrnoEfault);
                const auto identity = active_identity(context, current_thread);
                auto& tstate = context.thread_signals(identity.thread_id);
                spec.has_pselect_mask = true;
                spec.saved_sigmask = tstate.mask;
                constexpr std::uint32_t cant_mask = (1U << (kDarwinSigkill - 1U)) | (1U << (kDarwinSigstop - 1U));
                tstate.mask = read_u32_le(mask_bytes, 0) & ~cant_mask;
            }
            return park_io(state, context, current_thread, syscall_number, std::move(spec), deadline);
        }

        if (byte_count > 0) {
            if (in_addr && !address_space.write(in_addr, res_in)) return reject(kDarwinErrnoEfault);
            if (out_addr && !address_space.write(out_addr, res_out)) return reject(kDarwinErrnoEfault);
            if (ex_addr && !address_space.write(ex_addr, res_ex)) return reject(kDarwinErrnoEfault);
        }
        set_success(state, total_bits);
        return finish();
    }

    case kDarwinSysKqueue: {
        const auto created = host.create_kqueue(false, 0, 0);
        if (!created) return reject(created.error);
        set_success(state, static_cast<std::uint64_t>(created.fd));
        return finish();
    }

    case kDarwinSysGuardedKqueueNp: {
        const std::uint64_t guard_addr = state.x[0];
        const auto guard_flags = static_cast<std::uint32_t>(state.x[1]);
        std::uint64_t guard = 0;
        if (guard_addr != 0U) {
            std::array<std::byte, 8> gbytes{};
            if (!address_space.read(guard_addr, gbytes)) return reject(kDarwinErrnoEfault);
            guard = read_u64_le(gbytes, 0);
        }
        const auto created = host.create_kqueue(true, guard, guard_flags);
        if (!created) return reject(created.error);
        set_success(state, static_cast<std::uint64_t>(created.fd));
        return finish();
    }

    case kDarwinSysKevent:
    case kDarwinSysKevent64: {
        const bool is64 = (syscall_number == kDarwinSysKevent64);
        const std::size_t entry_size = is64 ? 48U : 32U;
        const auto kq_fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t changelist_addr = state.x[1];
        const auto nchanges = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2]));
        const std::uint64_t eventlist_addr = state.x[3];
        const auto nevents = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[4]));
        const std::uint64_t timeout_addr = is64 ? state.x[6] : state.x[5];
        if (kq_fd < 0) return reject(kDarwinErrnoEbadf);
        if (nchanges < 0 || nevents < 0 ||
            static_cast<std::size_t>(nchanges) > kMaxKeventBatch ||
            static_cast<std::size_t>(nevents) > kMaxKeventBatch) {
            return reject(kDarwinErrnoEinval);
        }

        bool has_timeout = (timeout_addr != 0U);
        std::uint64_t duration_ns = 0;
        if (has_timeout) {
            std::uint32_t err = 0;
            if (!read_timeout_timespec(address_space, timeout_addr, duration_ns, err)) return reject(err);
        }

        std::vector<DarwinHostServices::DarwinKevent> changes;
        if (nchanges > 0 && !from_io_resume) {
            std::vector<std::byte> raw(static_cast<std::size_t>(nchanges) * entry_size);
            if (!address_space.read(changelist_addr, raw)) return reject(kDarwinErrnoEfault);
            changes.reserve(static_cast<std::size_t>(nchanges));
            for (std::size_t i = 0; i < static_cast<std::size_t>(nchanges); ++i) {
                auto ch = decode_kevent(std::span{raw}.subspan(i * entry_size, entry_size), is64);
                // XNU kern_event.c: strip EV_SYSFLAGS (including EV_FLAG0/EV_KERNEL) from userspace changes.
                ch.flags = static_cast<std::uint16_t>(ch.flags & ~kDarwinEvSysflags);
                changes.push_back(ch);
            }
        }

        std::vector<DarwinHostServices::DarwinKevent> events(static_cast<std::size_t>(nevents));
        const auto now = current_time_ns(host);
        const auto identity = active_identity(context, current_thread);
        const auto* tstate = context.find_thread_signals(identity.thread_id);
        const std::uint32_t pending_sigs = context.signals().pending_process | (tstate ? tstate->pending : 0U);

        const auto polled = host.poll_kqueue(kq_fd, changes, events, now, pending_sigs);
        if (!polled) return reject(polled.error);

        if (polled.event_count == 0 && nevents > 0 && (!has_timeout || duration_ns > 0) &&
            !from_io_resume && cooperative) {
            std::uint64_t deadline = 0;
            if (has_timeout) deadline = add_saturated(now, duration_ns);
            if (polled.next_timer_deadline && (deadline == 0 || *polled.next_timer_deadline < deadline)) {
                deadline = *polled.next_timer_deadline;
            }
            GuestIoWaitSpec spec{};
            spec.mode = GuestIoWaitMode::kqueue;
            spec.fd = kq_fd;
            spec.has_host_socket = polled.has_host_socket_filters;
            std::array<std::uint64_t, 8> saved_args{};
            for (std::size_t i = 0; i < saved_args.size(); ++i) saved_args[i] = state.x[i];
            saved_args[2] = 0; // changelist already applied; never reapply on resume!
            return park_io(state, context, current_thread, syscall_number, std::move(spec), deadline, saved_args);
        }

        if (polled.event_count > 0) {
            std::vector<std::byte> raw(polled.event_count * entry_size);
            for (std::size_t i = 0; i < polled.event_count; ++i) {
                encode_kevent(std::span{raw}.subspan(i * entry_size, entry_size), events[i], is64);
            }
            if (!address_space.write(eventlist_addr, raw)) return reject(kDarwinErrnoEfault);
            // XNU kern_aio.c filt_aioprocess: delivering EVFILT_AIO reaps the completed entry.
            for (std::size_t i = 0; i < polled.event_count; ++i) {
                if (events[i].filter == kDarwinEvfiltAio && (events[i].flags & kDarwinEvError) == 0U) {
                    (void)context.aio().erase_done(events[i].ident);
                }
            }
        }
        set_success(state, polled.event_count);
        return finish();
    }

    case kDarwinSysSocket: {
        const auto domain = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto type = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const auto protocol = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2]));
        const auto created = host.create_socket(domain, type, protocol);
        if (!created) return reject(created.error);
        set_success(state, static_cast<std::uint64_t>(created.fd));
        return finish();
    }

    case kDarwinSysSocketpair: {
        const auto domain = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto type = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const auto protocol = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2]));
        const std::uint64_t sv_addr = state.x[3];
        if (!address_space.probe_write(sv_addr, 8U)) return reject(kDarwinErrnoEfault);
        const auto created = host.create_socketpair(domain, type, protocol);
        if (!created) return reject(created.error);
        std::array<std::byte, 8> sv{};
        write_u32_le(sv, 0, static_cast<std::uint32_t>(created.fd0));
        write_u32_le(sv, 4, static_cast<std::uint32_t>(created.fd1));
        if (!address_space.write(sv_addr, sv)) {
            (void)host.close(created.fd0);
            (void)host.close(created.fd1);
            return reject(kDarwinErrnoEfault);
        }
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysBind: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t addr_ptr = state.x[1];
        const auto addr_len = static_cast<std::uint32_t>(state.x[2]);
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        if (addr_len < 2U || addr_len > kMaxSockaddrSize) return reject(kDarwinErrnoEinval);
        std::vector<std::byte> addr_bytes(addr_len);
        if (!address_space.read(addr_ptr, addr_bytes)) return reject(kDarwinErrnoEfault);
        const auto bound = host.bind_socket(fd, addr_bytes);
        if (!bound) return reject(bound.error);
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysListen: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto backlog = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        const auto res = host.listen_socket(fd, backlog);
        if (!res) return reject(res.error);
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysAccept:
    case kDarwinSysAcceptNocancel: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t addr_ptr = state.x[1];
        const std::uint64_t len_ptr = state.x[2];
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        const bool nonblocking = fd_is_nonblocking(host, fd);
        const auto accepted = host.accept_socket(fd, nonblocking);
        if (!accepted) {
            if (accepted.error == kDarwinErrnoEagain && !nonblocking && cooperative) {
                DarwinHostServices::HostPollQuery q{};
                q.fd = fd;
                q.events = kDarwinPollIn;
                std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                (void)host.query_descriptor_readiness(arr);
                GuestIoWaitSpec spec{};
                spec.mode = GuestIoWaitMode::fd_read;
                spec.fd = fd;
                spec.has_host_socket = arr[0].is_host_socket;
                return park_io(state, context, current_thread, syscall_number, std::move(spec));
            }
            return reject(accepted.error);
        }
        std::uint32_t copy_err = 0;
        if (!copyout_sockaddr(address_space, addr_ptr, len_ptr, accepted.address, copy_err)) {
            (void)host.close(accepted.accepted_fd);
            return reject(copy_err);
        }
        set_success(state, static_cast<std::uint64_t>(accepted.accepted_fd));
        return finish();
    }

    case kDarwinSysConnect:
    case kDarwinSysConnectNocancel: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t addr_ptr = state.x[1];
        const auto addr_len = static_cast<std::uint32_t>(state.x[2]);
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        if (from_io_resume) {
            // Async connect completed: check SO_ERROR!
            const auto opt = host.get_socket_option(fd, kDarwinSolSocket, kDarwinSoError, 4U);
            if (!opt) return reject(opt.error);
            const std::uint32_t so_err = opt.option_value.size() >= 4U ? read_u32_le(opt.option_value, 0) : 0U;
            if (so_err != 0U) return reject(so_err);
            set_success(state, 0U);
            return finish();
        }
        if (addr_len < 2U || addr_len > kMaxSockaddrSize) return reject(kDarwinErrnoEinval);
        std::vector<std::byte> addr_bytes(addr_len);
        if (!address_space.read(addr_ptr, addr_bytes)) return reject(kDarwinErrnoEfault);
        const bool nonblocking = fd_is_nonblocking(host, fd);
        const auto res = host.connect_socket(fd, addr_bytes, nonblocking);
        if (!res) {
            if (res.error == kDarwinErrnoEinprogress && !nonblocking && cooperative) {
                GuestIoWaitSpec spec{};
                spec.mode = GuestIoWaitMode::fd_write;
                spec.fd = fd;
                spec.has_host_socket = true;
                return park_io(state, context, current_thread, syscall_number, std::move(spec));
            }
            return reject(res.error);
        }
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysConnectx: {
        // int connectx(int s, const sa_endpoints_t *endpoints, sae_associd_t aid,
        //              unsigned int flags, const struct iovec *iov, unsigned int iovcnt,
        //              size_t *len, sae_connid_t *connid);
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t ep_ptr = state.x[1];
        const std::uint64_t iov_ptr = state.x[4];
        const auto iov_cnt = static_cast<std::uint32_t>(state.x[5]);
        const std::uint64_t len_out_ptr = state.x[6];
        const std::uint64_t connid_out_ptr = state.x[7];
        if (fd < 0) return reject(kDarwinErrnoEbadf);

        const auto finish_connectx = [&]() -> SyscallDispatchResult {
            std::uint64_t bytes_sent = 0U;
            if (iov_ptr != 0U && iov_cnt > 0U) {
                if (iov_cnt > 1024U) return reject(kDarwinErrnoEinval);
                std::vector<std::byte> payload;
                for (std::uint32_t i = 0U; i < iov_cnt && payload.size() < kMaxSocketIoChunk; ++i) {
                    std::array<std::byte, 16> iov_raw{};
                    if (!address_space.read(iov_ptr + static_cast<std::uint64_t>(i) * 16U, iov_raw)) {
                        return reject(kDarwinErrnoEfault);
                    }
                    const std::uint64_t base = read_u64_le(iov_raw, 0U);
                    const std::uint64_t ilen = read_u64_le(iov_raw, 8U);
                    if (ilen == 0U) continue;
                    const std::size_t take = static_cast<std::size_t>(
                        std::min<std::uint64_t>(ilen, kMaxSocketIoChunk - payload.size()));
                    const std::size_t old_sz = payload.size();
                    payload.resize(old_sz + take);
                    if (!address_space.read(base, std::span<std::byte>(payload.data() + old_sz, take))) {
                        return reject(kDarwinErrnoEfault);
                    }
                }
                if (!payload.empty()) {
                    const auto sent = host.send_socket(fd, payload, 0U, {}, {});
                    if (sent.error == 0U) bytes_sent = sent.bytes;
                }
            }
            if (len_out_ptr != 0U) {
                std::array<std::byte, 8> out_len{};
                for (std::size_t i = 0U; i < 8U; ++i) {
                    out_len[i] = static_cast<std::byte>((bytes_sent >> (i * 8U)) & 0xffU);
                }
                if (!address_space.write(len_out_ptr, out_len)) return reject(kDarwinErrnoEfault);
            }
            if (connid_out_ptr != 0U) {
                std::array<std::byte, 4> cid{};
                cid[0] = std::byte{1};
                if (!address_space.write(connid_out_ptr, cid)) return reject(kDarwinErrnoEfault);
            }
            set_success(state, 0U);
            return finish();
        };

        if (from_io_resume) {
            const auto opt = host.get_socket_option(fd, kDarwinSolSocket, kDarwinSoError, 4U);
            if (!opt) return reject(opt.error);
            const std::uint32_t so_err = opt.option_value.size() >= 4U ? read_u32_le(opt.option_value, 0) : 0U;
            if (so_err != 0U) return reject(so_err);
            return finish_connectx();
        }
        if (ep_ptr == 0U) return reject(kDarwinErrnoEinval);
        std::array<std::byte, 40> ep{};
        if (!address_space.read(ep_ptr, ep)) return reject(kDarwinErrnoEfault);
        const std::uint64_t src_ptr = read_u64_le(ep, 8U);
        const std::uint32_t src_len = read_u32_le(ep, 16U);
        const std::uint64_t dst_ptr = read_u64_le(ep, 24U);
        const std::uint32_t dst_len = read_u32_le(ep, 32U);
        if (src_ptr != 0U && src_len >= 2U) {
            if (src_len > kMaxSockaddrSize) return reject(kDarwinErrnoEinval);
            std::vector<std::byte> src_bytes(src_len);
            if (!address_space.read(src_ptr, src_bytes)) return reject(kDarwinErrnoEfault);
            const auto bres = host.bind_socket(fd, src_bytes);
            if (!bres) return reject(bres.error);
        }
        if (dst_ptr == 0U || dst_len < 2U || dst_len > kMaxSockaddrSize) return reject(kDarwinErrnoEinval);
        std::vector<std::byte> dst_bytes(dst_len);
        if (!address_space.read(dst_ptr, dst_bytes)) return reject(kDarwinErrnoEfault);
        const bool nonblocking = fd_is_nonblocking(host, fd);
        const auto res = host.connect_socket(fd, dst_bytes, nonblocking);
        if (!res) {
            if (res.error == kDarwinErrnoEinprogress && !nonblocking && cooperative) {
                GuestIoWaitSpec spec{};
                spec.mode = GuestIoWaitMode::fd_write;
                spec.fd = fd;
                spec.has_host_socket = true;
                return park_io(state, context, current_thread, syscall_number, std::move(spec));
            }
            return reject(res.error);
        }
        return finish_connectx();
    }

    case kDarwinSysDisconnectx: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        const auto res = host.shutdown_socket(fd, 2 /* SHUT_RDWR */);
        if (!res && res.error != kDarwinErrnoEnotconn) return reject(res.error);
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysNecpOpen: {
        const auto flags = static_cast<std::uint32_t>(state.x[0]);
        const auto opened = host.open_necp(flags);
        if (opened.error != 0U) return reject(opened.error);
        set_success(state, static_cast<std::uint64_t>(opened.descriptor));
        return finish();
    }

    case kDarwinSysNecpClientAction: {
        // int necp_client_action(int necp_fd, uint32_t action, uuid_t client_id,
        //                        size_t client_id_len, uint8_t *buffer, size_t buffer_size);
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto action = static_cast<std::uint32_t>(state.x[1]);
        const std::uint64_t cid_ptr = state.x[2];
        const std::size_t cid_len = static_cast<std::size_t>(std::min<std::uint64_t>(state.x[3], 64U));
        const std::uint64_t buf_ptr = state.x[4];
        const std::size_t buf_sz = static_cast<std::size_t>(std::min<std::uint64_t>(state.x[5], 65536U));
        if (fd < 0) return reject(kDarwinErrnoEbadf);

        if (action == 13U) { // NECP_CLIENT_ACTION_MAP_SYSCTLS -> return read-only zeroed page address!
            if (buf_ptr == 0U || buf_sz < 8U) return reject(kDarwinErrnoEinval);
            const auto page_addr = address_space.find_free_range(MachContext::kVmAnywhereBase, GuestAddressSpace::kPageSize);
            if (!page_addr || !address_space.map(*page_addr, GuestAddressSpace::kPageSize, Protection::read, Protection::read)) {
                return reject(kDarwinErrnoEnomem);
            }
            std::array<std::byte, 8> addr_bytes{};
            for (std::size_t i = 0U; i < 8U; ++i) {
                addr_bytes[i] = static_cast<std::byte>((*page_addr >> (i * 8U)) & 0xffU);
            }
            if (!address_space.write(buf_ptr, addr_bytes)) return reject(kDarwinErrnoEfault);
            set_success(state, 0U);
            return finish();
        }

        std::vector<std::byte> cid_bytes(cid_len);
        if (cid_len != 0U && cid_ptr != 0U && action != 1U) {
            if (!address_space.read(cid_ptr, cid_bytes)) return reject(kDarwinErrnoEfault);
        }
        std::vector<std::byte> in_buf;
        if ((action == 1U || action == 17U || action == 21U) && buf_ptr != 0U && buf_sz > 0U) {
            in_buf.resize(buf_sz);
            if (!address_space.read(buf_ptr, in_buf)) return reject(kDarwinErrnoEfault);
        }

        const auto res = host.necp_client_action(fd, action, cid_bytes, in_buf, buf_sz);
        if (res.error != 0U) return reject(res.error);
        if (!res.out_client_id.empty()) {
            if (cid_ptr == 0U || cid_len < res.out_client_id.size()) return reject(kDarwinErrnoEinval);
            if (!address_space.write(cid_ptr, res.out_client_id)) return reject(kDarwinErrnoEfault);
        }
        if (!res.out_buffer.empty()) {
            if (buf_ptr == 0U || buf_sz < res.out_buffer.size()) return reject(kDarwinErrnoEnobufs);
            if (!address_space.write(buf_ptr, res.out_buffer)) return reject(kDarwinErrnoEfault);
        }
        set_success(state, static_cast<std::uint64_t>(res.retval));
        return finish();
    }

    case kDarwinSysSendto:
    case kDarwinSysSendtoNocancel: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t buf_addr = state.x[1];
        const std::uint64_t len = state.x[2];
        const auto flags = static_cast<std::uint32_t>(state.x[3]);
        const std::uint64_t dest_ptr = state.x[4];
        const auto dest_len = static_cast<std::uint32_t>(state.x[5]);
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        const std::size_t chunk = static_cast<std::size_t>(std::min<std::uint64_t>(len, kMaxSocketIoChunk));
        std::vector<std::byte> data(chunk);
        if (chunk > 0 && !address_space.read(buf_addr, data)) return reject(kDarwinErrnoEfault);
        std::vector<std::byte> dest_bytes;
        if (dest_ptr != 0U && dest_len > 0U) {
            if (dest_len > kMaxSockaddrSize) return reject(kDarwinErrnoEinval);
            dest_bytes.resize(dest_len);
            if (!address_space.read(dest_ptr, dest_bytes)) return reject(kDarwinErrnoEfault);
        }
        const bool nonblocking = ((flags & kDarwinMsgDontwait) != 0U) || fd_is_nonblocking(host, fd);
        const auto sent = host.send_socket(fd, data, flags, dest_bytes, {});
        if (!sent) {
            if (sent.error == kDarwinErrnoEagain && !nonblocking && cooperative) {
                const std::uint64_t tmo_ns = host.socket_timeout_ns(fd, true);
                if (from_io_resume && tmo_ns > 0U) return reject(kDarwinErrnoEagain);
                const std::uint64_t deadline = tmo_ns > 0U ? add_saturated(current_time_ns(host), tmo_ns) : 0U;
                DarwinHostServices::HostPollQuery q{};
                q.fd = fd;
                q.events = kDarwinPollOut;
                std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                (void)host.query_descriptor_readiness(arr);
                GuestIoWaitSpec spec{};
                spec.mode = GuestIoWaitMode::fd_write;
                spec.fd = fd;
                spec.has_host_socket = arr[0].is_host_socket;
                return park_io(state, context, current_thread, syscall_number, std::move(spec), deadline);
            }
            if (sent.error == kDarwinErrnoEpipe) {
                post_sigpipe_if_enabled(host, context, current_thread, fd, (flags & kDarwinMsgNosignal) != 0U);
            }
            return reject(sent.error);
        }
        set_success(state, sent.bytes);
        return finish();
    }

    case kDarwinSysRecvfrom:
    case kDarwinSysRecvfromNocancel: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t buf_addr = state.x[1];
        const std::uint64_t len = state.x[2];
        const auto flags = static_cast<std::uint32_t>(state.x[3]);
        const std::uint64_t from_ptr = state.x[4];
        const std::uint64_t fromlen_ptr = state.x[5];
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        const std::size_t chunk = static_cast<std::size_t>(std::min<std::uint64_t>(len, kMaxSocketIoChunk));
        if (chunk > 0 && !address_space.probe_write(buf_addr, chunk)) return reject(kDarwinErrnoEfault);
        std::vector<std::byte> buf(chunk);
        const bool nonblocking = ((flags & kDarwinMsgDontwait) != 0U) || fd_is_nonblocking(host, fd);
        const auto recvd = host.recv_socket(fd, buf, flags, from_ptr != 0U && fromlen_ptr != 0U, false);
        if (!recvd) {
            if (recvd.error == kDarwinErrnoEagain && !nonblocking && cooperative) {
                const std::uint64_t tmo_ns = host.socket_timeout_ns(fd, false);
                if (from_io_resume && tmo_ns > 0U) return reject(kDarwinErrnoEagain);
                const std::uint64_t deadline = tmo_ns > 0U ? add_saturated(current_time_ns(host), tmo_ns) : 0U;
                DarwinHostServices::HostPollQuery q{};
                q.fd = fd;
                q.events = kDarwinPollIn;
                std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                (void)host.query_descriptor_readiness(arr);
                GuestIoWaitSpec spec{};
                spec.mode = GuestIoWaitMode::fd_read;
                spec.fd = fd;
                spec.has_host_socket = arr[0].is_host_socket;
                return park_io(state, context, current_thread, syscall_number, std::move(spec), deadline);
            }
            return reject(recvd.error);
        }
        if (recvd.bytes > 0 && !address_space.write(buf_addr, std::span{buf}.first(static_cast<std::size_t>(recvd.bytes)))) {
            return reject(kDarwinErrnoEfault);
        }
        std::uint32_t copy_err = 0;
        if (from_ptr != 0U && fromlen_ptr != 0U && !recvd.address.empty() &&
            !copyout_sockaddr(address_space, from_ptr, fromlen_ptr, recvd.address, copy_err)) {
            return reject(copy_err);
        }
        set_success(state, recvd.bytes);
        return finish();
    }

    case kDarwinSysSendmsg:
    case kDarwinSysSendmsgNocancel: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t msg_addr = state.x[1];
        const auto flags = static_cast<std::uint32_t>(state.x[2]);
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        std::array<std::byte, 48> hdr{};
        if (!address_space.read(msg_addr, hdr)) return reject(kDarwinErrnoEfault);
        const std::uint64_t name_ptr = read_u64_le(hdr, 0);
        const std::uint32_t name_len = read_u32_le(hdr, 8);
        const std::uint64_t iov_ptr = read_u64_le(hdr, 16);
        const auto iov_len = static_cast<std::int32_t>(read_u32_le(hdr, 24));
        const std::uint64_t ctrl_ptr = read_u64_le(hdr, 32);
        const std::uint32_t ctrl_len = read_u32_le(hdr, 40);
        if (iov_len < 0 || static_cast<std::size_t>(iov_len) > kMaxIovCount) return reject(kDarwinErrnoEmsgsize);

        std::vector<std::byte> dest_bytes;
        if (name_ptr != 0U && name_len > 0U) {
            if (name_len > kMaxSockaddrSize) return reject(kDarwinErrnoEinval);
            dest_bytes.resize(name_len);
            if (!address_space.read(name_ptr, dest_bytes)) return reject(kDarwinErrnoEfault);
        }
        std::vector<std::byte> payload;
        for (std::int32_t i = 0; i < iov_len; ++i) {
            std::array<std::byte, 16> iov{};
            if (!address_space.read(iov_ptr + static_cast<std::uint64_t>(i) * 16U, iov)) {
                return reject(kDarwinErrnoEfault);
            }
            const std::uint64_t base = read_u64_le(iov, 0);
            const std::uint64_t ilen = read_u64_le(iov, 8);
            if (ilen > kMaxSocketIoChunk - payload.size()) return reject(kDarwinErrnoEmsgsize);
            if (ilen > 0) {
                const auto old_size = payload.size();
                payload.resize(old_size + static_cast<std::size_t>(ilen));
                if (!address_space.read(base, std::span{payload}.subspan(old_size, static_cast<std::size_t>(ilen)))) {
                    return reject(kDarwinErrnoEfault);
                }
            }
        }
        std::vector<std::int32_t> pass_fds;
        if (ctrl_ptr != 0U && ctrl_len > 0U) {
            if (ctrl_len > kMaxControlSize) return reject(kDarwinErrnoEinval);
            std::vector<std::byte> ctrl_bytes(ctrl_len);
            if (!address_space.read(ctrl_ptr, ctrl_bytes)) return reject(kDarwinErrnoEfault);
            std::uint32_t parse_err = 0;
            if (!parse_scm_rights(ctrl_bytes, pass_fds, parse_err)) return reject(parse_err);
        }
        const bool nonblocking = ((flags & kDarwinMsgDontwait) != 0U) || fd_is_nonblocking(host, fd);
        const auto sent = host.send_socket(fd, payload, flags, dest_bytes, pass_fds);
        if (!sent) {
            if (sent.error == kDarwinErrnoEagain && !nonblocking && cooperative) {
                const std::uint64_t tmo_ns = host.socket_timeout_ns(fd, true);
                if (from_io_resume && tmo_ns > 0U) return reject(kDarwinErrnoEagain);
                const std::uint64_t deadline = tmo_ns > 0U ? add_saturated(current_time_ns(host), tmo_ns) : 0U;
                DarwinHostServices::HostPollQuery q{};
                q.fd = fd;
                q.events = kDarwinPollOut;
                std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                (void)host.query_descriptor_readiness(arr);
                GuestIoWaitSpec spec{};
                spec.mode = GuestIoWaitMode::fd_write;
                spec.fd = fd;
                spec.has_host_socket = arr[0].is_host_socket;
                return park_io(state, context, current_thread, syscall_number, std::move(spec), deadline);
            }
            if (sent.error == kDarwinErrnoEpipe) {
                post_sigpipe_if_enabled(host, context, current_thread, fd, (flags & kDarwinMsgNosignal) != 0U);
            }
            return reject(sent.error);
        }
        set_success(state, sent.bytes);
        return finish();
    }

    case kDarwinSysRecvmsg:
    case kDarwinSysRecvmsgNocancel: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t msg_addr = state.x[1];
        const auto flags = static_cast<std::uint32_t>(state.x[2]);
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        std::array<std::byte, 48> hdr{};
        if (!address_space.read(msg_addr, hdr)) return reject(kDarwinErrnoEfault);
        const std::uint64_t name_ptr = read_u64_le(hdr, 0);
        const std::uint32_t name_len = read_u32_le(hdr, 8);
        const std::uint64_t iov_ptr = read_u64_le(hdr, 16);
        const auto iov_len = static_cast<std::int32_t>(read_u32_le(hdr, 24));
        const std::uint64_t ctrl_ptr = read_u64_le(hdr, 32);
        const std::uint32_t ctrl_len = read_u32_le(hdr, 40);
        if (iov_len < 0 || static_cast<std::size_t>(iov_len) > kMaxIovCount) return reject(kDarwinErrnoEmsgsize);

        struct IovEntry { std::uint64_t base; std::size_t len; };
        std::vector<IovEntry> iovs;
        std::size_t total_cap = 0;
        for (std::int32_t i = 0; i < iov_len; ++i) {
            std::array<std::byte, 16> iov{};
            if (!address_space.read(iov_ptr + static_cast<std::uint64_t>(i) * 16U, iov)) {
                return reject(kDarwinErrnoEfault);
            }
            const std::uint64_t base = read_u64_le(iov, 0);
            const std::uint64_t ilen = read_u64_le(iov, 8);
            const std::size_t clamped = static_cast<std::size_t>(std::min<std::uint64_t>(ilen, kMaxSocketIoChunk - total_cap));
            if (clamped > 0 && !address_space.probe_write(base, clamped)) return reject(kDarwinErrnoEfault);
            iovs.push_back({base, clamped});
            total_cap += clamped;
        }
        std::vector<std::byte> buf(total_cap);
        const bool nonblocking = ((flags & kDarwinMsgDontwait) != 0U) || fd_is_nonblocking(host, fd);
        const auto recvd = host.recv_socket(
            fd, buf, flags, name_ptr != 0U && name_len > 0U, ctrl_ptr != 0U && ctrl_len >= 12U);
        if (!recvd) {
            if (recvd.error == kDarwinErrnoEagain && !nonblocking && cooperative) {
                const std::uint64_t tmo_ns = host.socket_timeout_ns(fd, false);
                if (from_io_resume && tmo_ns > 0U) return reject(kDarwinErrnoEagain);
                const std::uint64_t deadline = tmo_ns > 0U ? add_saturated(current_time_ns(host), tmo_ns) : 0U;
                DarwinHostServices::HostPollQuery q{};
                q.fd = fd;
                q.events = kDarwinPollIn;
                std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                (void)host.query_descriptor_readiness(arr);
                GuestIoWaitSpec spec{};
                spec.mode = GuestIoWaitMode::fd_read;
                spec.fd = fd;
                spec.has_host_socket = arr[0].is_host_socket;
                return park_io(state, context, current_thread, syscall_number, std::move(spec), deadline);
            }
            return reject(recvd.error);
        }

        // Scatter received bytes across iovs.
        std::size_t remaining = static_cast<std::size_t>(recvd.bytes);
        std::size_t offset = 0;
        for (const auto& iov : iovs) {
            if (remaining == 0) break;
            const std::size_t n = std::min(remaining, iov.len);
            if (n > 0 && !address_space.write(iov.base, std::span{buf}.subspan(offset, n))) {
                return reject(kDarwinErrnoEfault);
            }
            offset += n;
            remaining -= n;
        }

        std::uint32_t out_flags = recvd.msg_flags;
        std::uint32_t out_namelen = 0;
        if (name_ptr != 0U && !recvd.address.empty()) {
            const std::size_t n = std::min<std::size_t>(name_len, recvd.address.size());
            if (n > 0 && !address_space.write(name_ptr, std::span{recvd.address}.first(n))) {
                return reject(kDarwinErrnoEfault);
            }
            out_namelen = static_cast<std::uint32_t>(n);
        }

        std::uint32_t out_ctrllen = 0;
        if (ctrl_ptr != 0U && !recvd.received_fds.empty()) {
            const std::size_t needed = 12U + recvd.received_fds.size() * 4U;
            if (ctrl_len >= needed) {
                std::vector<std::byte> cmsg(needed, std::byte{0});
                write_u32_le(cmsg, 0, static_cast<std::uint32_t>(needed));
                write_u32_le(cmsg, 4, static_cast<std::uint32_t>(kDarwinSolSocket));
                write_u32_le(cmsg, 8, static_cast<std::uint32_t>(kDarwinScmRights));
                for (std::size_t i = 0; i < recvd.received_fds.size(); ++i) {
                    write_u32_le(cmsg, 12U + i * 4U, static_cast<std::uint32_t>(recvd.received_fds[i]));
                }
                if (!address_space.write(ctrl_ptr, cmsg)) return reject(kDarwinErrnoEfault);
                out_ctrllen = static_cast<std::uint32_t>(needed);
            } else {
                out_flags |= kDarwinMsgCtrunc;
                for (const auto leaked : recvd.received_fds) (void)host.close(leaked);
            }
        }

        if (name_ptr != 0U) write_u32_le(hdr, 8, out_namelen);
        write_u32_le(hdr, 40, out_ctrllen);
        write_u32_le(hdr, 44, out_flags);
        if (!address_space.write(msg_addr, hdr)) return reject(kDarwinErrnoEfault);
        set_success(state, recvd.bytes);
        return finish();
    }

    case kDarwinSysSendmsgX: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t msgp = state.x[1];
        const auto cnt = static_cast<std::uint32_t>(state.x[2]);
        const auto flags = static_cast<std::uint32_t>(state.x[3]);
        if ((flags & kDarwinMsgSkipcfil) != 0U) return reject(kDarwinErrnoEperm);
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        if (cnt == 0U) {
            // An unbound Windows socket has no name, which getsockname reports as EINVAL.
            const auto check = host.socket_address(fd, false);
            if (!check && check.error != kDarwinErrnoEinval) return reject(check.error);
            set_success(state, 0U);
            return finish();
        }
        const bool nonblocking = ((flags & (kDarwinMsgDontwait | kDarwinMsgNbio)) != 0U) || fd_is_nonblocking(host, fd);
        std::uint32_t sent_msgs = 0U;
        for (std::uint32_t idx = 0U; idx < cnt; ++idx) {
            std::array<std::byte, 56> hdr{};
            if (!address_space.read(msgp + static_cast<std::uint64_t>(idx) * 56U, hdr)) {
                return reject(kDarwinErrnoEfault);
            }
            const std::uint64_t name_ptr = read_u64_le(hdr, 0);
            const std::uint32_t name_len = read_u32_le(hdr, 8);
            const std::uint64_t iov_ptr = read_u64_le(hdr, 16);
            const auto iov_len = static_cast<std::int32_t>(read_u32_le(hdr, 24));
            const std::uint64_t ctrl_ptr = read_u64_le(hdr, 32);
            const std::uint32_t ctrl_len = read_u32_le(hdr, 40);
            if (iov_len <= 0 || static_cast<std::size_t>(iov_len) > kMaxIovCount) {
                return sent_msgs > 0U ? (set_success(state, sent_msgs), finish()) : reject(kDarwinErrnoEmsgsize);
            }
            std::vector<std::byte> dest_bytes;
            if (name_ptr != 0U && name_len > 0U) {
                if (name_len > kMaxSockaddrSize) return reject(kDarwinErrnoEinval);
                dest_bytes.resize(name_len);
                if (!address_space.read(name_ptr, dest_bytes)) return reject(kDarwinErrnoEfault);
            }
            std::vector<std::byte> payload;
            for (std::int32_t i = 0; i < iov_len; ++i) {
                std::array<std::byte, 16> iov{};
                if (!address_space.read(iov_ptr + static_cast<std::uint64_t>(i) * 16U, iov)) {
                    return reject(kDarwinErrnoEfault);
                }
                const std::uint64_t base = read_u64_le(iov, 0);
                const std::uint64_t ilen = read_u64_le(iov, 8);
                if (ilen > kMaxSocketIoChunk - payload.size()) return reject(kDarwinErrnoEmsgsize);
                if (ilen > 0U) {
                    const auto old_size = payload.size();
                    payload.resize(old_size + static_cast<std::size_t>(ilen));
                    if (!address_space.read(base, std::span{payload}.subspan(old_size, static_cast<std::size_t>(ilen)))) {
                        return reject(kDarwinErrnoEfault);
                    }
                }
            }
            std::vector<std::int32_t> pass_fds;
            if (ctrl_ptr != 0U && ctrl_len > 0U) {
                if (ctrl_len > kMaxControlSize) return reject(kDarwinErrnoEinval);
                std::vector<std::byte> ctrl_bytes(ctrl_len);
                if (!address_space.read(ctrl_ptr, ctrl_bytes)) return reject(kDarwinErrnoEfault);
                std::uint32_t parse_err = 0;
                if (!parse_scm_rights(ctrl_bytes, pass_fds, parse_err)) return reject(parse_err);
            }
            const std::uint32_t call_flags = idx > 0U ? (flags | kDarwinMsgDontwait) : flags;
            const auto sent = host.send_socket(fd, payload, call_flags, dest_bytes, pass_fds);
            if (!sent) {
                if (sent_msgs > 0U &&
                    (sent.error == kDarwinErrnoEagain || sent.error == kDarwinErrnoEintr ||
                     sent.error == kDarwinErrnoEnobufs || sent.error == kDarwinErrnoEmsgsize)) {
                    break;
                }
                if (sent_msgs == 0U && sent.error == kDarwinErrnoEagain && !nonblocking && cooperative) {
                    const std::uint64_t tmo_ns = host.socket_timeout_ns(fd, true);
                    if (from_io_resume && tmo_ns > 0U) return reject(kDarwinErrnoEagain);
                    const std::uint64_t deadline = tmo_ns > 0U ? add_saturated(current_time_ns(host), tmo_ns) : 0U;
                    DarwinHostServices::HostPollQuery q{};
                    q.fd = fd;
                    q.events = kDarwinPollOut;
                    std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                    (void)host.query_descriptor_readiness(arr);
                    GuestIoWaitSpec spec{};
                    spec.mode = GuestIoWaitMode::fd_write;
                    spec.fd = fd;
                    spec.has_host_socket = arr[0].is_host_socket;
                    return park_io(state, context, current_thread, syscall_number, std::move(spec), deadline);
                }
                if (sent.error == kDarwinErrnoEpipe) {
                    post_sigpipe_if_enabled(host, context, current_thread, fd, (flags & kDarwinMsgNosignal) != 0U);
                }
                return reject(sent.error);
            }
            ++sent_msgs;
        }
        set_success(state, sent_msgs);
        return finish();
    }

    case kDarwinSysRecvmsgX: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t msgp = state.x[1];
        const auto requested = static_cast<std::uint32_t>(state.x[2]);
        const std::uint32_t cnt = std::min(requested, kMaxRecvmsgXCount);
        const auto flags = static_cast<std::uint32_t>(state.x[3]);
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        if (requested == 0U || requested > kMaxIovCount) return reject(kDarwinErrnoEinval);
        if ((flags & ~(kDarwinMsgDontwait | kDarwinMsgNbio)) != 0U) {
            return reject(kDarwinErrnoEinval);
        }
        const bool nonblocking = ((flags & (kDarwinMsgDontwait | kDarwinMsgNbio)) != 0U) || fd_is_nonblocking(host, fd);
        std::uint32_t recvd_msgs = 0U;
        for (std::uint32_t idx = 0U; idx < cnt; ++idx) {
            std::array<std::byte, 56> hdr{};
            const std::uint64_t entry_addr = msgp + static_cast<std::uint64_t>(idx) * 56U;
            if (!address_space.read(entry_addr, hdr)) {
                return recvd_msgs > 0U ? (set_success(state, recvd_msgs), finish()) : reject(kDarwinErrnoEfault);
            }
            const std::uint64_t name_ptr = read_u64_le(hdr, 0);
            const std::uint32_t name_len = read_u32_le(hdr, 8);
            const std::uint64_t iov_ptr = read_u64_le(hdr, 16);
            const auto iov_len = static_cast<std::int32_t>(read_u32_le(hdr, 24));
            const std::uint64_t ctrl_ptr = read_u64_le(hdr, 32);
            const std::uint32_t ctrl_len = read_u32_le(hdr, 40);
            if (iov_len <= 0 || static_cast<std::size_t>(iov_len) > kMaxIovCount) {
                return recvd_msgs > 0U ? (set_success(state, recvd_msgs), finish()) : reject(kDarwinErrnoEmsgsize);
            }
            struct IovEntry { std::uint64_t base; std::size_t len; };
            std::vector<IovEntry> iovs;
            std::size_t total_cap = 0U;
            for (std::int32_t i = 0; i < iov_len; ++i) {
                std::array<std::byte, 16> iov{};
                if (!address_space.read(iov_ptr + static_cast<std::uint64_t>(i) * 16U, iov)) {
                    return reject(kDarwinErrnoEfault);
                }
                const std::uint64_t base = read_u64_le(iov, 0);
                const std::uint64_t ilen = read_u64_le(iov, 8);
                const std::size_t clamped = static_cast<std::size_t>(std::min<std::uint64_t>(ilen, kMaxSocketIoChunk - total_cap));
                if (clamped > 0U && !address_space.probe_write(base, clamped)) return reject(kDarwinErrnoEfault);
                iovs.push_back({base, clamped});
                total_cap += clamped;
            }
            std::vector<std::byte> buf(total_cap);
            const std::uint32_t call_flags = idx > 0U ? (flags | kDarwinMsgDontwait) : flags;
            const auto recvd = host.recv_socket(
                fd, buf, call_flags, name_ptr != 0U && name_len > 0U, ctrl_ptr != 0U && ctrl_len >= 12U);
            if (!recvd) {
                if (recvd_msgs > 0U && (recvd.error == kDarwinErrnoEagain || recvd.error == kDarwinErrnoEintr)) {
                    break;
                }
                if (recvd_msgs == 0U && recvd.error == kDarwinErrnoEagain && !nonblocking && cooperative) {
                    const std::uint64_t tmo_ns = host.socket_timeout_ns(fd, false);
                    if (from_io_resume && tmo_ns > 0U) return reject(kDarwinErrnoEagain);
                    const std::uint64_t deadline = tmo_ns > 0U ? add_saturated(current_time_ns(host), tmo_ns) : 0U;
                    DarwinHostServices::HostPollQuery q{};
                    q.fd = fd;
                    q.events = kDarwinPollIn;
                    std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                    (void)host.query_descriptor_readiness(arr);
                    GuestIoWaitSpec spec{};
                    spec.mode = GuestIoWaitMode::fd_read;
                    spec.fd = fd;
                    spec.has_host_socket = arr[0].is_host_socket;
                    return park_io(state, context, current_thread, syscall_number, std::move(spec), deadline);
                }
                return recvd_msgs > 0U ? (set_success(state, recvd_msgs), finish()) : reject(recvd.error);
            }

            if (recvd.end_of_stream) break;

            std::size_t remaining = static_cast<std::size_t>(recvd.bytes);
            std::size_t offset = 0U;
            for (const auto& iov : iovs) {
                if (remaining == 0U) break;
                const std::size_t n = std::min(remaining, iov.len);
                if (n > 0U && !address_space.write(iov.base, std::span{buf}.subspan(offset, n))) {
                    return reject(kDarwinErrnoEfault);
                }
                offset += n;
                remaining -= n;
            }

            std::uint32_t out_flags = recvd.msg_flags;
            std::uint32_t out_namelen = 0U;
            if (name_ptr != 0U && !recvd.address.empty()) {
                const std::size_t n = std::min<std::size_t>(name_len, recvd.address.size());
                if (n > 0U && !address_space.write(name_ptr, std::span{recvd.address}.first(n))) {
                    return reject(kDarwinErrnoEfault);
                }
                out_namelen = static_cast<std::uint32_t>(n);
            }

            std::uint32_t out_ctrllen = 0U;
            if (ctrl_ptr != 0U && !recvd.received_fds.empty()) {
                const std::size_t needed = 12U + recvd.received_fds.size() * 4U;
                if (ctrl_len >= needed) {
                    std::vector<std::byte> cmsg(needed, std::byte{0});
                    write_u32_le(cmsg, 0, static_cast<std::uint32_t>(needed));
                    write_u32_le(cmsg, 4, static_cast<std::uint32_t>(kDarwinSolSocket));
                    write_u32_le(cmsg, 8, static_cast<std::uint32_t>(kDarwinScmRights));
                    for (std::size_t i = 0; i < recvd.received_fds.size(); ++i) {
                        write_u32_le(cmsg, 12U + i * 4U, static_cast<std::uint32_t>(recvd.received_fds[i]));
                    }
                    if (!address_space.write(ctrl_ptr, cmsg)) return reject(kDarwinErrnoEfault);
                    out_ctrllen = static_cast<std::uint32_t>(needed);
                } else {
                    out_flags |= kDarwinMsgCtrunc;
                    for (const auto leaked : recvd.received_fds) (void)host.close(leaked);
                }
            }

            if (name_ptr != 0U) write_u32_le(hdr, 8, out_namelen);
            write_u32_le(hdr, 40, out_ctrllen);
            write_u32_le(hdr, 44, out_flags);
            write_u64_le(hdr, 48, recvd.bytes);
            if (!address_space.write(entry_addr, hdr)) return reject(kDarwinErrnoEfault);
            ++recvd_msgs;
        }
        set_success(state, recvd_msgs);
        return finish();
    }

    case kDarwinSysShutdown: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto how = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        const auto res = host.shutdown_socket(fd, how);
        if (!res) return reject(res.error);
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysGetsockname:
    case kDarwinSysGetpeername: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t addr_ptr = state.x[1];
        const std::uint64_t len_ptr = state.x[2];
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        const auto res = host.socket_address(fd, syscall_number == kDarwinSysGetpeername);
        if (!res) return reject(res.error);
        std::uint32_t copy_err = 0;
        if (!copyout_sockaddr(address_space, addr_ptr, len_ptr, res.address, copy_err)) {
            return reject(copy_err);
        }
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysSetsockopt: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto level = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const auto option = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2]));
        const std::uint64_t val_ptr = state.x[3];
        const auto val_len = static_cast<std::uint32_t>(state.x[4]);
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        if (val_len > kMaxOptionSize) return reject(kDarwinErrnoEinval);
        std::vector<std::byte> val_bytes(val_len);
        if (val_len > 0 && !address_space.read(val_ptr, val_bytes)) return reject(kDarwinErrnoEfault);
        const auto res = host.set_socket_option(fd, level, option, val_bytes);
        if (!res) return reject(res.error);
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysGetsockopt: {
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto level = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const auto option = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2]));
        const std::uint64_t val_ptr = state.x[3];
        const std::uint64_t len_ptr = state.x[4];
        if (fd < 0) return reject(kDarwinErrnoEbadf);
        std::array<std::byte, 4> len_bytes{};
        if (!address_space.read(len_ptr, len_bytes)) return reject(kDarwinErrnoEfault);
        const std::uint32_t cap = std::min<std::uint32_t>(read_u32_le(len_bytes, 0), static_cast<std::uint32_t>(kMaxOptionSize));
        const auto res = host.get_socket_option(fd, level, option, cap);
        if (!res) return reject(res.error);
        const std::size_t to_copy = std::min<std::size_t>(cap, res.option_value.size());
        if (to_copy > 0 && !address_space.write(val_ptr, std::span{res.option_value}.first(to_copy))) {
            return reject(kDarwinErrnoEfault);
        }
        write_u32_le(len_bytes, 0, static_cast<std::uint32_t>(to_copy));
        if (!address_space.write(len_ptr, len_bytes)) return reject(kDarwinErrnoEfault);
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysSendfile: {
        // XNU syscalls.master #337:
        // int sendfile(int fd, int s, off_t offset, off_t *len, struct sf_hdtr *hdtr, int flags).
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const auto sock_fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const auto offset = static_cast<std::int64_t>(state.x[2]);
        const std::uint64_t len_ptr = state.x[3];
        const std::uint64_t hdtr_ptr = state.x[4];
        const auto flags = static_cast<std::uint32_t>(state.x[5]);
        if (fd < 0 || sock_fd < 0) return reject(kDarwinErrnoEbadf);
        if (offset < 0 || flags != 0U || len_ptr == 0U) return reject(kDarwinErrnoEinval);

        std::array<std::byte, 8> len_bytes{};
        if (!address_space.read(len_ptr, len_bytes) || !address_space.probe_write(len_ptr, 8U)) {
            return reject(kDarwinErrnoEfault);
        }
        const auto req_len = static_cast<std::int64_t>(read_u64_le(len_bytes, 0U));
        if (req_len < 0) return reject(kDarwinErrnoEinval);

        const auto fstat = host.file_status(fd);
        if (!fstat) return reject(fstat.error);
        if ((fstat.status.mode & kDarwinModeTypeMask) != kDarwinModeRegular) {
            return reject(kDarwinErrnoEinval);
        }
        const auto fdesc = host.descriptor_flags(fd);
        if (!fdesc) return reject(fdesc.error);
        if ((fdesc.status_flags & kDarwinOpenAccessMode) == kDarwinOpenWriteOnly) {
            return reject(kDarwinErrnoEbadf);
        }

        const auto read_iovecs = [&](std::uint64_t iov_ptr, std::int32_t cnt, std::vector<std::byte>& out) -> std::uint32_t {
            if (cnt < 0 || static_cast<std::size_t>(cnt) > kMaxIovCount) return kDarwinErrnoEinval;
            if (cnt == 0) return 0U;
            if (iov_ptr == 0U) return kDarwinErrnoEfault;
            for (std::int32_t i = 0; i < cnt; ++i) {
                std::array<std::byte, 16> iov{};
                if (!address_space.read(iov_ptr + static_cast<std::uint64_t>(i) * 16U, iov)) {
                    return kDarwinErrnoEfault;
                }
                const std::uint64_t base = read_u64_le(iov, 0U);
                const std::uint64_t ilen = read_u64_le(iov, 8U);
                if (ilen > 16ULL * 1024ULL * 1024ULL - out.size()) return kDarwinErrnoEinval;
                if (ilen > 0U) {
                    const std::size_t prev = out.size();
                    out.resize(prev + static_cast<std::size_t>(ilen));
                    if (!address_space.read(base, std::span{out}.subspan(prev, static_cast<std::size_t>(ilen)))) {
                        return kDarwinErrnoEfault;
                    }
                }
            }
            return 0U;
        };

        std::vector<std::byte> headers;
        std::vector<std::byte> trailers;
        if (hdtr_ptr != 0U) {
            std::array<std::byte, 32> hdtr{};
            if (!address_space.read(hdtr_ptr, hdtr)) return reject(kDarwinErrnoEfault);
            const std::uint64_t h_ptr = read_u64_le(hdtr, 0U);
            const auto h_cnt = static_cast<std::int32_t>(read_u32_le(hdtr, 8U));
            const std::uint64_t t_ptr = read_u64_le(hdtr, 16U);
            const auto t_cnt = static_cast<std::int32_t>(read_u32_le(hdtr, 24U));
            if (const auto herr = read_iovecs(h_ptr, h_cnt, headers); herr != 0U) return reject(herr);
            if (const auto terr = read_iovecs(t_ptr, t_cnt, trailers); terr != 0U) return reject(terr);
        }

        // Compute file bytes to transmit matching Darwin XNU sendfile(2):
        // *len == 0 sends all headers + file from offset to EOF + all trailers;
        // *len > 0 caps headers + file bytes, and trailers are still appended after file bytes.
        const std::uint64_t file_avail = (fstat.status.size > offset)
            ? static_cast<std::uint64_t>(fstat.status.size - offset)
            : 0ULL;
        std::uint64_t file_to_send = file_avail;
        if (req_len > 0) {
            const auto req_u = static_cast<std::uint64_t>(req_len);
            if (req_u <= headers.size()) {
                headers.resize(static_cast<std::size_t>(req_u));
                file_to_send = 0ULL;
            } else {
                const std::uint64_t remain_after_hdr = req_u - headers.size();
                file_to_send = std::min<std::uint64_t>(file_avail, remain_after_hdr);
            }
        }
        if (file_to_send > 64ULL * 1024ULL * 1024ULL) return reject(kDarwinErrnoEinval);

        std::vector<std::byte> payload;
        payload.reserve(headers.size() + static_cast<std::size_t>(file_to_send) + trailers.size());
        payload.insert(payload.end(), headers.begin(), headers.end());
        if (file_to_send > 0ULL) {
            std::uint64_t cur_off = static_cast<std::uint64_t>(offset);
            std::uint64_t rem = file_to_send;
            std::vector<std::byte> chunk(std::min<std::uint64_t>(rem, 65536ULL));
            while (rem > 0ULL) {
                const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(rem, chunk.size()));
                const auto rr = host.read_at(fd, std::span{chunk}.first(want), static_cast<std::int64_t>(cur_off));
                if (!rr) return reject(rr.error);
                if (rr.bytes_read == 0U) break;
                payload.insert(payload.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(rr.bytes_read));
                cur_off += rr.bytes_read;
                rem -= rr.bytes_read;
            }
        }
        payload.insert(payload.end(), trailers.begin(), trailers.end());

        std::uint64_t total_sent = 0ULL;
        std::uint32_t send_err = 0U;
        while (total_sent < payload.size()) {
            const std::size_t step = std::min<std::size_t>(payload.size() - static_cast<std::size_t>(total_sent), 32768U);
            const auto sent = host.send_socket(
                sock_fd, std::span{payload}.subspan(static_cast<std::size_t>(total_sent), step), 0U, {}, {});
            if (!sent) {
                send_err = sent.error;
                if (send_err == kDarwinErrnoEpipe) {
                    post_sigpipe_if_enabled(host, context, current_thread, sock_fd, false);
                }
                break;
            }
            if (sent.bytes == 0U) break;
            total_sent += sent.bytes;
        }
        if (payload.empty()) {
            // Still validate socket descriptor even on 0-byte sendfile.
            const auto probe = host.send_socket(sock_fd, {}, 0U, {}, {});
            if (!probe && probe.error != kDarwinErrnoEagain) {
                send_err = probe.error;
            }
        }

        write_u64_le(len_bytes, 0U, total_sent);
        if (!address_space.write(len_ptr, len_bytes)) return reject(kDarwinErrnoEfault);
        if (send_err != 0U) return reject(send_err);
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysAioRead:
    case kDarwinSysAioWrite:
    case kDarwinSysAioFsync: {
        // XNU #318 aio_read(aiocbp), #319 aio_write(aiocbp), #313 aio_fsync(op, aiocbp).
        AioOp op = (syscall_number == kDarwinSysAioRead) ? AioOp::read : AioOp::write;
        std::uint64_t aiocbp = state.x[0];
        if (syscall_number == kDarwinSysAioFsync) {
            const auto fsync_op = static_cast<std::uint32_t>(state.x[0]);
            aiocbp = state.x[1];
            if (fsync_op == kDarwinOpenFsync || fsync_op == 0U) {
                op = AioOp::fsync;
            } else if (fsync_op == kDarwinOpenDsync) {
                op = AioOp::dsync;
            } else {
                return reject(kDarwinErrnoEinval);
            }
        }
        GuestAiocb cb{};
        if (!read_guest_aiocb(address_space, aiocbp, cb) || validate_aio_entry(host, cb, op) != 0U) {
            return reject(kDarwinErrnoEagain);
        }
        auto& aio = context.aio();
        if (aio.done.size() >= GuestAioState::kMaxRequestsPerProcess || aio.is_queued(aiocbp)) {
            return reject(kDarwinErrnoEagain);
        }
        if (cb.sigev.notify == kDarwinSigevKevent) {
            // Validate kqueue descriptor before performing I/O (XNU aio_register_kevent).
            const auto probe = host.poll_kqueue(cb.sigev.signo, {}, {}, 0ULL, 0U);
            if (!probe) return reject(kDarwinErrnoEagain);
        }
        std::uint32_t err_val = 0U;
        std::int64_t ret_val = 0;
        execute_aio_op(address_space, host, cb, op, err_val, ret_val);
        aio.done.push_back({aiocbp, cb.fd, err_val, ret_val});
        if (cb.sigev.notify == kDarwinSigevKevent) {
            if (!register_aio_kevent(host, cb.sigev.signo, aiocbp, cb.sigev.value, err_val, ret_val)) {
                (void)aio.erase_done(aiocbp);
                return reject(kDarwinErrnoEagain);
            }
        } else if (cb.sigev.notify == kDarwinSigevSignal) {
            post_process_signal(context, static_cast<std::uint32_t>(cb.sigev.signo), 0U);
        }
        context.wake_aio_suspend_waiters(aiocbp);
        set_success(state, 0U);
        return finish();
    }

    case kDarwinSysAioError: {
        // XNU #317: int aio_error(user_addr_t aiocbp) -> returns entry errorval (0 on success) or EINVAL.
        const auto* entry = context.aio().find_done(state.x[0]);
        if (entry == nullptr) return reject(kDarwinErrnoEinval);
        set_success(state, entry->error_val);
        return finish();
    }

    case kDarwinSysAioReturn: {
        // XNU #314: ssize_t aio_return(user_addr_t aiocbp) -> reaps entry and returns returnval, or EINVAL.
        GuestAioEntry entry{};
        if (!context.aio().erase_done(state.x[0], &entry)) return reject(kDarwinErrnoEinval);
        set_success(state, static_cast<std::uint64_t>(entry.return_val));
        return finish();
    }

    case kDarwinSysAioCancel: {
        // XNU #316: int aio_cancel(int fd, user_addr_t aiocbp)
        const auto fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t aiocbp = state.x[1];
        if (fd != 0 && !fd_is_vnode_for_aio_cancel(host, fd)) {
            return reject(kDarwinErrnoEbadf);
        }
        const auto& aio = context.aio();
        if (!aio.has_any_work()) {
            set_success(state, kDarwinAioAlldone);
            return finish();
        }
        if (aiocbp != 0U) {
            GuestAiocb cb{};
            if (!read_guest_aiocb(address_space, aiocbp, cb)) return reject(kDarwinErrnoEagain);
            if (cb.fd != fd) return reject(kDarwinErrnoEbadf);
        }
        for (const auto& entry : aio.done) {
            if (entry.fd == fd && (aiocbp == 0U || entry.user_aiocbp == aiocbp)) {
                set_success(state, kDarwinAioAlldone);
                return finish();
            }
        }
        return reject(kDarwinErrnoEbadf);
    }

    case kDarwinSysAioSuspend:
    case kDarwinSysAioSuspendNocancel: {
        // XNU #315/#421: int aio_suspend(aiocblist, nent, timeoutp)
        const std::uint64_t list_addr = state.x[0];
        const auto nent = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[1]));
        const std::uint64_t timeout_addr = state.x[2];
        const auto& aio = context.aio();
        if (!aio.has_any_work()) {
            return reject(from_io_resume ? kDarwinErrnoEagain : kDarwinErrnoEinval);
        }
        if (nent < 1 || nent > kDarwinAioProcessMax) {
            return reject(kDarwinErrnoEinval);
        }
        bool has_timeout = (timeout_addr != 0U);
        std::uint64_t duration_ns = 0U;
        if (has_timeout) {
            std::uint32_t terr = 0U;
            if (!read_timeout_timespec(address_space, timeout_addr, duration_ns, terr)) {
                // XNU kern_aio.c:1188 maps copyin fault on timeoutp to EAGAIN, invalid values to EINVAL.
                return reject(terr == kDarwinErrnoEfault ? kDarwinErrnoEagain : terr);
            }
        }
        std::vector<std::byte> raw(static_cast<std::size_t>(nent) * 8U);
        if (!address_space.read(list_addr, raw)) return reject(kDarwinErrnoEagain);
        std::vector<std::uint64_t> ptrs;
        ptrs.reserve(static_cast<std::size_t>(nent));
        for (std::int32_t i = 0; i < nent; ++i) {
            const std::uint64_t p = read_u64_le(raw, static_cast<std::size_t>(i) * 8U);
            if (p == 0U) continue;
            if (aio.find_done(p) != nullptr) {
                set_success(state, 0U);
                return finish();
            }
            ptrs.push_back(p);
        }
        if ((has_timeout && duration_ns == 0U) || from_io_resume || !cooperative) {
            return reject(kDarwinErrnoEagain);
        }
        const std::uint64_t deadline = has_timeout ? add_saturated(current_time_ns(host), duration_ns) : 0U;
        GuestIoWaitSpec spec{};
        spec.mode = GuestIoWaitMode::aio_suspend;
        spec.aio_pointers = std::move(ptrs);
        return park_io(state, context, current_thread, syscall_number, std::move(spec), deadline);
    }

    case kDarwinSysLioListio: {
        // XNU #320: int lio_listio(int mode, user_addr_t aiocblist, int nent, user_addr_t sigp)
        const auto mode = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[0]));
        const std::uint64_t list_addr = state.x[1];
        const auto nent = static_cast<std::int32_t>(static_cast<std::uint32_t>(state.x[2]));
        const std::uint64_t sigp = state.x[3];
        if (mode != kDarwinLioNowait && mode != kDarwinLioWait) return reject(kDarwinErrnoEinval);
        if (nent < 1 || nent > kDarwinAioListioMax) return reject(kDarwinErrnoEinval);
        GuestSigevent list_sig{};
        if (sigp != 0U) {
            if (!read_guest_sigevent(address_space, sigp, list_sig)) return reject(kDarwinErrnoEagain);
            if (const auto serr = validate_aio_sigevent(list_sig); serr != 0U) return reject(serr);
        }
        std::vector<std::byte> raw(static_cast<std::size_t>(nent) * 8U);
        if (!address_space.read(list_addr, raw)) return reject(kDarwinErrnoEagain);

        struct ParsedLioItem {
            std::uint64_t aiocbp{};
            GuestAiocb cb{};
            AioOp op{AioOp::nop};
        };
        std::vector<ParsedLioItem> items;
        items.reserve(static_cast<std::size_t>(nent));
        for (std::int32_t i = 0; i < nent; ++i) {
            const std::uint64_t p = read_u64_le(raw, static_cast<std::size_t>(i) * 8U);
            if (p == 0U) continue;
            ParsedLioItem item{};
            item.aiocbp = p;
            if (!read_guest_aiocb(address_space, p, item.cb)) return reject(kDarwinErrnoEagain);
            if (item.cb.lio_opcode == kDarwinLioRead) item.op = AioOp::read;
            else if (item.cb.lio_opcode == kDarwinLioWrite) item.op = AioOp::write;
            else if (item.cb.lio_opcode == kDarwinLioNop) item.op = AioOp::nop;
            else return reject(kDarwinErrnoEagain);
            if (validate_aio_entry(host, item.cb, item.op) != 0U) return reject(kDarwinErrnoEagain);
            if (mode == kDarwinLioNowait && item.cb.sigev.notify != kDarwinSigevKevent) {
                item.cb.sigev = list_sig;
            }
            items.push_back(item);
        }
        if (items.empty()) {
            set_success(state, 0U);
            return finish();
        }
        auto& aio = context.aio();
        std::uint32_t result = 0U;
        std::size_t submitted = 0U;
        for (const auto& item : items) {
            if (aio.done.size() >= GuestAioState::kMaxRequestsPerProcess || aio.is_queued(item.aiocbp)) {
                result = kDarwinErrnoEagain;
                continue;
            }
            std::uint32_t err_val = 0U;
            std::int64_t ret_val = 0;
            execute_aio_op(address_space, host, item.cb, item.op, err_val, ret_val);
            aio.done.push_back({item.aiocbp, item.cb.fd, err_val, ret_val});
            ++submitted;
            if (mode == kDarwinLioNowait && item.cb.sigev.notify == kDarwinSigevKevent) {
                (void)register_aio_kevent(host, item.cb.sigev.signo, item.aiocbp, item.cb.sigev.value, err_val, ret_val);
            }
            context.wake_aio_suspend_waiters(item.aiocbp);
        }
        if (mode == kDarwinLioNowait && submitted > 0U && list_sig.notify == kDarwinSigevSignal) {
            post_process_signal(context, static_cast<std::uint32_t>(list_sig.signo), 0U);
        }
        if (result != 0U) return reject(result);
        set_success(state, 0U);
        return finish();
    }

    default:
        return reject(kDarwinErrnoEnosys);
    }
}

} // namespace macosarm
