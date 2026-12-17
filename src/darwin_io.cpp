#include "macosarm/darwin_io.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <deque>
#include <limits>
#include <new>
#include <utility>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace macosarm {
namespace {

#if defined(_WIN32)
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidNativeSocket = INVALID_SOCKET;

bool winsock_initialized_ok = false;

BOOL CALLBACK init_winsock_once(PINIT_ONCE, PVOID, PVOID*) noexcept {
    WSADATA data{};
    winsock_initialized_ok = (::WSAStartup(MAKEWORD(2, 2), &data) == 0);
    return TRUE;
}

bool ensure_winsock() noexcept {
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    if (!::InitOnceExecuteOnce(&once, init_winsock_once, nullptr, nullptr)) {
        return false;
    }
    return winsock_initialized_ok;
}

void close_native_socket(NativeSocket s) noexcept {
    if (s != kInvalidNativeSocket) {
        ::closesocket(s);
    }
}

bool set_native_nonblocking(NativeSocket s) noexcept {
    u_long mode = 1;
    return ::ioctlsocket(s, static_cast<long>(FIONBIO), &mode) == 0;
}

std::uint32_t map_native_socket_error(int err) noexcept {
    switch (err) {
    case 0: return 0;
    case WSAEWOULDBLOCK: return kDarwinErrnoEagain;
    case WSAEINPROGRESS: return kDarwinErrnoEinprogress;
    case WSAEALREADY: return kDarwinErrnoEalready;
    case WSAENOTSOCK: return kDarwinErrnoEnotsock;
    case WSAEDESTADDRREQ: return kDarwinErrnoEdestaddrreq;
    case WSAEMSGSIZE: return kDarwinErrnoEmsgsize;
    case WSAEPROTOTYPE: return kDarwinErrnoEprototype;
    case WSAENOPROTOOPT: return kDarwinErrnoEnoprotoopt;
    case WSAEPROTONOSUPPORT: return kDarwinErrnoEprotonosupport;
    case WSAESOCKTNOSUPPORT: return kDarwinErrnoEsocktnosupport;
    case WSAEOPNOTSUPP: return kDarwinErrnoEopnotsupp;
    case WSAEAFNOSUPPORT: return kDarwinErrnoEafnosupport;
    case WSAEADDRINUSE: return kDarwinErrnoEaddrinuse;
    case WSAEADDRNOTAVAIL: return kDarwinErrnoEaddrnotavail;
    case WSAENETDOWN: return kDarwinErrnoEnetdown;
    case WSAENETUNREACH: return kDarwinErrnoEnetunreach;
    case WSAECONNABORTED: return kDarwinErrnoEconnaborted;
    case WSAECONNRESET: return kDarwinErrnoEconnreset;
    case WSAENOBUFS: return kDarwinErrnoEnobufs;
    case WSAEISCONN: return kDarwinErrnoEisconn;
    case WSAENOTCONN: return kDarwinErrnoEnotconn;
    case WSAESHUTDOWN: return kDarwinErrnoEshutdown;
    case WSAETIMEDOUT: return kDarwinErrnoEtimedout;
    case WSAECONNREFUSED: return kDarwinErrnoEconnrefused;
    case WSAEACCES: return kDarwinErrnoEacces;
    case WSAEFAULT: return kDarwinErrnoEfault;
    case WSAEINVAL: return kDarwinErrnoEinval;
    case WSAEMFILE: return kDarwinErrnoEmfile;
    case WSAEINTR: return kDarwinErrnoEintr;
    default: return kDarwinErrnoEio;
    }
}

std::uint32_t last_native_socket_error() noexcept {
    return map_native_socket_error(::WSAGetLastError());
}
#else
using NativeSocket = int;
constexpr NativeSocket kInvalidNativeSocket = -1;

bool ensure_winsock() noexcept { return true; }

void close_native_socket(NativeSocket s) noexcept {
    if (s >= 0) {
        ::close(s);
    }
}

bool set_native_nonblocking(NativeSocket s) noexcept {
    const int flags = ::fcntl(s, F_GETFL, 0);
    return flags >= 0 && ::fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
}

std::uint32_t map_native_socket_error(int err) noexcept {
    switch (err) {
    case 0: return 0;
    case EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK:
#endif
        return kDarwinErrnoEagain;
    case EINPROGRESS: return kDarwinErrnoEinprogress;
    case EALREADY: return kDarwinErrnoEalready;
    case ENOTSOCK: return kDarwinErrnoEnotsock;
    case EDESTADDRREQ: return kDarwinErrnoEdestaddrreq;
    case EMSGSIZE: return kDarwinErrnoEmsgsize;
    case EPROTOTYPE: return kDarwinErrnoEprototype;
    case ENOPROTOOPT: return kDarwinErrnoEnoprotoopt;
    case EPROTONOSUPPORT: return kDarwinErrnoEprotonosupport;
    case ESOCKTNOSUPPORT: return kDarwinErrnoEsocktnosupport;
    case EOPNOTSUPP: return kDarwinErrnoEopnotsupp;
    case EAFNOSUPPORT: return kDarwinErrnoEafnosupport;
    case EADDRINUSE: return kDarwinErrnoEaddrinuse;
    case EADDRNOTAVAIL: return kDarwinErrnoEaddrnotavail;
    case ENETDOWN: return kDarwinErrnoEnetdown;
    case ENETUNREACH: return kDarwinErrnoEnetunreach;
    case ECONNABORTED: return kDarwinErrnoEconnaborted;
    case ECONNRESET: return kDarwinErrnoEconnreset;
    case ENOBUFS: return kDarwinErrnoEnobufs;
    case EISCONN: return kDarwinErrnoEisconn;
    case ENOTCONN: return kDarwinErrnoEnotconn;
    case ESHUTDOWN: return kDarwinErrnoEshutdown;
    case ETIMEDOUT: return kDarwinErrnoEtimedout;
    case ECONNREFUSED: return kDarwinErrnoEconnrefused;
    case EACCES: return kDarwinErrnoEacces;
    case EFAULT: return kDarwinErrnoEfault;
    case EINVAL: return kDarwinErrnoEinval;
    case EMFILE: return kDarwinErrnoEmfile;
    case EINTR: return kDarwinErrnoEintr;
    case EPIPE: return kDarwinErrnoEpipe;
    default: return kDarwinErrnoEio;
    }
}

std::uint32_t last_native_socket_error() noexcept {
    return map_native_socket_error(errno);
}
#endif

[[nodiscard]] std::uint32_t read_u32_le(std::span<const std::byte> bytes, std::size_t offset) noexcept {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[offset + i])) << (i * 8U);
    }
    return v;
}

void write_u32_le(std::span<std::byte> bytes, std::size_t offset, std::uint32_t v) noexcept {
    for (std::size_t i = 0; i < 4; ++i) {
        bytes[offset + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

[[nodiscard]] std::vector<std::byte> encode_u32(std::uint32_t v) {
    std::vector<std::byte> out(4);
    write_u32_le(out, 0, v);
    return out;
}

[[nodiscard]] std::vector<std::byte> encode_darwin_sockaddr_un(std::string_view path) {
    if (path.empty()) {
        std::vector<std::byte> out(2, std::byte{0});
        out[0] = std::byte{2};
        out[1] = static_cast<std::byte>(kDarwinAfUnix);
        return out;
    }
    const std::size_t copy_len = std::min<std::size_t>(path.size(), 103U);
    std::vector<std::byte> out(2U + copy_len + 1U, std::byte{0});
    out[0] = static_cast<std::byte>(out.size());
    out[1] = static_cast<std::byte>(kDarwinAfUnix);
    std::memcpy(out.data() + 2, path.data(), copy_len);
    return out;
}

[[nodiscard]] bool parse_darwin_sockaddr_un(std::span<const std::byte> raw, std::string& path_out) {
    if (raw.size() < 2U) return false;
    const auto family = std::to_integer<unsigned char>(raw[1]);
    if (family != static_cast<unsigned char>(kDarwinAfUnix)) return false;
    const std::size_t max_chars = std::min<std::size_t>(raw.size() - 2U, 104U);
    std::size_t len = 0;
    while (len < max_chars && raw[2U + len] != std::byte{0}) ++len;
    path_out.assign(reinterpret_cast<const char*>(raw.data() + 2U), len);
    return !path_out.empty();
}

[[nodiscard]] bool darwin_to_native_inet(
    std::span<const std::byte> raw,
    sockaddr_storage& out,
    socklen_t& out_len,
    bool& is_loopback_or_wildcard) noexcept {

    std::memset(&out, 0, sizeof(out));
    out_len = 0;
    is_loopback_or_wildcard = false;
    if (raw.size() < 2U) return false;
    const auto family = std::to_integer<unsigned char>(raw[1]);
    if (family == static_cast<unsigned char>(kDarwinAfInet)) {
        if (raw.size() < 16U) return false;
        auto* sin = reinterpret_cast<sockaddr_in*>(&out);
        sin->sin_family = AF_INET;
        std::memcpy(&sin->sin_port, raw.data() + 2, 2);
        std::memcpy(&sin->sin_addr, raw.data() + 4, 4);
        out_len = static_cast<socklen_t>(sizeof(sockaddr_in));
        const auto first_octet = std::to_integer<unsigned char>(raw[4]);
        const bool all_zero = raw[4] == std::byte{0} && raw[5] == std::byte{0} &&
                              raw[6] == std::byte{0} && raw[7] == std::byte{0};
        is_loopback_or_wildcard = (first_octet == 127U) || all_zero;
        return true;
    }
    if (family == static_cast<unsigned char>(kDarwinAfInet6)) {
        if (raw.size() < 28U) return false;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&out);
        sin6->sin6_family = AF_INET6;
        std::memcpy(&sin6->sin6_port, raw.data() + 2, 2);
        std::memcpy(&sin6->sin6_flowinfo, raw.data() + 4, 4);
        std::memcpy(&sin6->sin6_addr, raw.data() + 8, 16);
        std::memcpy(&sin6->sin6_scope_id, raw.data() + 24, 4);
        out_len = static_cast<socklen_t>(sizeof(sockaddr_in6));
        bool zero_prefix = true;
        for (std::size_t i = 0; i < 15; ++i) {
            if (raw[8 + i] != std::byte{0}) { zero_prefix = false; break; }
        }
        const auto last = std::to_integer<unsigned char>(raw[23]);
        is_loopback_or_wildcard = zero_prefix && (last == 0U || last == 1U);
        return true;
    }
    return false;
}

[[nodiscard]] std::vector<std::byte> native_to_darwin_inet(const sockaddr_storage& addr) {
    if (addr.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&addr);
        std::vector<std::byte> out(16U, std::byte{0});
        out[0] = std::byte{16};
        out[1] = static_cast<std::byte>(kDarwinAfInet);
        std::memcpy(out.data() + 2, &sin->sin_port, 2);
        std::memcpy(out.data() + 4, &sin->sin_addr, 4);
        return out;
    }
    if (addr.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&addr);
        std::vector<std::byte> out(28U, std::byte{0});
        out[0] = std::byte{28};
        out[1] = static_cast<std::byte>(kDarwinAfInet6);
        std::memcpy(out.data() + 2, &sin6->sin6_port, 2);
        std::memcpy(out.data() + 4, &sin6->sin6_flowinfo, 4);
        std::memcpy(out.data() + 8, &sin6->sin6_addr, 16);
        std::memcpy(out.data() + 24, &sin6->sin6_scope_id, 4);
        return out;
    }
    return {};
}

// ---------- In-memory Pipe ----------
struct PipeChannel {
    std::deque<std::byte> buffer;
    std::size_t readers{1};
    std::size_t writers{1};
};

class PipeEndObject final : public GuestIoObject {
public:
    PipeEndObject(std::shared_ptr<PipeChannel> channel, bool is_read) noexcept
        : channel_(std::move(channel)), is_read_(is_read) {}

    ~PipeEndObject() override {
        if (!channel_) return;
        if (is_read_) {
            if (channel_->readers > 0) --channel_->readers;
        } else {
            if (channel_->writers > 0) --channel_->writers;
        }
    }

    GuestIoKind kind() const noexcept override {
        return is_read_ ? GuestIoKind::pipe_read : GuestIoKind::pipe_write;
    }
    bool nonblocking() const noexcept override { return nonblocking_; }
    void set_nonblocking(bool value) noexcept override { nonblocking_ = value; }
    bool no_sigpipe() const noexcept override { return no_sigpipe_; }
    void set_no_sigpipe(bool value) noexcept override { no_sigpipe_ = value; }
    std::uint32_t status_flags() const noexcept override {
        return (is_read_ ? kDarwinOpenReadOnly : kDarwinOpenWriteOnly) |
               (nonblocking_ ? kDarwinOpenNonblock : 0U);
    }
    std::uint16_t darwin_mode() const noexcept override {
        return static_cast<std::uint16_t>(kDarwinModeFifo | 0600U);
    }

    PipeChannel& channel() noexcept { return *channel_; }
    bool is_read() const noexcept { return is_read_; }

private:
    std::shared_ptr<PipeChannel> channel_;
    bool is_read_{};
    bool nonblocking_{};
    bool no_sigpipe_{};
};

// ---------- In-process AF_UNIX Socket ----------
struct UnixStreamHalf {
    std::deque<std::byte> bytes;
    struct AttachedFds {
        std::size_t byte_offset{}; // bytes remaining before this control message
        std::vector<std::shared_ptr<void>> fds;
    };
    std::deque<AttachedFds> control_queue;
    bool write_closed{};
    bool read_closed{};
};

struct UnixStreamLink {
    UnixStreamHalf a_to_b;
    UnixStreamHalf b_to_a;
};

struct UnixDgramPacket {
    std::vector<std::byte> data;
    std::string sender_path;
    std::vector<std::shared_ptr<void>> fds;
};

class UnixSocketObject final : public GuestIoObject, public std::enable_shared_from_this<UnixSocketObject> {
public:
    UnixSocketObject(GuestIoEngine* engine, std::int32_t type) noexcept
        : engine_(engine), sock_type_(type) {}

    ~UnixSocketObject() override {
        if (!bound_path_.empty() && engine_ != nullptr) {
            engine_->unregister_unix_path(bound_path_, this);
        }
        if (stream_link_) {
            outgoing_half().write_closed = true;
            incoming_half().read_closed = true;
        }
    }

    GuestIoKind kind() const noexcept override { return GuestIoKind::unix_socket; }
    bool nonblocking() const noexcept override { return nonblocking_; }
    void set_nonblocking(bool value) noexcept override { nonblocking_ = value; }
    bool no_sigpipe() const noexcept override { return no_sigpipe_; }
    void set_no_sigpipe(bool value) noexcept override { no_sigpipe_ = value; }
    std::uint32_t status_flags() const noexcept override {
        return kDarwinOpenReadWrite | (nonblocking_ ? kDarwinOpenNonblock : 0U);
    }
    std::uint16_t darwin_mode() const noexcept override {
        return static_cast<std::uint16_t>(kDarwinModeSocket | 0777U);
    }

    UnixStreamHalf& incoming_half() noexcept {
        return is_side_a_ ? stream_link_->b_to_a : stream_link_->a_to_b;
    }
    UnixStreamHalf& outgoing_half() noexcept {
        return is_side_a_ ? stream_link_->a_to_b : stream_link_->b_to_a;
    }

    GuestIoEngine* engine_{};
    std::int32_t sock_type_{kDarwinSockStream};
    bool nonblocking_{};
    bool no_sigpipe_{};
    bool listening_{};
    std::size_t backlog_{16};
    std::string bound_path_;
    std::string peer_path_;
    std::shared_ptr<UnixStreamLink> stream_link_;
    bool is_side_a_{true};
    struct PendingClient {
        std::shared_ptr<UnixSocketObject> server_side;
        std::string client_path;
    };
    std::deque<PendingClient> pending_accepts_;
    std::deque<UnixDgramPacket> dgram_inbox_;
    bool dgram_shut_rd_{};
    bool dgram_shut_wr_{};
    std::uint32_t sndbuf_{static_cast<std::uint32_t>(GuestIoEngine::kSocketBufferCapacity)};
    std::uint32_t rcvbuf_{static_cast<std::uint32_t>(GuestIoEngine::kSocketBufferCapacity)};
    std::uint32_t pending_error_{};
};

// ---------- Host-backed AF_INET / AF_INET6 Socket ----------
class InetSocketObject final : public GuestIoObject {
public:
    InetSocketObject(NativeSocket native, std::int32_t domain, std::int32_t type) noexcept
        : native_(native), domain_(domain), sock_type_(type) {}

    ~InetSocketObject() override {
        close_native_socket(native_);
    }

    GuestIoKind kind() const noexcept override { return GuestIoKind::inet_socket; }
    bool nonblocking() const noexcept override { return nonblocking_; }
    void set_nonblocking(bool value) noexcept override { nonblocking_ = value; }
    bool no_sigpipe() const noexcept override { return no_sigpipe_; }
    void set_no_sigpipe(bool value) noexcept override { no_sigpipe_ = value; }
    std::uint32_t status_flags() const noexcept override {
        return kDarwinOpenReadWrite | (nonblocking_ ? kDarwinOpenNonblock : 0U);
    }
    std::uint16_t darwin_mode() const noexcept override {
        return static_cast<std::uint16_t>(kDarwinModeSocket | 0777U);
    }

    NativeSocket native_{kInvalidNativeSocket};
    std::int32_t domain_{kDarwinAfInet};
    std::int32_t sock_type_{kDarwinSockStream};
    bool nonblocking_{};
    bool no_sigpipe_{};
    bool bound_{};
    bool listening_{};
    bool connecting_{};
    bool connected_{};
    bool shut_wr_{};
    std::uint32_t pending_error_{};
};

// ---------- General kqueue ----------
struct KqueueFilter {
    std::uint64_t ident{};
    std::int16_t filter{};
    std::uint16_t flags{};
    std::uint32_t fflags{};
    std::int64_t data{};
    std::uint64_t udata{};
    std::array<std::uint64_t, 2> ext{};
    bool enabled{true};
    bool user_triggered{};
    std::uint32_t user_fflags{};
    std::uint64_t timer_period_ns{};
    std::uint64_t timer_next_ns{};
    bool timer_absolute{};
    bool timer_fired_once{};
    std::int64_t last_reported_data{};
    bool clear_armed{true};
};

class KqueueObject final : public GuestIoObject {
public:
    KqueueObject(bool guarded, std::uint64_t guard, std::uint32_t guard_flags) noexcept
        : guarded_(guarded), guard_(guard), guard_flags_(guard_flags) {}

    GuestIoKind kind() const noexcept override { return GuestIoKind::kqueue; }
    bool nonblocking() const noexcept override { return nonblocking_; }
    void set_nonblocking(bool value) noexcept override { nonblocking_ = value; }
    bool no_sigpipe() const noexcept override { return no_sigpipe_; }
    void set_no_sigpipe(bool value) noexcept override { no_sigpipe_ = value; }
    std::uint32_t status_flags() const noexcept override {
        return kDarwinOpenReadOnly | (nonblocking_ ? kDarwinOpenNonblock : 0U);
    }
    std::uint16_t darwin_mode() const noexcept override {
        return 0;
    }

    bool guarded_{};
    std::uint64_t guard_{};
    std::uint32_t guard_flags_{};
    bool nonblocking_{};
    bool no_sigpipe_{};
    std::vector<KqueueFilter> filters_;
};

[[nodiscard]] std::uint64_t timer_duration_ns(std::uint32_t fflags, std::int64_t data) noexcept {
    if (data <= 0) return 0;
    const auto count = static_cast<std::uint64_t>(data);
    constexpr auto max_u64 = std::numeric_limits<std::uint64_t>::max();
    if (fflags & kDarwinNoteNseconds) return count;
    if (fflags & kDarwinNoteMachtime) return count; // guest counter ticks == nanoseconds
    if (fflags & kDarwinNoteUseconds) {
        return count > max_u64 / 1000ULL ? max_u64 : count * 1000ULL;
    }
    if (fflags & kDarwinNoteSeconds) {
        return count > max_u64 / 1000000000ULL ? max_u64 : count * 1000000000ULL;
    }
    // Default unit is milliseconds.
    return count > max_u64 / 1000000ULL ? max_u64 : count * 1000000ULL;
}

} // namespace

GuestIoEngine::GuestIoEngine(bool allow_external_network) noexcept
    : allow_external_network_(allow_external_network) {}

GuestIoEngine::~GuestIoEngine() = default;

void GuestIoEngine::unregister_unix_path(const std::string& path, const GuestIoObject* owner) noexcept {
    const auto it = unix_bound_.find(path);
    if (it == unix_bound_.end()) return;
    const auto locked = it->second.lock();
    if (!locked || locked.get() == owner) {
        unix_bound_.erase(it);
    }
}

GuestIoEngine::PipePair GuestIoEngine::create_pipe() {
    try {
        auto channel = std::make_shared<PipeChannel>();
        auto reader = std::make_shared<PipeEndObject>(channel, true);
        auto writer = std::make_shared<PipeEndObject>(channel, false);
        return {std::move(reader), std::move(writer), 0};
    } catch (const std::bad_alloc&) {
        return {nullptr, nullptr, kDarwinErrnoEnomem};
    }
}

GuestIoEngine::SocketObjectResult GuestIoEngine::create_socket(
    std::int32_t domain, std::int32_t type, std::int32_t protocol) {
    if (type != kDarwinSockStream && type != kDarwinSockDgram) {
        return {nullptr, kDarwinErrnoEsocktnosupport};
    }
    if (domain == kDarwinAfUnix) {
        if (protocol != 0) return {nullptr, kDarwinErrnoEprotonosupport};
        try {
            return {std::make_shared<UnixSocketObject>(this, type), 0};
        } catch (const std::bad_alloc&) {
            return {nullptr, kDarwinErrnoEnomem};
        }
    }
    if (domain == kDarwinAfInet || domain == kDarwinAfInet6) {
        if (protocol != 0) {
            if (type == kDarwinSockStream && protocol != kDarwinIpprotoTcp) {
                return {nullptr, kDarwinErrnoEprotonosupport};
            }
            if (type == kDarwinSockDgram && protocol != kDarwinIpprotoUdp) {
                return {nullptr, kDarwinErrnoEprotonosupport};
            }
        }
        if (!ensure_winsock()) return {nullptr, kDarwinErrnoEio};
        const int native_family = (domain == kDarwinAfInet6) ? AF_INET6 : AF_INET;
        const int native_type = (type == kDarwinSockDgram) ? SOCK_DGRAM : SOCK_STREAM;
        const int native_proto = (type == kDarwinSockDgram) ? IPPROTO_UDP : IPPROTO_TCP;
        const NativeSocket s = ::socket(native_family, native_type, native_proto);
        if (s == kInvalidNativeSocket) {
            return {nullptr, last_native_socket_error()};
        }
        if (!set_native_nonblocking(s)) {
            const auto err = last_native_socket_error();
            close_native_socket(s);
            return {nullptr, err ? err : kDarwinErrnoEio};
        }
        try {
            return {std::make_shared<InetSocketObject>(s, domain, type), 0};
        } catch (const std::bad_alloc&) {
            close_native_socket(s);
            return {nullptr, kDarwinErrnoEnomem};
        }
    }
    return {nullptr, kDarwinErrnoEafnosupport};
}

GuestIoEngine::SocketPairObjectsResult GuestIoEngine::create_socketpair(
    std::int32_t domain, std::int32_t type, std::int32_t protocol) {
    if (domain != kDarwinAfUnix) return {nullptr, nullptr, kDarwinErrnoEopnotsupp};
    if (type != kDarwinSockStream && type != kDarwinSockDgram) {
        return {nullptr, nullptr, kDarwinErrnoEsocktnosupport};
    }
    if (protocol != 0) return {nullptr, nullptr, kDarwinErrnoEprotonosupport};
    try {
        auto first = std::make_shared<UnixSocketObject>(this, type);
        auto second = std::make_shared<UnixSocketObject>(this, type);
        if (type == kDarwinSockStream) {
            auto link = std::make_shared<UnixStreamLink>();
            first->stream_link_ = link;
            first->is_side_a_ = true;
            second->stream_link_ = link;
            second->is_side_a_ = false;
        } else {
            // Connected datagram socketpair via synthetic anonymous paths.
            static std::uint64_t next_pair_id = 1;
            const auto id = next_pair_id++;
            first->bound_path_ = "#pair-a-" + std::to_string(id);
            second->bound_path_ = "#pair-b-" + std::to_string(id);
            first->peer_path_ = second->bound_path_;
            second->peer_path_ = first->bound_path_;
            unix_bound_[first->bound_path_] = first;
            unix_bound_[second->bound_path_] = second;
        }
        return {std::move(first), std::move(second), 0};
    } catch (const std::bad_alloc&) {
        return {nullptr, nullptr, kDarwinErrnoEnomem};
    }
}

GuestIoEngine::SocketObjectResult GuestIoEngine::create_kqueue(
    bool guarded, std::uint64_t guard, std::uint32_t guard_flags) {
    try {
        return {std::make_shared<KqueueObject>(guarded, guard, guard_flags), 0};
    } catch (const std::bad_alloc&) {
        return {nullptr, kDarwinErrnoEnomem};
    }
}

HostReadResult GuestIoEngine::read(GuestIoObject& object, std::span<std::byte> out) {
    switch (object.kind()) {
    case GuestIoKind::pipe_read: {
        auto& pipe = static_cast<PipeEndObject&>(object);
        auto& ch = pipe.channel();
        if (out.empty()) return {0, 0};
        if (!ch.buffer.empty()) {
            const std::size_t count = std::min(out.size(), ch.buffer.size());
            for (std::size_t i = 0; i < count; ++i) {
                out[i] = ch.buffer.front();
                ch.buffer.pop_front();
            }
            return {count, 0};
        }
        if (ch.writers == 0) return {0, 0}; // EOF
        return {0, kDarwinErrnoEagain};
    }
    case GuestIoKind::pipe_write:
    case GuestIoKind::kqueue:
        return {0, kDarwinErrnoEbadf};
    case GuestIoKind::unix_socket:
    case GuestIoKind::inet_socket: {
        GuestIoDescriptorBridge empty_bridge{};
        const auto res = recv(object, out, 0, false, false, empty_bridge);
        return {res.bytes, res.error};
    }
    }
    return {0, kDarwinErrnoEbadf};
}

HostWriteResult GuestIoEngine::write(GuestIoObject& object, std::span<const std::byte> data) {
    switch (object.kind()) {
    case GuestIoKind::pipe_write: {
        auto& pipe = static_cast<PipeEndObject&>(object);
        auto& ch = pipe.channel();
        if (ch.readers == 0) return {0, kDarwinErrnoEpipe};
        if (data.empty()) return {0, 0};
        if (ch.buffer.size() >= kPipeCapacity) return {0, kDarwinErrnoEagain};
        const std::size_t space = kPipeCapacity - ch.buffer.size();
        const std::size_t count = std::min(data.size(), space);
        try {
            ch.buffer.insert(ch.buffer.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(count));
        } catch (const std::bad_alloc&) {
            return {0, kDarwinErrnoEnomem};
        }
        return {count, 0};
    }
    case GuestIoKind::pipe_read:
    case GuestIoKind::kqueue:
        return {0, kDarwinErrnoEbadf};
    case GuestIoKind::unix_socket:
    case GuestIoKind::inet_socket: {
        GuestIoDescriptorBridge empty_bridge{};
        const auto res = send(object, data, 0, {}, {}, empty_bridge);
        return {res.bytes, res.error};
    }
    }
    return {0, kDarwinErrnoEbadf};
}

std::uint32_t GuestIoEngine::bytes_available(GuestIoObject& object, std::uint32_t& bytes) {
    bytes = 0;
    switch (object.kind()) {
    case GuestIoKind::pipe_read: {
        auto& pipe = static_cast<PipeEndObject&>(object);
        bytes = static_cast<std::uint32_t>(std::min<std::size_t>(
            pipe.channel().buffer.size(), std::numeric_limits<std::uint32_t>::max()));
        return 0;
    }
    case GuestIoKind::pipe_write:
        bytes = 0;
        return 0;
    case GuestIoKind::unix_socket: {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (sock.sock_type_ == kDarwinSockStream && sock.stream_link_) {
            bytes = static_cast<std::uint32_t>(std::min<std::size_t>(
                sock.incoming_half().bytes.size(), std::numeric_limits<std::uint32_t>::max()));
        } else if (sock.sock_type_ == kDarwinSockDgram && !sock.dgram_inbox_.empty()) {
            bytes = static_cast<std::uint32_t>(std::min<std::size_t>(
                sock.dgram_inbox_.front().data.size(), std::numeric_limits<std::uint32_t>::max()));
        }
        return 0;
    }
    case GuestIoKind::inet_socket: {
        auto& sock = static_cast<InetSocketObject&>(object);
#if defined(_WIN32)
        u_long avail = 0;
        if (::ioctlsocket(sock.native_, static_cast<long>(FIONREAD), &avail) != 0) {
            return last_native_socket_error();
        }
        bytes = static_cast<std::uint32_t>(avail);
#else
        int avail = 0;
        if (::ioctl(sock.native_, FIONREAD, &avail) != 0) {
            return last_native_socket_error();
        }
        bytes = avail > 0 ? static_cast<std::uint32_t>(avail) : 0U;
#endif
        return 0;
    }
    case GuestIoKind::kqueue:
        return kDarwinErrnoEnotty;
    }
    return kDarwinErrnoEnotty;
}

void GuestIoEngine::query_object_readiness(GuestIoObject& object, DarwinHostServices::HostPollQuery& query) {
    query.revents = 0;
    query.read_bytes = 0;
    query.write_bytes = 0;
    query.eof = false;
    query.is_host_socket = false;

    switch (object.kind()) {
    case GuestIoKind::pipe_read: {
        auto& ch = static_cast<PipeEndObject&>(object).channel();
        query.read_bytes = static_cast<std::int64_t>(ch.buffer.size());
        query.eof = (ch.writers == 0);
        if (!ch.buffer.empty()) {
            query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
        }
        if (ch.writers == 0) {
            query.revents |= kDarwinPollHup;
            if (ch.buffer.empty()) {
                query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
            }
        }
        return;
    }
    case GuestIoKind::pipe_write: {
        auto& ch = static_cast<PipeEndObject&>(object).channel();
        query.eof = (ch.readers == 0);
        if (ch.readers == 0) {
            query.revents |= kDarwinPollErr | kDarwinPollHup;
            query.write_bytes = 0;
        } else if (ch.buffer.size() < kPipeCapacity) {
            query.write_bytes = static_cast<std::int64_t>(kPipeCapacity - ch.buffer.size());
            query.revents |= static_cast<std::int16_t>(query.events & kDarwinPollOut);
        }
        return;
    }
    case GuestIoKind::unix_socket: {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (sock.listening_) {
            query.read_bytes = static_cast<std::int64_t>(sock.pending_accepts_.size());
            if (!sock.pending_accepts_.empty()) {
                query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
            }
            return;
        }
        if (sock.sock_type_ == kDarwinSockStream) {
            if (!sock.stream_link_) {
                query.revents |= kDarwinPollHup;
                query.eof = true;
                return;
            }
            const auto& in = sock.incoming_half();
            const auto& out = sock.outgoing_half();
            query.read_bytes = static_cast<std::int64_t>(in.bytes.size());
            query.eof = in.write_closed || out.read_closed;
            if (!in.bytes.empty() || in.write_closed) {
                query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
            }
            if (in.write_closed) query.revents |= kDarwinPollHup;
            if (out.read_closed || out.write_closed) {
                query.revents |= static_cast<std::int16_t>(query.events & kDarwinPollOut);
            } else if (out.bytes.size() < kSocketBufferCapacity) {
                query.write_bytes = static_cast<std::int64_t>(kSocketBufferCapacity - out.bytes.size());
                query.revents |= static_cast<std::int16_t>(query.events & kDarwinPollOut);
            }
        } else {
            query.read_bytes = sock.dgram_inbox_.empty() ? 0 : static_cast<std::int64_t>(sock.dgram_inbox_.front().data.size());
            if (!sock.dgram_inbox_.empty()) {
                query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
            }
            query.write_bytes = static_cast<std::int64_t>(kSocketBufferCapacity);
            query.revents |= static_cast<std::int16_t>(query.events & kDarwinPollOut);
        }
        return;
    }
    case GuestIoKind::inet_socket: {
        auto& sock = static_cast<InetSocketObject&>(object);
        query.is_host_socket = true;
#if defined(_WIN32)
        WSAPOLLFD pfd{};
        pfd.fd = sock.native_;
        if (query.events & (kDarwinPollIn | kDarwinPollRdnorm)) pfd.events |= POLLRDNORM;
        if (query.events & kDarwinPollOut) pfd.events |= POLLWRNORM;
        if (sock.connecting_) pfd.events |= POLLWRNORM;
        const int rc = ::WSAPoll(&pfd, 1, 0);
        if (rc > 0) {
            if (pfd.revents & (POLLRDNORM | POLLIN)) {
                query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
            }
            if (pfd.revents & (POLLWRNORM | POLLOUT)) {
                if (sock.connecting_) {
                    sock.connecting_ = false;
                    sock.connected_ = true;
                }
                query.revents |= static_cast<std::int16_t>(query.events & kDarwinPollOut);
            }
            if (pfd.revents & POLLERR) {
                if (sock.connecting_) sock.connecting_ = false;
                query.revents |= kDarwinPollErr;
            }
            if (pfd.revents & POLLHUP) {
                query.revents |= kDarwinPollHup;
                query.eof = true;
                if (query.events & (kDarwinPollIn | kDarwinPollRdnorm)) {
                    query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
                }
            }
        }
#else
        struct pollfd pfd {};
        pfd.fd = sock.native_;
        if (query.events & (kDarwinPollIn | kDarwinPollRdnorm)) pfd.events |= POLLIN;
        if (query.events & kDarwinPollOut) pfd.events |= POLLOUT;
        if (sock.connecting_) pfd.events |= POLLOUT;
        const int rc = ::poll(&pfd, 1, 0);
        if (rc > 0) {
            if (pfd.revents & POLLIN) {
                query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
            }
            if (pfd.revents & POLLOUT) {
                if (sock.connecting_) {
                    sock.connecting_ = false;
                    sock.connected_ = true;
                }
                query.revents |= static_cast<std::int16_t>(query.events & kDarwinPollOut);
            }
            if (pfd.revents & POLLERR) {
                if (sock.connecting_) sock.connecting_ = false;
                query.revents |= kDarwinPollErr;
            }
            if (pfd.revents & POLLHUP) {
                query.revents |= kDarwinPollHup;
                query.eof = true;
            }
        }
#endif
        std::uint32_t avail = 0;
        if (bytes_available(object, avail) == 0) {
            query.read_bytes = static_cast<std::int64_t>(avail);
        }
        if ((query.revents & kDarwinPollIn) != 0 && query.read_bytes == 0 && !sock.listening_ && sock.sock_type_ == kDarwinSockStream) {
            query.eof = true;
        }
        if (query.revents & kDarwinPollOut) {
            query.write_bytes = static_cast<std::int64_t>(kSocketBufferCapacity);
        }
        return;
    }
    case GuestIoKind::kqueue:
        return;
    }
}

std::uint32_t GuestIoEngine::bind(GuestIoObject& object, std::span<const std::byte> darwin_addr) {
    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (!sock.bound_path_.empty()) return kDarwinErrnoEinval;
        std::string path;
        if (!parse_darwin_sockaddr_un(darwin_addr, path)) return kDarwinErrnoEinval;
        const auto existing = unix_bound_.find(path);
        if (existing != unix_bound_.end() && !existing->second.expired()) {
            return kDarwinErrnoEaddrinuse;
        }
        try {
            sock.bound_path_ = path;
            unix_bound_[path] = sock.weak_from_this();
        } catch (const std::bad_alloc&) {
            sock.bound_path_.clear();
            return kDarwinErrnoEnomem;
        }
        return 0;
    }
    if (object.kind() == GuestIoKind::inet_socket) {
        auto& sock = static_cast<InetSocketObject&>(object);
        sockaddr_storage native{};
        socklen_t native_len = 0;
        bool loopback_or_wild = false;
        if (!darwin_to_native_inet(darwin_addr, native, native_len, loopback_or_wild)) {
            return kDarwinErrnoEinval;
        }
        if ((sock.domain_ == kDarwinAfInet && native.ss_family != AF_INET) ||
            (sock.domain_ == kDarwinAfInet6 && native.ss_family != AF_INET6)) {
            return kDarwinErrnoEafnosupport;
        }
        if (!loopback_or_wild && !allow_external_network_) {
            return kDarwinErrnoEacces;
        }
        if (::bind(sock.native_, reinterpret_cast<const sockaddr*>(&native), native_len) != 0) {
            return last_native_socket_error();
        }
        sock.bound_ = true;
        return 0;
    }
    return kDarwinErrnoEnotsock;
}

std::uint32_t GuestIoEngine::listen(GuestIoObject& object, std::int32_t backlog) {
    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (sock.sock_type_ != kDarwinSockStream) return kDarwinErrnoEopnotsupp;
        if (sock.bound_path_.empty()) return kDarwinErrnoEinval;
        if (sock.stream_link_) return kDarwinErrnoEinval;
        sock.listening_ = true;
        sock.backlog_ = static_cast<std::size_t>(std::clamp(backlog, 1, 128));
        return 0;
    }
    if (object.kind() == GuestIoKind::inet_socket) {
        auto& sock = static_cast<InetSocketObject&>(object);
        if (sock.sock_type_ != kDarwinSockStream) return kDarwinErrnoEopnotsupp;
        if (::listen(sock.native_, std::clamp(backlog, 1, 128)) != 0) {
            return last_native_socket_error();
        }
        sock.listening_ = true;
        return 0;
    }
    return kDarwinErrnoEnotsock;
}

GuestIoEngine::AcceptObjectResult GuestIoEngine::accept(GuestIoObject& object, bool nonblocking) {
    static_cast<void>(nonblocking);
    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (sock.sock_type_ != kDarwinSockStream) return {nullptr, {}, kDarwinErrnoEopnotsupp};
        if (!sock.listening_) return {nullptr, {}, kDarwinErrnoEinval};
        if (sock.pending_accepts_.empty()) return {nullptr, {}, kDarwinErrnoEagain};
        auto pending = std::move(sock.pending_accepts_.front());
        sock.pending_accepts_.pop_front();
        return {std::move(pending.server_side), encode_darwin_sockaddr_un(pending.client_path), 0};
    }
    if (object.kind() == GuestIoKind::inet_socket) {
        auto& sock = static_cast<InetSocketObject&>(object);
        if (sock.sock_type_ != kDarwinSockStream) return {nullptr, {}, kDarwinErrnoEopnotsupp};
        if (!sock.listening_) return {nullptr, {}, kDarwinErrnoEinval};
        sockaddr_storage peer{};
        socklen_t peer_len = static_cast<socklen_t>(sizeof(peer));
        const NativeSocket client = ::accept(sock.native_, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        if (client == kInvalidNativeSocket) {
            return {nullptr, {}, last_native_socket_error()};
        }
        if (!set_native_nonblocking(client)) {
            const auto err = last_native_socket_error();
            close_native_socket(client);
            return {nullptr, {}, err ? err : kDarwinErrnoEio};
        }
        try {
            auto accepted = std::make_shared<InetSocketObject>(client, sock.domain_, sock.sock_type_);
            accepted->bound_ = true;
            accepted->connected_ = true;
            return {std::move(accepted), native_to_darwin_inet(peer), 0};
        } catch (const std::bad_alloc&) {
            close_native_socket(client);
            return {nullptr, {}, kDarwinErrnoEnomem};
        }
    }
    return {nullptr, {}, kDarwinErrnoEnotsock};
}

std::uint32_t GuestIoEngine::connect(
    GuestIoObject& object, std::span<const std::byte> darwin_addr, bool nonblocking) {
    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (sock.listening_) return kDarwinErrnoEopnotsupp;
        std::string path;
        if (!parse_darwin_sockaddr_un(darwin_addr, path)) return kDarwinErrnoEinval;
        const auto found = unix_bound_.find(path);
        const auto target_base = found == unix_bound_.end() ? nullptr : found->second.lock();
        if (!target_base || target_base->kind() != GuestIoKind::unix_socket) {
            return kDarwinErrnoEnoent;
        }
        auto& target = static_cast<UnixSocketObject&>(*target_base);
        if (target.sock_type_ != sock.sock_type_) return kDarwinErrnoEprototype;
        if (sock.sock_type_ == kDarwinSockDgram) {
            sock.peer_path_ = path;
            return 0;
        }
        if (sock.stream_link_) return kDarwinErrnoEisconn;
        if (!target.listening_) return kDarwinErrnoEconnrefused;
        if (target.pending_accepts_.size() >= target.backlog_) return kDarwinErrnoEconnrefused;
        try {
            auto link = std::make_shared<UnixStreamLink>();
            auto server_side = std::make_shared<UnixSocketObject>(this, kDarwinSockStream);
            server_side->stream_link_ = link;
            server_side->is_side_a_ = false;
            server_side->peer_path_ = sock.bound_path_;
            sock.stream_link_ = link;
            sock.is_side_a_ = true;
            sock.peer_path_ = path;
            target.pending_accepts_.push_back({std::move(server_side), sock.bound_path_});
        } catch (const std::bad_alloc&) {
            return kDarwinErrnoEnomem;
        }
        return 0;
    }
    if (object.kind() == GuestIoKind::inet_socket) {
        auto& sock = static_cast<InetSocketObject&>(object);
        sockaddr_storage native{};
        socklen_t native_len = 0;
        bool loopback_or_wild = false;
        if (!darwin_to_native_inet(darwin_addr, native, native_len, loopback_or_wild)) {
            return kDarwinErrnoEinval;
        }
        if ((sock.domain_ == kDarwinAfInet && native.ss_family != AF_INET) ||
            (sock.domain_ == kDarwinAfInet6 && native.ss_family != AF_INET6)) {
            return kDarwinErrnoEafnosupport;
        }
        if (!loopback_or_wild && !allow_external_network_) {
            return kDarwinErrnoEacces;
        }
        if (::connect(sock.native_, reinterpret_cast<const sockaddr*>(&native), native_len) == 0) {
            sock.connecting_ = false;
            sock.connected_ = true;
            return 0;
        }
        const auto err = last_native_socket_error();
        if (err == kDarwinErrnoEagain || err == kDarwinErrnoEinprogress) {
            sock.connecting_ = true;
            return nonblocking ? kDarwinErrnoEinprogress : kDarwinErrnoEinprogress;
        }
        return err;
    }
    return kDarwinErrnoEnotsock;
}

DarwinHostServices::HostSocketTransferResult GuestIoEngine::send(
    GuestIoObject& object,
    std::span<const std::byte> data,
    std::uint32_t flags,
    std::span<const std::byte> dest_addr,
    std::span<const std::int32_t> pass_fds,
    const GuestIoDescriptorBridge& bridge) {

    DarwinHostServices::HostSocketTransferResult result{};
    if (pass_fds.size() > kMaxPassedFds) {
        result.error = kDarwinErrnoEinval;
        return result;
    }

    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        std::vector<std::shared_ptr<void>> exported_fds;
        if (!pass_fds.empty()) {
            if (!bridge.export_fd) { result.error = kDarwinErrnoEopnotsupp; return result; }
            try {
                exported_fds.reserve(pass_fds.size());
                for (const auto fd : pass_fds) {
                    auto handle = bridge.export_fd(fd);
                    if (!handle) { result.error = kDarwinErrnoEbadf; return result; }
                    exported_fds.push_back(std::move(handle));
                }
            } catch (const std::bad_alloc&) {
                result.error = kDarwinErrnoEnomem;
                return result;
            }
        }
        if (sock.sock_type_ == kDarwinSockStream) {
            if (!dest_addr.empty()) { result.error = kDarwinErrnoEisconn; return result; }
            if (!sock.stream_link_) { result.error = kDarwinErrnoEnotconn; return result; }
            auto& out = sock.outgoing_half();
            if (out.write_closed || out.read_closed) {
                result.error = kDarwinErrnoEpipe;
                return result;
            }
            if (data.empty() && exported_fds.empty()) return result;
            if (!data.empty() && out.bytes.size() >= kSocketBufferCapacity) {
                result.error = kDarwinErrnoEagain;
                return result;
            }
            const std::size_t space = kSocketBufferCapacity - out.bytes.size();
            const std::size_t count = std::min(data.size(), space);
            try {
                if (!exported_fds.empty()) {
                    out.control_queue.push_back({out.bytes.size(), std::move(exported_fds)});
                }
                if (count > 0) {
                    out.bytes.insert(out.bytes.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(count));
                }
            } catch (const std::bad_alloc&) {
                result.error = kDarwinErrnoEnomem;
                return result;
            }
            result.bytes = count;
            return result;
        }
        // AF_UNIX SOCK_DGRAM
        if (sock.dgram_shut_wr_) { result.error = kDarwinErrnoEpipe; return result; }
        std::string target_path;
        if (!dest_addr.empty()) {
            if (!parse_darwin_sockaddr_un(dest_addr, target_path)) {
                result.error = kDarwinErrnoEinval;
                return result;
            }
        } else if (!sock.peer_path_.empty()) {
            target_path = sock.peer_path_;
        } else {
            result.error = kDarwinErrnoEdestaddrreq;
            return result;
        }
        const auto found = unix_bound_.find(target_path);
        const auto target_base = found == unix_bound_.end() ? nullptr : found->second.lock();
        if (!target_base || target_base->kind() != GuestIoKind::unix_socket) {
            result.error = kDarwinErrnoEnoent;
            return result;
        }
        auto& target = static_cast<UnixSocketObject&>(*target_base);
        if (target.sock_type_ != kDarwinSockDgram) { result.error = kDarwinErrnoEprototype; return result; }
        if (target.dgram_shut_rd_) { result.error = kDarwinErrnoEconnrefused; return result; }
        if (target.dgram_inbox_.size() >= kMaxDgramQueue) { result.error = kDarwinErrnoEagain; return result; }
        try {
            UnixDgramPacket pkt;
            pkt.data.assign(data.begin(), data.end());
            pkt.sender_path = sock.bound_path_;
            pkt.fds = std::move(exported_fds);
            target.dgram_inbox_.push_back(std::move(pkt));
        } catch (const std::bad_alloc&) {
            result.error = kDarwinErrnoEnomem;
            return result;
        }
        result.bytes = data.size();
        return result;
    }

    if (object.kind() == GuestIoKind::inet_socket) {
        if (!pass_fds.empty()) { result.error = kDarwinErrnoEopnotsupp; return result; }
        auto& sock = static_cast<InetSocketObject&>(object);
        if (sock.shut_wr_) { result.error = kDarwinErrnoEpipe; return result; }
        int native_flags = 0;
#if defined(MSG_NOSIGNAL)
        native_flags |= MSG_NOSIGNAL;
#endif
        if (flags & kDarwinMsgOob) native_flags |= MSG_OOB;
        const int send_len = static_cast<int>(std::min<std::size_t>(data.size(), 65536U));
        int rc = 0;
        if (!dest_addr.empty()) {
            sockaddr_storage native{};
            socklen_t native_len = 0;
            bool loopback_or_wild = false;
            if (!darwin_to_native_inet(dest_addr, native, native_len, loopback_or_wild)) {
                result.error = kDarwinErrnoEinval;
                return result;
            }
            if (!loopback_or_wild && !allow_external_network_) {
                result.error = kDarwinErrnoEacces;
                return result;
            }
#if defined(_WIN32)
            // On Windows hosts with virtual/VPN adapters, Winsock sendto() on an
            // unbound UDP socket targeting loopback implicitly binds to INADDR_ANY
            // and can fail with WSAEADDRNOTAVAIL. Pre-bind to loopback to mirror Darwin.
            if (!sock.bound_ && loopback_or_wild && sock.sock_type_ == kDarwinSockDgram) {
                if (native.ss_family == AF_INET) {
                    sockaddr_in lo{};
                    lo.sin_family = AF_INET;
                    lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    if (::bind(sock.native_, reinterpret_cast<const sockaddr*>(&lo), sizeof(lo)) == 0) {
                        sock.bound_ = true;
                    }
                } else if (native.ss_family == AF_INET6) {
                    sockaddr_in6 lo6{};
                    lo6.sin6_family = AF_INET6;
                    lo6.sin6_addr = in6addr_loopback;
                    if (::bind(sock.native_, reinterpret_cast<const sockaddr*>(&lo6), sizeof(lo6)) == 0) {
                        sock.bound_ = true;
                    }
                }
            }
#endif
            rc = static_cast<int>(::sendto(
                sock.native_,
                reinterpret_cast<const char*>(data.data()),
                send_len,
                native_flags,
                reinterpret_cast<const sockaddr*>(&native),
                native_len));
            if (rc >= 0) {
                sock.bound_ = true;
            }
        } else {
            rc = static_cast<int>(::send(
                sock.native_,
                reinterpret_cast<const char*>(data.data()),
                send_len,
                native_flags));
        }
        if (rc < 0) {
            result.error = last_native_socket_error();
            return result;
        }
        result.bytes = static_cast<std::uint64_t>(rc);
        return result;
    }

    result.error = kDarwinErrnoEnotsock;
    return result;
}

DarwinHostServices::HostSocketTransferResult GuestIoEngine::recv(
    GuestIoObject& object,
    std::span<std::byte> buffer,
    std::uint32_t flags,
    bool want_addr,
    bool want_fds,
    const GuestIoDescriptorBridge& bridge) {

    DarwinHostServices::HostSocketTransferResult result{};
    const bool peek = (flags & kDarwinMsgPeek) != 0U;

    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (sock.sock_type_ == kDarwinSockStream) {
            if (!sock.stream_link_) { result.error = kDarwinErrnoEnotconn; return result; }
            auto& in = sock.incoming_half();
            if (in.read_closed) return result; // EOF
            if (in.bytes.empty() && in.control_queue.empty()) {
                if (in.write_closed) return result; // EOF
                result.error = kDarwinErrnoEagain;
                return result;
            }
            const std::size_t count = std::min(buffer.size(), in.bytes.size());
            for (std::size_t i = 0; i < count; ++i) {
                buffer[i] = in.bytes[i];
            }
            if (!peek) {
                in.bytes.erase(in.bytes.begin(), in.bytes.begin() + static_cast<std::ptrdiff_t>(count));
                // Deliver any attached control messages whose byte offset has been reached.
                while (!in.control_queue.empty() && in.control_queue.front().byte_offset <= count) {
                    auto attached = std::move(in.control_queue.front());
                    in.control_queue.pop_front();
                    if (want_fds && bridge.import_fd) {
                        for (auto& handle : attached.fds) {
                            const auto new_fd = bridge.import_fd(std::move(handle));
                            if (new_fd >= 0) result.received_fds.push_back(new_fd);
                        }
                    }
                }
                for (auto& c : in.control_queue) {
                    c.byte_offset = c.byte_offset > count ? c.byte_offset - count : 0;
                }
            }
            result.bytes = count;
            if (want_addr) result.address = encode_darwin_sockaddr_un(sock.peer_path_);
            return result;
        }
        // AF_UNIX SOCK_DGRAM
        if (sock.dgram_shut_rd_) return result;
        if (sock.dgram_inbox_.empty()) { result.error = kDarwinErrnoEagain; return result; }
        const auto& pkt = sock.dgram_inbox_.front();
        const std::size_t count = std::min(buffer.size(), pkt.data.size());
        if (count > 0) std::memcpy(buffer.data(), pkt.data.data(), count);
        if (pkt.data.size() > buffer.size()) result.msg_flags |= kDarwinMsgTrunc;
        if (want_addr) result.address = encode_darwin_sockaddr_un(pkt.sender_path);
        if (!peek) {
            auto moved_fds = std::move(sock.dgram_inbox_.front().fds);
            sock.dgram_inbox_.pop_front();
            if (want_fds && bridge.import_fd) {
                for (auto& handle : moved_fds) {
                    const auto new_fd = bridge.import_fd(std::move(handle));
                    if (new_fd >= 0) result.received_fds.push_back(new_fd);
                }
            }
        }
        result.bytes = count;
        return result;
    }

    if (object.kind() == GuestIoKind::inet_socket) {
        auto& sock = static_cast<InetSocketObject&>(object);
        int native_flags = 0;
        if (peek) native_flags |= MSG_PEEK;
        if (flags & kDarwinMsgOob) native_flags |= MSG_OOB;
        sockaddr_storage from{};
        socklen_t from_len = static_cast<socklen_t>(sizeof(from));
        const int cap = static_cast<int>(std::min<std::size_t>(buffer.size(), 65536U));
        int rc = 0;
        if (want_addr) {
            rc = static_cast<int>(::recvfrom(
                sock.native_,
                reinterpret_cast<char*>(buffer.data()),
                cap,
                native_flags,
                reinterpret_cast<sockaddr*>(&from),
                &from_len));
        } else {
            rc = static_cast<int>(::recv(
                sock.native_,
                reinterpret_cast<char*>(buffer.data()),
                cap,
                native_flags));
        }
        if (rc < 0) {
            const auto err = last_native_socket_error();
#if defined(_WIN32)
            if (err == kDarwinErrnoEmsgsize && sock.sock_type_ == kDarwinSockDgram) {
                // Windows returns WSAEMSGSIZE on truncated UDP datagrams after copying cap bytes.
                result.bytes = static_cast<std::uint64_t>(cap);
                result.msg_flags |= kDarwinMsgTrunc;
                if (want_addr && from_len > 0) result.address = native_to_darwin_inet(from);
                return result;
            }
#endif
            result.error = err;
            return result;
        }
        result.bytes = static_cast<std::uint64_t>(rc);
        if (want_addr && from_len > 0) result.address = native_to_darwin_inet(from);
        return result;
    }

    result.error = kDarwinErrnoEnotsock;
    return result;
}

std::uint32_t GuestIoEngine::shutdown(GuestIoObject& object, std::int32_t how) {
    if (how != kDarwinShutRd && how != kDarwinShutWr && how != kDarwinShutRdwr) {
        return kDarwinErrnoEinval;
    }
    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (sock.sock_type_ == kDarwinSockStream) {
            if (!sock.stream_link_) return kDarwinErrnoEnotconn;
            if (how == kDarwinShutRd || how == kDarwinShutRdwr) sock.incoming_half().read_closed = true;
            if (how == kDarwinShutWr || how == kDarwinShutRdwr) sock.outgoing_half().write_closed = true;
            return 0;
        }
        if (how == kDarwinShutRd || how == kDarwinShutRdwr) sock.dgram_shut_rd_ = true;
        if (how == kDarwinShutWr || how == kDarwinShutRdwr) sock.dgram_shut_wr_ = true;
        return 0;
    }
    if (object.kind() == GuestIoKind::inet_socket) {
        auto& sock = static_cast<InetSocketObject&>(object);
#if defined(_WIN32)
        const int native_how = (how == kDarwinShutRd) ? SD_RECEIVE : (how == kDarwinShutWr ? SD_SEND : SD_BOTH);
#else
        const int native_how = (how == kDarwinShutRd) ? SHUT_RD : (how == kDarwinShutWr ? SHUT_WR : SHUT_RDWR);
#endif
        if (::shutdown(sock.native_, native_how) != 0) {
            return last_native_socket_error();
        }
        if (how == kDarwinShutWr || how == kDarwinShutRdwr) sock.shut_wr_ = true;
        return 0;
    }
    return kDarwinErrnoEnotsock;
}

DarwinHostServices::HostSocketTransferResult GuestIoEngine::address(GuestIoObject& object, bool peer) {
    DarwinHostServices::HostSocketTransferResult result{};
    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (peer) {
            if (sock.sock_type_ == kDarwinSockStream && !sock.stream_link_) {
                result.error = kDarwinErrnoEnotconn;
                return result;
            }
            if (sock.sock_type_ == kDarwinSockDgram && sock.peer_path_.empty()) {
                result.error = kDarwinErrnoEnotconn;
                return result;
            }
            result.address = encode_darwin_sockaddr_un(sock.peer_path_);
        } else {
            result.address = encode_darwin_sockaddr_un(sock.bound_path_);
        }
        return result;
    }
    if (object.kind() == GuestIoKind::inet_socket) {
        auto& sock = static_cast<InetSocketObject&>(object);
        sockaddr_storage native{};
        socklen_t native_len = static_cast<socklen_t>(sizeof(native));
        const int rc = peer
            ? ::getpeername(sock.native_, reinterpret_cast<sockaddr*>(&native), &native_len)
            : ::getsockname(sock.native_, reinterpret_cast<sockaddr*>(&native), &native_len);
        if (rc != 0) {
            result.error = last_native_socket_error();
            return result;
        }
        result.address = native_to_darwin_inet(native);
        return result;
    }
    result.error = kDarwinErrnoEnotsock;
    return result;
}

std::uint32_t GuestIoEngine::set_option(
    GuestIoObject& object, std::int32_t level, std::int32_t option, std::span<const std::byte> value) {
    if (object.kind() != GuestIoKind::unix_socket && object.kind() != GuestIoKind::inet_socket) {
        return kDarwinErrnoEnotsock;
    }
    if (level == kDarwinSolSocket && option == kDarwinSoNosigpipe) {
        if (value.size() < 4U) return kDarwinErrnoEinval;
        object.set_no_sigpipe(read_u32_le(value, 0) != 0U);
        return 0;
    }
    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (level != kDarwinSolSocket) return kDarwinErrnoEnoprotoopt;
        if (value.size() < 4U) return kDarwinErrnoEinval;
        const std::uint32_t v = read_u32_le(value, 0);
        switch (option) {
        case kDarwinSoSndbuf: sock.sndbuf_ = std::clamp(v, 1024U, 1024U * 1024U); return 0;
        case kDarwinSoRcvbuf: sock.rcvbuf_ = std::clamp(v, 1024U, 1024U * 1024U); return 0;
        case kDarwinSoReuseaddr:
        case kDarwinSoReuseport:
        case kDarwinSoKeepalive:
            return 0;
        default:
            return kDarwinErrnoEnoprotoopt;
        }
    }
    auto& sock = static_cast<InetSocketObject&>(object);
    if (level == kDarwinSolSocket) {
        if (option == kDarwinSoReuseport) return 0; // no-op on Windows, harmless on POSIX
        if (option == kDarwinSoLinger || option == kDarwinSoLingerSec) {
            if (value.size() < 8U) return kDarwinErrnoEinval;
            struct linger lg {};
            lg.l_onoff = static_cast<decltype(lg.l_onoff)>(read_u32_le(value, 0));
            lg.l_linger = static_cast<decltype(lg.l_linger)>(read_u32_le(value, 4));
            if (::setsockopt(sock.native_, SOL_SOCKET, SO_LINGER,
                             reinterpret_cast<const char*>(&lg), sizeof(lg)) != 0) {
                return last_native_socket_error();
            }
            return 0;
        }
        if (value.size() < 4U) return kDarwinErrnoEinval;
        int optval = static_cast<int>(read_u32_le(value, 0));
        int native_opt = 0;
        switch (option) {
        case kDarwinSoReuseaddr: native_opt = SO_REUSEADDR; break;
        case kDarwinSoKeepalive: native_opt = SO_KEEPALIVE; break;
        case kDarwinSoBroadcast: native_opt = SO_BROADCAST; break;
        case kDarwinSoSndbuf: native_opt = SO_SNDBUF; break;
        case kDarwinSoRcvbuf: native_opt = SO_RCVBUF; break;
        default: return kDarwinErrnoEnoprotoopt;
        }
        if (::setsockopt(sock.native_, SOL_SOCKET, native_opt,
                         reinterpret_cast<const char*>(&optval), sizeof(optval)) != 0) {
            return last_native_socket_error();
        }
        return 0;
    }
    if (level == kDarwinIpprotoTcp && option == kDarwinTcpNodelay) {
        if (value.size() < 4U) return kDarwinErrnoEinval;
        int optval = static_cast<int>(read_u32_le(value, 0));
        if (::setsockopt(sock.native_, IPPROTO_TCP, TCP_NODELAY,
                         reinterpret_cast<const char*>(&optval), sizeof(optval)) != 0) {
            return last_native_socket_error();
        }
        return 0;
    }
    if (level == kDarwinIpprotoIpv6 && option == kDarwinIpv6V6only) {
        if (value.size() < 4U) return kDarwinErrnoEinval;
        int optval = static_cast<int>(read_u32_le(value, 0));
        if (::setsockopt(sock.native_, IPPROTO_IPV6, IPV6_V6ONLY,
                         reinterpret_cast<const char*>(&optval), sizeof(optval)) != 0) {
            return last_native_socket_error();
        }
        return 0;
    }
    return kDarwinErrnoEnoprotoopt;
}

DarwinHostServices::HostSocketTransferResult GuestIoEngine::get_option(
    GuestIoObject& object, std::int32_t level, std::int32_t option, std::size_t max_len) {
    DarwinHostServices::HostSocketTransferResult result{};
    if (object.kind() != GuestIoKind::unix_socket && object.kind() != GuestIoKind::inet_socket) {
        result.error = kDarwinErrnoEnotsock;
        return result;
    }
    if (level == kDarwinSolSocket && option == kDarwinSoNosigpipe) {
        result.option_value = encode_u32(object.no_sigpipe() ? 1U : 0U);
        if (result.option_value.size() > max_len) result.option_value.resize(max_len);
        return result;
    }
    if (level == kDarwinSolSocket && option == kDarwinSoNread) {
        std::uint32_t avail = 0;
        (void)bytes_available(object, avail);
        result.option_value = encode_u32(avail);
        if (result.option_value.size() > max_len) result.option_value.resize(max_len);
        return result;
    }
    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (level != kDarwinSolSocket) { result.error = kDarwinErrnoEnoprotoopt; return result; }
        std::uint32_t val = 0;
        switch (option) {
        case kDarwinSoType: val = static_cast<std::uint32_t>(sock.sock_type_); break;
        case kDarwinSoError: val = sock.pending_error_; sock.pending_error_ = 0; break;
        case kDarwinSoAcceptconn: val = sock.listening_ ? 1U : 0U; break;
        case kDarwinSoSndbuf: val = sock.sndbuf_; break;
        case kDarwinSoRcvbuf: val = sock.rcvbuf_; break;
        default: result.error = kDarwinErrnoEnoprotoopt; return result;
        }
        result.option_value = encode_u32(val);
        if (result.option_value.size() > max_len) result.option_value.resize(max_len);
        return result;
    }
    auto& sock = static_cast<InetSocketObject&>(object);
    if (level == kDarwinSolSocket) {
        if (option == kDarwinSoType) {
            result.option_value = encode_u32(static_cast<std::uint32_t>(sock.sock_type_));
            if (result.option_value.size() > max_len) result.option_value.resize(max_len);
            return result;
        }
        if (option == kDarwinSoAcceptconn) {
            result.option_value = encode_u32(sock.listening_ ? 1U : 0U);
            if (result.option_value.size() > max_len) result.option_value.resize(max_len);
            return result;
        }
        int native_opt = 0;
        switch (option) {
        case kDarwinSoError: native_opt = SO_ERROR; break;
        case kDarwinSoReuseaddr: native_opt = SO_REUSEADDR; break;
        case kDarwinSoKeepalive: native_opt = SO_KEEPALIVE; break;
        case kDarwinSoBroadcast: native_opt = SO_BROADCAST; break;
        case kDarwinSoSndbuf: native_opt = SO_SNDBUF; break;
        case kDarwinSoRcvbuf: native_opt = SO_RCVBUF; break;
        default: result.error = kDarwinErrnoEnoprotoopt; return result;
        }
        int optval = 0;
        socklen_t optlen = static_cast<socklen_t>(sizeof(optval));
        if (::getsockopt(sock.native_, SOL_SOCKET, native_opt,
                         reinterpret_cast<char*>(&optval), &optlen) != 0) {
            result.error = last_native_socket_error();
            return result;
        }
        const std::uint32_t guest_val = (option == kDarwinSoError)
            ? map_native_socket_error(optval)
            : static_cast<std::uint32_t>(optval);
        result.option_value = encode_u32(guest_val);
        if (result.option_value.size() > max_len) result.option_value.resize(max_len);
        return result;
    }
    if (level == kDarwinIpprotoTcp && option == kDarwinTcpNodelay) {
        int optval = 0;
        socklen_t optlen = static_cast<socklen_t>(sizeof(optval));
        if (::getsockopt(sock.native_, IPPROTO_TCP, TCP_NODELAY,
                         reinterpret_cast<char*>(&optval), &optlen) != 0) {
            result.error = last_native_socket_error();
            return result;
        }
        result.option_value = encode_u32(static_cast<std::uint32_t>(optval));
        if (result.option_value.size() > max_len) result.option_value.resize(max_len);
        return result;
    }
    if (level == kDarwinIpprotoIpv6 && option == kDarwinIpv6V6only) {
        int optval = 0;
        socklen_t optlen = static_cast<socklen_t>(sizeof(optval));
        if (::getsockopt(sock.native_, IPPROTO_IPV6, IPV6_V6ONLY,
                         reinterpret_cast<char*>(&optval), &optlen) != 0) {
            result.error = last_native_socket_error();
            return result;
        }
        result.option_value = encode_u32(static_cast<std::uint32_t>(optval));
        if (result.option_value.size() > max_len) result.option_value.resize(max_len);
        return result;
    }
    result.error = kDarwinErrnoEnoprotoopt;
    return result;
}

DarwinHostServices::HostKeventResult GuestIoEngine::poll_kqueue(
    GuestIoObject& kq_object,
    std::span<const DarwinHostServices::DarwinKevent> changes,
    std::span<DarwinHostServices::DarwinKevent> events,
    std::uint64_t now_nanoseconds,
    std::uint32_t pending_signals,
    const GuestIoDescriptorBridge& bridge) {

    DarwinHostServices::HostKeventResult result{};
    if (kq_object.kind() != GuestIoKind::kqueue) {
        result.error = kDarwinErrnoEbadf;
        return result;
    }
    auto& kq = static_cast<KqueueObject&>(kq_object);
    const bool peek_only = changes.empty() && events.empty();

    const auto emit_receipt_or_error = [&](const DarwinHostServices::DarwinKevent& change, std::uint32_t err) {
        if (result.event_count < events.size()) {
            DarwinHostServices::DarwinKevent ev = change;
            ev.flags = kDarwinEvError;
            ev.data = static_cast<std::int64_t>(err);
            events[result.event_count++] = ev;
        }
    };

    for (const auto& change : changes) {
        const auto find_filter = [&]() {
            return std::find_if(kq.filters_.begin(), kq.filters_.end(), [&](const KqueueFilter& f) {
                return f.ident == change.ident && f.filter == change.filter;
            });
        };
        const bool supported_filter =
            change.filter == kDarwinEvfiltRead || change.filter == kDarwinEvfiltWrite ||
            change.filter == kDarwinEvfiltTimer || change.filter == kDarwinEvfiltUser ||
            change.filter == kDarwinEvfiltSignal || change.filter == kDarwinEvfiltVnode;
        if (!supported_filter) {
            emit_receipt_or_error(change, kDarwinErrnoEinval);
            continue;
        }

        if (change.flags & kDarwinEvDelete) {
            const auto it = find_filter();
            if (it == kq.filters_.end()) {
                emit_receipt_or_error(change, kDarwinErrnoEnoent);
            } else {
                kq.filters_.erase(it);
                if (change.flags & kDarwinEvReceipt) emit_receipt_or_error(change, 0);
            }
            continue;
        }

        auto it = find_filter();
        if (change.flags & kDarwinEvAdd) {
            // Validate descriptor-backed filters exist on add.
            if (change.filter == kDarwinEvfiltRead || change.filter == kDarwinEvfiltWrite ||
                change.filter == kDarwinEvfiltVnode) {
                if (change.ident > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) {
                    emit_receipt_or_error(change, kDarwinErrnoEbadf);
                    continue;
                }
                if (bridge.query_readiness) {
                    DarwinHostServices::HostPollQuery q{};
                    q.fd = static_cast<std::int32_t>(change.ident);
                    q.events = change.filter == kDarwinEvfiltRead ? kDarwinPollIn : kDarwinPollOut;
                    std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                    (void)bridge.query_readiness(arr);
                    if (arr[0].revents & kDarwinPollNval) {
                        emit_receipt_or_error(change, kDarwinErrnoEbadf);
                        continue;
                    }
                }
            }
            if (change.filter == kDarwinEvfiltSignal && (change.ident == 0 || change.ident >= kDarwinNsig)) {
                emit_receipt_or_error(change, kDarwinErrnoEinval);
                continue;
            }
            if (it == kq.filters_.end()) {
                if (kq.filters_.size() >= kMaxKqueueFilters) {
                    emit_receipt_or_error(change, kDarwinErrnoEnomem);
                    continue;
                }
                KqueueFilter nf{};
                nf.ident = change.ident;
                nf.filter = change.filter;
                kq.filters_.push_back(nf);
                it = kq.filters_.end() - 1;
            }
            it->flags = change.flags;
            it->fflags = change.fflags;
            it->data = change.data;
            it->udata = change.udata;
            it->ext = change.ext;
            it->enabled = (change.flags & kDarwinEvDisable) == 0U;
            it->clear_armed = true;
            if (change.filter == kDarwinEvfiltTimer) {
                const auto dur = timer_duration_ns(change.fflags, change.data);
                it->timer_absolute = (change.fflags & kDarwinNoteAbsolute) != 0U;
                it->timer_period_ns = dur;
                it->timer_fired_once = false;
                if (it->timer_absolute) {
                    it->timer_next_ns = dur;
                } else {
                    it->timer_next_ns = (now_nanoseconds > std::numeric_limits<std::uint64_t>::max() - dur)
                        ? std::numeric_limits<std::uint64_t>::max()
                        : now_nanoseconds + dur;
                }
            }
        } else if (it == kq.filters_.end()) {
            emit_receipt_or_error(change, kDarwinErrnoEnoent);
            continue;
        }

        if (change.flags & kDarwinEvEnable) it->enabled = true;
        if (change.flags & kDarwinEvDisable) it->enabled = false;
        if (change.filter == kDarwinEvfiltUser) {
            const std::uint32_t ctrl = change.fflags & kDarwinNoteFfCtrlMask;
            const std::uint32_t val = change.fflags & kDarwinNoteFfFlagsMask;
            switch (ctrl) {
            case kDarwinNoteFfAnd: it->user_fflags &= val; break;
            case kDarwinNoteFfOr: it->user_fflags |= val; break;
            case kDarwinNoteFfCopy: it->user_fflags = val; break;
            default: break;
            }
            if (change.fflags & kDarwinNoteTrigger) {
                it->user_triggered = true;
                it->clear_armed = true;
            }
        }
        if (change.flags & kDarwinEvReceipt) emit_receipt_or_error(change, 0);
    }

    // Collect ready events (or count them in peek_only mode without mutating state).
    std::vector<std::size_t> to_delete;
    for (std::size_t idx = 0; idx < kq.filters_.size(); ++idx) {
        auto& f = kq.filters_[idx];
        if (!f.enabled) continue;
        bool ready = false;
        DarwinHostServices::DarwinKevent out{};
        out.ident = f.ident;
        out.filter = f.filter;
        out.flags = static_cast<std::uint16_t>(f.flags & ~(kDarwinEvAdd | kDarwinEvEnable | kDarwinEvReceipt));
        out.fflags = f.fflags;
        out.udata = f.udata;
        out.ext = f.ext;

        if (f.filter == kDarwinEvfiltRead || f.filter == kDarwinEvfiltWrite) {
            if (bridge.query_readiness) {
                DarwinHostServices::HostPollQuery q{};
                q.fd = static_cast<std::int32_t>(f.ident);
                q.events = (f.filter == kDarwinEvfiltRead) ? kDarwinPollIn : kDarwinPollOut;
                std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                (void)bridge.query_readiness(arr);
                if (arr[0].is_host_socket) result.has_host_socket_filters = true;
                if (arr[0].revents & kDarwinPollNval) {
                    if (!peek_only) to_delete.push_back(idx);
                    continue;
                }
                const bool hit = (f.filter == kDarwinEvfiltRead)
                    ? ((arr[0].revents & (kDarwinPollIn | kDarwinPollHup | kDarwinPollErr)) != 0)
                    : ((arr[0].revents & (kDarwinPollOut | kDarwinPollHup | kDarwinPollErr)) != 0);
                if (hit) {
                    out.data = (f.filter == kDarwinEvfiltRead) ? arr[0].read_bytes : arr[0].write_bytes;
                    if (arr[0].eof || (arr[0].revents & kDarwinPollHup)) out.flags |= kDarwinEvEof;
                    if (!(f.flags & kDarwinEvClear) || f.clear_armed || out.data != f.last_reported_data) {
                        ready = true;
                    }
                } else if (!peek_only) {
                    f.clear_armed = true;
                    f.last_reported_data = 0;
                }
            }
        } else if (f.filter == kDarwinEvfiltUser) {
            if (f.user_triggered) {
                ready = true;
                out.fflags = f.user_fflags;
                out.data = 0;
            }
        } else if (f.filter == kDarwinEvfiltTimer) {
            if (now_nanoseconds >= f.timer_next_ns && (!f.timer_absolute || !f.timer_fired_once)) {
                ready = true;
                if (f.timer_absolute || f.timer_period_ns == 0) {
                    out.data = 1;
                } else {
                    const auto elapsed = now_nanoseconds - f.timer_next_ns;
                    out.data = static_cast<std::int64_t>(1ULL + elapsed / f.timer_period_ns);
                }
            } else if (!f.timer_absolute || !f.timer_fired_once) {
                if (!result.next_timer_deadline || f.timer_next_ns < *result.next_timer_deadline) {
                    result.next_timer_deadline = f.timer_next_ns;
                }
            }
        } else if (f.filter == kDarwinEvfiltSignal) {
            const std::uint32_t bit = 1U << static_cast<std::uint32_t>(f.ident - 1U);
            if ((pending_signals & bit) != 0U) {
                ready = true;
                out.data = 1;
            }
        }

        if (!ready) continue;
        if (peek_only) {
            ++result.event_count;
            continue;
        }
        if (result.event_count >= events.size()) break;
        events[result.event_count++] = out;

        if (f.filter == kDarwinEvfiltUser && (f.flags & kDarwinEvClear)) {
            f.user_triggered = false;
        }
        if (f.filter == kDarwinEvfiltTimer) {
            if (f.timer_absolute || f.timer_period_ns == 0) {
                f.timer_fired_once = true;
            } else {
                const auto periods = static_cast<std::uint64_t>(out.data);
                const auto advance = periods > (std::numeric_limits<std::uint64_t>::max() - f.timer_next_ns) / f.timer_period_ns
                    ? std::numeric_limits<std::uint64_t>::max() - f.timer_next_ns
                    : periods * f.timer_period_ns;
                f.timer_next_ns += advance;
                if (!result.next_timer_deadline || f.timer_next_ns < *result.next_timer_deadline) {
                    result.next_timer_deadline = f.timer_next_ns;
                }
            }
        }
        if (f.flags & kDarwinEvClear) {
            f.clear_armed = false;
            f.last_reported_data = out.data;
        }
        if (f.flags & kDarwinEvDispatch) {
            f.enabled = false;
        }
        if (f.flags & kDarwinEvOneshot) {
            to_delete.push_back(idx);
        }
    }

    if (!peek_only) {
        for (auto rit = to_delete.rbegin(); rit != to_delete.rend(); ++rit) {
            kq.filters_.erase(kq.filters_.begin() + static_cast<std::ptrdiff_t>(*rit));
        }
    }
    return result;
}

} // namespace macosarm

