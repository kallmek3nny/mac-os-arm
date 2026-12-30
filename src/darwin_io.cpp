#include "macosarm/darwin_io.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <deque>
#include <limits>
#include <new>
#include <random>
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

// ---------- Named FIFO (POSIX mkfifo) ----------
struct NamedFifoChannel {
    std::deque<std::byte> buffer;
    std::size_t readers{0};
    std::size_t writers{0};
    bool had_writer{false};
    std::uint16_t perm_mode{0644U};
};

class NamedFifoObject final : public GuestIoObject {
public:
    NamedFifoObject(std::shared_ptr<NamedFifoChannel> channel, bool can_read, bool can_write, bool nonblocking) noexcept
        : channel_(std::move(channel)), can_read_(can_read), can_write_(can_write), nonblocking_(nonblocking) {
        if (channel_) {
            if (can_read_) ++channel_->readers;
            if (can_write_) {
                ++channel_->writers;
                channel_->had_writer = true;
            }
        }
    }

    ~NamedFifoObject() override {
        if (!channel_) return;
        if (can_read_ && channel_->readers > 0U) --channel_->readers;
        if (can_write_ && channel_->writers > 0U) --channel_->writers;
    }

    GuestIoKind kind() const noexcept override { return GuestIoKind::named_fifo; }
    bool nonblocking() const noexcept override { return nonblocking_; }
    void set_nonblocking(bool value) noexcept override { nonblocking_ = value; }
    bool no_sigpipe() const noexcept override { return no_sigpipe_; }
    void set_no_sigpipe(bool value) noexcept override { no_sigpipe_ = value; }
    std::uint32_t status_flags() const noexcept override {
        const std::uint32_t acc = (can_read_ && can_write_) ? kDarwinOpenReadWrite
            : (can_write_ ? kDarwinOpenWriteOnly : kDarwinOpenReadOnly);
        return acc | (nonblocking_ ? kDarwinOpenNonblock : 0U);
    }
    std::uint16_t darwin_mode() const noexcept override {
        return static_cast<std::uint16_t>(kDarwinModeFifo | (channel_ ? channel_->perm_mode : 0644U));
    }

    NamedFifoChannel& channel() noexcept { return *channel_; }
    [[nodiscard]] bool can_read() const noexcept { return can_read_; }
    [[nodiscard]] bool can_write() const noexcept { return can_write_; }

private:
    std::shared_ptr<NamedFifoChannel> channel_;
    bool can_read_{};
    bool can_write_{};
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
    std::uint32_t side_a_pid{1U};
    std::uint32_t side_b_pid{1U};
};

struct UnixDgramPacket {
    std::vector<std::byte> data;
    std::string sender_path;
    std::vector<std::shared_ptr<void>> fds;
};

class UnixSocketObject final : public GuestIoObject, public std::enable_shared_from_this<UnixSocketObject> {
public:
    UnixSocketObject(GuestIoEngine* engine, std::shared_ptr<bool> engine_alive, std::int32_t type) noexcept
        : engine_(engine), engine_alive_(std::move(engine_alive)), sock_type_(type) {}

    ~UnixSocketObject() override {
        if (!bound_path_.empty() && engine_ != nullptr && engine_alive_ && *engine_alive_) {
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
    std::uint64_t rcv_timeout_ns() const noexcept override { return rcv_timeout_ns_; }
    std::uint64_t snd_timeout_ns() const noexcept override { return snd_timeout_ns_; }

    UnixStreamHalf& incoming_half() noexcept {
        return is_side_a_ ? stream_link_->b_to_a : stream_link_->a_to_b;
    }
    UnixStreamHalf& outgoing_half() noexcept {
        return is_side_a_ ? stream_link_->a_to_b : stream_link_->b_to_a;
    }

    GuestIoEngine* engine_{};
    std::shared_ptr<bool> engine_alive_;
    std::int32_t sock_type_{kDarwinSockStream};
    std::uint32_t creator_pid_{1U};
    std::uint64_t rcv_timeout_ns_{0ULL};
    std::uint64_t snd_timeout_ns_{0ULL};
    bool nonblocking_{};
    bool no_sigpipe_{};
    bool listening_{};
    std::size_t backlog_{16};
    std::string bound_path_;
    std::string peer_path_;
    std::shared_ptr<UnixStreamLink> stream_link_;
    bool is_side_a_{true};
    std::shared_ptr<VirtualUnixConnection> virtual_service_;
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
    std::uint32_t sndlowat_{2048U};
    std::uint32_t rcvlowat_{1U};
    std::uint32_t oobinline_{0U};
    std::uint32_t timestamp_{0U};
    std::uint32_t defunctok_{1U};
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
    std::uint64_t rcv_timeout_ns() const noexcept override { return rcv_timeout_ns_; }
    std::uint64_t snd_timeout_ns() const noexcept override { return snd_timeout_ns_; }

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
    std::uint32_t bound_if_{};
    std::uint64_t rcv_timeout_ns_{0ULL};
    std::uint64_t snd_timeout_ns_{0ULL};
    std::uint32_t linger_on_{0U};
    std::uint32_t linger_sec_{0U};
    std::uint32_t ip_ttl_{64U};
    std::uint32_t ip_tos_{0U};
    std::uint32_t ip_mcast_ttl_{1U};
    std::uint32_t ip_mcast_loop_{1U};
    std::uint32_t ipv6_hops_{64U};
    std::uint32_t tcp_keepalive_{7200U};
    std::uint32_t tcp_keepintvl_{75U};
    std::uint32_t tcp_keepcnt_{8U};
    std::uint32_t tcp_nopush_{0U};
    std::uint32_t tcp_noopt_{0U};
    std::uint32_t tcp_conn_timeout_{0U};
    std::uint32_t tcp_sendmoreacks_{0U};
    std::uint32_t tcp_enable_ecn_{0U};
    std::uint32_t tcp_fastopen_{0U};
    std::uint32_t tcp_notsent_lowat_{0U};
    std::uint32_t ip_pktinfo_{0U};
    std::uint32_t ip_recvif_{0U};
    std::uint32_t ip_recvttl_{0U};
    std::uint32_t ip_dontfrag_{0U};
    std::uint32_t ipv6_pktinfo_{0U};
    std::uint32_t ipv6_tclass_{0U};
    std::uint32_t ipv6_recvtclass_{0U};
    std::uint32_t ipv6_recvhoplimit_{0U};
    std::uint32_t ipv6_dontfrag_{0U};
    std::uint32_t so_reuseport_{0U};
    std::uint32_t so_nosigpipe_{0U};
    std::uint32_t so_dontroute_{0U};
    std::uint32_t so_oobinline_{0U};
    std::uint32_t so_timestamp_{0U};
    std::uint32_t so_timestamp_mono_{0U};
    std::uint32_t so_sndlowat_{2048U};
    std::uint32_t so_rcvlowat_{1U};
    std::uint32_t so_noaddrerr_{0U};
    std::uint32_t so_randomport_{0U};
    std::uint32_t so_traffic_class_{0U};
    std::uint32_t so_net_service_type_{0U};
    std::uint32_t so_recv_anyif_{0U};
    std::uint32_t so_defunctok_{1U};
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
    std::uint64_t vnode_seq{};
    std::uint32_t pending_vnode_notes{};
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

struct PtyPair {
    GuestIoEngine* engine{};
    std::shared_ptr<bool> engine_alive;
    std::uint32_t unit{};
    std::string slave_path;
    bool granted{};
    bool unlocked{};
    bool slave_opened{};
    std::uint32_t master_refs{1U};
    std::uint32_t slave_refs{0U};
    std::array<std::byte, kDarwinTermiosSize> termios{};
    std::array<std::uint16_t, 4> winsize{24U, 80U, 0U, 0U};
    std::uint32_t pgrp{};
    std::uint32_t sid{};
    std::deque<std::byte> m2s_line;
    std::deque<std::byte> m2s_ready;
    std::deque<std::byte> s2m_ready;

    PtyPair(GuestIoEngine* eng, std::shared_ptr<bool> alive, std::uint32_t u)
        : engine(eng), engine_alive(std::move(alive)), unit(u) {
        char buf[32]{};
        std::snprintf(buf, sizeof(buf), "/dev/ttys%03u", u);
        slave_path = buf;
        // Authentic Darwin LP64 default termios (bsd/sys/termios.h):
        // c_iflag=ICRNL|IXON (0x300), c_oflag=OPOST|ONLCR (0x3),
        // c_cflag=CS8|CREAD|HUPCL (0x4b00), c_lflag=ICANON|ISIG|ECHO|ECHOE|ECHOK|IEXTEN (0x5cb).
        const auto put_u64 = [&](std::size_t off, std::uint64_t v) {
            for (std::size_t i = 0U; i < 8U; ++i) {
                termios[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
            }
        };
        put_u64(0U, 0x00000300ULL);  // c_iflag: ICRNL | IXON
        put_u64(8U, 0x00000003ULL);  // c_oflag: OPOST | ONLCR
        put_u64(16U, 0x00004b00ULL); // c_cflag: CS8 | CREAD | HUPCL
        put_u64(24U, 0x000005cbULL); // c_lflag: ECHOE|ECHO|ICANON|ISIG|IEXTEN
        termios[32U + 0U] = std::byte{0x04};  // VEOF (^D)
        termios[32U + 1U] = std::byte{0xff};  // VEOL
        termios[32U + 2U] = std::byte{0xff};  // VEOL2
        termios[32U + 3U] = std::byte{0x7f};  // VERASE (DEL)
        termios[32U + 4U] = std::byte{0x17};  // VWERASE (^W)
        termios[32U + 5U] = std::byte{0x15};  // VKILL (^U)
        termios[32U + 8U] = std::byte{0x03};  // VINTR (^C)
        termios[32U + 9U] = std::byte{0x1c};  // VQUIT (^\)
        termios[32U + 10U] = std::byte{0x1a}; // VSUSP (^Z)
        termios[32U + 16U] = std::byte{1};    // VMIN
        termios[32U + 17U] = std::byte{0};    // VTIME
        put_u64(56U, 38400ULL); // c_ispeed
        put_u64(64U, 38400ULL); // c_ospeed
    }

    [[nodiscard]] std::uint64_t termios_u64(std::size_t off) const noexcept {
        std::uint64_t v = 0U;
        for (std::size_t i = 0U; i < 8U; ++i) {
            v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(termios[off + i])) << (i * 8U);
        }
        return v;
    }

    ~PtyPair() {
        if (engine != nullptr && engine_alive && *engine_alive) engine->unregister_pty(slave_path);
    }
};

class PtyEndpointObject final : public GuestIoObject {
public:
    PtyEndpointObject(std::shared_ptr<PtyPair> pair, bool is_master, bool nonblocking) noexcept
        : pair_(std::move(pair)), is_master_(is_master), nonblocking_(nonblocking) {}

    ~PtyEndpointObject() override {
        if (pair_) {
            if (is_master_) {
                if (pair_->master_refs > 0U) --pair_->master_refs;
            } else {
                if (pair_->slave_refs > 0U) --pair_->slave_refs;
            }
        }
    }

    GuestIoKind kind() const noexcept override {
        return is_master_ ? GuestIoKind::pty_master : GuestIoKind::pty_slave;
    }
    bool nonblocking() const noexcept override { return nonblocking_; }
    void set_nonblocking(bool value) noexcept override { nonblocking_ = value; }
    bool no_sigpipe() const noexcept override { return no_sigpipe_; }
    void set_no_sigpipe(bool value) noexcept override { no_sigpipe_ = value; }
    std::uint32_t status_flags() const noexcept override {
        return kDarwinOpenReadWrite | (nonblocking_ ? kDarwinOpenNonblock : 0U);
    }
    std::uint16_t darwin_mode() const noexcept override {
        return static_cast<std::uint16_t>(0020000U | 0620U); // S_IFCHR | 0620
    }
    std::int32_t darwin_rdev() const noexcept override {
        const std::uint32_t major = is_master_ ? 15U : 16U;
        return static_cast<std::int32_t>((major << 24U) | (pair_->unit & 0x00ffffffU));
    }

    PtyPair& pair() noexcept { return *pair_; }
    const PtyPair& pair() const noexcept { return *pair_; }

private:
    std::shared_ptr<PtyPair> pair_;
    bool is_master_{};
    bool nonblocking_{};
    bool no_sigpipe_{};
};

class CharDeviceObject final : public GuestIoObject {
public:
    CharDeviceObject(CharDeviceKind dev, bool nonblocking) noexcept
        : device_(dev), nonblocking_(nonblocking) {}

    GuestIoKind kind() const noexcept override { return GuestIoKind::char_device; }
    bool nonblocking() const noexcept override { return nonblocking_; }
    void set_nonblocking(bool value) noexcept override { nonblocking_ = value; }
    bool no_sigpipe() const noexcept override { return no_sigpipe_; }
    void set_no_sigpipe(bool value) noexcept override { no_sigpipe_ = value; }
    std::uint32_t status_flags() const noexcept override {
        return kDarwinOpenReadWrite | (nonblocking_ ? kDarwinOpenNonblock : 0U);
    }
    std::uint16_t darwin_mode() const noexcept override {
        return static_cast<std::uint16_t>(0020000U | 0666U); // S_IFCHR | 0666
    }
    std::int32_t darwin_rdev() const noexcept override {
        switch (device_) {
        case CharDeviceKind::dev_null: return static_cast<std::int32_t>((3U << 24U) | 2U);
        case CharDeviceKind::dev_zero: return static_cast<std::int32_t>((3U << 24U) | 3U);
        case CharDeviceKind::dev_random: return static_cast<std::int32_t>((14U << 24U) | 1U);
        }
        return 0;
    }

    [[nodiscard]] CharDeviceKind device() const noexcept { return device_; }

private:
    CharDeviceKind device_{CharDeviceKind::dev_null};
    bool nonblocking_{};
    bool no_sigpipe_{};
};

class NecpClientObject final : public GuestIoObject {
public:
    explicit NecpClientObject(std::uint32_t flags) noexcept : flags_(flags) {}

    GuestIoKind kind() const noexcept override { return GuestIoKind::necp; }
    bool nonblocking() const noexcept override { return nonblocking_; }
    void set_nonblocking(bool value) noexcept override { nonblocking_ = value; }
    bool no_sigpipe() const noexcept override { return no_sigpipe_; }
    void set_no_sigpipe(bool value) noexcept override { no_sigpipe_ = value; }
    std::uint32_t status_flags() const noexcept override {
        return kDarwinOpenReadWrite | (nonblocking_ ? kDarwinOpenNonblock : 0U);
    }
    std::uint16_t darwin_mode() const noexcept override { return 0; }

    struct ClientEntry {
        std::array<std::byte, 16> uuid{};
        std::vector<std::byte> parameters;
        std::vector<std::array<std::byte, 16>> flow_ids;
        bool result_copied{false};
    };

    std::uint32_t flags_{};
    bool nonblocking_{};
    bool no_sigpipe_{};
    std::uint32_t next_client_seq_{1U};
    std::vector<ClientEntry> clients_;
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

GuestIoEngine::~GuestIoEngine() {
    if (alive_) *alive_ = false;
}

void GuestIoEngine::register_virtual_unix_service(std::string path, VirtualUnixServiceFactory factory) {
    if (!factory) {
        virtual_unix_services_.erase(path);
        return;
    }
    virtual_unix_services_[std::move(path)] = std::move(factory);
}

void GuestIoEngine::unregister_unix_path(const std::string& path, const GuestIoObject* owner) noexcept {
    const auto it = unix_bound_.find(path);
    if (it == unix_bound_.end()) return;
    const auto locked = it->second.lock();
    if (!locked || locked.get() == owner) {
        unix_bound_.erase(it);
    }
}

void GuestIoEngine::unregister_pty(const std::string& slave_path) noexcept {
    const auto it = ptys_.find(slave_path);
    if (it != ptys_.end() && it->second.expired()) {
        ptys_.erase(it);
    }
}

GuestIoEngine::SocketObjectResult GuestIoEngine::open_pty_master(bool nonblocking) {
    try {
        auto pair = std::make_shared<PtyPair>(this, alive_, next_pty_unit_++);
        ptys_[pair->slave_path] = pair;
        auto obj = std::make_shared<PtyEndpointObject>(std::move(pair), true, nonblocking);
        return {std::move(obj), 0U};
    } catch (const std::bad_alloc&) {
        return {{}, kDarwinErrnoEnomem};
    }
}

GuestIoEngine::SocketObjectResult GuestIoEngine::open_pty_slave(std::string_view slave_path, bool nonblocking) {
    const auto it = ptys_.find(std::string(slave_path));
    if (it == ptys_.end()) return {{}, kDarwinErrnoEnoent};
    auto base = it->second.lock();
    if (!base) {
        ptys_.erase(it);
        return {{}, kDarwinErrnoEnoent};
    }
    auto pair = std::static_pointer_cast<PtyPair>(std::move(base));
    if (pair->master_refs == 0U) return {{}, kDarwinErrnoEio};
    if (!pair->unlocked) return {{}, kDarwinErrnoEacces};
    try {
        ++pair->slave_refs;
        pair->slave_opened = true;
        auto obj = std::make_shared<PtyEndpointObject>(std::move(pair), false, nonblocking);
        return {std::move(obj), 0U};
    } catch (const std::bad_alloc&) {
        --pair->slave_refs;
        return {{}, kDarwinErrnoEnomem};
    }
}

bool GuestIoEngine::has_pty_slave(std::string_view slave_path) const {
    const auto it = ptys_.find(std::string(slave_path));
    return it != ptys_.end() && !it->second.expired();
}

std::string GuestIoEngine::pty_slave_path(const GuestIoObject& object) const {
    if (object.kind() != GuestIoKind::pty_master && object.kind() != GuestIoKind::pty_slave) return {};
    return static_cast<const PtyEndpointObject&>(object).pair().slave_path;
}

GuestIoEngine::SocketObjectResult GuestIoEngine::open_char_device(CharDeviceKind device, bool nonblocking) {
    try {
        return {std::make_shared<CharDeviceObject>(device, nonblocking), 0U};
    } catch (const std::bad_alloc&) {
        return {{}, kDarwinErrnoEnomem};
    }
}

GuestIoEngine::SocketObjectResult GuestIoEngine::open_necp(std::uint32_t flags) {
    try {
        return {std::make_shared<NecpClientObject>(flags), 0U};
    } catch (const std::bad_alloc&) {
        return {{}, kDarwinErrnoEnomem};
    }
}

DarwinHostServices::HostNecpActionResult GuestIoEngine::necp_client_action(
    GuestIoObject& object,
    std::uint32_t action,
    std::span<const std::byte> client_id,
    std::span<const std::byte> in_buffer,
    std::size_t out_buffer_cap) {
    if (object.kind() != GuestIoKind::necp) {
        return {0, {}, {}, kDarwinErrnoEinval};
    }
    auto& necp = static_cast<NecpClientObject&>(object);

    const auto append_tlv = [](std::vector<std::byte>& out, std::uint8_t type, std::span<const std::byte> val) {
        out.push_back(static_cast<std::byte>(type));
        const auto len = static_cast<std::uint32_t>(val.size());
        for (std::size_t i = 0U; i < 4U; ++i) {
            out.push_back(static_cast<std::byte>((len >> (i * 8U)) & 0xffU));
        }
        out.insert(out.end(), val.begin(), val.end());
    };
    const auto append_tlv_u32 = [&](std::vector<std::byte>& out, std::uint8_t type, std::uint32_t v) {
        std::array<std::byte, 4> raw{};
        for (std::size_t i = 0U; i < 4U; ++i) raw[i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
        append_tlv(out, type, raw);
    };
    const auto find_client = [&](std::span<const std::byte> id) -> NecpClientObject::ClientEntry* {
        bool all_zero = true;
        for (std::byte b : id) {
            if (b != std::byte{0}) { all_zero = false; break; }
        }
        if (id.empty() || all_zero) {
            for (auto& c : necp.clients_) {
                if (!c.result_copied) return &c;
            }
            return necp.clients_.empty() ? nullptr : &necp.clients_.front();
        }
        if (id.size() != 16U) return nullptr;
        for (auto& c : necp.clients_) {
            if (std::equal(c.uuid.begin(), c.uuid.end(), id.begin())) return &c;
            for (const auto& fid : c.flow_ids) {
                if (std::equal(fid.begin(), fid.end(), id.begin())) return &c;
            }
        }
        return nullptr;
    };

    switch (action) {
    case 1U: { // NECP_CLIENT_ACTION_ADD
        if (client_id.size() != 16U) return {0, {}, {}, kDarwinErrnoEinval};
        NecpClientObject::ClientEntry entry{};
        const std::uint32_t seq = necp.next_client_seq_++;
        entry.uuid[0] = std::byte{0x4e}; // 'N'
        entry.uuid[1] = std::byte{0x45}; // 'E'
        entry.uuid[2] = std::byte{0x43}; // 'C'
        entry.uuid[3] = std::byte{0x50}; // 'P'
        entry.uuid[6] = std::byte{0x40}; // UUID v4
        entry.uuid[8] = std::byte{0x80};
        for (std::size_t i = 0U; i < 4U; ++i) {
            entry.uuid[12U + i] = static_cast<std::byte>((seq >> (i * 8U)) & 0xffU);
        }
        entry.parameters.assign(in_buffer.begin(), in_buffer.end());
        std::vector<std::byte> out_id(entry.uuid.begin(), entry.uuid.end());
        necp.clients_.push_back(std::move(entry));
        return {0, std::move(out_id), {}, 0U};
    }
    case 2U: { // NECP_CLIENT_ACTION_REMOVE
        if (client_id.size() != 16U) return {0, {}, {}, kDarwinErrnoEinval};
        std::erase_if(necp.clients_, [&](const NecpClientObject::ClientEntry& c) {
            return std::equal(c.uuid.begin(), c.uuid.end(), client_id.begin());
        });
        return {0, {}, {}, 0U};
    }
    case 3U: { // NECP_CLIENT_ACTION_COPY_PARAMETERS
        auto* c = find_client(client_id);
        if (!c) return {0, {}, {}, kDarwinErrnoEnoent};
        if (out_buffer_cap < c->parameters.size()) return {0, {}, {}, kDarwinErrnoEnobufs};
        return {static_cast<std::int64_t>(c->parameters.size()), {}, c->parameters, 0U};
    }
    case 4U:   // NECP_CLIENT_ACTION_COPY_RESULT
    case 16U:  // NECP_CLIENT_ACTION_COPY_UPDATED_RESULT
    case 26U: { // NECP_CLIENT_ACTION_COPY_UPDATED_RESULT_FINAL
        auto* c = find_client(client_id);
        if (!c) return {0, {}, {}, kDarwinErrnoEnoent};
        if ((action == 16U || action == 26U) && c->result_copied) {
            return {0, {}, {}, 0U}; // unchanged
        }
        std::vector<std::byte> res;
        res.reserve(160U);
        // XNU necp_client_update_result writes FLAGS first, then CLIENT_ID, POLICY_RESULT, INTERFACE_INDEX, INTERFACE, MTU, LOCAL_ENDPOINT.
        // IS_LOCAL(0x1) | IS_DIRECT(0x2) | HAS_IPV4(0x4) | HAS_IPV6(0x8) | SATISFIED(0x20)
        append_tlv_u32(res, 7U /* FLAGS */, 0x002fU);
        append_tlv(res, 1U /* CLIENT_ID */, c->uuid);
        append_tlv_u32(res, 2U /* POLICY_RESULT */, 1U /* NECP_KERNEL_POLICY_RESULT_PASS */);
        append_tlv_u32(res, 5U /* INTERFACE_INDEX */, 1U /* lo0 */);
        std::array<std::byte, 8> iface{}; // {generation=1, index=1}
        iface[0] = std::byte{1};
        iface[4] = std::byte{1};
        append_tlv(res, 8U /* INTERFACE */, iface);
        append_tlv_u32(res, 10U /* EFFECTIVE_MTU */, 16384U);
        // Local endpoint: 127.0.0.1
        std::array<std::byte, 16> lo_ep{};
        lo_ep[0] = std::byte{16};
        lo_ep[1] = std::byte{2}; // AF_INET
        lo_ep[4] = std::byte{127};
        lo_ep[7] = std::byte{1};
        append_tlv(res, 200U /* LOCAL_ENDPOINT */, lo_ep);
        // Append NECP_CLIENT_RESULT_FLOW (11) for every registered flow (FLOW_ASSIGNED | FLOW_VIABLE).
        for (const auto& fid : c->flow_ids) {
            std::vector<std::byte> flow_tlv;
            flow_tlv.reserve(80U);
            append_tlv(flow_tlv, 16U /* FLOW_ID */, fid);
            append_tlv_u32(flow_tlv, 7U /* FLAGS */, 0x00efU /* IS_LOCAL|IS_DIRECT|HAS_IPV4|HAS_IPV6|SATISFIED|FLOW_ASSIGNED|FLOW_VIABLE */);
            append_tlv(flow_tlv, 8U /* INTERFACE */, iface);
            append_tlv(flow_tlv, 200U /* LOCAL_ENDPOINT */, lo_ep);
            append_tlv(res, 11U /* NECP_CLIENT_RESULT_FLOW */, flow_tlv);
        }
        if (out_buffer_cap < res.size()) {
            return {0, {}, {}, kDarwinErrnoEnobufs};
        }
        c->result_copied = true;
        return {static_cast<std::int64_t>(res.size()), {}, std::move(res), 0U};
    }
    case 5U: { // NECP_CLIENT_ACTION_COPY_LIST
        const std::size_t need = 4U + necp.clients_.size() * 16U;
        if (out_buffer_cap < need) return {0, {}, {}, kDarwinErrnoEnobufs};
        std::vector<std::byte> out(need, std::byte{0});
        const auto cnt = static_cast<std::uint32_t>(necp.clients_.size());
        for (std::size_t i = 0U; i < 4U; ++i) out[i] = static_cast<std::byte>((cnt >> (i * 8U)) & 0xffU);
        for (std::size_t idx = 0U; idx < necp.clients_.size(); ++idx) {
            std::copy(necp.clients_[idx].uuid.begin(), necp.clients_[idx].uuid.end(),
                      out.begin() + static_cast<std::ptrdiff_t>(4U + idx * 16U));
        }
        return {static_cast<std::int64_t>(need), {}, std::move(out), 0U};
    }
    case 9U: { // NECP_CLIENT_ACTION_COPY_INTERFACE
        if (client_id.size() < 4U || out_buffer_cap < 116U) return {0, {}, {}, kDarwinErrnoEinval};
        std::uint32_t ifidx = 0U;
        for (std::size_t i = 0U; i < 4U; ++i) {
            ifidx |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(client_id[i])) << (i * 8U);
        }
        if (ifidx != 1U) return {0, {}, {}, kDarwinErrnoEnoent};
        const std::size_t det_sz = std::min<std::size_t>(out_buffer_cap, 256U);
        std::vector<std::byte> det(det_sz, std::byte{0});
        const auto put32 = [&](std::size_t off, std::uint32_t v) {
            for (std::size_t i = 0U; i < 4U; ++i) det[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
        };
        det[0] = std::byte{'l'}; det[1] = std::byte{'o'}; det[2] = std::byte{'0'};
        put32(24U, 1U);      // index = 1
        put32(28U, 1U);      // generation = 1
        put32(32U, 1U);      // IFRTYPE_FUNCTIONAL_LOOPBACK
        put32(36U, 0U);      // delegate_index
        put32(40U, 0x3080U); // HAS_NETMASK | IPV4_ROUTABLE | IPV6_ROUTABLE
        put32(44U, 16384U);  // mtu
        put32(92U, 0x000000ffU); // 255.0.0.0 netmask
        return {0, {}, std::move(det), 0U};
    }
    case 17U: { // NECP_CLIENT_ACTION_ADD_FLOW
        auto* c = find_client(client_id);
        if (!c) return {0, {}, {}, kDarwinErrnoEnoent};
        if (in_buffer.size() < 36U || out_buffer_cap < in_buffer.size()) return {0, {}, {}, kDarwinErrnoEinval};
        std::vector<std::byte> out(in_buffer.begin(), in_buffer.end());
        const std::uint32_t fseq = necp.next_client_seq_++;
        std::array<std::byte, 16> fid{};
        fid[0] = std::byte{0x46}; fid[1] = std::byte{0x4c}; fid[2] = std::byte{0x4f}; fid[3] = std::byte{0x57};
        fid[6] = std::byte{0x40};
        fid[8] = std::byte{0x80};
        fid[9] = std::byte{0x01}; // necp_client_id_is_flow: byte 9 bit 0 == 1
        for (std::size_t i = 0U; i < 4U; ++i) {
            fid[12U + i] = static_cast<std::byte>((fseq >> (i * 8U)) & 0xffU);
        }
        std::copy(fid.begin(), fid.end(), out.begin() + 16);
        c->flow_ids.push_back(fid);
        c->result_copied = false; // wake kqueue EVFILT_READ so Network.framework fetches assigned flow!
        return {0, {}, std::move(out), 0U};
    }
    case 18U: { // NECP_CLIENT_ACTION_REMOVE_FLOW
        if (auto* c = find_client(client_id); c != nullptr && client_id.size() == 16U) {
            std::erase_if(c->flow_ids, [&](const std::array<std::byte, 16>& fid) {
                return std::equal(fid.begin(), fid.end(), client_id.begin());
            });
        }
        return {0, {}, {}, 0U};
    }
    case 21U: { // NECP_CLIENT_ACTION_GET_INTERFACE_ADDRESS
        if (out_buffer_cap < 16U) return {0, {}, {}, kDarwinErrnoEinval};
        std::vector<std::byte> sa(16U, std::byte{0});
        sa[0] = std::byte{16};
        sa[1] = std::byte{2}; // AF_INET
        sa[4] = std::byte{127};
        sa[7] = std::byte{1};
        return {0, {}, std::move(sa), 0U};
    }
    case 14U: // UPDATE_CACHE
    case 19U: // CLAIM
        return {0, {}, {}, 0U};
    default:
        return {0, {}, {}, kDarwinErrnoEnoent};
    }
}

std::string GuestIoEngine::virtual_device_path(const GuestIoObject& object) const {
    if (object.kind() == GuestIoKind::pty_master || object.kind() == GuestIoKind::pty_slave) {
        return static_cast<const PtyEndpointObject&>(object).pair().slave_path;
    }
    if (object.kind() == GuestIoKind::char_device) {
        switch (static_cast<const CharDeviceObject&>(object).device()) {
        case CharDeviceKind::dev_null: return "/dev/null";
        case CharDeviceKind::dev_zero: return "/dev/zero";
        case CharDeviceKind::dev_random: return "/dev/urandom";
        }
    }
    return {};
}

std::int32_t GuestIoEngine::virtual_device_rdev(std::string_view path) const {
    if (path == "/dev/null") return static_cast<std::int32_t>((3U << 24U) | 2U);
    if (path == "/dev/zero") return static_cast<std::int32_t>((3U << 24U) | 3U);
    if (path == "/dev/urandom" || path == "/dev/random") return static_cast<std::int32_t>((14U << 24U) | 1U);
    if (path == "/dev/ptmx") return static_cast<std::int32_t>((15U << 24U) | 0U);
    const auto it = ptys_.find(std::string(path));
    if (it != ptys_.end()) {
        if (auto base = it->second.lock()) {
            const auto pair = std::static_pointer_cast<PtyPair>(std::move(base));
            return static_cast<std::int32_t>((16U << 24U) | (pair->unit & 0x00ffffffU));
        }
    }
    return 0;
}

std::vector<std::string> GuestIoEngine::list_pty_slave_names() const {
    std::vector<std::string> names;
    for (const auto& [full_path, weak] : ptys_) {
        if (weak.expired()) continue;
        if (full_path.starts_with("/dev/")) {
            names.push_back(full_path.substr(5U));
        }
    }
    std::sort(names.begin(), names.end());
    return names;
}

std::uint32_t GuestIoEngine::pty_ioctl(
    GuestIoObject& object,
    std::uint32_t command,
    std::span<std::byte> arg_bytes,
    std::uint32_t caller_pid) {
    if (object.kind() != GuestIoKind::pty_master && object.kind() != GuestIoKind::pty_slave) {
        return kDarwinErrnoEnotty;
    }
    const bool is_master = object.kind() == GuestIoKind::pty_master;
    auto& p = static_cast<PtyEndpointObject&>(object).pair();
    switch (command) {
    case kDarwinIoctlTiocptygrant:
        if (!is_master) return kDarwinErrnoEnotty;
        p.granted = true;
        return 0U;
    case kDarwinIoctlTiocptyunlk:
        if (!is_master) return kDarwinErrnoEnotty;
        p.unlocked = true;
        return 0U;
    case kDarwinIoctlTiocptygname:
        if (!is_master) return kDarwinErrnoEnotty;
        if (arg_bytes.size() < kDarwinPtyNameSize) return kDarwinErrnoEinval;
        std::fill(arg_bytes.begin(), arg_bytes.end(), std::byte{0});
        for (std::size_t i = 0U; i < p.slave_path.size() && i + 1U < arg_bytes.size(); ++i) {
            arg_bytes[i] = static_cast<std::byte>(static_cast<unsigned char>(p.slave_path[i]));
        }
        return 0U;
    case kDarwinIoctlTiocgeta:
        if (arg_bytes.size() < kDarwinTermiosSize) return kDarwinErrnoEinval;
        std::copy(p.termios.begin(), p.termios.end(), arg_bytes.begin());
        return 0U;
    case kDarwinIoctlTiocseta:
    case kDarwinIoctlTiocsetaw:
    case kDarwinIoctlTiocsetaf:
        if (arg_bytes.size() < kDarwinTermiosSize) return kDarwinErrnoEinval;
        std::copy_n(arg_bytes.begin(), kDarwinTermiosSize, p.termios.begin());
        if (command == kDarwinIoctlTiocsetaf) {
            p.m2s_line.clear();
            p.m2s_ready.clear();
        }
        return 0U;
    case kDarwinIoctlTiocgwinsz:
        if (arg_bytes.size() < kDarwinWinsizeSize) return kDarwinErrnoEinval;
        for (std::size_t i = 0U; i < 4U; ++i) {
            arg_bytes[i * 2U] = static_cast<std::byte>(p.winsize[i] & 0xffU);
            arg_bytes[i * 2U + 1U] = static_cast<std::byte>(p.winsize[i] >> 8U);
        }
        return 0U;
    case kDarwinIoctlTiocswinsz:
        if (arg_bytes.size() < kDarwinWinsizeSize) return kDarwinErrnoEinval;
        for (std::size_t i = 0U; i < 4U; ++i) {
            p.winsize[i] = static_cast<std::uint16_t>(
                static_cast<std::uint16_t>(std::to_integer<unsigned char>(arg_bytes[i * 2U])) |
                (static_cast<std::uint16_t>(std::to_integer<unsigned char>(arg_bytes[i * 2U + 1U])) << 8U));
        }
        return 0U;
    case kDarwinIoctlTiocgpgrp: {
        if (arg_bytes.size() < 4U) return kDarwinErrnoEinval;
        const std::uint32_t pg = p.pgrp != 0U ? p.pgrp : caller_pid;
        for (std::size_t i = 0U; i < 4U; ++i) arg_bytes[i] = static_cast<std::byte>((pg >> (i * 8U)) & 0xffU);
        return 0U;
    }
    case kDarwinIoctlTiocspgrp: {
        if (arg_bytes.size() < 4U) return kDarwinErrnoEinval;
        std::uint32_t pg = 0U;
        for (std::size_t i = 0U; i < 4U; ++i) {
            pg |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(arg_bytes[i])) << (i * 8U);
        }
        if (pg == 0U) return kDarwinErrnoEinval;
        p.pgrp = pg;
        return 0U;
    }
    case kDarwinIoctlTiocsctty:
        p.pgrp = caller_pid;
        p.sid = caller_pid;
        return 0U;
    case kDarwinIoctlTiocgsid: {
        if (arg_bytes.size() < 4U) return kDarwinErrnoEinval;
        const std::uint32_t s = p.sid != 0U ? p.sid : caller_pid;
        for (std::size_t i = 0U; i < 4U; ++i) arg_bytes[i] = static_cast<std::byte>((s >> (i * 8U)) & 0xffU);
        return 0U;
    }
    case kDarwinIoctlTiocnotty:
        if (p.pgrp == caller_pid) p.pgrp = 0U;
        if (p.sid == caller_pid) p.sid = 0U;
        return 0U;
    case kDarwinIoctlTiocflush: {
        std::uint32_t what = 0U;
        if (arg_bytes.size() >= 4U) {
            for (std::size_t i = 0U; i < 4U; ++i) {
                what |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(arg_bytes[i])) << (i * 8U);
            }
        }
        if (what == 0U || (what & 1U) != 0U) {
            p.m2s_line.clear();
            p.m2s_ready.clear();
        }
        if (what == 0U || (what & 2U) != 0U) {
            p.s2m_ready.clear();
        }
        return 0U;
    }
    case kDarwinIoctlTiocoutq: {
        if (arg_bytes.size() < 4U) return kDarwinErrnoEinval;
        const auto sz = static_cast<std::uint32_t>(is_master ? p.m2s_ready.size() : p.s2m_ready.size());
        for (std::size_t i = 0U; i < 4U; ++i) arg_bytes[i] = static_cast<std::byte>((sz >> (i * 8U)) & 0xffU);
        return 0U;
    }
    case kDarwinIoctlFiodtype: {
        if (arg_bytes.size() < 4U) return kDarwinErrnoEinval;
        constexpr std::uint32_t kDarwinDTty = 3U; // D_TTY from bsd/sys/conf.h
        for (std::size_t i = 0U; i < 4U; ++i) arg_bytes[i] = static_cast<std::byte>((kDarwinDTty >> (i * 8U)) & 0xffU);
        return 0U;
    }
    default:
        return kDarwinErrnoEnotty;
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

std::uint32_t GuestIoEngine::create_named_fifo(std::string_view canonical_path, std::uint32_t perm_mode) {
    if (canonical_path.empty() || canonical_path.front() != '/') return kDarwinErrnoEinval;
    const std::string key(canonical_path);
    if (named_fifos_.find(key) != named_fifos_.end()) return kDarwinErrnoEexist;
    try {
        auto ch = std::make_shared<NamedFifoChannel>();
        ch->perm_mode = static_cast<std::uint16_t>(perm_mode & 07777U);
        named_fifos_.emplace(key, std::move(ch));
        return 0U;
    } catch (const std::bad_alloc&) {
        return kDarwinErrnoEnomem;
    }
}

bool GuestIoEngine::has_named_fifo(std::string_view canonical_path) const {
    return named_fifos_.find(std::string(canonical_path)) != named_fifos_.end();
}

std::optional<std::uint16_t> GuestIoEngine::named_fifo_mode(std::string_view canonical_path) const {
    const auto it = named_fifos_.find(std::string(canonical_path));
    if (it == named_fifos_.end() || !it->second) return std::nullopt;
    const auto ch = std::static_pointer_cast<NamedFifoChannel>(it->second);
    return static_cast<std::uint16_t>(kDarwinModeFifo | ch->perm_mode);
}

bool GuestIoEngine::set_named_fifo_mode(std::string_view canonical_path, std::uint32_t perm_mode) {
    const auto it = named_fifos_.find(std::string(canonical_path));
    if (it == named_fifos_.end() || !it->second) return false;
    const auto ch = std::static_pointer_cast<NamedFifoChannel>(it->second);
    ch->perm_mode = static_cast<std::uint16_t>(perm_mode & 07777U);
    return true;
}

bool GuestIoEngine::remove_named_fifo(std::string_view canonical_path) {
    return named_fifos_.erase(std::string(canonical_path)) > 0U;
}

bool GuestIoEngine::rename_named_fifo(std::string_view from_path, std::string_view to_path) {
    const auto it = named_fifos_.find(std::string(from_path));
    if (it == named_fifos_.end()) return false;
    auto node = std::move(it->second);
    named_fifos_.erase(it);
    named_fifos_[std::string(to_path)] = std::move(node);
    return true;
}

std::vector<std::string> GuestIoEngine::list_named_fifos_in_dir(std::string_view dir_path) const {
    std::vector<std::string> out;
    const std::string prefix = (dir_path == "/") ? std::string("/") : (std::string(dir_path) + "/");
    for (const auto& [path, _] : named_fifos_) {
        if (!path.starts_with(prefix)) continue;
        const std::string_view rest(path.data() + prefix.size(), path.size() - prefix.size());
        if (!rest.empty() && rest.find('/') == std::string_view::npos) {
            out.emplace_back(rest);
        }
    }
    return out;
}

GuestIoEngine::SocketObjectResult GuestIoEngine::open_named_fifo(
    std::string_view canonical_path, std::uint32_t open_flags) {
    const auto it = named_fifos_.find(std::string(canonical_path));
    if (it == named_fifos_.end() || !it->second) return {nullptr, kDarwinErrnoEnoent};
    const auto ch = std::static_pointer_cast<NamedFifoChannel>(it->second);
    const std::uint32_t acc = open_flags & kDarwinOpenAccessMode;
    const bool nb = (open_flags & kDarwinOpenNonblock) != 0U;
    const bool can_read = (acc == kDarwinOpenReadOnly || acc == kDarwinOpenReadWrite);
    const bool can_write = (acc == kDarwinOpenWriteOnly || acc == kDarwinOpenReadWrite);
    // POSIX: opening a FIFO O_WRONLY | O_NONBLOCK with no readers fails with ENXIO (6).
    if (can_write && !can_read && nb && ch->readers == 0U) {
        return {nullptr, 6U}; // ENXIO
    }
    try {
        return {std::make_shared<NamedFifoObject>(ch, can_read, can_write, nb), 0U};
    } catch (const std::bad_alloc&) {
        return {nullptr, kDarwinErrnoEnomem};
    }
}

GuestIoEngine::SocketObjectResult GuestIoEngine::create_socket(
    std::int32_t domain, std::int32_t type, std::int32_t protocol, std::uint32_t caller_pid) {
    if (type != kDarwinSockStream && type != kDarwinSockDgram) {
        return {nullptr, kDarwinErrnoEsocktnosupport};
    }
    if (domain == kDarwinAfUnix) {
        if (protocol != 0) return {nullptr, kDarwinErrnoEprotonosupport};
        try {
            auto obj = std::make_shared<UnixSocketObject>(this, alive_, type);
            obj->creator_pid_ = caller_pid;
            return {std::move(obj), 0};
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
    std::int32_t domain, std::int32_t type, std::int32_t protocol, std::uint32_t caller_pid) {
    if (domain != kDarwinAfUnix) return {nullptr, nullptr, kDarwinErrnoEopnotsupp};
    if (type != kDarwinSockStream && type != kDarwinSockDgram) {
        return {nullptr, nullptr, kDarwinErrnoEsocktnosupport};
    }
    if (protocol != 0) return {nullptr, nullptr, kDarwinErrnoEprotonosupport};
    try {
        auto first = std::make_shared<UnixSocketObject>(this, alive_, type);
        auto second = std::make_shared<UnixSocketObject>(this, alive_, type);
        first->creator_pid_ = caller_pid;
        second->creator_pid_ = caller_pid;
        if (type == kDarwinSockStream) {
            auto link = std::make_shared<UnixStreamLink>();
            link->side_a_pid = caller_pid;
            link->side_b_pid = caller_pid;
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
    case GuestIoKind::named_fifo: {
        auto& fifo = static_cast<NamedFifoObject&>(object);
        if (!fifo.can_read()) return {0, kDarwinErrnoEbadf};
        auto& ch = fifo.channel();
        if (out.empty()) return {0, 0};
        if (!ch.buffer.empty()) {
            const std::size_t count = std::min(out.size(), ch.buffer.size());
            for (std::size_t i = 0; i < count; ++i) {
                out[i] = ch.buffer.front();
                ch.buffer.pop_front();
            }
            return {count, 0};
        }
        if (ch.writers == 0U) return {0, 0}; // EOF when no writers remain
        return {0, kDarwinErrnoEagain};
    }
    case GuestIoKind::pipe_write:
    case GuestIoKind::kqueue:
    case GuestIoKind::necp:
        return {0, kDarwinErrnoEbadf};
    case GuestIoKind::unix_socket:
    case GuestIoKind::inet_socket: {
        GuestIoDescriptorBridge empty_bridge{};
        const auto res = recv(object, out, 0, false, false, empty_bridge);
        return {res.bytes, res.error};
    }
    case GuestIoKind::pty_master:
    case GuestIoKind::pty_slave: {
        auto& p = static_cast<PtyEndpointObject&>(object).pair();
        const bool is_master = object.kind() == GuestIoKind::pty_master;
        auto& q = is_master ? p.s2m_ready : p.m2s_ready;
        if (out.empty()) return {0, 0};
        if (!q.empty()) {
            const std::size_t count = std::min(out.size(), q.size());
            for (std::size_t i = 0U; i < count; ++i) {
                out[i] = q.front();
                q.pop_front();
            }
            return {count, 0};
        }
        if ((is_master && p.slave_opened && p.slave_refs == 0U) || (!is_master && p.master_refs == 0U)) {
            return {0, 0}; // EOF
        }
        return {0, kDarwinErrnoEagain};
    }
    case GuestIoKind::char_device: {
        const auto dev = static_cast<const CharDeviceObject&>(object).device();
        if (dev == CharDeviceKind::dev_null) return {0, 0};
        if (dev == CharDeviceKind::dev_zero) {
            std::fill(out.begin(), out.end(), std::byte{0});
            return {out.size(), 0};
        }
        std::random_device rd;
        std::size_t i = 0U;
        while (i < out.size()) {
            const std::uint32_t v = rd();
            for (std::size_t b = 0U; b < 4U && i < out.size(); ++b, ++i) {
                out[i] = static_cast<std::byte>((v >> (b * 8U)) & 0xffU);
            }
        }
        return {out.size(), 0};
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
    case GuestIoKind::named_fifo: {
        auto& fifo = static_cast<NamedFifoObject&>(object);
        if (!fifo.can_write()) return {0, kDarwinErrnoEbadf};
        auto& ch = fifo.channel();
        if (ch.readers == 0U) return {0, kDarwinErrnoEpipe};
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
    case GuestIoKind::necp:
        return {0, kDarwinErrnoEbadf};
    case GuestIoKind::unix_socket:
    case GuestIoKind::inet_socket: {
        GuestIoDescriptorBridge empty_bridge{};
        const auto res = send(object, data, 0, {}, {}, empty_bridge);
        return {res.bytes, res.error};
    }
    case GuestIoKind::pty_master: {
        auto& p = static_cast<PtyEndpointObject&>(object).pair();
        const std::uint64_t iflag = p.termios_u64(0U);
        const std::uint64_t oflag = p.termios_u64(8U);
        const std::uint64_t lflag = p.termios_u64(24U);
        const bool icrnl = (iflag & 0x100ULL) != 0U;
        const bool onlcr = (oflag & 0x3ULL) == 0x3ULL;
        const bool icanon = (lflag & 0x100ULL) != 0U;
        const bool echo = (lflag & 0x8ULL) != 0U;
        const bool echoe = (lflag & 0x2ULL) != 0U;
        const unsigned char veof = std::to_integer<unsigned char>(p.termios[32U + 0U]);
        const unsigned char verase = std::to_integer<unsigned char>(p.termios[32U + 3U]);
        const auto push_echo = [&](unsigned char c) {
            if (onlcr && c == '\n') {
                p.s2m_ready.push_back(std::byte{'\r'});
            }
            p.s2m_ready.push_back(static_cast<std::byte>(c));
        };
        for (std::byte raw : data) {
            unsigned char c = std::to_integer<unsigned char>(raw);
            if (icrnl && c == '\r') c = '\n';
            if (icanon) {
                if (c == verase || c == 0x08U) {
                    if (!p.m2s_line.empty()) {
                        p.m2s_line.pop_back();
                        if (echo && echoe) {
                            p.s2m_ready.push_back(std::byte{'\b'});
                            p.s2m_ready.push_back(std::byte{' '});
                            p.s2m_ready.push_back(std::byte{'\b'});
                        }
                    }
                } else if (c == veof) {
                    p.m2s_ready.insert(p.m2s_ready.end(), p.m2s_line.begin(), p.m2s_line.end());
                    p.m2s_line.clear();
                } else {
                    p.m2s_line.push_back(static_cast<std::byte>(c));
                    if (echo) push_echo(c);
                    if (c == '\n') {
                        p.m2s_ready.insert(p.m2s_ready.end(), p.m2s_line.begin(), p.m2s_line.end());
                        p.m2s_line.clear();
                    }
                }
            } else {
                p.m2s_ready.push_back(static_cast<std::byte>(c));
                if (echo) push_echo(c);
            }
        }
        return {data.size(), 0};
    }
    case GuestIoKind::pty_slave: {
        auto& p = static_cast<PtyEndpointObject&>(object).pair();
        if (p.master_refs == 0U) return {0, kDarwinErrnoEio};
        const std::uint64_t oflag = p.termios_u64(8U);
        const bool onlcr = (oflag & 0x3ULL) == 0x3ULL;
        for (std::byte raw : data) {
            const unsigned char c = std::to_integer<unsigned char>(raw);
            if (onlcr && c == '\n') {
                p.s2m_ready.push_back(std::byte{'\r'});
            }
            p.s2m_ready.push_back(raw);
        }
        return {data.size(), 0};
    }
    case GuestIoKind::char_device:
        return {data.size(), 0};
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
    case GuestIoKind::named_fifo: {
        auto& fifo = static_cast<NamedFifoObject&>(object);
        bytes = fifo.can_read()
            ? static_cast<std::uint32_t>(std::min<std::size_t>(
                  fifo.channel().buffer.size(), std::numeric_limits<std::uint32_t>::max()))
            : 0U;
        return 0;
    }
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
    case GuestIoKind::necp:
        return kDarwinErrnoEnotty;
    case GuestIoKind::pty_master: {
        auto& p = static_cast<PtyEndpointObject&>(object).pair();
        bytes = static_cast<std::uint32_t>(std::min<std::size_t>(
            p.s2m_ready.size(), std::numeric_limits<std::uint32_t>::max()));
        return 0;
    }
    case GuestIoKind::pty_slave: {
        auto& p = static_cast<PtyEndpointObject&>(object).pair();
        bytes = static_cast<std::uint32_t>(std::min<std::size_t>(
            p.m2s_ready.size(), std::numeric_limits<std::uint32_t>::max()));
        return 0;
    }
    case GuestIoKind::char_device: {
        const auto dev = static_cast<const CharDeviceObject&>(object).device();
        bytes = (dev == CharDeviceKind::dev_null) ? 0U : 4096U;
        return 0;
    }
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
    case GuestIoKind::named_fifo: {
        auto& fifo = static_cast<NamedFifoObject&>(object);
        auto& ch = fifo.channel();
        if (fifo.can_read()) {
            query.read_bytes = static_cast<std::int64_t>(ch.buffer.size());
            if (!ch.buffer.empty()) {
                query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
            }
            if (ch.writers == 0U && ch.had_writer) {
                query.eof = true;
                query.revents |= kDarwinPollHup;
                if (ch.buffer.empty()) {
                    query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
                }
            }
        }
        if (fifo.can_write()) {
            if (ch.readers == 0U) {
                query.eof = true;
                query.revents |= kDarwinPollErr | kDarwinPollHup;
                query.write_bytes = 0;
            } else if (ch.buffer.size() < kPipeCapacity) {
                query.write_bytes = static_cast<std::int64_t>(kPipeCapacity - ch.buffer.size());
                query.revents |= static_cast<std::int16_t>(query.events & kDarwinPollOut);
            }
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
            query.sock_notes |= kDarwinNoteConnected;
            if (in.write_closed && in.bytes.empty()) query.sock_notes |= kDarwinNoteReadclosed;
            if (out.read_closed || out.write_closed) query.sock_notes |= kDarwinNoteWriteclosed;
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
        if (sock.connected_) query.sock_notes |= kDarwinNoteConnected;
        if (sock.shut_wr_) query.sock_notes |= kDarwinNoteWriteclosed;
        if (query.eof || (query.revents & kDarwinPollHup)) {
            query.sock_notes |= kDarwinNoteReadclosed;
        }
        if ((query.revents & kDarwinPollErr) != 0 || sock.pending_error_ != 0U) {
            query.sock_notes |= kDarwinNoteConnreset | kDarwinNoteDisconnected;
            query.sock_error = sock.pending_error_ != 0U ? sock.pending_error_ : kDarwinErrnoEconnreset;
        }
        return;
    }
    case GuestIoKind::kqueue:
        return;
    case GuestIoKind::necp: {
        const auto& necp = static_cast<const NecpClientObject&>(object);
        bool has_unread = false;
        for (const auto& c : necp.clients_) {
            if (!c.result_copied) { has_unread = true; break; }
        }
        if (has_unread) {
            query.read_bytes = 1;
            query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
        }
        return;
    }
    case GuestIoKind::pty_master:
    case GuestIoKind::pty_slave: {
        auto& p = static_cast<PtyEndpointObject&>(object).pair();
        const bool is_master = object.kind() == GuestIoKind::pty_master;
        const auto& rq = is_master ? p.s2m_ready : p.m2s_ready;
        const bool peer_closed = is_master ? (p.slave_opened && p.slave_refs == 0U) : (p.master_refs == 0U);
        query.read_bytes = static_cast<std::int64_t>(rq.size());
        query.eof = peer_closed;
        if (!rq.empty()) {
            query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
        }
        if (peer_closed) {
            query.revents |= kDarwinPollHup;
            if (rq.empty()) {
                query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm));
            }
        } else {
            query.write_bytes = static_cast<std::int64_t>(kPipeCapacity);
            query.revents |= static_cast<std::int16_t>(query.events & kDarwinPollOut);
        }
        return;
    }
    case GuestIoKind::char_device: {
        const auto dev = static_cast<const CharDeviceObject&>(object).device();
        query.read_bytes = (dev == CharDeviceKind::dev_null) ? 0 : 4096;
        query.write_bytes = static_cast<std::int64_t>(kPipeCapacity);
        query.revents |= static_cast<std::int16_t>(query.events & (kDarwinPollIn | kDarwinPollRdnorm | kDarwinPollOut));
        return;
    }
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
    GuestIoObject& object, std::span<const std::byte> darwin_addr, bool nonblocking, std::uint32_t caller_pid) {
    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (sock.listening_) return kDarwinErrnoEopnotsupp;
        std::string path;
        if (!parse_darwin_sockaddr_un(darwin_addr, path)) return kDarwinErrnoEinval;
        const auto found = unix_bound_.find(path);
        const auto target_base = found == unix_bound_.end() ? nullptr : found->second.lock();
        if (!target_base || target_base->kind() != GuestIoKind::unix_socket) {
            if (sock.sock_type_ == kDarwinSockStream) {
                const auto vfound = virtual_unix_services_.find(path);
                if (vfound != virtual_unix_services_.end() && vfound->second) {
                    if (sock.stream_link_) return kDarwinErrnoEisconn;
                    try {
                        auto conn = vfound->second();
                        if (!conn) return kDarwinErrnoEconnrefused;
                        sock.stream_link_ = std::make_shared<UnixStreamLink>();
                        sock.is_side_a_ = true;
                        sock.peer_path_ = path;
                        sock.virtual_service_ = std::move(conn);
                        return 0;
                    } catch (const std::bad_alloc&) {
                        return kDarwinErrnoEnomem;
                    }
                }
            }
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
            link->side_a_pid = caller_pid;
            link->side_b_pid = target.creator_pid_;
            auto server_side = std::make_shared<UnixSocketObject>(this, alive_, kDarwinSockStream);
            server_side->creator_pid_ = target.creator_pid_;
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
        if (sock.virtual_service_) {
            if (!dest_addr.empty()) { result.error = kDarwinErrnoEisconn; return result; }
            if (!sock.stream_link_) { result.error = kDarwinErrnoEnotconn; return result; }
            auto& out = sock.outgoing_half();
            if (out.write_closed || out.read_closed) {
                result.error = kDarwinErrnoEpipe;
                return result;
            }
            std::vector<std::shared_ptr<GuestIoObject>> passed_io;
            if (!pass_fds.empty()) {
                if (!bridge.lookup_io) { result.error = kDarwinErrnoEopnotsupp; return result; }
                try {
                    passed_io.reserve(pass_fds.size());
                    for (const auto fd : pass_fds) {
                        auto io = bridge.lookup_io(fd);
                        if (!io) { result.error = kDarwinErrnoEbadf; return result; }
                        passed_io.push_back(std::move(io));
                    }
                } catch (const std::bad_alloc&) {
                    result.error = kDarwinErrnoEnomem;
                    return result;
                }
            }
            auto& in = sock.incoming_half();
            try {
                sock.virtual_service_->on_client_data(
                    data,
                    passed_io,
                    *this,
                    [&in](std::span<const std::byte> reply) {
                        in.bytes.insert(in.bytes.end(), reply.begin(), reply.end());
                    });
            } catch (const std::bad_alloc&) {
                result.error = kDarwinErrnoEnomem;
                return result;
            }
            result.bytes = data.size();
            return result;
        }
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
            if (in.read_closed) { result.end_of_stream = true; return result; }
            if (in.bytes.empty() && in.control_queue.empty()) {
                if (in.write_closed) { result.end_of_stream = true; return result; }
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
        if (sock.dgram_shut_rd_) { result.end_of_stream = true; return result; }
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
        result.end_of_stream = rc == 0 && cap > 0 && sock.sock_type_ == kDarwinSockStream;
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
    const auto parse_timeval_ns = [](std::span<const std::byte> val, std::uint64_t& out_ns) -> std::uint32_t {
        if (val.size() < 16U) return kDarwinErrnoEinval;
        std::uint64_t sec_u = 0;
        for (std::size_t i = 0; i < 8U; ++i) {
            sec_u |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(val[i])) << (i * 8U);
        }
        const auto sec = static_cast<std::int64_t>(sec_u);
        const auto usec = static_cast<std::int32_t>(read_u32_le(val, 8U));
        if (sec < 0 || usec < 0 || usec >= 1000000) return kDarwinErrnoEdom;
        constexpr std::uint64_t kMaxSec = std::numeric_limits<std::uint64_t>::max() / 1000000000ULL - 1ULL;
        const std::uint64_t s = static_cast<std::uint64_t>(sec);
        out_ns = (s > kMaxSec) ? std::numeric_limits<std::uint64_t>::max()
                               : (s * 1000000000ULL + static_cast<std::uint64_t>(usec) * 1000ULL);
        return 0U;
    };
    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (level != kDarwinSolSocket) return kDarwinErrnoEnoprotoopt;
        if (option == kDarwinSoRcvtimeo || option == kDarwinSoSndtimeo) {
            std::uint64_t ns = 0U;
            if (const auto err = parse_timeval_ns(value, ns); err != 0U) return err;
            if (option == kDarwinSoRcvtimeo) sock.rcv_timeout_ns_ = ns;
            else sock.snd_timeout_ns_ = ns;
            return 0U;
        }
        if (value.size() < 4U) return kDarwinErrnoEinval;
        const std::uint32_t v = read_u32_le(value, 0);
        switch (option) {
        case kDarwinSoSndbuf: sock.sndbuf_ = std::clamp(v, 1024U, 1024U * 1024U); return 0;
        case kDarwinSoRcvbuf: sock.rcvbuf_ = std::clamp(v, 1024U, 1024U * 1024U); return 0;
        case 0x1003 /* SO_SNDLOWAT */: if (v == 0U) return kDarwinErrnoEinval; sock.sndlowat_ = v; return 0;
        case 0x1004 /* SO_RCVLOWAT */: if (v == 0U) return kDarwinErrnoEinval; sock.rcvlowat_ = v; return 0;
        case 0x0100 /* SO_OOBINLINE */: sock.oobinline_ = v ? 1U : 0U; return 0;
        case 0x0400 /* SO_TIMESTAMP */: sock.timestamp_ = v ? 1U : 0U; return 0;
        case 0x1100 /* SO_DEFUNCTOK */: sock.defunctok_ = v ? 1U : 0U; return 0;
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
        if (option == kDarwinSoRcvtimeo || option == kDarwinSoSndtimeo) {
            std::uint64_t ns = 0U;
            if (const auto err = parse_timeval_ns(value, ns); err != 0U) return err;
            if (option == kDarwinSoRcvtimeo) sock.rcv_timeout_ns_ = ns;
            else sock.snd_timeout_ns_ = ns;
            return 0U;
        }
        if (option == 0x1109 /* SO_NECP_ATTRIBUTES */ ||
            option == 0x1111 /* SO_NECP_CLIENTUUID */ || option == 0x1120 /* SO_NECP_LISTENUUID */ ||
            option == 0x1105 || option == 0x1106 || option == 0x20000 /* SO_NOAPNFALLBK */) {
            return 0;
        }
        if (option == kDarwinSoReuseport || option == 0x1022 /* SO_NOSIGPIPE */ ||
            option == 0x0010 /* SO_DONTROUTE */ || option == 0x0100 /* SO_OOBINLINE */ ||
            option == 0x0400 /* SO_TIMESTAMP */ || option == 0x0800 /* SO_TIMESTAMP_MONOTONIC */ ||
            option == 0x1003 /* SO_SNDLOWAT */ || option == 0x1004 /* SO_RCVLOWAT */ ||
            option == 0x1023 /* SO_NOADDRERR */ || option == 0x1082 /* SO_RANDOMPORT */ ||
            option == 0x1086 /* SO_TRAFFIC_CLASS */ || option == 0x1116 /* SO_NET_SERVICE_TYPE */ ||
            option == 0x1104 /* SO_RECV_ANYIF */ || option == 0x1100 /* SO_DEFUNCTOK */) {
            if (value.size() < 4U) return kDarwinErrnoEinval;
            const std::uint32_t uval = read_u32_le(value, 0);
            if (option == kDarwinSoReuseport) sock.so_reuseport_ = uval ? 1U : 0U;
            else if (option == 0x1022) { sock.so_nosigpipe_ = uval ? 1U : 0U; sock.set_no_sigpipe(uval != 0U); }
            else if (option == 0x0010) sock.so_dontroute_ = uval ? 1U : 0U;
            else if (option == 0x0100) sock.so_oobinline_ = uval ? 1U : 0U;
            else if (option == 0x0400) sock.so_timestamp_ = uval ? 1U : 0U;
            else if (option == 0x0800) sock.so_timestamp_mono_ = uval ? 1U : 0U;
            else if (option == 0x1003) { if (uval == 0U) return kDarwinErrnoEinval; sock.so_sndlowat_ = uval; }
            else if (option == 0x1004) { if (uval == 0U) return kDarwinErrnoEinval; sock.so_rcvlowat_ = uval; }
            else if (option == 0x1023) sock.so_noaddrerr_ = uval ? 1U : 0U;
            else if (option == 0x1082) sock.so_randomport_ = uval ? 1U : 0U;
            else if (option == 0x1086) sock.so_traffic_class_ = uval;
            else if (option == 0x1116) sock.so_net_service_type_ = uval;
            else if (option == 0x1104) sock.so_recv_anyif_ = uval ? 1U : 0U;
            else if (option == 0x1100) sock.so_defunctok_ = uval ? 1U : 0U;
            return 0;
        }
        if (option == kDarwinSoLinger || option == kDarwinSoLingerSec) {
            if (value.size() < 8U) return kDarwinErrnoEinval;
            const std::uint32_t onoff = read_u32_le(value, 0);
            const std::uint32_t lsec = read_u32_le(value, 4);
            struct linger lg {};
            lg.l_onoff = static_cast<decltype(lg.l_onoff)>(onoff);
            lg.l_linger = static_cast<decltype(lg.l_linger)>(lsec);
            if (::setsockopt(sock.native_, SOL_SOCKET, SO_LINGER,
                             reinterpret_cast<const char*>(&lg), sizeof(lg)) != 0) {
                return last_native_socket_error();
            }
            sock.linger_on_ = onoff;
            sock.linger_sec_ = lsec;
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
    if (level == kDarwinIpprotoTcp) {
        if (value.size() < 4U) return kDarwinErrnoEinval;
        const std::uint32_t uval = read_u32_le(value, 0);
        if (option == kDarwinTcpNodelay) {
            int optval = static_cast<int>(uval);
            if (::setsockopt(sock.native_, IPPROTO_TCP, TCP_NODELAY,
                             reinterpret_cast<const char*>(&optval), sizeof(optval)) != 0) {
                return last_native_socket_error();
            }
            return 0;
        }
        if (option == 0x02 /* TCP_MAXSEG */) { return 0; }
        if (option == 0x04 /* TCP_NOPUSH */) { sock.tcp_nopush_ = uval ? 1U : 0U; return 0; }
        if (option == 0x08 /* TCP_NOOPT */) { sock.tcp_noopt_ = uval ? 1U : 0U; return 0; }
        if (option == 0x10 /* TCP_KEEPALIVE */) { sock.tcp_keepalive_ = uval; return 0; }
        if (option == 0x20 /* TCP_CONNECTIONTIMEOUT */) { sock.tcp_conn_timeout_ = uval; return 0; }
        if (option == 0x101 /* TCP_KEEPINTVL */) { sock.tcp_keepintvl_ = uval; return 0; }
        if (option == 0x102 /* TCP_KEEPCNT */) { sock.tcp_keepcnt_ = uval; return 0; }
        if (option == 0x103 /* TCP_SENDMOREACKS */) { sock.tcp_sendmoreacks_ = uval ? 1U : 0U; return 0; }
        if (option == 0x104 /* TCP_ENABLE_ECN */) { sock.tcp_enable_ecn_ = uval ? 1U : 0U; return 0; }
        if (option == 0x105 /* TCP_FASTOPEN */) { sock.tcp_fastopen_ = uval ? 1U : 0U; return 0; }
        if (option == 0x201 /* TCP_NOTSENT_LOWAT */) { sock.tcp_notsent_lowat_ = uval; return 0; }
        return kDarwinErrnoEnoprotoopt;
    }
    if (level == kDarwinIpprotoIpv6) {
        if (value.size() < 4U) return kDarwinErrnoEinval;
        const std::uint32_t uval = read_u32_le(value, 0);
        if (option == kDarwinIpv6V6only) {
            int optval = static_cast<int>(uval);
            if (::setsockopt(sock.native_, IPPROTO_IPV6, IPV6_V6ONLY,
                             reinterpret_cast<const char*>(&optval), sizeof(optval)) != 0) {
                return last_native_socket_error();
            }
            return 0;
        }
        if (option == 125 /* IPV6_BOUND_IF */) { sock.bound_if_ = uval; return 0; }
        if (option == 4 /* IPV6_UNICAST_HOPS */ || option == 10 /* IPV6_MULTICAST_HOPS */) { sock.ipv6_hops_ = uval; return 0; }
        if (option == 11 /* IPV6_MULTICAST_LOOP */) { sock.ip_mcast_loop_ = uval ? 1U : 0U; return 0; }
        if (option == 35 /* IPV6_RECVTCLASS */) { sock.ipv6_recvtclass_ = uval ? 1U : 0U; return 0; }
        if (option == 36 /* IPV6_TCLASS */) { sock.ipv6_tclass_ = uval; return 0; }
        if (option == 37 /* IPV6_RECVHOPLIMIT */) { sock.ipv6_recvhoplimit_ = uval ? 1U : 0U; return 0; }
        if (option == 61 /* IPV6_RECVPKTINFO */) { sock.ipv6_pktinfo_ = uval ? 1U : 0U; return 0; }
        if (option == 62 /* IPV6_DONTFRAG */) { sock.ipv6_dontfrag_ = uval ? 1U : 0U; return 0; }
        return kDarwinErrnoEnoprotoopt;
    }
    if (level == 0 /* IPPROTO_IP */) {
        if (value.size() < 4U) return kDarwinErrnoEinval;
        const std::uint32_t uval = read_u32_le(value, 0);
        if (option == 25 /* IP_BOUND_IF */) { sock.bound_if_ = uval; return 0; }
        if (option == 4 /* IP_TTL */) {
            int optval = static_cast<int>(uval);
            (void)::setsockopt(sock.native_, IPPROTO_IP, IP_TTL, reinterpret_cast<const char*>(&optval), sizeof(optval));
            sock.ip_ttl_ = uval;
            return 0;
        }
        if (option == 3 /* IP_TOS */) { sock.ip_tos_ = uval; return 0; }
        if (option == 10 /* IP_MULTICAST_TTL */) { sock.ip_mcast_ttl_ = uval; return 0; }
        if (option == 11 /* IP_MULTICAST_LOOP */) { sock.ip_mcast_loop_ = uval ? 1U : 0U; return 0; }
        if (option == 20 /* IP_RECVIF */) { sock.ip_recvif_ = uval ? 1U : 0U; return 0; }
        if (option == 24 /* IP_RECVTTL */) { sock.ip_recvttl_ = uval ? 1U : 0U; return 0; }
        if (option == 26 /* IP_PKTINFO / IP_RECVPKTINFO */) { sock.ip_pktinfo_ = uval ? 1U : 0U; return 0; }
        if (option == 28 /* IP_DONTFRAG */) { sock.ip_dontfrag_ = uval ? 1U : 0U; return 0; }
        return kDarwinErrnoEnoprotoopt;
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
    const auto encode_timeval_ns = [](std::uint64_t ns) {
        std::vector<std::byte> out(16U, std::byte{0});
        const std::uint64_t sec = ns / 1000000000ULL;
        const std::uint32_t usec = static_cast<std::uint32_t>((ns % 1000000000ULL) / 1000ULL);
        for (std::size_t i = 0; i < 8U; ++i) out[i] = static_cast<std::byte>((sec >> (i * 8U)) & 0xffU);
        write_u32_le(out, 8U, usec);
        return out;
    };
    if (object.kind() == GuestIoKind::unix_socket) {
        auto& sock = static_cast<UnixSocketObject&>(object);
        if (level == kDarwinSolLocal) {
            if (!sock.stream_link_ && !sock.virtual_service_) {
                result.error = kDarwinErrnoEnotconn;
                return result;
            }
            const std::uint32_t peer_pid = sock.stream_link_
                ? (sock.is_side_a_ ? sock.stream_link_->side_b_pid : sock.stream_link_->side_a_pid)
                : 1U;
            if (option == kDarwinLocalPeercred) {
                // struct xucred (76 bytes): cr_version=0, cr_uid=501, cr_ngroups=1, cr_groups[0]=20
                std::vector<std::byte> cred(76U, std::byte{0});
                write_u32_le(cred, 0U, 0U);
                write_u32_le(cred, 4U, kDarwinSyntheticUserId);
                cred[8U] = std::byte{1}; // cr_ngroups = 1 (short @ offset 8)
                write_u32_le(cred, 12U, kDarwinSyntheticGroupId);
                result.option_value = std::move(cred);
                if (result.option_value.size() > max_len) result.option_value.resize(max_len);
                return result;
            }
            if (option == kDarwinLocalPeerpid || option == kDarwinLocalPeerepid) {
                result.option_value = encode_u32(peer_pid);
                if (result.option_value.size() > max_len) result.option_value.resize(max_len);
                return result;
            }
            if (option == kDarwinLocalPeeruuid || option == kDarwinLocalPeereuuid) {
                std::vector<std::byte> uuid(16U, std::byte{0});
                uuid[0] = std::byte{0x4d}; uuid[1] = std::byte{0x41};
                uuid[2] = std::byte{0x43}; uuid[3] = std::byte{0x27};
                write_u32_le(uuid, 12U, peer_pid);
                result.option_value = std::move(uuid);
                if (result.option_value.size() > max_len) result.option_value.resize(max_len);
                return result;
            }
            if (option == kDarwinLocalPeertoken) {
                std::vector<std::byte> tok(32U, std::byte{0});
                write_u32_le(tok, 0U, kDarwinSyntheticUserId);
                write_u32_le(tok, 4U, kDarwinSyntheticUserId);
                write_u32_le(tok, 8U, kDarwinSyntheticGroupId);
                write_u32_le(tok, 12U, kDarwinSyntheticUserId);
                write_u32_le(tok, 16U, kDarwinSyntheticGroupId);
                write_u32_le(tok, 20U, peer_pid);
                write_u32_le(tok, 24U, 100000U);
                write_u32_le(tok, 28U, peer_pid);
                result.option_value = std::move(tok);
                if (result.option_value.size() > max_len) result.option_value.resize(max_len);
                return result;
            }
            result.error = kDarwinErrnoEnoprotoopt;
            return result;
        }
        if (level != kDarwinSolSocket) { result.error = kDarwinErrnoEnoprotoopt; return result; }
        if (option == kDarwinSoRcvtimeo || option == kDarwinSoSndtimeo) {
            result.option_value = encode_timeval_ns(
                option == kDarwinSoRcvtimeo ? sock.rcv_timeout_ns_ : sock.snd_timeout_ns_);
            if (result.option_value.size() > max_len) result.option_value.resize(max_len);
            return result;
        }
        std::uint32_t val = 0;
        switch (option) {
        case kDarwinSoType: val = static_cast<std::uint32_t>(sock.sock_type_); break;
        case kDarwinSoError: val = sock.pending_error_; sock.pending_error_ = 0; break;
        case kDarwinSoAcceptconn: val = sock.listening_ ? 1U : 0U; break;
        case kDarwinSoSndbuf: val = sock.sndbuf_; break;
        case kDarwinSoRcvbuf: val = sock.rcvbuf_; break;
        case 0x1003 /* SO_SNDLOWAT */: val = sock.sndlowat_; break;
        case 0x1004 /* SO_RCVLOWAT */: val = sock.rcvlowat_; break;
        case 0x0100 /* SO_OOBINLINE */: val = sock.oobinline_; break;
        case 0x0400 /* SO_TIMESTAMP */: val = sock.timestamp_; break;
        case 0x1024 /* SO_NWRITE */: val = 0U; break;
        case 0x1100 /* SO_DEFUNCTOK */: val = sock.defunctok_; break;
        case 0x1101 /* SO_ISDEFUNCT */: val = 0U; break;
        default: result.error = kDarwinErrnoEnoprotoopt; return result;
        }
        result.option_value = encode_u32(val);
        if (result.option_value.size() > max_len) result.option_value.resize(max_len);
        return result;
    }
    auto& sock = static_cast<InetSocketObject&>(object);
    if (level == kDarwinSolSocket) {
        if (option == kDarwinSoRcvtimeo || option == kDarwinSoSndtimeo) {
            result.option_value = encode_timeval_ns(
                option == kDarwinSoRcvtimeo ? sock.rcv_timeout_ns_ : sock.snd_timeout_ns_);
            if (result.option_value.size() > max_len) result.option_value.resize(max_len);
            return result;
        }
        if (option == kDarwinSoLinger || option == kDarwinSoLingerSec) {
            std::vector<std::byte> lg(8U, std::byte{0});
            write_u32_le(lg, 0U, sock.linger_on_);
            write_u32_le(lg, 4U, sock.linger_sec_);
            result.option_value = std::move(lg);
            if (result.option_value.size() > max_len) result.option_value.resize(max_len);
            return result;
        }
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
        {
            std::uint32_t sval = 0U;
            bool matched = true;
            switch (option) {
            case kDarwinSoReuseport: sval = sock.so_reuseport_; break;
            case 0x1022 /* SO_NOSIGPIPE */: sval = sock.no_sigpipe() ? 1U : 0U; break;
            case 0x0010 /* SO_DONTROUTE */: sval = sock.so_dontroute_; break;
            case 0x0100 /* SO_OOBINLINE */: sval = sock.so_oobinline_; break;
            case 0x0400 /* SO_TIMESTAMP */: sval = sock.so_timestamp_; break;
            case 0x0800 /* SO_TIMESTAMP_MONOTONIC */: sval = sock.so_timestamp_mono_; break;
            case 0x1003 /* SO_SNDLOWAT */: sval = sock.so_sndlowat_; break;
            case 0x1004 /* SO_RCVLOWAT */: sval = sock.so_rcvlowat_; break;
            case 0x1020 /* SO_NREAD */: {
                std::uint32_t avail = 0U;
                (void)bytes_available(object, avail);
                sval = avail;
                break;
            }
            case 0x1023 /* SO_NOADDRERR */: sval = sock.so_noaddrerr_; break;
            case 0x1024 /* SO_NWRITE */: sval = 0U; break;
            case 0x1082 /* SO_RANDOMPORT */: sval = sock.so_randomport_; break;
            case 0x1086 /* SO_TRAFFIC_CLASS */: sval = sock.so_traffic_class_; break;
            case 0x1116 /* SO_NET_SERVICE_TYPE */: sval = sock.so_net_service_type_; break;
            case 0x1104 /* SO_RECV_ANYIF */: sval = sock.so_recv_anyif_; break;
            case 0x1100 /* SO_DEFUNCTOK */: sval = sock.so_defunctok_; break;
            case 0x1101 /* SO_ISDEFUNCT */: sval = 0U; break;
            default: matched = false; break;
            }
            if (matched) {
                result.option_value = encode_u32(sval);
                if (result.option_value.size() > max_len) result.option_value.resize(max_len);
                return result;
            }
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
    if (level == kDarwinIpprotoTcp) {
        if (option == kDarwinTcpNodelay) {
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
        if (option == 0x106 /* TCP_CONNECTION_INFO */) {
            constexpr std::size_t kInfoSize = 112U;
            std::vector<std::byte> info(kInfoSize, std::byte{0});
            const auto put32 = [&](std::size_t off, std::uint32_t v) {
                for (std::size_t i = 0U; i < 4U; ++i) info[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
            };
            info[0] = static_cast<std::byte>(sock.listening_ ? 1U : 4U); // TCPS_LISTEN / TCPS_ESTABLISHED
            info[1] = std::byte{6}; // tcpi_snd_wscale
            info[2] = std::byte{6}; // tcpi_rcv_wscale
            put32(4U, 7U | (sock.tcp_enable_ecn_ ? 8U : 0U)); // TIMESTAMPS|SACK|WSCALE[|ECN]
            put32(12U, 200U);    // tcpi_rto
            put32(16U, 1460U);   // tcpi_maxseg
            put32(20U, 65536U);  // tcpi_snd_ssthresh
            put32(24U, 14600U);  // tcpi_snd_cwnd
            put32(28U, 65536U);  // tcpi_snd_wnd
            put32(36U, 131072U); // tcpi_rcv_wnd
            put32(40U, 1U);      // tcpi_rttcur
            put32(44U, 1U);      // tcpi_srtt
            put32(48U, 1U);      // tcpi_rttvar
            if (info.size() > max_len) info.resize(max_len);
            result.option_value = std::move(info);
            return result;
        }
        std::uint32_t val = 0U;
        if (option == 0x02 /* TCP_MAXSEG */) val = 1460U;
        else if (option == 0x04 /* TCP_NOPUSH */) val = sock.tcp_nopush_;
        else if (option == 0x08 /* TCP_NOOPT */) val = sock.tcp_noopt_;
        else if (option == 0x10 /* TCP_KEEPALIVE */) val = sock.tcp_keepalive_;
        else if (option == 0x20 /* TCP_CONNECTIONTIMEOUT */) val = sock.tcp_conn_timeout_;
        else if (option == 0x101 /* TCP_KEEPINTVL */) val = sock.tcp_keepintvl_;
        else if (option == 0x102 /* TCP_KEEPCNT */) val = sock.tcp_keepcnt_;
        else if (option == 0x103 /* TCP_SENDMOREACKS */) val = sock.tcp_sendmoreacks_;
        else if (option == 0x104 /* TCP_ENABLE_ECN */) val = sock.tcp_enable_ecn_;
        else if (option == 0x105 /* TCP_FASTOPEN */) val = sock.tcp_fastopen_;
        else if (option == 0x201 /* TCP_NOTSENT_LOWAT */) val = sock.tcp_notsent_lowat_;
        else { result.error = kDarwinErrnoEnoprotoopt; return result; }
        result.option_value = encode_u32(val);
        if (result.option_value.size() > max_len) result.option_value.resize(max_len);
        return result;
    }
    if (level == 0 /* IPPROTO_IP */) {
        std::uint32_t val = 0U;
        if (option == 25 /* IP_BOUND_IF */) val = sock.bound_if_;
        else if (option == 4 /* IP_TTL */) val = sock.ip_ttl_;
        else if (option == 3 /* IP_TOS */) val = sock.ip_tos_;
        else if (option == 10 /* IP_MULTICAST_TTL */) val = sock.ip_mcast_ttl_;
        else if (option == 11 /* IP_MULTICAST_LOOP */) val = sock.ip_mcast_loop_;
        else if (option == 20 /* IP_RECVIF */) val = sock.ip_recvif_;
        else if (option == 24 /* IP_RECVTTL */) val = sock.ip_recvttl_;
        else if (option == 26 /* IP_PKTINFO */) val = sock.ip_pktinfo_;
        else if (option == 28 /* IP_DONTFRAG */) val = sock.ip_dontfrag_;
        else { result.error = kDarwinErrnoEnoprotoopt; return result; }
        result.option_value = encode_u32(val);
        if (result.option_value.size() > max_len) result.option_value.resize(max_len);
        return result;
    }
    if (level == kDarwinIpprotoIpv6) {
        if (option == 125 /* IPV6_BOUND_IF */ || option == 4 /* IPV6_UNICAST_HOPS */ ||
            option == 10 /* IPV6_MULTICAST_HOPS */ || option == 11 /* IPV6_MULTICAST_LOOP */ ||
            option == 35 /* IPV6_RECVTCLASS */ || option == 36 /* IPV6_TCLASS */ ||
            option == 37 /* IPV6_RECVHOPLIMIT */ || option == 61 /* IPV6_RECVPKTINFO */ ||
            option == 62 /* IPV6_DONTFRAG */) {
            std::uint32_t val = 0U;
            if (option == 125) val = sock.bound_if_;
            else if (option == 4 || option == 10) val = sock.ipv6_hops_;
            else if (option == 11) val = sock.ip_mcast_loop_;
            else if (option == 35) val = sock.ipv6_recvtclass_;
            else if (option == 36) val = sock.ipv6_tclass_;
            else if (option == 37) val = sock.ipv6_recvhoplimit_;
            else if (option == 61) val = sock.ipv6_pktinfo_;
            else if (option == 62) val = sock.ipv6_dontfrag_;
            result.option_value = encode_u32(val);
            if (result.option_value.size() > max_len) result.option_value.resize(max_len);
            return result;
        }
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
            change.filter == kDarwinEvfiltAio ||
            change.filter == kDarwinEvfiltTimer || change.filter == kDarwinEvfiltFs ||
            change.filter == kDarwinEvfiltUser || change.filter == kDarwinEvfiltVm ||
            change.filter == kDarwinEvfiltSignal || change.filter == kDarwinEvfiltVnode ||
            change.filter == kDarwinEvfiltProc || change.filter == kDarwinEvfiltSock ||
            change.filter == kDarwinEvfiltMemorystatus || change.filter == kDarwinEvfiltExcept;
        if (!supported_filter) {
            emit_receipt_or_error(change, kDarwinErrnoEinval);
            continue;
        }
        if (change.filter == kDarwinEvfiltAio && (change.flags & kDarwinEvFlag0) == 0U) {
            // XNU kern_aio.c filt_aioattach: userspace may not attach EVFILT_AIO directly.
            emit_receipt_or_error(change, kDarwinErrnoEperm);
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
                change.filter == kDarwinEvfiltVnode || change.filter == kDarwinEvfiltSock ||
                change.filter == kDarwinEvfiltExcept) {
                if (change.ident > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max())) {
                    emit_receipt_or_error(change, kDarwinErrnoEbadf);
                    continue;
                }
                if (bridge.query_readiness) {
                    DarwinHostServices::HostPollQuery q{};
                    q.fd = static_cast<std::int32_t>(change.ident);
                    q.events = change.filter == kDarwinEvfiltRead
                        ? kDarwinPollIn
                        : (change.filter == kDarwinEvfiltWrite ? kDarwinPollOut : static_cast<std::int16_t>(kDarwinPollIn | kDarwinPollOut));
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
            if (change.filter == kDarwinEvfiltProc) {
                if (change.ident == 0 || change.ident > UINT32_MAX ||
                    !bridge.peek_child_exit || !bridge.peek_child_exit(static_cast<std::uint32_t>(change.ident))) {
                    emit_receipt_or_error(change, kDarwinErrnoEsrch);
                    continue;
                }
            }
            const bool newly_added = (it == kq.filters_.end());
            if (newly_added) {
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
            it->flags = static_cast<std::uint16_t>(change.flags & ~kDarwinEvFlag0);
            if (change.filter == kDarwinEvfiltAio) {
                it->flags |= kDarwinEvClear | kDarwinEvOneshot;
            }
            it->fflags = change.fflags;
            it->data = change.data;
            it->udata = change.udata;
            it->ext = change.ext;
            it->enabled = (change.flags & kDarwinEvDisable) == 0U;
            it->clear_armed = true;
            if (change.filter == kDarwinEvfiltVnode && newly_added) {
                it->pending_vnode_notes = 0U;
                it->vnode_seq = bridge.query_vnode_events
                    ? bridge.query_vnode_events(static_cast<std::int32_t>(change.ident), 0ULL).latest_seq
                    : 0ULL;
            }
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
        } else if (f.filter == kDarwinEvfiltSock) {
            if (bridge.query_readiness) {
                DarwinHostServices::HostPollQuery q{};
                q.fd = static_cast<std::int32_t>(f.ident);
                q.events = static_cast<std::int16_t>(kDarwinPollIn | kDarwinPollOut);
                std::array<DarwinHostServices::HostPollQuery, 1> arr{q};
                (void)bridge.query_readiness(arr);
                if (arr[0].is_host_socket) result.has_host_socket_filters = true;
                if (arr[0].revents & kDarwinPollNval) {
                    if (!peek_only) to_delete.push_back(idx);
                    continue;
                }
                const std::uint32_t matched = arr[0].sock_notes & f.fflags;
                const std::uint32_t newly_ready = matched & ~(f.user_fflags & kDarwinEvfiltSockLevelMask);
                if (newly_ready != 0U || arr[0].sock_error != 0U) {
                    ready = true;
                    out.fflags = newly_ready;
                    if (arr[0].sock_error != 0U) {
                        out.flags |= kDarwinEvEof;
                        out.data = static_cast<std::int64_t>(arr[0].sock_error);
                    } else {
                        std::uint32_t sstate = 0U;
                        if (arr[0].sock_notes & kDarwinNoteConnected) sstate |= kDarwinSockevConnected;
                        if (arr[0].sock_notes & kDarwinNoteDisconnected) sstate |= kDarwinSockevDisconnected;
                        out.data = static_cast<std::int64_t>(sstate);
                    }
                    if (!peek_only) f.user_fflags |= (newly_ready & kDarwinEvfiltSockLevelMask);
                }
            }
        } else if (f.filter == kDarwinEvfiltAio) {
            ready = true;
            out.fflags = f.fflags;
            out.data = 0;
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
        } else if (f.filter == kDarwinEvfiltVnode) {
            if (bridge.query_vnode_events) {
                const auto vres = bridge.query_vnode_events(static_cast<std::int32_t>(f.ident), f.vnode_seq);
                if (vres.closed || !vres) {
                    if (!peek_only) to_delete.push_back(idx);
                    continue;
                }
                const std::uint32_t combined = f.pending_vnode_notes | vres.notes;
                const std::uint32_t matched = combined & f.fflags;
                if (matched != 0U) {
                    ready = true;
                    out.fflags = matched;
                    out.data = 0;
                    if (!peek_only) {
                        f.vnode_seq = vres.latest_seq;
                        f.pending_vnode_notes = (f.flags & kDarwinEvClear) ? 0U : combined;
                    }
                } else if (!peek_only && vres.latest_seq > f.vnode_seq) {
                    f.vnode_seq = vres.latest_seq;
                }
            }
        } else if (f.filter == kDarwinEvfiltProc) {
            if (bridge.peek_child_exit) {
                const auto exited = bridge.peek_child_exit(static_cast<std::uint32_t>(f.ident));
                if (exited) {
                    ready = true;
                    out.flags |= kDarwinEvEof | kDarwinEvOneshot;
                    out.fflags = kDarwinNoteExit | (f.fflags & kDarwinNoteExitStatus);
                    out.data = (f.fflags & kDarwinNoteExitStatus)
                        ? static_cast<std::int64_t>(static_cast<std::uint32_t>(exited.wait_status))
                        : 0;
                    if (!peek_only) to_delete.push_back(idx);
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

