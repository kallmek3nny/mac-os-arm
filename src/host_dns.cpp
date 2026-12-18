#include "macosarm/host_dns.hpp"

#include "macosarm/mach_bootstrap.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace macosarm {
namespace {

constexpr std::uint32_t kMdnsIpcVersion = 1U;
constexpr std::size_t kMdnsIpcHeaderSize = 28U;

// Apple mDNSResponder IPC request opcodes (dnssd_ipc.h).
constexpr std::uint32_t kMdnsOpConnection = 1U;
constexpr std::uint32_t kMdnsOpQuery = 8U;
constexpr std::uint32_t kMdnsOpAddrInfo = 15U;
constexpr std::uint32_t kMdnsOpCancel = 63U;

// Apple mDNSResponder IPC reply opcodes.
constexpr std::uint32_t kMdnsReplyOpQuery = 0x47U;
constexpr std::uint32_t kMdnsReplyOpAddrInfo = 0x4bU;

// DNSServiceErrorType constants.
constexpr std::int32_t kDnsErrNoError = 0;
constexpr std::int32_t kDnsErrUnsupported = -65544;
constexpr std::int32_t kDnsErrNoSuchRecord = -65554;

// DNSServiceFlags constants.
constexpr std::uint32_t kDnsFlagMoreComing = 0x1U;
constexpr std::uint32_t kDnsFlagAdd = 0x2U;

// DNS record types / classes.
constexpr std::uint16_t kDnsTypeA = 1U;
constexpr std::uint16_t kDnsTypePtr = 12U;
constexpr std::uint16_t kDnsTypeAaaa = 28U;
constexpr std::uint16_t kDnsClassIn = 1U;

// DNSServiceProtocol flags.
constexpr std::uint32_t kDnsProtoIpv4 = 0x1U;
constexpr std::uint32_t kDnsProtoIpv6 = 0x2U;

void ensure_host_dns_network_init() noexcept {
#if defined(_WIN32)
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA wsa{};
        (void)::WSAStartup(MAKEWORD(2, 2), &wsa);
    });
#endif
}

[[nodiscard]] std::uint32_t read_u32_be(std::span<const std::byte> data, std::size_t off) noexcept {
    return (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off])) << 24U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 1U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 2U])) << 8U) |
           static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 3U]));
}

[[nodiscard]] std::uint16_t read_u16_be(std::span<const std::byte> data, std::size_t off) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off])) << 8U) |
        static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 1U])));
}

[[nodiscard]] std::uint32_t read_u32_le(std::span<const std::byte> data, std::size_t off) noexcept {
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off])) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 1U])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 2U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 3U])) << 24U);
}

void append_u16_be(std::vector<std::byte>& out, std::uint16_t v) {
    out.push_back(static_cast<std::byte>((v >> 8U) & 0xffU));
    out.push_back(static_cast<std::byte>(v & 0xffU));
}

void append_u32_be(std::vector<std::byte>& out, std::uint32_t v) {
    out.push_back(static_cast<std::byte>((v >> 24U) & 0xffU));
    out.push_back(static_cast<std::byte>((v >> 16U) & 0xffU));
    out.push_back(static_cast<std::byte>((v >> 8U) & 0xffU));
    out.push_back(static_cast<std::byte>(v & 0xffU));
}

void append_cstring(std::vector<std::byte>& out, std::string_view s) {
    for (char c : s) {
        out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    }
    out.push_back(std::byte{0});
}

[[nodiscard]] std::string normalize_hostname(std::string_view raw) {
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) raw.remove_prefix(1U);
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back()))) raw.remove_suffix(1U);
    while (!raw.empty() && raw.back() == '.') raw.remove_suffix(1U);
    std::string out;
    out.reserve(raw.size());
    for (char c : raw) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

[[nodiscard]] std::string with_trailing_dot(std::string_view host) {
    std::string out(host);
    if (!out.empty() && out.back() != '.') out.push_back('.');
    return out;
}

[[nodiscard]] std::optional<std::array<std::uint8_t, 4>> parse_ipv4(std::string_view text) noexcept {
    if (text.empty() || text.size() >= 64U) return std::nullopt;
    std::string z(text);
    std::array<std::uint8_t, 4> addr{};
    if (::inet_pton(AF_INET, z.c_str(), addr.data()) == 1) {
        return addr;
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<std::array<std::uint8_t, 16>> parse_ipv6(std::string_view text) noexcept {
    if (text.empty() || text.size() >= 128U) return std::nullopt;
    // Strip optional zone ID (%lo0) before inet_pton.
    const auto pct = text.find('%');
    std::string z(pct == std::string_view::npos ? text : text.substr(0U, pct));
    std::array<std::uint8_t, 16> addr{};
    if (::inet_pton(AF_INET6, z.c_str(), addr.data()) == 1) {
        return addr;
    }
    return std::nullopt;
}

template <std::size_t N>
void push_unique(std::vector<std::array<std::uint8_t, N>>& vec, const std::array<std::uint8_t, N>& val) {
    if (std::find(vec.begin(), vec.end(), val) == vec.end()) {
        vec.push_back(val);
    }
}

void merge_host_entry(
    std::vector<HostDnsEntry>& entries,
    std::string_view name,
    const std::optional<std::array<std::uint8_t, 4>>& v4,
    const std::optional<std::array<std::uint8_t, 16>>& v6) {
    std::string norm = normalize_hostname(name);
    if (norm.empty()) return;
    for (auto& existing : entries) {
        if (existing.hostname == norm) {
            if (v4) push_unique(existing.ipv4, *v4);
            if (v6) push_unique(existing.ipv6, *v6);
            return;
        }
    }
    HostDnsEntry entry{};
    entry.hostname = std::move(norm);
    if (v4) entry.ipv4.push_back(*v4);
    if (v6) entry.ipv6.push_back(*v6);
    entries.push_back(std::move(entry));
}

[[nodiscard]] std::vector<HostDnsEntry> collect_local_entries(const HostDnsConfig& config) {
    std::vector<HostDnsEntry> all;
    // 1. Static entries configured by caller/tests take highest priority.
    for (const auto& entry : config.static_entries) {
        const std::string norm = normalize_hostname(entry.hostname);
        if (norm.empty()) continue;
        for (const auto& v4 : entry.ipv4) merge_host_entry(all, norm, v4, std::nullopt);
        for (const auto& v6 : entry.ipv6) merge_host_entry(all, norm, std::nullopt, v6);
    }
    // 2. Guest /etc/hosts (if readable).
    if (config.read_etc_hosts) {
        const std::string hosts_text = config.read_etc_hosts();
        if (!hosts_text.empty()) {
            for (const auto& entry : parse_etc_hosts(hosts_text)) {
                for (const auto& v4 : entry.ipv4) merge_host_entry(all, entry.hostname, v4, std::nullopt);
                for (const auto& v6 : entry.ipv6) merge_host_entry(all, entry.hostname, std::nullopt, v6);
            }
        }
    }
    // 3. Built-in loopback defaults (always present even without /etc/hosts).
    const std::array<std::uint8_t, 4> lo4{127, 0, 0, 1};
    const std::array<std::uint8_t, 16> lo6{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const std::array<std::uint8_t, 4> bcast4{255, 255, 255, 255};
    merge_host_entry(all, "localhost", lo4, lo6);
    merge_host_entry(all, "localhost.localdomain", lo4, lo6);
    merge_host_entry(all, "ip6-localhost", std::nullopt, lo6);
    merge_host_entry(all, "ip6-loopback", std::nullopt, lo6);
    merge_host_entry(all, "broadcasthost", bcast4, std::nullopt);
    return all;
}

[[nodiscard]] std::vector<std::byte> encode_dns_wire_name(std::string_view domain) {
    std::vector<std::byte> out;
    std::size_t pos = 0U;
    while (pos < domain.size()) {
        const std::size_t dot = domain.find('.', pos);
        const std::size_t end = (dot == std::string_view::npos) ? domain.size() : dot;
        const std::size_t len = end - pos;
        if (len > 0U && len <= 63U) {
            out.push_back(static_cast<std::byte>(len));
            for (std::size_t i = pos; i < end; ++i) {
                out.push_back(static_cast<std::byte>(static_cast<unsigned char>(domain[i])));
            }
        }
        if (dot == std::string_view::npos) break;
        pos = dot + 1U;
    }
    out.push_back(std::byte{0});
    return out;
}

// Parse "<d>.<c>.<b>.<a>.in-addr.arpa" -> {a, b, c, d}.
[[nodiscard]] std::optional<std::array<std::uint8_t, 4>> parse_in_addr_arpa(std::string_view norm) noexcept {
    constexpr std::string_view kSuffix = ".in-addr.arpa";
    if (norm.size() <= kSuffix.size() || !norm.ends_with(kSuffix)) return std::nullopt;
    std::string_view prefix = norm.substr(0U, norm.size() - kSuffix.size());
    std::array<std::uint8_t, 4> rev{};
    std::size_t idx = 0U;
    std::size_t pos = 0U;
    while (pos < prefix.size() && idx < 4U) {
        const std::size_t dot = prefix.find('.', pos);
        const std::size_t end = (dot == std::string_view::npos) ? prefix.size() : dot;
        if (end == pos || end - pos > 3U) return std::nullopt;
        unsigned val = 0U;
        for (std::size_t i = pos; i < end; ++i) {
            const char c = prefix[i];
            if (c < '0' || c > '9') return std::nullopt;
            val = val * 10U + static_cast<unsigned>(c - '0');
        }
        if (val > 255U) return std::nullopt;
        rev[3U - idx] = static_cast<std::uint8_t>(val);
        ++idx;
        if (dot == std::string_view::npos) break;
        pos = dot + 1U;
    }
    if (idx != 4U) return std::nullopt;
    return rev;
}

// Parse 32 hex nibbles "<n31>.<n30>...<n0>.ip6.arpa" -> 16-byte IPv6 address.
[[nodiscard]] std::optional<std::array<std::uint8_t, 16>> parse_ip6_arpa(std::string_view norm) noexcept {
    constexpr std::string_view kSuffix = ".ip6.arpa";
    if (norm.size() <= kSuffix.size() || !norm.ends_with(kSuffix)) return std::nullopt;
    std::string_view prefix = norm.substr(0U, norm.size() - kSuffix.size());
    std::array<std::uint8_t, 32> nibbles{};
    std::size_t count = 0U;
    std::size_t pos = 0U;
    while (pos < prefix.size() && count < 32U) {
        const std::size_t dot = prefix.find('.', pos);
        const std::size_t end = (dot == std::string_view::npos) ? prefix.size() : dot;
        if (end - pos != 1U) return std::nullopt;
        const char c = prefix[pos];
        std::uint8_t v = 0U;
        if (c >= '0' && c <= '9') v = static_cast<std::uint8_t>(c - '0');
        else if (c >= 'a' && c <= 'f') v = static_cast<std::uint8_t>(10 + (c - 'a'));
        else return std::nullopt;
        nibbles[31U - count] = v;
        ++count;
        if (dot == std::string_view::npos) break;
        pos = dot + 1U;
    }
    if (count != 32U) return std::nullopt;
    std::array<std::uint8_t, 16> out{};
    for (std::size_t i = 0U; i < 16U; ++i) {
        out[i] = static_cast<std::uint8_t>((nibbles[i * 2U] << 4U) | nibbles[i * 2U + 1U]);
    }
    return out;
}

// ---------- Transport 1: /var/run/mDNSResponder AF_UNIX SOCK_STREAM ----------

class MdnsUnixConnection final : public VirtualUnixConnection {
public:
    explicit MdnsUnixConnection(std::shared_ptr<HostDnsConfig> config) noexcept
        : config_(std::move(config)) {}

    void on_client_data(
        std::span<const std::byte> data,
        std::span<const std::shared_ptr<GuestIoObject>> passed_io,
        GuestIoEngine& engine,
        const std::function<void(std::span<const std::byte>)>& write_reply) override {
        if (!data.empty()) {
            recv_buf_.insert(recv_buf_.end(), data.begin(), data.end());
        }
        if (!passed_io.empty()) {
            pending_err_fd_ = passed_io.front();
        }
        while (recv_buf_.size() >= kMdnsIpcHeaderSize) {
            const std::span<const std::byte> span{recv_buf_.data(), recv_buf_.size()};
            const std::uint32_t version = read_u32_be(span, 0U);
            const std::uint32_t datalen = read_u32_be(span, 4U);
            const std::uint32_t op = read_u32_be(span, 12U);
            if (version != kMdnsIpcVersion || datalen > 1024U * 1024U) {
                recv_buf_.clear();
                pending_err_fd_.reset();
                return;
            }
            const std::size_t frame_size = kMdnsIpcHeaderSize + static_cast<std::size_t>(datalen);
            if (recv_buf_.size() < frame_size) {
                break; // Wait for remaining payload bytes (and trailing SCM_RIGHTS byte).
            }

            std::array<std::byte, 8> client_ctx{};
            std::copy_n(recv_buf_.begin() + 16, 8, client_ctx.begin());
            const std::uint32_t reg_index = read_u32_be(span, 24U);
            std::vector<std::byte> payload(
                recv_buf_.begin() + static_cast<std::ptrdiff_t>(kMdnsIpcHeaderSize),
                recv_buf_.begin() + static_cast<std::ptrdiff_t>(frame_size));
            recv_buf_.erase(recv_buf_.begin(), recv_buf_.begin() + static_cast<std::ptrdiff_t>(frame_size));

            std::shared_ptr<GuestIoObject> err_fd = std::move(pending_err_fd_);
            pending_err_fd_.reset();
            handle_frame(op, client_ctx, reg_index, payload, err_fd, engine, write_reply);
        }
    }

private:
    static void send_status(
        std::int32_t err,
        const std::shared_ptr<GuestIoObject>& err_fd,
        GuestIoEngine& engine,
        const std::function<void(std::span<const std::byte>)>& write_reply) {
        std::vector<std::byte> status;
        status.reserve(4U);
        append_u32_be(status, static_cast<std::uint32_t>(err));
        if (err_fd) {
            (void)engine.write(*err_fd, status);
        } else {
            write_reply(status);
        }
    }

    static std::vector<std::byte> build_reply_frame(
        std::uint32_t reply_op,
        const std::array<std::byte, 8>& client_ctx,
        std::uint32_t reg_index,
        std::uint32_t flags,
        std::uint32_t ifindex,
        std::int32_t error_code,
        std::string_view fullname,
        std::uint16_t rrtype,
        std::uint16_t rrclass,
        std::span<const std::byte> rdata,
        std::uint32_t ttl) {
        std::vector<std::byte> body;
        body.reserve(32U + fullname.size() + rdata.size());
        append_u32_be(body, flags);
        append_u32_be(body, ifindex);
        append_u32_be(body, static_cast<std::uint32_t>(error_code));
        append_cstring(body, fullname);
        append_u16_be(body, rrtype);
        append_u16_be(body, rrclass);
        append_u16_be(body, static_cast<std::uint16_t>(rdata.size()));
        body.insert(body.end(), rdata.begin(), rdata.end());
        append_u32_be(body, ttl);

        std::vector<std::byte> frame;
        frame.reserve(kMdnsIpcHeaderSize + body.size());
        append_u32_be(frame, kMdnsIpcVersion);
        append_u32_be(frame, static_cast<std::uint32_t>(body.size()));
        append_u32_be(frame, 0U); // ipc_flags
        append_u32_be(frame, reply_op);
        frame.insert(frame.end(), client_ctx.begin(), client_ctx.end());
        append_u32_be(frame, reg_index);
        frame.insert(frame.end(), body.begin(), body.end());
        return frame;
    }

    static bool skip_cstring(std::span<const std::byte> data, std::size_t& off, std::string& out) {
        const std::size_t start = off;
        while (off < data.size() && data[off] != std::byte{0}) ++off;
        if (off >= data.size()) return false;
        out.assign(reinterpret_cast<const char*>(data.data() + start), off - start);
        ++off; // consume NUL
        return true;
    }

    void handle_frame(
        std::uint32_t op,
        const std::array<std::byte, 8>& client_ctx,
        std::uint32_t reg_index,
        std::span<const std::byte> payload,
        const std::shared_ptr<GuestIoObject>& err_fd,
        GuestIoEngine& engine,
        const std::function<void(std::span<const std::byte>)>& write_reply) {
        if (op == kMdnsOpCancel) {
            // cancel_request expects no status or reply.
            return;
        }
        if (op == kMdnsOpConnection) {
            send_status(kDnsErrNoError, err_fd, engine, write_reply);
            return;
        }

        std::size_t off = 0U;
        // On a shared connection (subordinate op passed with SCM_RIGHTS errsd),
        // create_hdr prepends a NUL-terminated reg_name C-string (usually "").
        if (err_fd) {
            std::string reg_name;
            if (!skip_cstring(payload, off, reg_name)) {
                send_status(kDnsErrUnsupported, err_fd, engine, write_reply);
                return;
            }
        }

        const HostDnsConfig empty_cfg{};
        const HostDnsConfig& cfg = config_ ? *config_ : empty_cfg;

        if (op == kMdnsOpQuery) {
            if (payload.size() - off < 8U) {
                send_status(kDnsErrUnsupported, err_fd, engine, write_reply);
                return;
            }
            const std::uint32_t req_flags = read_u32_be(payload, off);
            (void)req_flags;
            const std::uint32_t ifindex = read_u32_be(payload, off + 4U);
            off += 8U;
            std::string fullname;
            if (!skip_cstring(payload, off, fullname) || payload.size() - off < 4U) {
                send_status(kDnsErrUnsupported, err_fd, engine, write_reply);
                return;
            }
            const std::uint16_t rrtype = read_u16_be(payload, off);
            const std::uint16_t rrclass = read_u16_be(payload, off + 2U);

            send_status(kDnsErrNoError, err_fd, engine, write_reply);

            const std::uint32_t reply_if = ifindex ? ifindex : 1U;
            if (rrclass == kDnsClassIn && (rrtype == kDnsTypeA || rrtype == kDnsTypeAaaa)) {
                const bool want_v4 = (rrtype == kDnsTypeA);
                const bool want_v6 = (rrtype == kDnsTypeAaaa);
                const auto res = resolve_host_dns(fullname, want_v4, want_v6, cfg);
                const std::string reply_name =
                    res.canonical_name.empty() ? with_trailing_dot(fullname) : res.canonical_name;
                if (want_v4 && !res.ipv4.empty()) {
                    for (std::size_t i = 0U; i < res.ipv4.size(); ++i) {
                        const std::uint32_t fl =
                            kDnsFlagAdd | ((i + 1U < res.ipv4.size()) ? kDnsFlagMoreComing : 0U);
                        const auto rdata = std::as_bytes(std::span<const std::uint8_t, 4>{res.ipv4[i]});
                        auto frame = build_reply_frame(
                            kMdnsReplyOpQuery, client_ctx, reg_index, fl, reply_if, kDnsErrNoError,
                            reply_name, kDnsTypeA, kDnsClassIn, rdata, 120U);
                        write_reply(frame);
                    }
                    return;
                }
                if (want_v6 && !res.ipv6.empty()) {
                    for (std::size_t i = 0U; i < res.ipv6.size(); ++i) {
                        const std::uint32_t fl =
                            kDnsFlagAdd | ((i + 1U < res.ipv6.size()) ? kDnsFlagMoreComing : 0U);
                        const auto rdata = std::as_bytes(std::span<const std::uint8_t, 16>{res.ipv6[i]});
                        auto frame = build_reply_frame(
                            kMdnsReplyOpQuery, client_ctx, reg_index, fl, reply_if, kDnsErrNoError,
                            reply_name, kDnsTypeAaaa, kDnsClassIn, rdata, 120U);
                        write_reply(frame);
                    }
                    return;
                }
                auto neg = build_reply_frame(
                    kMdnsReplyOpQuery, client_ctx, reg_index, kDnsFlagAdd, reply_if, kDnsErrNoSuchRecord,
                    reply_name, rrtype, kDnsClassIn, {}, 0U);
                write_reply(neg);
                return;
            }

            if (rrclass == kDnsClassIn && rrtype == kDnsTypePtr) {
                const std::string target = resolve_host_dns_ptr(fullname, cfg);
                if (!target.empty()) {
                    const auto wire = encode_dns_wire_name(target);
                    auto frame = build_reply_frame(
                        kMdnsReplyOpQuery, client_ctx, reg_index, kDnsFlagAdd, reply_if, kDnsErrNoError,
                        with_trailing_dot(fullname), kDnsTypePtr, kDnsClassIn, wire, 120U);
                    write_reply(frame);
                    return;
                }
            }

            auto neg = build_reply_frame(
                kMdnsReplyOpQuery, client_ctx, reg_index, kDnsFlagAdd, reply_if, kDnsErrNoSuchRecord,
                with_trailing_dot(fullname), rrtype, rrclass, {}, 0U);
            write_reply(neg);
            return;
        }

        if (op == kMdnsOpAddrInfo) {
            if (payload.size() - off < 12U) {
                send_status(kDnsErrUnsupported, err_fd, engine, write_reply);
                return;
            }
            const std::uint32_t req_flags = read_u32_be(payload, off);
            (void)req_flags;
            const std::uint32_t ifindex = read_u32_be(payload, off + 4U);
            const std::uint32_t proto = read_u32_be(payload, off + 8U);
            off += 12U;
            std::string hostname;
            if (!skip_cstring(payload, off, hostname)) {
                send_status(kDnsErrUnsupported, err_fd, engine, write_reply);
                return;
            }

            send_status(kDnsErrNoError, err_fd, engine, write_reply);

            const bool want_v4 = (proto == 0U) || ((proto & kDnsProtoIpv4) != 0U);
            const bool want_v6 = (proto == 0U) || ((proto & kDnsProtoIpv6) != 0U);
            const auto res = resolve_host_dns(hostname, want_v4, want_v6, cfg);
            const std::string reply_name =
                res.canonical_name.empty() ? with_trailing_dot(hostname) : res.canonical_name;
            const std::uint32_t reply_if = ifindex ? ifindex : 1U;

            const std::size_t total = (want_v4 ? res.ipv4.size() : 0U) + (want_v6 ? res.ipv6.size() : 0U);
            if (total == 0U) {
                auto neg = build_reply_frame(
                    kMdnsReplyOpAddrInfo, client_ctx, reg_index, 0U, reply_if, kDnsErrNoSuchRecord,
                    reply_name, want_v4 ? kDnsTypeA : kDnsTypeAaaa, kDnsClassIn, {}, 0U);
                write_reply(neg);
                return;
            }

            std::size_t emitted = 0U;
            if (want_v4) {
                for (const auto& ip4 : res.ipv4) {
                    ++emitted;
                    const std::uint32_t fl = kDnsFlagAdd | ((emitted < total) ? kDnsFlagMoreComing : 0U);
                    const auto rdata = std::as_bytes(std::span<const std::uint8_t, 4>{ip4});
                    auto frame = build_reply_frame(
                        kMdnsReplyOpAddrInfo, client_ctx, reg_index, fl, reply_if, kDnsErrNoError,
                        reply_name, kDnsTypeA, kDnsClassIn, rdata, 120U);
                    write_reply(frame);
                }
            }
            if (want_v6) {
                for (const auto& ip6 : res.ipv6) {
                    ++emitted;
                    const std::uint32_t fl = kDnsFlagAdd | ((emitted < total) ? kDnsFlagMoreComing : 0U);
                    const auto rdata = std::as_bytes(std::span<const std::uint8_t, 16>{ip6});
                    auto frame = build_reply_frame(
                        kMdnsReplyOpAddrInfo, client_ctx, reg_index, fl, reply_if, kDnsErrNoError,
                        reply_name, kDnsTypeAaaa, kDnsClassIn, rdata, 120U);
                    write_reply(frame);
                }
            }
            return;
        }

        send_status(kDnsErrUnsupported, err_fd, engine, write_reply);
    }

    std::shared_ptr<HostDnsConfig> config_;
    std::vector<std::byte> recv_buf_;
    std::shared_ptr<GuestIoObject> pending_err_fd_;
};

// ---------- Transport 2: com.apple.dnssd.service Mach XPC ----------

struct DnssdXpcConnection {
    std::shared_ptr<HostDnsConfig> config;
    std::uint32_t client_notify_port{};

    static XpcValue make_i64(std::int64_t v) {
        XpcValue x{XpcValue::Kind::int64};
        x.int64_value = v;
        return x;
    }

    static XpcValue make_u64(std::uint64_t v) {
        XpcValue x{XpcValue::Kind::uint64};
        x.uint64_value = v;
        return x;
    }

    static XpcValue make_str(std::string s) {
        XpcValue x{XpcValue::Kind::string};
        x.string_value = std::move(s);
        return x;
    }

    static XpcValue make_data(std::span<const std::byte> bytes) {
        XpcValue x{XpcValue::Kind::data};
        x.data_value.assign(bytes.begin(), bytes.end());
        return x;
    }

    static XpcValue make_result_entry(
        const std::string& rname,
        std::span<const std::byte> rdata,
        std::int32_t error_code,
        std::uint32_t flags,
        std::uint32_t ifindex,
        std::uint16_t rtype) {
        auto d = std::make_shared<XpcDictionary>();
        d->entries.push_back({"rname", make_str(rname)});
        d->entries.push_back({"rdata", make_data(rdata)});
        d->entries.push_back({"error", make_i64(error_code)});
        d->entries.push_back({"flags", make_u64(flags)});
        d->entries.push_back({"interface_index", make_u64(ifindex)});
        d->entries.push_back({"rtype", make_u64(rtype)});
        d->entries.push_back({"rprotocol", make_u64(1ULL)});
        XpcValue v{XpcValue::Kind::dictionary};
        v.dict_value = std::move(d);
        return v;
    }

    std::uint32_t handle(MachContext& context, const HostMachRequest& req) {
        const auto body_off = mach_inline_body_offset(req.bytes, req.complex);
        std::optional<XpcDictionary> dict;
        if (body_off && *body_off < req.bytes.size()) {
            dict = parse_xpc_dictionary(req.bytes.subspan(*body_off));
        }

        XpcDictionary reply_dict{};
        reply_dict.entries.push_back({"error", make_i64(0)});

        if (!dict) {
            if (req.reply_port != 0U) {
                auto reply = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, reply_dict);
                (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
            }
            return kMachMsgSuccess;
        }

        const std::string_view command = dict->get_string("command").value_or("");
        if (req.reply_port != 0U) {
            auto reply = build_xpc_mach_message(req.reply_port, kXpcMessageIdReply, reply_dict);
            (void)context.enqueue_host_reply(req.reply_port, std::move(reply), 1U);
        }

        if (command == "getaddrinfo" && client_notify_port != 0U && context.is_receive_port(client_notify_port)) {
            std::uint64_t req_id = dict->get_uint64("id").value_or(0ULL);
            if (req_id == 0ULL) {
                if (const auto i64 = dict->get_int64("id")) req_id = static_cast<std::uint64_t>(*i64);
            }
            std::string hostname;
            std::uint64_t protocols = 0ULL;
            std::uint64_t ifindex = 0ULL;
            if (const auto* pval = dict->find("params");
                pval && pval->kind == XpcValue::Kind::dictionary && pval->dict_value) {
                if (const auto h = pval->dict_value->get_string("hostname")) hostname = std::string(*h);
                if (const auto pr = pval->dict_value->get_uint64("protocols")) protocols = *pr;
                else if (const auto pri = pval->dict_value->get_int64("protocols")) protocols = static_cast<std::uint64_t>(*pri);
                if (const auto ifx = pval->dict_value->get_uint64("interface_index")) ifindex = *ifx;
                else if (const auto ifxi = pval->dict_value->get_int64("interface_index")) ifindex = static_cast<std::uint64_t>(*ifxi);
            }

            const bool want_v4 = (protocols == 0ULL) || ((protocols & kDnsProtoIpv4) != 0ULL);
            const bool want_v6 = (protocols == 0ULL) || ((protocols & kDnsProtoIpv6) != 0ULL);
            const HostDnsConfig empty_cfg{};
            const HostDnsConfig& cfg = config ? *config : empty_cfg;
            const auto res = resolve_host_dns(hostname, want_v4, want_v6, cfg);
            const std::string rname =
                res.canonical_name.empty() ? with_trailing_dot(hostname) : res.canonical_name;
            const std::uint32_t out_if = ifindex != 0ULL ? static_cast<std::uint32_t>(ifindex) : 1U;

            XpcValue results_arr{XpcValue::Kind::array};
            if (want_v4) {
                if (!res.ipv4.empty()) {
                    for (const auto& ip4 : res.ipv4) {
                        const auto rdata = std::as_bytes(std::span<const std::uint8_t, 4>{ip4});
                        results_arr.array_value.push_back(
                            make_result_entry(rname, rdata, kDnsErrNoError, kDnsFlagAdd, out_if, kDnsTypeA));
                    }
                } else {
                    results_arr.array_value.push_back(
                        make_result_entry(rname, {}, kDnsErrNoSuchRecord, 0U, 0U, kDnsTypeA));
                }
            }
            if (want_v6) {
                if (!res.ipv6.empty()) {
                    for (const auto& ip6 : res.ipv6) {
                        const auto rdata = std::as_bytes(std::span<const std::uint8_t, 16>{ip6});
                        results_arr.array_value.push_back(
                            make_result_entry(rname, rdata, kDnsErrNoError, kDnsFlagAdd, out_if, kDnsTypeAaaa));
                    }
                } else {
                    results_arr.array_value.push_back(
                        make_result_entry(rname, {}, kDnsErrNoSuchRecord, 0U, 0U, kDnsTypeAaaa));
                }
            }

            XpcDictionary event_dict{};
            event_dict.entries.push_back({"id", make_u64(req_id)});
            event_dict.entries.push_back({"results", std::move(results_arr)});
            auto push = build_xpc_mach_message(client_notify_port, kXpcMessageIdRequest, event_dict);
            (void)context.enqueue_host_reply(client_notify_port, std::move(push), 1U);
        }

        return kMachMsgSuccess;
    }
};

} // namespace

std::vector<HostDnsEntry> parse_etc_hosts(std::string_view text) {
    std::vector<HostDnsEntry> entries;
    std::size_t pos = 0U;
    while (pos < text.size()) {
        const std::size_t nl = text.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? text.size() : nl + 1U;

        if (const auto hash = line.find('#'); hash != std::string_view::npos) {
            line = line.substr(0U, hash);
        }
        std::vector<std::string_view> tokens;
        std::size_t i = 0U;
        while (i < line.size()) {
            while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i]))) ++i;
            const std::size_t start = i;
            while (i < line.size() && !std::isspace(static_cast<unsigned char>(line[i]))) ++i;
            if (i > start) tokens.push_back(line.substr(start, i - start));
        }
        if (tokens.size() < 2U) continue;
        const auto v4 = parse_ipv4(tokens[0]);
        const auto v6 = v4 ? std::nullopt : parse_ipv6(tokens[0]);
        if (!v4 && !v6) continue;
        for (std::size_t t = 1U; t < tokens.size(); ++t) {
            merge_host_entry(entries, tokens[t], v4, v6);
        }
    }
    return entries;
}

HostDnsResolution resolve_host_dns(
    std::string_view hostname,
    bool want_v4,
    bool want_v6,
    const HostDnsConfig& config) {
    HostDnsResolution out{};
    const std::string norm = normalize_hostname(hostname);
    if (norm.empty()) return out;
    out.canonical_name = with_trailing_dot(norm);

    if (const auto v4 = parse_ipv4(norm)) {
        if (want_v4) out.ipv4.push_back(*v4);
        return out;
    }
    if (const auto v6 = parse_ipv6(norm)) {
        if (want_v6) out.ipv6.push_back(*v6);
        return out;
    }

    const auto local = collect_local_entries(config);
    for (const auto& entry : local) {
        if (entry.hostname == norm) {
            if (want_v4) out.ipv4 = entry.ipv4;
            if (want_v6) out.ipv6 = entry.ipv6;
            return out;
        }
    }

    if (!config.allow_external_network) {
        return out;
    }

    ensure_host_dns_network_init();
    struct addrinfo hints {};
    hints.ai_socktype = SOCK_STREAM;
    if (want_v4 && !want_v6) hints.ai_family = AF_INET;
    else if (want_v6 && !want_v4) hints.ai_family = AF_INET6;
    else hints.ai_family = AF_UNSPEC;

    struct addrinfo* res = nullptr;
    if (::getaddrinfo(norm.c_str(), nullptr, &hints, &res) == 0 && res != nullptr) {
        for (const struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
            if (p->ai_family == AF_INET && want_v4 && p->ai_addr != nullptr) {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(p->ai_addr);
                std::array<std::uint8_t, 4> bytes{};
                std::memcpy(bytes.data(), &sin->sin_addr, 4U);
                push_unique(out.ipv4, bytes);
            } else if (p->ai_family == AF_INET6 && want_v6 && p->ai_addr != nullptr) {
                const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(p->ai_addr);
                std::array<std::uint8_t, 16> bytes{};
                std::memcpy(bytes.data(), &sin6->sin6_addr, 16U);
                push_unique(out.ipv6, bytes);
            }
        }
        ::freeaddrinfo(res);
    }
    return out;
}

std::string resolve_host_dns_ptr(std::string_view ptr_name, const HostDnsConfig& config) {
    const std::string norm = normalize_hostname(ptr_name);
    if (norm.empty()) return {};
    const auto local = collect_local_entries(config);
    if (const auto v4 = parse_in_addr_arpa(norm)) {
        for (const auto& entry : local) {
            if (std::find(entry.ipv4.begin(), entry.ipv4.end(), *v4) != entry.ipv4.end()) {
                return entry.hostname;
            }
        }
    } else if (const auto v6 = parse_ip6_arpa(norm)) {
        for (const auto& entry : local) {
            if (std::find(entry.ipv6.begin(), entry.ipv6.end(), *v6) != entry.ipv6.end()) {
                return entry.hostname;
            }
        }
    }
    return {};
}

std::string_view default_virtual_etc_hosts() noexcept {
    return
        "127.0.0.1\tlocalhost\n"
        "255.255.255.255\tbroadcasthost\n"
        "::1\t\tlocalhost\n";
}

std::string_view default_virtual_etc_services() noexcept {
    return
        "tcpmux\t\t1/tcp\n"
        "echo\t\t7/tcp\n"
        "echo\t\t7/udp\n"
        "discard\t\t9/tcp\n"
        "discard\t\t9/udp\n"
        "daytime\t\t13/tcp\n"
        "ftp-data\t20/tcp\n"
        "ftp\t\t21/tcp\n"
        "ssh\t\t22/tcp\n"
        "telnet\t\t23/tcp\n"
        "smtp\t\t25/tcp\n"
        "domain\t\t53/tcp\n"
        "domain\t\t53/udp\n"
        "http\t\t80/tcp\t\twww www-http\n"
        "http\t\t80/udp\t\twww www-http\n"
        "pop3\t\t110/tcp\n"
        "ntp\t\t123/udp\n"
        "imap\t\t143/tcp\n"
        "https\t\t443/tcp\n"
        "https\t\t443/udp\n"
        "smtps\t\t465/tcp\n"
        "submission\t587/tcp\n"
        "imaps\t\t993/tcp\n"
        "pop3s\t\t995/tcp\n"
        "http-alt\t8080/tcp\n";
}

std::string_view default_virtual_etc_protocols() noexcept {
    return
        "ip\t0\tIP\n"
        "icmp\t1\tICMP\n"
        "igmp\t2\tIGMP\n"
        "tcp\t6\tTCP\n"
        "udp\t17\tUDP\n"
        "ipv6\t41\tIPV6\n"
        "icmpv6\t58\tICMPV6\n"
        "raw\t255\tRAW\n";
}

void install_host_mdns_unix_service(
    GuestIoEngine& engine,
    std::shared_ptr<HostDnsConfig> config) {
    if (!config) {
        config = std::make_shared<HostDnsConfig>();
        config->allow_external_network = engine.allow_external_network();
    }
    engine.register_virtual_unix_service(
        "/var/run/mDNSResponder",
        [cfg = std::move(config)]() -> std::shared_ptr<VirtualUnixConnection> {
            return std::make_shared<MdnsUnixConnection>(cfg);
        });
}

void install_host_dnssd(
    MachContext& context,
    std::shared_ptr<HostDnsConfig> config) {
    if (!config) config = std::make_shared<HostDnsConfig>();
    (void)context.register_host_service(
        "com.apple.dnssd.service",
        [cfg = std::move(config)](MachContext& ctx, const HostMachRequest& req) -> std::uint32_t {
            if (req.message_id == kXpcMessageIdW00t || req.message_id == kXpcMessageIdW00tInline) {
                auto conn = std::make_shared<DnssdXpcConnection>();
                conn->config = cfg;
                if (req.complex && req.bytes.size() >= 40U && read_u32_le(req.bytes, 24U) >= 1U) {
                    const std::uint32_t peer_server_port = read_u32_le(req.bytes, 28U);
                    if (req.bytes.size() >= 52U && read_u32_le(req.bytes, 24U) >= 2U) {
                        conn->client_notify_port = read_u32_le(req.bytes, 40U);
                    }
                    (void)ctx.adopt_host_service_port(
                        peer_server_port,
                        [c = conn](MachContext& sub_ctx, const HostMachRequest& sub_req) {
                            return c->handle(sub_ctx, sub_req);
                        });
                }
                if (req.message_id == kXpcMessageIdW00t) return kMachMsgSuccess;
                return conn->handle(ctx, req);
            }
            DnssdXpcConnection ephemeral{};
            ephemeral.config = cfg;
            return ephemeral.handle(ctx, req);
        });
}

} // namespace macosarm
