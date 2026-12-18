#include "macosarm/address_space.hpp"
#include "macosarm/darwin_io.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/host_dns.hpp"
#include "macosarm/mach_bootstrap.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace {

int failures = 0;

void expect(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        ++failures;
    }
}

std::vector<std::byte> make_sockaddr_un(std::string_view path) {
    std::vector<std::byte> out(2U + path.size() + 1U, std::byte{0});
    out[0] = static_cast<std::byte>(out.size());
    out[1] = static_cast<std::byte>(1); // AF_UNIX
    std::memcpy(out.data() + 2U, path.data(), path.size());
    return out;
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

void write_u32_le(std::vector<std::byte>& buf, std::size_t off, std::uint32_t v) {
    buf[off] = static_cast<std::byte>(v & 0xffU);
    buf[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    buf[off + 2U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    buf[off + 3U] = static_cast<std::byte>((v >> 24U) & 0xffU);
}

std::uint32_t read_u32_le(std::span<const std::byte> data, std::size_t off) {
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off])) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 1U])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 2U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 3U])) << 24U);
}

std::uint32_t read_u32_be(std::span<const std::byte> data, std::size_t off) {
    return (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off])) << 24U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 1U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 2U])) << 8U) |
           static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 3U]));
}

std::uint16_t read_u16_be(std::span<const std::byte> data, std::size_t off) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off])) << 8U) |
        static_cast<std::uint32_t>(std::to_integer<unsigned char>(data[off + 1U])));
}

std::vector<std::byte> build_mdns_hdr(
    std::uint32_t op,
    std::uint32_t datalen,
    std::uint64_t ctx_token) {
    std::vector<std::byte> h;
    h.reserve(28U);
    append_u32_be(h, 1U);       // version
    append_u32_be(h, datalen);  // datalen
    append_u32_be(h, 0U);       // ipc_flags
    append_u32_be(h, op);       // op
    for (int i = 0; i < 8; ++i) {
        h.push_back(static_cast<std::byte>((ctx_token >> (i * 8)) & 0xffU));
    }
    append_u32_be(h, 0U);       // reg_index
    return h;
}

void test_hosts_and_resolver() {
    const auto parsed = macosarm::parse_etc_hosts(
        "# comment\n"
        "127.0.0.1 localhost api.macosarm.test # inline\n"
        "::1       localhost API.MACOSARM.TEST\n"
        "10.1.2.3  db.internal\n"
        "bad-ip    ignored.host\n");
    expect(parsed.size() == 3U, "parse_etc_hosts should yield 3 logical host entries");

    macosarm::HostDnsConfig cfg{};
    cfg.allow_external_network = false;
    cfg.read_etc_hosts = []() -> std::string {
        return "127.0.0.1 api.macosarm.test\n::1 api.macosarm.test\n10.20.30.40 service.local\n";
    };

    const auto api = macosarm::resolve_host_dns("API.MacOSArm.Test.", true, true, cfg);
    expect(api.canonical_name == "api.macosarm.test.", "canonical_name should be lowercased with trailing dot");
    expect(api.ipv4.size() == 1U && api.ipv4[0] == std::array<std::uint8_t, 4>{127, 0, 0, 1},
           "api.macosarm.test should resolve IPv4 127.0.0.1");
    expect(api.ipv6.size() == 1U && api.ipv6[0][15] == 1U,
           "api.macosarm.test should resolve IPv6 ::1");

    const auto lo = macosarm::resolve_host_dns("localhost", true, true, cfg);
    expect(lo.ipv4.size() == 1U && lo.ipv4[0] == std::array<std::uint8_t, 4>{127, 0, 0, 1},
           "localhost should always resolve IPv4 127.0.0.1");
    expect(lo.ipv6.size() == 1U && lo.ipv6[0][15] == 1U,
           "localhost should always resolve IPv6 ::1");

    const auto lit = macosarm::resolve_host_dns("192.0.2.77", true, true, cfg);
    expect(lit.ipv4.size() == 1U && lit.ipv4[0] == std::array<std::uint8_t, 4>{192, 0, 2, 77},
           "literal IPv4 should parse directly");
    expect(lit.ipv6.empty(), "literal IPv4 should not produce IPv6");

    const auto blocked = macosarm::resolve_host_dns("example.com", true, true, cfg);
    expect(blocked.ipv4.empty() && blocked.ipv6.empty(),
           "external hostname must not resolve when allow_external_network is false");

    expect(macosarm::resolve_host_dns_ptr("40.30.20.10.in-addr.arpa.", cfg) == "service.local",
           "PTR reverse lookup for custom IPv4 should succeed");
    expect(macosarm::resolve_host_dns_ptr("1.0.0.127.in-addr.arpa", cfg) == "api.macosarm.test",
           "PTR reverse lookup for 127.0.0.1 should match first hosts entry");
    expect(macosarm::resolve_host_dns_ptr(
               "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa", cfg) ==
               "api.macosarm.test",
           "PTR reverse lookup for ::1 should succeed");
    expect(!macosarm::default_virtual_etc_hosts().empty() &&
           !macosarm::default_virtual_etc_services().empty() &&
           !macosarm::default_virtual_etc_protocols().empty(),
           "clean-room virtual /etc/{hosts,services,protocols} defaults must be non-empty");
}

void test_mdns_unix_ipc() {
    macosarm::GuestIoEngine io{false};
    auto cfg = std::make_shared<macosarm::HostDnsConfig>();
    cfg->allow_external_network = false;
    cfg->read_etc_hosts = []() -> std::string {
        return "127.0.0.1 api.macosarm.test\n::1 api.macosarm.test\n";
    };
    macosarm::install_host_mdns_unix_service(io, cfg);

    // 1. Shared connection (DNSServiceCreateConnection + SCM_RIGHTS query_request + cancel_request).
    auto s = io.create_socket(1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0);
    expect(s.error == 0U && s.object != nullptr, "AF_UNIX socket creation should succeed");
    expect(io.connect(*s.object, make_sockaddr_un("/var/run/mDNSResponder"), false) == 0U,
           "connect to /var/run/mDNSResponder should succeed");

    // SO_DEFUNCTOK must succeed without ENOPROTOOPT.
    std::array<std::byte, 4> one{std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}};
    expect(io.set_option(*s.object, 0xffff, 0x1100, one) == 0U, "SO_DEFUNCTOK should succeed on AF_UNIX");

    // Send op=1 (connection_request), expect 4-byte BE status 0 on main socket.
    auto conn_hdr = build_mdns_hdr(1U, 0U, 0x1122334455667788ULL);
    auto wr = io.write(*s.object, conn_hdr);
    expect(wr.error == 0U && wr.bytes_written == 28U, "connection_request write should succeed");
    std::array<std::byte, 4> status{};
    auto rd = io.read(*s.object, status);
    expect(rd.error == 0U && rd.bytes_read == 4U && read_u32_be(status, 0U) == 0U,
           "connection_request should reply with status 0");

    // Subordinate op=8 (query_request for A on api.macosarm.test) using SCM_RIGHTS errsd.
    auto errpair = io.create_socketpair(1, 1, 0);
    expect(errpair.error == 0U, "socketpair for errsd should succeed");

    std::vector<std::byte> qpayload;
    qpayload.push_back(std::byte{0}); // leading empty reg_name for shared connection
    append_u32_be(qpayload, 0x4000U); // flags (ShareConnection)
    append_u32_be(qpayload, 0U);      // interfaceIndex
    const std::string qname = "api.macosarm.test";
    for (char c : qname) qpayload.push_back(static_cast<std::byte>(c));
    qpayload.push_back(std::byte{0});
    append_u16_be(qpayload, 1U); // A
    append_u16_be(qpayload, 1U); // IN

    const std::uint64_t qctx = 0xaabbccddeeff0011ULL;
    auto qmsg = build_mdns_hdr(8U, static_cast<std::uint32_t>(qpayload.size()), qctx);
    qmsg.insert(qmsg.end(), qpayload.begin(), qpayload.end());

    // Write all but last byte via write(), then final 1 byte via send() with SCM_RIGHTS errpair.second.
    auto wr1 = io.write(*s.object, std::span<const std::byte>{qmsg.data(), qmsg.size() - 1U});
    expect(wr1.error == 0U && wr1.bytes_written == qmsg.size() - 1U, "query prefix write should succeed");
    macosarm::GuestIoDescriptorBridge bridge{};
    bridge.lookup_io = [&](std::int32_t fd) -> std::shared_ptr<macosarm::GuestIoObject> {
        return fd == 99 ? errpair.second : nullptr;
    };
    const std::array<std::int32_t, 1> pass{99};
    auto wr2 = io.send(*s.object, std::span<const std::byte>{qmsg.data() + qmsg.size() - 1U, 1U},
                       0U, {}, pass, bridge);
    expect(wr2.error == 0U && wr2.bytes == 1U, "query trailing byte + SCM_RIGHTS should succeed");

    // 4-byte status 0 must arrive on errpair.first!
    std::array<std::byte, 4> err_status{};
    auto erd = io.read(*errpair.first, err_status);
    expect(erd.error == 0U && erd.bytes_read == 4U && read_u32_be(err_status, 0U) == 0U,
           "shared query_request must deliver status 0 via SCM_RIGHTS errsd");

    // Query reply frame must arrive on the main socket!
    std::array<std::byte, 28> rhdr{};
    auto hrd = io.read(*s.object, rhdr);
    expect(hrd.error == 0U && hrd.bytes_read == 28U, "query reply header should arrive on main socket");
    expect(read_u32_be(rhdr, 0U) == 1U, "reply version == 1");
    expect(read_u32_be(rhdr, 12U) == 0x47U, "reply op == query_reply_op");
    expect(std::memcmp(rhdr.data() + 16U, qmsg.data() + 16U, 8U) == 0,
           "reply client_context must echo request client_context verbatim");
    const std::uint32_t rlen = read_u32_be(rhdr, 4U);
    std::vector<std::byte> rbody(rlen);
    auto brd = io.read(*s.object, rbody);
    expect(brd.error == 0U && brd.bytes_read == rlen, "query reply body should read completely");
    expect(read_u32_be(rbody, 0U) == 2U, "flags == kDNSServiceFlagsAdd");
    expect(read_u32_be(rbody, 8U) == 0U, "errorCode == kDNSServiceErr_NoError");
    std::size_t off = 12U;
    std::string rname;
    while (off < rbody.size() && rbody[off] != std::byte{0}) {
        rname.push_back(static_cast<char>(std::to_integer<unsigned char>(rbody[off++])));
    }
    ++off;
    expect(rname == "api.macosarm.test.", "query reply fullname should be api.macosarm.test.");
    expect(off + 14U <= rbody.size(), "query reply should hold rrtype/rrclass/rdlen/rdata/ttl");
    expect(read_u16_be(rbody, off) == 1U && read_u16_be(rbody, off + 2U) == 1U &&
               read_u16_be(rbody, off + 4U) == 4U,
           "query reply should be A/IN/4-byte");
    expect(std::to_integer<unsigned char>(rbody[off + 6U]) == 127U &&
               std::to_integer<unsigned char>(rbody[off + 9U]) == 1U,
           "query reply rdata should be 127.0.0.1");

    // Send op=63 (cancel_request), verify it produces no spurious bytes.
    auto cancel_hdr = build_mdns_hdr(63U, 0U, qctx);
    expect(io.write(*s.object, cancel_hdr).error == 0U, "cancel_request write should succeed");
    std::uint32_t avail = 99U;
    expect(io.bytes_available(*s.object, avail) == 0U && avail == 0U,
           "cancel_request must produce no reply bytes");

    // 2. Standalone op=15 (addrinfo_request) for unknown host -> NoSuchRecord (-65554).
    auto s2 = io.create_socket(1, 1, 0);
    expect(io.connect(*s2.object, make_sockaddr_un("/var/run/mDNSResponder"), false) == 0U,
           "second /var/run/mDNSResponder connect should succeed");
    std::vector<std::byte> apayload;
    append_u32_be(apayload, 0U); // flags
    append_u32_be(apayload, 0U); // ifindex
    append_u32_be(apayload, 1U); // IPv4 only
    const std::string missing = "missing.invalid";
    for (char c : missing) apayload.push_back(static_cast<std::byte>(c));
    apayload.push_back(std::byte{0});
    auto amsg = build_mdns_hdr(15U, static_cast<std::uint32_t>(apayload.size()), 0x55ULL);
    amsg.insert(amsg.end(), apayload.begin(), apayload.end());
    expect(io.write(*s2.object, amsg).error == 0U, "standalone addrinfo_request write should succeed");

    std::array<std::byte, 4> astat{};
    expect(io.read(*s2.object, astat).bytes_read == 4U && read_u32_be(astat, 0U) == 0U,
           "standalone addrinfo_request ack should be 0");
    std::array<std::byte, 28> ahdr{};
    expect(io.read(*s2.object, ahdr).bytes_read == 28U && read_u32_be(ahdr, 12U) == 0x4bU,
           "standalone addrinfo_request reply op should be 0x4b");
    std::vector<std::byte> abody(read_u32_be(ahdr, 4U));
    expect(io.read(*s2.object, abody).bytes_read == abody.size(), "addrinfo negative reply body read");
    expect(static_cast<std::int32_t>(read_u32_be(abody, 8U)) == -65554,
           "unknown host must reply with kDNSServiceErr_NoSuchRecord (-65554)");
}

void test_dnssd_xpc_daemon() {
    using namespace macosarm;
    GuestAddressSpace mem;
    constexpr std::uint64_t kBufBase = 0x10000000ULL;
    constexpr std::uint64_t kPortOutAddr = kBufBase + 0x3f00ULL;
    expect(static_cast<bool>(mem.map(kBufBase, 0x4000ULL, Protection::read | Protection::write)),
           "map guest IPC scratch page");

    MachContext ctx;
    install_host_bootstrap(ctx);
    auto cfg = std::make_shared<HostDnsConfig>();
    cfg->allow_external_network = false;
    cfg->read_etc_hosts = []() -> std::string { return "127.0.0.1 api.macosarm.test\n"; };
    install_host_dnssd(ctx, cfg);

    const auto mach_trap = [&](std::int64_t num, std::initializer_list<std::uint64_t> args) -> std::uint32_t {
        CpuState cpu{};
        cpu.x[16] = static_cast<std::uint64_t>(num);
        std::size_t idx = 0U;
        for (std::uint64_t v : args) cpu.x[idx++] = v;
        const auto res = dispatch_mach_trap(
            cpu, mem, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, ctx);
        expect(static_cast<bool>(res), "mach trap dispatch should succeed");
        return static_cast<std::uint32_t>(cpu.x[0]);
    };
    const auto alloc_recv = [&]() -> std::uint32_t {
        if (mach_trap(kMachTrapPortAllocate, {ctx.task_self_port(), 1U, kPortOutAddr}) != 0U) return 0U;
        std::array<std::byte, 4> raw{};
        if (!mem.read(kPortOutAddr, raw)) return 0U;
        return read_u32_le(raw, 0U);
    };

    const auto svc_port = ctx.lookup_host_service("com.apple.dnssd.service");
    expect(svc_port.has_value() && *svc_port != 0U, "com.apple.dnssd.service should be registered on MachContext");
    if (!svc_port) return;

    const std::uint32_t peer_server_port = alloc_recv();
    const std::uint32_t client_notify_port = alloc_recv();
    const std::uint32_t reply_port = alloc_recv();
    expect(peer_server_port != 0U && client_notify_port != 0U && reply_port != 0U,
           "allocate receive ports for com.apple.dnssd.service");

    // Send XPC_W00T handshake carrying Descriptor 0 (peer_server_port) + Descriptor 1 (client_notify_port).
    std::vector<std::byte> w00t(52U, std::byte{0});
    write_u32_le(w00t, 0U, kMachMsgBitsComplex | kMachMsgTypeCopySend);
    write_u32_le(w00t, 4U, 52U);
    write_u32_le(w00t, 8U, *svc_port);
    write_u32_le(w00t, 20U, kXpcMessageIdW00t);
    write_u32_le(w00t, 24U, 2U); // descriptor_count
    write_u32_le(w00t, 28U, peer_server_port);
    w00t[38U] = std::byte{kMachMsgTypeMoveReceive};
    write_u32_le(w00t, 40U, client_notify_port);
    w00t[50U] = std::byte{kMachMsgTypeCopySend};
    expect(static_cast<bool>(mem.write(kBufBase, w00t)), "write XPC_W00T buffer");
    expect(mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg, 52U, 0U, 0U, 0U, 0U}) == kMachMsgSuccess,
           "XPC_W00T handshake to com.apple.dnssd.service should succeed");

    // Send getaddrinfo XPC request to peer_server_port.
    XpcDictionary req_dict{};
    XpcValue id_val{XpcValue::Kind::uint64};
    id_val.uint64_value = 77ULL;
    req_dict.entries.push_back({"id", id_val});
    XpcValue cmd_val{XpcValue::Kind::string};
    cmd_val.string_value = "getaddrinfo";
    req_dict.entries.push_back({"command", cmd_val});
    auto params = std::make_shared<XpcDictionary>();
    XpcValue host_val{XpcValue::Kind::string};
    host_val.string_value = "api.macosarm.test";
    params->entries.push_back({"hostname", host_val});
    XpcValue pval{XpcValue::Kind::dictionary};
    pval.dict_value = params;
    req_dict.entries.push_back({"params", pval});

    std::vector<std::uint32_t> ports;
    const auto payload = serialize_xpc_dictionary(req_dict, ports);
    std::vector<std::byte> req_msg(kMachMsgHeaderSize + payload.size(), std::byte{0});
    write_u32_le(req_msg, 0U, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    write_u32_le(req_msg, 4U, static_cast<std::uint32_t>(req_msg.size()));
    write_u32_le(req_msg, 8U, peer_server_port);
    write_u32_le(req_msg, 12U, reply_port);
    write_u32_le(req_msg, 20U, kXpcMessageIdRequest);
    std::memcpy(req_msg.data() + kMachMsgHeaderSize, payload.data(), payload.size());
    expect(static_cast<bool>(mem.write(kBufBase, req_msg)), "write getaddrinfo XPC request");
    expect(mach_trap(kMachTrapMessageOverwrite,
                     {kBufBase, kMachSendMsg | kMachRcvMsg, req_msg.size(), 0x3800U, reply_port, 0U, 0U}) ==
               kMachMsgSuccess,
           "getaddrinfo XPC RPC should succeed");

    // 1. Check immediate XPC reply on reply_port.
    std::vector<std::byte> rbuf(0x3800U, std::byte{0});
    expect(static_cast<bool>(mem.read(kBufBase, rbuf)), "read immediate reply");
    const std::uint32_t rsz = read_u32_le(rbuf, 4U);
    expect(rsz > kMachMsgHeaderSize && rsz <= rbuf.size(), "immediate reply size valid");
    const auto reply_parsed = parse_xpc_dictionary(
        std::span<const std::byte>(rbuf.data() + kMachMsgHeaderSize, rsz - kMachMsgHeaderSize));
    expect(reply_parsed.has_value() && reply_parsed->get_int64("error").value_or(-1) == 0,
           "getaddrinfo immediate reply should contain error=0");

    // 2. Check async XPC result push on client_notify_port!
    expect(mach_trap(kMachTrapMessageOverwrite,
                     {kBufBase, kMachRcvMsg, 0U, 0x3800U, client_notify_port, 0U, 0U}) == kMachMsgSuccess,
           "async DNS results notification should be pushed to client_notify_port");
    expect(static_cast<bool>(mem.read(kBufBase, rbuf)), "read async notification");
    const std::uint32_t nsz = read_u32_le(rbuf, 4U);
    expect(nsz > kMachMsgHeaderSize && nsz <= rbuf.size(), "notif size valid");
    const auto notif_parsed = parse_xpc_dictionary(
        std::span<const std::byte>(rbuf.data() + kMachMsgHeaderSize, nsz - kMachMsgHeaderSize));
    expect(notif_parsed.has_value(), "notif XPC dict should parse");
    expect(notif_parsed && notif_parsed->get_uint64("id").value_or(0ULL) == 77ULL, "notif id should match 77");
    const auto* results = notif_parsed ? notif_parsed->find("results") : nullptr;
    expect(results != nullptr && results->kind == XpcValue::Kind::array && results->array_value.size() == 2U,
           "results array should contain 1 positive IPv4 entry + 1 negative IPv6 NoSuchRecord entry");
    if (results && results->array_value.size() == 2U) {
        const auto& v4 = results->array_value[0].dict_value;
        const auto& v6 = results->array_value[1].dict_value;
        expect(v4 && v4->get_int64("error").value_or(-1) == 0 && v4->get_uint64("rtype").value_or(0ULL) == 1ULL &&
                   v4->get_uint64("flags").value_or(0ULL) == 2ULL &&
                   v4->get_string("rname").value_or("") == "api.macosarm.test.",
               "first result should be positive A record for api.macosarm.test.");
        const auto rdata = v4 ? v4->get_data("rdata") : std::nullopt;
        expect(rdata && rdata->size() == 4U && std::to_integer<unsigned char>((*rdata)[0]) == 127U &&
                   std::to_integer<unsigned char>((*rdata)[3]) == 1U,
               "A record rdata should be 127.0.0.1");
        expect(v6 && v6->get_int64("error").value_or(0) == -65554 && v6->get_uint64("rtype").value_or(0ULL) == 28ULL,
               "second result should be negative AAAA NoSuchRecord (-65554)");
    }
}

} // namespace

int main() {
    test_hosts_and_resolver();
    test_mdns_unix_ipc();
    test_dnssd_xpc_daemon();
    if (failures != 0) {
        std::cerr << failures << " host DNS check(s) failed\n";
        return 1;
    }
    std::cout << "PASS: host DNS (/var/run/mDNSResponder IPC + com.apple.dnssd.service XPC + /etc/hosts)\n";
    return 0;
}
