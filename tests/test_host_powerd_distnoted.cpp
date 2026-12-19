#include "macosarm/host_distnoted.hpp"
#include "macosarm/host_powerd.hpp"
#include "macosarm/mach_bootstrap.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace macosarm;

int g_failures = 0;

void expect(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        ++g_failures;
    }
}

void write_u32(std::vector<std::byte>& b, std::size_t off, std::uint32_t v) {
    for (std::size_t i = 0U; i < 4U; ++i) {
        b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

[[nodiscard]] std::uint32_t read_u32(std::span<const std::byte> b, std::size_t off) {
    std::uint32_t v = 0U;
    for (std::size_t i = 0U; i < 4U; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + i])) << (i * 8U);
    }
    return v;
}

[[nodiscard]] std::uint64_t read_u64(std::span<const std::byte> b, std::size_t off) {
    return static_cast<std::uint64_t>(read_u32(b, off)) |
           (static_cast<std::uint64_t>(read_u32(b, off + 4U)) << 32U);
}

[[nodiscard]] std::string bytes_to_str(std::span<const std::byte> b) {
    std::string out;
    out.reserve(b.size());
    for (const std::byte byte : b) {
        out.push_back(static_cast<char>(std::to_integer<unsigned char>(byte)));
    }
    return out;
}

[[nodiscard]] std::vector<std::byte> make_bplist00_str_dict(std::string_view key, std::string_view val) {
    std::vector<std::byte> out;
    const auto push_str = [&](std::string_view s) {
        for (const char ch : s) out.push_back(static_cast<std::byte>(static_cast<unsigned char>(ch)));
    };
    const auto push_ascii_obj = [&](std::string_view s) -> std::uint8_t {
        const std::uint8_t off = static_cast<std::uint8_t>(out.size());
        if (s.size() < 15U) {
            out.push_back(static_cast<std::byte>(0x50U | static_cast<std::uint8_t>(s.size())));
        } else {
            out.push_back(std::byte{0x5f});
            out.push_back(std::byte{0x10});
            out.push_back(static_cast<std::byte>(static_cast<std::uint8_t>(s.size())));
        }
        push_str(s);
        return off;
    };
    push_str("bplist00");
    const std::uint8_t off0 = static_cast<std::uint8_t>(out.size());
    out.push_back(std::byte{0xd1});
    out.push_back(std::byte{0x01});
    out.push_back(std::byte{0x02});
    const std::uint8_t off1 = push_ascii_obj(key);
    const std::uint8_t off2 = push_ascii_obj(val);
    const std::size_t off_table = out.size();
    out.push_back(std::byte{off0});
    out.push_back(std::byte{off1});
    out.push_back(std::byte{off2});
    std::array<std::byte, 32> trailer{};
    trailer[6] = std::byte{1};
    trailer[7] = std::byte{1};
    trailer[15] = std::byte{3};
    trailer[23] = std::byte{0};
    trailer[31] = static_cast<std::byte>(off_table & 0xffU);
    out.insert(out.end(), trailer.begin(), trailer.end());
    return out;
}

[[nodiscard]] XpcValue xpc_str(std::string s) {
    XpcValue v{XpcValue::Kind::string};
    v.string_value = std::move(s);
    return v;
}

[[nodiscard]] XpcValue xpc_u64(std::uint64_t n) {
    XpcValue v{XpcValue::Kind::uint64};
    v.uint64_value = n;
    return v;
}

[[nodiscard]] XpcValue xpc_data(std::string_view bytes) {
    XpcValue v{XpcValue::Kind::data};
    v.data_value.reserve(bytes.size());
    for (const char ch : bytes) {
        v.data_value.push_back(static_cast<std::byte>(static_cast<unsigned char>(ch)));
    }
    return v;
}

void test_host_powerd() {
    MachContext mach;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(0x22000000ULL, 0x40000ULL, Protection::read | Protection::write)),
           "map scratch VM for powerd test");

    install_host_powerd(mach);
    const auto pm_opt = mach.lookup_host_service(kHostPowerdServiceName);
    expect(pm_opt.has_value() && *pm_opt != 0U, "com.apple.PowerManagement.control registered");
    const std::uint32_t pm_port = pm_opt.value_or(0U);
    const std::uint32_t reply_port = mach.allocate_reply_port().value_or(0U);
    expect(reply_port != 0U, "allocate powerd reply port");

    // 1. _io_pm_assertion_create (0x11d2f -> 0x11d93)
    std::uint32_t aid = 0U;
    {
        auto props = make_bplist00_str_dict("AssertType", "PreventUserIdleDisplaySleep");
        std::vector<std::byte> req(0x38U, std::byte{0});
        write_u32(req, 20U, 0x11d2fU);
        std::array<MachMessageOolMemory, 1> ools{{{props, 0x1cU, 0ULL, 1U}}};
        MachContext::HostMachRequest hreq{pm_port, reply_port, 0x11d2fU, true, req, ools};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "io_pm_assertion_create dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 0x34U && read_u32(*rep, 20U) == 0x11d93U && read_u32(*rep, 0x30U) == 0U,
               "io_pm_assertion_create reply ok");
        if (rep && rep->size() == 0x34U) {
            aid = read_u32(*rep, 0x24U);
            expect(aid >= 100U && aid < 0x10000U, "assertion ID in synchronous range");
        }
        (void)mach.pop_message(reply_port);
    }

    // 2. _io_pm_assertion_copy_details (0x11d32 -> 0x11d96, which=1 single assertion properties)
    {
        std::vector<std::byte> req(0x40U, std::byte{0});
        write_u32(req, 20U, 0x11d32U);
        write_u32(req, 0x34U, aid);
        write_u32(req, 0x38U, 1U);
        MachContext::HostMachRequest hreq{pm_port, reply_port, 0x11d32U, true, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "io_pm_assertion_copy_details dispatch");
        expect(mach.receive_message(reply_port, vm, 0x22000000ULL, 0x100U, 0U, false) == kMachMsgSuccess,
               "receive assertion copy details OOL reply");
        std::vector<std::byte> hdr(0x3cU);
        expect(static_cast<bool>(vm.read(0x22000000ULL, hdr)), "read copy_details header");
        expect(read_u32(hdr, 20U) == 0x11d96U && read_u32(hdr, 0x38U) == 0U, "copy_details rc=0");
        const std::uint64_t addr = read_u64(hdr, 0x1cU);
        const std::uint32_t len = read_u32(hdr, 0x28U);
        std::vector<std::byte> xml(len);
        expect(addr != 0ULL && static_cast<bool>(vm.read(addr, xml)), "read assertion XML");
        expect(bytes_to_str(xml).find("PreventUserIdleDisplaySleep") != std::string::npos,
               "copied properties contain AssertType");
    }

    // 3. _io_pm_assertion_retain_release: retain (+1 -> 2), release (-1 -> 1), release (-1 -> 0), release again -> NotFound
    const auto retain_release = [&](std::int32_t action, std::uint32_t expected_cnt, std::uint32_t expected_rc) {
        std::vector<std::byte> req(0x28U, std::byte{0});
        write_u32(req, 20U, 0x11d31U);
        write_u32(req, 0x20U, aid);
        write_u32(req, 0x24U, static_cast<std::uint32_t>(action));
        MachContext::HostMachRequest hreq{pm_port, reply_port, 0x11d31U, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "retain_release dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 0x34U &&
               read_u32(*rep, 0x24U) == expected_cnt && read_u32(*rep, 0x30U) == expected_rc,
               "retain_release count and return_code match");
        (void)mach.pop_message(reply_port);
    };
    retain_release(+1, 2U, 0U);
    retain_release(-1, 1U, 0U);
    retain_release(-1, 0U, 0U);
    retain_release(-1, 0U, 0xe00002f0U); // kIOReturnNotFound

    // 4. _io_ps_copy_powersources_info (0x11d3e -> 0x11da2)
    {
        std::vector<std::byte> req(0x24U, std::byte{0});
        write_u32(req, 20U, 0x11d3eU);
        write_u32(req, 0x20U, 3U);
        MachContext::HostMachRequest hreq{pm_port, reply_port, 0x11d3eU, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "copy_powersources_info dispatch");
        expect(mach.receive_message(reply_port, vm, 0x22001000ULL, 0x100U, 0U, false) == kMachMsgSuccess,
               "receive powersources OOL reply");
        std::vector<std::byte> hdr(0x3cU);
        expect(static_cast<bool>(vm.read(0x22001000ULL, hdr)), "read powersources header");
        expect(read_u32(hdr, 20U) == 0x11da2U && read_u32(hdr, 0x38U) == 0U, "powersources rc=0");
        const std::uint64_t addr = read_u64(hdr, 0x1cU);
        const std::uint32_t len = read_u32(hdr, 0x28U);
        std::vector<std::byte> xml(len);
        expect(addr != 0ULL && static_cast<bool>(vm.read(addr, xml)), "read powersources XML");
        const std::string text = bytes_to_str(xml);
        expect(text.find("<key>Power Source State</key><string>AC Power</string>") != std::string::npos,
               "powersources reports AC Power");
        expect(text.find("<key>Current Capacity</key><integer>100</integer>") != std::string::npos,
               "powersources reports 100% capacity");
    }

    // 5. _io_pm_get_capability_bits (0x11d46 -> 0x11daa) & _io_pm_get_uuid (0x11d36 -> 0x11d9a)
    {
        std::vector<std::byte> req(0x18U, std::byte{0});
        write_u32(req, 20U, 0x11d46U);
        MachContext::HostMachRequest hreq{pm_port, reply_port, 0x11d46U, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "get_capability_bits dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 0x2cU && read_u32(*rep, 0x24U) == 0x1fU && read_u32(*rep, 0x28U) == 0U,
               "capability bits == 0x1f");
        (void)mach.pop_message(reply_port);
    }
    {
        std::vector<std::byte> req(0x24U, std::byte{0});
        write_u32(req, 20U, 0x11d36U);
        MachContext::HostMachRequest hreq{pm_port, reply_port, 0x11d36U, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "get_uuid dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 88U && read_u32(*rep, 0x28U) == 37U && read_u32(*rep, 84U) == 0U,
               "get_uuid inline string reply matches 88-byte layout");
        (void)mach.pop_message(reply_port);
    }
}

void test_host_distnoted() {
    MachContext mach;
    install_host_distnoted(mach);

    const auto dn_opt = mach.lookup_host_service(kHostDistnotedUserServiceName);
    expect(dn_opt.has_value() && *dn_opt != 0U, "com.apple.distributed_notifications@Uv3 registered");
    const auto dn_sys = mach.lookup_host_service(kHostDistnotedSystemServiceName);
    expect(dn_sys.has_value() && *dn_sys != 0U, "com.apple.distributed_notifications@1v3 registered");
    const std::uint32_t dn_port = dn_opt.value_or(0U);

    const std::uint32_t peer_server_port = mach.allocate_reply_port().value_or(0U);
    const std::uint32_t client_notify_port = mach.allocate_reply_port().value_or(0U);
    expect(peer_server_port != 0U && client_notify_port != 0U, "allocate distnoted XPC peer & notify ports");

    // 1. Send libxpc w00t handshake carrying peer_server_port (+28) and client_notify_port (+40)
    {
        std::vector<std::byte> w00t(52U, std::byte{0});
        write_u32(w00t, 0U, kMachMsgBitsComplex | 0x13U);
        write_u32(w00t, 4U, 52U);
        write_u32(w00t, 20U, kXpcMessageIdW00t);
        write_u32(w00t, 24U, 2U); // 2 port descriptors
        write_u32(w00t, 28U, peer_server_port);
        write_u32(w00t, 40U, client_notify_port);
        MachContext::HostMachRequest hreq{dn_port, 0U, kXpcMessageIdW00t, true, w00t, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "distnoted w00t handshake");
        expect(mach.is_host_service_port(peer_server_port), "peer_server_port adopted as host service");
    }

    const auto send_xpc = [&](const XpcDictionary& dict) {
        std::vector<std::uint32_t> ports;
        auto body = serialize_xpc_dictionary(dict, ports);
        std::vector<std::byte> msg(kMachMsgHeaderSize + body.size(), std::byte{0});
        write_u32(msg, 0U, 0x13U);
        write_u32(msg, 4U, static_cast<std::uint32_t>(msg.size()));
        write_u32(msg, 20U, 0x40000000U);
        std::copy(body.begin(), body.end(), msg.begin() + kMachMsgHeaderSize);
        MachContext::HostMachRequest hreq{peer_server_port, 0U, 0x40000000U, false, msg, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "dispatch XPC dict to distnoted peer");
    };

    // 2. Register observer token=42 for name="com.macosarm.theme", object="kCFNotificationAnyObject"
    {
        XpcDictionary reg;
        reg.entries.push_back({"method", xpc_str("register")});
        reg.entries.push_back({"version", xpc_u64(1ULL)});
        reg.entries.push_back({"name", xpc_str("com.macosarm.theme")});
        reg.entries.push_back({"object", xpc_str("kCFNotificationAnyObject")});
        reg.entries.push_back({"token", xpc_u64(42ULL)});
        reg.entries.push_back({"options", xpc_u64(0ULL)});
        send_xpc(reg);
    }

    // 3. Post matching notification with userinfo payload -> expect 0x40000000 XPC event on client_notify_port!
    {
        XpcDictionary post;
        post.entries.push_back({"method", xpc_str("post")});
        post.entries.push_back({"version", xpc_u64(1ULL)});
        post.entries.push_back({"name", xpc_str("com.macosarm.theme")});
        post.entries.push_back({"object", xpc_str("window-1")});
        post.entries.push_back({"userinfo", xpc_data("plist-bytes")});
        post.entries.push_back({"options", xpc_u64(1ULL)});
        send_xpc(post);

        const auto* ev = mach.peek_message(client_notify_port);
        expect(ev != nullptr && ev->size() > kMachMsgHeaderSize && read_u32(*ev, 20U) == 0x40000000U,
               "distnoted pushed 0x40000000 XPC event to client_notify_port");
        if (ev && ev->size() > kMachMsgHeaderSize) {
            const auto parsed = parse_xpc_dictionary(std::span<const std::byte>(*ev).subspan(kMachMsgHeaderSize));
            expect(parsed.has_value(), "pushed XPC event parses cleanly");
            if (parsed) {
                expect(parsed->get_string("method").value_or("") == "post_token", "method == post_token");
                expect(parsed->get_uint64("version").value_or(0ULL) == 1ULL, "version == 1");
                expect(parsed->get_uint64("token").value_or(0ULL) == 42ULL, "token == 42");
                expect(parsed->get_string("name").value_or("") == "com.macosarm.theme", "name matches");
                expect(parsed->get_string("object").value_or("") == "window-1", "object matches");
                const auto ui = parsed->get_data("userinfo");
                expect(ui.has_value() && bytes_to_str(*ui) == "plist-bytes", "userinfo bytes preserved");
            }
        }
        (void)mach.pop_message(client_notify_port);
    }

    // 4. Unregister token 42 via "tokens" array -> subsequent post must NOT deliver!
    {
        XpcDictionary unreg;
        unreg.entries.push_back({"method", xpc_str("unregister")});
        unreg.entries.push_back({"version", xpc_u64(1ULL)});
        XpcValue toks{XpcValue::Kind::array};
        toks.array_value.push_back(xpc_u64(42ULL));
        unreg.entries.push_back({"tokens", std::move(toks)});
        send_xpc(unreg);

        XpcDictionary post;
        post.entries.push_back({"method", xpc_str("post")});
        post.entries.push_back({"version", xpc_u64(1ULL)});
        post.entries.push_back({"name", xpc_str("com.macosarm.theme")});
        post.entries.push_back({"object", xpc_str("window-1")});
        post.entries.push_back({"options", xpc_u64(1ULL)});
        send_xpc(post);
        expect(mach.peek_message(client_notify_port) == nullptr, "unregistered token received no further events");
    }
}

} // namespace

int main() {
    test_host_powerd();
    test_host_distnoted();
    if (g_failures != 0) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "host-powerd-distnoted ok\n";
    return 0;
}
