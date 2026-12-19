#include "macosarm/host_cfprefsd.hpp"
#include "macosarm/mach_bootstrap.hpp"
#include "macosarm/mach_trap.hpp"
#include "macosarm/posix_shm.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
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

[[nodiscard]] std::string bytes_to_str(std::span<const std::byte> b) {
    std::string out;
    out.reserve(b.size());
    for (const std::byte byte : b) {
        out.push_back(static_cast<char>(std::to_integer<unsigned char>(byte)));
    }
    return out;
}

[[nodiscard]] XpcValue xpc_str(std::string s) {
    XpcValue v{XpcValue::Kind::string};
    v.string_value = std::move(s);
    return v;
}

[[nodiscard]] XpcValue xpc_i64(std::int64_t n) {
    XpcValue v{XpcValue::Kind::int64};
    v.int64_value = n;
    return v;
}

[[nodiscard]] XpcValue xpc_bool(bool b) {
    XpcValue v{XpcValue::Kind::boolean};
    v.bool_value = b;
    return v;
}

[[nodiscard]] XpcValue xpc_double(double d) {
    XpcValue v{XpcValue::Kind::double_value};
    v.uint64_value = std::bit_cast<std::uint64_t>(d);
    return v;
}

[[nodiscard]] XpcValue xpc_null() {
    return XpcValue{XpcValue::Kind::null_value};
}

[[nodiscard]] std::optional<XpcDictionary> send_xpc_sync(
    MachContext& mach,
    std::uint32_t dest_port,
    std::uint32_t reply_port,
    const XpcDictionary& req) {
    std::vector<std::uint32_t> ports;
    auto body = serialize_xpc_dictionary(req, ports);
    std::vector<std::byte> msg(kMachMsgHeaderSize + body.size(), std::byte{0});
    write_u32(msg, 0U, 0x1513U);
    write_u32(msg, 4U, static_cast<std::uint32_t>(msg.size()));
    write_u32(msg, 8U, dest_port);
    write_u32(msg, 12U, reply_port);
    write_u32(msg, 20U, kXpcMessageIdRequest);
    std::copy(body.begin(), body.end(), msg.begin() + kMachMsgHeaderSize);

    MachContext::HostMachRequest hreq{dest_port, reply_port, kXpcMessageIdRequest, false, msg, {}};
    if (mach.dispatch_host_service(hreq) != kMachMsgSuccess) return std::nullopt;
    const auto* rep = mach.peek_message(reply_port);
    if (!rep || rep->size() <= kMachMsgHeaderSize) return std::nullopt;
    auto parsed = parse_xpc_dictionary(std::span<const std::byte>(*rep).subspan(kMachMsgHeaderSize));
    (void)mach.pop_message(reply_port);
    return parsed;
}

} // namespace

int main() {
    MachContext mach;
    auto shm = std::make_shared<PosixShmRegistry>();
    install_host_cfprefsd(mach, shm);

    const auto agent_opt = mach.lookup_host_service(kHostCfprefsdAgentServiceName);
    const auto daemon_opt = mach.lookup_host_service(kHostCfprefsdDaemonServiceName);
    expect(agent_opt.has_value() && *agent_opt != 0U, "com.apple.cfprefsd.agent registered");
    expect(daemon_opt.has_value() && *daemon_opt != 0U, "com.apple.cfprefsd.daemon registered");

    const auto agent_shm = shm->lookup_host(kHostCfprefsdAgentShmName);
    const auto daemon_shm = shm->lookup_host(kHostCfprefsdDaemonShmName);
    expect(agent_shm != nullptr && agent_shm->size() == 0x4000U, "apple.cfprefs.501v1 16KB shm created");
    expect(daemon_shm != nullptr && daemon_shm->size() == 0x4000U, "apple.cfprefs.daemonv1 16KB shm created");

    const std::uint32_t agent_port = agent_opt.value_or(0U);
    const std::uint32_t peer_port = mach.allocate_reply_port().value_or(0U);
    const std::uint32_t reply_port = mach.allocate_reply_port().value_or(0U);
    expect(peer_port != 0U && reply_port != 0U, "allocate cfprefsd ports");

    // 1. w00t handshake
    {
        std::vector<std::byte> w00t(40U, std::byte{0});
        write_u32(w00t, 0U, kMachMsgBitsComplex | 0x13U);
        write_u32(w00t, 4U, 40U);
        write_u32(w00t, 20U, kXpcMessageIdW00t);
        write_u32(w00t, 24U, 1U);
        write_u32(w00t, 28U, peer_port);
        MachContext::HostMachRequest hreq{agent_port, 0U, kXpcMessageIdW00t, true, w00t, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "cfprefsd w00t handshake");
        expect(mach.is_host_service_port(peer_port), "peer_port adopted");
    }

    // 2. Read pre-seeded .GlobalPreferences (kCFPreferencesAnyApplication)
    {
        XpcDictionary req;
        req.entries.push_back({"CFPreferencesOperation", xpc_i64(1)});
        req.entries.push_back({"CFPreferencesDomain", xpc_str("kCFPreferencesAnyApplication")});
        const auto rep = send_xpc_sync(mach, peer_port, reply_port, req);
        expect(rep.has_value(), "global domain read reply received");
        if (rep) {
            expect(rep->get_string("CFPreferencesShmemName").value_or("") == kHostCfprefsdAgentShmName,
                   "agent shm name matches");
            const auto plist = rep->get_data("CFPreferencesPropertyList");
            expect(plist.has_value(), "global domain plist returned");
            if (plist) {
                const std::string xml = bytes_to_str(*plist);
                expect(xml.find("<key>AppleLocale</key><string>en_US</string>") != std::string::npos,
                       "AppleLocale seeded in .GlobalPreferences");
            }
        }
    }

    // 3. Single-key write + MultiKeySet write + shm counter verification + key delete
    std::int64_t domain_slot = 0;
    std::uint64_t gen_after_write = 0;
    {
        XpcDictionary w;
        w.entries.push_back({"CFPreferencesOperation", xpc_i64(1)});
        w.entries.push_back({"CFPreferencesDomain", xpc_str("com.macosarm.unit")});
        w.entries.push_back({"Key", xpc_str("Greeting")});
        w.entries.push_back({"Value", xpc_str("Hello macOS 27")});
        const auto rep = send_xpc_sync(mach, peer_port, reply_port, w);
        expect(rep.has_value(), "single-key write reply");
        if (rep) {
            domain_slot = rep->get_int64("CFPreferencesShmemIndex").value_or(0);
            gen_after_write = rep->get_uint64("CFPreferencesShmemState").value_or(0);
            expect(domain_slot >= 1 && gen_after_write >= 2ULL, "domain slot allocated and generation incremented");
        }
    }

    // Verify POSIX shm counter matches returned generation!
    if (agent_shm && domain_slot >= 1) {
        expect(agent_shm->load_u32(static_cast<std::size_t>(domain_slot) * 4U) ==
               static_cast<std::uint32_t>(gen_after_write),
               "POSIX shm counter matches CFPreferencesShmemState");
    }

    // MultiKeySet batch write (int, double, bool) + delete Greeting
    {
        auto multi_dict = std::make_shared<XpcDictionary>();
        multi_dict->entries.push_back({"Count", xpc_i64(99)});
        multi_dict->entries.push_back({"Pi", xpc_double(3.5)});
        multi_dict->entries.push_back({"Enabled", xpc_bool(true)});
        multi_dict->entries.push_back({"Greeting", xpc_null()}); // delete!

        XpcValue multi_val{XpcValue::Kind::dictionary};
        multi_val.dict_value = multi_dict;

        XpcDictionary w;
        w.entries.push_back({"CFPreferencesOperation", xpc_i64(1)});
        w.entries.push_back({"CFPreferencesDomain", xpc_str("com.macosarm.unit")});
        w.entries.push_back({"MultiKeySet", xpc_bool(true)});
        w.entries.push_back({"Value", std::move(multi_val)});
        const auto rep = send_xpc_sync(mach, peer_port, reply_port, w);
        expect(rep.has_value() && rep->get_uint64("CFPreferencesShmemState").value_or(0) > gen_after_write,
               "MultiKeySet incremented generation");
    }

    // 4. Multi-message read (CFPreferencesOperation == 5)
    {
        auto sub = std::make_shared<XpcDictionary>();
        sub->entries.push_back({"CFPreferencesOperation", xpc_i64(1)});
        sub->entries.push_back({"CFPreferencesDomain", xpc_str("com.macosarm.unit")});
        XpcValue sub_val{XpcValue::Kind::dictionary};
        sub_val.dict_value = sub;

        XpcValue msgs{XpcValue::Kind::array};
        msgs.array_value.push_back(std::move(sub_val));

        XpcDictionary multi_req;
        multi_req.entries.push_back({"CFPreferencesOperation", xpc_i64(5)});
        multi_req.entries.push_back({"CFPreferencesMessages", std::move(msgs)});
        const auto rep = send_xpc_sync(mach, peer_port, reply_port, multi_req);
        expect(rep.has_value(), "multi-message reply received");
        if (rep) {
            const XpcValue* arr = rep->find("CFPreferencesMessages");
            expect(arr != nullptr && arr->kind == XpcValue::Kind::array && arr->array_value.size() == 1U,
                   "multi-message reply has 1 sub-reply");
            if (arr && arr->kind == XpcValue::Kind::array && !arr->array_value.empty() &&
                arr->array_value[0].kind == XpcValue::Kind::dictionary && arr->array_value[0].dict_value) {
                const auto plist = arr->array_value[0].dict_value->get_data("CFPreferencesPropertyList");
                expect(plist.has_value(), "sub-reply carries plist");
                if (plist) {
                    const std::string xml = bytes_to_str(*plist);
                    expect(xml.find("<key>Count</key><integer>99</integer>") != std::string::npos, "Count == 99");
                    expect(xml.find("<key>Pi</key><real>3.5</real>") != std::string::npos, "Pi == 3.5");
                    expect(xml.find("<key>Enabled</key><true/>") != std::string::npos, "Enabled == true");
                    expect(xml.find("Greeting") == std::string::npos, "deleted key Greeting omitted");
                }
            }
        }
    }

    if (g_failures != 0) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "host-cfprefsd ok\n";
    return 0;
}
