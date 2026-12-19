#include "macosarm/host_cfprefsd.hpp"
#include "macosarm/host_keychain.hpp"
#include "macosarm/host_logd.hpp"
#include "macosarm/host_notifyd.hpp"
#include "macosarm/mach_bootstrap.hpp"
#include "macosarm/posix_shm.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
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

[[nodiscard]] std::uint32_t read_u32_le(std::span<const std::byte> b, std::size_t off) {
    if (off + 4U > b.size()) return 0U;
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 0U])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 1U])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 2U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 3U])) << 24U);
}

[[nodiscard]] std::uint64_t read_u64_le(std::span<const std::byte> b, std::size_t off) {
    return static_cast<std::uint64_t>(read_u32_le(b, off)) |
           (static_cast<std::uint64_t>(read_u32_le(b, off + 4U)) << 32U);
}

void write_u32_le(std::vector<std::byte>& b, std::size_t off, std::uint32_t v) {
    b[off + 0U] = static_cast<std::byte>(v & 0xffU);
    b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    b[off + 2U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    b[off + 3U] = static_cast<std::byte>((v >> 24U) & 0xffU);
}

void write_u64_le(std::vector<std::byte>& b, std::size_t off, std::uint64_t v) {
    write_u32_le(b, off, static_cast<std::uint32_t>(v & 0xffffffffULL));
    write_u32_le(b, off + 4U, static_cast<std::uint32_t>(v >> 32U));
}

[[nodiscard]] std::optional<std::vector<std::byte>> take_reply(MachContext& ctx, std::uint32_t port) {
    const auto* msg = ctx.peek_message(port);
    if (!msg) return std::nullopt;
    std::vector<std::byte> copy = *msg;
    (void)ctx.pop_message(port);
    return copy;
}

[[nodiscard]] XpcValue xpc_i64(std::int64_t v) {
    XpcValue out{XpcValue::Kind::int64};
    out.int64_value = v;
    return out;
}

[[nodiscard]] XpcValue xpc_u64(std::uint64_t v) {
    XpcValue out{XpcValue::Kind::uint64};
    out.uint64_value = v;
    return out;
}

[[nodiscard]] XpcValue xpc_str(std::string s) {
    XpcValue out{XpcValue::Kind::string};
    out.string_value = std::move(s);
    return out;
}

[[nodiscard]] XpcValue xpc_data(std::vector<std::byte> d) {
    XpcValue out{XpcValue::Kind::data};
    out.data_value = std::move(d);
    return out;
}

[[nodiscard]] std::optional<XpcDictionary> send_xpc(
    MachContext& ctx, std::uint32_t svc_port, const XpcDictionary& req_dict) {
    const auto rep_port = ctx.allocate_reply_port();
    if (!rep_port) return std::nullopt;
    auto msg = build_xpc_mach_message(*rep_port, kXpcMessageIdRequest, req_dict);
    MachContext::HostMachRequest req{};
    req.destination_port = svc_port;
    req.reply_port = *rep_port;
    req.message_id = kXpcMessageIdRequest;
    req.complex = (read_u32_le(msg, 0U) & 0x80000000U) != 0U;
    req.bytes = msg;
    if (ctx.dispatch_host_service(req) != kMachMsgSuccess) return std::nullopt;
    const auto rep = take_reply(ctx, *rep_port);
    if (!rep) return std::nullopt;
    const bool complex = (read_u32_le(*rep, 0U) & 0x80000000U) != 0U;
    const auto off = mach_inline_body_offset(*rep, complex);
    if (!off) return std::nullopt;
    return parse_xpc_dictionary(std::span<const std::byte>(*rep).subspan(*off));
}

[[nodiscard]] std::vector<std::byte> make_notify_mig(
    std::uint32_t dest, std::uint32_t reply, std::uint32_t id, std::size_t size) {
    std::vector<std::byte> m(size, std::byte{0});
    write_u32_le(m, 0U, 0x1513U);
    write_u32_le(m, 4U, static_cast<std::uint32_t>(size));
    write_u32_le(m, 8U, dest);
    write_u32_le(m, 12U, reply);
    write_u32_le(m, 20U, id);
    m[29U] = std::byte{1}; // NDR
    return m;
}

[[nodiscard]] std::optional<std::vector<std::byte>> call_notify(
    MachContext& ctx, std::uint32_t notify_port, std::vector<std::byte> req_msg, std::uint32_t reply_port) {
    MachContext::HostMachRequest req{};
    req.destination_port = notify_port;
    req.reply_port = reply_port;
    req.message_id = read_u32_le(req_msg, 20U);
    req.bytes = req_msg;
    if (ctx.dispatch_host_service(req) != kMachMsgSuccess) return std::nullopt;
    if (reply_port == 0U) return std::vector<std::byte>{};
    return take_reply(ctx, reply_port);
}

void test_shared_notifyd_cfprefsd_keychain_logd() {
    auto shm = std::make_shared<PosixShmRegistry>();
    auto notify_bus = create_host_notifyd_bus(shm);
    auto prefs_store = create_host_cfprefsd_store(shm);
    auto kc_store = create_host_keychain_store();
    auto logd_session = std::make_shared<HostLogdSession>();

    MachContext parent;
    MachContext child;
    expect(parent.process_id() != child.process_id(), "parent and child have distinct PIDs");

    for (MachContext* ctx : {&parent, &child}) {
        install_host_bootstrap(*ctx);
        install_host_notifyd(*ctx, notify_bus);
        install_host_cfprefsd(*ctx, prefs_store);
        install_host_keychain(*ctx, kc_store);
        (void)install_host_logd(*ctx, {}, logd_session);
    }

    // 1. Cross-process notifyd: parent and child BOTH use token=1 without colliding!
    const auto p_notify = parent.lookup_host_service(kHostNotifydServiceName);
    const auto c_notify = child.lookup_host_service(kHostNotifydServiceName);
    const auto p_rep = parent.allocate_reply_port();
    const auto c_rep = child.allocate_reply_port();
    expect(p_notify && c_notify && p_rep && c_rep, "notifyd ports ready in parent & child");
    if (!p_notify || !c_notify || !p_rep || !c_rep) return;

    const std::string nname = "com.macosarm.mp.ready";
    const auto build_reg_check = [&](std::uint32_t dst, std::uint32_t rep, std::uint32_t tok) {
        const std::size_t aligned = (nname.size() + 3U) & ~std::size_t{3U};
        auto m = make_notify_mig(dst, rep, 1000U + 12U, 0x28U + aligned + 4U);
        write_u32_le(m, 0x24U, static_cast<std::uint32_t>(nname.size()));
        std::memcpy(m.data() + 0x28U, nname.data(), nname.size());
        write_u32_le(m, 0x28U + aligned, tok);
        return m;
    };

    const auto pr1 = call_notify(parent, *p_notify, build_reg_check(*p_notify, *p_rep, 1U), *p_rep);
    const auto cr1 = call_notify(child, *c_notify, build_reg_check(*c_notify, *c_rep, 1U), *c_rep);
    expect(pr1 && cr1 && pr1->size() >= 0x38U && cr1->size() >= 0x38U, "parent & child register_check succeeded");
    const std::uint32_t p_slot = read_u32_le(*pr1, 0x28U);
    const std::uint32_t c_slot = read_u32_le(*cr1, 0x28U);
    expect(p_slot == c_slot && p_slot >= 1U, "parent and child map same notifyd shm slot");

    // Parent baseline check (clears initial change).
    auto p_chk = make_notify_mig(*p_notify, *p_rep, 1000U + 2U, 0x24U);
    write_u32_le(p_chk, 0x20U, 1U);
    (void)call_notify(parent, *p_notify, p_chk, *p_rep);

    // Child sets 64-bit state to 0x4343 and posts notification!
    auto c_set = make_notify_mig(*c_notify, *c_rep, 1000U + 20U, 0x2cU);
    write_u32_le(c_set, 0x20U, 1U);
    write_u64_le(c_set, 0x24U, 0x4343ULL);
    const auto cs_rep = call_notify(child, *c_notify, c_set, *c_rep);
    expect(cs_rep && read_u32_le(*cs_rep, 0x2cU) == 0U, "child notify_set_state succeeded");

    const std::size_t aligned = (nname.size() + 3U) & ~std::size_t{3U};
    auto c_post = make_notify_mig(*c_notify, *c_rep, 1000U + 8U, 0x28U + aligned);
    write_u32_le(c_post, 0x24U, static_cast<std::uint32_t>(nname.size()));
    std::memcpy(c_post.data() + 0x28U, nname.data(), nname.size());
    const auto cp_rep = call_notify(child, *c_notify, c_post, *c_rep);
    expect(cp_rep && read_u32_le(*cp_rep, 0x2cU) == 0U, "child notify_post succeeded");

    // Parent now observes changed == 1 AND state == 0x4343!
    const auto p_chk2 = call_notify(parent, *p_notify, p_chk, *p_rep);
    expect(p_chk2 && read_u32_le(*p_chk2, 0x24U) == 1U, "parent notify_check observes child's post");
    auto p_get = make_notify_mig(*p_notify, *p_rep, 1000U + 18U, 0x24U);
    write_u32_le(p_get, 0x20U, 1U);
    const auto pg_rep = call_notify(parent, *p_notify, p_get, *p_rep);
    expect(pg_rep && read_u64_le(*pg_rep, 0x24U) == 0x4343ULL, "parent notify_get_state observes child's 64-bit state");

    // 2. Cross-process cfprefsd: parent writes key -> child reads & updates -> parent sees update!
    const auto p_prefs = parent.lookup_host_service(kHostCfprefsdAgentServiceName);
    const auto c_prefs = child.lookup_host_service(kHostCfprefsdAgentServiceName);
    expect(p_prefs && c_prefs, "cfprefsd agent registered in both processes");
    if (!p_prefs || !c_prefs) return;

    XpcDictionary set1{};
    set1.entries.push_back({"CFPreferencesOperation", xpc_i64(1)});
    set1.entries.push_back({"CFPreferencesDomain", xpc_str("com.macosarm.mp")});
    set1.entries.push_back({"Key", xpc_str("Greeting")});
    set1.entries.push_back({"Value", xpc_str("from_parent")});
    const auto ps1 = send_xpc(parent, *p_prefs, set1);
    expect(ps1.has_value(), "parent cfprefsd write succeeded");

    XpcDictionary read_dom{};
    read_dom.entries.push_back({"CFPreferencesOperation", xpc_i64(1)});
    read_dom.entries.push_back({"CFPreferencesDomain", xpc_str("com.macosarm.mp")});
    const auto cr_dom = send_xpc(child, *c_prefs, read_dom);
    const auto plist = cr_dom ? cr_dom->get_data("CFPreferencesPropertyList") : std::nullopt;
    std::string xml;
    if (plist) {
        xml.assign(reinterpret_cast<const char*>(plist->data()), plist->size());
    }
    expect(xml.find("from_parent") != std::string::npos, "child cfprefsd reads parent's written key");

    // 3. Cross-process Keychain: parent adds item -> child copies matching!
    const auto p_kc = parent.lookup_host_service("com.apple.securityd.xpc");
    const auto c_kc = child.lookup_host_service("com.apple.securityd.xpc");
    expect(p_kc && c_kc, "keychain registered in both processes");
    if (!p_kc || !c_kc) return;

    auto make_query_der = [&](bool include_val) {
        DerPlistValue root{};
        root.kind = DerPlistValue::Kind::dictionary;
        root.dict_val = std::make_shared<DerPlistDict>();
        auto str_v = [](std::string s) {
            DerPlistValue v{};
            v.kind = DerPlistValue::Kind::string;
            v.str_val = std::move(s);
            return v;
        };
        root.dict_val->entries.push_back({"class", str_v("genp")});
        root.dict_val->entries.push_back({"svce", str_v("com.macosarm.mp.kc")});
        root.dict_val->entries.push_back({"acct", str_v("shared")});
        if (include_val) {
            DerPlistValue d{};
            d.kind = DerPlistValue::Kind::data;
            d.data_val = {std::byte{'O'}, std::byte{'K'}, std::byte{'4'}, std::byte{'3'}};
            root.dict_val->entries.push_back({"v_Data", std::move(d)});
        } else {
            DerPlistValue b{};
            b.kind = DerPlistValue::Kind::boolean;
            b.bool_val = true;
            root.dict_val->entries.push_back({"r_Data", b});
        }
        return encode_der_plist(root);
    };

    XpcDictionary kc_add{};
    kc_add.entries.push_back({"operation", xpc_u64(kSecXpcOpItemAdd)});
    kc_add.entries.push_back({"query", xpc_data(make_query_der(true))});
    const auto add_rep = send_xpc(parent, *p_kc, kc_add);
    expect(add_rep && !add_rep->find("error"), "parent Keychain SecItemAdd succeeded");

    XpcDictionary kc_find{};
    kc_find.entries.push_back({"operation", xpc_u64(kSecXpcOpItemCopyMatching)});
    kc_find.entries.push_back({"query", xpc_data(make_query_der(false))});
    const auto find_rep = send_xpc(child, *c_kc, kc_find);
    const auto status_der = find_rep ? find_rep->get_data("status") : std::nullopt;
    const auto parsed_secret = status_der ? parse_der_plist(*status_der) : std::nullopt;
    expect(parsed_secret && parsed_secret->kind == DerPlistValue::Kind::data &&
           parsed_secret->data_val.size() == 4U &&
           parsed_secret->data_val[0] == std::byte{'O'} &&
           parsed_secret->data_val[3] == std::byte{'3'},
           "child Keychain SecItemCopyMatching reads parent's secret");

    // 4. Cross-process logd session aggregation!
    const auto p_ev = parent.lookup_host_service(kHostLogdEventsServiceName);
    const auto c_ev = child.lookup_host_service(kHostLogdEventsServiceName);
    expect(p_ev && c_ev, "logd.events registered in both processes");
    if (p_ev && c_ev) {
        XpcDictionary ov{};
        ov.entries.push_back({"operation", xpc_u64(3ULL)});
        ov.entries.push_back({"message_id", xpc_u64(1ULL)});
        (void)send_xpc(parent, *p_ev, ov);
        (void)send_xpc(child, *c_ev, ov);
        expect(logd_session->stats().oversize_count == 2ULL,
               "shared HostLogdSession aggregates events across parent and child");
    }
}

} // namespace

int main() {
    test_shared_notifyd_cfprefsd_keychain_logd();
    if (g_failures != 0) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "multiprocess shared daemons tests passed\n";
    return 0;
}
