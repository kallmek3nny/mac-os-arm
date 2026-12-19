#include "macosarm/address_space.hpp"
#include "macosarm/host_logd.hpp"
#include "macosarm/host_opendirectoryd.hpp"
#include "macosarm/mach_bootstrap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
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

void write_u16_le(std::vector<std::byte>& b, std::size_t off, std::uint16_t v) {
    b[off + 0U] = static_cast<std::byte>(v & 0xffU);
    b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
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

[[nodiscard]] XpcValue make_i64(std::int64_t v) {
    XpcValue out{XpcValue::Kind::int64};
    out.int64_value = v;
    return out;
}

[[nodiscard]] XpcValue make_u64(std::uint64_t v) {
    XpcValue out{XpcValue::Kind::uint64};
    out.uint64_value = v;
    return out;
}

[[nodiscard]] XpcValue make_str(std::string s) {
    XpcValue out{XpcValue::Kind::string};
    out.string_value = std::move(s);
    return out;
}

[[nodiscard]] XpcValue make_data(std::vector<std::byte> d) {
    XpcValue out{XpcValue::Kind::data};
    out.data_value = std::move(d);
    return out;
}

[[nodiscard]] std::vector<std::byte> u32_bytes(std::uint32_t v) {
    return {
        static_cast<std::byte>(v & 0xffU),
        static_cast<std::byte>((v >> 8U) & 0xffU),
        static_cast<std::byte>((v >> 16U) & 0xffU),
        static_cast<std::byte>((v >> 24U) & 0xffU),
    };
}

[[nodiscard]] std::vector<std::byte> str_bytes(std::string_view s) {
    std::vector<std::byte> out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    }
    return out;
}

[[nodiscard]] std::optional<std::vector<std::byte>> take_queued_message(
    MachContext& ctx,
    std::uint32_t port) {
    const auto* msg = ctx.peek_message(port);
    if (!msg) return std::nullopt;
    std::vector<std::byte> copy = *msg;
    (void)ctx.pop_message(port);
    return copy;
}

[[nodiscard]] std::optional<XpcDictionary> send_xpc_rpc(
    MachContext& ctx,
    std::uint32_t service_port,
    const XpcDictionary& req_dict) {
    const auto reply_port = ctx.allocate_reply_port();
    expect(reply_port.has_value(), "allocate reply port");
    if (!reply_port) return std::nullopt;

    auto msg = build_xpc_mach_message(*reply_port, kXpcMessageIdRequest, req_dict);
    MachContext::HostMachRequest req{};
    req.destination_port = service_port;
    req.reply_port = *reply_port;
    req.message_id = kXpcMessageIdRequest;
    req.complex = (read_u32_le(msg, 0U) & 0x80000000U) != 0U;
    req.bytes = msg;

    const auto kr = ctx.dispatch_host_service(req);
    expect(kr == kMachMsgSuccess, "dispatch_host_service succeeded");
    const auto popped = take_queued_message(ctx, *reply_port);
    expect(popped.has_value(), "received XPC reply");
    if (!popped) return std::nullopt;
    const bool reply_complex = (read_u32_le(*popped, 0U) & 0x80000000U) != 0U;
    const auto body_off = mach_inline_body_offset(*popped, reply_complex);
    expect(body_off.has_value(), "reply body offset");
    if (!body_off) return std::nullopt;
    return parse_xpc_dictionary(std::span<const std::byte>(*popped).subspan(*body_off));
}

void test_opendirectoryd() {
    MachContext ctx;
    install_host_bootstrap(ctx);
    install_host_opendirectoryd(ctx);

    const auto mbr_port = ctx.lookup_host_service(kHostOpendirectorydMembershipServiceName);
    const auto lib_port = ctx.lookup_host_service(kHostOpendirectorydLibinfoServiceName);
    expect(mbr_port.has_value(), "lookup opendirectoryd.membership");
    expect(lib_port.has_value(), "lookup opendirectoryd.libinfo");
    if (!mbr_port || !lib_port) return;

    // 1. Translate UID 501 -> UUID.
    XpcDictionary req1;
    req1.entries.push_back({"rpc_name", make_str("mbr_identifier_translate")});
    req1.entries.push_back({"rpc_version", make_i64(2)});
    req1.entries.push_back({"type", make_i64(0)});        // ID_TYPE_UID
    req1.entries.push_back({"requesting", make_i64(6)});  // ID_TYPE_UUID
    req1.entries.push_back({"identifier", make_data(u32_bytes(501U))});
    const auto rep1 = send_xpc_rpc(ctx, *mbr_port, req1);
    expect(rep1 && rep1->get_int64("error").value_or(-1) == 0, "uid->uuid error == 0");
    expect(rep1 && rep1->get_int64("rectype").value_or(0) == 1, "uid->uuid rectype == 1 (user)");
    const auto user_uuid = rep1 ? rep1->get_data("identifier") : std::nullopt;
    expect(user_uuid && user_uuid->size() == 16U, "uid->uuid 16-byte UUID");
    if (!user_uuid) return;

    // 2. Translate username "macosarm" -> UUID and check exact match.
    XpcDictionary req2;
    req2.entries.push_back({"rpc_name", make_str("mbr_identifier_translate")});
    req2.entries.push_back({"rpc_version", make_i64(2)});
    req2.entries.push_back({"type", make_i64(4)});        // ID_TYPE_USERNAME
    req2.entries.push_back({"requesting", make_i64(6)});  // ID_TYPE_UUID
    req2.entries.push_back({"identifier", make_data(str_bytes("macosarm"))});
    const auto rep2 = send_xpc_rpc(ctx, *mbr_port, req2);
    const auto name_uuid = rep2 ? rep2->get_data("identifier") : std::nullopt;
    expect(name_uuid && name_uuid->size() == 16U &&
           std::equal(name_uuid->begin(), name_uuid->end(), user_uuid->begin()),
           "username->uuid matches uid->uuid");

    // 3. Translate UUID -> UID_OR_GID (30) back to 501.
    XpcDictionary req3;
    req3.entries.push_back({"rpc_name", make_str("mbr_identifier_translate")});
    req3.entries.push_back({"type", make_i64(6)});
    req3.entries.push_back({"requesting", make_i64(30)});
    req3.entries.push_back({"identifier", make_data(std::vector<std::byte>(user_uuid->begin(), user_uuid->end()))});
    const auto rep3 = send_xpc_rpc(ctx, *mbr_port, req3);
    const auto back_id = rep3 ? rep3->get_data("identifier") : std::nullopt;
    expect(back_id && back_id->size() == 4U && read_u32_le(*back_id, 0U) == 501U,
           "uuid->id round-trip == 501");

    // 4. Membership checks: macosarm in staff(20) == true, wheel(0) == false, ssh service == true.
    XpcDictionary req4;
    req4.entries.push_back({"rpc_name", make_str("mbr_check_membership")});
    req4.entries.push_back({"user_idtype", make_i64(6)});
    req4.entries.push_back({"user_id", make_data(std::vector<std::byte>(user_uuid->begin(), user_uuid->end()))});
    req4.entries.push_back({"group_idtype", make_i64(1)});
    req4.entries.push_back({"group_id", make_data(u32_bytes(20U))});
    const auto rep4 = send_xpc_rpc(ctx, *mbr_port, req4);
    expect(rep4 && rep4->get_int64("error").value_or(-1) == 0 && rep4->get_bool("ismember").value_or(false),
           "macosarm is member of staff(20)");

    XpcDictionary req5;
    req5.entries.push_back({"rpc_name", make_str("mbr_check_membership")});
    req5.entries.push_back({"user_idtype", make_i64(6)});
    req5.entries.push_back({"user_id", make_data(std::vector<std::byte>(user_uuid->begin(), user_uuid->end()))});
    req5.entries.push_back({"group_idtype", make_i64(1)});
    req5.entries.push_back({"group_id", make_data(u32_bytes(0U))});
    const auto rep5 = send_xpc_rpc(ctx, *mbr_port, req5);
    expect(rep5 && rep5->get_int64("error").value_or(-1) == 0 && !rep5->get_bool("ismember").value_or(true),
           "macosarm is not member of wheel(0)");

    // 5. Libinfo RPCs: getpwuid, getgrouplist, getservbyname, getpwent.
    XpcDictionary req6;
    req6.entries.push_back({"rpc_name", make_str("getpwuid")});
    req6.entries.push_back({"uid", make_i64(501)});
    const auto rep6 = send_xpc_rpc(ctx, *lib_port, req6);
    expect(rep6 && rep6->get_string("pw_name").value_or("") == "macosarm" &&
           rep6->get_string("pw_dir").value_or("") == "/Users/macosarm",
           "libinfo getpwuid(501) returns macosarm");

    XpcDictionary req7;
    req7.entries.push_back({"rpc_name", make_str("getgrouplist")});
    req7.entries.push_back({"name", make_str("macosarm")});
    req7.entries.push_back({"ngroups", make_i64(16)});
    const auto rep7 = send_xpc_rpc(ctx, *lib_port, req7);
    const auto gl_data = rep7 ? rep7->get_data("groups") : std::nullopt;
    const auto gl_cnt = rep7 ? rep7->get_int64("count").value_or(0) : 0;
    expect(gl_data && gl_cnt >= 3 && gl_data->size() == static_cast<std::size_t>(gl_cnt) * 4U &&
           read_u32_le(*gl_data, 0U) == 20U,
           "libinfo getgrouplist(macosarm) includes primary gid 20 and secondary groups");

    XpcDictionary req8;
    req8.entries.push_back({"rpc_name", make_str("getservbyname")});
    req8.entries.push_back({"name", make_str("https")});
    req8.entries.push_back({"proto", make_str("tcp")});
    const auto rep8 = send_xpc_rpc(ctx, *lib_port, req8);
    expect(rep8 && rep8->get_int64("s_port").value_or(0) == 443 &&
           rep8->get_string("s_proto").value_or("") == "tcp",
           "libinfo getservbyname(https/tcp) == 443");
}

void test_logd() {
    MachContext ctx;
    install_host_bootstrap(ctx);

    // Prepare a synthetic 256 KB guest firehose buffer in a GuestAddressSpace.
    GuestAddressSpace space;
    constexpr std::uint64_t kFbAddr = 0x10000000ULL;
    constexpr std::size_t kFbSize = 0x40000U;
    const auto mapped = space.map(kFbAddr, kFbSize, Protection::read | Protection::write);
    expect(static_cast<bool>(mapped), "map firehose guest buffer");

    std::vector<std::byte> fb_init(kFbSize, std::byte{0});
    // Pre-populate slots 0..3 like _firehose_buffer_create, plus slot 4 -> chunk 5.
    write_u16_le(fb_init, 0x000U, 1U);
    write_u16_le(fb_init, 0x002U, 2U);
    write_u16_le(fb_init, 0x004U, 3U);
    write_u16_le(fb_init, 0x006U, 4U);
    write_u16_le(fb_init, 0x008U, 5U); // slot 4 points to chunk 5
    write_u16_le(fb_init, 0x140U, 5U); // io_ring_tail = 5 (one pending chunk!)

    // Populate chunk 5 (at offset 0x5000) with 2 tracepoints.
    const std::size_t c5 = 5U * 0x1000U;
    // Tracepoint 0 at c5 + 0x10: header (24 bytes) + 8-byte payload -> next at 0x30.
    write_u64_le(fb_init, c5 + 0x08U, 100000ULL);              // fc_timestamp
    fb_init[c5 + 0x06U] = std::byte{0};                        // persist stream
    write_u64_le(fb_init, c5 + 0x10U, 0x1234567800010004ULL);  // ft_id (ns=4 log, type=0, flags=1, code=0x12345678)
    write_u64_le(fb_init, c5 + 0x18U, 0x42ULL);                // ft_thread
    write_u64_le(fb_init, c5 + 0x20U, (8ULL << 48U) | 50ULL);  // len=8, ts_delta=50
    write_u64_le(fb_init, c5 + 0x28U, 0xdeadbeefcafebabeULL);  // payload

    // Tracepoint 1 at c5 + 0x30: header (24 bytes) + 4-byte payload -> end at 0x4c (aligned 0x50).
    write_u64_le(fb_init, c5 + 0x30U, 0x0000abcd00021104ULL);  // ft_id (ns=4, type=0x11 fault)
    write_u64_le(fb_init, c5 + 0x38U, 0x43ULL);
    write_u64_le(fb_init, c5 + 0x40U, (4ULL << 48U) | 99ULL);  // len=4, ts_delta=99
    write_u32_le(fb_init, c5 + 0x48U, 0x11223344U);
    write_u16_le(fb_init, c5 + 0x00U, 0x50U);                  // fc_pos_next_off

    expect(static_cast<bool>(space.write(kFbAddr, fb_init)), "write synthetic firehose buffer");

    auto logd = install_host_logd(ctx);
    const auto logd_port = ctx.lookup_host_service(kHostLogdServiceName);
    const auto events_port = ctx.lookup_host_service(kHostLogdEventsServiceName);
    expect(logd_port.has_value(), "lookup com.apple.logd");
    expect(events_port.has_value(), "lookup com.apple.logd.events");
    if (!logd_port || !events_port) return;

    // Register firehose memory entry + comm ports.
    const std::uint32_t mem_port = ctx.register_guest_memory_entry(kFbAddr, kFbSize);
    const auto comm_sync = ctx.allocate_reply_port();
    const auto comm_async = ctx.allocate_reply_port();
    const auto recv_port = ctx.allocate_reply_port();
    expect(mem_port != 0U && comm_sync && comm_async && recv_port, "allocate firehose ports");
    if (!comm_sync || !comm_async || !recv_port) return;

    std::vector<std::byte> reg_msg(0x70U, std::byte{0});
    write_u32_le(reg_msg, 0U, 0x80000013U); // complex
    write_u32_le(reg_msg, 4U, 0x70U);
    write_u32_le(reg_msg, 8U, *logd_port);
    write_u32_le(reg_msg, 20U, 0x2d50U);    // firehose_register
    write_u32_le(reg_msg, 24U, 5U);         // 5 port descriptors
    write_u32_le(reg_msg, 28U, mem_port);
    write_u32_le(reg_msg, 40U, *comm_sync);
    write_u32_le(reg_msg, 52U, *comm_async);
    write_u32_le(reg_msg, 64U, *recv_port);
    write_u64_le(reg_msg, 0x60U, kFbSize);

    MachContext::HostMachRequest reg_req{};
    reg_req.destination_port = *logd_port;
    reg_req.message_id = 0x2d50U;
    reg_req.complex = true;
    reg_req.bytes = reg_msg;
    reg_req.address_space = &space;
    expect(ctx.dispatch_host_service(reg_req) == kMachMsgSuccess, "firehose_register dispatched");

    // Test should_send_strings (0x2d54 -> 0x2db8).
    const auto sss_reply = ctx.allocate_reply_port();
    expect(sss_reply.has_value(), "allocate sss reply port");
    if (!sss_reply) return;
    std::vector<std::byte> sss_msg(0x18U, std::byte{0});
    write_u32_le(sss_msg, 20U, 0x2d54U);
    MachContext::HostMachRequest sss_req{};
    sss_req.destination_port = *comm_sync;
    sss_req.reply_port = *sss_reply;
    sss_req.message_id = 0x2d54U;
    sss_req.bytes = sss_msg;
    sss_req.address_space = &space;
    expect(ctx.dispatch_host_service(sss_req) == kMachMsgSuccess, "should_send_strings dispatched");
    const auto sss_pop = take_queued_message(ctx, *sss_reply);
    expect(sss_pop && sss_pop->size() == 0x28U &&
           read_u32_le(*sss_pop, 20U) == 0x2db8U &&
           read_u32_le(*sss_pop, 0x20U) == 0U &&
           read_u32_le(*sss_pop, 0x24U) == 1U,
           "should_send_strings returned 1");

    // Test push_and_wait (0x2d51 -> 0x2db5) draining chunk 5 with 2 tracepoints!
    const auto pw_reply = ctx.allocate_reply_port();
    expect(pw_reply.has_value(), "allocate push_and_wait reply port");
    if (!pw_reply) return;
    std::vector<std::byte> pw_msg(0x18U, std::byte{0});
    write_u32_le(pw_msg, 20U, 0x2d51U);
    MachContext::HostMachRequest pw_req{};
    pw_req.destination_port = *comm_sync;
    pw_req.reply_port = *pw_reply;
    pw_req.message_id = 0x2d51U;
    pw_req.bytes = pw_msg;
    pw_req.address_space = &space;
    expect(ctx.dispatch_host_service(pw_req) == kMachMsgSuccess, "push_and_wait dispatched");
    const auto pw_pop = take_queued_message(ctx, *pw_reply);
    expect(pw_pop && pw_pop->size() == 0x38U &&
           read_u32_le(*pw_pop, 20U) == 0x2db5U &&
           read_u32_le(*pw_pop, 0x20U) == 0U &&
           read_u64_le(*pw_pop, 0x24U) == 5ULL &&
           read_u64_le(*pw_pop, 0x2cU) == 0ULL,
           "push_and_wait returned fsr_io_tail=5, fsr_mem_tail=0");

    // Test push_async (0x2d52 -> push_notify_async 0x2db6 on recv_port).
    std::vector<std::byte> pa_msg(0x24U, std::byte{0});
    write_u32_le(pa_msg, 20U, 0x2d52U);
    MachContext::HostMachRequest pa_req{};
    pa_req.destination_port = *comm_async;
    pa_req.message_id = 0x2d52U;
    pa_req.bytes = pa_msg;
    pa_req.address_space = &space;
    expect(ctx.dispatch_host_service(pa_req) == kMachMsgSuccess, "push_async dispatched");
    const auto pa_notify = take_queued_message(ctx, *recv_port);
    expect(pa_notify && pa_notify->size() == 0x34U &&
           read_u32_le(*pa_notify, 20U) == 0x2db6U &&
           read_u64_le(*pa_notify, 0x20U) == 5ULL,
           "push_async delivered push_notify_async (0x2db6) to recv_port");

    // Test com.apple.logd.events oversize message (operation = 3).
    XpcDictionary ov;
    ov.entries.push_back({"operation", make_u64(3ULL)});
    ov.entries.push_back({"stream_id", make_u64(0ULL)});
    ov.entries.push_back({"message_id", make_u64(7ULL)});
    ov.entries.push_back({"ts", make_u64(123456ULL)});
    ov.entries.push_back({"pubdata", make_data(str_bytes("oversize-payload"))});
    const auto ov_rep = send_xpc_rpc(ctx, *events_port, ov);
    expect(ov_rep && ov_rep->get_int64("error").value_or(-1) == 0, "logd.events oversize accepted");

    const auto s = logd->stats();
    expect(s.register_count == 1ULL, "stats.register_count == 1");
    expect(s.push_sync_count == 1ULL, "stats.push_sync_count == 1");
    expect(s.push_async_count == 1ULL, "stats.push_async_count == 1");
    expect(s.drained_chunk_count == 1ULL, "stats.drained_chunk_count == 1");
    expect(s.tracepoint_count == 2ULL, "stats.tracepoint_count == 2");
    expect(s.oversize_count == 1ULL, "stats.oversize_count == 1");

    const auto tps = logd->tracepoints();
    expect(tps.size() == 2U && tps[0].ft_code == 0x12345678U && tps[0].timestamp == 100050ULL &&
           tps[1].ft_type == 0x11U && tps[1].payload.size() == 4U,
           "parsed firehose tracepoints match chunk payload");
}

} // namespace

int main() {
    test_opendirectoryd();
    test_logd();
    if (g_failures != 0) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "host opendirectoryd + logd tests passed\n";
    return 0;
}
