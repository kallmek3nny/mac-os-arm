#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/host_display.hpp"
#include "macosarm/host_windowserver.hpp"
#include "macosarm/mach_bootstrap.hpp"
#include "macosarm/mach_trap.hpp"
#include "macosarm/us_keyboard.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace {

using namespace macosarm;

int g_failures = 0;

void expect(bool condition, const char* label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++g_failures;
    }
}

void put_u32(std::span<std::byte> bytes, std::size_t offset, std::uint32_t value) noexcept {
    bytes[offset] = static_cast<std::byte>(value & 0xffU);
    bytes[offset + 1] = static_cast<std::byte>((value >> 8U) & 0xffU);
    bytes[offset + 2] = static_cast<std::byte>((value >> 16U) & 0xffU);
    bytes[offset + 3] = static_cast<std::byte>((value >> 24U) & 0xffU);
}

void put_u64(std::span<std::byte> bytes, std::size_t offset, std::uint64_t value) noexcept {
    put_u32(bytes, offset, static_cast<std::uint32_t>(value));
    put_u32(bytes, offset + 4, static_cast<std::uint32_t>(value >> 32U));
}

[[nodiscard]] std::uint32_t get_u32(std::span<const std::byte> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[offset])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[offset + 1])) << 8U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[offset + 2])) << 16U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[offset + 3])) << 24U);
}

[[nodiscard]] std::uint64_t get_u64(std::span<const std::byte> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint64_t>(get_u32(bytes, offset)) |
        (static_cast<std::uint64_t>(get_u32(bytes, offset + 4)) << 32U);
}

constexpr std::uint64_t kBufBase = 0x10000000ULL;
constexpr std::uint64_t kOolBase = 0x10010000ULL;

struct Fixture {
    GuestAddressSpace vm;
    MachContext ctx;

    Fixture() {
        const auto rw = Protection::read | Protection::write;
        expect(static_cast<bool>(vm.map(kBufBase, GuestAddressSpace::kPageSize * 2U, rw)), "map message buffer");
        expect(static_cast<bool>(vm.map(kOolBase, GuestAddressSpace::kPageSize * 2U, rw)), "map OOL buffer");
    }

    std::uint32_t mach_trap(std::int64_t number, std::initializer_list<std::uint64_t> args) {
        CpuState state{};
        state.x[16] = static_cast<std::uint64_t>(number);
        std::size_t i = 0;
        for (std::uint64_t v : args) state.x[i++] = v;
        const auto res = dispatch_mach_trap(
            state, vm, {StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none}, ctx);
        expect(static_cast<bool>(res), "mach trap dispatched without host error");
        return static_cast<std::uint32_t>(state.x[0]);
    }
};

void test_us_keyboard() {
    using us_keyboard::stroke;
    std::array<bool, 128> occupied{};
    for (const auto key : us_keyboard::keys) {
        expect(key.code < occupied.size() && !occupied[key.code], "unique virtual US keyboard code");
        if (key.code >= occupied.size()) continue;
        occupied[key.code] = true;
        const auto plain = stroke(key.plain, false);
        const auto shifted = stroke(key.shifted, false);
        expect(plain && plain->code == key.code && !plain->modifiers, "unshifted layout round trip");
        expect(shifted && shifted->code == key.code && shifted->modifiers == (key.plain == key.shifted ? 0U : 0x20000U),
               "shifted layout round trip");
    }
    for (unsigned char ch = 32; ch <= 126; ++ch) {
        const auto key = stroke(ch, false);
        expect(key && key->character == ch, "US layout covers printable ASCII");
    }
    const auto check = [](unsigned char ch, bool command, unsigned code, unsigned mods, unsigned result) {
        const auto key = stroke(ch, command);
        return key && key->code == code && key->modifiers == mods && key->character == result;
    };
    expect(check('!', false, 0x12, 0x20000, '!') && check('?', false, 0x2c, 0x20000, '?') &&
           check('C', true, 0x08, 0x100008, 'c') && check('+', true, 0x18, 0x120008, '+') &&
           check(',', true, 0x2b, 0x100008, ','), "punctuation, command aliases and shifted shortcuts");
    expect(check('\n', false, 0x24, 0, '\n') && check(127, false, 0x33, 0, 127) &&
           !stroke(0, false) && !stroke(0xff, true), "control aliases and unrepresentable characters");
    expect(us_keyboard::Key{0, 'a', 'A'}.caps() == 'A' && us_keyboard::Key{0x12, '1', '!'}.caps() == '1',
           "Caps Lock only shifts letters");
}

void test_xpc_codec() {
    XpcDictionary dict{};
    XpcValue s{XpcValue::Kind::string};
    s.string_value = "com.apple.macosarm.display";
    dict.entries.push_back({"name", s});
    XpcValue i64{XpcValue::Kind::int64};
    i64.int64_value = -42;
    dict.entries.push_back({"neg", i64});
    XpcValue u64{XpcValue::Kind::uint64};
    u64.uint64_value = 0x123456789abcdef0ULL;
    dict.entries.push_back({"big", u64});
    XpcValue b{XpcValue::Kind::boolean};
    b.bool_value = true;
    dict.entries.push_back({"flag", b});
    XpcValue d{XpcValue::Kind::data};
    d.data_value = {std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{5}};
    dict.entries.push_back({"blob", d});

    std::vector<std::uint32_t> ports;
    const auto wire = serialize_xpc_dictionary(dict, ports);
    expect(ports.empty(), "plain XPC dictionary emits no port descriptors");
    const auto parsed = parse_xpc_dictionary(wire);
    expect(parsed.has_value(), "XPC v5 dictionary round-trips cleanly");
    if (parsed) {
        expect(parsed->get_string("name") == std::optional<std::string_view>{"com.apple.macosarm.display"},
               "XPC string value matches");
        expect(parsed->get_int64("neg") == std::optional<std::int64_t>{-42}, "XPC int64 value matches");
        expect(parsed->get_uint64("big") == std::optional<std::uint64_t>{0x123456789abcdef0ULL},
               "XPC uint64 value matches");
        const auto blob = parsed->get_data("blob");
        expect(blob.has_value() && blob->size() == 5U && (*blob)[4] == std::byte{5}, "XPC data blob matches");
    }
}

void test_client_pointer() {
    using Event = HostInputEvent;
    HostDisplaySession display(false);
    const auto pointer = [&](Event event, unsigned width = 20, unsigned height = 6) {
        return display.inject_client_pointer(event, width, height);
    };
    const auto take = [&](unsigned kind, int x, int y, unsigned value = 0, unsigned modifiers = 0) {
        const auto event = display.poll_event(0);
        return event.kind == kind && event.x == x && event.y == y &&
               event.button_or_key == value && event.modifiers == modifiers;
    };
    expect(!pointer({Event::kMouseDown, 2, 3}), "ignore input before the first guest frame");
    display.present({10, 12, 40, "test", std::vector<std::uint8_t>(480)});
    expect(!pointer({Event::kMouseDown, 1, 1}, 0, 6) && !pointer({Event::kMouseDown, 1, 1, 2}) &&
           !pointer({Event::kKeyDown}) && !pointer({Event::kMouseUp}) && take(Event::kNone, 0, 0),
           "empty clients, unsupported buttons, non-pointer and orphan release leave the queue empty");
    expect(pointer({Event::kMouseDown, 19, 5, 0, 0x20000}) && !pointer({Event::kMouseDown, 19, 5}) &&
           pointer({Event::kMouseMove, -1, 6}) && pointer({Event::kMouseDown, 8, 3, 1}) &&
           pointer({Event::kScroll, -3, 1, static_cast<unsigned>(-5), 8}), "two buttons and a wheel event");
    expect(take(Event::kMouseDown, 9, 10, 0, 0x20000) && take(Event::kMouseMove, -1, 12) &&
           take(Event::kMouseDown, 4, 6, 1) && take(Event::kScroll, -2, 2, static_cast<unsigned>(-5), 8),
           "map axes independently, preserve wheel delta and keep out-of-bounds motion");
    display.cancel_client_pointer();
    display.cancel_client_pointer();
    expect(take(Event::kMouseUp, -2, 2, 0, 8) && take(Event::kMouseUp, -2, 2, 1, 8) &&
           !pointer({Event::kMouseUp, 3, 4, 1}) && take(Event::kNone, 0, 0), "cancel releases each held button once");

    expect(pointer({Event::kMouseDown, 4, 5, 1}), "start drag before guest resize");
    display.present({20, 6, 80, "resized", std::vector<std::uint8_t>(480)});
    expect(pointer({Event::kMouseMove, 15, 5}) && pointer({Event::kMouseUp, 0, 0, 1}, 0, 0) &&
           take(Event::kMouseDown, 2, 10, 1) && take(Event::kMouseMove, 15, 5) && take(Event::kMouseUp, 15, 5, 1),
           "new frames change the transform and a minimized release uses the last valid position");
    display.inject_event({Event::kMouseDown, 100, 50});
    display.cancel_client_pointer();
    expect(take(Event::kMouseDown, 100, 50) && take(Event::kNone, 0, 0), "scripted guest input bypasses client capture");
    expect(pointer({Event::kMouseMove, INT32_MIN, INT32_MAX}, 1, 1) && take(Event::kMouseMove, INT32_MIN, INT32_MAX) &&
           pointer({Event::kMouseMove, INT32_MIN, INT32_MAX}, UINT32_MAX, UINT32_MAX) && take(Event::kMouseMove, -11, 2),
           "wide arithmetic, saturation and floor conversion at integer limits");
}

void test_host_bootstrap_and_display() {
    Fixture f;
    expect(f.ctx.bootstrap_port() == 0U, "standalone MachContext defaults to null bootstrap port");

    std::optional<HostFramebuffer> captured;
    HostDisplaySession session(false);
    session.inject_event({HostInputEvent::kMouseDown, 210, 149, 0U, 0U, 0U});
    session.inject_event({HostInputEvent::kClose, 0, 0, 0U, 0U, 0U});
    const auto display_port = install_host_display_service(
        f.ctx,
        [&](HostFramebuffer fb) {
            captured = std::move(fb);
            session.present(*captured);
        },
        [&](std::uint32_t timeout_ms) {
            return session.poll_event(timeout_ms);
        });
    expect(f.ctx.bootstrap_port() == MachContext::kDefaultBootstrapPort, "host bootstrap port installed");
    expect(display_port != 0U && f.ctx.is_host_service_port(display_port), "host display service port registered");
    expect(f.ctx.port_type(f.ctx.bootstrap_port()).value == (1U << (kMachPortRightSend + 16U)),
           "bootstrap port reports MACH_PORT_TYPE_SEND");
    expect(f.ctx.mod_port_refs(display_port, kMachPortRightSend, 1) == 0U &&
               f.ctx.deallocate_port(display_port) == 0U,
           "host service ports support mod_refs(+1) and deallocate");

    // 1. task_get_special_port(TASK_BOOTSTRAP_PORT = 4) returns kDefaultBootstrapPort.
    const auto reply = f.ctx.allocate_port(kMachPortRightReceive).value;
    std::array<std::byte, 36> sp_req{};
    put_u32(sp_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(sp_req, 4, static_cast<std::uint32_t>(sp_req.size()));
    put_u32(sp_req, 8, f.ctx.task_self_port());
    put_u32(sp_req, 12, reply);
    put_u32(sp_req, 20, 3409U); // task_get_special_port
    sp_req[28] = std::byte{1};  // little-endian NDR
    put_u32(sp_req, 32, 4U);    // TASK_BOOTSTRAP_PORT
    expect(static_cast<bool>(f.vm.write(kBufBase, sp_req)), "write task_get_special_port request");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 36, 40, reply, 0, 0}) == 0U,
           "task_get_special_port succeeds");
    std::array<std::byte, 40> sp_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, sp_rep)) && get_u32(sp_rep, 28) == MachContext::kDefaultBootstrapPort,
           "task_get_special_port returns host bootstrap port");

    // 2. Modern libxpc bootstrap_look_up3 (XPC v5, routine 207) over mach_msg2.
    XpcDictionary lookup_req{};
    XpcValue name_val{XpcValue::Kind::string};
    name_val.string_value = std::string(kHostDisplayServiceName);
    lookup_req.entries.push_back({"name", name_val});
    std::vector<std::uint32_t> unused_ports;
    const auto xpc_body = serialize_xpc_dictionary(lookup_req, unused_ports);
    std::vector<std::byte> xpc_msg(kMachMsgHeaderSize + xpc_body.size(), std::byte{0});
    put_u32(xpc_msg, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(xpc_msg, 4, static_cast<std::uint32_t>(xpc_msg.size()));
    put_u32(xpc_msg, 8, f.ctx.bootstrap_port());
    put_u32(xpc_msg, 12, reply);
    put_u32(xpc_msg, 20, 0x400000cfU); // bootstrap_look_up3
    std::copy(xpc_body.begin(), xpc_body.end(), xpc_msg.begin() + kMachMsgHeaderSize);
    expect(static_cast<bool>(f.vm.write(kBufBase, xpc_msg)), "write XPC bootstrap lookup");
    const std::uint32_t opts = kMachSendMsg | kMachRcvMsg | kMachRcvTrailerAudit;
    expect(f.mach_trap(kMachTrapMessageOverwrite,
                       {kBufBase, opts, xpc_msg.size(), 512U, reply, 0, 0}) == 0U,
           "XPC bootstrap_look_up3 succeeds");
    std::array<std::byte, 512> xpc_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, xpc_rep)), "read XPC bootstrap reply");
    const auto rep_size = get_u32(xpc_rep, 4);
    expect(get_u32(xpc_rep, 20) == 0x20000000U && get_u32(xpc_rep, 24) == 1U && get_u32(xpc_rep, 28) == display_port,
           "XPC bootstrap reply returns display service port descriptor");
    const auto trailer_off = (rep_size + 3U) & ~3U;
    // launchd audit token: val[1] == euid (0), val[5] == pid (1).
    expect(get_u32(xpc_rep, trailer_off + 20U + 4U) == 0U && get_u32(xpc_rep, trailer_off + 20U + 20U) == 1U,
           "XPC bootstrap reply carries launchd pid=1 euid=0 audit trailer");
    const auto rep_dict = parse_xpc_dictionary(std::span<const std::byte>{xpc_rep}.subspan(40U, rep_size - 40U));
    expect(rep_dict.has_value() && rep_dict->get_int64("error") == std::optional<std::int64_t>{0} &&
               rep_dict->get_uint64("req_pid") == std::optional<std::uint64_t>{f.ctx.process_id()} &&
               rep_dict->get_uint64("rec_execcnt") == std::optional<std::uint64_t>{1U},
           "XPC bootstrap reply contains matching req_pid and rec_execcnt");

    // 3. Unknown service returns BOOTSTRAP_UNKNOWN_SERVICE (1102).
    XpcDictionary miss_req{};
    XpcValue miss_name{XpcValue::Kind::string};
    miss_name.string_value = "com.apple.does.not.exist";
    miss_req.entries.push_back({"name", miss_name});
    const auto miss_body = serialize_xpc_dictionary(miss_req, unused_ports);
    std::vector<std::byte> miss_msg(kMachMsgHeaderSize + miss_body.size(), std::byte{0});
    put_u32(miss_msg, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(miss_msg, 4, static_cast<std::uint32_t>(miss_msg.size()));
    put_u32(miss_msg, 8, f.ctx.bootstrap_port());
    put_u32(miss_msg, 12, reply);
    put_u32(miss_msg, 20, 0x400000cfU);
    std::copy(miss_body.begin(), miss_body.end(), miss_msg.begin() + kMachMsgHeaderSize);
    expect(static_cast<bool>(f.vm.write(kBufBase, miss_msg)), "write missing service lookup");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, miss_msg.size(), 256U, reply, 0, 0}) == 0U,
           "missing service lookup completes");
    std::array<std::byte, 256> miss_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, miss_rep)), "read missing service reply");
    const auto miss_dict = parse_xpc_dictionary(std::span<const std::byte>{miss_rep}.subspan(24U, get_u32(miss_rep, 4) - 24U));
    expect(miss_dict.has_value() && miss_dict->get_int64("error") == std::optional<std::int64_t>{1102},
           "missing service returns BOOTSTRAP_UNKNOWN_SERVICE (1102)");

    // 4. Present a 4x4 RGBA framebuffer over Mach OOL IPC and encode to PNG.
    std::array<std::byte, 4U * 4U * 4U> pixels{};
    for (std::size_t p = 0; p < 16U; ++p) {
        pixels[p * 4U + 0U] = std::byte{0x20};
        pixels[p * 4U + 1U] = std::byte{0x80};
        pixels[p * 4U + 2U] = std::byte{0xe0};
        pixels[p * 4U + 3U] = std::byte{0xff};
    }
    expect(static_cast<bool>(f.vm.write(kOolBase, pixels)), "write guest RGBA framebuffer");
    std::array<std::byte, 76> disp_msg{};
    put_u32(disp_msg, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(disp_msg, 4, static_cast<std::uint32_t>(disp_msg.size()));
    put_u32(disp_msg, 8, display_port);
    put_u32(disp_msg, 12, reply);
    put_u32(disp_msg, 20, kHostDisplayPresentMessageId);
    put_u32(disp_msg, 24, 1U); // 1 OOL descriptor
    put_u64(disp_msg, 28, kOolBase);
    disp_msg[36] = std::byte{0}; // deallocate = 0
    disp_msg[37] = std::byte{1}; // MACH_MSG_VIRTUAL_COPY
    disp_msg[38] = std::byte{0};
    disp_msg[39] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR
    put_u32(disp_msg, 40, static_cast<std::uint32_t>(pixels.size()));
    put_u32(disp_msg, 44, 4U);  // width
    put_u32(disp_msg, 48, 4U);  // height
    put_u32(disp_msg, 52, 16U); // stride
    put_u32(disp_msg, 56, 4U);  // title_len
    disp_msg[60] = std::byte{'T'};
    disp_msg[61] = std::byte{'e'};
    disp_msg[62] = std::byte{'s'};
    disp_msg[63] = std::byte{'t'};
    expect(static_cast<bool>(f.vm.write(kBufBase, disp_msg)), "write display present message");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, disp_msg.size(), 64U, reply, 0, 0}) == 0U,
           "display present Mach OOL RPC succeeds");
    expect(captured.has_value() && captured->width == 4U && captured->height == 4U &&
               captured->title == "Test" && captured->rgba.size() == 64U && captured->rgba[0] == 0x20U,
           "host display callback captured exact RGBA framebuffer");

    if (captured) {
        const auto png_path = std::filesystem::temp_directory_path() / "macosarm_test_display.png";
        std::string png_err;
        expect(write_rgba_png(png_path, captured->width, captured->height, captured->stride, captured->rgba, &png_err),
               "write_rgba_png writes PNG cleanly");
        std::ifstream in(png_path, std::ios::binary);
        std::array<char, 8> sig{};
        in.read(sig.data(), 8);
        expect(in.gcount() == 8 && static_cast<unsigned char>(sig[0]) == 0x89U &&
                   sig[1] == 'P' && sig[2] == 'N' && sig[3] == 'G',
               "PNG file starts with valid PNG signature");
        std::error_code ec;
        std::filesystem::remove(png_path, ec);
    }

    // 5. Poll injected host mouse & close events over Mach IPC ("MACE").
    std::array<std::byte, 28> poll_req{};
    put_u32(poll_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(poll_req, 4, static_cast<std::uint32_t>(poll_req.size()));
    put_u32(poll_req, 8, display_port);
    put_u32(poll_req, 12, reply);
    put_u32(poll_req, 20, kHostDisplayPollEventMessageId);
    put_u32(poll_req, 24, 0U); // timeout_ms
    expect(static_cast<bool>(f.vm.write(kBufBase, poll_req)), "write poll_event request 1");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, poll_req.size(), 64U, reply, 0, 0}) == 0U,
           "poll_event RPC 1 succeeds");
    std::array<std::byte, 56> poll_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, poll_rep)) &&
               get_u32(poll_rep, 20) == kHostDisplayPollEventMessageId + 100U &&
               get_u32(poll_rep, 32) == HostInputEvent::kMouseDown &&
               get_u32(poll_rep, 36) == 210U && get_u32(poll_rep, 40) == 149U,
           "poll_event returns injected mouse_down(210,149)");
    expect(static_cast<bool>(f.vm.write(kBufBase, poll_req)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, poll_req.size(), 64U, reply, 0, 0}) == 0U &&
               static_cast<bool>(f.vm.read(kBufBase, poll_rep)) &&
               get_u32(poll_rep, 32) == HostInputEvent::kClose,
           "poll_event returns injected close event");
}

void test_exception_port_and_guard_context() {
    Fixture f;
    // 1. mach_port_construct accepts MPO_EXCEPTION_PORT | MPO_INSERT_SEND_RIGHT (0x8010).
    std::array<std::byte, kMachPortOptionsSize> opts{};
    put_u32(opts, 0, kMachPortOptionsExceptionPort | kMachPortOptionsInsertSend);
    expect(static_cast<bool>(f.vm.write(kBufBase, opts)), "write MPO_EXCEPTION_PORT options");
    expect(f.mach_trap(kMachTrapPortConstruct, {f.ctx.task_self_port(), kBufBase, 0, kBufBase + 64U}) == 0U,
           "mach_port_construct accepts MPO_EXCEPTION_PORT");
    std::array<std::byte, 4> exc_bytes{};
    expect(static_cast<bool>(f.vm.read(kBufBase + 64U, exc_bytes)), "read constructed exception port");
    const auto exc_port = get_u32(exc_bytes, 0);
    expect(exc_port != 0U && f.ctx.is_receive_port(exc_port), "exception port is a live receive port");

    // 2. Non-strict mach_port_guard exposes guard via get_port_context AND MACH_RCV_TRAILER_CTX.
    constexpr std::uint64_t kGuardVal = 0x7480c1d0e0ULL;
    expect(f.mach_trap(kMachTrapPortGuard, {f.ctx.task_self_port(), exc_port, kGuardVal, 0U}) == 0U,
           "non-strict mach_port_guard succeeds");
    std::uint64_t ctx_out = 0;
    expect(f.ctx.get_port_context(exc_port, ctx_out) == 0U && ctx_out == kGuardVal,
           "non-strict guarded port exposes guard via mach_port_get_context");
    std::vector<std::byte> ping(24U, std::byte{0});
    put_u32(ping, 0, kMachMsgTypeCopySend);
    put_u32(ping, 4, 24U);
    put_u32(ping, 8, exc_port);
    put_u32(ping, 20, 0x1234U);
    expect(f.ctx.send_local_message(ping, true) == 0U, "send local message to non-strict guarded port");
    expect(f.ctx.receive_message(exc_port, f.vm, kBufBase, 128U, kMachRcvTrailerContext) == 0U,
           "receive with MACH_RCV_TRAILER_CTX succeeds");
    std::array<std::byte, 84> rcv{};
    expect(static_cast<bool>(f.vm.read(kBufBase, rcv)) && get_u64(rcv, 24U + 52U) == kGuardVal,
           "MACH_RCV_TRAILER_CTX copies guard/ip_context into trailer msgh_context");

    // 3. MIG 3465 (task_register_hardened_exception_handler) & MIG 3631 (thread_adopt_exception_handler).
    const auto reply = f.ctx.allocate_port(kMachPortRightReceive).value;
    std::array<std::byte, 64> reg_req{};
    put_u32(reg_req, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(reg_req, 4, 64U);
    put_u32(reg_req, 8, f.ctx.task_self_port());
    put_u32(reg_req, 12, reply);
    put_u32(reg_req, 20, 3465U);
    put_u32(reg_req, 24, 1U);
    put_u32(reg_req, 28, exc_port);
    reg_req[38] = std::byte{kMachMsgTypeMakeSend};
    reg_req[44] = std::byte{1}; // NDR
    expect(static_cast<bool>(f.vm.write(kBufBase, reg_req)), "write MIG 3465 request");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 64U, 44U, reply, 0, 0}) == 0U,
           "MIG 3465 task_register_hardened_exception_handler succeeds");
    std::array<std::byte, 36> mig_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, mig_rep)) && get_u32(mig_rep, 20) == 3565U && get_u32(mig_rep, 32) == 0U,
           "MIG 3465 returns KERN_SUCCESS");

    std::array<std::byte, 60> adopt_req{};
    put_u32(adopt_req, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(adopt_req, 4, 60U);
    put_u32(adopt_req, 8, f.ctx.thread_self_port());
    put_u32(adopt_req, 12, reply);
    put_u32(adopt_req, 20, 3631U);
    put_u32(adopt_req, 24, 1U);
    put_u32(adopt_req, 28, exc_port);
    adopt_req[38] = std::byte{kMachMsgTypeMakeSend};
    adopt_req[44] = std::byte{1}; // NDR
    expect(static_cast<bool>(f.vm.write(kBufBase, adopt_req)), "write MIG 3631 request");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 60U, 44U, reply, 0, 0}) == 0U,
           "MIG 3631 thread_adopt_exception_handler succeeds");
    expect(static_cast<bool>(f.vm.read(kBufBase, mig_rep)) && get_u32(mig_rep, 20) == 3731U && get_u32(mig_rep, 32) == 0U,
           "MIG 3631 returns KERN_SUCCESS");

    // task_set_exception_ports (3413), task_get_exception_ports (3414), task_swap_exception_ports (3415).
    std::array<std::byte, 60> set_exc{};
    put_u32(set_exc, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(set_exc, 4, 60U);
    put_u32(set_exc, 8, f.ctx.task_self_port());
    put_u32(set_exc, 12, reply);
    put_u32(set_exc, 20, 3413U);
    put_u32(set_exc, 24, 1U);
    put_u32(set_exc, 28, exc_port);
    set_exc[38] = std::byte{kMachMsgTypeMakeSend};
    set_exc[44] = std::byte{1};
    put_u32(set_exc, 48, 2U);           // EXC_MASK_BAD_ACCESS
    put_u32(set_exc, 52, 0x80000003U);  // EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES
    put_u32(set_exc, 56, 6U);           // ARM_THREAD_STATE64
    expect(static_cast<bool>(f.vm.write(kBufBase, set_exc)), "write MIG 3413 request");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 60U, 44U, reply, 0, 0}) == 0U,
           "MIG 3413 task_set_exception_ports succeeds");
    expect(static_cast<bool>(f.vm.read(kBufBase, mig_rep)) && get_u32(mig_rep, 20) == 3513U && get_u32(mig_rep, 32) == 0U,
           "MIG 3413 returns KERN_SUCCESS");

    std::array<std::byte, 36> get_exc{};
    put_u32(get_exc, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(get_exc, 4, 36U);
    put_u32(get_exc, 8, f.ctx.task_self_port());
    put_u32(get_exc, 12, reply);
    put_u32(get_exc, 20, 3414U);
    get_exc[28] = std::byte{1};
    put_u32(get_exc, 32, 2U);
    expect(static_cast<bool>(f.vm.write(kBufBase, get_exc)), "write MIG 3414 request");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 36U, 0x340U, reply, 0, 0}) == 0U,
           "MIG 3414 task_get_exception_ports succeeds");
    std::vector<std::byte> get_rep(0x200U);
    expect(static_cast<bool>(f.vm.read(kBufBase, get_rep)) &&
           get_u32(get_rep, 20) == 3514U && get_u32(get_rep, 24) == 32U &&
           get_u32(get_rep, 28) == exc_port && get_u32(get_rep, 0x1a4U) == 1U &&
           get_u32(get_rep, 0x1a8U) == 2U && get_u32(get_rep, 0x1acU) == 0x80000003U &&
           get_u32(get_rep, 0x1b0U) == 6U,
           "MIG 3414 returned installed task exception port snapshot");

    // Host WindowServer (com.apple.windowserver.active) + SLSPackagesSessionShmem mach_vm_map.
    const auto ws_port = install_host_windowserver(f.ctx);
    expect(ws_port != 0U && f.ctx.lookup_host_service("com.apple.windowserver.active") == ws_port,
           "install_host_windowserver registers com.apple.windowserver.active");

    std::array<std::byte, 24> ws_req{};
    put_u32(ws_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(ws_req, 4, 24U);
    put_u32(ws_req, 8, ws_port);
    put_u32(ws_req, 12, reply);
    put_u32(ws_req, 20, 0x7148U); // GetCoreGraphicsServerVersion
    expect(static_cast<bool>(f.vm.write(kBufBase, ws_req)), "write SkyLight 0x7148 request");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 64U, reply, 0, 0}) == 0U,
           "SkyLight 0x7148 succeeds");
    std::array<std::byte, 64> ws_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, ws_rep)) &&
           get_u32(ws_rep, 20) == 0x71acU && get_u32(ws_rep, 48) == 0x258U && get_u32(ws_rep, 52) == 0U,
           "SkyLight 0x7148 returns protocol version 600.0");

    put_u32(ws_req, 20, 0x7d00U); // NewConnectionPort
    expect(static_cast<bool>(f.vm.write(kBufBase, ws_req)), "write SkyLight 0x7d00 request");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 64U, reply, 0, 0}) == 0U,
           "SkyLight 0x7d00 succeeds");
    expect(static_cast<bool>(f.vm.read(kBufBase, ws_rep)) &&
           get_u32(ws_rep, 20) == 0x7d64U && get_u32(ws_rep, 24) == 2U && get_u32(ws_rep, 60) == 1U,
           "SkyLight 0x7d00 returns conn port, shmem port, and cid=1");
    const std::uint32_t shmem_port = get_u32(ws_rep, 40);
    expect(shmem_port != 0U && f.ctx.host_memory_entry(shmem_port) != nullptr,
           "SkyLight shmem port is registered as host memory entry");

    // Map shmem_port via MIG 4811 (mach_vm_map) with VM_PROT_READ.
    std::array<std::byte, 100> vm_req{};
    put_u32(vm_req, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(vm_req, 4, 100U);
    put_u32(vm_req, 8, f.ctx.task_self_port());
    put_u32(vm_req, 12, reply);
    put_u32(vm_req, 20, 4811U);
    put_u32(vm_req, 24, 1U);
    put_u32(vm_req, 28, shmem_port);
    vm_req[38] = std::byte{kMachMsgTypeCopySend};
    vm_req[44] = std::byte{1}; // NDR
    put_u32(vm_req, 56, 0x4000U); // size = 16 KiB
    put_u32(vm_req, 72, 1U);      // VM_FLAGS_ANYWHERE
    put_u32(vm_req, 88, 1U);      // cur_prot = VM_PROT_READ
    put_u32(vm_req, 92, 1U);      // max_prot = VM_PROT_READ
    expect(static_cast<bool>(f.vm.write(kBufBase, vm_req)), "write MIG 4811 host memory entry request");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 100U, 64U, reply, 0, 0}) == 0U,
           "MIG 4811 mach_vm_map on host memory entry succeeds");
    std::array<std::byte, 44> vm_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, vm_rep)) && get_u32(vm_rep, 32) == 0U &&
           (get_u32(vm_rep, 36) != 0U || get_u32(vm_rep, 40) != 0U),
           "MIG 4811 mapped host memory entry at non-zero guest address");
}

void test_skylight_carenderserver_and_workloop_sync() {
    Fixture f;
    const auto reply = f.mach_trap(kMachTrapReplyPort, {});
    const auto ev_port = f.mach_trap(kMachTrapReplyPort, {});
    expect(reply != 0U && ev_port != 0U, "allocate SkyLight reply and event receive ports");

    // 1. Mach traps -44/-45/-46 (task_name_for_pid / task_for_pid / pid_for_task).
    const std::uint64_t out_slot = kBufBase + 0x1000U;
    expect(f.mach_trap(-44, {f.ctx.task_self_port(), f.ctx.process_id(), out_slot}) == 0U,
           "task_name_for_pid(-44) succeeds for self pid");
    std::array<std::byte, 4> u32_tmp{};
    expect(static_cast<bool>(f.vm.read(out_slot, u32_tmp)) && get_u32(u32_tmp, 0) == f.ctx.task_self_port(),
           "task_name_for_pid writes task_self_port");
    expect(f.mach_trap(-45, {f.ctx.task_self_port(), f.ctx.process_id(), out_slot}) == 0U,
           "task_for_pid(-45) succeeds for self pid");
    expect(f.mach_trap(-46, {f.ctx.task_self_port(), out_slot}) == 0U &&
           static_cast<bool>(f.vm.read(out_slot, u32_tmp)) && get_u32(u32_tmp, 0) == f.ctx.process_id(),
           "pid_for_task(-46) returns current pid");

    // XNU mach/port.h: MACH_PORT_IMPORTANCE_RECEIVER (5) and MACH_PORT_DENAP_RECEIVER (6).
    for (std::uint32_t flavor : {5U, 6U}) {
        std::array<std::byte, 44> attr_req{};
        put_u32(attr_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
        put_u32(attr_req, 4, 44U);
        put_u32(attr_req, 8, f.ctx.task_self_port());
        put_u32(attr_req, 12, reply);
        put_u32(attr_req, 20, 3218U);
        attr_req[28] = std::byte{1};
        put_u32(attr_req, 32, ev_port);
        put_u32(attr_req, 36, flavor);
        put_u32(attr_req, 40, 0U);
        expect(static_cast<bool>(f.vm.write(kBufBase, attr_req)), "write MIG 3218 request");
        expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 44U, 44U, reply, 0, 0}) == 0U,
               "MIG 3218 mach_port_set_attributes succeeds");
        std::array<std::byte, 44> attr_rep{};
        expect(static_cast<bool>(f.vm.read(kBufBase, attr_rep)) && get_u32(attr_rep, 20) == 3318U &&
               get_u32(attr_rep, 32) == 0U,
               "MIG 3218 accepts importance/denap receiver attribute");
    }

    // 3. Install SkyLight WindowServer + CARenderServer with live present + input callbacks.
    std::vector<HostFramebuffer> presented;
    std::vector<HostInputEvent> inputs{{HostInputEvent::kMouseDown, 210, 170},
                                       {HostInputEvent::kMouseUp, 210, 170}};
    std::size_t next_input = 0;
    const auto ws_port = install_host_windowserver(
        f.ctx,
        [&](HostFramebuffer fb) { presented.push_back(std::move(fb)); },
        [&](std::uint32_t) -> HostInputEvent {
            if (next_input < inputs.size()) return inputs[next_input++];
            return HostInputEvent{};
        });
    const auto ca_port = f.ctx.lookup_host_service("com.apple.CARenderServer");
    expect(ws_port != 0U && ca_port.has_value() && *ca_port != 0U,
           "SkyLight and CARenderServer registered");

    // 4. SkyLight 0x84d3 (CGSDisplaySystemState OOL 1280x800) & 0x7d00 (NewConnectionPort).
    std::array<std::byte, 40> disp_req{};
    put_u32(disp_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(disp_req, 4, 40U);
    put_u32(disp_req, 8, ws_port);
    put_u32(disp_req, 12, reply);
    put_u32(disp_req, 20, 0x84d3U);
    expect(static_cast<bool>(f.vm.write(kBufBase, disp_req)), "write SkyLight 0x84d3");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 40U, 64U, reply, 0, 0}) == 0U,
           "SkyLight 0x84d3 succeeds");
    std::array<std::byte, 64> rep64{};
    expect(static_cast<bool>(f.vm.read(kBufBase, rep64)) && get_u32(rep64, 20) == 0x8537U &&
           get_u32(rep64, 52) >= 200U,
           "SkyLight 0x84d3 returns OOL CGSDisplaySystemState payload");

    // 0x7d00 carrying client event receive port in desc[0].
    std::array<std::byte, 56> nc_req{};
    put_u32(nc_req, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(nc_req, 4, 56U);
    put_u32(nc_req, 8, ws_port);
    put_u32(nc_req, 12, reply);
    put_u32(nc_req, 20, 0x7d00U);
    put_u32(nc_req, 24, 2U);
    put_u32(nc_req, 28, ev_port);
    nc_req[38] = std::byte{kMachMsgTypeMakeSend};
    put_u32(nc_req, 40, f.ctx.task_self_port());
    nc_req[50] = std::byte{kMachMsgTypeCopySend};
    expect(static_cast<bool>(f.vm.write(kBufBase, nc_req)), "write SkyLight 0x7d00");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 56U, 64U, reply, 0, 0}) == 0U,
           "SkyLight 0x7d00 succeeds");
    expect(static_cast<bool>(f.vm.read(kBufBase, rep64)) && get_u32(rep64, 20) == 0x7d64U,
           "SkyLight 0x7d00 reply valid");
    const std::uint32_t conn_port = get_u32(rep64, 28);
    expect(conn_port != 0U, "SkyLight 0x7d00 returned connection port");

    // 5. SkyLight 0x7637 (CGSNewWindowWithOpaqueShape) & 0x7667 (CGSWindowIsOrderedIn) & unknown MIG_BAD_ID.
    std::array<std::byte, 24> simple_req{};
    put_u32(simple_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(simple_req, 4, 24U);
    put_u32(simple_req, 8, conn_port);
    put_u32(simple_req, 12, reply);
    put_u32(simple_req, 20, 0x7637U);
    expect(static_cast<bool>(f.vm.write(kBufBase, simple_req)), "write SkyLight 0x7637");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 80U, reply, 0, 0}) == 0U,
           "SkyLight 0x7637 succeeds");
    std::array<std::byte, 80> rep80{};
    expect(static_cast<bool>(f.vm.read(kBufBase, rep80)) && get_u32(rep80, 20) == 0x769bU &&
           get_u32(rep80, 48) == 100U,
           "SkyLight 0x7637 creates window wid=100");

    put_u32(simple_req, 20, 0x7667U);
    expect(static_cast<bool>(f.vm.write(kBufBase, simple_req)), "write SkyLight 0x7667");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 64U, reply, 0, 0}) == 0U,
           "SkyLight 0x7667 succeeds");
    expect(static_cast<bool>(f.vm.read(kBufBase, rep64)) && get_u32(rep64, 32) == 0U && get_u32(rep64, 36) == 1U,
           "SkyLight 0x7667 reports window ordered in");

    put_u32(simple_req, 20, 0x7fffU);
    expect(static_cast<bool>(f.vm.write(kBufBase, simple_req)), "write unknown SkyLight MIG ID");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 64U, reply, 0, 0}) == 0U,
           "unknown SkyLight MIG ID returns reply");
    expect(static_cast<bool>(f.vm.read(kBufBase, rep64)) && get_u32(rep64, 32) == 0xfffffed1U,
           "unknown SkyLight MIG ID returns MIG_BAD_ID (-303)");

    // 6. CARenderServer _CASRegisterClient (0x9d0a) + mach_make_memory_entry_64 (4817)
    //    + CA::Render::Layer/Image shmem commit (0x9c43) -> composited framebuffer + event ping.
    put_u32(simple_req, 8, *ca_port);
    put_u32(simple_req, 20, 0x9d0aU);
    expect(static_cast<bool>(f.vm.write(kBufBase, simple_req)), "write CARenderServer 0x9d0a");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 96U, reply, 0, 0}) == 0U,
           "CARenderServer 0x9d0a succeeds");
    std::array<std::byte, 96> ca_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, ca_rep)) && get_u32(ca_rep, 20) == 0x9d6eU &&
           get_u32(ca_rep, 28) != 0U,
           "CARenderServer 0x9d0a returns client port");
    const std::uint32_t ca_client = get_u32(ca_rep, 28);

    // Map guest backing store: 256-byte CABackingStore header + 372x64 BGRX (rb=1536, total 98560 bytes).
    constexpr std::uint64_t kBackingAddr = 0x500000ULL;
    constexpr std::uint64_t kBackingSize = 256U + 1536U * 64U;
    constexpr std::uint64_t kBackingMapped = (kBackingSize + GuestAddressSpace::kPageSize - 1U) &
        ~(GuestAddressSpace::kPageSize - 1U);
    expect(static_cast<bool>(f.vm.map(kBackingAddr, kBackingMapped, Protection::read | Protection::write)),
           "map guest CABackingStore pixels");
    std::vector<std::byte> px_buf(kBackingSize, std::byte{0});
    for (std::uint32_t y = 0U; y < 64U; ++y) {
        for (std::uint32_t x = 0U; x < 372U; ++x) {
            const std::size_t p = 256U + static_cast<std::size_t>(y) * 1536U + static_cast<std::size_t>(x) * 4U;
            px_buf[p + 0U] = std::byte{99};  // B
            px_buf[p + 1U] = std::byte{181}; // G
            px_buf[p + 2U] = std::byte{36};  // R
            px_buf[p + 3U] = std::byte{255}; // X
        }
    }
    expect(static_cast<bool>(f.vm.write(kBackingAddr, px_buf)), "write emerald BGRX pixels");

    // MIG 4817 mach_make_memory_entry_64 wrapping kBackingAddr.
    std::array<std::byte, 68> me_req{};
    put_u32(me_req, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(me_req, 4, 68U);
    put_u32(me_req, 8, f.ctx.task_self_port());
    put_u32(me_req, 12, reply);
    put_u32(me_req, 20, 4817U);
    put_u32(me_req, 24, 1U);
    me_req[44] = std::byte{1};
    put_u32(me_req, 48, static_cast<std::uint32_t>(kBackingSize));
    put_u32(me_req, 56, static_cast<std::uint32_t>(kBackingAddr));
    put_u32(me_req, 64, 3U); // VM_PROT_READ | VM_PROT_WRITE
    expect(static_cast<bool>(f.vm.write(kBufBase, me_req)), "write MIG 4817 request");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 68U, 64U, reply, 0, 0}) == 0U,
           "MIG 4817 mach_make_memory_entry_64 succeeds");
    expect(static_cast<bool>(f.vm.read(kBufBase, rep64)) && get_u32(rep64, 20) == 4917U && get_u32(rep64, 28) != 0U,
           "MIG 4817 returns guest memory entry port");
    const std::uint32_t mem_entry_port = get_u32(rep64, 28);

    // Build CA::Render stream containing ProbeStatusBannerView layer (0x1e) + Image (0x17) + Shmem (0x35).
    std::vector<std::byte> ca_stream;
    const auto push_u32 = [&](std::uint32_t v) {
        for (int b = 0; b < 4; ++b) ca_stream.push_back(static_cast<std::byte>((v >> (b * 8)) & 0xffU));
    };
    const auto push_u64 = [&](std::uint64_t v) {
        for (int b = 0; b < 8; ++b) ca_stream.push_back(static_cast<std::byte>((v >> (b * 8)) & 0xffU));
    };
    const auto push_f64 = [&](double d) { push_u64(std::bit_cast<std::uint64_t>(d)); };
    // Layer record (0x1e): pos=(24,168) bounds=(0,0,372,64) label="ProbeStatusBannerView"
    ca_stream.push_back(std::byte{0x1e});
    push_u32(0U);
    ca_stream.resize(ca_stream.size() + 40U, std::byte{0});
    push_f64(24.0);
    push_f64(168.0);
    push_f64(0.0);
    push_f64(0.0);
    push_f64(372.0);
    push_f64(64.0);
    ca_stream.push_back(std::byte{0x37});
    const std::string lbl = "ProbeStatusBannerView";
    push_u32(static_cast<std::uint32_t>(lbl.size()));
    for (char c : lbl) ca_stream.push_back(static_cast<std::byte>(c));
    // Image record (0x17): fmt=1 (BGRX32), mip=1, 372x64, rb=1536, shmem port-backed (0x35)
    ca_stream.push_back(std::byte{0x17});
    push_u32(0U);
    ca_stream.push_back(std::byte{1}); // fmt=1
    ca_stream.push_back(std::byte{1}); // mip=1
    push_u32(372U);
    push_u32(64U);
    push_u64(1536U);
    ca_stream.push_back(std::byte{1});
    ca_stream.push_back(std::byte{0x35});
    push_u32(0x800039U); // port-backed shmem
    push_u64(kBackingSize);
    ca_stream.resize(ca_stream.size() + 8U, std::byte{0}); // trailing padding matching QuartzCore stream

    constexpr std::uint64_t kStreamAddr = kBufBase + 0x2000U;
    expect(static_cast<bool>(f.vm.write(kStreamAddr, ca_stream)), "write CA::Render stream");
    // Send 0x9c43 with OOL stream + port descriptor for mem_entry_port.
    std::array<std::byte, 64> ca_commit{};
    put_u32(ca_commit, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend);
    put_u32(ca_commit, 4, 60U);
    put_u32(ca_commit, 8, ca_client);
    put_u32(ca_commit, 20, 0x9c43U);
    put_u32(ca_commit, 24, 2U); // 1 port desc (12B) + 1 OOL desc (16B)
    put_u32(ca_commit, 28, mem_entry_port);
    ca_commit[38] = std::byte{kMachMsgTypeCopySend};
    ca_commit[39] = std::byte{0}; // MACH_MSG_PORT_DESCRIPTOR
    put_u32(ca_commit, 40, static_cast<std::uint32_t>(kStreamAddr));
    put_u32(ca_commit, 44, static_cast<std::uint32_t>(kStreamAddr >> 32U));
    ca_commit[50] = std::byte{0};
    ca_commit[51] = std::byte{1}; // MACH_MSG_OOL_DESCRIPTOR
    put_u32(ca_commit, 52, static_cast<std::uint32_t>(ca_stream.size()));
    expect(static_cast<bool>(f.vm.write(kBufBase, ca_commit)), "write CA commit 0x9c43");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg, 60U, 0U, 0U, 0, 0}) == 0U,
           "CARenderServer 0x9c43 commit succeeds");
    expect(presented.size() == 1U && presented[0].width == 420U && presented[0].height == 288U,
           "CARenderServer presented 420x288 composited framebuffer");
    if (!presented.empty()) {
        const std::size_t px_idx = (80U * 420U + 100U) * 4U;
        expect(presented[0].rgba[px_idx + 0U] == 36U &&
               presented[0].rgba[px_idx + 1U] == 181U &&
               presented[0].rgba[px_idx + 2U] == 99U &&
               presented[0].rgba[px_idx + 3U] == 255U,
               "CARenderServer decoded emerald green CABackingStore pixels at Cocoa-flipped (100,80)");
    }

    // 7. Verify event ping was enqueued on ev_port and 0x75a5 delivers TokenizedCoding v2 LeftMouseDown.
    expect(f.ctx.queued_message_count(ev_port) == 1U, "host input event pinged SkyLight client_event_port");
    put_u32(simple_req, 8, conn_port);
    put_u32(simple_req, 20, 0x75a5U);
    expect(static_cast<bool>(f.vm.write(kBufBase, simple_req)), "write SkyLight 0x75a5");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 64U, reply, 0, 0}) == 0U,
           "SkyLight 0x75a5 _CGSSnarfAndDispatchDatagrams succeeds");
    expect(static_cast<bool>(f.vm.read(kBufBase, rep64)) && get_u32(rep64, 20) == 0x7609U &&
           get_u32(rep64, 52) >= 240U,
           "SkyLight 0x75a5 returns packed TokenizedCoding v2 event datagram");

    // 7b. Multi-window desktop compositing: second window (wid=101), 0x7638 CA context bind,
    //     0x76de opcode 0x42 origins (60,172) & (440,172), and second CARenderServer commit!
    put_u32(simple_req, 8, conn_port);
    put_u32(simple_req, 20, 0x7637U);
    expect(static_cast<bool>(f.vm.write(kBufBase, simple_req)), "write second SkyLight 0x7637");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 80U, reply, 0, 0}) == 0U,
           "second SkyLight 0x7637 succeeds");
    expect(static_cast<bool>(f.vm.read(kBufBase, rep80)) && get_u32(rep80, 48) == 101U,
           "second SkyLight 0x7637 creates window wid=101");

    // Register a second CARenderServer client (ctx_id=2) and bind wid=100->ctx 1, wid=101->ctx 2 via 0x7638.
    put_u32(simple_req, 8, *ca_port);
    put_u32(simple_req, 20, 0x9d0aU);
    expect(static_cast<bool>(f.vm.write(kBufBase, simple_req)), "write second CARenderServer 0x9d0a");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 96U, reply, 0, 0}) == 0U,
           "second CARenderServer 0x9d0a succeeds");
    expect(static_cast<bool>(f.vm.read(kBufBase, ca_rep)) && get_u32(ca_rep, 28) != 0U,
           "second CARenderServer client port valid");
    const std::uint32_t ca_client2 = get_u32(ca_rep, 28);
    const std::uint32_t ca_ctx2 = get_u32(ca_rep, 60);

    for (const auto [w, cid] : std::array<std::pair<std::uint32_t, std::uint32_t>, 2>{{{100U, 1U}, {101U, ca_ctx2}}}) {
        std::array<std::byte, 40> bind_req{};
        put_u32(bind_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
        put_u32(bind_req, 4, 40U);
        put_u32(bind_req, 8, conn_port);
        put_u32(bind_req, 12, reply);
        put_u32(bind_req, 20, 0x7638U);
        put_u32(bind_req, 32, w);
        put_u32(bind_req, 36, cid);
        expect(static_cast<bool>(f.vm.write(kBufBase, bind_req)), "write SkyLight 0x7638 bind");
        expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 40U, 64U, reply, 0, 0}) == 0U,
               "SkyLight 0x7638 bind succeeds");
    }

    // Send 0x76de SLSTransaction with opcode 0x42 origins: wid=100@(60,172), wid=101@(440,172).
    std::array<std::byte, 92> tx_req{};
    put_u32(tx_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(tx_req, 4, 92U);
    put_u32(tx_req, 8, conn_port);
    put_u32(tx_req, 12, reply);
    put_u32(tx_req, 20, 0x76deU);
    // @68: 0x42 0x10 0x64 0x10 0x3c 0x10 0xac  (wid=100 -> x=60, y=172)
    tx_req[68] = std::byte{0x42}; tx_req[69] = std::byte{0x10}; tx_req[70] = std::byte{0x64};
    tx_req[71] = std::byte{0x10}; tx_req[72] = std::byte{0x3c};
    tx_req[73] = std::byte{0x10}; tx_req[74] = std::byte{0xac};
    // @75: 0x42 0x10 0x65 0x20 0x01 0xb8 0x10 0xac (wid=101 -> x=440, y=172)
    tx_req[75] = std::byte{0x42}; tx_req[76] = std::byte{0x10}; tx_req[77] = std::byte{0x65};
    tx_req[78] = std::byte{0x20}; tx_req[79] = std::byte{0x01}; tx_req[80] = std::byte{0xb8};
    tx_req[81] = std::byte{0x10}; tx_req[82] = std::byte{0xac};
    expect(static_cast<bool>(f.vm.write(kBufBase, tx_req)), "write SkyLight 0x76de origin tx");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 92U, 64U, reply, 0, 0}) == 0U,
           "SkyLight 0x76de origin tx succeeds");

    put_u32(ca_commit, 8, ca_client2);
    expect(static_cast<bool>(f.vm.write(kBufBase, ca_commit)), "write second window CA commit");
    expect(f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg, 60U, 0U, 0U, 0, 0}) == 0U,
           "second window CARenderServer commit succeeds");
    expect(presented.size() == 2U && presented[1].width >= 800U && presented[1].height >= 480U,
           "multi-window CARenderServer composites desktop canvas with both windows");

    // Each call crosses a separate SkyLight snarf boundary. The out-of-line
    // buffer contains a little-endian datagram header and big-endian tokens.
    std::array<std::byte, 4096> datagrams{};
    const auto snarf = [&]() -> std::span<const std::byte> {
        put_u32(simple_req, 8, conn_port);
        put_u32(simple_req, 20, 0x75a5U);
        if (!f.vm.write(kBufBase, simple_req) ||
            f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 64U, reply, 0, 0}) != 0 ||
            !f.vm.read(kBufBase, rep64) || get_u32(rep64, 20) != 0x7609U) {
            expect(false, "receive SkyLight event datagram");
            return {};
        }
        const auto size = get_u32(rep64, 52);
        if (size < 12 || size > datagrams.size() || get_u32(rep64, 40) != size ||
            !f.vm.read(get_u64(rep64, 28), std::span{datagrams}.first(size))) {
            expect(false, "read out-of-line event data");
            return {};
        }
        return std::span{datagrams}.first(size);
    };
    const auto next_event = [&](HostInputEvent input) {
        inputs.push_back(input);
        const auto data = snarf();
        expect(data.size() >= 8 && get_u32(data, 0) == 0 && get_u32(data, 4) == data.size() - 8,
               "one complete SkyLight event");
        return data;
    };
    const auto be32 = [](std::span<const std::byte> data, std::size_t off) {
        if (data.size() < 12 + off) return 0U;
        std::uint32_t word = 0;
        for (auto byte : data.subspan(8 + off, 4)) word = (word << 8) | std::to_integer<unsigned>(byte);
        return word;
    };
    const auto matches = [&](std::span<const std::byte> data, std::size_t off, std::uint32_t token, std::int32_t value) {
        return off + 16 <= data.size() && be32(data, off) == token && be32(data, off + 4) == static_cast<std::uint32_t>(value);
    };

    // Derived fields saturate independently; line deltas stay intact.
    struct ScrollCase { std::int32_t lines, fixed, pixels; };
    constexpr ScrollCase cases[] = {{-5, -327680, -50}, {32767, 2147418112, 327670},
                                    {32768, INT32_MAX, 327680}, {-32768, INT32_MIN, -327680},
                                    {-32769, INT32_MIN, -327690}, {INT32_MAX, INT32_MAX, INT32_MAX},
                                    {INT32_MIN, INT32_MIN, INT32_MIN}};
    for (const auto& entry : cases) {
        inputs.push_back({HostInputEvent::kScroll, INT32_MIN, INT32_MIN, static_cast<std::uint32_t>(entry.lines)});
    }
    auto pending = snarf();
    for (const auto& entry : cases) {
        if (pending.size() < 8 || get_u32(pending, 0) != 0 || get_u32(pending, 4) > pending.size() - 8) {
            expect(false, "complete SkyLight event header");
            return;
        }
        const auto data = pending.first(8 + get_u32(pending, 4));
        pending = pending.subspan(data.size());
        expect(matches(data, 20, 0x00014037U, 22) && matches(data, 88, 0x0001400bU, entry.lines) &&
                   matches(data, 120, 0x0001405dU, entry.fixed) && matches(data, 136, 0x00014060U, entry.pixels),
               "scroll event line, signed 16.16 and pixel deltas");
        expect(be32(data, 40) == 0x0002c039U && std::bit_cast<float>(be32(data, 44)) < 0 &&
                   std::bit_cast<float>(be32(data, 48)) < 0, "negative desktop coordinates remain negative relative to the window");
    }

    expect(pending.empty(), "one scroll datagram per input event");

    // Left starts in window 100; right starts in 101 while left is held.
    // Releases stay with their original responders even after crossing the desktop.
    std::array<std::uint32_t, 2> numbers{};
    const auto mouse = [&](HostInputEvent input, int type, int target, int hit, int mask, int button, float x,
                           std::int32_t dx = 0) {
        const auto data = next_event(input);
        const auto number = be32(data, 116);
        if (input.kind == HostInputEvent::kMouseDown) {
            if (!number || number > INT16_MAX || number == numbers[1 - button]) return false;
            numbers[button] = number;
        }
        if (number != numbers[button]) return false;
        if (input.kind == HostInputEvent::kMouseUp) numbers[button] = 0;
        return matches(data, 20, 0x00014037U, type) && matches(data, 64, 0x0001403bU, static_cast<std::int32_t>(input.modifiers)) &&
               matches(data, 72, 0x00014033U, target) &&
               matches(data, 112, 0x00014000U, static_cast<std::int32_t>(number)) &&
               matches(data, 144, 0x00014004U, dx) && matches(data, 152, 0x00014005U, 0) &&
               matches(data, 128, 0x00014002U, type == 1 || type == 3 || type == 6 || type == 7 ? 255 : 0) &&
               matches(data, 136, 0x00014003U, button) && matches(data, 184, 0x0001405bU, hit) &&
               matches(data, 192, 0x0001405cU, hit) && matches(data, 200, 0x0001406cU, mask) &&
               std::bit_cast<float>(be32(data, 44)) == x && std::bit_cast<float>(be32(data, 48)) == 48.0f;
    };
    using Input = HostInputEvent;
    expect(mouse({Input::kMouseDown, 160, 220}, 1, 100, 100, 1, 0, 100), "left press in window A");
    expect(mouse({Input::kMouseMove, 600, 220, 0, 0x100}, 6, 100, 101, 1, 0, 540, 440), "left drag over B still belongs to A");
    const auto wheel = next_event({Input::kScroll, 600, 220, 1});
    expect(matches(wheel, 72, 0x00014033U, 101), "wheel hit testing stays independent of drag capture");
    expect(mouse({Input::kMouseDown, 600, 220, 1}, 3, 101, 101, 3, 1, 160), "right press captures B separately");
    expect(mouse({Input::kMouseMove, 160, 220, 1, 0x100}, 7, 101, 100, 3, 1, -280, -440), "right drag over A still belongs to B");
    expect(mouse({Input::kMouseUp, 160, 220, 1}, 4, 101, 100, 1, 1, -280), "right release preserves left capture");
    expect(mouse({Input::kMouseMove, -10, 220}, 6, 100, 0, 1, 0, -70, -170), "left drag continues outside all windows");
    expect(mouse({Input::kMouseUp, 600, 220}, 2, 100, 101, 0, 0, 540), "left release stays with A");
    expect(mouse({Input::kMouseMove, 600, 220}, 5, 101, 101, 0, 0, 160), "free movement returns to B");
    (void)next_event({Input::kMouseMove, INT32_MIN, INT32_MAX});
    const auto extreme = next_event({Input::kMouseMove, INT32_MAX, INT32_MIN});
    expect(matches(extreme, 144, 0x00014004U, INT32_MAX) && matches(extreme, 152, 0x00014005U, INT32_MIN),
           "signed motion deltas saturate before encoding");

    // Map a stretched desktop, then lose host capture outside both windows.
    // SkyLight must release each original target and clear its button mask.
    if (presented.size() == 2) {
        HostDisplaySession display(false);
        const auto client_width = presented.back().width * 2U;
        const auto client_height = presented.back().height * 3U;
        display.present(std::move(presented.back()));
        const auto send = [&](Input event) {
            return display.inject_client_pointer(event, client_width, client_height);
        };
        expect(send({Input::kMouseDown, 320, 660}) && send({Input::kMouseDown, 1200, 660, 1}) &&
               send({Input::kMouseMove, -20, 660}), "press both buttons and drag off the scaled client");
        display.cancel_client_pointer();
        expect(mouse(display.poll_event(0), 1, 100, 100, 1, 0, 100), "scaled left press reaches A");
        expect(mouse(display.poll_event(0), 3, 101, 101, 3, 1, 160), "scaled right press reaches B");
        expect(mouse(display.poll_event(0), 7, 101, 0, 3, 1, -450, -610), "scaled motion stays with B");
        expect(mouse(display.poll_event(0), 2, 100, 0, 2, 0, -70), "cancel releases A while B is held");
        expect(mouse(display.poll_event(0), 4, 101, 0, 0, 1, -450), "cancel releases B and clears capture");
        expect(!send({Input::kMouseUp, 320, 660}) && !send({Input::kMouseUp, 1200, 660, 1}) &&
               display.poll_event(0).kind == Input::kNone, "late physical releases produce no events");
        expect(send({Input::kMouseMove, 320, 660}) && mouse(display.poll_event(0), 5, 100, 100, 0, 0, 100, 170),
               "free movement hit-tests again after host capture loss");
    }

    // 8. Verify EVFILT_WORKLOOP NOTE_WL_SYNC_WAIT / NOTE_WL_SYNC_WAKE (pre-wake + live block/wake).
    f.ctx.workqueue().open = true;
    struct DummyHost final : DarwinHostServices {
        HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {}; }
    } host;
    constexpr std::uint64_t kWlId = 0x123400ULL;
    const auto make_wl_change = [&](std::uint64_t ident, std::uint16_t flags, std::uint32_t fflags) {
        std::array<std::byte, 72> rec{};
        for (int b = 0; b < 8; ++b) rec[static_cast<std::size_t>(b)] = static_cast<std::byte>((ident >> (b * 8)) & 0xffU);
        rec[8] = std::byte{0xef};
        rec[9] = std::byte{0xff}; // EVFILT_WORKLOOP (-17)
        rec[10] = static_cast<std::byte>(flags & 0xffU);
        rec[11] = static_cast<std::byte>((flags >> 8U) & 0xffU);
        put_u32(rec, 24U, fflags);
        return rec;
    };
    const auto call_kevent_id = [&](const std::array<std::byte, 72>& rec) {
        expect(static_cast<bool>(f.vm.write(kBufBase, rec)), "write kevent_id changelist");
        CpuState st{};
        st.x[0] = kWlId;
        st.x[1] = kBufBase;
        st.x[2] = 1U;
        st.x[3] = kBufBase + 0x100U;
        st.x[4] = 1U;
        st.x[7] = 0x403U; // WORKLOOP | IMMEDIATE | ERROR_EVENTS
        st.x[16] = kDarwinSysKeventId;
        const auto main_tid = f.ctx.main_thread_identity();
        return dispatch_darwin_syscall(
            st, f.vm, {StopReason::supervisor_call, 1, kDarwinSvcImmediate}, host, f.ctx, &main_tid, true);
    };
    // Case A: waker-first (NOTE_WL_SYNC_WAKE before NOTE_WL_SYNC_WAIT) does not block.
    const auto wake_pre = call_kevent_id(make_wl_change(0x7001U, 0x0009U, 0x0008U));
    expect(wake_pre && wake_pre.action == SyscallAction::resume, "NOTE_WL_SYNC_WAKE pre-wake succeeds");
    const auto wait_after = call_kevent_id(make_wl_change(0x7001U, 0x0009U, 0x0004U));
    expect(wait_after && wait_after.action == SyscallAction::resume,
           "NOTE_WL_SYNC_WAIT consumes pre-wake without blocking");
    // Case B: waiter-first blocks thread, then NOTE_WL_SYNC_WAKE unblocks it cleanly.
    const auto wait_first = call_kevent_id(make_wl_change(0x7002U, 0x0009U, 0x0004U));
    expect(wait_first && wait_first.action == SyscallAction::block_thread,
           "NOTE_WL_SYNC_WAIT blocks cooperatively when no wake is pending");
    const auto* pending_wait = f.ctx.wait_continuation(f.ctx.main_thread_identity());
    expect(pending_wait != nullptr && pending_wait->kind == MachWaitKind::workloop_sync && !pending_wait->result,
           "workloop_sync wait registered as pending");
    const auto wake_live = call_kevent_id(make_wl_change(0x7002U, 0x0009U, 0x0008U));
    expect(wake_live && wake_live.action == SyscallAction::resume, "NOTE_WL_SYNC_WAKE live wake succeeds");
    const auto completed = f.ctx.take_wait_completion(f.ctx.main_thread_identity(), &f.vm);
    expect(completed.has_value() && completed->result == std::optional<std::uint32_t>{0U},
           "NOTE_WL_SYNC_WAKE completed blocked workloop_sync waiter with success");
}

void test_pasteboard_xpc_service() {
    Fixture f;
    install_host_bootstrap(f.ctx);
    const auto pboard_port = f.ctx.lookup_host_service("com.apple.pasteboard.1");
    expect(pboard_port.has_value() && *pboard_port != 0U, "com.apple.pasteboard.1 is registered in host bootstrap");
    const auto reply = f.mach_trap(kMachTrapReplyPort, {});
    expect(reply != 0U, "pasteboard reply port allocates");

    auto send_xpc = [&](const XpcDictionary& req_dict) -> std::optional<XpcDictionary> {
        std::vector<std::uint32_t> ports;
        const auto payload = serialize_xpc_dictionary(req_dict, ports);
        std::vector<std::byte> msg(kMachMsgHeaderSize + payload.size(), std::byte{0});
        put_u32(msg, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
        put_u32(msg, 4, static_cast<std::uint32_t>(msg.size()));
        put_u32(msg, 8, *pboard_port);
        put_u32(msg, 12, reply);
        put_u32(msg, 20, 0x10000000U);
        std::copy(payload.begin(), payload.end(), msg.begin() + kMachMsgHeaderSize);
        if (!f.vm.write(kBufBase, msg)) return std::nullopt;
        if (f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, msg.size(), 1024U, reply, 0, 0}) != 0U) {
            return std::nullopt;
        }
        std::array<std::byte, 1024> rep{};
        if (!f.vm.read(kBufBase, rep)) return std::nullopt;
        const std::uint32_t rep_sz = get_u32(rep, 4);
        if (rep_sz <= kMachMsgHeaderSize || rep_sz > rep.size()) return std::nullopt;
        return parse_xpc_dictionary(std::span<const std::byte>{rep}.subspan(kMachMsgHeaderSize, rep_sz - kMachMsgHeaderSize));
    };

    auto str_val = [](std::string s) {
        XpcValue v{XpcValue::Kind::string};
        v.string_value = std::move(s);
        return v;
    };

    // 1. create
    XpcDictionary create_req{};
    create_req.entries.push_back({"com.apple.pboard.message", str_val("com.apple.pboard.create")});
    create_req.entries.push_back({"com.apple.pboard.pboardName", str_val("Apple CFPasteboard general")});
    const auto create_rep = send_xpc(create_req);
    expect(create_rep.has_value() && create_rep->find("com.apple.pboard.uuid") != nullptr &&
               create_rep->get_int64("com.apple.pboard.generation") == std::optional<std::int64_t>{1} &&
               create_rep->get_bool("com.apple.pboard.isOwner") == std::optional<bool>{true},
           "pasteboard create returns uuid, int64 generation=1, and isOwner=true");

    // 2. begin-generation
    XpcDictionary begin_req{};
    begin_req.entries.push_back({"com.apple.pboard.message", str_val("com.apple.pboard.begin-generation")});
    begin_req.entries.push_back({"com.apple.pboard.pboardName", str_val("Apple CFPasteboard general")});
    const auto begin_rep = send_xpc(begin_req);
    expect(begin_rep.has_value() &&
               begin_rep->get_uint64("com.apple.pboard.generation") == std::optional<std::uint64_t>{2U},
           "pasteboard begin-generation increments uint64 generation");

    // 3. register-entries with nested array + dict + data
    auto entry_dict = std::make_shared<XpcDictionary>();
    entry_dict->entries.push_back({"flavorName", str_val("public.utf8-plain-text")});
    XpcValue id_val{XpcValue::Kind::int64};
    id_val.int64_value = 1;
    entry_dict->entries.push_back({"identifier", id_val});
    XpcValue data_val{XpcValue::Kind::data};
    data_val.data_value = {std::byte{'h'}, std::byte{'i'}};
    entry_dict->entries.push_back({"data", data_val});
    XpcValue entry_obj{XpcValue::Kind::dictionary};
    entry_obj.dict_value = entry_dict;
    XpcValue entry_arr{XpcValue::Kind::array};
    entry_arr.array_value.push_back(entry_obj);

    XpcDictionary reg_req{};
    reg_req.entries.push_back({"com.apple.pboard.message", str_val("com.apple.pboard.register-entries")});
    reg_req.entries.push_back({"com.apple.pboard.pboardName", str_val("Apple CFPasteboard general")});
    reg_req.entries.push_back({"com.apple.pboard.entry-array", entry_arr});
    const auto reg_rep = send_xpc(reg_req);
    expect(reg_rep.has_value() && reg_rep->get_int64("com.apple.pboard.error") == std::optional<std::int64_t>{0},
           "pasteboard register-entries stores nested XPC entry array");

    // 4. refresh-cache returns exact entry array back (including mirrored NSStringPboardType alias)
    XpcDictionary refresh_req{};
    refresh_req.entries.push_back({"com.apple.pboard.message", str_val("com.apple.pboard.refresh-cache")});
    refresh_req.entries.push_back({"com.apple.pboard.pboardName", str_val("Apple CFPasteboard general")});
    const auto refresh_rep = send_xpc(refresh_req);
    const auto* got_arr = refresh_rep ? refresh_rep->find("com.apple.pboard.entry-array") : nullptr;
    expect(got_arr != nullptr && got_arr->kind == XpcValue::Kind::array && got_arr->array_value.size() == 2U &&
               got_arr->array_value[0].dict_value != nullptr &&
               got_arr->array_value[0].dict_value->get_string("flavorName") == std::optional<std::string_view>{"public.utf8-plain-text"} &&
               got_arr->array_value[0].dict_value->get_data("data")->size() == 2U &&
               got_arr->array_value[1].dict_value != nullptr &&
               got_arr->array_value[1].dict_value->get_string("flavorName") == std::optional<std::string_view>{"NSStringPboardType"},
           "pasteboard refresh-cache round-trips nested entry array and mirrors string alias");

    // 5. request-data returns payload directly
    XpcDictionary data_req{};
    data_req.entries.push_back({"com.apple.pboard.message", str_val("com.apple.pboard.request-data")});
    data_req.entries.push_back({"com.apple.pboard.pboardName", str_val("Apple CFPasteboard general")});
    data_req.entries.push_back({"flavorName", str_val("public.utf8-plain-text")});
    const auto data_rep = send_xpc(data_req);
    const auto got_data = data_rep ? data_rep->get_data("data") : std::nullopt;
    expect(got_data.has_value() && got_data->size() == 2U && (*got_data)[0] == std::byte{'h'} && (*got_data)[1] == std::byte{'i'},
           "pasteboard request-data retrieves flavor payload");

    // 6. Launchd routine 804 (0x324) + libxpc w00t (0x77303074) handshake adopts peer port and notifies client port.
    XpcDictionary dom_req{};
    dom_req.entries.push_back({"name", str_val("com.apple.pasteboard.1")});
    std::vector<std::uint32_t> dom_ports;
    const auto dom_payload = serialize_xpc_dictionary(dom_req, dom_ports);
    std::vector<std::byte> dom_msg(kMachMsgHeaderSize + dom_payload.size(), std::byte{0});
    put_u32(dom_msg, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(dom_msg, 4, static_cast<std::uint32_t>(dom_msg.size()));
    put_u32(dom_msg, 8, f.ctx.bootstrap_port());
    put_u32(dom_msg, 12, reply);
    put_u32(dom_msg, 20, 0x40000324U);
    std::copy(dom_payload.begin(), dom_payload.end(), dom_msg.begin() + kMachMsgHeaderSize);
    expect(static_cast<bool>(f.vm.write(kBufBase, dom_msg)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, dom_msg.size(), 512U, reply, 0, 0}) == 0U,
           "launchd routine 804 lookup succeeds for com.apple.pasteboard.1");
    std::array<std::byte, 512> dom_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, dom_rep)) && get_u32(dom_rep, 28) == *pboard_port,
           "launchd routine 804 returns pasteboard service port");

    const auto peer_srv = f.mach_trap(kMachTrapReplyPort, {});
    const auto client_notify = f.mach_trap(kMachTrapReplyPort, {});
    expect(peer_srv != 0U && client_notify != 0U, "allocate w00t peer and client notify ports");
    std::array<std::byte, 52> w00t{};
    put_u32(w00t, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend);
    put_u32(w00t, 4, 52U);
    put_u32(w00t, 8, *pboard_port);
    put_u32(w00t, 20, 0x77303074U);
    put_u32(w00t, 24, 2U);
    put_u32(w00t, 28, peer_srv);
    w00t[38] = std::byte{16}; // MOVE_RECEIVE
    put_u32(w00t, 40, client_notify);
    w00t[50] = std::byte{20}; // MAKE_SEND
    expect(static_cast<bool>(f.vm.write(kBufBase, w00t)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg, 52U, 0U, 0U, 0, 0}) == 0U &&
               f.ctx.is_host_service_port(peer_srv),
           "w00t handshake adopts peer_srv as a host service port");

    // 7. _kernelrpc_mach_port_get_attributes_trap (-40) returns queue limit for a receive port.
    const std::uint64_t info_addr = kBufBase + 0x200U;
    const std::uint64_t cnt_addr = kBufBase + 0x240U;
    std::array<std::byte, 4> cnt_in{};
    put_u32(cnt_in, 0, 1U);
    expect(static_cast<bool>(f.vm.write(cnt_addr, cnt_in)) &&
               f.mach_trap(-40, {f.ctx.task_self_port(), reply, 1U, info_addr, cnt_addr}) == 0U,
           "mach_port_get_attributes trap (-40) returns LIMITS_INFO");
    std::array<std::byte, 4> lim_out{};
    expect(static_cast<bool>(f.vm.read(info_addr, lim_out)) && get_u32(lim_out, 0) >= 1U,
           "mach_port_get_attributes trap (-40) writes positive queue limit");
}

void test_skylight_hierarchical_layer_tree() {
    Fixture f;
    std::vector<HostFramebuffer> presented;
    const auto ws_port = install_host_windowserver(
        f.ctx,
        [&](HostFramebuffer fb) { presented.push_back(std::move(fb)); },
        {});
    expect(ws_port != 0U, "install_host_windowserver succeeds for hierarchical tree test");
    const auto ca_port = f.ctx.lookup_host_service("com.apple.CARenderServer");
    expect(ca_port.has_value() && *ca_port != 0U, "CARenderServer service exists");
    const auto reply = f.mach_trap(kMachTrapReplyPort, {});
    expect(reply != 0U, "reply port allocates");

    // Register SkyLight connection + window wid=100 + CARenderServer client ctx=1.
    std::array<std::byte, 24> req24{};
    put_u32(req24, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(req24, 4, 24U);
    put_u32(req24, 8, ws_port);
    put_u32(req24, 12, reply);
    put_u32(req24, 20, 0x7d00U);
    expect(static_cast<bool>(f.vm.write(kBufBase, req24)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 64U, reply, 0, 0}) == 0U,
           "SkyLight NewConnectionPort succeeds");
    std::array<std::byte, 84> rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, rep)), "read conn port");
    const std::uint32_t conn_port = get_u32(rep, 28);

    put_u32(req24, 8, conn_port);
    put_u32(req24, 20, 0x7637U);
    expect(static_cast<bool>(f.vm.write(kBufBase, req24)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 80U, reply, 0, 0}) == 0U,
           "SkyLight NewWindow succeeds");

    put_u32(req24, 8, *ca_port);
    put_u32(req24, 20, 0x9d0aU);
    expect(static_cast<bool>(f.vm.write(kBufBase, req24)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 24U, 84U, reply, 0, 0}) == 0U,
           "CARenderServer RegisterClient succeeds");
    expect(static_cast<bool>(f.vm.read(kBufBase, rep)), "read CA client port");
    const std::uint32_t ca_client = get_u32(rep, 28);

    // Helper to encode real macOS 27 SET_OBJECT (0x02) + CA::Render::Layer (0x1e) records.
    auto append_u16 = [](std::vector<std::byte>& s, std::uint16_t v) {
        s.push_back(static_cast<std::byte>(v & 0xffU));
        s.push_back(static_cast<std::byte>((v >> 8U) & 0xffU));
    };
    auto append_u32 = [](std::vector<std::byte>& s, std::uint32_t v) {
        for (int b = 0; b < 4; ++b) s.push_back(static_cast<std::byte>((v >> (b * 8)) & 0xffU));
    };
    auto append_u64 = [](std::vector<std::byte>& s, std::uint64_t v) {
        for (int b = 0; b < 8; ++b) s.push_back(static_cast<std::byte>((v >> (b * 8)) & 0xffU));
    };
    auto append_f32 = [&](std::vector<std::byte>& s, float v) { append_u32(s, std::bit_cast<std::uint32_t>(v)); };
    auto append_f64 = [&](std::vector<std::byte>& s, double v) { append_u64(s, std::bit_cast<std::uint64_t>(v)); };

    auto emit_layer = [&](
        std::vector<std::byte>& s,
        std::uint64_t id,
        double px, double py, double bx, double by, double bw, double bh,
        std::uint64_t lflags,
        std::uint8_t flags2_b2,
        std::uint8_t flags2_b3,
        float bgr, float bgg, float bgb, float bga,
        const std::vector<std::byte>& contents_bytes,
        const std::vector<std::uint64_t>& sublayers,
        std::string_view name,
        std::uint32_t changed_mask,
        bool has_ext = false,
        double sx = 1.0, double sy = 1.0,
        double zpos = 0.0) {
        s.push_back(std::byte{0x02}); // SET_OBJECT
        append_u64(s, id);
        append_u32(s, 1U); // set_flags
        s.push_back(std::byte{0x1e}); // CA::Render::Layer
        append_u32(s, 0U); // obj_flags
        // 88-byte Layer[0x10..0x67] POD:
        append_f32(s, bgr);
        append_f32(s, bgg);
        append_f32(s, bgb);
        append_f32(s, bga);
        append_f32(s, 0.0f); // headroom
        s.push_back(std::byte{255}); // opacity (+0x24)
        s.push_back(std::byte{0}); s.push_back(std::byte{0}); s.push_back(std::byte{0});
        append_u64(s, lflags); // +0x28..0x2f
        s.push_back(std::byte{0}); s.push_back(std::byte{0});
        s.push_back(static_cast<std::byte>(flags2_b2)); // +0x32 (bit 5 = has backgroundColor)
        s.push_back(static_cast<std::byte>(flags2_b3)); // +0x33 (bit 2 = anchor (0,0))
        append_u32(s, 0U); // +0x34..0x37
        append_f64(s, px);
        append_f64(s, py);
        append_f64(s, bx);
        append_f64(s, by);
        append_f64(s, bw);
        append_f64(s, bh);
        // Contents (+0x68)
        if (contents_bytes.empty()) {
            s.push_back(std::byte{0x00});
        } else {
            s.insert(s.end(), contents_bytes.begin(), contents_bytes.end());
        }
        // Sublayers (+0x70)
        if (sublayers.empty()) {
            s.push_back(std::byte{0x00});
        } else {
            s.push_back(std::byte{0x01});
            append_u32(s, 1U); // pointer-ID array flag
            append_u32(s, static_cast<std::uint32_t>(sublayers.size()));
            for (std::uint64_t cid : sublayers) append_u64(s, cid);
        }
        append_u64(s, 0ULL); // +0x78
        if (name.empty()) {
            s.push_back(std::byte{0x00});
        } else {
            s.push_back(std::byte{0x37});
            append_u32(s, static_cast<std::uint32_t>(name.size()));
            for (char ch : name) s.push_back(static_cast<std::byte>(ch));
        }
        if (!has_ext) {
            s.push_back(std::byte{0x00}); // has_ext = 0
        } else {
            s.push_back(std::byte{0x01}); // has_ext = 1
            for (int slot = 0; slot < 21; ++slot) {
                if (slot == 2 && (sx != 1.0 || sy != 1.0)) {
                    s.push_back(std::byte{0x3f}); // CA::Render::Vector[16]
                    append_u32(s, 16U);
                    const std::array<double, 16> m{
                        sx, 0.0, 0.0, 0.0,
                        0.0, sy, 0.0, 0.0,
                        0.0, 0.0, 1.0, 0.0,
                        0.0, 0.0, 0.0, 1.0};
                    for (double v : m) append_f64(s, v);
                } else {
                    s.push_back(std::byte{0x00});
                }
            }
            const std::size_t pod_start = s.size();
            s.resize(pod_start + 0x70U + 92U, std::byte{0});
            const auto put_f64 = [&](std::size_t off, double v) {
                const auto bits = std::bit_cast<std::uint64_t>(v);
                for (unsigned b = 0U; b < 8U; ++b) {
                    s[pod_start + off + b] = static_cast<std::byte>((bits >> (b * 8U)) & 0xffU);
                }
            };
            const double anchor = (flags2_b3 & 0x04U) != 0U ? 0.0 : 0.5;
            put_f64(0x10U, anchor);
            put_f64(0x18U, anchor);
            put_f64(0x28U, zpos);
            s.push_back(std::byte{0x00}); // +0x188
            s.push_back(std::byte{0x00}); // +0x190
            s.push_back(std::byte{0x00}); // +0x1a0
        }
        append_u32(s, changed_mask);
    };

    auto commit_stream = [&](const std::vector<std::byte>& s, std::uint32_t attach_port = 0U) {
        constexpr std::uint64_t kStreamAddr = kBufBase + 0x2000U;
        expect(static_cast<bool>(f.vm.write(kStreamAddr, s)), "write hierarchical CA stream");
        const std::uint32_t desc_count = attach_port != 0U ? 2U : 1U;
        const std::uint32_t msg_size = 28U + (attach_port != 0U ? 12U : 0U) + 16U;
        std::vector<std::byte> msg(msg_size, std::byte{0});
        put_u32(msg, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend);
        put_u32(msg, 4, msg_size);
        put_u32(msg, 8, ca_client);
        put_u32(msg, 20, 0x9c43U);
        put_u32(msg, 24, desc_count);
        std::size_t off = 28U;
        if (attach_port != 0U) {
            put_u32(msg, off, attach_port);
            msg[off + 10U] = std::byte{kMachMsgTypeMakeSend};
            msg[off + 11U] = std::byte{0}; // MACH_MSG_PORT_DESCRIPTOR
            off += 12U;
        }
        put_u32(msg, off, static_cast<std::uint32_t>(kStreamAddr));
        put_u32(msg, off + 4U, static_cast<std::uint32_t>(kStreamAddr >> 32U));
        msg[off + 10U] = std::byte{0};
        msg[off + 11U] = std::byte{1}; // OOL
        put_u32(msg, off + 12U, static_cast<std::uint32_t>(s.size()));
        expect(static_cast<bool>(f.vm.write(kBufBase, msg)) &&
                   f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg, msg_size, 0U, 0U, 0, 0}) == 0U,
               "commit hierarchical CA stream");
    };

    // Build A8 monochrome image (20x20, all 0xff) with Texture+0x48 orange tint (1.0, 0.5, 0.0, 1.0).
    std::vector<std::byte> a8_tinted;
    a8_tinted.push_back(std::byte{0x17});
    append_u32(a8_tinted, 0x00001000U); // bit 12 = has Texture+0x48 monochrome tint
    a8_tinted.push_back(std::byte{9});  // fmt=9 (A8)
    a8_tinted.push_back(std::byte{1});  // mip=1
    append_u32(a8_tinted, 20U);
    append_u32(a8_tinted, 20U);
    append_u64(a8_tinted, 20U);         // rowbytes
    a8_tinted.push_back(std::byte{0});  // inline data (has_shmem=0)
    append_u64(a8_tinted, 400U);
    a8_tinted.resize(a8_tinted.size() + 400U, std::byte{0xff});
    // Texture tail: cs_tag=0, 12B fields, shape_tag=0, 10B fields, 20B RGBA+headroom tint
    a8_tinted.push_back(std::byte{0});
    a8_tinted.resize(a8_tinted.size() + 12U, std::byte{0});
    append_u32(a8_tinted, 0U);
    a8_tinted.resize(a8_tinted.size() + 10U, std::byte{0});
    append_f32(a8_tinted, 1.0f);
    append_f32(a8_tinted, 0.5f);
    append_f32(a8_tinted, 0.0f);
    append_f32(a8_tinted, 1.0f);
    append_f32(a8_tinted, 1.0f);

    // Build RGBAh (fmt=13, 4x FP16) 10x10 cyan image: (0.0, 1.0, 1.0, 1.0) -> FP16 0x0000, 0x3c00, 0x3c00, 0x3c00.
    std::vector<std::byte> fp16_img;
    fp16_img.push_back(std::byte{0x17});
    append_u32(fp16_img, 0U);
    fp16_img.push_back(std::byte{13}); // fmt=13 (RGBAh)
    fp16_img.push_back(std::byte{1});
    append_u32(fp16_img, 10U);
    append_u32(fp16_img, 10U);
    append_u64(fp16_img, 80U);
    fp16_img.push_back(std::byte{0});
    append_u64(fp16_img, 800U);
    for (int k = 0; k < 100; ++k) {
        append_u16(fp16_img, 0x0000U);
        append_u16(fp16_img, 0x3c00U);
        append_u16(fp16_img, 0x3c00U);
        append_u16(fp16_img, 0x3c00U);
    }
    fp16_img.push_back(std::byte{0});
    fp16_img.resize(fp16_img.size() + 12U, std::byte{0});
    append_u32(fp16_img, 0U);
    fp16_img.resize(fp16_img.size() + 10U, std::byte{0});

    // Tree:
    //   Root (id=0x100): 320x240, Cocoa bottom-up, anchor=(0,0)
    //     └─ ClipScroll (id=0x200): pos=(40, 40) in Cocoa -> top-left y = 240 - (40 + 100) = 100, size=100x100,
    //                               masksToBounds=true, geometryFlipped=true, bounds.origin=(0, 10) [scrolled down 10px!]
    //          ├─ TintedChild (id=0x300): pos=(10, 5) inside flipped scrolled clip -> win=(50, 95), clipped to y>=100 -> [50..70, 100..115)
    //          └─ Fp16Child   (id=0x400): pos=(60, 50) inside flipped scrolled clip -> win=(100, 140), size 10x10 -> [100..110, 140..150)
    std::vector<std::byte> s1;
    emit_layer(s1, 0x300ULL, 10.0, 5.0, 0.0, 0.0, 20.0, 20.0, 0ULL, 0x00U, 0x04U, 0, 0, 0, 0, a8_tinted, {}, "TintedChild", 0xffffffffU);
    emit_layer(s1, 0x400ULL, 60.0, 50.0, 0.0, 0.0, 10.0, 10.0, 0ULL, 0x00U, 0x04U, 0, 0, 0, 0, fp16_img, {}, "Fp16Child", 0xffffffffU);
    emit_layer(s1, 0x200ULL, 40.0, 40.0, 0.0, 10.0, 100.0, 100.0, (1ULL << 40U) | (1ULL << 44U), 0x20U, 0x04U,
               1.0f, 1.0f, 1.0f, 1.0f, {}, {0x300ULL, 0x400ULL}, "ClipScroll", 0xffffffffU);
    emit_layer(s1, 0x100ULL, 0.0, 0.0, 0.0, 0.0, 320.0, 240.0, 0ULL, 0x00U, 0x04U, 0, 0, 0, 0, {}, {0x200ULL}, "NSThemeFrame", 0xffffffffU);
    commit_stream(s1);

    expect(presented.size() == 1U && presented[0].width == 320U && presented[0].height == 240U,
           "hierarchical tree presents 320x240 framebuffer");
    if (!presented.empty()) {
        const auto& fb = presented.back();
        const auto px_at = [&](std::uint32_t x, std::uint32_t y) {
            const std::size_t idx = (static_cast<std::size_t>(y) * fb.width + x) * 4U;
            return std::array<std::uint8_t, 3>{fb.rgba[idx], fb.rgba[idx + 1U], fb.rgba[idx + 2U]};
        };
        // (55, 97) is ABOVE ClipScroll top edge (y=100) -> must be clipped away (window background #ECECEF)!
        const auto clipped = px_at(55U, 97U);
        expect(clipped[0] == 236U && clipped[1] == 236U && clipped[2] == 239U,
               "masksToBounds clips scrolled child pixels above clip rect");
        // (55, 105) is inside TintedChild -> must be orange (255, 128, 0) from A8 Texture+0x48 tint!
        const auto orange = px_at(55U, 105U);
        expect(orange[0] == 255U && orange[1] >= 127U && orange[1] <= 128U && orange[2] == 0U,
               "A8 monochrome Texture+0x48 tint composites orange at exact scrolled hierarchical coordinates");
        // (105, 145) is inside Fp16Child -> must be cyan (0, 255, 255) from RGBAh FP16 decoding!
        const auto cyan = px_at(105U, 145U);
        expect(cyan[0] == 0U && cyan[1] == 255U && cyan[2] == 255U,
               "RGBAh FP16 image decodes cyan at exact scrolled hierarchical coordinates");
    }

    // Incremental delta commit (changed_mask = 0x0008: position/opacity only, bounds=0, contents=NULL, sublayers=NULL):
    // Move Fp16Child to pos=(60, 70) -> win=(100, 160), preserving its 10x10 bounds and FP16 cyan contents!
    std::vector<std::byte> s2;
    emit_layer(s2, 0x400ULL, 60.0, 70.0, 0.0, 0.0, 0.0, 0.0, 0ULL, 0x00U, 0x04U, 0, 0, 0, 0, {}, {}, "", 0x0008U);
    commit_stream(s2);
    expect(presented.size() == 2U, "delta commit presents updated framebuffer");
    if (presented.size() >= 2U) {
        const auto& fb = presented.back();
        const auto px_at = [&](std::uint32_t x, std::uint32_t y) {
            const std::size_t idx = (static_cast<std::size_t>(y) * fb.width + x) * 4U;
            return std::array<std::uint8_t, 3>{fb.rgba[idx], fb.rgba[idx + 1U], fb.rgba[idx + 2U]};
        };
        const auto old_pos = px_at(105U, 145U);
        const auto new_pos = px_at(105U, 165U);
        expect(old_pos[0] == 255U && old_pos[1] == 255U && old_pos[2] == 255U,
               "old Fp16Child position exposes ClipScroll white backgroundColor after delta move");
        expect(new_pos[0] == 0U && new_pos[1] == 255U && new_pos[2] == 255U,
               "changed_mask=0x8 delta preserves Fp16Child bounds & contents at new position");
    }

    // Verify zPosition stable sorting, cumulative (sx, sy) transform scaling, exact 7-byte macOS 27
    // CA::Render::Surface decoding, and live in-place IOSurface pixel refresh across delta commits.
    constexpr std::uint64_t kSurfAddr = kOolBase;
    std::vector<std::byte> surf_pixels(16U * 16U * 4U);
    for (std::size_t k = 0U; k < 16U * 16U; ++k) {
        surf_pixels[k * 4U + 0U] = std::byte{255}; // B
        surf_pixels[k * 4U + 1U] = std::byte{0};   // G
        surf_pixels[k * 4U + 2U] = std::byte{255}; // R (magenta in BGRA)
        surf_pixels[k * 4U + 3U] = std::byte{255}; // A
    }
    expect(static_cast<bool>(f.vm.write(kSurfAddr, surf_pixels)), "write initial magenta IOSurface");
    f.ctx.register_guest_iosurface({77U, kSurfAddr, 16U, 16U, 64U, 0x42475241U /* BGRA */});
    const auto surf_port_res = f.ctx.allocate_port(kMachPortRightReceive);
    expect(static_cast<bool>(surf_port_res), "allocate IOSurface Mach port");
    const std::uint32_t surf_port = surf_port_res.value;
    f.ctx.register_guest_iosurface_port(surf_port, 77U);

    // CA::Render::Surface (0x3a): has_backing=0, obj_flags=0, [+0x90]=0, port_tag=1, 7 trailing u8 flags, Texture tail.
    std::vector<std::byte> surf_obj;
    surf_obj.push_back(std::byte{0x3a});
    surf_obj.push_back(std::byte{0}); // has_backing=0
    append_u32(surf_obj, 0U);         // obj_flags
    append_u32(surf_obj, 0U);         // [+0x90]
    surf_obj.push_back(std::byte{1}); // port_tag=1 (IOSurface Mach port)
    surf_obj.resize(surf_obj.size() + 7U, std::byte{0}); // 7 macOS 27 Surface flags
    surf_obj.push_back(std::byte{0}); // Texture cs_tag=0
    surf_obj.resize(surf_obj.size() + 12U, std::byte{0});
    append_u32(surf_obj, 0U);         // shape_tag=0
    surf_obj.resize(surf_obj.size() + 10U, std::byte{0});

    // ScaledParent (id=0x500): pos=(160, 40) Cocoa -> top-left y=240-(40+80)=120, bounds=40x40, sx=2.0, sy=2.0 -> 80x80!
    // Sublayers in array order: [SurfaceChild (z=0.0, 20x20 -> 40x40), NegZBg (z=-100.0, 40x40 -> 80x80 white)].
    // NegZBg is AFTER SurfaceChild in sublayers[] but has z=-100.0, so SurfaceChild MUST render ON TOP!
    std::vector<std::byte> s3;
    emit_layer(s3, 0x501ULL, 5.0, 5.0, 0.0, 0.0, 20.0, 20.0, 0ULL, 0x00U, 0x04U,
               0, 0, 0, 0, surf_obj, {}, "SurfaceChild", 0xffffffffU, true, 1.0, 1.0, 0.0);
    emit_layer(s3, 0x502ULL, 0.0, 0.0, 0.0, 0.0, 40.0, 40.0, 0ULL, 0x20U, 0x04U,
               1.0f, 1.0f, 1.0f, 1.0f, {}, {}, "NegZBg", 0xffffffffU, true, 1.0, 1.0, -100.0);
    emit_layer(s3, 0x500ULL, 160.0, 40.0, 0.0, 0.0, 40.0, 40.0, (1ULL << 44U), 0x00U, 0x04U,
               0, 0, 0, 0, {}, {0x501ULL, 0x502ULL}, "ScaledParent", 0xffffffffU, true, 2.0, 2.0, 0.0);
    emit_layer(s3, 0x100ULL, 0.0, 0.0, 0.0, 0.0, 320.0, 240.0, 0ULL, 0x00U, 0x04U,
               0, 0, 0, 0, {}, {0x200ULL, 0x500ULL}, "NSThemeFrame", 0x0002U);
    commit_stream(s3, surf_port);
    expect(presented.size() == 3U, "zPosition + scale + Surface commit presents");
    if (presented.size() >= 3U) {
        const auto& fb = presented.back();
        const auto px_at = [&](std::uint32_t x, std::uint32_t y) {
            const std::size_t idx = (static_cast<std::size_t>(y) * fb.width + x) * 4U;
            return std::array<std::uint8_t, 3>{fb.rgba[idx], fb.rgba[idx + 1U], fb.rgba[idx + 2U]};
        };
        // ScaledParent rect: x=160..240, y=120..200. SurfaceChild (local 5..25 scaled 2x -> 10..50): x=170..210, y=130..170.
        const auto surf_px = px_at(200U, 160U);
        const auto bg_px = px_at(230U, 190U);
        expect(surf_px[0] == 255U && surf_px[1] == 0U && surf_px[2] == 255U,
               "zPosition=0 IOSurface child renders above later zPosition=-100 sibling at 2x parent scale");
        expect(bg_px[0] == 255U && bg_px[1] == 255U && bg_px[2] == 255U,
               "zPosition=-100 white sibling renders across full 2x scaled parent bounds");
    }

    // Mutate IOSurface RAM in-place to green (0, 255, 0) and send a no-port commit: live refresh must pick it up!
    for (std::size_t k = 0U; k < 16U * 16U; ++k) {
        surf_pixels[k * 4U + 0U] = std::byte{0};
        surf_pixels[k * 4U + 1U] = std::byte{255};
        surf_pixels[k * 4U + 2U] = std::byte{0};
        surf_pixels[k * 4U + 3U] = std::byte{255};
    }
    expect(static_cast<bool>(f.vm.write(kSurfAddr, surf_pixels)), "mutate IOSurface pixels in-place");
    std::vector<std::byte> s4;
    emit_layer(s4, 0x501ULL, 5.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0ULL, 0x00U, 0x04U, 0, 0, 0, 0, {}, {}, "", 0x0008U);
    commit_stream(s4);
    expect(presented.size() == 4U, "in-place IOSurface refresh commit presents");
    if (presented.size() >= 4U) {
        const auto& fb = presented.back();
        const std::size_t idx = (160U * fb.width + 200U) * 4U;
        expect(fb.rgba[idx] == 0U && fb.rgba[idx + 1U] == 255U && fb.rgba[idx + 2U] == 0U,
               "live IOSurface pixel updates composite on subsequent delta commits without re-attaching port");
    }
}

void test_shared_memory_entry_forwarding_and_cfprefsd() {
    Fixture f;
    install_host_bootstrap(f.ctx);
    const auto reply = f.mach_trap(kMachTrapReplyPort, {});
    const auto local_rx = f.mach_trap(kMachTrapReplyPort, {});
    expect(reply != 0U && local_rx != 0U, "allocate reply and local receive ports");
    expect(f.ctx.insert_port_right(local_rx, local_rx, kMachMsgTypeMakeSend) == 0U,
           "insert send right on local_rx");

    // 1. Create a 32 KiB named shared memory entry via MIG 4817 (MAP_MEM_NAMED_CREATE, offset=0).
    std::array<std::byte, 68> me_req{};
    put_u32(me_req, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(me_req, 4, 68U);
    put_u32(me_req, 8, f.ctx.task_self_port());
    put_u32(me_req, 12, reply);
    put_u32(me_req, 20, 4817U);
    put_u32(me_req, 24, 1U); // parent_entry descriptor (null)
    me_req[44] = std::byte{1}; // NDR little-endian
    put_u32(me_req, 48, 0x8000U); // size = 32 KiB
    put_u32(me_req, 56, 0U);      // offset = 0
    put_u32(me_req, 64, 0x020003U); // MAP_MEM_NAMED_CREATE | VM_PROT_READ | VM_PROT_WRITE
    expect(static_cast<bool>(f.vm.write(kBufBase, me_req)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 68U, 64U, reply, 0, 0}) == 0U,
           "MIG 4817 MAP_MEM_NAMED_CREATE succeeds");
    std::array<std::byte, 64> me_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, me_rep)) && get_u32(me_rep, 20) == 4917U &&
               get_u32(me_rep, 28) != 0U && get_u32(me_rep, 48) == 0x8000U,
           "MIG 4817 returns named memory-entry port and rounded size");
    const std::uint32_t entry_port = get_u32(me_rep, 28);

    // 2. mach_memory_entry_ownership (0x1326) to memory-entry port returns 36-byte MIG success (0x138a).
    std::array<std::byte, 48> own_req{};
    put_u32(own_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(own_req, 4, 48U);
    put_u32(own_req, 8, entry_port);
    put_u32(own_req, 12, reply);
    put_u32(own_req, 20, 0x1326U);
    own_req[28] = std::byte{1};
    expect(static_cast<bool>(f.vm.write(kBufBase, own_req)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 48U, 64U, reply, 0, 0}) == 0U,
           "mach_memory_entry_ownership RPC on memory-entry port succeeds");
    std::array<std::byte, 64> own_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, own_rep)) && get_u32(own_rep, 4) == 36U &&
               get_u32(own_rep, 20) == 0x138aU && get_u32(own_rep, 32) == 0U,
           "mach_memory_entry_ownership returns 36-byte KERN_SUCCESS MIG reply");

    // 3. Forward entry_port over local Mach IPC (COPY_SEND) and receive it on local_rx.
    std::array<std::byte, 40> fwd_msg{};
    put_u32(fwd_msg, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend);
    put_u32(fwd_msg, 4, 40U);
    put_u32(fwd_msg, 8, local_rx);
    put_u32(fwd_msg, 20, 0x4242U);
    put_u32(fwd_msg, 24, 1U);
    put_u32(fwd_msg, 28, entry_port);
    fwd_msg[38] = std::byte{kMachMsgTypeCopySend};
    expect(static_cast<bool>(f.vm.write(kBufBase, fwd_msg)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg, 40U, 0U, 0U, 0, 0}) == 0U &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase + 0x100U, kMachRcvMsg, 0U, 128U, local_rx, 0, 0}) == 0U,
           "local Mach IPC forwards memory-entry send right cleanly");
    std::array<std::byte, 40> fwd_rx{};
    expect(static_cast<bool>(f.vm.read(kBufBase + 0x100U, fwd_rx)) && get_u32(fwd_rx, 28) == entry_port,
           "received local Mach IPC message preserves forwarded memory-entry port");

    // 4. Map entry_port twice (va1, va2) + at page offset 0x4000 (va3) via MIG 4811 (mach_vm_map) and verify live sharing!
    const auto map_entry = [&](std::uint64_t map_size, std::uint64_t map_offset) -> std::uint64_t {
        std::array<std::byte, 100> req{};
        put_u32(req, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
        put_u32(req, 4, 100U);
        put_u32(req, 8, f.ctx.task_self_port());
        put_u32(req, 12, reply);
        put_u32(req, 20, 4811U);
        put_u32(req, 24, 1U);
        put_u32(req, 28, entry_port);
        req[38] = std::byte{kMachMsgTypeCopySend};
        req[44] = std::byte{1}; // NDR little-endian
        put_u32(req, 56, static_cast<std::uint32_t>(map_size));
        put_u32(req, 72, 1U); // VM_FLAGS_ANYWHERE
        put_u32(req, 76, static_cast<std::uint32_t>(map_offset));
        put_u32(req, 88, 3U); // cur_prot = RW
        put_u32(req, 92, 3U); // max_prot = RW
        if (!f.vm.write(kBufBase, req)) return 0ULL;
        if (f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 100U, 64U, reply, 0, 0}) != 0U) {
            return 0ULL;
        }
        std::array<std::byte, 64> rep{};
        if (!f.vm.read(kBufBase, rep) || get_u32(rep, 32) != 0U) return 0ULL;
        return static_cast<std::uint64_t>(get_u32(rep, 36)) | (static_cast<std::uint64_t>(get_u32(rep, 40)) << 32U);
    };
    const std::uint64_t va1 = map_entry(0x8000ULL, 0ULL);
    const std::uint64_t va2 = map_entry(0x8000ULL, 0ULL);
    const std::uint64_t va3 = map_entry(0x4000ULL, 0x4000ULL);
    expect(va1 != 0ULL && va2 != 0ULL && va3 != 0ULL && va1 != va2 && va2 != va3,
           "mach_vm_map creates distinct virtual aliases for shared memory entry");
    std::array<std::byte, 4> marker{std::byte{0xde}, std::byte{0xad}, std::byte{0xbe}, std::byte{0xef}};
    std::array<std::byte, 4> read2{}, read3{};
    expect(static_cast<bool>(f.vm.write(va1 + 0x4004ULL, marker)) &&
               static_cast<bool>(f.vm.read(va2 + 0x4004ULL, read2)) &&
               static_cast<bool>(f.vm.read(va3 + 4ULL, read3)) &&
               read2 == marker && read3 == marker,
           "writes through one mach_vm_map alias are immediately visible across all aliases and offset views");

    // 5. Generic empty XPC service handler (still used if registered) is cleanly absent for cfprefsd
    //    so CFPreferences uses fast local in-memory defaults instead of spinning on empty replies.
    expect(!f.ctx.lookup_host_service("com.apple.cfprefsd.daemon").has_value(),
           "com.apple.cfprefsd.daemon is not stubbed with invalid empty XPC replies");
}

void test_guest_bootstrap_checkin_and_register() {
    Fixture f;
    install_host_bootstrap(f.ctx);
    const auto reply = f.mach_trap(kMachTrapReplyPort, {});
    expect(reply != 0U, "guest bootstrap test reply port allocates");

    auto str_val = [](std::string s) {
        XpcValue v{XpcValue::Kind::string};
        v.string_value = std::move(s);
        return v;
    };
    auto u64_val = [](std::uint64_t n) {
        XpcValue v{XpcValue::Kind::uint64};
        v.uint64_value = n;
        return v;
    };

    // 1. XPC routine 805 (0x325, xpc_connection_create_mach_service LISTENER) checks in a fresh receive port.
    XpcDictionary ci_req{};
    ci_req.entries.push_back({"type", u64_val(6U)});
    ci_req.entries.push_back({"handle", u64_val(0U)});
    ci_req.entries.push_back({"flags", u64_val(0U)});
    ci_req.entries.push_back({"name", str_val("com.guest.listener")});
    std::vector<std::uint32_t> ports;
    const auto ci_body = serialize_xpc_dictionary(ci_req, ports);
    std::vector<std::byte> ci_msg(kMachMsgHeaderSize + ci_body.size(), std::byte{0});
    put_u32(ci_msg, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(ci_msg, 4, static_cast<std::uint32_t>(ci_msg.size()));
    put_u32(ci_msg, 8, f.ctx.bootstrap_port());
    put_u32(ci_msg, 12, reply);
    put_u32(ci_msg, 20, 0x40000325U);
    std::copy(ci_body.begin(), ci_body.end(), ci_msg.begin() + kMachMsgHeaderSize);
    expect(static_cast<bool>(f.vm.write(kBufBase, ci_msg)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, ci_msg.size(), 512U, reply, 0, 0}) == 0U,
           "launchd routine 805 (0x325) domain check-in succeeds");
    std::array<std::byte, 512> ci_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, ci_rep)), "read domain check-in reply");
    const std::uint32_t ci_rep_size = get_u32(ci_rep, 4);
    const std::uint32_t listener_port = get_u32(ci_rep, 28);
    const auto ci_parsed = parse_xpc_mach_message(std::span<const std::byte>{ci_rep}.first(ci_rep_size), true);
    expect(listener_port != 0U && f.ctx.is_receive_port(listener_port) &&
               std::to_integer<std::uint32_t>(ci_rep[38]) == kMachMsgTypeMoveReceive &&
               ci_parsed.has_value() && ci_parsed->get_int64("error") == std::optional<std::int64_t>{0} &&
               ci_parsed->find("port") != nullptr &&
               ci_parsed->find("port")->kind == XpcValue::Kind::mach_recv &&
               ci_parsed->find("port")->port_value == listener_port,
           "domain check-in returns live guest receive port with XPC_TYPE_MACH_RECV + MOVE_RECEIVE");

    // 2. Routine 804 (0x324) lookup resolves guest-checked-in service and grants a send right.
    XpcDictionary lk_req{};
    lk_req.entries.push_back({"name", str_val("com.guest.listener")});
    ports.clear();
    const auto lk_body = serialize_xpc_dictionary(lk_req, ports);
    std::vector<std::byte> lk_msg(kMachMsgHeaderSize + lk_body.size(), std::byte{0});
    put_u32(lk_msg, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(lk_msg, 4, static_cast<std::uint32_t>(lk_msg.size()));
    put_u32(lk_msg, 8, f.ctx.bootstrap_port());
    put_u32(lk_msg, 12, reply);
    put_u32(lk_msg, 20, 0x40000324U);
    std::copy(lk_body.begin(), lk_body.end(), lk_msg.begin() + kMachMsgHeaderSize);
    expect(static_cast<bool>(f.vm.write(kBufBase, lk_msg)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, lk_msg.size(), 512U, reply, 0, 0}) == 0U,
           "routine 804 lookup finds guest-checked-in service");
    std::array<std::byte, 512> lk_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, lk_rep)) && get_u32(lk_rep, 28) == listener_port &&
               std::to_integer<std::uint32_t>(lk_rep[38]) == kMachMsgTypeMoveSend,
           "routine 804 returns listener_port with MOVE_SEND");

    // 3. Routine 204 (0xcc, bootstrap_register2) with preceding domain-port descriptor (2 port descriptors!).
    const auto custom_port = f.ctx.allocate_port(kMachPortRightReceive, kMachPortDefaultQueueLimit, true).value;
    expect(custom_port != 0U, "allocate custom guest service port");
    XpcDictionary reg_req{};
    XpcValue dom_port_val{XpcValue::Kind::mach_send};
    dom_port_val.port_value = f.ctx.bootstrap_port();
    XpcValue svc_port_val{XpcValue::Kind::mach_send};
    svc_port_val.port_value = custom_port;
    reg_req.entries.push_back({"type", u64_val(7U)});
    reg_req.entries.push_back({"handle", u64_val(0U)});
    reg_req.entries.push_back({"domain-port", dom_port_val});
    reg_req.entries.push_back({"name", str_val("com.guest.registered")});
    reg_req.entries.push_back({"port", svc_port_val});
    reg_req.entries.push_back({"flags", u64_val(0U)});
    ports.clear();
    const auto reg_body = serialize_xpc_dictionary(reg_req, ports);
    expect(ports.size() == 2U && ports[0] == f.ctx.bootstrap_port() && ports[1] == custom_port,
           "bootstrap_register2 request serializes domain-port then service port");
    std::vector<std::byte> reg_msg(kMachMsgHeaderSize + 4U + 2U * 12U + reg_body.size(), std::byte{0});
    put_u32(reg_msg, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(reg_msg, 4, static_cast<std::uint32_t>(reg_msg.size()));
    put_u32(reg_msg, 8, f.ctx.bootstrap_port());
    put_u32(reg_msg, 12, reply);
    put_u32(reg_msg, 20, 0x400000ccU);
    put_u32(reg_msg, 24, 2U);
    put_u32(reg_msg, 28, f.ctx.bootstrap_port());
    reg_msg[38] = std::byte{kMachMsgTypeCopySend};
    put_u32(reg_msg, 40, custom_port);
    reg_msg[50] = std::byte{kMachMsgTypeCopySend};
    std::copy(reg_body.begin(), reg_body.end(), reg_msg.begin() + 52);
    expect(static_cast<bool>(f.vm.write(kBufBase, reg_msg)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, reg_msg.size(), 512U, reply, 0, 0}) == 0U,
           "routine 204 (bootstrap_register2) completes");
    std::array<std::byte, 512> reg_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, reg_rep)), "read bootstrap_register2 reply");
    const auto reg_parsed = parse_xpc_mach_message(std::span<const std::byte>{reg_rep}.first(get_u32(reg_rep, 4)), false);
    expect(reg_parsed.has_value() && reg_parsed->get_int64("error") == std::optional<std::int64_t>{0},
           "bootstrap_register2 returns error=0");
    expect(f.ctx.lookup_bootstrap_service("com.guest.registered") == std::optional<std::uint32_t>{custom_port},
           "bootstrap lookup resolves guest-registered port (descriptor 1, not domain-port)");

    // 4. MPO_CONNECTION_PORT with checked-in guest service port + MIG 3240 (mach_port_is_connection_for_service).
    std::array<std::byte, kMachPortOptionsSize> conn_opts{};
    put_u32(conn_opts, 0, kMachPortOptionsConnection | kMachPortOptionsContextAsGuard | kMachPortOptionsStrict | kMachPortOptionsInsertSend);
    put_u32(conn_opts, 8, listener_port);
    expect(static_cast<bool>(f.vm.write(kBufBase, conn_opts)) &&
               f.mach_trap(kMachTrapPortConstruct, {f.ctx.task_self_port(), kBufBase, 0x1234U, kBufBase + 64U}) == 0U,
           "mach_port_construct accepts MPO_CONNECTION_PORT referencing a checked-in guest service port");
    std::array<std::byte, 4> conn_port_bytes{};
    expect(static_cast<bool>(f.vm.read(kBufBase + 64U, conn_port_bytes)), "read derived connection port");
    const std::uint32_t derived_conn_port = get_u32(conn_port_bytes, 0);
    expect(derived_conn_port != 0U && f.ctx.is_connection_for_service(derived_conn_port, listener_port),
           "derived connection port is recorded against listener_port");

    std::array<std::byte, 40> chk_req{};
    put_u32(chk_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(chk_req, 4, 40U);
    put_u32(chk_req, 8, f.ctx.task_self_port());
    put_u32(chk_req, 12, reply);
    put_u32(chk_req, 20, 3240U); // mach_port_is_connection_for_service (0xca8)
    chk_req[28] = std::byte{1};
    put_u32(chk_req, 32, derived_conn_port);
    put_u32(chk_req, 36, listener_port);
    expect(static_cast<bool>(f.vm.write(kBufBase, chk_req)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, 40U, 64U, reply, 0, 0}) == 0U,
           "MIG 3240 mach_port_is_connection_for_service succeeds");
    std::array<std::byte, 44> chk_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, chk_rep)) && get_u32(chk_rep, 20) == 3340U &&
               get_u32(chk_rep, 4) == 44U && get_u32(chk_rep, 32) == 0U,
           "MIG 3240 returns KERN_SUCCESS (44-byte reply) for valid derived connection port");

    // 5. Attempting to hijack an existing host service fails with BOOTSTRAP_NAME_IN_USE (1101).
    XpcDictionary hijack_req{};
    hijack_req.entries.push_back({"name", str_val("com.apple.pasteboard.1")});
    ports.clear();
    const auto hj_body = serialize_xpc_dictionary(hijack_req, ports);
    std::vector<std::byte> hj_msg(kMachMsgHeaderSize + hj_body.size(), std::byte{0});
    put_u32(hj_msg, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(hj_msg, 4, static_cast<std::uint32_t>(hj_msg.size()));
    put_u32(hj_msg, 8, f.ctx.bootstrap_port());
    put_u32(hj_msg, 12, reply);
    put_u32(hj_msg, 20, 0x400000ceU);
    std::copy(hj_body.begin(), hj_body.end(), hj_msg.begin() + kMachMsgHeaderSize);
    expect(static_cast<bool>(f.vm.write(kBufBase, hj_msg)) &&
               f.mach_trap(kMachTrapMessageOverwrite, {kBufBase, kMachSendMsg | kMachRcvMsg, hj_msg.size(), 512U, reply, 0, 0}) == 0U,
           "host service hijack check-in returns error cleanly");
    std::array<std::byte, 512> hj_rep{};
    expect(static_cast<bool>(f.vm.read(kBufBase, hj_rep)), "read hijack reply");
    const auto hj_parsed = parse_xpc_mach_message(std::span<const std::byte>{hj_rep}.first(get_u32(hj_rep, 4)), false);
    expect(hj_parsed.has_value() && hj_parsed->get_int64("error") == std::optional<std::int64_t>{1101},
           "cannot check in over an existing host daemon");
}

} // namespace

int main() {
    test_us_keyboard();
    test_client_pointer();
    test_xpc_codec();
    test_host_bootstrap_and_display();
    test_exception_port_and_guard_context();
    test_skylight_carenderserver_and_workloop_sync();
    test_skylight_hierarchical_layer_tree();
    test_pasteboard_xpc_service();
    test_shared_memory_entry_forwarding_and_cfprefsd();
    test_guest_bootstrap_checkin_and_register();
    if (g_failures != 0) return 1;
    std::cout << "mach bootstrap and host display tests passed\n";
    return 0;
}
