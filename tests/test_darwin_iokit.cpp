#include "macosarm/address_space.hpp"
#include "macosarm/darwin_iokit.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace {

using namespace macosarm;

int g_failures = 0;

void expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++g_failures;
    }
}

void put_u32(std::span<std::byte> buf, std::size_t off, std::uint32_t v) {
    buf[off] = static_cast<std::byte>(v & 0xffU);
    buf[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    buf[off + 2U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    buf[off + 3U] = static_cast<std::byte>((v >> 24U) & 0xffU);
}

void put_u64(std::span<std::byte> buf, std::size_t off, std::uint64_t v) {
    put_u32(buf, off, static_cast<std::uint32_t>(v));
    put_u32(buf, off + 4U, static_cast<std::uint32_t>(v >> 32U));
}

std::uint32_t get_u32(std::span<const std::byte> buf, std::size_t off) {
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off + 1U])) << 8U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off + 2U])) << 16U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off + 3U])) << 24U);
}

std::uint64_t get_u64(std::span<const std::byte> buf, std::size_t off) {
    return static_cast<std::uint64_t>(get_u32(buf, off)) |
        (static_cast<std::uint64_t>(get_u32(buf, off + 4U)) << 32U);
}

constexpr std::uint64_t kBufBase = 0x20000000ULL;
constexpr std::uint32_t kMachSendMsg = 0x1U;
constexpr std::uint32_t kMachRcvMsg = 0x2U;
constexpr std::uint32_t kMachMsgBitsComplex = 0x80000000U;
constexpr std::uint8_t kMachMsgTypeCopySend = 19U;
constexpr std::uint8_t kMachMsgTypeMakeSendOnce = 21U;

struct Fixture {
    GuestAddressSpace vm;
    MachContext ctx;

    Fixture() {
        (void)vm.map(kBufBase, 0x10000U,
                     Protection::read | Protection::write,
                     Protection::read | Protection::write);
    }

    std::uint64_t mach_trap(std::int64_t trap_num, std::array<std::uint64_t, 8> args = {}) {
        CpuState state{};
        state.pc = 0x100004004ULL;
        for (std::size_t i = 0; i < 8; ++i) state.x[i] = args[i];
        state.x[16] = static_cast<std::uint64_t>(trap_num);
        const ExecutionResult stop{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
        const auto res = dispatch_mach_trap(state, vm, stop, ctx, nullptr, nullptr, false);
        expect(static_cast<bool>(res), "mach trap dispatch succeeded");
        return state.x[0];
    }

    std::vector<std::byte> rpc(std::span<const std::byte> req, std::uint32_t reply_port, std::uint32_t rcv_cap = 4096U) {
        expect(static_cast<bool>(vm.write(kBufBase, req)), "write MIG request");
        const auto kr = mach_trap(
            kMachTrapMessageOverwrite,
            {kBufBase, kMachSendMsg | kMachRcvMsg, req.size(), rcv_cap, reply_port, 0, 0, 0});
        expect(kr == 0U, "mach_msg rpc returned MACH_MSG_SUCCESS");
        std::vector<std::byte> out(rcv_cap);
        expect(static_cast<bool>(vm.read(kBufBase, out)), "read MIG reply");
        return out;
    }
};

void test_os_serialize_binary_codec() {
    IoPropertyMap props;
    {
        IoPropertyValue v{IoPropertyValue::Kind::number};
        v.number_value = 256U;
        v.number_bits = 32U;
        props["IOSurfaceWidth"] = v;
    }
    {
        IoPropertyValue v{IoPropertyValue::Kind::string};
        v.string_value = "IOSurfaceRoot";
        props["IOProviderClass"] = v;
    }
    {
        IoPropertyValue v{IoPropertyValue::Kind::boolean};
        v.bool_value = true;
        props["IOSurfaceIsGlobal"] = v;
    }
    const auto bin = serialize_iokit_dictionary(props);
    expect(bin.size() >= 12U && get_u32(bin, 0) == 0x000000d3U, "OSSerializeBinary signature");
    const auto parsed = parse_iokit_properties(bin);
    expect(parsed.has_value(), "parse OSSerializeBinary dictionary");
    if (parsed) {
        expect(parsed->at("IOSurfaceWidth").number_value == 256U, "width round-trip");
        expect(parsed->at("IOProviderClass").string_value == "IOSurfaceRoot", "string round-trip");
        expect(parsed->at("IOSurfaceIsGlobal").bool_value == true, "bool round-trip");
    }

    const std::string xml = "<dict><key>IOProviderClass</key><string>IOSurfaceRoot</string></dict>";
    const auto xml_parsed = parse_iokit_properties(
        std::span<const std::byte>(reinterpret_cast<const std::byte*>(xml.data()), xml.size()));
    expect(xml_parsed.has_value() && xml_parsed->at("IOProviderClass").string_value == "IOSurfaceRoot",
           "XML matching fallback parser");
}

void test_iokit_and_iosurface_pipeline() {
    Fixture f;
    const auto io_main = install_host_iokit(f.ctx);
    expect(io_main != 0U && f.ctx.io_main_port() == io_main, "install_host_iokit registers io_main");

    const auto reply = static_cast<std::uint32_t>(f.mach_trap(kMachTrapReplyPort));
    const auto host_port = static_cast<std::uint32_t>(f.mach_trap(kMachTrapHostSelf));
    expect(reply != 0U && host_port != 0U, "reply and host ports allocated");

    // 1. host_get_io_main (MIG 205)
    std::array<std::byte, 24> host_req{};
    put_u32(host_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(host_req, 4, 24U);
    put_u32(host_req, 8, host_port);
    put_u32(host_req, 12, reply);
    put_u32(host_req, 20, 205U);
    const auto host_rep = f.rpc(host_req, reply, 64U);
    expect(get_u32(host_rep, 20) == 305U && get_u32(host_rep, 24) == 1U && get_u32(host_rep, 28) == io_main,
           "host_get_io_main returns io_main port");

    // 2. io_server_version (2877)
    std::array<std::byte, 24> ver_req{};
    put_u32(ver_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(ver_req, 4, 24U);
    put_u32(ver_req, 8, io_main);
    put_u32(ver_req, 12, reply);
    put_u32(ver_req, 20, 2877U);
    const auto ver_rep = f.rpc(ver_req, reply, 64U);
    expect(get_u32(ver_rep, 20) == 2977U && get_u32(ver_rep, 32) == 0U && get_u64(ver_rep, 36) != 0U,
           "io_server_version succeeds");

    // 3. io_service_get_matching_service_bin (2880) for IOSurfaceRoot
    IoPropertyMap match;
    match["IOProviderClass"] = IoPropertyValue{IoPropertyValue::Kind::string, false, 0, 64, "IOSurfaceRoot", {}, {}};
    const auto match_bin = serialize_iokit_dictionary(match);
    std::vector<std::byte> match_req(36U + ((match_bin.size() + 3U) & ~3U), std::byte{0});
    put_u32(match_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(match_req, 4, static_cast<std::uint32_t>(match_req.size()));
    put_u32(match_req, 8, io_main);
    put_u32(match_req, 12, reply);
    put_u32(match_req, 20, 2880U);
    match_req[28] = std::byte{1};
    put_u32(match_req, 32, static_cast<std::uint32_t>(match_bin.size()));
    std::copy(match_bin.begin(), match_bin.end(), match_req.begin() + 36);
    const auto match_rep = f.rpc(match_req, reply, 64U);
    const auto svc_port = get_u32(match_rep, 28);
    expect(get_u32(match_rep, 20) == 2980U && svc_port != 0U, "found IOSurfaceRoot service port");

    // 4. io_service_open_extended (2862)
    std::array<std::byte, 80> open_req{};
    put_u32(open_req, 0, kMachMsgBitsComplex | kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(open_req, 4, 80U);
    put_u32(open_req, 8, svc_port);
    put_u32(open_req, 12, reply);
    put_u32(open_req, 20, 2862U);
    put_u32(open_req, 24, 2U); // task port + empty ool
    put_u32(open_req, 28, f.ctx.task_self_port());
    open_req[38] = std::byte{kMachMsgTypeCopySend};
    open_req[51] = std::byte{1}; // OOL descriptor size=0
    open_req[60] = std::byte{1}; // NDR
    put_u32(open_req, 64, 0U);   // connect_type = 0
    open_req[72] = std::byte{1}; // inner NDR
    const auto open_rep = f.rpc(open_req, reply, 64U);
    const auto conn_port = get_u32(open_rep, 28);
    expect(get_u32(open_rep, 20) == 2962U && get_u32(open_rep, 48) == 0U && conn_port != 0U,
           "io_service_open_extended returned IOSurfaceRootUserClient connect port");

    // 5. io_connect_method (2865) selector 13 (GetLimits)
    std::array<std::byte, 84> lim_req{};
    put_u32(lim_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(lim_req, 4, 84U);
    put_u32(lim_req, 8, conn_port);
    put_u32(lim_req, 12, reply);
    put_u32(lim_req, 20, 2865U);
    lim_req[28] = std::byte{1};
    put_u32(lim_req, 32, 13U); // selector = GetLimits
    put_u32(lim_req, 60, 40U); // inband_outputCnt = 40
    const auto lim_rep = f.rpc(lim_req, reply, 256U);
    expect(get_u32(lim_rep, 20) == 2965U && get_u32(lim_rep, 32) == 0U && get_u32(lim_rep, 36) == 40U,
           "IOSurface GetLimits returns 40 bytes");
    expect((get_u32(lim_rep, 40 + 0x20) >> 16U) == 1U, "IOSurface limits version == 1");

    // 6. io_connect_method (2865) selector 0 (Create 64x32 BGRA)
    IoPropertyMap sprops;
    sprops["IOSurfaceWidth"] = IoPropertyValue{IoPropertyValue::Kind::number, false, 64, 32, {}, {}, {}};
    sprops["IOSurfaceHeight"] = IoPropertyValue{IoPropertyValue::Kind::number, false, 32, 32, {}, {}, {}};
    sprops["IOSurfaceBytesPerElement"] = IoPropertyValue{IoPropertyValue::Kind::number, false, 4, 32, {}, {}, {}};
    sprops["IOSurfacePixelFormat"] = IoPropertyValue{IoPropertyValue::Kind::number, false, 0x42475241U, 32, {}, {}, {}};
    const auto sbin = serialize_iokit_dictionary(sprops);
    const std::size_t sbin_pad = (sbin.size() + 3U) & ~3U;
    std::vector<std::byte> cre_req(84U + 8U + sbin_pad, std::byte{0});
    put_u32(cre_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(cre_req, 4, static_cast<std::uint32_t>(cre_req.size()));
    put_u32(cre_req, 8, conn_port);
    put_u32(cre_req, 12, reply);
    put_u32(cre_req, 20, 2865U);
    cre_req[28] = std::byte{1};
    put_u32(cre_req, 32, 0U); // selector = Create
    put_u32(cre_req, 36, 1U); // 1 scalar (parent_id=0)
    put_u32(cre_req, 48, static_cast<std::uint32_t>(sbin.size()));
    std::copy(sbin.begin(), sbin.end(), cre_req.begin() + 52);
    put_u32(cre_req, 52 + sbin_pad + 16U, 0xc68U); // inband_outputCnt
    const auto cre_rep = f.rpc(cre_req, reply, 4096U);
    expect(get_u32(cre_rep, 20) == 2965U && get_u32(cre_rep, 32) == 0U && get_u32(cre_rep, 36) == 0x120U,
           "IOSurfaceCreate returned 0x120-byte lock result");
    const std::uint64_t surf_addr = get_u64(cre_rep, 40U + 0x00U);
    const std::uint32_t surf_id = get_u32(cre_rep, 40U + 0x18U);
    const std::uint64_t surf_w = get_u64(cre_rep, 40U + 0x28U);
    const std::uint64_t surf_h = get_u64(cre_rep, 40U + 0x30U);
    const std::uint64_t surf_bpr = get_u64(cre_rep, 40U + 0x38U);
    expect(surf_addr != 0U && surf_id == 1U && surf_w == 64U && surf_h == 32U && surf_bpr == 256U,
           "IOSurfaceCreate geometry and guest address valid");

    // 7. iokit_user_client_trap (-100) Lock (2) and Unlock (3)
    const std::uint64_t seed_ptr = kBufBase + 0x8000U;
    expect(f.mach_trap(kMachTrapIokitUserClient, {conn_port, 2U, surf_id, 0U, seed_ptr, 0, 0, 0}) == 0U,
           "iokit_user_client_trap Lock succeeds");
    std::array<std::byte, 4> seed_bytes{};
    expect(static_cast<bool>(f.vm.read(seed_ptr, seed_bytes)) && get_u32(seed_bytes, 0) == 1U,
           "Lock seed == 1");
    expect(f.mach_trap(kMachTrapIokitUserClient, {conn_port, 3U, surf_id, 0U, seed_ptr, 0, 0, 0}) == 0U,
           "iokit_user_client_trap Unlock succeeds");
    expect(static_cast<bool>(f.vm.read(seed_ptr, seed_bytes)) && get_u32(seed_bytes, 0) == 2U,
           "Unlock incremented seed to 2");

    // Write pixel data into mapped IOSurface guest memory and verify readable.
    std::array<std::byte, 4> px_in{std::byte{0x80}, std::byte{0x40}, std::byte{0xff}, std::byte{0xff}};
    std::array<std::byte, 4> px_out{};
    expect(static_cast<bool>(f.vm.write(surf_addr, px_in)) &&
           static_cast<bool>(f.vm.read(surf_addr, px_out)) && px_in == px_out,
           "IOSurface guest backing memory is writable and readable");

    // 8. CreateMachPort (35) and LookupFromMachPort (34)
    std::array<std::byte, 100> mp_req{};
    put_u32(mp_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(mp_req, 4, 100U);
    put_u32(mp_req, 8, conn_port);
    put_u32(mp_req, 12, reply);
    put_u32(mp_req, 20, 2865U);
    mp_req[28] = std::byte{1};
    put_u32(mp_req, 32, 35U); // CreateMachPort
    put_u32(mp_req, 36, 2U);  // [surface_id, options]
    put_u64(mp_req, 40, surf_id);
    put_u32(mp_req, 80, 1U);  // scalar_outputCnt = 1
    const auto mp_rep = f.rpc(mp_req, reply, 256U);
    const std::uint32_t surf_port = static_cast<std::uint32_t>(get_u64(mp_rep, 44U));
    expect(get_u32(mp_rep, 32) == 0U && surf_port != 0U, "IOSurfaceCreateMachPort returned port");

    std::array<std::byte, 92> lk_req{};
    put_u32(lk_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(lk_req, 4, 92U);
    put_u32(lk_req, 8, conn_port);
    put_u32(lk_req, 12, reply);
    put_u32(lk_req, 20, 2865U);
    lk_req[28] = std::byte{1};
    put_u32(lk_req, 32, 34U); // LookupFromMachPort
    put_u32(lk_req, 36, 1U);
    put_u64(lk_req, 40, surf_port);
    put_u32(lk_req, 68, 0xc68U);
    const auto lk_rep = f.rpc(lk_req, reply, 4096U);
    expect(get_u32(lk_rep, 32) == 0U && get_u64(lk_rep, 40U) == surf_addr && get_u32(lk_rep, 40U + 0x18U) == surf_id,
           "IOSurfaceLookupFromMachPort resolved same surface and address");

    // 9. kIOSurfaceMethodSetCoreVideoBridgedKeys (selector 57) succeeds cleanly for CoreVideo/AVAssetReader.
    std::array<std::byte, 84> cv_req{};
    put_u32(cv_req, 0, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(cv_req, 4, 84U);
    put_u32(cv_req, 8, conn_port);
    put_u32(cv_req, 12, reply);
    put_u32(cv_req, 20, 2865U);
    cv_req[28] = std::byte{1};
    put_u32(cv_req, 32, 57U); // SetCoreVideoBridgedKeys
    const auto cv_rep = f.rpc(cv_req, reply, 256U);
    expect(get_u32(cv_rep, 32) == 0U, "kIOSurfaceMethodSetCoreVideoBridgedKeys (57) succeeds");
}

} // namespace

int main() {
    test_os_serialize_binary_codec();
    test_iokit_and_iosurface_pipeline();
    if (g_failures != 0) return 1;
    std::cout << "darwin iokit and iosurface tests passed\n";
    return 0;
}
