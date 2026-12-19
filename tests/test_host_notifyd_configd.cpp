#include "macosarm/host_configd.hpp"
#include "macosarm/host_notifyd.hpp"
#include "macosarm/mach_trap.hpp"
#include "macosarm/posix_shm.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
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
    for (std::size_t i = 0U; i < 4U; ++i) b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

void write_u64(std::vector<std::byte>& b, std::size_t off, std::uint64_t v) {
    write_u32(b, off, static_cast<std::uint32_t>(v & 0xffffffffULL));
    write_u32(b, off + 4U, static_cast<std::uint32_t>(v >> 32U));
}

[[nodiscard]] std::uint32_t read_u32(std::span<const std::byte> b, std::size_t off) {
    std::uint32_t v = 0U;
    for (std::size_t i = 0U; i < 4U; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + i])) << (i * 8U);
    }
    return v;
}

[[nodiscard]] std::uint64_t read_u64(std::span<const std::byte> b, std::size_t off) {
    return static_cast<std::uint64_t>(read_u32(b, off)) |
           (static_cast<std::uint64_t>(read_u32(b, off + 4U)) << 32U);
}

void send_mach(
    GuestAddressSpace& vm,
    MachContext& mach,
    std::uint64_t msg_addr,
    std::uint32_t reply_port,
    const std::vector<std::byte>& request,
    std::uint32_t recv_cap = 256U) {
    expect(static_cast<bool>(vm.write(msg_addr, request)), "write mach request");
    CpuState cpu{};
    cpu.x[0] = msg_addr;
    cpu.x[1] = reply_port != 0U ? 3U : 1U;
    cpu.x[2] = static_cast<std::uint64_t>(request.size());
    cpu.x[3] = reply_port != 0U ? recv_cap : 0U;
    cpu.x[4] = reply_port;
    cpu.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapMessageOverwrite));
    ExecutionResult svc{};
    svc.reason = StopReason::supervisor_call;
    svc.supervisor_call = 0x80U;
    const auto res = dispatch_mach_trap(cpu, vm, svc, mach);
    expect(res.error == MachTrapDispatchError::none && cpu.x[0] == 0U, "mach_msg succeeded");
}

void test_port_construct_non_strict_guard() {
    GuestAddressSpace vm;
    MachContext mach;
    constexpr std::uint64_t kBuf = 0x100000ULL;
    expect(static_cast<bool>(vm.map(kBuf, GuestAddressSpace::kPageSize, Protection::read | Protection::write)), "map buf");

    ExecutionResult svc{};
    svc.reason = StopReason::supervisor_call;
    svc.supervisor_call = 0x80U;

    // MPO_CONTEXT_AS_GUARD | MPO_INSERT_SEND_RIGHT (0x11) without MPO_STRICT must succeed (used by SystemConfiguration).
    std::vector<std::byte> opts(24U, std::byte{0});
    write_u32(opts, 0U, 0x11U);
    expect(static_cast<bool>(vm.write(kBuf, opts)), "write opts 0x11");
    CpuState cpu{};
    cpu.x[0] = mach.task_self_port();
    cpu.x[1] = kBuf;
    cpu.x[2] = 0x12345678ULL;
    cpu.x[3] = kBuf + 32U;
    cpu.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapPortConstruct));
    expect(dispatch_mach_trap(cpu, vm, svc, mach).error == MachTrapDispatchError::none && cpu.x[0] == 0U,
           "mach_port_construct flags=0x11 succeeded");
    std::array<std::byte, 4> port_bytes{};
    expect(static_cast<bool>(vm.read(kBuf + 32U, port_bytes)) && read_u32(port_bytes, 0U) != 0U,
           "constructed non-strict guarded port is non-zero");

    // SkyLight SLSTransactionPostCommit flags=0xE2 (MPO_IMMOVABLE_RECEIVE|MPO_DENAP_RECEIVER|MPO_STRICT|MPO_QLIMIT) must also succeed.
    write_u32(opts, 0U, 0xe2U);
    write_u32(opts, 4U, 1U);
    expect(static_cast<bool>(vm.write(kBuf, opts)), "write opts 0xE2");
    cpu = {};
    cpu.x[0] = mach.task_self_port();
    cpu.x[1] = kBuf;
    cpu.x[2] = 0x12345678ULL;
    cpu.x[3] = kBuf + 32U;
    cpu.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapPortConstruct));
    expect(dispatch_mach_trap(cpu, vm, svc, mach).error == MachTrapDispatchError::none && cpu.x[0] == 0U,
           "mach_port_construct SkyLight flags=0xE2 succeeded");

    // Unsupported option bit (0x400) must still fail closed with KERN_INVALID_ARGUMENT.
    write_u32(opts, 0U, 0x400U);
    write_u32(opts, 4U, 0U);
    expect(static_cast<bool>(vm.write(kBuf, opts)), "write unsupported opts");
    cpu = {};
    cpu.x[0] = mach.task_self_port();
    cpu.x[1] = kBuf;
    cpu.x[2] = 0ULL;
    cpu.x[3] = kBuf + 32U;
    cpu.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapPortConstruct));
    expect(dispatch_mach_trap(cpu, vm, svc, mach).error == MachTrapDispatchError::none && cpu.x[0] == kMachKernInvalidArgument,
           "mach_port_construct unsupported bit rejected");
}

void test_host_notifyd() {
    auto shm = std::make_shared<PosixShmRegistry>();
    MachContext mach;
    install_host_notifyd(mach, shm);

    const auto port = mach.lookup_host_service(kHostNotifydServiceName);
    expect(port.has_value() && *port != 0U, "notifyd registered");
    const auto shm_obj = shm->lookup_host(kHostNotifydShmName);
    expect(shm_obj != nullptr && shm_obj->size() == 16384U && shm_obj->load_u32(0U) == 1U, "notifyd shm initialized");

    const std::uint32_t reply = mach.allocate_reply_port().value_or(0U);
    GuestAddressSpace vm;
    constexpr std::uint64_t kMsg = 0x120000ULL;
    expect(static_cast<bool>(vm.map(kMsg, GuestAddressSpace::kPageSize, Protection::read | Protection::write)), "map msg");

    // 1. Checkin (0x3ff -> reply 0x463): version >= 3, server_pid == 1.
    {
        std::vector<std::byte> req(24U, std::byte{0});
        write_u32(req, 0U, 0x1513U);
        write_u32(req, 4U, 24U);
        write_u32(req, 8U, *port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 0x3ffU);
        send_mach(vm, mach, kMsg, reply, req);
        std::array<std::byte, 48> rep{};
        expect(static_cast<bool>(vm.read(kMsg, rep)) && read_u32(rep, 20U) == 0x463U &&
               read_u32(rep, 36U) >= 3U && read_u32(rep, 40U) == 1U && read_u32(rep, 44U) == 0U,
               "notifyd checkin returned version>=3 & pid=1");
    }

    // 2. Get common port (0x401 -> reply 0x465, complex receive port).
    std::uint32_t common_port = 0U;
    {
        std::vector<std::byte> req(24U, std::byte{0});
        write_u32(req, 0U, 0x1513U);
        write_u32(req, 4U, 24U);
        write_u32(req, 8U, *port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 0x401U);
        send_mach(vm, mach, kMsg, reply, req);
        std::array<std::byte, 52> rep{};
        expect(static_cast<bool>(vm.read(kMsg, rep)) && read_u32(rep, 20U) == 0x465U &&
               std::to_integer<std::uint8_t>(rep[0x26U]) == 16U && read_u32(rep, 0x30U) == 0U,
               "get_common_port returned receive port");
        common_port = read_u32(rep, 0x1cU);
        expect(common_port != 0U && mach.is_receive_port(common_port), "common_port is live receive port");
    }

    // 3. Register check (0x3f4 -> reply 0x458) + register_common_port (0x402, simplex) + post (0x3f0).
    auto build_name_token_req = [&](std::uint32_t msgid, std::string_view name, std::uint32_t extra_u32, bool want_reply) {
        const std::size_t nlen = name.size() + 1U;
        const std::size_t aligned = (nlen + 3U) & ~std::size_t{3U};
        std::vector<std::byte> req(0x28U + aligned + 4U, std::byte{0});
        write_u32(req, 0U, want_reply ? 0x1513U : 0x13U);
        write_u32(req, 4U, static_cast<std::uint32_t>(req.size()));
        write_u32(req, 8U, *port);
        write_u32(req, 12U, want_reply ? reply : 0U);
        write_u32(req, 20U, msgid);
        write_u32(req, 0x24U, static_cast<std::uint32_t>(nlen));
        std::memcpy(req.data() + 0x28U, name.data(), name.size());
        write_u32(req, 0x28U + aligned, extra_u32);
        return req;
    };

    std::uint32_t slot = 0U;
    std::uint64_t name_id = 0ULL;
    {
        auto req = build_name_token_req(0x3f4U, "com.unit.notify", 101U, true);
        send_mach(vm, mach, kMsg, reply, req);
        std::array<std::byte, 56> rep{};
        expect(static_cast<bool>(vm.read(kMsg, rep)) && read_u32(rep, 20U) == 0x458U &&
               read_u32(rep, 36U) == 16384U && read_u32(rep, 52U) == 0U,
               "register_check succeeded");
        slot = read_u32(rep, 40U);
        name_id = read_u64(rep, 44U);
        expect(slot >= 1U && name_id != 0ULL && shm_obj->load_u32(slot * 4U) == 1U, "shm slot assigned and initialized");
    }

    // Register common port subscriber (token=102) on same name.
    {
        auto req = build_name_token_req(0x402U, "com.unit.notify", 102U, false);
        send_mach(vm, mach, kMsg, 0U, req);
    }

    // Set state (0x3fc) & get state (0x3fa).
    {
        std::vector<std::byte> req(0x30U, std::byte{0});
        write_u32(req, 0U, 0x1513U);
        write_u32(req, 4U, 0x30U);
        write_u32(req, 8U, *port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 0x3fcU);
        write_u32(req, 0x20U, 101U);
        write_u64(req, 0x24U, 0xFEEDFACECAFEBEEFULL);
        send_mach(vm, mach, kMsg, reply, req);
        std::array<std::byte, 48> rep{};
        expect(static_cast<bool>(vm.read(kMsg, rep)) && read_u32(rep, 44U) == 0U, "set_state succeeded");
    }
    {
        std::vector<std::byte> req(0x24U, std::byte{0});
        write_u32(req, 0U, 0x1513U);
        write_u32(req, 4U, 0x24U);
        write_u32(req, 8U, *port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 0x3faU);
        write_u32(req, 0x20U, 101U);
        send_mach(vm, mach, kMsg, reply, req);
        std::array<std::byte, 56> rep{};
        expect(static_cast<bool>(vm.read(kMsg, rep)) && read_u64(rep, 36U) == 0xFEEDFACECAFEBEEFULL && read_u32(rep, 52U) == 0U,
               "get_state returned 64-bit value");
    }

    // Post (0x3f0): increments shm slot AND pushes 24B Mach message (msgh_id=102) to common_port!
    {
        auto req = build_name_token_req(0x3f0U, "com.unit.notify", 0U, true);
        send_mach(vm, mach, kMsg, reply, req);
        std::array<std::byte, 48> rep{};
        expect(static_cast<bool>(vm.read(kMsg, rep)) && read_u32(rep, 44U) == 0U, "notify_post succeeded");
        expect(shm_obj->load_u32(slot * 4U) == 2U, "notify_post incremented shm slot counter");
        expect(mach.queued_message_count(common_port) == 1U, "notify_post queued Mach msg on common_port");
        const auto* queued = mach.peek_message(common_port);
        expect(queued != nullptr && queued->size() == 24U && read_u32(*queued, 20U) == 102U,
               "queued Mach notification carries subscriber token in msgh_id");
    }
}

void test_host_configd() {
    MachContext mach;
    install_host_configd(mach);

    const auto root_port = mach.lookup_host_service(kHostConfigdServiceName);
    expect(root_port.has_value() && *root_port != 0U, "configd registered");

    const std::uint32_t reply = mach.allocate_reply_port().value_or(0U);
    const std::uint32_t watch_port = mach.allocate_reply_port().value_or(0U);
    GuestAddressSpace vm;
    constexpr std::uint64_t kMsg = 0x140000ULL;
    constexpr std::uint64_t kOol1 = 0x150000ULL;
    constexpr std::uint64_t kOol2 = 0x160000ULL;
    expect(static_cast<bool>(vm.map(kMsg, GuestAddressSpace::kPageSize, Protection::read | Protection::write)), "map msg");
    expect(static_cast<bool>(vm.map(kOol1, GuestAddressSpace::kPageSize, Protection::read | Protection::write)), "map ool1");
    expect(static_cast<bool>(vm.map(kOol2, GuestAddressSpace::kPageSize, Protection::read | Protection::write)), "map ool2");

    auto put_ool = [&](std::uint64_t addr, std::string_view s) {
        std::vector<std::byte> buf(s.size());
        std::memcpy(buf.data(), s.data(), s.size());
        expect(static_cast<bool>(vm.write(addr, buf)), "write ool");
    };

    // 1. configopen (20000 -> reply 20100, complex 52B with session send right).
    std::uint32_t session_port = 0U;
    {
        put_ool(kOol1, "unit-session");
        std::vector<std::byte> req(0x4cU, std::byte{0});
        write_u32(req, 0U, kMachMsgBitsComplex | 0x1513U);
        write_u32(req, 4U, 0x4cU);
        write_u32(req, 8U, *root_port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 20000U);
        write_u32(req, 24U, 2U); // 2 OOL descriptors
        write_u64(req, 0x1cU, kOol1);
        req[0x25U] = std::byte{1};
        req[0x27U] = std::byte{1};
        write_u32(req, 0x28U, 12U);
        write_u64(req, 0x2cU, 0ULL);
        req[0x35U] = std::byte{1};
        req[0x37U] = std::byte{1};
        write_u32(req, 0x38U, 0U);
        send_mach(vm, mach, kMsg, reply, req);
        std::array<std::byte, 52> rep{};
        expect(static_cast<bool>(vm.read(kMsg, rep)) && read_u32(rep, 20U) == 20100U &&
               std::to_integer<std::uint8_t>(rep[0x26U]) == 17U && read_u32(rep, 0x30U) == 0U,
               "configopen returned session port");
        session_port = read_u32(rep, 0x1cU);
        expect(session_port != 0U && mach.is_host_service_port(session_port), "session_port is host service");
    }

    // 2. configget (20010) default key "Setup:/System".
    {
        const std::string key = "Setup:/System";
        put_ool(kOol1, key);
        std::vector<std::byte> req(0x38U, std::byte{0});
        write_u32(req, 0U, kMachMsgBitsComplex | 0x1513U);
        write_u32(req, 4U, 0x38U);
        write_u32(req, 8U, session_port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 20010U);
        write_u32(req, 24U, 1U);
        write_u64(req, 0x1cU, kOol1);
        req[0x25U] = std::byte{1};
        req[0x27U] = std::byte{1};
        write_u32(req, 0x28U, static_cast<std::uint32_t>(key.size()));
        write_u32(req, 0x34U, static_cast<std::uint32_t>(key.size()));
        send_mach(vm, mach, kMsg, reply, req);
        std::array<std::byte, 64> rep{};
        expect(static_cast<bool>(vm.read(kMsg, rep)) && read_u32(rep, 20U) == 20110U && read_u32(rep, 0x3cU) == 0U,
               "configget Setup:/System succeeded");
        const std::uint64_t ool_addr = read_u64(rep, 0x1cU);
        const std::uint32_t ool_size = read_u32(rep, 0x28U);
        std::vector<std::byte> plist(ool_size);
        expect(ool_size > 20U && static_cast<bool>(vm.read(ool_addr, plist)), "read Setup:/System plist");
        const std::string xml(reinterpret_cast<const char*>(plist.data()), plist.size());
        expect(xml.find("<key>ComputerName</key><string>mac-os-arm</string>") != std::string::npos,
               "Setup:/System contains ComputerName=mac-os-arm");
    }

    // 3. Register watch via notifyadd (20018) + notifyviaport (20021), then configset (20011) -> triggers wakeup + notifychanges (20020)!
    {
        const std::string wkey = "State:/Unit/Watched";
        put_ool(kOol1, wkey);
        std::vector<std::byte> req(0x3cU, std::byte{0});
        write_u32(req, 0U, kMachMsgBitsComplex | 0x1513U);
        write_u32(req, 4U, 0x3cU);
        write_u32(req, 8U, session_port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 20018U);
        write_u32(req, 24U, 1U);
        write_u64(req, 0x1cU, kOol1);
        req[0x25U] = std::byte{1};
        req[0x27U] = std::byte{1};
        write_u32(req, 0x28U, static_cast<std::uint32_t>(wkey.size()));
        write_u32(req, 0x34U, static_cast<std::uint32_t>(wkey.size()));
        write_u32(req, 0x38U, 0U); // exact key
        send_mach(vm, mach, kMsg, reply, req);
    }
    {
        std::vector<std::byte> req(0x34U, std::byte{0});
        write_u32(req, 0U, kMachMsgBitsComplex | 0x1513U);
        write_u32(req, 4U, 0x34U);
        write_u32(req, 8U, session_port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 20021U);
        write_u32(req, 24U, 1U);
        write_u32(req, 0x1cU, watch_port);
        req[0x26U] = std::byte{17};
        write_u32(req, 0x30U, 0x5555U);
        send_mach(vm, mach, kMsg, reply, req);
    }
    {
        const std::string wkey = "State:/Unit/Watched";
        const std::string xml = "<?xml version=\"1.0\"?><plist version=\"1.0\"><string>ok</string></plist>";
        put_ool(kOol1, wkey);
        put_ool(kOol2, xml);
        std::vector<std::byte> req(0x50U, std::byte{0});
        write_u32(req, 0U, kMachMsgBitsComplex | 0x1513U);
        write_u32(req, 4U, 0x50U);
        write_u32(req, 8U, session_port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 20011U);
        write_u32(req, 24U, 2U);
        write_u64(req, 0x1cU, kOol1);
        req[0x25U] = std::byte{1};
        req[0x27U] = std::byte{1};
        write_u32(req, 0x28U, static_cast<std::uint32_t>(wkey.size()));
        write_u64(req, 0x2cU, kOol2);
        req[0x35U] = std::byte{1};
        req[0x37U] = std::byte{1};
        write_u32(req, 0x38U, static_cast<std::uint32_t>(xml.size()));
        send_mach(vm, mach, kMsg, reply, req);
        std::array<std::byte, 44> rep{};
        expect(static_cast<bool>(vm.read(kMsg, rep)) && read_u32(rep, 40U) == 0U, "configset succeeded");
        expect(mach.queued_message_count(watch_port) == 1U, "configset triggered Mach notification on watch_port");
        const auto* note = mach.peek_message(watch_port);
        expect(note != nullptr && read_u32(*note, 20U) == 0x5555U, "watch notification carried configured msgid");
    }
    {
        std::vector<std::byte> req(24U, std::byte{0});
        write_u32(req, 0U, 0x1513U);
        write_u32(req, 4U, 24U);
        write_u32(req, 8U, session_port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 20020U); // notifychanges
        send_mach(vm, mach, kMsg, reply, req);
        std::array<std::byte, 60> rep{};
        expect(static_cast<bool>(vm.read(kMsg, rep)) && read_u32(rep, 20U) == 20120U && read_u32(rep, 0x38U) == 0U,
               "notifychanges succeeded");
        const std::uint64_t ool_addr = read_u64(rep, 0x1cU);
        const std::uint32_t ool_size = read_u32(rep, 0x28U);
        std::vector<std::byte> plist(ool_size);
        expect(ool_size > 10U && static_cast<bool>(vm.read(ool_addr, plist)), "read changed keys plist");
        const std::string xml(reinterpret_cast<const char*>(plist.data()), plist.size());
        expect(xml.find("<string>State:/Unit/Watched</string>") != std::string::npos,
               "notifychanges reported State:/Unit/Watched");
    }
}

} // namespace

int main() {
    test_port_construct_non_strict_guard();
    test_host_notifyd();
    test_host_configd();
    if (g_failures != 0) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    return 0;
}
