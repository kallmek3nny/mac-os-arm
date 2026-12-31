#include "macosarm/darwin_syscall.hpp"
#include "macosarm/host_midi.hpp"
#include "macosarm/mach_bootstrap.hpp"
#include "macosarm/posix_shm.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <map>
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

void write_u16(std::vector<std::byte>& b, std::size_t off, std::uint16_t v) {
    b[off + 0U] = static_cast<std::byte>(v & 0xffU);
    b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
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

[[nodiscard]] std::vector<std::byte> encode_utf16_bom(std::string_view ascii) {
    std::vector<std::byte> out;
    out.push_back(std::byte{0xff});
    out.push_back(std::byte{0xfe});
    for (char c : ascii) {
        out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
        out.push_back(std::byte{0});
    }
    return out;
}

class ShmTestHost final : public DarwinHostServices {
public:
    explicit ShmTestHost(std::shared_ptr<PosixShmRegistry> reg) : registry_(std::move(reg)) {}

    HostWriteResult write(std::int32_t, std::span<const std::byte> bytes) override {
        return {bytes.size(), 0U};
    }

    HostOpenResult shm_open_object(std::string_view name, std::uint32_t flags, std::uint32_t) override {
        const auto opened = registry_->open_object(name, flags);
        if (opened.error != 0U) return {0, opened.error};
        const std::int32_t fd = next_fd_++;
        fds_[fd] = Descriptor{opened.backing, flags & kDarwinOpenAccessMode};
        return {fd, 0U};
    }

    HostPathOperationResult shm_unlink_object(std::string_view name) override {
        return {registry_->unlink_object(name)};
    }

    HostPathOperationResult resize_file(std::int32_t fd, std::int64_t length) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {kDarwinErrnoEbadf};
        if (length < 0) return {kDarwinErrnoEinval};
        it->second.backing->resize(static_cast<std::size_t>(length));
        return {0U};
    }

    HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {false, 0U, kDarwinErrnoEbadf};
        return {true, it->second.access_flags, 0U};
    }

    HostStatResult file_status(std::int32_t fd) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {{}, kDarwinErrnoEbadf};
        HostFileStatus st{};
        st.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0666U);
        st.size = static_cast<std::int64_t>(it->second.backing->size());
        return {st, 0U};
    }

    HostStatResult file_mapping_status(std::int32_t fd) override {
        return file_status(fd);
    }

    HostRandomAccessResult random_access_status(std::int32_t fd, bool for_write) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {false, kDarwinErrnoEbadf};
        if (for_write && it->second.access_flags != kDarwinOpenReadWrite) return {false, kDarwinErrnoEbadf};
        return {false, 0U};
    }

    HostSharedMappingResult shared_file_mapping(std::int32_t fd) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {{}, kDarwinErrnoEbadf};
        return {it->second.backing, 0U};
    }

    HostCloseResult close(std::int32_t fd) override {
        if (fds_.erase(fd) == 0U) return {kDarwinErrnoEbadf};
        return {0U};
    }

private:
    struct Descriptor {
        std::shared_ptr<PosixShmBacking> backing;
        std::uint32_t access_flags{};
    };
    std::shared_ptr<PosixShmRegistry> registry_;
    std::int32_t next_fd_{10};
    std::map<std::int32_t, Descriptor> fds_;
};

void run_bsd_syscall(
    CpuState& cpu, GuestAddressSpace& vm, DarwinHostServices& host, MachContext& mach, std::uint64_t num) {
    cpu.x[16] = num;
    ExecutionResult svc{};
    svc.reason = StopReason::supervisor_call;
    svc.supervisor_call = kDarwinSvcImmediate;
    const auto res = dispatch_darwin_syscall(cpu, vm, svc, host, mach);
    expect(res.error == SyscallDispatchError::none, "bsd syscall dispatched cleanly");
}

void send_mig(
    GuestAddressSpace& vm,
    MachContext& mach,
    std::uint64_t msg_addr,
    std::uint32_t reply_port,
    const std::vector<std::byte>& request,
    std::uint32_t recv_cap = 256U) {
    expect(static_cast<bool>(vm.write(msg_addr, request)), "write MIG request");
    CpuState cpu{};
    cpu.x[0] = msg_addr;
    cpu.x[1] = reply_port != 0U ? 3U : 1U; // SEND | RCV or SEND only
    cpu.x[2] = static_cast<std::uint64_t>(request.size());
    cpu.x[3] = reply_port != 0U ? recv_cap : 0U;
    cpu.x[4] = reply_port;
    cpu.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(kMachTrapMessageOverwrite));
    ExecutionResult svc{};
    svc.reason = StopReason::supervisor_call;
    svc.supervisor_call = kDarwinSvcImmediate;
    const auto res = dispatch_mach_trap(cpu, vm, svc, mach);
    expect(res.error == MachTrapDispatchError::none && cpu.x[0] == 0U, "MIG mach_msg succeeded");
}

void test_posix_shm_syscalls() {
    auto registry = std::make_shared<PosixShmRegistry>();
    ShmTestHost host(registry);
    GuestAddressSpace vm;
    MachContext mach;
    constexpr std::uint64_t kNameBuf = 0x100000ULL;
    expect(static_cast<bool>(vm.map(kNameBuf, GuestAddressSpace::kPageSize, Protection::read | Protection::write)), "map name");

    auto write_cstr = [&](std::string_view s) {
        std::vector<std::byte> buf(s.size() + 1U, std::byte{0});
        std::memcpy(buf.data(), s.data(), s.size());
        expect(static_cast<bool>(vm.write(kNameBuf, buf)), "write shm name");
    };

    // 1. Missing object without O_CREAT -> ENOENT.
    write_cstr("/unit_shm_ring");
    CpuState cpu{};
    cpu.x[0] = kNameBuf;
    cpu.x[1] = kDarwinOpenReadWrite;
    cpu.x[2] = 0600U;
    run_bsd_syscall(cpu, vm, host, mach, kDarwinSysShmOpen);
    expect((cpu.pstate & (1U << 29U)) != 0U && cpu.x[0] == kDarwinErrnoEnoent, "shm_open missing -> ENOENT");

    // 2. O_WRONLY rejected with EINVAL.
    cpu = {};
    cpu.x[0] = kNameBuf;
    cpu.x[1] = kDarwinOpenWriteOnly | kDarwinOpenCreate;
    cpu.x[2] = 0600U;
    run_bsd_syscall(cpu, vm, host, mach, kDarwinSysShmOpen);
    expect((cpu.pstate & (1U << 29U)) != 0U && cpu.x[0] == kDarwinErrnoEinval, "shm_open O_WRONLY -> EINVAL");

    // 3. O_CREAT | O_EXCL | O_RDWR creates object, duplicate fails with EEXIST.
    cpu = {};
    cpu.x[0] = kNameBuf;
    cpu.x[1] = kDarwinOpenReadWrite | kDarwinOpenCreate | kDarwinOpenExclusive;
    cpu.x[2] = 0600U;
    run_bsd_syscall(cpu, vm, host, mach, kDarwinSysShmOpen);
    expect((cpu.pstate & (1U << 29U)) == 0U && cpu.x[0] >= 10U, "shm_open O_CREAT|O_EXCL succeeded");
    const std::int32_t fd1 = static_cast<std::int32_t>(cpu.x[0]);

    cpu = {};
    cpu.x[0] = kNameBuf;
    cpu.x[1] = kDarwinOpenReadWrite | kDarwinOpenCreate | kDarwinOpenExclusive;
    cpu.x[2] = 0600U;
    run_bsd_syscall(cpu, vm, host, mach, kDarwinSysShmOpen);
    expect((cpu.pstate & (1U << 29U)) != 0U && cpu.x[0] == kDarwinErrnoEexist, "duplicate O_EXCL -> EEXIST");

    // 4. ftruncate to 16 KB, open second fd, MAP_SHARED both and verify live aliasing.
    cpu = {};
    cpu.x[0] = static_cast<std::uint64_t>(fd1);
    cpu.x[1] = 16384ULL;
    run_bsd_syscall(cpu, vm, host, mach, kDarwinSysFtruncate);
    expect((cpu.pstate & (1U << 29U)) == 0U, "ftruncate shm fd");

    cpu = {};
    cpu.x[0] = kNameBuf;
    cpu.x[1] = kDarwinOpenReadWrite;
    cpu.x[2] = 0600U;
    run_bsd_syscall(cpu, vm, host, mach, kDarwinSysShmOpen);
    expect((cpu.pstate & (1U << 29U)) == 0U, "second shm_open succeeded");
    const std::int32_t fd2 = static_cast<std::int32_t>(cpu.x[0]);

    auto mmap_shared = [&](std::int32_t fd) -> std::uint64_t {
        CpuState m{};
        m.x[0] = 0ULL;
        m.x[1] = 16384ULL;
        m.x[2] = 3ULL; // PROT_READ | PROT_WRITE
        m.x[3] = 1ULL; // MAP_SHARED
        m.x[4] = static_cast<std::uint64_t>(fd);
        m.x[5] = 0ULL;
        run_bsd_syscall(m, vm, host, mach, kDarwinSysMmap);
        expect((m.pstate & (1U << 29U)) == 0U, "mmap MAP_SHARED shm");
        return m.x[0];
    };
    const std::uint64_t map1 = mmap_shared(fd1);
    const std::uint64_t map2 = mmap_shared(fd2);
    expect(map1 != 0U && map2 != 0U && map1 != map2, "two distinct shared VA aliases");

    const std::array<std::byte, 4> magic{std::byte{0x4d}, std::byte{0x49}, std::byte{0x44}, std::byte{0x49}};
    expect(static_cast<bool>(vm.write(map1 + 64U, magic)), "write via alias 1");
    std::array<std::byte, 4> readback{};
    expect(static_cast<bool>(vm.read(map2 + 64U, readback)) && readback == magic, "live read via alias 2");

    // 5. shm_unlink removes name while mappings stay live.
    cpu = {};
    cpu.x[0] = kNameBuf;
    run_bsd_syscall(cpu, vm, host, mach, kDarwinSysShmUnlink);
    expect((cpu.pstate & (1U << 29U)) == 0U, "shm_unlink succeeded");

    const std::array<std::byte, 4> magic2{std::byte{0xAA}, std::byte{0xBB}, std::byte{0xCC}, std::byte{0xDD}};
    expect(static_cast<bool>(vm.write(map2 + 128U, magic2)), "write after unlink");
    expect(static_cast<bool>(vm.read(map1 + 128U, readback)) && readback == magic2, "alias still live after unlink");

    cpu = {};
    cpu.x[0] = kNameBuf;
    run_bsd_syscall(cpu, vm, host, mach, kDarwinSysShmUnlink);
    expect((cpu.pstate & (1U << 29U)) != 0U && cpu.x[0] == kDarwinErrnoEnoent, "second shm_unlink -> ENOENT");
}

void test_host_midi_server() {
    auto shm = std::make_shared<PosixShmRegistry>();
    MachContext mach;
    HostMidiSession session;
    install_host_midi_server(mach, shm, session);

    const auto midi_port = mach.lookup_host_service(kHostMidiServerServiceName);
    const auto io_port = mach.lookup_host_service(kHostMidiServerIoServiceName);
    expect(midi_port.has_value() && *midi_port != 0U, "com.apple.midiserver registered");
    expect(io_port.has_value() && *io_port != 0U, "com.apple.midiserver.io registered");

    const std::uint32_t reply = mach.allocate_reply_port().value_or(0U);
    const std::uint32_t notify_port = mach.allocate_reply_port().value_or(0U);
    const std::uint32_t client_in_port = mach.allocate_reply_port().value_or(0U);
    expect(reply != 0U && notify_port != 0U && client_in_port != 0U, "allocate MIDI client ports");

    GuestAddressSpace vm;
    constexpr std::uint64_t kMsgBuf = 0x200000ULL;
    constexpr std::uint64_t kOolBuf = 0x210000ULL;
    expect(static_cast<bool>(vm.map(kMsgBuf, GuestAddressSpace::kPageSize, Protection::read | Protection::write)), "map msg");
    expect(static_cast<bool>(vm.map(kOolBuf, GuestAddressSpace::kPageSize, Protection::read | Protection::write)), "map ool");

    // 1. RegisterProcess (8000): creates Apple MIDI in/out rings in PosixShmRegistry.
    {
        std::vector<std::byte> req(0x44U, std::byte{0});
        write_u32(req, 0U, kMachMsgBitsComplex | 19U | (20U << 8U));
        write_u32(req, 4U, 0x44U);
        write_u32(req, 8U, *midi_port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 8000U);
        write_u32(req, 24U, 2U); // 2 port descriptors
        write_u32(req, 0x1cU, notify_port);
        req[0x26U] = std::byte{20}; // MAKE_SEND
        write_u32(req, 0x28U, client_in_port);
        req[0x32U] = std::byte{20};
        send_mig(vm, mach, kMsgBuf, reply, req);
        std::array<std::byte, 36> rep{};
        expect(static_cast<bool>(vm.read(kMsgBuf, rep)) && read_u32(rep, 20U) == 8100U && read_u32(rep, 32U) == 0U,
               "RegisterProcess succeeded");
    }

    const std::uint32_t pid = mach.process_id();
    auto in_ring = shm->lookup_host("Apple MIDI in " + std::to_string(pid));
    auto out_ring = shm->lookup_host("Apple MIDI out " + std::to_string(pid));
    expect(in_ring != nullptr && out_ring != nullptr && in_ring->size() == 0x4000U && out_ring->size() == 0x4000U,
           "RegisterProcess created 16KB in/out MIDI shm rings");
    expect(in_ring->load_u32(0x08U) == pid && out_ring->load_u32(0x08U) == pid, "client token stored in ring header");

    // 2. GetObjectTree (8009): verify built-in virtual loopback device/entity/source/dest.
    {
        std::vector<std::byte> req(0x24U, std::byte{0});
        write_u32(req, 0U, 19U | (20U << 8U));
        write_u32(req, 4U, 0x24U);
        write_u32(req, 8U, *midi_port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 8009U);
        send_mig(vm, mach, kMsgBuf, reply, req);
        std::array<std::byte, 56> rep{};
        expect(static_cast<bool>(vm.read(kMsgBuf, rep)) && read_u32(rep, 20U) == 8109U, "GetObjectTree reply");
        const std::uint64_t ool_addr = read_u64(rep, 0x1cU);
        const std::uint32_t ool_size = read_u32(rep, 0x28U);
        expect(ool_addr != 0U && ool_size == 13U * 4U, "GetObjectTree OOL payload has 13 uint32s");
        std::vector<std::byte> tree(ool_size);
        expect(static_cast<bool>(vm.read(ool_addr, tree)), "read object tree");
        expect(read_u32(tree, 0U) == 1U && read_u32(tree, 4U) == kHostMidiLoopbackDeviceRef, "loopback device present");
        expect(read_u32(tree, 32U) == 1U && read_u32(tree, 36U) == kHostMidiLoopbackSourceRef, "loopback source present");
        expect(read_u32(tree, 40U) == 1U && read_u32(tree, 44U) == kHostMidiLoopbackDestinationRef, "loopback dest present");
    }

    // 3. ClientCreate (8002), InputPortCreate (8004), OutputPortCreate (8005), DestinationCreate (8010), SourceCreate (8011).
    auto create_obj = [&](std::uint32_t msgid, std::uint32_t owner, std::string_view name, std::optional<std::uint32_t> proto) -> std::uint32_t {
        const auto enc = encode_utf16_bom(name);
        const std::size_t aligned = (enc.size() + 3U) & ~std::size_t{3U};
        const bool has_owner = (msgid != 8002U);
        const std::size_t len_off = has_owner ? 0x24U : 0x20U;
        const std::size_t data_off = len_off + 4U;
        const std::size_t total = data_off + aligned + (proto.has_value() ? 4U : 0U);
        std::vector<std::byte> req(total, std::byte{0});
        write_u32(req, 0U, 19U | (20U << 8U));
        write_u32(req, 4U, static_cast<std::uint32_t>(total));
        write_u32(req, 8U, *midi_port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, msgid);
        if (has_owner) write_u32(req, 0x20U, owner);
        write_u32(req, len_off, static_cast<std::uint32_t>(enc.size()));
        std::copy(enc.begin(), enc.end(), req.begin() + static_cast<std::ptrdiff_t>(data_off));
        if (proto.has_value()) write_u32(req, data_off + aligned, *proto);
        send_mig(vm, mach, kMsgBuf, reply, req);
        std::array<std::byte, 40> rep{};
        expect(static_cast<bool>(vm.read(kMsgBuf, rep)) && read_u32(rep, 32U) == 0U, "create object status == 0");
        return read_u32(rep, 36U);
    };

    const std::uint32_t client = create_obj(8002U, 0U, "UnitClient", std::nullopt);
    const std::uint32_t in_port = create_obj(8004U, client, "UnitIn", 1U);
    const std::uint32_t out_port = create_obj(8005U, client, "UnitOut", std::nullopt);
    const std::uint32_t vdest = create_obj(8010U, client, "UnitVDest", 2U);
    const std::uint32_t vsrc = create_obj(8011U, client, "UnitVSrc", 1U);
    expect(client != 0U && in_port != 0U && out_port != 0U && vdest != 0U && vsrc != 0U, "all MIDI objects created");

    // 4. Connect in_port to loopback source & vsrc (8007 PortConnectSource).
    auto connect_src = [&](std::uint32_t port, std::uint32_t src, std::uint64_t refcon) {
        std::vector<std::byte> req(0x30U, std::byte{0});
        write_u32(req, 0U, 19U | (20U << 8U));
        write_u32(req, 4U, 0x30U);
        write_u32(req, 8U, *midi_port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 8007U);
        write_u32(req, 0x20U, port);
        write_u32(req, 0x24U, src);
        write_u64(req, 0x28U, refcon);
        send_mig(vm, mach, kMsgBuf, reply, req);
        std::array<std::byte, 36> rep{};
        expect(static_cast<bool>(vm.read(kMsgBuf, rep)) && read_u32(rep, 32U) == 0U, "PortConnectSource succeeded");
    };
    connect_src(in_port, kHostMidiLoopbackSourceRef, 0x1111ULL);
    connect_src(in_port, vsrc, 0x2222ULL);

    // 5. Property set/get round-trip + ObjectFindByUniqueID (8023) + ObjectGetProperties (8021).
    {
        const auto key = encode_utf16_bom("name");
        const std::size_t aligned = (key.size() + 3U) & ~std::size_t{3U};
        std::vector<std::byte> req(0x28U + aligned, std::byte{0});
        write_u32(req, 0U, 19U | (20U << 8U));
        write_u32(req, 4U, static_cast<std::uint32_t>(req.size()));
        write_u32(req, 8U, *midi_port);
        write_u32(req, 12U, reply);
        write_u32(req, 20U, 8015U); // ObjectGetStringProperty
        write_u32(req, 0x20U, kHostMidiLoopbackDeviceRef);
        write_u32(req, 0x24U, static_cast<std::uint32_t>(key.size()));
        std::copy(key.begin(), key.end(), req.begin() + 0x28);
        send_mig(vm, mach, kMsgBuf, reply, req);
        std::array<std::byte, 56> rep{};
        expect(static_cast<bool>(vm.read(kMsgBuf, rep)) && read_u32(rep, 20U) == 8115U, "GetStringProperty reply");
        const std::uint64_t ool_addr = read_u64(rep, 0x1cU);
        const std::uint32_t ool_size = read_u32(rep, 0x28U);
        const auto expected = encode_utf16_bom("mac-os-arm Virtual MIDI");
        std::vector<std::byte> got(ool_size);
        expect(ool_size == expected.size() && static_cast<bool>(vm.read(ool_addr, got)) && got == expected,
               "GetStringProperty returned UTF-16 BOM device name");
    }

    // 6. Push 3 MIDI packets (Loopback, Virtual Dest UMP2, Virtual Source) into out_ring and wake com.apple.midiserver.io!
    auto push_out_pkt = [&](std::uint32_t f0, std::uint32_t f1, std::uint64_t ts, std::uint16_t proto, std::span<const std::uint32_t> words) {
        std::uint32_t wpos = out_ring->load_u32(0x00U);
        std::vector<std::byte> raw(0x14U + words.size() * 4U, std::byte{0});
        write_u32(raw, 0U, f0);
        write_u32(raw, 4U, f1);
        write_u64(raw, 8U, ts);
        write_u16(raw, 16U, proto);
        write_u16(raw, 18U, static_cast<std::uint16_t>(words.size() * 4U));
        for (std::size_t i = 0U; i < words.size(); ++i) write_u32(raw, 0x14U + i * 4U, words[i]);
        expect(out_ring->write_bytes(0x20U + wpos, raw), "write packet to out_ring");
        out_ring->store_u32(0x00U, wpos + static_cast<std::uint32_t>(raw.size()));
        (void)out_ring->fetch_add_u32(0x0cU, 1);
    };
    const std::array<std::uint32_t, 1> ump_note1{0x20903C64U};
    const std::array<std::uint32_t, 2> ump_note2{0x40903C00U, 0x80000000U};
    const std::array<std::uint32_t, 1> ump_pc{0x20C02A00U};
    push_out_pkt(out_port, kHostMidiLoopbackDestinationRef, 1001ULL, 1U, ump_note1);
    push_out_pkt(out_port, vdest, 1002ULL, 2U, ump_note2);
    push_out_pkt(0U, vsrc, 1003ULL, 1U, ump_pc);
    out_ring->store_u32(0x14U, 1U);

    // Send 40-byte wakeup to com.apple.midiserver.io
    const auto wake_server = [&] {
        std::vector<std::byte> wake(0x28U, std::byte{0});
        write_u32(wake, 0U, 0x13U);
        write_u32(wake, 4U, 0x28U);
        write_u32(wake, 8U, *io_port);
        write_u32(wake, 0x1cU, 1U);
        write_u32(wake, 0x20U, 4U);
        write_u32(wake, 0x24U, pid);
        send_mig(vm, mach, kMsgBuf, 0U, wake);
    };
    wake_server();

    expect(out_ring->load_u32(0x0cU) == 0U, "out_ring drained completely");
    expect(session.event_count() == 3U, "HostMidiSession captured all 3 events");
    expect(in_ring->load_u32(0x0cU) == 3U, "all 3 routed packets queued into in_ring");
    expect(mach.queued_message_count(client_in_port) == 1U, "single coalesced wakeup posted to client_in_port");

    // Verify exact routed headers in in_ring!
    std::uint32_t rpos = 0U;
    auto check_routed = [&](std::uint32_t exp_f0, std::uint32_t exp_f1, std::uint16_t exp_proto, std::uint32_t exp_w0) {
        std::array<std::byte, 0x14U> hdr{};
        expect(in_ring->read_bytes(0x20U + rpos, hdr), "read routed header");
        rpos += 0x14U;
        const std::uint32_t f0 = read_u32(hdr, 0U);
        const std::uint32_t f1 = read_u32(hdr, 4U);
        const std::uint16_t proto = static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(hdr[16U]) |
                                                               (std::to_integer<std::uint8_t>(hdr[17U]) << 8U));
        const std::uint16_t len = static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(hdr[18U]) |
                                                             (std::to_integer<std::uint8_t>(hdr[19U]) << 8U));
        std::vector<std::byte> payload(len);
        expect(in_ring->read_bytes(0x20U + rpos, payload), "read routed payload");
        rpos += len;
        expect(f0 == exp_f0 && f1 == exp_f1 && proto == exp_proto && read_u32(payload, 0U) == exp_w0,
               "routed MIDI packet header & UMP word matched");
    };
    check_routed(in_port, kHostMidiLoopbackSourceRef, 1U, 0x20903C64U);
    check_routed(vdest, vdest, 2U, 0x40903C00U);
    check_routed(in_port, vsrc, 1U, 0x20C02A00U);

    const auto control = [&](std::uint32_t op, std::uint32_t ref, std::uint32_t arg = 0U) {
        std::vector<std::byte> request(op == 8008 ? 40 : 36);
        write_u32(request, 0, 19U | (20U << 8U));
        write_u32(request, 4, static_cast<std::uint32_t>(request.size()));
        write_u32(request, 8, *midi_port);
        write_u32(request, 12, reply);
        write_u32(request, 20, op);
        write_u32(request, 32, ref);
        if (op == 8008) write_u32(request, 36, arg);
        send_mig(vm, mach, kMsgBuf, reply, request);
        std::array<std::byte, 44> response{};
        expect(vm.read(kMsgBuf, response) && read_u32(response, 20) == op + 100, "MIDI control reply ID");
        return response;
    };
    const auto assign_id = [&](std::uint32_t object, std::uint32_t uid) {
        const auto key = encode_utf16_bom("uniqueID");
        const auto aligned = (key.size() + 3) & ~std::size_t{3};
        std::vector<std::byte> request(44 + aligned);
        write_u32(request, 0, 19U | (20U << 8U));
        write_u32(request, 4, static_cast<std::uint32_t>(request.size()));
        write_u32(request, 8, *midi_port);
        write_u32(request, 12, reply);
        write_u32(request, 20, 8014);
        write_u32(request, 32, object);
        write_u32(request, 36, static_cast<std::uint32_t>(key.size()));
        std::copy(key.begin(), key.end(), request.begin() + 40);
        write_u32(request, 40 + aligned, uid);
        send_mig(vm, mach, kMsgBuf, reply, request);
        std::array<std::byte, 36> response{};
        expect(vm.read(kMsgBuf, response) && read_u32(response, 20) == 8114, "MIDI set uniqueID reply");
        return static_cast<std::int32_t>(read_u32(response, 32));
    };
    expect(assign_id(vsrc, 20006) == 0 && assign_id(vsrc, 20006) == 0 && assign_id(vdest, 20006) == -10843 &&
           read_u32(control(8023, 20006), 36) == vsrc && read_u32(control(8023, 20004), 36) == vdest,
           "uniqueID collision preserves the previous object and the prior owner");
    const auto another = create_obj(8011, client, "Second source", 1);
    expect(read_u32(control(8023, 20007), 36) == another && read_u32(control(8023, 20006), 36) == vsrc,
           "automatic IDs skip explicitly reserved values");
    expect(static_cast<std::int32_t>(read_u32(control(8003, 0), 32)) == -10830 &&
           static_cast<std::int32_t>(read_u32(control(8003, kHostMidiLoopbackDeviceRef), 32)) == -10830 &&
           read_u32(control(8023, 10001), 36) == kHostMidiLoopbackDeviceRef, "invalid disposal cannot remove built-in objects");

    // Exactly 21 free bytes: the 20-byte header fits, but the payload does not.
    constexpr auto capacity = 0x3fe0U;
    in_ring->store_u32(0, capacity - 22);
    in_ring->store_u32(4, 0);
    in_ring->store_u32(12, 0);
    in_ring->store_u32(20, 0);
    push_out_pkt(out_port, vdest, 1004, 1, ump_note1);
    wake_server();
    expect(in_ring->load_u32(0) == capacity - 22 && !in_ring->load_u32(12) && !in_ring->load_u32(20),
           "a full input ring cannot expose a header without its payload");
    in_ring->store_u32(4, capacity - 22);
    const auto before = out_ring->load_u32(0);
    push_out_pkt(out_port, vdest, 1005, 1, ump_note1);
    out_ring->store_u32(0, before + 20);
    wake_server();
    expect(out_ring->load_u32(4) == before && out_ring->load_u32(12) == 1 && session.event_count() == 4,
           "incomplete output record is retryable");
    out_ring->store_u32(0, before + 24);
    wake_server();
    std::array<std::byte, 4> split{};
    expect(in_ring->load_u32(0) == 2 && in_ring->load_u32(12) == 1 && session.event_count() == 5 &&
           !out_ring->load_u32(12) && in_ring->read_bytes(32 + capacity - 2, std::span{split}.first(2)) &&
           in_ring->read_bytes(32, std::span{split}.last(2)) && read_u32(split, 0) == ump_note1[0],
           "retry publishes the complete wrapped record exactly once");
    expect(!read_u32(control(8008, in_port, vsrc), 32) &&
           static_cast<std::int32_t>(read_u32(control(8008, in_port, vsrc), 32)) == -10833,
           "disconnect reports a missing connection");
    expect(!read_u32(control(8012, vsrc), 32) && !assign_id(vdest, 20006) && !read_u32(control(8003, client), 32) &&
           static_cast<std::int32_t>(read_u32(control(8023, 20006), 32)) == -10842,
           "disposing virtual endpoints frees IDs and client disposal removes owned ports");
    push_out_pkt(out_port, kHostMidiLoopbackDestinationRef, 1006, 1, ump_note1);
    wake_server();
    expect(session.event_count() == 5 && in_ring->load_u32(12) == 1, "disposed output port cannot route a packet");
}

} // namespace

int main() {
    test_posix_shm_syscalls();
    test_host_midi_server();
    if (g_failures != 0) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    return 0;
}
