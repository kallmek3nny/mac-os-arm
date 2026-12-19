#include "macosarm/host_diskarbitration.hpp"
#include "macosarm/host_fsevents.hpp"
#include "macosarm/mach_trap.hpp"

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
    for (std::size_t i = 0U; i < 4U; ++i) {
        b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

void write_u64(std::vector<std::byte>& b, std::size_t off, std::uint64_t v) {
    write_u32(b, off, static_cast<std::uint32_t>(v & 0xffffffffULL));
    write_u32(b, off + 4U, static_cast<std::uint32_t>(v >> 32U));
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

[[nodiscard]] std::vector<std::byte> pack_paths_offsets(const std::vector<std::string>& paths, std::vector<std::byte>& out_blob) {
    std::vector<std::byte> offsets(paths.size() * 4U, std::byte{0});
    out_blob.clear();
    for (std::size_t i = 0U; i < paths.size(); ++i) {
        write_u32(offsets, i * 4U, static_cast<std::uint32_t>(out_blob.size()));
        for (const char ch : paths[i]) {
            out_blob.push_back(static_cast<std::byte>(static_cast<unsigned char>(ch)));
        }
        out_blob.push_back(std::byte{0});
    }
    return offsets;
}

[[nodiscard]] std::vector<std::byte> make_mig_string_req(
    std::uint32_t dest_port, std::uint32_t reply_port, std::uint32_t msg_id, std::string_view text) {
    const std::uint32_t str_len = static_cast<std::uint32_t>(text.size() + 1U);
    const std::uint32_t aligned = (str_len + 3U) & ~3U;
    std::vector<std::byte> req(0x28U + aligned, std::byte{0});
    write_u32(req, 0U, 0x1513U);
    write_u32(req, 4U, static_cast<std::uint32_t>(req.size()));
    write_u32(req, 8U, dest_port);
    write_u32(req, 12U, reply_port);
    write_u32(req, 20U, msg_id);
    write_u32(req, 0x20U, 0U);
    write_u32(req, 0x24U, str_len);
    for (std::size_t i = 0U; i < text.size(); ++i) {
        req[0x28U + i] = static_cast<std::byte>(static_cast<unsigned char>(text[i]));
    }
    return req;
}

// Build a minimal valid bplist00 dictionary with one bool entry: { key : val }.
[[nodiscard]] std::vector<std::byte> make_bplist00_single_bool_dict(std::string_view key, bool val) {
    std::vector<std::byte> out;
    const auto push_str = [&](std::string_view s) {
        for (const char ch : s) out.push_back(static_cast<std::byte>(static_cast<unsigned char>(ch)));
    };
    push_str("bplist00");
    // Obj 0: dict with 1 entry -> key ref 1, val ref 2
    const std::uint8_t off0 = static_cast<std::uint8_t>(out.size());
    out.push_back(std::byte{0xd1});
    out.push_back(std::byte{0x01});
    out.push_back(std::byte{0x02});
    // Obj 1: ASCII string key (supports length >= 15 via int header)
    const std::uint8_t off1 = static_cast<std::uint8_t>(out.size());
    if (key.size() < 15U) {
        out.push_back(static_cast<std::byte>(0x50U | static_cast<std::uint8_t>(key.size())));
    } else {
        out.push_back(std::byte{0x5f});
        out.push_back(std::byte{0x10});
        out.push_back(static_cast<std::byte>(static_cast<std::uint8_t>(key.size())));
    }
    push_str(key);
    // Obj 2: bool
    const std::uint8_t off2 = static_cast<std::uint8_t>(out.size());
    out.push_back(val ? std::byte{0x09} : std::byte{0x08});
    // Offset table
    const std::size_t off_table = out.size();
    out.push_back(std::byte{off0});
    out.push_back(std::byte{off1});
    out.push_back(std::byte{off2});
    // 32-byte trailer
    std::array<std::byte, 32> trailer{};
    trailer[6] = std::byte{1}; // offset_size
    trailer[7] = std::byte{1}; // ref_size
    trailer[15] = std::byte{3}; // num_objects = 3
    trailer[23] = std::byte{0}; // top_object = 0
    trailer[31] = static_cast<std::byte>(off_table & 0xffU);
    out.insert(out.end(), trailer.begin(), trailer.end());
    return out;
}

void test_host_fsevents() {
    MachContext mach;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(0x20000000ULL, 0x40000ULL, Protection::read | Protection::write)),
           "map scratch VM for FSEvents test");

    auto bus = install_host_fsevents(mach);
    expect(bus != nullptr, "install_host_fsevents returns bus");
    const auto fse_port_opt = mach.lookup_host_service(kHostFSEventsServiceName);
    expect(fse_port_opt.has_value() && *fse_port_opt != 0U, "com.apple.FSEvents registered");
    const std::uint32_t fse_port = fse_port_opt.value_or(0U);

    const auto reply_port = mach.allocate_reply_port().value_or(0U);
    const auto d2f_port = mach.allocate_reply_port().value_or(0U);
    expect(reply_port != 0U && d2f_port != 0U, "allocate FSEvents reply & d2f ports");

    // 1. _f2d_get_server_uuid_rpc (0x101d2 -> 0x10236, 72 bytes with 36-byte UUID)
    {
        std::vector<std::byte> req(0x24U, std::byte{0});
        write_u32(req, 20U, 0x101d2U);
        write_u32(req, 32U, 1U);
        MachContext::HostMachRequest hreq{fse_port, reply_port, 0x101d2U, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "f2d_get_server_uuid_rpc dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 0x48U && read_u32(*rep, 20U) == 0x10236U && read_u32(*rep, 32U) == 0U,
               "f2d_get_server_uuid_rpc reply header ok");
        if (rep && rep->size() == 0x48U) {
            const std::string uuid = bytes_to_str(std::span<const std::byte>(*rep).subspan(36U, 36U));
            expect(uuid == "5A1B2C3D-4E5F-46A7-8B9C-0D1E2F3A4B5C", "server UUID matches");
        }
        (void)mach.pop_message(reply_port);
    }

    // Record a historical event before registering stream.
    const std::uint64_t pre_id = bus->record_event("/tmp/watch/pre.txt", kFSEventWireItemCreated | kFSEventWireItemIsFile, true);
    expect(pre_id >= 1ULL, "pre-registration event id assigned");

    // 2. _f2d_get_current_event_id_rpc (0x101d3 -> 0x10237)
    {
        std::vector<std::byte> req(0x18U, std::byte{0});
        write_u32(req, 20U, 0x101d3U);
        MachContext::HostMachRequest hreq{fse_port, reply_port, 0x101d3U, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "f2d_get_current_event_id_rpc dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 0x2cU && read_u32(*rep, 20U) == 0x10237U && read_u64(*rep, 36U) == pre_id,
               "current event id equals pre_id");
        (void)mach.pop_message(reply_port);
    }

    // 3. _f2d_register_rpc (0x101d0 -> 0x10234 complex port reply) with sinceWhen=0 (history replay) + FileEvents + exclusion
    std::uint32_t private_port = 0U;
    {
        std::vector<std::byte> paths_blob;
        auto path_offsets = pack_paths_offsets({"/tmp/watch"}, paths_blob);
        std::vector<std::byte> excl_blob;
        auto excl_offsets = pack_paths_offsets({"/tmp/watch/ignored"}, excl_blob);

        std::vector<std::byte> req(0xa0U, std::byte{0});
        write_u32(req, 20U, 0x101d0U);
        write_u32(req, 0x1cU, d2f_port);
        write_u32(req, 0x70U, 0U);
        write_u64(req, 0x8cU, 10000000ULL); // latency
        write_u32(req, 0x94U, 0x10U);       // kFSEventStreamCreateFlagFileEvents
        write_u64(req, 0x98U, 0ULL);        // sinceWhen = 0 (replay history)

        std::array<MachMessageOolMemory, 4> ools{{
            {path_offsets, 0x28U, 0ULL, 1U},
            {paths_blob,   0x38U, 0ULL, 1U},
            {excl_offsets, 0x48U, 0ULL, 1U},
            {excl_blob,    0x58U, 0ULL, 1U},
        }};
        MachContext::HostMachRequest hreq{fse_port, reply_port, 0x101d0U, true, req, ools};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "f2d_register_rpc dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 40U && read_u32(*rep, 20U) == 0x10234U,
               "f2d_register_rpc returned 40-byte complex port reply");
        if (rep && rep->size() == 40U) {
            private_port = read_u32(*rep, 28U);
            expect(private_port != 0U && mach.is_host_service_port(private_port),
                   "private stream port is valid host service port");
        }
        (void)mach.pop_message(reply_port);
    }

    // Receive history replay callback + HistoryDone callback on d2f_port!
    {
        const auto r1 = mach.receive_message(d2f_port, vm, 0x20000000ULL, 0x200U, 0U, false);
        expect(r1 == kMachMsgSuccess, "receive historical callback_rpc on d2f_port");
        std::vector<std::byte> hdr(0x78U);
        expect(static_cast<bool>(vm.read(0x20000000ULL, hdr)), "read callback_rpc header");
        expect(read_u32(hdr, 20U) == 0x105b8U && read_u32(hdr, 0x64U) == 1U, "historical callback_rpc msgh_id=67000 count=1");
        const std::uint64_t paths_addr = read_u64(hdr, 0x4cU);
        const std::uint32_t paths_len = read_u32(hdr, 0x58U);
        std::vector<std::byte> pbytes(paths_len);
        expect(paths_addr != 0ULL && static_cast<bool>(vm.read(paths_addr, pbytes)), "read OOL paths_blob");
        expect(bytes_to_str(pbytes).find("/tmp/watch/pre.txt") != std::string::npos, "historical path matches pre.txt");

        // Second queued message is HistoryDone marker!
        const auto r2 = mach.receive_message(d2f_port, vm, 0x20001000ULL, 0x200U, 0U, false);
        expect(r2 == kMachMsgSuccess, "receive HistoryDone callback_rpc on d2f_port");
        std::vector<std::byte> hdr2(0x78U);
        expect(static_cast<bool>(vm.read(0x20001000ULL, hdr2)), "read HistoryDone header");
        const std::uint64_t flags_addr = read_u64(hdr2, 0x2cU);
        std::array<std::byte, 4> fword{};
        expect(flags_addr != 0ULL && static_cast<bool>(vm.read(flags_addr, fword)), "read HistoryDone flags");
        expect(read_u32(fword, 0U) == kFSEventWireHistoryDone, "HistoryDone wire flag matches 0x08000000");
    }

    // 4. Live event filtering: excluded path ignored, watched path delivered!
    (void)bus->record_event("/tmp/watch/ignored/secret.txt", kFSEventWireItemCreated | kFSEventWireItemIsFile, true);
    expect(mach.peek_message(d2f_port) == nullptr, "excluded path did not trigger callback");

    const std::uint64_t live_id = bus->record_event(
        "/tmp/watch/live.txt", kFSEventWireItemModified | kFSEventWireItemIsFile, true);
    expect(mach.peek_message(d2f_port) != nullptr, "watched live event delivered to d2f_port");
    const auto r3 = mach.receive_message(d2f_port, vm, 0x20002000ULL, 0x200U, 0U, false);
    expect(r3 == kMachMsgSuccess, "receive live callback_rpc");
    {
        std::vector<std::byte> hdr3(0x78U);
        expect(static_cast<bool>(vm.read(0x20002000ULL, hdr3)), "read live callback_rpc header");
        const std::uint64_t ids_addr = read_u64(hdr3, 0x3cU);
        std::array<std::byte, 8> idbytes{};
        expect(ids_addr != 0ULL && static_cast<bool>(vm.read(ids_addr, idbytes)), "read live event_id OOL");
        expect(read_u64(idbytes, 0U) == live_id, "live event_id matches");
    }

    // 5. _f2d_flush_rpc (0x101d1 -> 0x10235) returns last pushed event ID
    {
        std::vector<std::byte> req(0x18U, std::byte{0});
        write_u32(req, 20U, 0x101d1U);
        MachContext::HostMachRequest hreq{private_port, reply_port, 0x101d1U, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "f2d_flush_rpc dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 0x2cU && read_u32(*rep, 20U) == 0x10235U && read_u64(*rep, 36U) == live_id,
               "f2d_flush_rpc returns live_id");
        (void)mach.pop_message(reply_port);
    }

    // 6. _f2d_unregister_rpc (0x101d6 -> 0x1023a) stops further delivery
    {
        std::vector<std::byte> req(0x18U, std::byte{0});
        write_u32(req, 20U, 0x101d6U);
        MachContext::HostMachRequest hreq{private_port, reply_port, 0x101d6U, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "f2d_unregister_rpc dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 0x24U && read_u32(*rep, 20U) == 0x1023aU && read_u32(*rep, 32U) == 0U,
               "f2d_unregister_rpc returns KERN_SUCCESS");
        (void)mach.pop_message(reply_port);
    }
    (void)bus->record_event("/tmp/watch/after_stop.txt", kFSEventWireItemCreated | kFSEventWireItemIsFile, true);
    expect(mach.peek_message(d2f_port) == nullptr, "no events delivered after unregister");
}

void test_host_diskarbitration() {
    MachContext mach;
    GuestAddressSpace vm;
    expect(static_cast<bool>(vm.map(0x21000000ULL, 0x40000ULL, Protection::read | Protection::write)),
           "map scratch VM for DiskArbitration test");

    install_host_diskarbitration(mach, []() {
        HostDiskCapacity cap;
        cap.media_size_bytes = 256ULL * 1024ULL * 1024ULL * 1024ULL;
        cap.block_size_bytes = 4096U;
        cap.writable = true;
        cap.volume_name = "Macintosh HD";
        return cap;
    });

    const auto da_port_opt = mach.lookup_host_service(kHostDiskArbitrationServiceName);
    expect(da_port_opt.has_value() && *da_port_opt != 0U, "diskarbitrationd service registered");
    const std::uint32_t da_port = da_port_opt.value_or(0U);

    const auto reply_port = mach.allocate_reply_port().value_or(0U);
    const auto client_port = mach.allocate_reply_port().value_or(0U);
    expect(reply_port != 0U && client_port != 0U, "allocate DA reply & client ports");

    // 1. __DAServerSessionCreate (9 -> 109 / 0x6d)
    std::uint32_t session_port = 0U;
    {
        auto req = make_mig_string_req(da_port, reply_port, 9U, "unit-test");
        MachContext::HostMachRequest hreq{da_port, reply_port, 9U, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "DAServerSessionCreate dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 40U && read_u32(*rep, 20U) == 109U,
               "DAServerSessionCreate 40-byte complex port reply");
        if (rep && rep->size() == 40U) {
            session_port = read_u32(*rep, 28U);
            expect(session_port != 0U && mach.is_host_service_port(session_port), "DA session port registered");
        }
        (void)mach.pop_message(reply_port);
    }

    // 2. __DAServerDiskCopyDescription (0 -> 100) for "/?owner=501" (statfs root mount ID!)
    {
        auto req = make_mig_string_req(session_port, reply_port, 0U, "/?owner=501");
        MachContext::HostMachRequest hreq{session_port, reply_port, 0U, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "DAServerDiskCopyDescription dispatch");
        expect(mach.receive_message(reply_port, vm, 0x21000000ULL, 0x100U, 0U, false) == kMachMsgSuccess,
               "receive DiskCopyDescription OOL reply");
        std::vector<std::byte> hdr(0x38U);
        expect(static_cast<bool>(vm.read(0x21000000ULL, hdr)), "read DiskCopyDescription header");
        expect(read_u32(hdr, 20U) == 100U && read_u32(hdr, 0x28U) == read_u32(hdr, 0x34U),
               "DiskCopyDescription reply id=100 and OOL length matches");
        const std::uint64_t ool_addr = read_u64(hdr, 0x1cU);
        const std::uint32_t ool_len = read_u32(hdr, 0x28U);
        std::vector<std::byte> plist(ool_len);
        expect(ool_addr != 0ULL && static_cast<bool>(vm.read(ool_addr, plist)), "read DiskCopyDescription XML");
        const std::string xml = bytes_to_str(plist);
        expect(xml.find("<key>DAVolumeName</key><string>Macintosh HD</string>") != std::string::npos,
               "DAVolumeName is Macintosh HD");
        expect(xml.find("<key>DAVolumeKind</key><string>apfs</string>") != std::string::npos,
               "DAVolumeKind is apfs");
        expect(xml.find("<key>DAMediaBSDName</key><string>disk3s1s1</string>") != std::string::npos,
               "DAMediaBSDName is disk3s1s1");
    }

    // 3. Unknown disk -> kDAReturnNotFound (0xf8da0002)
    {
        auto req = make_mig_string_req(session_port, reply_port, 0U, "/dev/disk99s99");
        MachContext::HostMachRequest hreq{session_port, reply_port, 0U, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "unknown disk dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 0x24U && read_u32(*rep, 32U) == 0xf8da0002U,
               "unknown disk returns kDAReturnNotFound");
        (void)mach.pop_message(reply_port);
    }

    // 4. Register disk-appeared callback filtered to DAVolumeMountable=true (bplist00!), then SetClientPort -> wakeup!
    {
        auto match_bplist = make_bplist00_single_bool_dict("DAVolumeMountable", true);
        std::vector<std::byte> req(0x64U, std::byte{0});
        write_u32(req, 20U, 13U);
        write_u64(req, 0x44U, 7ULL); // callback address index
        write_u64(req, 0x4cU, 7ULL); // callback context
        write_u32(req, 0x54U, 0U);   // kDADiskAppearedCallback
        write_u32(req, 0x58U, 0U);   // order
        std::array<MachMessageOolMemory, 2> ools{{
            {match_bplist, 0x1cU, 0ULL, 1U},
            {{},           0x2cU, 0ULL, 1U},
        }};
        MachContext::HostMachRequest hreq{session_port, reply_port, 13U, true, req, ools};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "RegisterCallback dispatch");
        const auto* rep = mach.peek_message(reply_port);
        expect(rep != nullptr && rep->size() == 0x24U && read_u32(*rep, 20U) == 113U && read_u32(*rep, 32U) == 0U,
               "RegisterCallback reply ok");
        (void)mach.pop_message(reply_port);
    }

    // SetClientPort (20, one-way) must push wakeup message to client_port!
    {
        std::vector<std::byte> req(0x28U, std::byte{0});
        write_u32(req, 20U, 20U);
        write_u32(req, 0x1cU, client_port);
        MachContext::HostMachRequest hreq{session_port, 0U, 20U, true, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "SetClientPort dispatch");
        const auto* wake = mach.peek_message(client_port);
        expect(wake != nullptr && wake->size() == 24U && read_u32(*wake, 20U) == 0U,
               "SetClientPort delivered 24-byte wakeup message");
        (void)mach.pop_message(client_port);
    }

    // CopyCallbackQueue (8 -> 108) must return 1 entry (only mountable disk3s1s1, not whole disk3!)
    {
        std::vector<std::byte> req(0x18U, std::byte{0});
        write_u32(req, 20U, 8U);
        MachContext::HostMachRequest hreq{session_port, reply_port, 8U, false, req, {}};
        expect(mach.dispatch_host_service(hreq) == kMachMsgSuccess, "CopyCallbackQueue dispatch");
        expect(mach.receive_message(reply_port, vm, 0x21001000ULL, 0x100U, 0U, false) == kMachMsgSuccess,
               "receive CopyCallbackQueue OOL reply");
        std::vector<std::byte> hdr(0x38U);
        expect(static_cast<bool>(vm.read(0x21001000ULL, hdr)), "read CopyCallbackQueue header");
        const std::uint64_t ool_addr = read_u64(hdr, 0x1cU);
        const std::uint32_t ool_len = read_u32(hdr, 0x28U);
        std::vector<std::byte> plist(ool_len);
        expect(ool_addr != 0ULL && static_cast<bool>(vm.read(ool_addr, plist)), "read CopyCallbackQueue XML");
        const std::string xml = bytes_to_str(plist);
        expect(xml.find("<key>DACallbackAddress</key><integer>7</integer>") != std::string::npos,
               "callback queue contains registered address 7");
        // Only 1 <dict> entry because DAVolumeMountable=true excludes whole disk3!
        const auto first_dict = xml.find("<dict>");
        const auto second_dict = first_dict == std::string::npos ? std::string::npos : xml.find("<dict>", first_dict + 6U);
        expect(first_dict != std::string::npos && second_dict == std::string::npos,
               "DAVolumeMountable filter matched exactly 1 disk");
    }
}

} // namespace

int main() {
    test_host_fsevents();
    test_host_diskarbitration();
    if (g_failures != 0) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "host-fsevents-diskarbitration ok\n";
    return 0;
}
