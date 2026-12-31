#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <span>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_mach_host_task_stats failed: " << msg << '\n';
    return 1;
}

void write_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

std::uint32_t read_u32(std::span<const std::byte> b, std::size_t o) {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4U; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

std::uint64_t read_u64(std::span<const std::byte> b, std::size_t o) {
    return static_cast<std::uint64_t>(read_u32(b, o)) |
           (static_cast<std::uint64_t>(read_u32(b, o + 4U)) << 32U);
}

class MockStatsHost final : public DarwinHostServices {
public:
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
    HostMonotonicTimeResult monotonic_time() override { return {5000000000ULL, 0U}; }
    HostPhysicalMemoryResult physical_memory() override { return {8ULL * 1024ULL * 1024ULL * 1024ULL, 0U}; }
};

constexpr std::uint64_t kMsgBuf = 0x200000ULL;

std::vector<std::byte> mig_rpc(
    GuestAddressSpace& vm, DarwinHostServices& host, MachContext& mach,
    std::uint32_t reply_port, std::uint32_t dest_port, std::uint32_t msg_id,
    std::span<const std::byte> body, bool complex, std::uint32_t recv_cap) {
    std::vector<std::byte> req(24U + body.size(), std::byte{0});
    write_u32(req, 0U, (complex ? kMachMsgBitsComplex : 0U) | (kMachMsgTypeMakeSendOnce << 8U) | kMachMsgTypeCopySend);
    write_u32(req, 4U, static_cast<std::uint32_t>(req.size()));
    write_u32(req, 8U, dest_port);
    write_u32(req, 12U, reply_port);
    write_u32(req, 20U, msg_id);
    if (!body.empty()) std::copy(body.begin(), body.end(), req.begin() + 24);
    if (!vm.write(kMsgBuf, req)) return {};

    CpuState st{};
    st.x[0] = kMsgBuf;
    st.x[1] = kMachSendMsg | kMachRcvMsg;
    st.x[2] = req.size();
    st.x[3] = recv_cap;
    st.x[4] = reply_port;
    st.x[16] = static_cast<std::uint64_t>(kMachTrapMessage);
    const auto main_id = mach.main_thread_identity();
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    if (!dispatch_mach_trap(st, vm, exec, mach, &main_id, &host, false) || st.x[0] != 0U) return {};
    std::vector<std::byte> out(recv_cap, std::byte{0});
    if (!vm.read(kMsgBuf, out)) return {};
    const std::uint32_t sz = read_u32(out, 4U);
    if (sz > out.size()) return {};
    out.resize(sz);
    return out;
}

} // namespace

int main() {
    MockStatsHost host;
    GuestAddressSpace vm;
    MachContext mach;
    if (!vm.map(kMsgBuf, 0x8000U, Protection::read | Protection::write)) return fail("map msgbuf");
    if (!vm.map(0x400000ULL, 0x40000U, Protection::none)) return fail("map pagezero-like");

    const auto reply = mach.allocate_port(kMachPortRightReceive);
    if (!reply) return fail("alloc reply");
    const std::uint32_t reply_port = reply.value;
    if (!mach.acquire_host_self_send_right()) return fail("acquire host_self");
    const std::uint32_t host_port = mach.host_self_port();
    const std::uint32_t task_port = mach.task_self_port();

    // 1. host_statistics (216): HOST_LOAD_INFO (1), HOST_VM_INFO (2), HOST_CPU_LOAD_INFO (3)
    {
        std::array<std::byte, 16> body{};
        body[4] = std::byte{1}; // NDR
        write_u32(body, 8U, 1U); write_u32(body, 12U, 6U);
        const auto r1 = mig_rpc(vm, host, mach, reply_port, host_port, 216U, body, false, 128U);
        if (r1.size() != 64U || read_u32(r1, 32U) != 0U || read_u32(r1, 36U) != 6U || read_u32(r1, 40U) == 0U) {
            return fail("host_statistics HOST_LOAD_INFO");
        }
        write_u32(body, 8U, 2U); write_u32(body, 12U, 15U);
        const auto r2 = mig_rpc(vm, host, mach, reply_port, host_port, 216U, body, false, 256U);
        if (r2.size() != 100U || read_u32(r2, 32U) != 0U || read_u32(r2, 40U) == 0U || read_u32(r2, 44U) == 0U) {
            return fail("host_statistics HOST_VM_INFO");
        }
        write_u32(body, 8U, 3U); write_u32(body, 12U, 4U);
        const auto r3 = mig_rpc(vm, host, mach, reply_port, host_port, 216U, body, false, 128U);
        if (r3.size() != 56U || read_u32(r3, 32U) != 0U || read_u32(r3, 40U) == 0U) {
            return fail("host_statistics HOST_CPU_LOAD_INFO");
        }
    }

    const auto statistics = [&](std::uint32_t id, std::uint32_t flavor, std::uint32_t capacity) {
        std::array<std::byte, 16> body{};
        body[4] = std::byte{1};
        write_u32(body, 8, flavor);
        write_u32(body, 12, capacity);
        return mig_rpc(vm, host, mach, reply_port, host_port, id, body, false, 256);
    };
    // 2. host_statistics and host_statistics64 return whole XNU revisions.
    {
        for (const auto [id, flavor, capacity, count] : std::array<std::array<unsigned, 4>, 16>{{
                 {216, 2, 12, 12}, {216, 2, 13, 12}, {219, 2, 14, 14}, {216, 2, 15, 15}, {216, 2, 99, 15},
                 {219, 4, 24, 24}, {219, 4, 37, 24}, {219, 4, 38, 38}, {219, 4, 39, 38}, {219, 4, 40, 40},
                 {219, 4, UINT32_MAX, 40}, {219, 5, 12, 12}, {216, 6, 12, 12}, {219, 6, 25, 12},
                 {216, 6, 26, 26}, {219, 6, 28, 26}}}) {
            const auto r = statistics(id, flavor, capacity);
            if (r.size() != 40 + count * 4 || read_u32(r, 32) || read_u32(r, 36) != count || read_u32(r, 20) != id + 100) {
                return fail("host statistics revision or length");
            }
            if (flavor == 4 && (!read_u32(r, 40) || read_u32(r, 44) != 1 || read_u64(r, 56) != 1 ||
                (count >= 38 && read_u32(r, 180) != 1) || (count >= 40 && read_u64(r, 192)))) return fail("VM64 fields");
        }
        for (const auto [id, flavor, capacity, status] : std::array<std::array<unsigned, 4>, 8>{{
                 {216, 2, 11, 5}, {219, 4, 23, 5}, {219, 5, 11, 5}, {219, 6, 11, 5},
                 {216, 4, 40, 4}, {216, 5, 12, 4}, {219, 7, 16, 5}, {219, 7, 17, 46}}}) {
            const auto r = statistics(id, flavor, capacity);
            if (r.size() != 36 || read_u32(r, 32) != status) return fail("host statistics invalid flavor, short buffer or debug-only queue");
        }
    }

    // 3. host_processor_info (204 -> reply 304, complex OOL memory)
    {
        std::array<std::byte, 12> body{};
        body[4] = std::byte{1};
        write_u32(body, 8U, 2U); // PROCESSOR_CPU_LOAD_INFO
        const auto r = mig_rpc(vm, host, mach, reply_port, host_port, 204U, body, false, 128U);
        if (r.size() != 60U || (read_u32(r, 0U) & kMachMsgBitsComplex) == 0U || read_u32(r, 20U) != 304U) {
            return fail("host_processor_info header");
        }
        const std::uint32_t ncpu = read_u32(r, 52U);
        const std::uint32_t cnt = read_u32(r, 56U);
        const std::uint64_t ool_addr = read_u64(r, 28U);
        if (ncpu == 0U || cnt != ncpu * 4U || read_u32(r, 40U) != cnt * 4U) return fail("host_processor_info counts");
        std::array<std::byte, 16> cpu0{};
        if (!vm.read(ool_addr, cpu0) || read_u32(cpu0, 0U) == 0U || read_u32(cpu0, 8U) == 0U) {
            return fail("host_processor_info ool data");
        }
        if (!vm.unmap_range(ool_addr, GuestAddressSpace::kPageSize)) return fail("unmap host_processor_info");
    }

    // 4. host_get_boot_info (400 -> reply 500)
    {
        const auto r = mig_rpc(vm, host, mach, reply_port, host_port, 400U, {}, false, 256U);
        if (r.size() < 48U || read_u32(r, 20U) != 500U || read_u32(r, 32U) != 0U) return fail("host_get_boot_info");
        if (std::strcmp(reinterpret_cast<const char*>(r.data() + 44U), "macOS 27 (mac-os-arm)") != 0) {
            return fail("host_get_boot_info string");
        }
    }

    // 5. ARM64 task_info: 32-bit compatibility flavors, real residency,
    // revision boundaries, and a volatile allocation split by protection.
    {
        std::array<std::byte, 16> body{};
        body[4] = std::byte{1};
        const auto query = [&](std::uint32_t flavor, std::uint32_t capacity) {
            write_u32(body, 8, flavor);
            write_u32(body, 12, capacity);
            return mig_rpc(vm, host, mach, reply_port, task_port, 3405, body, false, 512);
        };
        constexpr auto page = GuestAddressSpace::kPageSize;
        for (const auto [capacity, count] : std::array<std::array<unsigned, 2>, 4>{{{22, 22}, {25, 22}, {26, 26}, {64, 26}}}) {
            const auto power = query(26, capacity);
            if (power.size() != 40 + count * 4 || read_u32(power, 36) != count || !read_u64(power, 40)) return fail("ARM64 task power v2");
        }
        const auto short_power = query(26, 21);
        if (short_power.size() != 36 || read_u32(short_power, 32) != kMachKernInvalidArgument) return fail("short task power v2");
        for (const auto flavor : {4U, 5U, 6U}) {
            const auto narrow = query(flavor, 10);
            if (narrow.size() != 72 || read_u32(narrow, 36) != 8 || read_u32(narrow, 44) != 0x48000 ||
                read_u32(narrow, 48) != (flavor == 6 ? 2 * page : page) || read_u32(narrow, 68) != 1) {
                return fail("legacy basic task info and peak after OOL unmap");
            }
        }
        const auto wide = query(18, 10);
        if (wide.size() != 80 || read_u32(wide, 36) != 10 || read_u64(wide, 44) != 0x48000 ||
            read_u64(wide, 52) != page) return fail("TASK_BASIC_INFO_64_2 uses materialized pages");
        mach.increment_task_suspend_count();
        const auto basic = query(20, 12);
        if (basic.size() != 88 || read_u64(basic, 48) != page || read_u64(basic, 56) != 2 * page ||
            read_u32(basic, 84) != 1 || !mach.decrement_task_suspend_count()) return fail("MACH_TASK_BASIC_INFO peak and suspension");
        mach.set_executable_uuid({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16});
        const auto ext = query(19, 16);
        if (ext.size() != 104 || read_u32(ext, 36) != 16 || std::memcmp(ext.data() + 40, mach.executable_uuid().data(), 16)) {
            return fail("TASK_EXTMOD_INFO begins with executable UUID");
        }
        const auto small = query(22, 35);
        if (small.size() != 36 || read_u32(small, 32) != kMachKernInvalidArgument) return fail("short VM info");
        for (const auto [capacity, count] : std::array<std::array<unsigned, 2>, 13>{{
                 {36, 36}, {37, 36}, {38, 38}, {40, 38}, {42, 42}, {83, 42}, {84, 84}, {85, 84},
                 {86, 86}, {87, 87}, {88, 87}, {89, 89}, {94, 93}}}) {
            const auto reply_bytes = query(22, capacity);
            if (reply_bytes.size() != 40 + count * 4 || read_u32(reply_bytes, 36) != count ||
                read_u64(reply_bytes, 56) != page || read_u64(reply_bytes, 64) != 2 * page ||
                read_u64(reply_bytes, 160) != 0 || (count >= 38 && read_u64(reply_bytes, 184) != page) ||
                (count >= 84 && read_u64(reply_bytes, 208) != 2 * page)) return fail("TASK_VM_INFO revision packing");
        }
        constexpr auto addr = 0x800000ULL;
        if (!vm.map(addr, 3 * page, Protection::read | Protection::write) || !vm.write(addr, body) ||
            !vm.write(addr + 2 * page, body) || !vm.protect_range(addr + page, page, Protection::read)) return fail("volatile setup");
        PurgeableState previous{};
        if (!vm.mark_purgeable(addr) || !vm.purgeable_control(addr, PurgeableObject{PurgeableState::volatile_memory}, previous)) {
            return fail("set volatile allocation");
        }
        (void)mach.set_task_phys_footprint_limit_mb(1);
        const auto purgeable = query(23, 93);
        const auto ordinary = query(22, 93);
        if (purgeable.size() != 412 || ordinary.size() != 412 || read_u64(purgeable, 136) != 2 * page ||
            read_u64(purgeable, 144) != 2 * page || read_u64(purgeable, 152) != 3 * page ||
            read_u64(purgeable, 376) != (1U << 20) - 3 * page || read_u64(ordinary, 152) != 0) {
            return fail("purgeable VM residency and limit");
        }
        const auto sibling = vm.clone();
        if (!vm.write(addr, body) || !vm.write(addr, body) || sibling.page_events().faults()) return fail("COW counters setup");
        const auto before = statistics(219, 4, 40); // sending the request also detaches the message page
        const auto legacy = statistics(216, 2, 14);
        const auto events = query(2, 8);
        if (before.size() != 200 || legacy.size() != 96 || events.size() != 72 || read_u32(before, 128) != 2 ||
            read_u32(legacy, 88) != 2 || read_u32(legacy, 92) || read_u64(before, 120) ||
            read_u64(before, 96) != 2 || read_u32(legacy, 76) != 2 || read_u32(events, 48) != 2 ||
            read_u32(events, 40) != read_u64(before, 88) || read_u32(events, 40) != read_u32(legacy, 72) ||
            read_u64(before, 56) + 2 != read_u64(before, 88)) return fail("Mach task and host page event agreement");
        vm.purge_volatile_memory();
        vm.purge_volatile_memory();
        const auto after = statistics(219, 4, 24);
        const auto after32 = statistics(216, 2, 15);
        if (after.size() != 136 || after32.size() != 100 || read_u32(after, 128) || read_u32(after32, 88) ||
            read_u64(after, 120) != 2 || read_u32(after32, 92) != 2 || read_u32(after, 44) != 1 ||
            read_u64(after, 88) != read_u64(before, 88) || sibling.volatile_page_count() != 2) {
            return fail("purges are cumulative, volatile page count and active residency decrease");
        }
    }

    // 6. task_set_special_port (3410) + task_get_special_port (3409)
    {
        const auto custom = mach.allocate_port(kMachPortRightReceive);
        if (!custom) return fail("alloc custom");
        std::array<std::byte, 28> body{}; // 52 - 24 = 28 bytes
        write_u32(body, 0U, 1U);          // descriptor_count = 1
        write_u32(body, 4U, custom.value);
        body[14] = std::byte{kMachMsgTypeCopySend};
        body[20] = std::byte{1};          // NDR at offset 40 (body+16 -> +4 = 20)
        write_u32(body, 24U, 10U);        // TASK_DEBUG_CONTROL_PORT = 10
        const auto rs = mig_rpc(vm, host, mach, reply_port, task_port, 3410U, body, true, 64U);
        if (rs.size() != 36U || read_u32(rs, 32U) != 0U) return fail("task_set_special_port");

        std::array<std::byte, 12> gbody{};
        gbody[4] = std::byte{1};
        write_u32(gbody, 8U, 10U);
        const auto rg = mig_rpc(vm, host, mach, reply_port, task_port, 3409U, gbody, false, 64U);
        if (rg.size() != 40U || read_u32(rg, 28U) != custom.value) return fail("task_get_special_port roundtrip");
    }

    return 0;
}
