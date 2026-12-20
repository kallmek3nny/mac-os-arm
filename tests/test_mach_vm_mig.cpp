#include "macosarm/address_space.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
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

void write_u32_le(std::span<std::byte> b, std::size_t off, std::uint32_t v) {
    b[off + 0U] = static_cast<std::byte>(v & 0xffU);
    b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    b[off + 2U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    b[off + 3U] = static_cast<std::byte>((v >> 24U) & 0xffU);
}

void write_u64_le(std::span<std::byte> b, std::size_t off, std::uint64_t v) {
    write_u32_le(b, off, static_cast<std::uint32_t>(v & 0xffffffffULL));
    write_u32_le(b, off + 4U, static_cast<std::uint32_t>(v >> 32U));
}

std::uint32_t read_u32_le(std::span<const std::byte> b, std::size_t off) {
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 0U])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 1U])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 2U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 3U])) << 24U);
}

std::uint64_t read_u64_le(std::span<const std::byte> b, std::size_t off) {
    return static_cast<std::uint64_t>(read_u32_le(b, off)) |
           (static_cast<std::uint64_t>(read_u32_le(b, off + 4U)) << 32U);
}

constexpr std::array<std::byte, 8> kNdr{
    std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
    std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0},
};

std::vector<std::byte> call_task_mig(
    GuestAddressSpace& vm,
    MachContext& mach,
    std::uint32_t reply_port,
    std::vector<std::byte> req,
    std::size_t max_reply_size = 256U) {
    constexpr std::uint64_t kMsgAddr = 0x200000ULL;
    const bool complex = (read_u32_le(req, 0U) & 0x80000000U) != 0U;
    write_u32_le(req, 0U, (complex ? 0x80000000U : 0U) | 0x1513U);
    write_u32_le(req, 4U, static_cast<std::uint32_t>(req.size()));
    write_u32_le(req, 8U, mach.task_self_port());
    write_u32_le(req, 12U, reply_port);
    expect(static_cast<bool>(vm.write(kMsgAddr, req)), "write MIG request");

    CpuState st{};
    st.x[0] = kMsgAddr;
    st.x[1] = 0x3U; // MACH_SEND_MSG | MACH_RCV_MSG
    st.x[2] = req.size();
    st.x[3] = max_reply_size;
    st.x[4] = reply_port;
    st.x[5] = 0U;
    st.x[6] = 0U;
    st.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(-31)); // mach_msg_trap
    const ExecutionResult exec{StopReason::supervisor_call, 1, 0x80U, VmError::none};
    const auto r = dispatch_mach_trap(st, vm, exec, mach);
    expect(static_cast<bool>(r) && st.x[0] == 0U, "mach_msg_trap MIG call succeeded");

    std::vector<std::byte> out(max_reply_size, std::byte{0});
    expect(static_cast<bool>(vm.read(kMsgAddr, out)), "read MIG reply");
    const std::size_t sz = read_u32_le(out, 4U);
    if (sz <= out.size()) out.resize(sz);
    return out;
}

void test_mach_vm_mig_suite() {
    GuestAddressSpace vm;
    MachContext mach;
    const auto rep = mach.allocate_reply_port();
    expect(rep.has_value(), "allocate reply port");
    if (!rep) return;

    // Map MIG staging buffer at 0x200000, RW data region at 0x300000 (2 pages), RO region at 0x400000 (1 page),
    // and NONE region at 0x500000 (1 page).
    expect(static_cast<bool>(vm.map(0x200000ULL, 0x4000ULL, Protection::read | Protection::write)), "map staging");
    expect(static_cast<bool>(vm.map(0x300000ULL, 0x8000ULL, Protection::read | Protection::write)), "map RW 2 pages");
    expect(static_cast<bool>(vm.map(0x400000ULL, 0x4000ULL, Protection::read | Protection::write)), "map RO init");
    expect(static_cast<bool>(vm.map(0x500000ULL, 0x4000ULL, Protection::none)), "map PROT_NONE");

    const char seed[] = "MACH_VM_MIG_TEST_BYTES_43";
    expect(static_cast<bool>(vm.write(0x300000ULL, std::as_bytes(std::span{seed, 25U}))), "seed RW page 0");
    expect(static_cast<bool>(vm.write(0x400000ULL, std::as_bytes(std::span{seed, 25U}))), "seed RO page");
    expect(static_cast<bool>(vm.protect(0x400000ULL, 0x4000ULL, Protection::read)), "protect RO");

    // 1. mach_vm_behavior_set (4810) -> VM_BEHAVIOR_RANDOM (1) on 0x300000
    {
        std::vector<std::byte> req(52U, std::byte{0});
        write_u32_le(req, 20U, 4810U);
        std::copy(kNdr.begin(), kNdr.end(), req.begin() + 24);
        write_u64_le(req, 32U, 0x300000ULL);
        write_u64_le(req, 40U, 0x8000ULL);
        write_u32_le(req, 48U, 1U); // VM_BEHAVIOR_RANDOM
        const auto r = call_task_mig(vm, mach, *rep, std::move(req));
        expect(r.size() == 36U && read_u32_le(r, 20U) == 4910U && read_u32_le(r, 32U) == 0U,
               "mach_vm_behavior_set succeeded");
    }

    // 2. mach_vm_region (4816) VM_REGION_BASIC_INFO_64 (flavor=9) on 0x300100
    {
        std::vector<std::byte> req(48U, std::byte{0});
        write_u32_le(req, 20U, 4816U);
        std::copy(kNdr.begin(), kNdr.end(), req.begin() + 24);
        write_u64_le(req, 32U, 0x300100ULL);
        write_u32_le(req, 40U, 9U); // VM_REGION_BASIC_INFO_64
        write_u32_le(req, 44U, 9U);
        const auto r = call_task_mig(vm, mach, *rep, std::move(req));
        expect(r.size() == 68U + 36U && (read_u32_le(r, 0U) & 0x80000000U) != 0U &&
               read_u32_le(r, 20U) == 4916U && read_u32_le(r, 24U) == 1U &&
               r[38] == std::byte{0x11} && r[39] == std::byte{0x00} &&
               read_u64_le(r, 48U) == 0x300000ULL && read_u64_le(r, 56U) == 0x8000ULL &&
               read_u32_le(r, 64U) == 9U &&
               read_u32_le(r, 68U) == 3U &&  // VM_PROT_READ | VM_PROT_WRITE
               read_u32_le(r, 96U) == 1U,    // behavior == RANDOM
               "mach_vm_region BASIC_INFO_64 exact");
    }

    // 3. mach_vm_region_recurse (4815) on 0x300000 -> 1 resident dirty page, 19 words
    {
        std::vector<std::byte> req(48U, std::byte{0});
        write_u32_le(req, 20U, 4815U);
        std::copy(kNdr.begin(), kNdr.end(), req.begin() + 24);
        write_u64_le(req, 32U, 0x300000ULL);
        write_u32_le(req, 40U, 0U);
        write_u32_le(req, 44U, 19U); // VM_REGION_SUBMAP_INFO_COUNT_64
        const auto r = call_task_mig(vm, mach, *rep, std::move(req));
        expect(r.size() == 60U + 76U && read_u32_le(r, 20U) == 4915U &&
               read_u32_le(r, 32U) == 0U && read_u64_le(r, 36U) == 0x300000ULL &&
               read_u64_le(r, 44U) == 0x8000ULL && read_u32_le(r, 56U) == 19U &&
               read_u32_le(r, 60U + 24U) == 1U && // 1 resident page
               read_u32_le(r, 60U + 36U) == 1U,   // 1 dirty page
               "mach_vm_region_recurse SUBMAP_INFO_64 exact");
    }

    // 4. mach_vm_read_overwrite (4808): valid + unmapped (KERN_INVALID_ADDRESS) + PROT_NONE (KERN_PROTECTION_FAILURE)
    {
        std::vector<std::byte> req(56U, std::byte{0});
        write_u32_le(req, 20U, 4808U);
        std::copy(kNdr.begin(), kNdr.end(), req.begin() + 24);
        write_u64_le(req, 32U, 0x300000ULL);
        write_u64_le(req, 40U, 25U);
        write_u64_le(req, 48U, 0x301000ULL);
        const auto r = call_task_mig(vm, mach, *rep, std::move(req));
        expect(r.size() == 44U && read_u32_le(r, 32U) == 0U && read_u64_le(r, 36U) == 25U,
               "mach_vm_read_overwrite succeeded with outsize=25");
        std::array<char, 25> got{};
        expect(static_cast<bool>(vm.read(0x301000ULL, std::as_writable_bytes(std::span{got}))) &&
               std::memcmp(got.data(), seed, 25U) == 0,
               "mach_vm_read_overwrite bytes match");

        std::vector<std::byte> bad(56U, std::byte{0});
        write_u32_le(bad, 20U, 4808U);
        std::copy(kNdr.begin(), kNdr.end(), bad.begin() + 24);
        write_u64_le(bad, 32U, 0x999000ULL); // unmapped
        write_u64_le(bad, 40U, 8U);
        write_u64_le(bad, 48U, 0x301000ULL);
        const auto rb = call_task_mig(vm, mach, *rep, std::move(bad));
        expect(read_u32_le(rb, 32U) == kMachKernInvalidAddress, "mach_vm_read_overwrite unmapped -> KERN_INVALID_ADDRESS");

        std::vector<std::byte> noprot(56U, std::byte{0});
        write_u32_le(noprot, 20U, 4808U);
        std::copy(kNdr.begin(), kNdr.end(), noprot.begin() + 24);
        write_u64_le(noprot, 32U, 0x500000ULL); // PROT_NONE
        write_u64_le(noprot, 40U, 8U);
        write_u64_le(noprot, 48U, 0x301000ULL);
        const auto rp = call_task_mig(vm, mach, *rep, std::move(noprot));
        expect(read_u32_le(rp, 32U) == kMachKernProtectionFailure,
               "mach_vm_read_overwrite PROT_NONE -> KERN_PROTECTION_FAILURE");
    }

    // 5. mach_vm_read (4804) -> complex 56-byte OOL reply mapped into guest VM
    {
        std::vector<std::byte> req(48U, std::byte{0});
        write_u32_le(req, 20U, 4804U);
        std::copy(kNdr.begin(), kNdr.end(), req.begin() + 24);
        write_u64_le(req, 32U, 0x300000ULL);
        write_u64_le(req, 40U, 25U);
        const auto r = call_task_mig(vm, mach, *rep, std::move(req));
        expect(r.size() == 56U && (read_u32_le(r, 0U) & 0x80000000U) != 0U &&
               read_u32_le(r, 20U) == 4904U && read_u32_le(r, 24U) == 1U &&
               r[39] == std::byte{1} && read_u32_le(r, 40U) == 25U && read_u32_le(r, 52U) == 25U,
               "mach_vm_read OOL complex reply layout exact");
        const std::uint64_t ool_addr = read_u64_le(r, 28U);
        std::array<char, 25> got{};
        expect(ool_addr != 0U && static_cast<bool>(vm.read(ool_addr, std::as_writable_bytes(std::span{got}))) &&
               std::memcmp(got.data(), seed, 25U) == 0,
               "mach_vm_read OOL mapped bytes match");
    }

    // 6. mach_vm_write (4806) -> complex OOL request writing into RW + rejecting RO
    {
        const char upd[] = "WRITTEN_BY_MACH_VM_WRITE!";
        expect(static_cast<bool>(vm.write(0x201000ULL, std::as_bytes(std::span{upd, 25U}))), "stage OOL write src");
        auto make_write_req = [&](std::uint64_t dst) {
            std::vector<std::byte> req(64U, std::byte{0});
            write_u32_le(req, 0U, 0x80000000U); // complex
            write_u32_le(req, 20U, 4806U);
            write_u32_le(req, 24U, 1U);
            write_u64_le(req, 28U, 0x201000ULL);
            req[37] = std::byte{1};
            req[39] = std::byte{1}; // OOL descriptor
            write_u32_le(req, 40U, 25U);
            std::copy(kNdr.begin(), kNdr.end(), req.begin() + 44);
            write_u64_le(req, 52U, dst);
            write_u32_le(req, 60U, 25U);
            return req;
        };
        const auto rw_rep = call_task_mig(vm, mach, *rep, make_write_req(0x302000ULL));
        expect(read_u32_le(rw_rep, 32U) == 0U, "mach_vm_write RW succeeded");
        std::array<char, 25> got{};
        expect(static_cast<bool>(vm.read(0x302000ULL, std::as_writable_bytes(std::span{got}))) &&
               std::memcmp(got.data(), upd, 25U) == 0,
               "mach_vm_write updated target bytes");

        const auto ro_rep = call_task_mig(vm, mach, *rep, make_write_req(0x400000ULL));
        expect(read_u32_le(ro_rep, 32U) == kMachKernProtectionFailure,
               "mach_vm_write RO rejected with KERN_PROTECTION_FAILURE");
    }

    // 7. mach_vm_copy (4807), mach_vm_inherit (4803), mach_vm_msync (4809), mach_vm_page_range_query (4820)
    {
        std::vector<std::byte> cp(56U, std::byte{0});
        write_u32_le(cp, 20U, 4807U);
        std::copy(kNdr.begin(), kNdr.end(), cp.begin() + 24);
        write_u64_le(cp, 32U, 0x302000ULL);
        write_u64_le(cp, 40U, 25U);
        write_u64_le(cp, 48U, 0x303000ULL);
        const auto rc = call_task_mig(vm, mach, *rep, std::move(cp));
        expect(read_u32_le(rc, 32U) == 0U, "mach_vm_copy succeeded");

        std::vector<std::byte> inh(52U, std::byte{0});
        write_u32_le(inh, 20U, 4803U);
        std::copy(kNdr.begin(), kNdr.end(), inh.begin() + 24);
        write_u64_le(inh, 32U, 0x300000ULL);
        write_u64_le(inh, 40U, 0x8000ULL);
        write_u32_le(inh, 48U, 1U); // VM_INHERIT_COPY
        const auto ri = call_task_mig(vm, mach, *rep, std::move(inh));
        expect(read_u32_le(ri, 32U) == 0U, "mach_vm_inherit succeeded");

        std::vector<std::byte> ms(52U, std::byte{0});
        write_u32_le(ms, 20U, 4809U);
        std::copy(kNdr.begin(), kNdr.end(), ms.begin() + 24);
        write_u64_le(ms, 32U, 0x300000ULL);
        write_u64_le(ms, 40U, 0x8000ULL);
        write_u32_le(ms, 48U, 2U); // VM_SYNC_SYNCHRONOUS
        const auto rm = call_task_mig(vm, mach, *rep, std::move(ms));
        expect(read_u32_le(rm, 32U) == 0U, "mach_vm_msync succeeded");

        // Page 0 (0x300000) was written (resident|dirty); Page 1 (0x304000) untouched!
        std::vector<std::byte> pq(64U, std::byte{0});
        write_u32_le(pq, 20U, 4820U);
        std::copy(kNdr.begin(), kNdr.end(), pq.begin() + 24);
        write_u64_le(pq, 32U, 0x300000ULL);
        write_u64_le(pq, 40U, 0x8000ULL);
        write_u64_le(pq, 48U, 0x202000ULL);
        write_u64_le(pq, 56U, 2ULL);
        const auto rq = call_task_mig(vm, mach, *rep, std::move(pq));
        expect(rq.size() == 44U && read_u32_le(rq, 32U) == 0U && read_u64_le(rq, 36U) == 2ULL,
               "mach_vm_page_range_query succeeded");
        std::array<std::byte, 8> disp{};
        expect(static_cast<bool>(vm.read(0x202000ULL, disp)) &&
               (read_u32_le(disp, 0U) & 0x11U) == 0x11U && // PRESENT | DIRTY
               read_u32_le(disp, 4U) == 0U,                // untouched page 1
               "mach_vm_page_range_query dispositions match");
    }
}

} // namespace

int main() {
    test_mach_vm_mig_suite();
    if (g_failures != 0) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "mach vm MIG tests passed\n";
    return 0;
}
