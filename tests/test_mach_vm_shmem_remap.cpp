#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_mach_vm_shmem_remap failed: " << msg << '\n';
    return 1;
}

void write_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

void write_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

std::uint32_t read_u32(std::span<const std::byte> b, std::size_t o) {
    std::uint32_t v = 0U;
    for (std::size_t i = 0; i < 4U; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

std::uint64_t read_u64(std::span<const std::byte> b, std::size_t o) {
    std::uint64_t v = 0U;
    for (std::size_t i = 0; i < 8U; ++i) v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

std::uint32_t send_mig(
    GuestAddressSpace& vm,
    MachContext& ctx,
    std::uint64_t msg_addr,
    std::vector<std::byte> req,
    std::vector<std::byte>& reply_out) {
    const std::uint32_t reply_port = ctx.allocate_reply_port().value_or(0U);
    if (reply_port == 0U) return 999U;
    write_u32(req, 4U, static_cast<std::uint32_t>(req.size()));
    write_u32(req, 8U, ctx.task_self_port());
    write_u32(req, 12U, reply_port);
    if (!vm.write(msg_addr, req)) return 998U;

    CpuState st{};
    st.x[0] = msg_addr;
    st.x[1] = 3U; // MACH_SEND_MSG | MACH_RCV_MSG
    st.x[2] = req.size();
    constexpr std::size_t capacity = 512; // task_purgable_info alone is 308 bytes, before the trailer.
    st.x[3] = capacity;
    st.x[4] = reply_port;
    st.x[5] = 0U;
    st.x[6] = 0U;
    st.x[16] = static_cast<std::uint64_t>(kMachTrapMessage);
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto r = dispatch_mach_trap(st, vm, exec, ctx);
    if (!r || st.x[0] != 0U) return static_cast<std::uint32_t>(st.x[0] ? st.x[0] : 997U);

    reply_out.assign(capacity, std::byte{0});
    if (!vm.read(msg_addr, reply_out)) return 996U;
    const std::uint32_t rsize = read_u32(reply_out, 4U);
    if (rsize > reply_out.size()) return 995U;
    reply_out.resize(rsize);
    return 0U;
}

} // namespace

int main() {
    GuestAddressSpace vm;
    MachContext ctx;
    constexpr std::uint64_t kMsgBuf = 0x100000000ULL;
    constexpr std::uint64_t kSrcBuf = 0x100100000ULL;
    constexpr std::uint64_t kPage = GuestAddressSpace::kPageSize;
    if (!vm.map(kMsgBuf, kPage, Protection::read | Protection::write)) return fail("map msg");
    if (!vm.map(kSrcBuf, 2U * kPage, Protection::read | Protection::write)) return fail("map src");

    // Seed source buffer across two 16 KiB pages.
    std::array<std::byte, 4> seed0{std::byte{0xde}, std::byte{0xad}, std::byte{0xbe}, std::byte{0xef}};
    std::array<std::byte, 4> seed1{std::byte{0xca}, std::byte{0xfe}, std::byte{0xba}, std::byte{0xbe}};
    if (!vm.write(kSrcBuf + 16U, seed0) || !vm.write(kSrcBuf + kPage + 32U, seed1)) return fail("write seeds");

    const auto fill_ndr = [](std::span<std::byte> dst, std::size_t off) {
        dst[off + 4U] = std::byte{1}; // NDR little-endian
    };

    // 1. mach_make_memory_entry_64 (4817) on existing guest memory (xpc_shmem_create path!)
    std::uint32_t entry_port = 0U;
    {
        std::vector<std::byte> req(68U, std::byte{0});
        write_u32(req, 0U, 0x80001513U); // COMPLEX | COPY_SEND | MAKE_SEND_ONCE
        write_u32(req, 20U, 4817U);      // mach_make_memory_entry_64
        write_u32(req, 24U, 1U);         // 1 port descriptor (parent_entry = 0)
        req[38U] = std::byte{kMachMsgTypeCopySend};
        fill_ndr(req, 40U);
        write_u64(req, 48U, 2U * kPage);
        write_u64(req, 56U, kSrcBuf);
        write_u32(req, 64U, 0x00400043U); // VM_PROT_READ|WRITE | MAP_MEM_USE_DATA_ADDR | MAP_MEM_VM_SHARE
        std::vector<std::byte> rep;
        if (send_mig(vm, ctx, kMsgBuf, std::move(req), rep) != 0U || rep.size() != 56U) {
            return fail("mach_make_memory_entry_64 failed");
        }
        entry_port = read_u32(rep, 28U);
        const std::uint64_t out_sz = read_u64(rep, 48U);
        if (entry_port == 0U || out_sz != 2U * kPage) return fail("memory entry bad port/size");
    }

    // 2. mach_vm_map (4811) with VM_PROT_IS_MASK (0x43) and copy==0 (live shared view!)
    std::uint64_t shared_view = 0U;
    {
        std::vector<std::byte> req(100U, std::byte{0});
        write_u32(req, 0U, 0x80001513U);
        write_u32(req, 20U, 4811U); // mach_vm_map
        write_u32(req, 24U, 1U);
        write_u32(req, 28U, entry_port);
        req[38U] = std::byte{kMachMsgTypeCopySend};
        fill_ndr(req, 40U);
        write_u64(req, 48U, 0ULL);      // address
        write_u64(req, 56U, 2U * kPage); // size
        write_u64(req, 64U, 0ULL);      // mask
        write_u32(req, 72U, 1U);        // VM_FLAGS_ANYWHERE
        write_u64(req, 76U, 0ULL);      // offset
        write_u32(req, 84U, 0U);        // copy = FALSE
        write_u32(req, 88U, 0x43U);     // RW | VM_PROT_IS_MASK
        write_u32(req, 92U, 0x43U);     // RW | VM_PROT_IS_MASK
        write_u32(req, 96U, 2U);        // VM_INHERIT_NONE
        std::vector<std::byte> rep;
        write_u32(req, 72, kMachVmFlagsAnywhere | kMachVmFlagsPurgable);
        if (send_mig(vm, ctx, kMsgBuf, req, rep) || rep.size() != 36 || read_u32(rep, 32) != kMachKernInvalidArgument) {
            return fail("shared entry cannot become purgeable");
        }
        write_u32(req, 72, kMachVmFlagsAnywhere);
        if (send_mig(vm, ctx, kMsgBuf, std::move(req), rep) != 0U || rep.size() != 44U || read_u32(rep, 32U) != 0U) {
            return fail("mach_vm_map shared VM_PROT_IS_MASK failed");
        }
        shared_view = read_u64(rep, 36U);
        if (shared_view == 0U || shared_view == kSrcBuf) return fail("shared_view bad addr");

        // Verify live coherence both ways!
        std::array<std::byte, 4> rd{};
        if (!vm.read(shared_view + 16U, rd) || rd != seed0) return fail("shared_view missing seed0");
        std::array<std::byte, 4> mutated{std::byte{0x12}, std::byte{0x34}, std::byte{0x56}, std::byte{0x78}};
        if (!vm.write(shared_view + 16U, mutated)) return fail("write shared_view");
        if (!vm.read(kSrcBuf + 16U, rd) || rd != mutated) return fail("src didn't observe shared_view write");
    }

    // 3. mach_make_memory_entry_64 sub-entry (parent_entry = entry_port, offset = kPage)
    {
        std::vector<std::byte> req(68U, std::byte{0});
        write_u32(req, 0U, 0x80001513U);
        write_u32(req, 20U, 4817U);
        write_u32(req, 24U, 1U);
        write_u32(req, 28U, entry_port);
        req[38U] = std::byte{kMachMsgTypeCopySend};
        fill_ndr(req, 40U);
        write_u64(req, 48U, kPage);
        write_u64(req, 56U, kPage); // page 1 offset
        write_u32(req, 64U, kMachVmProtRead | kMachVmProtWrite);
        std::vector<std::byte> rep;
        if (send_mig(vm, ctx, kMsgBuf, std::move(req), rep) != 0U || rep.size() != 56U) {
            return fail("sub-entry make_memory_entry failed");
        }
        const std::uint32_t sub_port = read_u32(rep, 28U);
        if (sub_port == 0U) return fail("sub_port == 0");

        // Map sub-entry with copy==0 and check it aliases page 1!
        std::vector<std::byte> mreq(100U, std::byte{0});
        write_u32(mreq, 0U, 0x80001513U);
        write_u32(mreq, 20U, 4811U);
        write_u32(mreq, 24U, 1U);
        write_u32(mreq, 28U, sub_port);
        mreq[38U] = std::byte{kMachMsgTypeCopySend};
        fill_ndr(mreq, 40U);
        write_u64(mreq, 56U, kPage);
        write_u32(mreq, 72U, 1U); // ANYWHERE
        write_u32(mreq, 88U, 3U);
        write_u32(mreq, 92U, 3U);
        write_u32(mreq, 96U, 1U);
        std::vector<std::byte> mrep;
        if (send_mig(vm, ctx, kMsgBuf, std::move(mreq), mrep) != 0U || read_u32(mrep, 32U) != 0U) {
            return fail("map sub_port failed");
        }
        const std::uint64_t sub_view = read_u64(mrep, 36U);
        std::array<std::byte, 4> rd{};
        if (!vm.read(sub_view + 32U, rd) || rd != seed1) return fail("sub_view missing page 1 seed1");

        // Also map sub-entry with copy==1 (isolated snapshot!)
        mreq.assign(100U, std::byte{0});
        write_u32(mreq, 0U, 0x80001513U);
        write_u32(mreq, 20U, 4811U);
        write_u32(mreq, 24U, 1U);
        write_u32(mreq, 28U, sub_port);
        mreq[38U] = std::byte{kMachMsgTypeCopySend};
        fill_ndr(mreq, 40U);
        write_u64(mreq, 56U, kPage);
        write_u32(mreq, 72U, 1U);
        write_u32(mreq, 84U, 1U); // copy = TRUE
        write_u32(mreq, 88U, 3U);
        write_u32(mreq, 92U, 3U);
        write_u32(mreq, 96U, 1U);
        if (send_mig(vm, ctx, kMsgBuf, std::move(mreq), mrep) != 0U || read_u32(mrep, 32U) != 0U) {
            return fail("map sub_port copy=1 failed");
        }
        const std::uint64_t copy_view = read_u64(mrep, 36U);
        std::array<std::byte, 4> iso{std::byte{0x99}, std::byte{0x88}, std::byte{0x77}, std::byte{0x66}};
        if (!vm.write(copy_view + 32U, iso)) return fail("write copy_view");
        if (!vm.read(sub_view + 32U, rd) || rd != seed1) return fail("copy=1 mutated shared backing");
    }

    // 4. mach_vm_remap (4813): mirrored circular ring buffer (copy==0, VM_FLAGS_OVERWRITE)
    {
        constexpr std::uint64_t kRing = 0x100400000ULL;
        if (!vm.map(kRing, 2U * kPage, Protection::read | Protection::write)) return fail("map ring");

        std::vector<std::byte> req(92U, std::byte{0});
        write_u32(req, 0U, 0x80001513U);
        write_u32(req, 20U, 4813U); // mach_vm_remap
        write_u32(req, 24U, 1U);
        write_u32(req, 28U, ctx.task_self_port());
        req[38U] = std::byte{kMachMsgTypeCopySend};
        fill_ndr(req, 40U);
        write_u64(req, 48U, kRing + kPage); // overwrite second half with alias of first half!
        write_u64(req, 56U, kPage);
        write_u64(req, 64U, 0ULL);
        write_u32(req, 72U, 0x4000U);       // VM_FLAGS_OVERWRITE
        write_u64(req, 76U, kRing);         // source = first half
        write_u32(req, 84U, 0U);            // copy = FALSE (shared alias)
        write_u32(req, 88U, 0U);            // VM_INHERIT_SHARE
        std::vector<std::byte> rep;
        if (send_mig(vm, ctx, kMsgBuf, std::move(req), rep) != 0U || rep.size() != 52U ||
            read_u32(rep, 32U) != 0U || read_u64(rep, 36U) != kRing + kPage) {
            return fail("mach_vm_remap ring buffer failed");
        }
        // Write 8 bytes straddling the wrap boundary [kRing + kPage - 4 .. kRing + kPage + 4)
        std::array<std::byte, 8> wrap{
            std::byte{'W'}, std::byte{'R'}, std::byte{'A'}, std::byte{'P'},
            std::byte{'1'}, std::byte{'2'}, std::byte{'3'}, std::byte{'4'}};
        if (!vm.write(kRing + kPage - 4U, wrap)) return fail("write wrap");
        std::array<std::byte, 4> head{};
        if (!vm.read(kRing, head) ||
            std::memcmp(head.data(), "1234", 4U) != 0) {
            return fail("mirrored ring wrap did not reflect at offset 0");
        }
    }

    // 5. mach_vm_purgable_control MIG (4818)
    {
        // Map a purgable region via mach_vm_map MIG (flags = ANYWHERE | PURGABLE = 3)
        std::vector<std::byte> req(100U, std::byte{0});
        write_u32(req, 0U, 0x80001513U);
        write_u32(req, 20U, 4811U);
        write_u32(req, 24U, 1U);
        write_u32(req, 28U, 0U);
        req[38U] = std::byte{kMachMsgTypeCopySend};
        fill_ndr(req, 40U);
        write_u64(req, 56U, 4 * kPage);
        write_u32(req, 72U, 3U); // ANYWHERE | PURGABLE
        write_u32(req, 88U, 3U);
        write_u32(req, 92U, 3U);
        write_u32(req, 96U, 1U);
        std::vector<std::byte> rep;
        if (send_mig(vm, ctx, kMsgBuf, std::move(req), rep) != 0U || read_u32(rep, 32U) != 0U) {
            return fail("map purgable failed");
        }
        const std::uint64_t purg_addr = read_u64(rep, 36U);

        const auto mig = [&](std::uint64_t address, std::uint32_t control, std::uint32_t input,
                             std::uint32_t output, std::uint32_t status = kMachKernSuccess) {
            std::vector<std::byte> msg(48);
            write_u32(msg, 0, 0x1513);
            write_u32(msg, 20, 4818);
            fill_ndr(msg, 24);
            write_u64(msg, 32, address);
            write_u32(msg, 40, control);
            write_u32(msg, 44, input);
            return !send_mig(vm, ctx, kMsgBuf, std::move(msg), rep) && rep.size() == (status ? 36U : 40U) &&
                read_u32(rep, 20) == 4918 && read_u32(rep, 32) == status && (status || read_u32(rep, 36) == output);
        };
        const auto queue = [&](std::size_t slot, std::uint64_t count, std::uint64_t bytes) {
            std::vector<std::byte> msg(24);
            write_u32(msg, 0, 0x1513);
            write_u32(msg, 20, 3438);
            if (send_mig(vm, ctx, kMsgBuf, std::move(msg), rep) || rep.size() != 308 ||
                read_u32(rep, 20) != 3538 || read_u32(rep, 32)) return false;
            for (std::size_t i = 0; i < 17; ++i) {
                if (read_u64(rep, 36 + 16 * i) != (i == slot ? count : 0) ||
                    read_u64(rep, 44 + 16 * i) != (i == slot ? bytes : 0)) return false;
            }
            return true;
        };
        const auto trap = [&](std::uint64_t address, std::uint32_t control, std::uint64_t ptr, std::uint32_t task) {
            CpuState st{};
            st.x[0] = task;
            st.x[1] = address;
            st.x[2] = control;
            st.x[3] = ptr;
            st.x[16] = static_cast<std::uint64_t>(kMachTrapVmPurgableControl);
            const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
            return dispatch_mach_trap(st, vm, exec, ctx) ? st.x[0] : UINT64_MAX;
        };
        const auto fast = [&](std::uint64_t address, std::uint32_t control, std::uint32_t input,
                              std::uint32_t output, std::uint32_t status = kMachKernSuccess) {
            std::array<std::byte, 4> bytes{};
            write_u32(bytes, 0, input);
            constexpr auto ptr = kMsgBuf + 1024;
            return vm.write(ptr, bytes) && trap(address, control, ptr, ctx.task_self_port()) == status &&
                vm.read(ptr, bytes) && read_u32(bytes, 0) == (status ? input : output);
        };

        const auto last = purg_addr + 3 * kPage;
        constexpr auto rw = Protection::read | Protection::write;
        if (!vm.write(purg_addr, seed0) || !vm.write(last, seed1) ||
            !vm.protect_range(purg_addr + kPage, kPage, Protection::read) ||
            !mig(purg_addr + 11, 0, 0x10311, 0) || !fast(last, 1, UINT32_MAX, 1) || !queue(3, 1, 2 * kPage)) {
            return fail("FIFO group counts one split object, only resident bytes; GET strips input flags");
        }
        if (!mig(purg_addr + kPage, 1, 0, 1) || !fast(purg_addr + kPage, 0, 2, 0, kMachKernProtectionFailure) ||
            !mig(last, 0, 3, 0, kMachKernInvalidArgument) || !fast(last, 0, 4, 0, kMachKernInvalidArgument) ||
            !mig(last, 0, 0x800, 0, kMachKernInvalidArgument) || !fast(last, 3, 1, 0, kMachKernInvalidArgument) ||
            !mig(last, 4, 1, 0, kMachKernInvalidArgument) || !fast(0, 1, 0, 0, kMachKernInvalidAddress) ||
            !mig(shared_view, 1, 0, 0, kMachKernInvalidArgument) || !queue(3, 1, 2 * kPage)) {
            return fail("invalid controls, reserved bits, DENY and unwritable target leave queue intact");
        }
        if (!fast(last, 0, 0x741, 1) || !queue(16, 1, 2 * kPage) || !mig(last, 0, 0x761, 1) ||
            !queue(8, 1, 2 * kPage)) return fail("LIFO group 7 and obsolete queue migration");

        auto child = vm.clone();
        child.purge_volatile_memory();
        PurgeableState previous{};
        std::array<std::byte, 4> rd{}, zeros{};
        if (!child.purgeable_control(last, std::nullopt, previous) || previous != PurgeableState::empty ||
            !child.read(last, rd) || rd != zeros || child.resident_bytes() + 2 * kPage != vm.resident_bytes() ||
            !vm.read(last, rd) || rd != seed1 || !queue(8, 1, 2 * kPage)) return fail("fork purge isolation");

        if (!vm.unmap_range(purg_addr + 2 * kPage, kPage) || !vm.map(purg_addr + 2 * kPage, kPage, rw) ||
            !vm.write(purg_addr + 2 * kPage, seed0) || !queue(8, 1, 2 * kPage)) return fail("replace middle page");
        if (trap(0, 2, 0, ctx.task_self_port()) != kMachKernMemoryError ||
            trap(last, 0, kMsgBuf, 0) != kMachSendInvalidDest || !queue(8, 1, 2 * kPage)) return fail("trap copyin");
        const auto peak = vm.peak_resident_bytes();
        if (!fast(0, 2, 0xabcdef, 0xabcdef) || !queue(0, 0, 0) || !mig(last, 1, 0, 2) ||
            vm.page_status(last).resident || vm.peak_resident_bytes() != peak ||
            !vm.read(purg_addr, rd) || rd != zeros || !vm.read(last, rd) || rd != zeros ||
            !vm.read(purg_addr + 2 * kPage, rd) || rd != seed0) return fail("purge-all preserves replacement and peak");
        if (!mig(last, 0, 1, 2) || !fast(purg_addr, 1, 0, 2) || !queue(0, 0, 0) || !fast(last, 0, 0, 2) ||
            !vm.write(last, seed1) || !mig(0, 2, 17, 17) || !vm.read(last, rd) || rd != seed1) {
            return fail("EMPTY remains until NONVOLATILE, which survives purge-all");
        }
        // Read-only state pointer: XNU performs SET after copyin and before the failed copyout.
        std::array<std::byte, 4> state{};
        write_u32(state, 0, 1);
        if (!vm.load_bytes(purg_addr + kPage, state) || trap(last, 0, purg_addr + kPage, ctx.task_self_port()) != kMachKernMemoryError ||
            !queue(0, 1, 2 * kPage) || !mig(purg_addr, 0, 2, 1) || vm.page_status(last).resident ||
            !fast(last, 0, 0x1000, 2) || !vm.write(last, seed1) || !fast(last, 0, 1, 0) ||
            !mig(last, 1, 0, 2) || vm.page_status(last).resident) return fail("copyout order, explicit EMPTY, sticky DEBUG_EMPTY");
        if (!vm.unmap_range(purg_addr, 4 * kPage) || !vm.map(purg_addr, kPage, rw) ||
            !mig(purg_addr, 1, 0, 0, kMachKernInvalidArgument)) return fail("replacement does not inherit purgeability");

        // A sparse executable object allocated by the fast mach_vm_map path.
        CpuState st{};
        st.x[0] = ctx.task_self_port();
        st.x[1] = kMsgBuf + 2048;
        st.x[2] = 1ULL << 36;
        st.x[4] = kMachVmFlagsAnywhere | kMachVmFlagsPurgable;
        st.x[5] = 7;
        st.x[16] = static_cast<std::uint64_t>(kMachTrapVmMap);
        const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
        std::array<std::byte, 8> mapped{};
        if (!dispatch_mach_trap(st, vm, exec, ctx) || st.x[0] || !vm.read(kMsgBuf + 2048, mapped)) return fail("fast VM map");
        const auto base = read_u64(mapped, 0);
        const auto end = base + (1ULL << 36) - kPage;
        if (!vm.write(end, seed0) || !mig(base, 0, 1, 0) || !queue(0, 1, kPage)) return fail("sparse executable setup");
        const auto gen = vm.code_generation();
        if (!fast(end, 0, 2, 1) || vm.code_generation() == gen || !vm.fetch_code(end, rd) || rd != zeros ||
            !fast(end, 0, 0, 2) || !vm.write(end, seed1)) return fail("discard executable bytes invalidates translations");
        const auto live = vm.code_generation();
        if (!mig(base, 0, 0x2001, 0) || vm.code_generation() == live || vm.read(end, rd) || vm.write(end, seed0) ||
            vm.fetch_code(end, rd) || !vm.probe_mapped(end, kPage) || !fast(end, 0, 0, 1) ||
            !vm.fetch_code(end, rd) || rd != seed1 || !fast(end, 0, 1, 0) || !mig(0, 2, 0, 0) ||
            vm.read(end, rd) || !fast(end, 0, 0, 2) || !vm.read(end, rd) || rd != zeros) return fail("sticky DEBUG_FAULT");
        if (!mig(end, 0, 1, 0) || !vm.unmap_range(base, 1ULL << 36) || !queue(0, 0, 0)) return fail("unmap retires queue entry");
    }

    return 0;
}
