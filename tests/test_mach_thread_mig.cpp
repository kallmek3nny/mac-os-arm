#include "macosarm/address_space.hpp"
#include "macosarm/guest_threads.hpp"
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
    std::cerr << "test_mach_thread_mig failed: " << msg << '\n';
    return 1;
}

void write_u32(std::span<std::byte> buf, std::size_t off, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) buf[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

void write_u64(std::span<std::byte> buf, std::size_t off, std::uint64_t v) {
    write_u32(buf, off, static_cast<std::uint32_t>(v & 0xffffffffULL));
    write_u32(buf, off + 4U, static_cast<std::uint32_t>(v >> 32U));
}

std::uint32_t read_u32(std::span<const std::byte> buf, std::size_t off) {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4U; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off + i])) << (i * 8U);
    }
    return v;
}

std::uint64_t read_u64(std::span<const std::byte> buf, std::size_t off) {
    return static_cast<std::uint64_t>(read_u32(buf, off)) |
           (static_cast<std::uint64_t>(read_u32(buf, off + 4U)) << 32U);
}

constexpr std::uint64_t kMsgBuf = 0x200000ULL;

std::vector<std::byte> send_mig(
    CpuState& caller, GuestAddressSpace& vm, MachContext& mach,
    std::uint32_t reply_port, std::uint32_t dest_port, std::uint32_t msg_id,
    std::span<const std::byte> payload, std::uint32_t recv_cap,
    const MachThreadIdentity* current_thread) {
    std::vector<std::byte> req(24U + payload.size(), std::byte{0});
    write_u32(req, 0U, (kMachMsgTypeMakeSendOnce << 8U) | kMachMsgTypeCopySend);
    write_u32(req, 4U, static_cast<std::uint32_t>(req.size()));
    write_u32(req, 8U, dest_port);
    write_u32(req, 12U, reply_port);
    write_u32(req, 20U, msg_id);
    if (!payload.empty()) std::copy(payload.begin(), payload.end(), req.begin() + 24);
    if (!vm.write(kMsgBuf, req)) return {};

    caller.x[0] = kMsgBuf;
    caller.x[1] = kMachSendMsg | kMachRcvMsg;
    caller.x[2] = req.size();
    caller.x[3] = recv_cap;
    caller.x[4] = reply_port;
    caller.x[5] = 0U;
    caller.x[6] = 0U;
    caller.x[16] = static_cast<std::uint64_t>(kMachTrapMessage);
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto res = dispatch_mach_trap(caller, vm, exec, mach, current_thread, nullptr, false);
    if (!res || caller.x[0] != 0U) return {};
    std::vector<std::byte> out(recv_cap, std::byte{0});
    if (!vm.read(kMsgBuf, out)) return {};
    const std::uint32_t sz = read_u32(out, 4U);
    if (sz > out.size()) return {};
    out.resize(sz);
    return out;
}

} // namespace

int main() {
    GuestAddressSpace vm;
    MachContext mach;
    if (!vm.map(kMsgBuf, 0x4000U, Protection::read | Protection::write)) return fail("map msgbuf");
    // Map a tiny valid code page so GuestThreadGroup::add_main / add_owned_worker accept initial PC.
    const std::uint64_t code_base = 0x300000ULL;
    if (!vm.map(code_base, 0x4000U, Protection::read | Protection::execute)) return fail("map code");
    std::array<std::byte, 4> nop{std::byte{0x1f}, std::byte{0x20}, std::byte{0x03}, std::byte{0xd5}};
    if (!vm.load_bytes(code_base, nop)) return fail("load nop");
    if (!vm.map(0x310000ULL, 0x4000U, Protection::read | Protection::write)) return fail("map main stack");

    GuestThreadGroup group(vm, mach, 1000000ULL);
    CpuState main_cpu{};
    main_cpu.pc = code_base;
    main_cpu.sp = 0x313000ULL;
    main_cpu.tpidrro_el0 = 0x311000ULL;
    if (!group.add_main(main_cpu)) return fail("add_main");

    CpuState worker_cpu{};
    worker_cpu.pc = code_base;
    worker_cpu.x[20] = 0x1122334455667788ULL;
    worker_cpu.vectors[8] = {0x0102030405060708ULL, 0x1112131415161718ULL};
    worker_cpu.fpsr = 0x12U;
    worker_cpu.fpcr = 0x34U;
    const auto added = group.add_owned_worker(worker_cpu, 0x4000U);
    if (!added) return fail("add_owned_worker");
    const auto* worker_ptr = group.find(added.thread_id);
    if (!worker_ptr) return fail("find worker");
    const std::uint32_t worker_port = worker_ptr->identity.thread_self_port;
    const auto main_id = mach.main_thread_identity();

    // Allocate a reply receive port.
    std::uint32_t reply_port = 0;
    {
        CpuState st{};
        st.x[0] = mach.task_self_port();
        st.x[1] = kMachPortRightReceive;
        st.x[2] = kMsgBuf + 0x2000U;
        st.x[16] = static_cast<std::uint64_t>(kMachTrapPortAllocate);
        const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
        if (!dispatch_mach_trap(st, vm, exec, mach, &main_id, nullptr, false) || st.x[0] != 0U) {
            return fail("allocate reply port");
        }
        std::array<std::byte, 4> pbytes{};
        if (!vm.read(kMsgBuf + 0x2000U, pbytes)) return fail("read reply port");
        reply_port = read_u32(pbytes, 0U);
    }

    // 1. task_threads (3402 -> reply 3502, complex OOL ports)
    {
        const auto rep = send_mig(main_cpu, vm, mach, reply_port, mach.task_self_port(), 3402U, {}, 128U, &main_id);
        if (rep.size() != 56U) return fail("task_threads reply size");
        if ((read_u32(rep, 0U) & kMachMsgBitsComplex) == 0U) return fail("task_threads not complex");
        if (read_u32(rep, 20U) != 3502U) return fail("task_threads reply id");
        if (read_u32(rep, 24U) != 1U) return fail("task_threads desc count");
        if (rep[38] != std::byte{kMachMsgTypeMoveSend} || rep[39] != std::byte{2}) return fail("task_threads desc type");
        const std::uint32_t cnt = read_u32(rep, 40U);
        if (cnt != 2U || read_u32(rep, 52U) != 2U) return fail("task_threads count");
        const std::uint64_t arr_addr = read_u64(rep, 28U);
        std::array<std::byte, 8> ports_raw{};
        if (!vm.read(arr_addr, ports_raw)) return fail("read OOL ports");
        const std::uint32_t p0 = read_u32(ports_raw, 0U);
        const std::uint32_t p1 = read_u32(ports_raw, 4U);
        if (p0 != main_id.thread_self_port || p1 != worker_port) return fail("task_threads port names");
        if (mach.deallocate_port(p0) != 0U || mach.deallocate_port(p1) != 0U) return fail("deallocate thread ports");
        if (!vm.unmap_range(arr_addr, GuestAddressSpace::kPageSize)) return fail("unmap OOL ports");
    }

    // 2. thread_suspend (3605) x2 + thread_info (3612) BASIC/IDENTIFIER/EXTENDED
    {
        const auto s1 = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3605U, {}, 64U, &main_id);
        const auto s2 = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3605U, {}, 64U, &main_id);
        if (s1.size() != 36U || read_u32(s1, 32U) != 0U || s2.size() != 36U || read_u32(s2, 32U) != 0U) {
            return fail("thread_suspend x2");
        }
        if (group.find(added.thread_id)->status != GuestThreadStatus::blocked) {
            return fail("suspended worker not blocked in scheduler");
        }

        // THREAD_BASIC_INFO (3)
        std::array<std::byte, 16> req{};
        req[4] = std::byte{1}; // NDR little-endian int_rep
        write_u32(req, 8U, 3U);
        write_u32(req, 12U, 10U);
        const auto bi = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3612U, req, 128U, &main_id);
        if (bi.size() != 80U || read_u32(bi, 32U) != 0U || read_u32(bi, 36U) != 10U) return fail("THREAD_BASIC_INFO");
        if (read_u32(bi, 40U + 24U) != 2U || read_u32(bi, 40U + 32U) != 2U) return fail("basic run_state/suspend_count");

        // THREAD_IDENTIFIER_INFO (4)
        write_u32(req, 8U, 4U);
        write_u32(req, 12U, 6U);
        const auto ii = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3612U, req, 128U, &main_id);
        if (ii.size() != 64U || read_u32(ii, 32U) != 0U || read_u64(ii, 40U) != added.thread_id) {
            return fail("THREAD_IDENTIFIER_INFO");
        }

        // THREAD_EXTENDED_INFO (5)
        write_u32(req, 8U, 5U);
        write_u32(req, 12U, 28U);
        const auto ei = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3612U, req, 200U, &main_id);
        if (ei.size() != 152U || read_u32(ei, 32U) != 0U || read_u32(ei, 40U + 24U) != 2U) {
            return fail("THREAD_EXTENDED_INFO");
        }
    }

    // 3. thread_get_state (3603) + thread_set_state (3604) for GPR + NEON + self-reject
    {
        std::array<std::byte, 16> req{};
        req[4] = std::byte{1};
        write_u32(req, 8U, 6U);   // ARM_THREAD_STATE64
        write_u32(req, 12U, 68U);
        const auto gs = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3603U, req, 512U, &main_id);
        if (gs.size() != 40U + 68U * 4U || read_u32(gs, 32U) != 0U) return fail("get_state GPR");
        if (read_u64(gs, 40U + 20U * 8U) != 0x1122334455667788ULL) return fail("get_state x20");

        // Modify x21 and call thread_set_state on worker
        std::vector<std::byte> set_req(16U + 68U * 4U, std::byte{0});
        set_req[4] = std::byte{1};
        write_u32(set_req, 8U, 6U);
        write_u32(set_req, 12U, 68U);
        std::copy(gs.begin() + 40, gs.end(), set_req.begin() + 16);
        write_u64(set_req, 16U + 21U * 8U, 0xCAFEBABEDEADBEEFULL);
        const auto ss = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3604U, set_req, 64U, &main_id);
        if (ss.size() != 36U || read_u32(ss, 32U) != 0U) return fail("set_state GPR");
        if (group.find(added.thread_id)->cpu.x[21] != 0xCAFEBABEDEADBEEFULL) return fail("worker x21 not updated");

        // Self set_state GPR -> KERN_INVALID_ARGUMENT (4)
        const auto self_ss = send_mig(main_cpu, vm, mach, reply_port, main_id.thread_self_port, 3604U, set_req, 64U, &main_id);
        if (self_ss.size() != 36U || read_u32(self_ss, 32U) != kMachKernInvalidArgument) {
            return fail("self set_state GPR did not reject");
        }

        // NEON get_state + set_state
        write_u32(req, 8U, 17U);   // ARM_NEON_STATE64
        write_u32(req, 12U, 132U);
        const auto ng = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3603U, req, 1024U, &main_id);
        if (ng.size() != 40U + 132U * 4U || read_u32(ng, 32U) != 0U) return fail("get_state NEON");
        if (read_u64(ng, 40U + 8U * 16U) != 0x0102030405060708ULL ||
            read_u64(ng, 40U + 8U * 16U + 8U) != 0x1112131415161718ULL) {
            return fail("get_state v8");
        }

        std::vector<std::byte> nset(16U + 132U * 4U, std::byte{0});
        nset[4] = std::byte{1};
        write_u32(nset, 8U, 17U);
        write_u32(nset, 12U, 132U);
        std::copy(ng.begin() + 40, ng.end(), nset.begin() + 16);
        write_u64(nset, 16U + 9U * 16U, 0xA1A2A3A4A5A6A7A8ULL);
        write_u64(nset, 16U + 9U * 16U + 8U, 0xB1B2B3B4B5B6B7B8ULL);
        const auto ns = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3604U, nset, 64U, &main_id);
        if (ns.size() != 36U || read_u32(ns, 32U) != 0U) return fail("set_state NEON");
        if (group.find(added.thread_id)->cpu.vectors[9].low != 0xA1A2A3A4A5A6A7A8ULL ||
            group.find(added.thread_id)->cpu.vectors[9].high != 0xB1B2B3B4B5B6B7B8ULL) {
            return fail("worker v9 not updated");
        }
    }

    // 4. thread_resume (3606) x2 -> runnable, 3rd resume -> KERN_FAILURE (5)
    {
        const auto r1 = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3606U, {}, 64U, &main_id);
        if (r1.size() != 36U || read_u32(r1, 32U) != 0U) return fail("resume 1");
        if (group.find(added.thread_id)->status != GuestThreadStatus::blocked) return fail("still blocked at count 1");

        const auto r2 = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3606U, {}, 64U, &main_id);
        if (r2.size() != 36U || read_u32(r2, 32U) != 0U) return fail("resume 2");
        if (group.find(added.thread_id)->status != GuestThreadStatus::runnable) return fail("not runnable at count 0");

        const auto r3 = send_mig(main_cpu, vm, mach, reply_port, worker_port, 3606U, {}, 64U, &main_id);
        if (r3.size() != 36U || read_u32(r3, 32U) != kMachKernFailure) return fail("resume underflow != KERN_FAILURE");
    }

    return 0;
}
