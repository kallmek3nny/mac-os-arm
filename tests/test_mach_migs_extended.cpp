#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_mach_migs_extended failed: " << msg << '\n';
    return 1;
}

void put_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

std::uint32_t get_u32(std::span<const std::byte> b, std::size_t o) {
    std::uint32_t v = 0U;
    for (std::size_t i = 0; i < 4U; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

void write_ndr(std::span<std::byte> b, std::size_t o) {
    b[o + 0] = std::byte{0}; b[o + 1] = std::byte{0}; b[o + 2] = std::byte{0}; b[o + 3] = std::byte{0};
    b[o + 4] = std::byte{1}; b[o + 5] = std::byte{0}; b[o + 6] = std::byte{0}; b[o + 7] = std::byte{0};
}

class MockHost final : public DarwinHostServices {
public:
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
    HostMonotonicTimeResult monotonic_time() override { return {5000000000ULL, 0U}; }
    HostWallClockResult wall_clock() override { return {1767000000LL, 250000U, 0U}; }
};

bool mig_rpc(GuestAddressSpace& vm, MockHost& host, MachContext& ctx, std::uint64_t buf_va,
             std::uint32_t remote_port, std::uint32_t reply_port, std::uint32_t msgid,
             std::vector<std::byte> req, bool complex_req,
             std::vector<std::byte>& reply_out) {
    const std::uint32_t bits = 0x1513U | (complex_req ? 0x80000000U : 0U);
    put_u32(req, 0U, bits);
    put_u32(req, 4U, static_cast<std::uint32_t>(req.size()));
    put_u32(req, 8U, remote_port);
    put_u32(req, 12U, reply_port);
    put_u32(req, 16U, 0U);
    put_u32(req, 20U, msgid);
    if (!vm.write(buf_va, req)) return false;

    CpuState st{};
    st.x[0] = buf_va;
    st.x[1] = 0x3U; // MACH_SEND_MSG | MACH_RCV_MSG
    st.x[2] = req.size();
    st.x[3] = 512U;
    st.x[4] = reply_port;
    st.x[5] = 0U;
    st.x[6] = 0U;
    st.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(-31)); // mach_msg_trap
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto r = dispatch_mach_trap(st, vm, exec, ctx, nullptr, &host);
    if (r.error != MachTrapDispatchError::none || st.x[0] != 0U) return false;
    std::array<std::byte, 24> hdr{};
    if (!vm.read(buf_va, hdr)) return false;
    const std::uint32_t rsz = get_u32(hdr, 4U);
    if (rsz < 24U || rsz > 512U) return false;
    reply_out.resize(rsz);
    return static_cast<bool>(vm.read(buf_va, reply_out));
}

} // namespace

int main() {
    GuestAddressSpace vm;
    const std::uint64_t base = 0x10000000ULL;
    if (!vm.map(base, 0x10000U, Protection::read | Protection::write)) return fail("map vm");
    MockHost host;
    MachContext ctx;
    if (!ctx.acquire_host_self_send_right()) return fail("acquire host self");
    const auto reply_alloc = ctx.allocate_port(1U /* MACH_PORT_RIGHT_RECEIVE */);
    if (!reply_alloc) return fail("alloc reply port");
    const std::uint32_t reply_port = reply_alloc.value;
    const std::uint64_t buf = base + 0x100U;
    std::vector<std::byte> rep;

    // 1. clock_get_attributes (1001) on SYSTEM_CLOCK and CALENDAR_CLOCK
    {
        auto get_clock = [&](std::uint32_t which, std::uint32_t& port_out) -> bool {
            std::vector<std::byte> req(36U, std::byte{0});
            write_ndr(req, 24U);
            put_u32(req, 32U, which);
            if (!mig_rpc(vm, host, ctx, buf, ctx.host_self_port(), reply_port, 206U, req, false, rep)) return false;
            if (rep.size() != 40U) return false;
            port_out = get_u32(rep, 28U);
            return port_out != 0U;
        };
        std::uint32_t sys_clk = 0U, cal_clk = 0U;
        if (!get_clock(0U, sys_clk) || !get_clock(1U, cal_clk)) return fail("host_get_clock_service");

        std::vector<std::byte> req(40U, std::byte{0});
        write_ndr(req, 24U);
        put_u32(req, 32U, 1U /* CLOCK_GET_TIME_RES */);
        put_u32(req, 36U, 1U);
        if (!mig_rpc(vm, host, ctx, buf, sys_clk, reply_port, 1001U, req, false, rep) ||
            rep.size() != 44U || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 1U || get_u32(rep, 40U) != 10000000U) {
            return fail("clock_get_attributes SYSTEM_CLOCK GET_TIME_RES");
        }
        put_u32(req, 32U, 3U /* CLOCK_ALARM_CURRES */);
        if (!mig_rpc(vm, host, ctx, buf, cal_clk, reply_port, 1001U, req, false, rep) ||
            rep.size() != 44U || get_u32(rep, 32U) != 0U || get_u32(rep, 40U) != 0U) {
            return fail("clock_get_attributes CALENDAR_CLOCK ALARM_CURRES");
        }
        put_u32(req, 32U, 99U);
        if (!mig_rpc(vm, host, ctx, buf, sys_clk, reply_port, 1001U, req, false, rep) ||
            get_u32(rep, 32U) != kMachKernInvalidValue) {
            return fail("clock_get_attributes bad flavor");
        }
    }

    // 2. task_info (3405): TASK_ABSOLUTETIME_INFO (1), TASK_AFFINITY_TAG_INFO (16), TASK_POWER_INFO (21), TASK_FLAGS_INFO (28)
    {
        ctx.set_slice_instructions(7777ULL);
        auto q_task_info = [&](std::uint32_t flavor, std::uint32_t cnt) -> bool {
            std::vector<std::byte> req(40U, std::byte{0});
            write_ndr(req, 24U);
            put_u32(req, 32U, flavor);
            put_u32(req, 36U, cnt);
            return mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3405U, req, false, rep);
        };
        if (!q_task_info(1U, 8U) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 8U || get_u32(rep, 40U) != 7777U) {
            return fail("TASK_ABSOLUTETIME_INFO");
        }
        if (!q_task_info(16U, 4U) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 4U) {
            return fail("TASK_AFFINITY_TAG_INFO");
        }
        if (!q_task_info(21U, 12U) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 12U || get_u32(rep, 40U) != 7777U) {
            return fail("TASK_POWER_INFO");
        }
        if (!q_task_info(28U, 1U) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 1U || get_u32(rep, 40U) != 3U) {
            return fail("TASK_FLAGS_INFO");
        }
    }

    // 3. task_suspend (3407) / task_resume (3408) & task_policy_set (3420) / task_policy_get (3421)
    {
        std::vector<std::byte> empty(24U, std::byte{0});
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3408U, empty, false, rep) ||
            get_u32(rep, 32U) != kMachKernFailure) {
            return fail("task_resume when count==0");
        }
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3407U, empty, false, rep) ||
            get_u32(rep, 32U) != 0U || ctx.task_suspend_count() != 1U) {
            return fail("task_suspend");
        }
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3408U, empty, false, rep) ||
            get_u32(rep, 32U) != 0U || ctx.task_suspend_count() != 0U) {
            return fail("task_resume");
        }

        // Set TASK_CATEGORY_POLICY (1) to role=2 (TASK_FOREGROUND_APPLICATION)
        std::vector<std::byte> pset(44U, std::byte{0});
        write_ndr(pset, 24U);
        put_u32(pset, 32U, 1U);
        put_u32(pset, 36U, 1U);
        put_u32(pset, 40U, 2U);
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3420U, pset, false, rep) ||
            get_u32(rep, 32U) != 0U) {
            return fail("task_policy_set CATEGORY");
        }
        std::vector<std::byte> pget(44U, std::byte{0});
        write_ndr(pget, 24U);
        put_u32(pget, 32U, 1U);
        put_u32(pget, 36U, 1U);
        put_u32(pget, 40U, 0U /* get_default = FALSE */);
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3421U, pget, false, rep) ||
            rep.size() != 48U || get_u32(rep, 32U) != 0U || get_u32(rep, 40U) != 2U) {
            return fail("task_policy_get CATEGORY");
        }
        put_u32(pget, 40U, 1U /* get_default = TRUE */);
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3421U, pget, false, rep) ||
            rep.size() != 48U || get_u32(rep, 32U) != 0U || get_u32(rep, 40U) != 0U) {
            return fail("task_policy_get CATEGORY default");
        }

        // Set TASK_BASE_QOS_POLICY (8) & read back
        std::vector<std::byte> qset(48U, std::byte{0});
        write_ndr(qset, 24U);
        put_u32(qset, 32U, 8U);
        put_u32(qset, 36U, 2U);
        put_u32(qset, 40U, 0x00ff0001U);
        put_u32(qset, 44U, 0x00fe0002U);
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3420U, qset, false, rep) ||
            get_u32(rep, 32U) != 0U) {
            return fail("task_policy_set BASE_QOS");
        }
        put_u32(pget, 32U, 8U);
        put_u32(pget, 36U, 2U);
        put_u32(pget, 40U, 0U);
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3421U, pget, false, rep) ||
            rep.size() != 52U || get_u32(rep, 32U) != 0U ||
            get_u32(rep, 40U) != 0x00ff0001U || get_u32(rep, 44U) != 0x00fe0002U) {
            return fail("task_policy_get BASE_QOS");
        }

        // TASK_POLICY_STATE (4) -> KERN_PROTECTION_FAILURE
        put_u32(pget, 32U, 4U);
        put_u32(pget, 36U, 16U);
        put_u32(pget, 40U, 0U);
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3421U, pget, false, rep) ||
            get_u32(rep, 32U) != kMachKernProtectionFailure) {
            return fail("task_policy_get STATE protection failure");
        }
    }

    // 4. thread_abort (3607), thread_abort_safely (3608), thread_depress_abort (3609),
    //    thread_get_special_port (3610), thread_set_special_port (3611)
    {
        std::vector<std::byte> empty(24U, std::byte{0});
        for (const std::uint32_t mid : {3607U, 3608U, 3609U}) {
            if (!mig_rpc(vm, host, ctx, buf, ctx.thread_self_port(), reply_port, mid, empty, false, rep) ||
                get_u32(rep, 32U) != 0U) {
                return fail("thread abort/depress MIG");
            }
        }
        std::vector<std::byte> gsp(36U, std::byte{0});
        write_ndr(gsp, 24U);
        put_u32(gsp, 32U, 1U /* THREAD_KERNEL_PORT */);
        if (!mig_rpc(vm, host, ctx, buf, ctx.thread_self_port(), reply_port, 3610U, gsp, false, rep) ||
            rep.size() != 40U || get_u32(rep, 28U) != ctx.thread_self_port()) {
            return fail("thread_get_special_port THREAD_KERNEL_PORT");
        }
        put_u32(gsp, 32U, 9U);
        if (!mig_rpc(vm, host, ctx, buf, ctx.thread_self_port(), reply_port, 3610U, gsp, false, rep) ||
            get_u32(rep, 32U) != kMachKernInvalidArgument) {
            return fail("thread_get_special_port invalid which");
        }
        std::vector<std::byte> ssp(52U, std::byte{0});
        put_u32(ssp, 24U, 1U);
        put_u32(ssp, 28U, ctx.thread_self_port());
        ssp[38] = std::byte{19}; // COPY_SEND
        write_ndr(ssp, 40U);
        put_u32(ssp, 48U, 1U /* THREAD_KERNEL_PORT */);
        if (!mig_rpc(vm, host, ctx, buf, ctx.thread_self_port(), reply_port, 3611U, ssp, true, rep) ||
            get_u32(rep, 32U) != kMachKernNoAccess) {
            return fail("thread_set_special_port NO_ACCESS");
        }
    }

    return 0;
}
