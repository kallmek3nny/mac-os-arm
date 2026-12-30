#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string_view>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_procinfo_extended failed: " << msg << '\n';
    return 1;
}

std::uint32_t get_u32(std::span<const std::byte> b, std::size_t o) {
    std::uint32_t v = 0U;
    for (std::size_t i = 0; i < 4U; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

std::uint64_t get_u64(std::span<const std::byte> b, std::size_t o) {
    std::uint64_t v = 0U;
    for (std::size_t i = 0; i < 8U; ++i) v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

class MockHost final : public DarwinHostServices {
public:
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
};

bool run_pidinfo(GuestAddressSpace& vm, MockHost& host, MachContext& ctx,
                 std::uint32_t flavor, std::uint64_t arg, std::uint64_t buf_va, std::int32_t buf_sz,
                 std::uint64_t& ret_out, bool& err_out) {
    CpuState st{};
    st.x[0] = 2U; // PROC_INFO_CALL_PIDINFO
    st.x[1] = ctx.process_id();
    st.x[2] = flavor;
    st.x[3] = arg;
    st.x[4] = buf_va;
    st.x[5] = static_cast<std::uint64_t>(buf_sz);
    st.x[16] = kDarwinSysProcInfo;
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto r = dispatch_darwin_syscall(st, vm, exec, host, ctx);
    err_out = (st.pstate & kA64PstateCarry) != 0U;
    ret_out = st.x[0];
    return r.error == SyscallDispatchError::none;
}

} // namespace

int main() {
    GuestAddressSpace vm;
    const std::uint64_t base = 0x10000000ULL;
    if (!vm.map(base, 0x10000U, Protection::read | Protection::write)) return fail("map vm");
    MockHost host;
    MachContext ctx;
    ctx.set_executable_path("/usr/bin/demo-m70");
    ctx.set_thread_name(ctx.thread_id(), "worker-main");
    ctx.set_slice_instructions(2500ULL);
    const std::uint64_t buf = base + 0x1000U;
    std::uint64_t ret = 0U;
    bool err = false;

    // 1. PROC_PIDTHREADINFO (5), PROC_PIDTHREADID64INFO (15), PROC_PIDTHREADPATHINFO (10)
    if (!run_pidinfo(vm, host, ctx, 15U, ctx.thread_id(), buf, 112, ret, err) || err || ret != 112U) {
        return fail("PROC_PIDTHREADID64INFO");
    }
    std::array<std::byte, 112> ti{};
    if (!vm.read(buf, ti) || get_u64(ti, 0U) != 2500ULL || get_u32(ti, 20U) != 1U ||
        std::string_view{reinterpret_cast<const char*>(ti.data() + 48U)} != "worker-main") {
        return fail("PROC_PIDTHREADID64INFO fields");
    }
    if (!run_pidinfo(vm, host, ctx, 15U, 999999ULL, buf, 112, ret, err) || !err || ret != kDarwinErrnoEsrch) {
        return fail("PROC_PIDTHREADID64INFO bad tid ESRCH");
    }
    if (!run_pidinfo(vm, host, ctx, 10U, 0U, buf, 1288, ret, err) || err || ret != 1288U) {
        return fail("PROC_PIDTHREADPATHINFO");
    }

    // 2. PROC_PIDWORKQUEUEINFO (12), PROC_PIDT_BSDINFOWITHUNIQID (18), PROC_PIDCOALITIONINFO (20)
    if (!run_pidinfo(vm, host, ctx, 12U, 0U, buf, 16, ret, err) || err || ret != 16U) return fail("PROC_PIDWORKQUEUEINFO");
    std::array<std::byte, 16> wq{};
    if (!vm.read(buf, wq) || get_u32(wq, 0U) < 1U || get_u32(wq, 12U) != 4U) return fail("PROC_PIDWORKQUEUEINFO fields");

    if (!run_pidinfo(vm, host, ctx, 18U, 0U, buf, 192, ret, err) || err || ret != 192U) return fail("PROC_PIDT_BSDINFOWITHUNIQID");
    std::array<std::byte, 192> bi{};
    if (!vm.read(buf, bi) || get_u32(bi, 12U) != ctx.process_id() || get_u64(bi, 152U) != ctx.process_id()) {
        return fail("PROC_PIDT_BSDINFOWITHUNIQID fields");
    }

    if (!run_pidinfo(vm, host, ctx, 20U, 0U, buf, 40, ret, err) || err || ret != 40U) return fail("PROC_PIDCOALITIONINFO");
    std::array<std::byte, 40> ci{};
    if (!vm.read(buf, ci) || get_u64(ci, 0U) != 1ULL || get_u64(ci, 8U) != 2ULL) return fail("PROC_PIDCOALITIONINFO fields");

    // 3. PROC_PIDREGIONPATHINFO (8/22/23), PROC_PIDREGIONPATH (31), PROC_PIDLISTTHREADIDS (28), PROC_PIDPLATFORMINFO (30), PROC_PIDIPCTABLEINFO (32)
    for (const std::uint32_t fl : {8U, 22U, 23U}) {
        if (!run_pidinfo(vm, host, ctx, fl, base, buf, 1272, ret, err) || err || ret != 1272U) {
            return fail("PROC_PIDREGIONPATHINFO*");
        }
        std::vector<std::byte> rp(1272U);
        if (!vm.read(buf, rp) || get_u64(rp, 80U) != base ||
            std::string_view{reinterpret_cast<const char*>(rp.data() + 96U + 0x98U)} != "/usr/bin/demo-m70") {
            return fail("PROC_PIDREGIONPATHINFO* fields");
        }
    }
    if (!run_pidinfo(vm, host, ctx, 31U, base, buf, 1040, ret, err) || err || ret != 1040U) return fail("PROC_PIDREGIONPATH");
    std::vector<std::byte> srp(1040U);
    if (!vm.read(buf, srp) || get_u64(srp, 0U) != base ||
        std::string_view{reinterpret_cast<const char*>(srp.data() + 16U)} != "/usr/bin/demo-m70") {
        return fail("PROC_PIDREGIONPATH fields");
    }
    if (!run_pidinfo(vm, host, ctx, 28U, 0U, buf, 32, ret, err) || err || ret != 8U) return fail("PROC_PIDLISTTHREADIDS");
    if (!run_pidinfo(vm, host, ctx, 30U, 0U, buf, 4, ret, err) || err || ret != 4U) return fail("PROC_PIDPLATFORMINFO");
    std::array<std::byte, 8> small{};
    if (!vm.read(buf, std::span{small}.first(4U)) || get_u32(small, 0U) != 1U) return fail("PROC_PIDPLATFORMINFO value");
    if (!run_pidinfo(vm, host, ctx, 32U, 0U, buf, 8, ret, err) || err || ret != 8U) return fail("PROC_PIDIPCTABLEINFO");
    if (!vm.read(buf, small) || get_u32(small, 0U) != 1024U) return fail("PROC_PIDIPCTABLEINFO value");

    return 0;
}
