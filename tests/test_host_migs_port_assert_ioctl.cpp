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
    std::cerr << "test_host_migs_port_assert_ioctl failed: " << msg << '\n';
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
    HostTerminalResult terminal_status(std::int32_t fd) override {
        if (fd == 0) return {24, 80, 0, 0, 0U};
        if (fd == 3) return {0, 0, 0, 0, kDarwinErrnoEnotty};
        return {0, 0, 0, 0, kDarwinErrnoEbadf};
    }
};

bool mig_rpc(GuestAddressSpace& vm, MockHost& host, MachContext& ctx, std::uint64_t buf_va,
             std::uint32_t remote_port, std::uint32_t reply_port, std::uint32_t msgid,
             std::vector<std::byte> req, bool complex_req, std::vector<std::byte>& reply_out) {
    put_u32(req, 0U, 0x1513U | (complex_req ? 0x80000000U : 0U));
    put_u32(req, 4U, static_cast<std::uint32_t>(req.size()));
    put_u32(req, 8U, remote_port);
    put_u32(req, 12U, reply_port);
    put_u32(req, 16U, 0U);
    put_u32(req, 20U, msgid);
    if (!vm.write(buf_va, req)) return false;

    CpuState st{};
    st.x[0] = buf_va;
    st.x[1] = 0x3U;
    st.x[2] = req.size();
    st.x[3] = 1024U;
    st.x[4] = reply_port;
    st.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(-31));
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto r = dispatch_mach_trap(st, vm, exec, ctx, nullptr, &host);
    if (r.error != MachTrapDispatchError::none || st.x[0] != 0U) return false;
    std::array<std::byte, 24> hdr{};
    if (!vm.read(buf_va, hdr)) return false;
    const std::uint32_t rsz = get_u32(hdr, 4U);
    if (rsz < 24U || rsz > 1024U) return false;
    reply_out.resize(rsz);
    return static_cast<bool>(vm.read(buf_va, reply_out));
}

bool run_ioctl(GuestAddressSpace& vm, MockHost& host, MachContext& ctx,
               std::int32_t fd, std::uint64_t req, std::uint64_t arg,
               std::uint64_t& ret_out, bool& err_out) {
    CpuState st{};
    st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(fd));
    st.x[1] = req;
    st.x[2] = arg;
    st.x[16] = kDarwinSysIoctl;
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
    if (!ctx.acquire_host_self_send_right()) return fail("acquire host self");
    const auto reply_alloc = ctx.allocate_port(1U);
    if (!reply_alloc) return fail("alloc reply");
    const std::uint32_t reply_port = reply_alloc.value;
    const std::uint64_t buf = base + 0x100U;
    std::vector<std::byte> rep;

    // 1. host_kernel_version (201), host_info flavors 3/7/8/11, host_request_notification (217),
    //    host_get_atm_diagnostic_flag (226), host_get_multiuser_config_flags (229), host_check_multiuser_mode (230)
    {
        std::vector<std::byte> empty(24U, std::byte{0});
        if (!mig_rpc(vm, host, ctx, buf, ctx.host_self_port(), reply_port, 201U, empty, false, rep) ||
            rep.size() < 48U || get_u32(rep, 32U) != 0U ||
            std::string_view{reinterpret_cast<const char*>(rep.data() + 44U)}.find("Darwin Kernel Version 27") == std::string_view::npos) {
            return fail("host_kernel_version 201");
        }

        auto q_host_info = [&](std::uint32_t flavor, std::uint32_t cap) {
            std::vector<std::byte> req(40U, std::byte{0});
            write_ndr(req, 24U);
            put_u32(req, 32U, flavor);
            put_u32(req, 36U, cap);
            return mig_rpc(vm, host, ctx, buf, ctx.host_self_port(), reply_port, 200U, req, false, rep);
        };
        if (!q_host_info(3U /* HOST_SCHED_INFO */, 2U) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 2U || get_u32(rep, 40U) != 10U) {
            return fail("HOST_SCHED_INFO");
        }
        if (!q_host_info(7U /* HOST_SEMAPHORE_TRAPS */, 4U) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 0U) {
            return fail("HOST_SEMAPHORE_TRAPS");
        }
        if (!q_host_info(8U /* HOST_MACH_MSG_TRAP */, 4U) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 0U) {
            return fail("HOST_MACH_MSG_TRAP");
        }
        if (!q_host_info(11U /* HOST_CAN_HAS_DEBUGGER */, 1U) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 1U || get_u32(rep, 40U) != 0U) {
            return fail("HOST_CAN_HAS_DEBUGGER");
        }

        std::vector<std::byte> notif(52U, std::byte{0});
        put_u32(notif, 24U, 1U);
        put_u32(notif, 28U, reply_port);
        notif[38] = std::byte{20}; // MAKE_SEND_ONCE
        write_ndr(notif, 40U);
        put_u32(notif, 48U, 0U /* HOST_NOTIFY_CALENDAR_CHANGE */);
        if (!mig_rpc(vm, host, ctx, buf, ctx.host_self_port(), reply_port, 217U, notif, true, rep) ||
            get_u32(rep, 32U) != 0U) {
            return fail("host_request_notification 217");
        }
        for (const std::uint32_t mid : {226U, 229U, 230U}) {
            if (!mig_rpc(vm, host, ctx, buf, ctx.host_self_port(), reply_port, mid, empty, false, rep) ||
                rep.size() != 40U || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 0U) {
                return fail("host flag/multiuser MIG");
            }
        }
    }

    // 2. mach_port_get_service_port_info (3241) & mach_port_assert_attributes (3242)
    {
        std::vector<std::byte> sp(36U, std::byte{0});
        write_ndr(sp, 24U);
        put_u32(sp, 32U, reply_port);
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3241U, sp, false, rep) ||
            get_u32(rep, 32U) != kMachKernNotSupported) {
            return fail("mach_port_get_service_port_info 3241");
        }
        std::vector<std::byte> aa(48U, std::byte{0});
        write_ndr(aa, 24U);
        put_u32(aa, 32U, reply_port);
        put_u32(aa, 36U, 1U /* flavor */);
        put_u32(aa, 40U, 1U /* count */);
        put_u32(aa, 44U, 5U);
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3242U, aa, false, rep) ||
            get_u32(rep, 32U) != kMachKernInvalidArgument) {
            return fail("mach_port_assert_attributes rejects the queue-limit flavor");
        }
        aa.resize(52);
        put_u32(aa, 36, 8);
        put_u32(aa, 40, 2);
        put_u32(aa, 48, 1);
        if (ctx.guard_port(reply_port, 0x100000005ULL, true) ||
            !mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 3242U, aa, false, rep) ||
            get_u32(rep, 32U) != 0U || ctx.unguard_port(reply_port, 0x100000005ULL)) {
            return fail("mach_port_assert_attributes validates a strict guard");
        }
    }

    // 3. New ioctl commands: FIONWRITE, FIONSPACE, TIOCEXCL, TIOCNXCL, TIOCMGET, SIOCGIFINDEX
    {
        std::uint64_t ret = 0U;
        bool err = false;
        const std::uint64_t out_va = base + 0x800U;
        std::array<std::byte, 4> ob{};

        if (!run_ioctl(vm, host, ctx, 3, kDarwinIoctlFionwrite, out_va, ret, err) || err ||
            !vm.read(out_va, ob) || get_u32(ob, 0U) != 0U) return fail("FIONWRITE");
        if (!run_ioctl(vm, host, ctx, 3, kDarwinIoctlFionspace, out_va, ret, err) || err ||
            !vm.read(out_va, ob) || get_u32(ob, 0U) != 65536U) return fail("FIONSPACE");
        if (!run_ioctl(vm, host, ctx, 0, kDarwinIoctlTiocexcl, 0U, ret, err) || err) return fail("TIOCEXCL tty");
        if (!run_ioctl(vm, host, ctx, 0, kDarwinIoctlTiocnxcl, 0U, ret, err) || err) return fail("TIOCNXCL tty");
        if (!run_ioctl(vm, host, ctx, 3, kDarwinIoctlTiocexcl, 0U, ret, err) || !err || ret != kDarwinErrnoEnotty) return fail("TIOCEXCL non-tty");
        if (!run_ioctl(vm, host, ctx, 0, kDarwinIoctlTiocmget, out_va, ret, err) || err ||
            !vm.read(out_va, ob) || get_u32(ob, 0U) != 0x066U) return fail("TIOCMGET");

        std::array<std::byte, 32> ifr{};
        ifr[0] = std::byte{'l'}; ifr[1] = std::byte{'o'}; ifr[2] = std::byte{'0'};
        if (!vm.write(out_va, ifr)) return fail("write ifr lo0");
        if (!run_ioctl(vm, host, ctx, 3, kDarwinIoctlSiocgifindex, out_va, ret, err) || err ||
            !vm.read(out_va, ifr) || get_u32(ifr, 16U) != 1U) return fail("SIOCGIFINDEX lo0");
        ifr.fill(std::byte{0});
        ifr[0] = std::byte{'e'}; ifr[1] = std::byte{'n'}; ifr[2] = std::byte{'0'};
        if (!vm.write(out_va, ifr)) return fail("write ifr en0");
        if (!run_ioctl(vm, host, ctx, 3, kDarwinIoctlSiocgifindex, out_va, ret, err) || err ||
            !vm.read(out_va, ifr) || get_u32(ifr, 16U) != 2U) return fail("SIOCGIFINDEX en0");
    }

    return 0;
}
