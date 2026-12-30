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
    std::cerr << "test_proc_fdsocket_and_thread_sched failed: " << msg << '\n';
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
    HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        if (fd != 5 && fd != 6) return {false, 0U, kDarwinErrnoEbadf};
        return {false, kDarwinOpenReadWrite, 0U};
    }
    HostStatResult file_status(std::int32_t fd) override {
        if (fd != 5 && fd != 6) return {{}, kDarwinErrnoEbadf};
        HostFileStatus s{};
        s.mode = static_cast<std::uint16_t>((fd == 5 ? kDarwinModeSocket : kDarwinModeRegular) | 0777U);
        return {s, 0U};
    }
    HostSocketTransferResult get_socket_option(std::int32_t fd, std::int32_t lvl, std::int32_t opt, std::size_t) override {
        HostSocketTransferResult r{};
        if (fd != 5 || lvl != kDarwinSolSocket) { r.error = kDarwinErrnoEnotsock; return r; }
        std::uint32_t v = 0U;
        if (opt == kDarwinSoType) v = kDarwinSockStream;
        else if (opt == kDarwinSoRcvbuf) v = 65536U;
        else if (opt == kDarwinSoSndbuf) v = 32768U;
        else { r.error = kDarwinErrnoEnoprotoopt; return r; }
        r.option_value.resize(4U);
        put_u32(r.option_value, 0U, v);
        return r;
    }
    HostSocketTransferResult socket_address(std::int32_t fd, bool peer) override {
        HostSocketTransferResult r{};
        if (fd != 5) { r.error = kDarwinErrnoEnotsock; return r; }
        r.address.assign(16U, std::byte{0});
        r.address[0] = std::byte{16};
        r.address[1] = std::byte{2}; // AF_INET
        r.address[2] = static_cast<std::byte>(peer ? 0x01U : 0x1fU);
        r.address[3] = static_cast<std::byte>(peer ? 0xbbU : 0x90U); // peer 443, local 8080
        return r;
    }
};

bool mig_rpc(GuestAddressSpace& vm, MockHost& host, MachContext& ctx, std::uint64_t buf_va,
             std::uint32_t remote_port, std::uint32_t reply_port, std::uint32_t msgid,
             std::vector<std::byte> req, std::vector<std::byte>& reply_out) {
    put_u32(req, 0U, 0x1513U);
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
    st.x[3] = 512U;
    st.x[4] = reply_port;
    st.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(-31));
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

    // 1. thread_info (3612): THREAD_SCHED_TIMESHARE_INFO (10), THREAD_SCHED_RR_INFO (11), THREAD_SCHED_FIFO_INFO (12)
    {
        const auto reply_alloc = ctx.allocate_port(1U);
        if (!reply_alloc) return fail("alloc reply");
        const std::uint32_t reply_port = reply_alloc.value;
        const std::uint64_t buf = base + 0x100U;
        std::vector<std::byte> rep;
        auto q_ti = [&](std::uint32_t fl, std::uint32_t cnt) {
            std::vector<std::byte> req(40U, std::byte{0});
            write_ndr(req, 24U);
            put_u32(req, 32U, fl);
            put_u32(req, 36U, cnt);
            return mig_rpc(vm, host, ctx, buf, ctx.thread_self_port(), reply_port, 3612U, req, rep);
        };
        if (!q_ti(10U, 5U) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 5U ||
            get_u32(rep, 40U) != 63U || get_u32(rep, 44U) != 31U || get_u32(rep, 48U) != 31U) {
            return fail("THREAD_SCHED_TIMESHARE_INFO");
        }
        if (!q_ti(11U, 5U) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 5U || get_u32(rep, 48U) != 10U) {
            return fail("THREAD_SCHED_RR_INFO");
        }
        if (!q_ti(12U, 4U) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 4U || get_u32(rep, 40U) != 63U) {
            return fail("THREAD_SCHED_FIFO_INFO");
        }
    }

    // 2. PROC_PIDFDSOCKETINFO (3) on socket FD 5 (792B), regular FD 6 -> ENOTSUP, bad FD 9 -> EBADF
    {
        auto call_fdinfo = [&](std::int32_t fd, std::uint32_t fl, std::uint64_t bva, std::int32_t bsz,
                               std::uint64_t& ret, bool& err) {
            CpuState st{};
            st.x[0] = 3U; // PROC_INFO_CALL_PIDFDINFO
            st.x[1] = ctx.process_id();
            st.x[2] = fl;
            st.x[3] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(fd));
            st.x[4] = bva;
            st.x[5] = static_cast<std::uint64_t>(bsz);
            st.x[16] = kDarwinSysProcInfo;
            const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
            const auto r = dispatch_darwin_syscall(st, vm, exec, host, ctx);
            err = (st.pstate & kA64PstateCarry) != 0U;
            ret = st.x[0];
            return r.error == SyscallDispatchError::none;
        };
        const std::uint64_t bva = base + 0x1000U;
        std::uint64_t ret = 0U;
        bool err = false;
        if (!call_fdinfo(5, 3U, bva, 792, ret, err) || err || ret != 792U) return fail("PROC_PIDFDSOCKETINFO");
        std::vector<std::byte> si(792U);
        if (!vm.read(bva, si) || get_u32(si, 0x10U) != 2U ||
            get_u32(si, 24U + 152U) != kDarwinSockStream || get_u32(si, 24U + 156U) != 6U ||
            get_u32(si, 24U + 160U) != kDarwinAfInet || get_u32(si, 24U + 188U) != 65536U ||
            get_u32(si, 24U + 212U) != 32768U || get_u32(si, 24U + 232U) != 2U) {
            return fail("PROC_PIDFDSOCKETINFO fields");
        }
        if (!call_fdinfo(6, 3U, bva, 792, ret, err) || !err || ret != kDarwinErrnoEnotsup) return fail("non-socket ENOTSUP");
        if (!call_fdinfo(9, 3U, bva, 792, ret, err) || !err || ret != kDarwinErrnoEbadf) return fail("bad fd EBADF");
        if (!call_fdinfo(5, 4U, bva, 1200, ret, err) || !err || ret != kDarwinErrnoEnotsup) return fail("psem ENOTSUP");
    }

    return 0;
}
