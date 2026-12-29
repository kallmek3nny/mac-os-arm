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
    std::cerr << "test_mach_vm_migs_and_fcntl failed: " << msg << '\n';
    return 1;
}

void put_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

void put_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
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

void write_ndr(std::span<std::byte> b, std::size_t o) {
    b[o + 0] = std::byte{0}; b[o + 1] = std::byte{0}; b[o + 2] = std::byte{0}; b[o + 3] = std::byte{0};
    b[o + 4] = std::byte{1}; b[o + 5] = std::byte{0}; b[o + 6] = std::byte{0}; b[o + 7] = std::byte{0};
}

class MockHost final : public DarwinHostServices {
public:
    int sync_calls = 0;
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
    HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        if (fd != 3) return {0U, 0U, kDarwinErrnoEbadf};
        return {false, kDarwinOpenReadWrite, 0U};
    }
    HostSyncResult synchronize_file(std::int32_t fd, bool) override {
        if (fd != 3) return {kDarwinErrnoEbadf};
        ++sync_calls;
        return {0U};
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
    st.x[1] = 0x3U; // MACH_SEND_MSG | MACH_RCV_MSG
    st.x[2] = req.size();
    st.x[3] = 8192U;
    st.x[4] = reply_port;
    st.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(-31));
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto r = dispatch_mach_trap(st, vm, exec, ctx, nullptr, &host);
    if (r.error != MachTrapDispatchError::none || st.x[0] != 0U) return false;
    std::array<std::byte, 24> hdr{};
    if (!vm.read(buf_va, hdr)) return false;
    const std::uint32_t rsz = get_u32(hdr, 4U);
    if (rsz < 24U || rsz > 8192U) return false;
    reply_out.resize(rsz);
    return static_cast<bool>(vm.read(buf_va, reply_out));
}

bool run_fcntl(GuestAddressSpace& vm, MockHost& host, MachContext& ctx,
               std::int32_t fd, std::uint32_t cmd, std::uint64_t arg,
               std::uint64_t& ret_out, bool& err_out) {
    CpuState st{};
    st.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(fd));
    st.x[1] = cmd;
    st.x[2] = arg;
    st.x[16] = kDarwinSysFcntl;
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
    const auto reply_alloc = ctx.allocate_port(1U /* RECEIVE */);
    if (!reply_alloc) return fail("alloc reply");
    const std::uint32_t reply_port = reply_alloc.value;
    const std::uint64_t buf = base + 0x100U;
    std::vector<std::byte> rep;

    // 1. mach_vm_allocate (4800), mach_vm_protect (4802), mach_vm_read_list (4805), mach_vm_deallocate (4801)
    {
        std::vector<std::byte> alloc_req(52U, std::byte{0});
        write_ndr(alloc_req, 24U);
        put_u64(alloc_req, 32U, 0U);
        put_u64(alloc_req, 40U, GuestAddressSpace::kPageSize);
        put_u32(alloc_req, 48U, kMachVmFlagsAnywhere);
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 4800U, alloc_req, rep) ||
            rep.size() != 44U || get_u32(rep, 32U) != 0U) {
            return fail("mach_vm_allocate 4800");
        }
        const std::uint64_t addr = get_u64(rep, 36U);
        if (addr == 0U) return fail("mach_vm_allocate addr");

        // Write a pattern into allocated page
        std::array<std::byte, 8> pat{};
        put_u64(pat, 0U, 0x1122334455667788ULL);
        if (!vm.write(addr, pat)) return fail("write allocated page");

        // mach_vm_protect (4802) -> read-only
        std::vector<std::byte> prot_req(56U, std::byte{0});
        write_ndr(prot_req, 24U);
        put_u64(prot_req, 32U, addr);
        put_u64(prot_req, 40U, GuestAddressSpace::kPageSize);
        put_u32(prot_req, 48U, 0U);
        put_u32(prot_req, 52U, 1U /* VM_PROT_READ */);
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 4802U, prot_req, rep) ||
            get_u32(rep, 32U) != 0U) {
            return fail("mach_vm_protect 4802");
        }
        if (vm.write(addr, pat)) return fail("write should fail after RO protect");

        // mach_vm_read_list (4805): copy 8 bytes from `addr` into a fresh mapping
        std::vector<std::byte> rl_req(36U + 4096U, std::byte{0});
        write_ndr(rl_req, 24U);
        put_u64(rl_req, 32U, addr);
        put_u64(rl_req, 40U, 8U);
        put_u32(rl_req, 32U + 4096U, 1U /* count */);
        if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 4805U, rl_req, rep) ||
            rep.size() != 36U + 4096U || get_u32(rep, 32U) != 0U) {
            return fail("mach_vm_read_list 4805");
        }
        const std::uint64_t copy_addr = get_u64(rep, 36U);
        std::array<std::byte, 8> got{};
        if (copy_addr == 0U || copy_addr == addr || !vm.read(copy_addr, got) || get_u64(got, 0U) != 0x1122334455667788ULL) {
            return fail("mach_vm_read_list copied data");
        }

        // mach_vm_deallocate (4801) both pages
        for (const std::uint64_t a : {addr, copy_addr}) {
            std::vector<std::byte> dealloc_req(48U, std::byte{0});
            write_ndr(dealloc_req, 24U);
            put_u64(dealloc_req, 32U, a);
            put_u64(dealloc_req, 40U, GuestAddressSpace::kPageSize);
            if (!mig_rpc(vm, host, ctx, buf, ctx.task_self_port(), reply_port, 4801U, dealloc_req, rep) ||
                get_u32(rep, 32U) != 0U) {
                return fail("mach_vm_deallocate 4801");
            }
        }
    }

    // 2. New fcntl commands: F_GETOWN/F_SETOWN, F_FLUSH_DATA, F_CHKCLEAN, F_GLOBAL_NOCACHE,
    //    F_ADDSIGS/F_ADDFILESIGS, F_GETPROTECTIONLEVEL, F_GETCODEDIR/F_GETSIGSINFO
    {
        std::uint64_t ret = 0U;
        bool err = false;
        if (!run_fcntl(vm, host, ctx, 3, kDarwinFcntlGetown, 0U, ret, err) || err || ret != 0U) return fail("F_GETOWN init");
        if (!run_fcntl(vm, host, ctx, 3, kDarwinFcntlSetown, 4242U, ret, err) || err) return fail("F_SETOWN");
        if (!run_fcntl(vm, host, ctx, 3, kDarwinFcntlGetown, 0U, ret, err) || err || ret != 4242U) return fail("F_GETOWN 4242");
        if (!run_fcntl(vm, host, ctx, 3, kDarwinFcntlFlushData, 0U, ret, err) || err || host.sync_calls != 1) return fail("F_FLUSH_DATA");
        if (!run_fcntl(vm, host, ctx, 3, kDarwinFcntlChkclean, 0U, ret, err) || err || ret != 1U) return fail("F_CHKCLEAN");
        for (const auto cmd : {kDarwinFcntlGlobalNocache, kDarwinFcntlAddsigs, kDarwinFcntlAddfilesigs, kDarwinFcntlGetprotectionlevel}) {
            if (!run_fcntl(vm, host, ctx, 3, cmd, 0U, ret, err) || err || ret != 0U) return fail("fcntl zero-ok");
        }
        for (const auto cmd : {kDarwinFcntlGetcodedir, kDarwinFcntlGetsigsinfo}) {
            if (!run_fcntl(vm, host, ctx, 3, cmd, 0U, ret, err) || !err || ret != kDarwinErrnoEnotsup) return fail("fcntl ENOTSUP");
        }
    }

    return 0;
}
