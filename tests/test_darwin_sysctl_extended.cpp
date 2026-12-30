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

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_darwin_sysctl_extended failed: " << msg << '\n';
    return 1;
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

class MockHost final : public DarwinHostServices {
public:
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
    HostPhysicalMemoryResult physical_memory() override { return {8ULL * 1024ULL * 1024ULL * 1024ULL, 0U}; }
};

bool query_byname(GuestAddressSpace& vm, MockHost& host, MachContext& ctx, std::uint64_t base,
                  std::string_view name, std::vector<std::byte>& out_bytes) {
    const std::uint64_t name_va = base + 0x100U;
    const std::uint64_t out_va = base + 0x300U;
    const std::uint64_t len_va = base + 0x500U;
    std::vector<std::byte> nb(name.size() + 1U, std::byte{0});
    for (std::size_t i = 0; i < name.size(); ++i) nb[i] = static_cast<std::byte>(static_cast<unsigned char>(name[i]));
    if (!vm.write(name_va, nb)) return false;
    std::array<std::byte, 8> lb{};
    put_u64(lb, 0U, 256U);
    if (!vm.write(len_va, lb)) return false;

    CpuState st{};
    st.x[0] = name_va;
    st.x[1] = name.size();
    st.x[2] = out_va;
    st.x[3] = len_va;
    st.x[16] = kDarwinSysSysctlbyname;
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto r = dispatch_darwin_syscall(st, vm, exec, host, ctx);
    if (r.error != SyscallDispatchError::none || (st.pstate & kA64PstateCarry) != 0U) return false;
    if (!vm.read(len_va, lb)) return false;
    const std::uint64_t sz = get_u64(lb, 0U);
    if (sz > 256U) return false;
    out_bytes.resize(static_cast<std::size_t>(sz));
    return sz == 0U || static_cast<bool>(vm.read(out_va, out_bytes));
}

} // namespace

int main() {
    GuestAddressSpace vm;
    const std::uint64_t base = 0x10000000ULL;
    if (!vm.map(base, 0x10000U, Protection::read | Protection::write)) return fail("map vm");
    MockHost host;
    MachContext ctx;
    std::vector<std::byte> out;

    // 1. sysctl.proc_translated, kern.clockrate, kern.bootsessionuuid, kern.ipc.*, kern.maxproc, kern.usrstack64
    if (!query_byname(vm, host, ctx, base, "sysctl.proc_translated", out) || out.size() != 4U || get_u32(out, 0U) != 0U) {
        return fail("sysctl.proc_translated");
    }
    if (!query_byname(vm, host, ctx, base, "kern.clockrate", out) || out.size() != 20U ||
        get_u32(out, 0U) != 100U || get_u32(out, 4U) != 10000U) {
        return fail("kern.clockrate");
    }
    if (!query_byname(vm, host, ctx, base, "kern.bootsessionuuid", out) ||
        std::string_view{reinterpret_cast<const char*>(out.data())} != "00000000-0000-4000-8000-000000000027") {
        return fail("kern.bootsessionuuid");
    }
    if (!query_byname(vm, host, ctx, base, "kern.ipc.maxsockbuf", out) || out.size() != 4U || get_u32(out, 0U) != 8388608U) {
        return fail("kern.ipc.maxsockbuf");
    }
    if (!query_byname(vm, host, ctx, base, "kern.ipc.somaxconn", out) || out.size() != 4U || get_u32(out, 0U) != 128U) {
        return fail("kern.ipc.somaxconn");
    }
    if (!query_byname(vm, host, ctx, base, "kern.maxproc", out) || out.size() != 4U || get_u32(out, 0U) != 4096U) {
        return fail("kern.maxproc");
    }
    if (!query_byname(vm, host, ctx, base, "kern.usrstack64", out) || out.size() != 8U || get_u64(out, 0U) != 0x700800000ULL) {
        return fail("kern.usrstack64");
    }

    // 2. vm.loadavg (24B), vm.swapusage (32B), vm.pagesize
    if (!query_byname(vm, host, ctx, base, "vm.loadavg", out) || out.size() != 24U || get_u64(out, 16U) != 2048ULL) {
        return fail("vm.loadavg");
    }
    if (!query_byname(vm, host, ctx, base, "vm.swapusage", out) || out.size() != 32U ||
        get_u32(out, 24U) != 16384U || get_u32(out, 28U) != 1U) {
        return fail("vm.swapusage");
    }
    if (!query_byname(vm, host, ctx, base, "vm.pagesize", out) || out.size() != 4U || get_u32(out, 0U) != 16384U) {
        return fail("vm.pagesize");
    }

    // 3. hw.perflevel0.*, hw.optional.arm.FEAT_*, hw.memsize_usable, hw.product, user.cs_path
    if (!query_byname(vm, host, ctx, base, "hw.perflevel0.name", out) ||
        std::string_view{reinterpret_cast<const char*>(out.data())} != "Performance") {
        return fail("hw.perflevel0.name");
    }
    if (!query_byname(vm, host, ctx, base, "hw.perflevel0.logicalcpu", out) || out.size() != 4U || get_u32(out, 0U) != 1U) {
        return fail("hw.perflevel0.logicalcpu");
    }
    if (!query_byname(vm, host, ctx, base, "hw.optional.arm.FEAT_PAuth", out) || out.size() != 4U || get_u32(out, 0U) != 1U) {
        return fail("hw.optional.arm.FEAT_PAuth");
    }
    if (!query_byname(vm, host, ctx, base, "hw.optional.arm.FEAT_BTI", out) || out.size() != 4U || get_u32(out, 0U) != 0U) {
        return fail("hw.optional.arm.FEAT_BTI");
    }
    if (!query_byname(vm, host, ctx, base, "hw.memsize_usable", out) || out.size() != 8U ||
        get_u64(out, 0U) != 8ULL * 1024ULL * 1024ULL * 1024ULL) {
        return fail("hw.memsize_usable");
    }
    if (!query_byname(vm, host, ctx, base, "user.cs_path", out) ||
        std::string_view{reinterpret_cast<const char*>(out.data())} != "/usr/bin:/bin:/usr/sbin:/sbin") {
        return fail("user.cs_path");
    }

    return 0;
}
