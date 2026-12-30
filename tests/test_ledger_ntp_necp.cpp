#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <span>
#include <string_view>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_ledger_ntp_necp failed: " << msg << '\n';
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

std::uint64_t get_u64(std::span<const std::byte> b, std::size_t o) {
    std::uint64_t v = 0U;
    for (std::size_t i = 0; i < 8U; ++i) v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

class MockHost final : public DarwinHostServices {
public:
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
    HostWallClockResult wall_clock() override { return {1767000000LL, 123456U, 0U}; }
};

SyscallDispatchResult run_sys(GuestAddressSpace& vm, DarwinHostServices& host, MachContext& ctx,
                              std::uint64_t num, std::initializer_list<std::uint64_t> args,
                              std::uint64_t& ret_out, bool& err_out) {
    CpuState st{};
    st.x[16] = num;
    std::size_t idx = 0U;
    for (const auto a : args) {
        if (idx < 8U) st.x[idx++] = a;
    }
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx);
    err_out = (st.pstate & kA64PstateCarry) != 0U;
    ret_out = st.x[0];
    return res;
}

} // namespace

int main() {
    GuestAddressSpace vm;
    const std::uint64_t base = 0x10000000ULL;
    if (!vm.map(base, 0x10000U, Protection::read | Protection::write)) return fail("map vm");

    MockHost host;
    MachContext ctx;
    std::uint64_t ret = 0U;
    bool err = false;
    const auto self = static_cast<std::uint64_t>(ctx.process_id());

    // 1. ledger (#373): INFO, TEMPLATE_INFO, ENTRY_INFO, ENTRY_INFO_V2, LIMIT -> EINVAL, unknown pid -> ESRCH
    {
        const std::uint64_t buf_va = base + 0x100U;
        const std::uint64_t len_va = base + 0x800U;
        if (!run_sys(vm, host, ctx, kDarwinSysLedger, {static_cast<std::uint64_t>(kDarwinLedgerInfo), self, buf_va, 0U}, ret, err) || err) {
            return fail("ledger INFO");
        }
        std::array<std::byte, kDarwinLedgerInfoSize> linfo{};
        if (!vm.read(buf_va, linfo) ||
            std::string_view{reinterpret_cast<const char*>(linfo.data())} != "task" ||
            get_u64(linfo, 32U) != self ||
            get_u64(linfo, 40U) != 3ULL) {
            return fail("ledger INFO fields");
        }

        std::array<std::byte, 4> lb{};
        put_u32(lb, 0U, 8U);
        if (!vm.write(len_va, lb)) return fail("write len");
        if (!run_sys(vm, host, ctx, kDarwinSysLedger, {static_cast<std::uint64_t>(kDarwinLedgerTemplateInfo), buf_va, len_va, 0U}, ret, err) || err) {
            return fail("ledger TEMPLATE_INFO");
        }
        if (!vm.read(len_va, lb) || get_u32(lb, 0U) != 3U) return fail("ledger TEMPLATE_INFO count");
        std::array<std::byte, kDarwinLedgerTemplateInfoSize * 3U> tmpls{};
        if (!vm.read(buf_va, tmpls) ||
            std::string_view{reinterpret_cast<const char*>(tmpls.data())} != "cpu_time" ||
            std::string_view{reinterpret_cast<const char*>(tmpls.data() + kDarwinLedgerTemplateInfoSize)} != "phys_footprint") {
            return fail("ledger TEMPLATE_INFO names");
        }

        ctx.set_slice_instructions(4321U);
        put_u32(lb, 0U, 8U);
        if (!vm.write(len_va, lb)) return fail("write len v2");
        if (!run_sys(vm, host, ctx, kDarwinSysLedger, {static_cast<std::uint64_t>(kDarwinLedgerEntryInfoV2), self, buf_va, len_va}, ret, err) || err) {
            return fail("ledger ENTRY_INFO_V2");
        }
        if (!vm.read(len_va, lb) || get_u32(lb, 0U) != 3U) return fail("ledger ENTRY_INFO_V2 count");
        std::array<std::byte, kDarwinLedgerEntryInfoV2Size * 3U> ents{};
        if (!vm.read(buf_va, ents) ||
            get_u64(ents, 0U) != 4321ULL ||
            get_u64(ents, kDarwinLedgerEntryInfoV2Size) != GuestAddressSpace::kPageSize ||
            get_u64(ents, kDarwinLedgerEntryInfoV2Size + 48U) != GuestAddressSpace::kPageSize) {
            return fail("ledger ENTRY_INFO_V2 values");
        }

        if (!run_sys(vm, host, ctx, kDarwinSysLedger, {static_cast<std::uint64_t>(kDarwinLedgerLimit), self, buf_va, 0U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("ledger LIMIT EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysLedger, {static_cast<std::uint64_t>(kDarwinLedgerInfo), self + 99U, buf_va, 0U}, ret, err) || !err || ret != kDarwinErrnoEsrch) {
            return fail("ledger bad pid ESRCH");
        }
    }

    // 2. ntp_gettime (#528) & ntp_adjtime (#527)
    {
        const std::uint64_t ntv_va = base + 0x1000U;
        if (!run_sys(vm, host, ctx, kDarwinSysNtpGettime, {ntv_va}, ret, err) || err || ret != 0U) return fail("ntp_gettime");
        std::array<std::byte, kDarwinNtptimeval64Size> ntv{};
        if (!vm.read(ntv_va, ntv) || get_u64(ntv, 0U) != 1767000000ULL || get_u64(ntv, 8U) != 123456000ULL || get_u32(ntv, 40U) != 0U) {
            return fail("ntp_gettime values");
        }

        const std::uint64_t tx_va = base + 0x1100U;
        std::array<std::byte, kDarwinTimex64Size> tx{};
        if (!vm.write(tx_va, tx)) return fail("write tx 0");
        if (!run_sys(vm, host, ctx, kDarwinSysNtpAdjtime, {tx_va}, ret, err) || err || ret != 0U) return fail("ntp_adjtime read-only");
        if (!vm.read(tx_va, tx) || get_u64(tx, 24U) != 500000ULL) return fail("ntp_adjtime maxerror");
        put_u32(tx, 0U, 1U /* MOD_OFFSET */);
        if (!vm.write(tx_va, tx)) return fail("write tx mod");
        if (!run_sys(vm, host, ctx, kDarwinSysNtpAdjtime, {tx_va}, ret, err) || !err || ret != kDarwinErrnoEperm) {
            return fail("ntp_adjtime modify EPERM");
        }
    }

    // 3. necp_match_policy (#460) & privileged syscalls (#56, #61, #122, #140, #243)
    {
        const std::uint64_t pva = base + 0x2000U;
        const std::uint64_t rva = base + 0x2200U;
        std::array<std::byte, 8> params{std::byte{1}, std::byte{0}, std::byte{4}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}};
        if (!vm.write(pva, params)) return fail("write necp params");
        if (!run_sys(vm, host, ctx, kDarwinSysNecpMatchPolicy, {pva, params.size(), rva}, ret, err) || err || ret != 0U) {
            return fail("necp_match_policy");
        }
        std::array<std::byte, kDarwinNecpAggregateResultSize> nres{};
        if (!vm.read(rva, nres) || get_u32(nres, 0U) != 1U || get_u32(nres, 16U) != 1U) {
            return fail("necp_match_policy result");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysNecpMatchPolicy, {pva, 0U, rva}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("necp_match_policy empty EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysInitgroups, {32U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("initgroups >16 EINVAL");
        }
        for (const auto sys : {kDarwinSysInitgroups, kDarwinSysRevoke, kDarwinSysChroot, kDarwinSysSettimeofday, kDarwinSysAdjtime}) {
            if (!run_sys(vm, host, ctx, sys, {1U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEperm) {
                return fail("priv syscall EPERM");
            }
        }
    }

    return 0;
}
