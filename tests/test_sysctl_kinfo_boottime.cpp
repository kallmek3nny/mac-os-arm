#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_sysctl_kinfo_boottime failed: " << msg << '\n';
    return 1;
}

bool carry_set(const CpuState& st) {
    return (st.pstate & kA64PstateCarry) != 0U;
}

void write_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

void write_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

std::uint16_t read_u16(std::span<const std::byte> b, std::size_t o) {
    return static_cast<std::uint16_t>(
        std::to_integer<unsigned char>(b[o]) |
        (static_cast<std::uint16_t>(std::to_integer<unsigned char>(b[o + 1U])) << 8U));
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

class MockClockHost final : public DarwinHostServices {
public:
    std::uint32_t tick{0};
    std::vector<HostChildExit> children;
    std::span<const HostChildExit> unreaped_children() const noexcept override { return children; }

    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }

    HostWallClockResult wall_clock() override {
        ++tick;
        return {1760000100LL, 1000U + tick * 77U, 0U};
    }

    HostMonotonicTimeResult monotonic_time() override {
        return {50ULL * 1000000000ULL + static_cast<std::uint64_t>(tick) * 1000ULL, 0U};
    }
};

} // namespace

int main() {
    GuestAddressSpace vm;
    constexpr std::uint64_t kMem = 0x100200000ULL;
    if (!vm.map(kMem, 32768U, Protection::read | Protection::write)) return fail("map mem");

    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    MockClockHost host;
    MachContext ctx;
    const std::uint32_t pid = ctx.process_id();
    ctx.set_parent_process_id(0x10002U);
    ctx.set_process_group_id(0x10009U);
    ctx.set_session_id(0x10008U);
    ctx.set_process_priority(-4);
    ctx.set_executable_path("/usr/local/bin/sample_app");

    const std::uint64_t name_buf = kMem;
    const std::uint64_t out_buf = kMem + 0x100U;
    const std::uint64_t len_buf = kMem + 0x1000U;

    const auto run_byname = [&](const char* name, std::uint64_t cap) {
        const std::size_t n = std::strlen(name);
        (void)vm.write(name_buf, std::as_bytes(std::span{name, n}));
        std::array<std::byte, 8> lb{};
        write_u64(lb, 0U, cap);
        (void)vm.write(len_buf, lb);
        CpuState st{};
        st.x[0] = name_buf;
        st.x[1] = n;
        st.x[2] = cap ? out_buf : 0U;
        st.x[3] = len_buf;
        st.x[16] = kDarwinSysSysctlbyname;
        (void)dispatch_darwin_syscall(st, vm, exec, host, ctx);
        return std::pair<bool, std::uint64_t>{!carry_set(st), st.x[0]};
    };

    const auto run_mib = [&](std::span<const std::int32_t> mib, std::uint64_t cap, std::uint64_t address = 0) {
        std::vector<std::byte> mb(mib.size() * 4U);
        for (std::size_t i = 0; i < mib.size(); ++i) write_u32(mb, i * 4U, static_cast<std::uint32_t>(mib[i]));
        (void)vm.write(name_buf, mb);
        std::array<std::byte, 8> lb{};
        write_u64(lb, 0U, cap);
        (void)vm.write(len_buf, lb);
        CpuState st{};
        st.x[0] = name_buf;
        st.x[1] = mib.size();
        st.x[2] = address ? address : (cap ? out_buf : 0U);
        st.x[3] = len_buf;
        st.x[16] = kDarwinSysSysctl;
        (void)dispatch_darwin_syscall(st, vm, exec, host, ctx);
        return std::pair<bool, std::uint64_t>{!carry_set(st), st.x[0]};
    };

    // 1. kern.boottime stability across consecutive reads (prevents libsystem_c spin loop!)
    {
        if (!run_byname("kern.boottime", 16U).first) return fail("kern.boottime read 1");
        std::array<std::byte, 16> tv1{}, tv2{};
        if (!vm.read(out_buf, tv1)) return fail("read tv1");
        const std::array<std::int32_t, 2> oid{1, 21};
        if (!run_mib(oid, 16U).first) return fail("kern.boottime OID {1,21}");
        if (!vm.read(out_buf, tv2)) return fail("read tv2");
        if (tv1 != tv2 || read_u64(tv1, 0U) == 0ULL) return fail("kern.boottime unstable or zero");
    }

    // 2. kern.bootargs returns empty NUL-terminated string
    {
        if (!run_byname("kern.bootargs", 32U).first) return fail("kern.bootargs");
        std::array<std::byte, 8> lb{};
        if (!vm.read(len_buf, lb) || read_u64(lb, 0U) != 1ULL) return fail("kern.bootargs len != 1");
        std::array<std::byte, 1> ch{};
        if (!vm.read(out_buf, ch) || ch[0] != std::byte{0}) return fail("kern.bootargs not empty");
    }

    // 3. CTL_KERN / KERN_PROC / KERN_PROC_PID -> exact 648-byte LP64 struct kinfo_proc
    {
        const std::array<std::int32_t, 4> mib_self{1, 14, 1, static_cast<std::int32_t>(pid)};
        if (!run_mib(mib_self, 0U).first) return fail("KERN_PROC_PID size query");
        std::array<std::byte, 8> lb{};
        if (!vm.read(len_buf, lb) || read_u64(lb, 0U) != 6 * 648ULL) return fail("KERN_PROC_PID size estimate");

        // Short buffer -> ENOMEM
        const auto short_r = run_mib(mib_self, 128U);
        if (short_r.first || short_r.second != kDarwinErrnoEnomem) return fail("KERN_PROC_PID short != ENOMEM");

        // Full read
        if (!run_mib(mib_self, 648U).first) return fail("KERN_PROC_PID read");
        std::vector<std::byte> kp(648U);
        if (!vm.read(out_buf, kp)) return fail("read kinfo_proc");
        if (read_u32(kp, 32U) != 4U /* P_LP64 */ ||
            std::to_integer<unsigned char>(kp[36U]) != 2U /* SRUN */ ||
            read_u32(kp, 40U) != pid ||
            read_u32(kp, 44U) != 0U /* untraced p_oppid */ ||
            kp[242] != std::byte{0xfc} || read_u16(kp, 280) || read_u32(kp, 612) ||
            std::memcmp(kp.data() + 243U, "sample_app\0", 11U) != 0 ||
            read_u32(kp, 392U) != kDarwinSyntheticUserId ||
            read_u32(kp, 400U) != kDarwinSyntheticGroupId ||
            read_u32(kp, 420U) != kDarwinSyntheticUserId ||
            read_u16(kp, 424U) != 1U ||
            read_u32(kp, 428U) != kDarwinSyntheticGroupId ||
            read_u32(kp, 560U) != 0x10002U ||
            read_u32(kp, 564U) != 0x10009U ||
            std::memcmp(kp.data() + 616U, "macosarm\0", 9U) != 0) {
            return fail("kinfo_proc fields mismatch");
        }

        // Non-matching PID -> 0 bytes
        const std::array<std::int32_t, 4> mib_other{1, 14, 1, 999999};
        if (!run_mib(mib_other, 648U).first) return fail("KERN_PROC_PID non-match");
        if (!vm.read(len_buf, lb) || read_u64(lb, 0U) != 0ULL) return fail("KERN_PROC_PID non-match len != 0");

        // KERN_PROC_ALL, KERN_PROC_PGRP, KERN_PROC_SESSION, KERN_PROC_UID
        const std::array<std::int32_t, 3> mib_all{1, 14, 0};
        if (!run_mib(mib_all, 648U).first || !vm.read(len_buf, lb) || read_u64(lb, 0U) != 648ULL) {
            return fail("KERN_PROC_ALL failed");
        }
        const std::array<std::int32_t, 4> mib_pgrp{1, 14, 2, 0x10009};
        if (!run_mib(mib_pgrp, 648U).first || !vm.read(len_buf, lb) || read_u64(lb, 0U) != 648ULL) {
            return fail("KERN_PROC_PGRP failed");
        }
        const std::array<std::int32_t, 4> mib_sid{1, 14, 3, 0x10008};
        if (!run_mib(mib_sid, 648U).first || !vm.read(len_buf, lb) || read_u64(lb, 0U) != 648ULL) {
            return fail("KERN_PROC_SESSION failed");
        }
        const std::array<std::int32_t, 4> mib_uid{1, 14, 5, 501};
        if (!run_mib(mib_uid, 648U).first || !vm.read(len_buf, lb) || read_u64(lb, 0U) != 648ULL) {
            return fail("KERN_PROC_UID failed");
        }

        // One child is in our process group, another started its own session.
        host.children = {{1101, 0x10009, 0x10008, 0x1b00, 0x6712341bU, 7}, {1102, 1102, 1102, 15}};
        std::memcpy(host.children[0].name.data(), "sixteen-byte-app-long", 22);
        std::memcpy(host.children[1].name.data(), "other", 6);
        constexpr std::size_t width = 648;
        constexpr std::array<std::int32_t, 4> child{1, 14, 1, 1101}, group{1, 14, 2, 1102};
        constexpr std::array<std::int32_t, 4> other_uid{1, 14, 5, 0}, ruid{1, 14, 6, 501}, tty{1, 14, 4, -1};
        const auto size_is = [&](std::span<const std::int32_t> mib, std::uint64_t cap, std::uint64_t want) {
            return run_mib(mib, cap).first && vm.read(len_buf, lb) && read_u64(lb, 0) == want * width;
        };
        const auto before = host.tick;
        if (!size_is(mib_all, 0, 8) || !size_is(child, 0, 6) || !size_is(mib_other, 0, 5) ||
            !size_is(mib_pgrp, 0, 7) || !size_is(tty, 0, 8) || !size_is(other_uid, 0, 8) || host.tick != before) {
            return fail("KERN_PROCSLOP and early vs. copyout-only process filters");
        }
        std::array<std::byte, width * 3 + 1> rows{};
        rows.fill(std::byte{0xa5});
        if (!vm.write(out_buf, rows) || !size_is(mib_all, UINT64_MAX, 3) || !vm.read(out_buf, rows) ||
            read_u32(rows, 40) != pid || read_u32(rows, width + 40) != 1101 || read_u32(rows, 2 * width + 40) != 1102 ||
            rows.back() != std::byte{0xa5} || host.tick != before + 1) return fail("live process then complete zombie records");
        if (!size_is(child, width, 1) || !vm.read(out_buf, kp) || read_u32(kp, 32) != 0x2004 ||
            kp[36] != std::byte{5} || read_u32(kp, 40) != 1101 || read_u32(kp, 44) || kp[242] != std::byte{7} ||
            std::memcmp(kp.data() + 243, "sixteen-byte-app", 17) || read_u16(kp, 280) != 0xffff ||
            read_u32(kp, 560) != pid || read_u32(kp, 564) != 0x10009 || read_u32(kp, 612)) {
            return fail("zombie identity, command limit and saturated extended exit status");
        }
        if (!size_is(group, width, 1) || !vm.read(out_buf, kp) || read_u32(kp, 40) != 1102 ||
            read_u16(kp, 280) != 15 || read_u32(kp, 612) != 2 || std::memcmp(kp.data() + 243, "other", 6) ||
            !size_is(mib_sid, 2 * width, 2) || !size_is(mib_pgrp, 2 * width, 2) || !size_is(ruid, 3 * width, 3) ||
            !size_is(other_uid, width, 0) || !size_is(tty, width, 0)) return fail("process filters, session leader and signal");

        rows.fill(std::byte{0x6d});
        if (!vm.write(out_buf, rows)) return fail("prepare short read");
        const auto partial = run_mib(mib_all, 3 * width - 1);
        if (partial.first || partial.second != kDarwinErrnoEnomem || !vm.read(len_buf, lb) || read_u64(lb, 0) ||
            !vm.read(out_buf, rows) || read_u32(rows, 40) != pid || read_u32(rows, width + 40) != 1101 ||
            !std::all_of(rows.begin() + 2 * width, rows.end(), [](auto b) { return b == std::byte{0x6d}; })) {
            return fail("ENOMEM must leave complete records, untouched suffix and zero oldidx");
        }
        const auto last = kMem + 32768 - width;
        const auto fault = run_mib(mib_all, 3 * width, last);
        if (fault.first || fault.second != kDarwinErrnoEfault || !vm.read(len_buf, lb) || read_u64(lb, 0) != 3 * width ||
            !vm.read(last, kp) || read_u32(kp, 40) != pid) return fail("later copyout fault preserves length and first record");
        host.children.clear();
        if (!size_is(child, width, 0) || !size_is(mib_all, width, 1)) return fail("reaped children remain visible");
    }

    return 0;
}
