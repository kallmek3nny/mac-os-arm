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
    std::cerr << "test_mac_necp_mremap_kdebug failed: " << msg << '\n';
    return 1;
}

void put_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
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

bool write_cstr(GuestAddressSpace& vm, std::uint64_t va, std::string_view s) {
    std::array<std::byte, 64> buf{};
    for (std::size_t i = 0; i < s.size() && i < 63U; ++i) buf[i] = static_cast<std::byte>(static_cast<unsigned char>(s[i]));
    return static_cast<bool>(vm.write(va, std::span<const std::byte>(buf.data(), s.size() + 1U)));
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

    // 1. MAC framework syscalls (#382-#390, #424-#425)
    {
        const std::uint64_t mac_va = base + 0x100U;
        const std::uint64_t str_va = base + 0x200U;
        const std::uint64_t path_va = base + 0x300U;
        std::array<std::byte, 16> mac_rec{};
        put_u64(mac_rec, 0U, 64U);
        put_u64(mac_rec, 8U, str_va);
        if (!vm.write(mac_va, mac_rec) || !write_cstr(vm, path_va, "/tmp/test")) return fail("write mac");

        // "?" optional label -> returns 0 and writes empty string
        if (!write_cstr(vm, str_va, "?sandbox")) return fail("write ?sandbox");
        if (!run_sys(vm, host, ctx, kDarwinSysMacGetProc, {mac_va}, ret, err) || err || ret != 0U) {
            return fail("__mac_get_proc ?sandbox");
        }
        std::byte b{1};
        if (!vm.read(str_va, std::span<std::byte>(&b, 1U)) || b != std::byte{0}) return fail("__mac_get_proc empty out");

        // Non-optional unknown namespace -> ENOENT
        if (!write_cstr(vm, str_va, "biba")) return fail("write biba");
        if (!run_sys(vm, host, ctx, kDarwinSysMacGetProc, {mac_va}, ret, err) || !err || ret != kDarwinErrnoEnoent) {
            return fail("__mac_get_proc ENOENT");
        }

        // "*" wildcard on file, fd, pid(self) -> 0; pid(other) -> ESRCH; fd(-1) -> EBADF
        if (!write_cstr(vm, str_va, "*")) return fail("write *");
        if (!run_sys(vm, host, ctx, kDarwinSysMacGetFile, {path_va, mac_va}, ret, err) || err) return fail("__mac_get_file");
        if (!write_cstr(vm, str_va, "*")) return fail("write * 2");
        if (!run_sys(vm, host, ctx, kDarwinSysMacGetFd, {3U, mac_va}, ret, err) || err) return fail("__mac_get_fd");
        if (!run_sys(vm, host, ctx, kDarwinSysMacGetFd, {static_cast<std::uint64_t>(-1LL), mac_va}, ret, err) || !err || ret != kDarwinErrnoEbadf) {
            return fail("__mac_get_fd EBADF");
        }
        if (!write_cstr(vm, str_va, "*")) return fail("write * 3");
        if (!run_sys(vm, host, ctx, kDarwinSysMacGetPid, {self, mac_va}, ret, err) || err) return fail("__mac_get_pid self");
        if (!run_sys(vm, host, ctx, kDarwinSysMacGetPid, {self + 55U, mac_va}, ret, err) || !err || ret != kDarwinErrnoEsrch) {
            return fail("__mac_get_pid ESRCH");
        }
        if (!write_cstr(vm, str_va, "*")) return fail("write * 4");
        if (!run_sys(vm, host, ctx, kDarwinSysMacSetProc, {mac_va}, ret, err) || !err || ret != kDarwinErrnoEperm) {
            return fail("__mac_set_proc EPERM");
        }
        // buflen == 0 -> EINVAL
        put_u64(mac_rec, 0U, 0U);
        if (!vm.write(mac_va, mac_rec)) return fail("write zero buflen");
        if (!run_sys(vm, host, ctx, kDarwinSysMacGetProc, {mac_va}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("__mac_get_proc EINVAL");
        }
    }

    // 2. kdebug_typefilter (#177)
    {
        const std::uint64_t ava = base + 0x400U;
        const std::uint64_t sva = base + 0x408U;
        if (!run_sys(vm, host, ctx, kDarwinSysKdebugTypefilter, {ava, sva}, ret, err) || err || ret != 0U) {
            return fail("kdebug_typefilter");
        }
        std::array<std::byte, 8> ab{}, sb{};
        if (!vm.read(ava, ab) || !vm.read(sva, sb)) return fail("read typefilter out");
        const std::uint64_t map_va = get_u64(ab, 0U);
        const std::uint64_t map_sz = get_u64(sb, 0U);
        if (map_va == 0U || map_sz != 8192U) return fail("kdebug_typefilter values");
        std::array<std::byte, 16> sample{};
        sample.fill(std::byte{0x7f});
        if (!vm.read(map_va, sample) || sample[0] != std::byte{0}) return fail("kdebug_typefilter readable zeroed page");
        if (!run_sys(vm, host, ctx, kDarwinSysKdebugTypefilter, {0U, sva}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("kdebug_typefilter null EINVAL");
        }
    }

    // 3. mremap_encrypted (#489), netagent_trigger (#490), necp_session_open/action (#522/#523), privileged EPERM
    {
        if (!run_sys(vm, host, ctx, kDarwinSysMremapEncrypted, {base, 0x4000U, 0U, 0x0100000cU, 0U}, ret, err) || err) {
            return fail("mremap_encrypted cryptid=0");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysMremapEncrypted, {base, 0x4000U, 1U, 0x0100000cU, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEnotsup) {
            return fail("mremap_encrypted cryptid=1 ENOTSUP");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysMremapEncrypted, {base, 0x4000U, 99U, 0U, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEinval) {
            return fail("mremap_encrypted bad cryptid EINVAL");
        }

        const std::uint64_t uva = base + 0x500U;
        std::array<std::byte, 16> uuid{};
        if (!vm.write(uva, uuid)) return fail("write zero uuid");
        if (!run_sys(vm, host, ctx, kDarwinSysNetagentTrigger, {uva, 16U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("netagent_trigger zero uuid EINVAL");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysNetagentTrigger, {uva, 8U}, ret, err) || !err || ret != kDarwinErrnoErange) {
            return fail("netagent_trigger bad len ERANGE");
        }
        uuid[0] = std::byte{0x42};
        if (!vm.write(uva, uuid)) return fail("write nonzero uuid");
        if (!run_sys(vm, host, ctx, kDarwinSysNetagentTrigger, {uva, 16U}, ret, err) || !err || ret != kDarwinErrnoEnoent) {
            return fail("netagent_trigger ENOENT");
        }

        if (!run_sys(vm, host, ctx, kDarwinSysNecpSessionOpen, {0U}, ret, err) || !err || ret != kDarwinErrnoEacces) {
            return fail("necp_session_open EACCES");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysNecpSessionAction, {3U, 1U, 0U, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEbadf) {
            return fail("necp_session_action EBADF");
        }
        for (const auto sys : {kDarwinSysMount, kDarwinSysUnmount, kDarwinSysAcct, kDarwinSysReboot,
                               kDarwinSysQuotactl, kDarwinSysAudit, kDarwinSysFsSnapshot,
                               kDarwinSysStackSnapshotWithConfig, kDarwinSysMicrostackshot, kDarwinSysPivotRoot}) {
            if (!run_sys(vm, host, ctx, sys, {0U, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEperm) {
                return fail("privileged syscall EPERM");
            }
        }
    }

    return 0;
}
