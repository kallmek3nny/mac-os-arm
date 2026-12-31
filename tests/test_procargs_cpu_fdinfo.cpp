#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_procargs_cpu_fdinfo failed: " << msg << '\n';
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

class MockFdHost final : public DarwinHostServices {
public:
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }

    HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        if (fd == 3 || fd == 4 || fd == 5) return {0U, kDarwinOpenReadOnly, 0U};
        return {0U, 0U, kDarwinErrnoEbadf};
    }

    HostStatResult file_status(std::int32_t fd) override {
        HostStatResult r{};
        if (fd == 3) { r.status.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0644U); r.status.inode = 11U; r.status.size = 42; return r; }
        if (fd == 4) { r.status.mode = static_cast<std::uint16_t>(kDarwinModeFifo | 0600U); r.status.inode = 22U; return r; }
        if (fd == 5) { r.status.mode = static_cast<std::uint16_t>(kDarwinModeCharDevice | 0600U); r.status.inode = 33U; return r; }
        r.error = kDarwinErrnoEbadf;
        return r;
    }

    std::uint32_t descriptor_bytes_available(std::int32_t fd, std::uint32_t& bytes) override {
        if (fd == 4) { bytes = 19U; return 0U; }
        return kDarwinErrnoEnotty;
    }

    std::vector<HostProcFdEntry> list_open_descriptors() override {
        return {{3, 1U /* VNODE */}, {4, 6U /* PIPE */}, {5, 5U /* KQUEUE */}};
    }

    HostProcFdVnodeInfo describe_descriptor_vnode(std::int32_t fd) override {
        if (fd != 3) return {0U, 0, 0U, {}, {}, kDarwinErrnoEnotsup};
        HostProcFdVnodeInfo info{};
        info.open_flags = kDarwinOpenReadOnly;
        info.offset = 7;
        info.status.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0644U);
        info.status.inode = 11U;
        info.status.size = 42;
        info.path = "/tmp/m51.txt";
        return info;
    }
};

} // namespace

int main() {
    GuestAddressSpace vm;
    constexpr std::uint64_t kMem = 0x100200000ULL;
    if (!vm.map(kMem, 65536U, Protection::read | Protection::write)) return fail("map mem");

    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    MockFdHost host;
    MachContext ctx;
    const std::uint32_t pid = ctx.process_id();
    ctx.set_executable_path("/usr/local/bin/demo51");
    ctx.set_executable_arguments({"/usr/local/bin/demo51", "--mode", "fast"});
    ctx.set_executable_environment({"PATH=/usr/bin", "M51=YES"});
    const auto fp = ctx.create_fileport(std::make_shared<int>(99));
    if (!fp) return fail("create_fileport");

    const std::uint64_t name_buf = kMem;
    const std::uint64_t out_buf = kMem + 0x200U;
    const std::uint64_t len_buf = kMem + 0x2000U;

    const auto byname = [&](const char* name, std::uint64_t cap) {
        const std::size_t n = std::strlen(name);
        (void)vm.write(name_buf, std::as_bytes(std::span{name, n}));
        std::array<std::byte, 8> lb{};
        write_u64(lb, 0U, cap);
        (void)vm.write(len_buf, lb);
        CpuState st{};
        st.x[0] = name_buf; st.x[1] = n; st.x[2] = out_buf; st.x[3] = len_buf;
        st.x[16] = kDarwinSysSysctlbyname;
        (void)dispatch_darwin_syscall(st, vm, exec, host, ctx);
        return !carry_set(st);
    };

    const auto bymib = [&](std::span<const std::int32_t> mib, std::uint64_t cap,
                           std::uint32_t error = 0, std::uint64_t address = 0) {
        std::vector<std::byte> mb(mib.size() * 4U);
        for (std::size_t i = 0; i < mib.size(); ++i) write_u32(mb, i * 4U, static_cast<std::uint32_t>(mib[i]));
        (void)vm.write(name_buf, mb);
        std::array<std::byte, 8> lb{};
        write_u64(lb, 0U, cap);
        (void)vm.write(len_buf, lb);
        CpuState st{};
        st.x[0] = name_buf; st.x[1] = mib.size(); st.x[2] = address ? address : (cap ? out_buf : 0U); st.x[3] = len_buf;
        st.x[16] = kDarwinSysSysctl;
        return dispatch_darwin_syscall(st, vm, exec, host, ctx) && carry_set(st) == (error != 0) && st.x[0] == error;
    };

    // 1. KERN_PROCARGS2 ({1, 49, pid}) & KERN_PROCARGS ({1, 38, pid})
    {
        const std::array<std::int32_t, 3> mib2{1, 49, static_cast<std::int32_t>(pid)};
        if (!bymib(mib2, 1024U)) return fail("KERN_PROCARGS2 failed");
        std::array<std::byte, 8> lb{};
        if (!vm.read(len_buf, lb)) return fail("read len");
        const std::uint64_t sz = read_u64(lb, 0U);
        // Four-byte argc, 24-byte padded path and 56 bytes of argv/envp
        // followed by the terminating NUL and LP64 padding.
        if (sz != 4 + 24 + 64) return fail("KERN_PROCARGS2 size invalid");
        std::vector<std::byte> buf(static_cast<std::size_t>(sz));
        if (!vm.read(out_buf, buf)) return fail("read procargs2");
        if (read_u32(buf, 0U) != 3U) return fail("KERN_PROCARGS2 argc != 3");
        const char* p = reinterpret_cast<const char*>(buf.data() + 4U);
        const char* end = reinterpret_cast<const char*>(buf.data() + buf.size());
        if (std::strcmp(p, "/usr/local/bin/demo51") != 0) return fail("exec_path mismatch");
        p += std::strlen(p) + 1U;
        while (p < end && *p == '\0') ++p;
        if (p >= end || p != reinterpret_cast<const char*>(buf.data()) + 4 + 24 ||
            std::strcmp(p, "/usr/local/bin/demo51") != 0) return fail("argv[0] or path padding mismatch");
        p += std::strlen(p) + 1U;
        if (p >= end || std::strcmp(p, "--mode") != 0) return fail("argv[1] mismatch");
        p += std::strlen(p) + 1U;
        if (p >= end || std::strcmp(p, "fast") != 0) return fail("argv[2] mismatch");
        p += std::strlen(p) + 1U;
        if (p >= end || std::strcmp(p, "PATH=/usr/bin") != 0) return fail("envp[0] mismatch");
        p += std::strlen(p) + 1U;
        if (p >= end || std::strcmp(p, "M51=YES") != 0) return fail("envp[1] mismatch");

        const std::array<std::int32_t, 3> mib_bad{1, 49, 999999};
        const std::array<std::int32_t, 3> mib1{1, 38, static_cast<std::int32_t>(pid)};
        const auto body = sz - 4;
        const auto length_is = [&](std::uint64_t expected) {
            return vm.read(len_buf, lb) && read_u64(lb, 0) == expected;
        };
        if (!bymib(mib_bad, 1024, kDarwinErrnoEinval) || !length_is(1024) ||
            !bymib(mib2, 0) || !length_is(sz) || !bymib(mib1, 0) || !length_is(body + 1024 + 24)) {
            return fail("procargs PID or null-buffer estimates");
        }
        constexpr std::uint64_t max_args = 1024 * 1024;
        if (!bymib(mib2, 4, kDarwinErrnoEinval) || !length_is(4) ||
            !bymib(mib2, 1, kDarwinErrnoEinval) || !bymib(mib2, UINT64_MAX, kDarwinErrnoEinval) ||
            !bymib(mib1, 0, kDarwinErrnoEinval, out_buf) || !bymib(mib1, max_args + 1, kDarwinErrnoEinval) ||
            !bymib(mib2, max_args + 4) || !length_is(sz) || !bymib(mib2, max_args + 5, kDarwinErrnoEinval)) {
            return fail("ARG_MAX excludes the optional argc header");
        }
        std::array<std::byte, 256> legacy{};
        legacy.fill(std::byte{0x5a});
        if (!vm.write(out_buf, legacy) || !bymib(mib1, body + 39) || !length_is(body) || !vm.read(out_buf, legacy) ||
            std::memcmp(legacy.data(), buf.data() + 4, body) || legacy[body] != std::byte{0x5a}) {
            return fail("legacy procargs partial trailer or different string area");
        }
        if (!bymib(mib1, body + 40) || !length_is(body + 40) || !vm.read(out_buf, legacy) ||
            read_u32(legacy, body) || read_u32(legacy, body + 4) != 0xbfff0000U || read_u32(legacy, body + 8) ||
            std::memcmp(legacy.data() + body + 12, "/usr/local/bin/demo51", 22) || read_u32(legacy, body + 34) ||
            legacy[body + 40] != std::byte{0x5a}) return fail("legacy procargs path tags and alignment");
        if (!bymib(mib1, 256, 0, out_buf + 1) || !length_is(body + 43) || !vm.read(out_buf, legacy) ||
            read_u32(legacy, body + 8) != 0xbfff0000U) return fail("unaligned legacy destination");

        const auto last = kMem + 65536 - 4;
        if (!bymib(mib2, 256, kDarwinErrnoEfault, last) || !length_is(256) ||
            !vm.read(last, std::span{legacy}.first(4)) || read_u32(legacy, 0) != 3) return fail("fault after argc copyout");
        legacy.fill(std::byte{0x3a});
        if (!vm.write(out_buf, legacy) || !bymib(mib2, 12) || !length_is(12) || !vm.read(out_buf, legacy) ||
            read_u32(legacy, 0) != 3 || read_u64(legacy, 4) || legacy[12] != std::byte{0x3a}) {
            return fail("short procargs2 returns argc and zeroed stack suffix");
        }
        ctx.set_executable_path("/abcdef");
        ctx.set_executable_arguments({"alias", "", "one two"});
        ctx.set_executable_environment({"MSG=a b"});
        constexpr char strings[] = "/abcdef\0alias\0\0one two\0MSG=a b\0";
        if (!bymib(mib2, 128) || !vm.read(out_buf, legacy) || read_u32(legacy, 0) != 3 ||
            std::memcmp(legacy.data() + 4, strings, sizeof(strings))) return fail("empty argument and independent argv[0]");
        ctx.set_executable_arguments({"alias", std::string(GuestAddressSpace::kPageSize + 64, 'L')});
        ctx.set_executable_environment({});
        constexpr auto cap = GuestAddressSpace::kPageSize - 64 + 4;
        const auto large = kMem + 32768;
        if (!bymib(mib2, cap, 0, large) || !length_is(cap) || !vm.read(large + cap - 65, legacy) ||
            legacy[0] != std::byte{'L'} || legacy[1] != std::byte{} || legacy[64] != std::byte{}) {
            return fail("page-relative short read preserves the nonzero prefix of the suffix");
        }
    }

    // 2. Apple Silicon CPU feature & cache topology sysctls
    {
        for (const char* key : {
                 "hw.optional.neon", "hw.optional.AdvSIMD", "hw.optional.armv8_1_atomics",
                 "hw.optional.armv8_crc32", "hw.optional.arm.FEAT_FP16", "hw.optional.arm.FEAT_LSE",
                 "hw.optional.arm.FEAT_AES", "hw.optional.arm.FEAT_SHA256", "hw.optional.arm.FEAT_DotProd",
                 "hw.optional.arm.FEAT_JSCVT", "hw.nperflevels", "machdep.cpu.core_count"}) {
            if (!byname(key, 4U)) return fail(key);
            std::array<std::byte, 4> v{};
            if (!vm.read(out_buf, v) || read_u32(v, 0U) != 1U) return fail(key);
        }
        if (!byname("kern.argmax", 4U)) return fail("kern.argmax");
        std::array<std::byte, 8> q{};
        if (!vm.read(out_buf, std::span{q}.first(4U)) || read_u32(q, 0U) != 1048576U) return fail("kern.argmax val");
        if (!byname("hw.cpufamily", 4U) || !vm.read(out_buf, std::span{q}.first(4U)) || read_u32(q, 0U) != 0x1b588bb3U) {
            return fail("hw.cpufamily");
        }
        if (!byname("hw.cachelinesize", 8U) || !vm.read(out_buf, q) || read_u64(q, 0U) != 128ULL) {
            return fail("hw.cachelinesize");
        }
        if (!byname("hw.l2cachesize", 8U) || !vm.read(out_buf, q) || read_u64(q, 0U) != 4194304ULL) {
            return fail("hw.l2cachesize");
        }
        if (!byname("machdep.cpu.brand_string", 64U)) return fail("machdep.cpu.brand_string");
        std::array<std::byte, 32> brand{};
        if (!vm.read(out_buf, brand) || std::strstr(reinterpret_cast<const char*>(brand.data()), "Apple M1") == nullptr) {
            return fail("brand_string content");
        }
    }

    // 3. proc_pidfdinfo (VNODEINFO=1, PIPEINFO=6, KQUEUEINFO=7) & PROC_PIDLISTFILEPORTS (14)
    {
        // PROC_PIDFDVNODEINFO (176B)
        CpuState st{};
        st.x[0] = 3U; st.x[1] = pid; st.x[2] = 1U; st.x[3] = 3U; st.x[4] = out_buf; st.x[5] = 176U;
        st.x[16] = kDarwinSysProcInfo;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st) || st.x[0] != 176U) {
            return fail("PROC_PIDFDVNODEINFO failed");
        }
        std::vector<std::byte> vb(176U);
        if (!vm.read(out_buf, vb) || read_u32(vb, 0x10U) != 1U || read_u64(vb, 24U + 0x58U) != 42ULL) {
            return fail("PROC_PIDFDVNODEINFO content mismatch");
        }

        // PROC_PIDFDPIPEINFO (184B) with 19 bytes buffered
        st = CpuState{};
        st.x[0] = 3U; st.x[1] = pid; st.x[2] = 6U; st.x[3] = 4U; st.x[4] = out_buf; st.x[5] = 184U;
        st.x[16] = kDarwinSysProcInfo;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st) || st.x[0] != 184U) {
            return fail("PROC_PIDFDPIPEINFO failed");
        }
        std::vector<std::byte> pb(184U);
        if (!vm.read(out_buf, pb) || read_u32(pb, 0x10U) != 6U || read_u64(pb, 24U + 0x58U) != 19ULL) {
            return fail("PROC_PIDFDPIPEINFO content mismatch");
        }

        // PROC_PIDFDKQUEUEINFO (168B)
        st = CpuState{};
        st.x[0] = 3U; st.x[1] = pid; st.x[2] = 7U; st.x[3] = 5U; st.x[4] = out_buf; st.x[5] = 168U;
        st.x[16] = kDarwinSysProcInfo;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st) || st.x[0] != 168U) {
            return fail("PROC_PIDFDKQUEUEINFO failed");
        }
        std::vector<std::byte> kb(168U);
        if (!vm.read(out_buf, kb) || read_u32(kb, 0x10U) != 5U) {
            return fail("PROC_PIDFDKQUEUEINFO content mismatch");
        }

        // PROC_PIDLISTFILEPORTS (14)
        st = CpuState{};
        st.x[0] = 2U; st.x[1] = pid; st.x[2] = 14U; st.x[3] = 0U; st.x[4] = out_buf; st.x[5] = 64U;
        st.x[16] = kDarwinSysProcInfo;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st) || st.x[0] != 8U) {
            return fail("PROC_PIDLISTFILEPORTS failed");
        }
        std::array<std::byte, 8> fp_rec{};
        if (!vm.read(out_buf, fp_rec) || read_u32(fp_rec, 0U) != *fp) {
            return fail("PROC_PIDLISTFILEPORTS port mismatch");
        }
    }

    return 0;
}
