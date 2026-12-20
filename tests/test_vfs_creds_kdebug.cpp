#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_vfs_creds_kdebug failed: " << msg << '\n';
    return 1;
}

bool carry_set(const CpuState& st) {
    return (st.pstate & kA64PstateCarry) != 0U;
}

void write_u16(std::span<std::byte> b, std::size_t o, std::uint16_t v) {
    b[o] = static_cast<std::byte>(v & 0xffU);
    b[o + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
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

class MockVfsHost final : public DarwinHostServices {
public:
    std::string last_attr_path;
    std::string last_opened_path;
    DarwinTimespec last_mtime{};

    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }

    HostStatResult file_status(std::int32_t fd) override {
        HostStatResult r{};
        if (fd == 5) {
            r.status.mode = static_cast<std::uint16_t>(kDarwinModeDirectory | 0755U);
            r.status.inode = 100U;
            return r;
        }
        r.error = kDarwinErrnoEbadf;
        return r;
    }

    HostDescriptorPathResult descriptor_path(std::int32_t fd) override {
        if (fd == 5) return {"/work/sub", 0U};
        return {{}, kDarwinErrnoEbadf};
    }

    HostStatResult path_status(std::string_view p) override {
        HostStatResult r{};
        if (p == "/work/sub/item.txt") {
            r.status.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0644U);
            r.status.inode = 777U;
            r.status.size = 123;
            r.status.modification_time = last_mtime;
            return r;
        }
        r.error = kDarwinErrnoEnoent;
        return r;
    }

    HostAttributesResult attributes_path(std::string_view p, bool, bool) override {
        last_attr_path = std::string(p);
        HostAttributesResult r{};
        if (p == "/work/sub/item.txt") {
            r.status.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0644U);
            r.status.inode = 777U;
            r.status.size = 123;
            r.status.modification_time = last_mtime;
            r.filesystem_id = {1, 0};
            r.name = "item.txt";
            return r;
        }
        r.error = kDarwinErrnoEnoent;
        return r;
    }

    HostPathOperationResult set_path_times(std::string_view p, const HostFileTimeUpdate& upd) override {
        last_attr_path = std::string(p);
        if (p != "/work/sub/item.txt") return {kDarwinErrnoEnoent};
        last_mtime = upd.modification_time;
        return {0U};
    }

    HostDescriptorPathResult path_by_object_id(std::int32_t f0, std::int32_t f1, std::uint64_t objid) override {
        if (f0 == 1 && f1 == 0 && objid == 777U) return {"/work/sub/item.txt", 0U};
        return {{}, kDarwinErrnoEnoent};
    }

    HostOpenResult open_file(std::string_view p, std::uint32_t, std::uint32_t) override {
        last_opened_path = std::string(p);
        if (p == "/work/sub/item.txt") return {11, 0U};
        return {-1, kDarwinErrnoEnoent};
    }
};

} // namespace

int main() {
    GuestAddressSpace vm;
    constexpr std::uint64_t kMem = 0x100200000ULL;
    if (!vm.map(kMem, 32768U, Protection::read | Protection::write)) return fail("map mem");

    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    MockVfsHost host;
    MachContext ctx;

    // 1. getattrlistat (#476) relative to dirfd=5 (/work/sub)
    {
        const char rel[] = "item.txt";
        if (!vm.write(kMem, std::as_bytes(std::span{rel}))) return fail("write rel");
        std::array<std::byte, 24> alist{};
        write_u16(alist, 0U, 5U); // ATTR_BIT_MAP_COUNT
        write_u32(alist, 4U, kDarwinAttrCmnObjid);
        if (!vm.write(kMem + 0x100U, alist)) return fail("write alist");

        CpuState st{};
        st.x[0] = 5U;
        st.x[1] = kMem;
        st.x[2] = kMem + 0x100U;
        st.x[3] = kMem + 0x200U;
        st.x[4] = 64U;
        st.x[5] = 0U;
        st.x[16] = kDarwinSysGetattrlistat;
        const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx);
        if (!res || carry_set(st) || host.last_attr_path != "/work/sub/item.txt") {
            return fail("getattrlistat failed");
        }
        std::array<std::byte, 12> out{};
        if (!vm.read(kMem + 0x200U, out) || read_u32(out, 0U) != 12U || read_u32(out, 4U) != 777U) {
            return fail("getattrlistat objid mismatch");
        }
    }

    // 2. setattrlistat (#524) updates mtime via dirfd=5
    {
        std::array<std::byte, 24> alist{};
        write_u16(alist, 0U, 5U);
        write_u32(alist, 4U, kDarwinAttrCmnModtime);
        if (!vm.write(kMem + 0x100U, alist)) return fail("write set alist");
        std::array<std::byte, 16> ts{};
        write_u64(ts, 0U, 1700000123ULL);
        write_u64(ts, 8U, 456789000ULL);
        if (!vm.write(kMem + 0x300U, ts)) return fail("write ts");

        CpuState st{};
        st.x[0] = 5U;
        st.x[1] = kMem;
        st.x[2] = kMem + 0x100U;
        st.x[3] = kMem + 0x300U;
        st.x[4] = 16U;
        st.x[5] = 0U;
        st.x[16] = kDarwinSysSetattrlistat;
        const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx);
        if (!res || carry_set(st) || host.last_mtime.seconds != 1700000123LL ||
            host.last_mtime.nanoseconds != 456789000LL) {
            return fail("setattrlistat failed");
        }
    }

    // 3. openbyid_np (#479) opens by (fsid={1,0}, objid=777) -> fd 11
    {
        std::array<std::byte, 8> fsid{}, objid{};
        write_u32(fsid, 0U, 1U);
        write_u32(fsid, 4U, 0U);
        write_u64(objid, 0U, 777ULL);
        if (!vm.write(kMem + 0x400U, fsid) || !vm.write(kMem + 0x410U, objid)) return fail("write id");
        CpuState st{};
        st.x[0] = kMem + 0x400U;
        st.x[1] = kMem + 0x410U;
        st.x[2] = kDarwinOpenReadOnly;
        st.x[16] = kDarwinSysOpenbyidNp;
        const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx);
        if (!res || carry_set(st) || st.x[0] != 11U || host.last_opened_path != "/work/sub/item.txt") {
            return fail("openbyid_np failed");
        }
    }

    // 4. getlogin (#49) / setlogin (#50)
    {
        CpuState st{};
        st.x[0] = kMem + 0x500U;
        st.x[1] = 32U;
        st.x[16] = kDarwinSysGetlogin;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || carry_set(st)) return fail("getlogin failed");
        std::array<std::byte, 16> login{};
        if (!vm.read(kMem + 0x500U, login) || std::memcmp(login.data(), "macosarm\0", 9U) != 0) {
            return fail("getlogin content mismatch");
        }
        st = CpuState{};
        st.x[0] = kMem + 0x500U;
        st.x[16] = kDarwinSysSetlogin;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || !carry_set(st) || st.x[0] != kDarwinErrnoEperm) {
            return fail("setlogin should be EPERM");
        }
    }

    // 5. Credentials (setuid/seteuid/setreuid/setgid/setegid/setregid/setgroups) + sync + minherit + kdebug
    {
        const auto call = [&](std::uint64_t num, std::uint64_t a0, std::uint64_t a1 = 0, std::uint64_t a2 = 0) {
            CpuState st{};
            st.x[0] = a0; st.x[1] = a1; st.x[2] = a2; st.x[16] = num;
            (void)dispatch_darwin_syscall(st, vm, exec, host, ctx);
            return std::pair<bool, std::uint64_t>{!carry_set(st), st.x[0]};
        };
        if (!call(kDarwinSysSetuid, 501U).first) return fail("setuid(501)");
        if (call(kDarwinSysSetuid, 0U).first || call(kDarwinSysSetuid, 0U).second != kDarwinErrnoEperm) return fail("setuid(0) != EPERM");
        if (!call(kDarwinSysSeteuid, 501U).first) return fail("seteuid(501)");
        if (!call(kDarwinSysSetreuid, 0xffffffffU, 501U).first) return fail("setreuid(-1, 501)");
        if (!call(kDarwinSysSetgid, 20U).first) return fail("setgid(20)");
        if (!call(kDarwinSysSetegid, 20U).first) return fail("setegid(20)");
        if (!call(kDarwinSysSetregid, 20U, 0xffffffffU).first) return fail("setregid(20, -1)");
        if (call(kDarwinSysSetgroups, 1U, kMem).second != kDarwinErrnoEperm) return fail("setgroups != EPERM");
        if (!call(kDarwinSysSync, 0U).first) return fail("sync");
        if (!call(kDarwinSysMinherit, kMem, 16384U, 1U).first) return fail("minherit valid");
        if (call(kDarwinSysMinherit, kMem, 16384U, 9U).second != kDarwinErrnoEinval) return fail("minherit invalid");
        if (call(kDarwinSysMinherit, 0x200000000ULL, 16384U, 1U).second != kDarwinErrnoEnomem) return fail("minherit unmapped");
        if (!call(kDarwinSysKdebugTrace, 1U, 2U, 3U).first) return fail("kdebug_trace");
        if (!call(kDarwinSysKdebugTrace64, 1U, 2U, 3U).first) return fail("kdebug_trace64");
        const auto ks = call(kDarwinSysKdebugTraceString, 1U, 0U, kMem);
        if (!ks.first || ks.second == 0U) return fail("kdebug_trace_string");
    }

    return 0;
}
