#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"
#include "macosarm/sysv_ipc.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_legacy_vfs_sysv_complete failed: " << msg << '\n';
    return 1;
}

std::uint16_t get_u16(std::span<const std::byte> b, std::size_t o) {
    return static_cast<std::uint16_t>(std::to_integer<unsigned char>(b[o]) |
                                      (std::to_integer<unsigned char>(b[o + 1U]) << 8U));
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
    SysvIpcRegistry sysv_;
    SysvIpcRegistry* sysv_ipc_registry() override { return &sysv_; }
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
    HostStatResult path_status(std::string_view) override {
        HostFileStatus s{};
        s.device = 7;
        s.inode = 0x12345U;
        s.mode = kDarwinModeRegular | 0644U;
        s.link_count = 1;
        s.size = 4096;
        s.blocks = 8;
        s.block_size = 4096;
        s.modification_time = {1767000000LL, 500LL};
        return {s, 0U};
    }
    HostStatResult file_status(std::int32_t fd) override {
        HostFileStatus s{};
        s.device = 7;
        s.inode = 0x55U;
        s.mode = (fd == 3 ? kDarwinModeDirectory : kDarwinModeRegular) | 0755U;
        s.link_count = 2;
        s.size = 512;
        s.block_size = 4096;
        return {s, 0U};
    }
    HostDescriptorFlagsResult descriptor_flags(std::int32_t) override { return {0U, 0U, 0U}; }
    HostDirectoryReadResult directory_entries(std::int32_t, std::size_t) override {
        HostDirectoryReadResult r{};
        r.base_offset = 12;
        r.end_of_directory = true;
        r.entries.push_back({101U, 12U, 8U, "hello.txt"});
        return r;
    }
    HostFilesystemResult filesystem_status_path(std::string_view) override {
        HostFilesystemStatus fs{};
        fs.block_size = 4096;
        fs.io_size = 65536;
        fs.blocks = 100000;
        fs.blocks_free = 50000;
        fs.blocks_available = 50000;
        fs.files = 1000;
        fs.files_free = 900;
        fs.type = 22;
        fs.type_name = "apfs";
        fs.mount_path = "/";
        fs.source = "/dev/disk1s1";
        fs.volume_name = "Macintosh HD";
        return {fs, 0U};
    }
    HostFilesystemsResult filesystems(std::uint32_t) override {
        HostFilesystemsResult list{};
        list.filesystems.push_back(filesystem_status_path("/").status);
        return list;
    }
};

bool run_sys(GuestAddressSpace& vm, DarwinHostServices& host, MachContext& ctx,
             std::uint64_t num, std::initializer_list<std::uint64_t> args,
             std::uint64_t& ret_out, bool& err_out) {
    CpuState st{};
    st.x[16] = num;
    std::size_t i = 0U;
    for (const auto a : args) {
        if (i < 8U) st.x[i++] = a;
    }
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
    std::uint64_t ret = 0U;
    bool err = false;

    const std::uint64_t path_va = base + 0x100U;
    std::array<std::byte, 8> pstr{std::byte{'/'}, std::byte{'f'}, std::byte{0}};
    if (!vm.write(path_va, pstr)) return fail("write path");

    // 1. Legacy struct stat (120B): #188 stat, #189 fstat, #279 stat_extended
    {
        const std::uint64_t sva = base + 0x200U;
        const std::uint64_t xsz = base + 0x300U;
        if (!run_sys(vm, host, ctx, kDarwinSysStat, {path_va, sva}, ret, err) || err) return fail("legacy stat");
        std::array<std::byte, kDarwinStatLegacySize> sb{};
        if (!vm.read(sva, sb) || get_u32(sb, 0U) != 7U || get_u32(sb, 4U) != 0x12345U ||
            get_u16(sb, 8U) != (kDarwinModeRegular | 0644U) || get_u64(sb, 72U) != 4096ULL) {
            return fail("legacy stat fields");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysStatExtended, {path_va, sva, 0U, xsz}, ret, err) || err) {
            return fail("legacy stat_extended");
        }
        std::array<std::byte, 8> zb{};
        if (!vm.read(xsz, zb) || get_u64(zb, 0U) != 0ULL) return fail("legacy stat_extended xsec size");
    }

    // 2. Legacy struct statfs (336B): #157 statfs, #18 getfsstat
    {
        const std::uint64_t fva = base + 0x400U;
        if (!run_sys(vm, host, ctx, kDarwinSysStatfs, {path_va, fva}, ret, err) || err) return fail("legacy statfs");
        std::array<std::byte, kDarwinStatfsLegacySize> fb{};
        if (!vm.read(fva, fb) || get_u64(fb, 8U) != 4096ULL || get_u64(fb, 24U) != 100000ULL ||
            std::string_view{reinterpret_cast<const char*>(fb.data() + 104U)} != "apfs" ||
            std::string_view{reinterpret_cast<const char*>(fb.data() + 119U)} != "/") {
            return fail("legacy statfs fields");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysGetfsstat, {fva, kDarwinStatfsLegacySize, 0U}, ret, err) || err || ret != 1U) {
            return fail("legacy getfsstat");
        }
    }

    // 3. Legacy struct dirent: #196 getdirentries
    {
        const std::uint64_t dva = base + 0x800U;
        const std::uint64_t pos_va = base + 0x900U;
        if (!run_sys(vm, host, ctx, kDarwinSysGetdirentries, {3U, dva, 256U, pos_va}, ret, err) || err || ret != 20U) {
            return fail("legacy getdirentries");
        }
        std::array<std::byte, 20> db{};
        if (!vm.read(dva, db) || get_u32(db, 0U) != 101U || get_u16(db, 4U) != 20U ||
            std::to_integer<unsigned char>(db[6]) != 8U || std::to_integer<unsigned char>(db[7]) != 9U ||
            std::string_view{reinterpret_cast<const char*>(db.data() + 8U)} != "hello.txt") {
            return fail("legacy dirent fields");
        }
    }

    // 4. SysV multiplexers #251 semsys, #252 msgsys, #253 shmsys
    {
        // semsys(1=semget, IPC_PRIVATE=0, 1, IPC_CREAT|0600)
        if (!run_sys(vm, host, ctx, kDarwinSysSemsys, {1U, 0U, 1U, 0x200U | 0600U}, ret, err) || err) {
            return fail("semsys semget");
        }
        const std::uint64_t semid = ret;
        if (!run_sys(vm, host, ctx, kDarwinSysSemsys, {0U, semid, 0U, 0U /* IPC_RMID */, 0U}, ret, err) || err) {
            return fail("semsys semctl RMID");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysSemsys, {9U, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("semsys bad which");
        }

        // msgsys(1=msgget, IPC_PRIVATE=0, IPC_CREAT|0600) + msgsys(0=msgctl, IPC_RMID)
        if (!run_sys(vm, host, ctx, kDarwinSysMsgsys, {1U, 0U, 0x200U | 0600U}, ret, err) || err) {
            return fail("msgsys msgget");
        }
        const std::uint64_t msqid = ret;
        if (!run_sys(vm, host, ctx, kDarwinSysMsgsys, {0U, msqid, 0U /* IPC_RMID */, 0U}, ret, err) || err) {
            return fail("msgsys msgctl RMID");
        }

        // shmsys(3=shmget, IPC_PRIVATE=0, 4096, IPC_CREAT|0600) + shmsys(4=shmctl, IPC_RMID)
        if (!run_sys(vm, host, ctx, kDarwinSysShmsys, {3U, 0U, 4096U, 0x200U | 0600U}, ret, err) || err) {
            return fail("shmsys shmget");
        }
        const std::uint64_t shmid = ret;
        if (!run_sys(vm, host, ctx, kDarwinSysShmsys, {4U, shmid, 0U /* IPC_RMID */, 0U}, ret, err) || err) {
            return fail("shmsys shmctl RMID");
        }
    }

    // 5. Remaining XNU syscalls (#38, #67, #68, #155, #185, #222, #225, #227, #285, #311, #380, #426, #536, #550)
    {
        if (!run_sys(vm, host, ctx, kDarwinSysCrossarchTrap, {0U}, ret, err) || !err || ret != kDarwinErrnoEnotsup) {
            return fail("crossarch ENOTSUP");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysCrossarchTrap, {99U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("crossarch EINVAL");
        }
        for (const auto sys : {kDarwinSysGetdirentriesattr, kDarwinSysSearchfs, kDarwinSysCopyfile,
                               kDarwinSysMacExecve, kDarwinSysMacGetfsstat}) {
            if (!run_sys(vm, host, ctx, sys, {0U, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEnotsup) {
                return fail("ENOTSUP syscall");
            }
        }
        for (const auto sys : {kDarwinSysOslogCoprocReg, kDarwinSysOslogCoproc, kDarwinSysNfssvc,
                               kDarwinSysPanicWithData, kDarwinSysSettid, kDarwinSysSettidWithPid,
                               kDarwinSysSharedRegionMapAndSlide2Np, kDarwinSysMapWithLinkingNp}) {
            if (!run_sys(vm, host, ctx, sys, {0U, 0U, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEperm) {
                return fail("EPERM syscall");
            }
        }
    }

    return 0;
}
