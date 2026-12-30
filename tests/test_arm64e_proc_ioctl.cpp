#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_arm64e_proc_ioctl failed: " << msg << '\n';
    return 1;
}

bool carry_set(const CpuState& st) {
    return (st.pstate & kA64PstateCarry) != 0U;
}

std::uint16_t read_u16(std::span<const std::byte> b, std::size_t o) {
    return static_cast<std::uint16_t>(
        std::to_integer<unsigned char>(b[o]) |
        (static_cast<std::uint16_t>(std::to_integer<unsigned char>(b[o + 1U])) << 8U));
}

std::uint32_t read_u32(std::span<const std::byte> b, std::size_t o) {
    std::uint32_t v = 0U;
    for (std::size_t i = 0; i < 4U; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    }
    return v;
}

std::uint64_t read_u64(std::span<const std::byte> b, std::size_t o) {
    std::uint64_t v = 0U;
    for (std::size_t i = 0; i < 8U; ++i) {
        v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    }
    return v;
}

void write_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) {
        b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

void write_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) {
        b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

class MockSocketHost final : public DarwinHostServices {
public:
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override {
        return {0U, kDarwinErrnoEbadf};
    }

    HostTerminalResult terminal_status(std::int32_t fd) override {
        if (fd == 3 || fd == 4) return {0, 0, 0, 0, kDarwinErrnoEnotty};
        return {0, 0, 0, 0, kDarwinErrnoEbadf};
    }

    HostStatResult file_status(std::int32_t fd) override {
        HostStatResult r{};
        if (fd == 3) {
            r.status.mode = static_cast<std::uint16_t>(kDarwinModeSocket | 0777U);
            r.error = 0U;
        } else if (fd == 4) {
            r.status.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0644U);
            r.error = 0U;
        } else {
            r.error = kDarwinErrnoEbadf;
        }
        return r;
    }

    HostMonotonicTimeResult monotonic_time() override {
        return {123456789ULL, 0U};
    }
};

} // namespace

int main() {
    GuestAddressSpace vm;
    constexpr std::uint64_t kCodeBase = 0x180880000ULL;
    constexpr std::uint64_t kDataBase = 0x100200000ULL;
    if (!vm.map(kCodeBase, 16384U, Protection::read | Protection::execute)) {
        return fail("map code");
    }
    if (!vm.map(kDataBase, 32768U, Protection::read | Protection::write)) {
        return fail("map data");
    }

    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    MockSocketHost host;
    MachContext ctx;
    const std::uint32_t self_pid = ctx.process_id();
    ctx.set_parent_process_id(0x10001U);
    ctx.set_process_group_id(0x10040U);
    ctx.set_executable_path("/usr/bin/id");
    std::array<std::uint8_t, 16> uuid{
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01};
    ctx.set_executable_uuid(uuid);

    // 1. ARM64e PAC-signed bsdthread_register strips PAC bits and succeeds!
    {
        std::array<std::byte, 56> rec{};
        write_u64(rec, 0U, 56ULL);   // size
        write_u64(rec, 8U, 0xa0ULL); // dispatch_queue_offset
        write_u32(rec, 24U, 0xe0U);  // tsd_offset
        write_u32(rec, 28U, 0x28U);  // return_to_kernel_offset
        write_u32(rec, 32U, 0x18U);  // mach_thread_self_offset
        if (!vm.write(kDataBase, rec)) return fail("write pthread rec");

        CpuState st{};
        st.x[0] = 0x8ae8000000000000ULL | (kCodeBase + 0x100ULL); // PAC-signed threadstart
        st.x[1] = 0x4171000000000000ULL | (kCodeBase + 0x200ULL); // PAC-signed wqthread
        st.x[2] = 0x4000ULL;
        st.x[3] = kDataBase;
        st.x[4] = 56ULL;
        st.x[16] = kDarwinSysBsdthreadRegister;
        const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx);
        if (!res || carry_set(st) || !ctx.pthread_registered()) {
            return fail("PAC-signed bsdthread_register failed");
        }
        const auto& reg = ctx.pthread_registration();
        if (!reg || reg->threadstart != (kCodeBase + 0x100ULL) ||
            reg->wqthread != (kCodeBase + 0x200ULL)) {
            return fail("stripped threadstart/wqthread mismatch");
        }
    }

    // 2. proc_info: PROC_PIDT_SHORTBSDINFO (13), PROC_PIDREGIONINFO (7), PROC_PIDARCHINFO (19)
    {
        CpuState st{};
        st.x[0] = 2U;           // PROC_INFO_CALL_PIDINFO
        st.x[1] = self_pid;
        st.x[2] = 13U;          // PROC_PIDT_SHORTBSDINFO
        st.x[3] = 0U;
        st.x[4] = kDataBase + 0x1000U;
        st.x[5] = 64U;
        st.x[16] = kDarwinSysProcInfo;
        const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx);
        if (!res || carry_set(st) || st.x[0] != 64U) return fail("PROC_PIDT_SHORTBSDINFO failed");
        std::array<std::byte, 64> short_info{};
        if (!vm.read(kDataBase + 0x1000U, short_info)) return fail("read short_info");
        if (read_u32(short_info, 0U) != self_pid || read_u32(short_info, 4U) != 0x10001U ||
            read_u32(short_info, 8U) != 0x10040U || read_u32(short_info, 32U) != 0x10U ||
            std::memcmp(short_info.data() + 16U, "id\0", 3U) != 0) {
            return fail("PROC_PIDT_SHORTBSDINFO fields mismatch");
        }

        // PROC_PIDREGIONINFO (7)
        st = CpuState{};
        st.x[0] = 2U;
        st.x[1] = self_pid;
        st.x[2] = 7U;
        st.x[3] = kDataBase + 0x100U;
        st.x[4] = kDataBase + 0x1100U;
        st.x[5] = 96U;
        st.x[16] = kDarwinSysProcInfo;
        const auto rreg = dispatch_darwin_syscall(st, vm, exec, host, ctx);
        if (!rreg || carry_set(st) || st.x[0] != 96U) return fail("PROC_PIDREGIONINFO failed");
        std::array<std::byte, 96> reg_info{};
        if (!vm.read(kDataBase + 0x1100U, reg_info)) return fail("read reg_info");
        if (read_u32(reg_info, 0U) != 3U || read_u64(reg_info, 80U) != kDataBase ||
            read_u64(reg_info, 88U) != 32768U) {
            return fail("PROC_PIDREGIONINFO fields mismatch");
        }

        // PROC_PIDARCHINFO (19)
        st = CpuState{};
        st.x[0] = 2U;
        st.x[1] = self_pid;
        st.x[2] = 19U;
        st.x[3] = 0U;
        st.x[4] = kDataBase + 0x1200U;
        st.x[5] = 8U;
        st.x[16] = kDarwinSysProcInfo;
        const auto rarch = dispatch_darwin_syscall(st, vm, exec, host, ctx);
        if (!rarch || carry_set(st) || st.x[0] != 8U) return fail("PROC_PIDARCHINFO failed");
        std::array<std::byte, 8> arch_info{};
        if (!vm.read(kDataBase + 0x1200U, arch_info)) return fail("read arch_info");
        if (read_u32(arch_info, 0U) != 0x0100000cU) return fail("PROC_PIDARCHINFO cputype mismatch");
    }

    // 3. PROC_INFO_CALL_PIDRUSAGE (9) V6 and PROC_INFO_CALL_SET_DYLD_IMAGES (15)
    {
        const std::array marker{std::byte{1}};
        if (!vm.write(kDataBase + GuestAddressSpace::kPageSize, marker) ||
            !vm.advise_range(kDataBase + GuestAddressSpace::kPageSize, GuestAddressSpace::kPageSize, MemoryAdvice::free)) {
            return fail("prepare peak residency");
        }
        CpuState st{};
        st.x[0] = 9U;
        st.x[1] = self_pid;
        st.x[2] = 6U; // RUSAGE_INFO_V6
        st.x[3] = 0U;
        st.x[4] = kDataBase + 0x2000U;
        st.x[5] = 0U;
        st.x[16] = kDarwinSysProcInfo;
        const auto rr = dispatch_darwin_syscall(st, vm, exec, host, ctx);
        if (!rr || carry_set(st) || st.x[0] != 0U) return fail("PROC_INFO_CALL_PIDRUSAGE V6 failed");
        std::array<std::byte, 464> ru{};
        if (!vm.read(kDataBase + 0x2000U, ru)) return fail("read rusage_info_v6");
        if (std::memcmp(ru.data(), uuid.data(), 16U) != 0 ||
            read_u64(ru, 0x40U) != 16384ULL || read_u64(ru, 0x48U) != 16384ULL || read_u64(ru, 0xf0U) != 32768ULL) {
            return fail("rusage_info_v6 content mismatch");
        }

        // SET_DYLD_IMAGES (15)
        st = CpuState{};
        st.x[0] = 15U;
        st.x[1] = self_pid;
        st.x[2] = 0U;
        st.x[3] = 0U;
        st.x[4] = kDataBase + 0x3000U;
        st.x[5] = 0x170U;
        st.x[16] = kDarwinSysProcInfo;
        const auto rd = dispatch_darwin_syscall(st, vm, exec, host, ctx);
        if (!rd || carry_set(st) || st.x[0] != 0U) return fail("PROC_INFO_CALL_SET_DYLD_IMAGES failed");
    }

    // 4. Socket ioctls: SIOCGIFCONF, SIOCGIFFLAGS, SIOCGIFADDR, SIOCGIFNETMASK, SIOCGIFBRDADDR, SIOCGIFDSTADDR, SIOCGIFMTU
    {
        // SIOCGIFCONF size query (ifc_buf = 0) -> 64 bytes
        std::array<std::byte, 12> ifc{};
        write_u32(ifc, 0U, 0U);
        if (!vm.write(kDataBase + 0x4000U, ifc)) return fail("write ifc");
        CpuState st{};
        st.x[0] = 3U; // socket fd
        st.x[1] = kDarwinIoctlSiocgifconf;
        st.x[2] = kDataBase + 0x4000U;
        st.x[16] = kDarwinSysIoctl;
        auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx);
        if (!res || carry_set(st)) return fail("SIOCGIFCONF size query failed");
        if (!vm.read(kDataBase + 0x4000U, ifc) || read_u32(ifc, 0U) != 64U) {
            return fail("SIOCGIFCONF size != 64");
        }

        // SIOCGIFCONF populate buffer
        write_u32(ifc, 0U, 128U);
        const std::uint64_t list_buf = kDataBase + 0x4100U;
        for (std::size_t i = 0; i < 8U; ++i) {
            ifc[4U + i] = static_cast<std::byte>((list_buf >> (i * 8U)) & 0xffU);
        }
        if (!vm.write(kDataBase + 0x4000U, ifc)) return fail("write ifc2");
        st = CpuState{};
        st.x[0] = 3U;
        st.x[1] = kDarwinIoctlSiocgifconf;
        st.x[2] = kDataBase + 0x4000U;
        st.x[16] = kDarwinSysIoctl;
        res = dispatch_darwin_syscall(st, vm, exec, host, ctx);
        if (!res || carry_set(st)) return fail("SIOCGIFCONF fill failed");
        std::array<std::byte, 64> list_bytes{};
        if (!vm.read(list_buf, list_bytes)) return fail("read ifconf list");
        if (std::memcmp(list_bytes.data(), "lo0\0", 4U) != 0 ||
            std::memcmp(list_bytes.data() + 32U, "en0\0", 4U) != 0 ||
            std::to_integer<unsigned char>(list_bytes[20U]) != 127U ||
            std::to_integer<unsigned char>(list_bytes[52U]) != 10U) {
            return fail("SIOCGIFCONF entries mismatch");
        }

        const auto run_ifreq = [&](std::int32_t fd, std::uint64_t cmd, const char* name, std::array<std::byte, 32>& out) {
            out.fill(std::byte{0});
            std::memcpy(out.data(), name, std::strlen(name));
            if (!vm.write(kDataBase + 0x4200U, out)) return false;
            CpuState s{};
            s.x[0] = static_cast<std::uint64_t>(static_cast<std::uint32_t>(fd));
            s.x[1] = cmd;
            s.x[2] = kDataBase + 0x4200U;
            s.x[16] = kDarwinSysIoctl;
            const auto r = dispatch_darwin_syscall(s, vm, exec, host, ctx);
            if (!r || carry_set(s)) {
                out[0] = static_cast<std::byte>(s.x[0] & 0xffU);
                return false;
            }
            return static_cast<bool>(vm.read(kDataBase + 0x4200U, out));
        };

        std::array<std::byte, 32> ifr{};
        if (!run_ifreq(3, kDarwinIoctlSiocgifmtu, "en0", ifr) || read_u32(ifr, 16U) != 1500U) {
            return fail("SIOCGIFMTU en0 != 1500");
        }
        if (!run_ifreq(3, kDarwinIoctlSiocgifflags, "lo0", ifr) || read_u16(ifr, 16U) != 0x8049U) {
            return fail("SIOCGIFFLAGS lo0 mismatch");
        }
        if (!run_ifreq(3, kDarwinIoctlSiocgifbrdaddr, "en0", ifr) ||
            std::to_integer<unsigned char>(ifr[20U]) != 10U ||
            std::to_integer<unsigned char>(ifr[23U]) != 255U) {
            return fail("SIOCGIFBRDADDR en0 mismatch");
        }
        if (run_ifreq(3, kDarwinIoctlSiocgifbrdaddr, "lo0", ifr) ||
            std::to_integer<unsigned char>(ifr[0U]) != kDarwinErrnoEaddrnotavail) {
            return fail("SIOCGIFBRDADDR lo0 should be EADDRNOTAVAIL");
        }
        if (run_ifreq(3, kDarwinIoctlSiocgifmtu, "nope0", ifr) ||
            std::to_integer<unsigned char>(ifr[0U]) != kDarwinErrnoEnxio) {
            return fail("SIOCGIFMTU unknown should be ENXIO");
        }
        if (run_ifreq(4, kDarwinIoctlSiocgifmtu, "en0", ifr) ||
            std::to_integer<unsigned char>(ifr[0U]) != kDarwinErrnoEnotty) {
            return fail("SIOCGIFMTU regular file should be ENOTTY");
        }
    }

    return 0;
}
