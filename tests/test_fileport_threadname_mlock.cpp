#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_fileport_threadname_mlock failed: " << msg << '\n';
    return 1;
}

void write_u32(std::span<std::byte> b, std::size_t o, std::uint32_t v) {
    for (std::size_t i = 0; i < 4U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

void write_u64(std::span<std::byte> b, std::size_t o, std::uint64_t v) {
    for (std::size_t i = 0; i < 8U; ++i) b[o + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
}

std::uint32_t read_u32(std::span<const std::byte> b, std::size_t o) {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4U; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

std::uint64_t read_u64(std::span<const std::byte> b, std::size_t o) {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8U; ++i) v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(b[o + i])) << (i * 8U);
    return v;
}

struct MockDesc {
    std::string tag;
    std::int64_t size{0};
};

class MockMiscHost final : public DarwinHostServices {
public:
    std::unordered_map<std::int32_t, std::shared_ptr<MockDesc>> fds;
    std::int32_t next_fd{10};

    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
    HostMonotonicTimeResult monotonic_time() override { return {123456000ULL, 0U}; }

    HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        if (fds.find(fd) == fds.end()) return {0U, 0U, kDarwinErrnoEbadf};
        return {0U, kDarwinOpenReadWrite, 0U};
    }

    HostDescriptorPathResult descriptor_path(std::int32_t fd) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {{}, kDarwinErrnoEbadf};
        return {it->second->tag, 0U};
    }

    HostPathOperationResult resize_file(std::int32_t fd, std::int64_t length) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {kDarwinErrnoEbadf};
        it->second->size = length;
        return {0U};
    }

    HostFileportExportResult export_fileport_descriptor(std::int32_t fd) override {
        const auto it = fds.find(fd);
        if (it == fds.end()) return {{}, kDarwinErrnoEbadf};
        return {it->second, 0U};
    }

    HostOpenResult adopt_fileport_descriptor(std::shared_ptr<void> obj) override {
        const std::int32_t nfd = next_fd++;
        fds.emplace(nfd, std::static_pointer_cast<MockDesc>(std::move(obj)));
        return {nfd, 0U};
    }
};

bool run_sys(CpuState& st, GuestAddressSpace& vm, DarwinHostServices& host, MachContext& mach, std::uint64_t num) {
    st.x[16] = num;
    st.pstate = 0U;
    const auto main_id = mach.main_thread_identity();
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    return static_cast<bool>(dispatch_darwin_syscall(st, vm, exec, host, mach, &main_id, false));
}

} // namespace

int main() {
    MockMiscHost host;
    host.fds[3] = std::make_shared<MockDesc>(MockDesc{"/tmp/mock_fp.txt", 10});

    GuestAddressSpace vm;
    MachContext mach;
    const std::uint64_t scratch = 0x100000ULL;
    if (!vm.map(scratch, 0x8000U, Protection::read | Protection::write)) return fail("map scratch");

    // 1. fileport_makeport -> mach_msg MOVE_SEND -> fileport_makefd
    {
        CpuState st{};
        st.x[0] = 3U;
        st.x[1] = scratch;
        if (!run_sys(st, vm, host, mach, kDarwinSysFileportMakeport) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("fileport_makeport");
        }
        std::array<std::byte, 4> pbytes{};
        if (!vm.read(scratch, pbytes)) return fail("read fp");
        const std::uint32_t fp = read_u32(pbytes, 0U);
        if (fp == 0U) return fail("zero fileport");
        const auto ptype = mach.port_type(fp);
        if (!ptype || (ptype.value & (1U << 16U)) == 0U) return fail("fileport not send right");

        // Send fp with MOVE_SEND across a local receive port
        const auto alloc_res = mach.allocate_port(kMachPortRightReceive);
        if (!alloc_res || alloc_res.value == 0U ||
            mach.insert_port_right(alloc_res.value, alloc_res.value, kMachMsgTypeMakeSend) != 0U) {
            return fail("alloc recv_port");
        }
        const std::uint32_t recv_port = alloc_res.value;
        std::vector<std::byte> msg(40U, std::byte{0});
        write_u32(msg, 0U, kMachMsgBitsComplex | kMachMsgTypeCopySend);
        write_u32(msg, 4U, 40U);
        write_u32(msg, 8U, recv_port);
        write_u32(msg, 20U, 0x4301U);
        write_u32(msg, 24U, 1U);
        write_u32(msg, 28U, fp);
        msg[38] = std::byte{kMachMsgTypeMoveSend};
        msg[39] = std::byte{0};
        if (mach.send_local_message(std::move(msg), true) != 0U) return fail("send fileport msg");

        // Original fp was moved; receiver gets a valid fileport
        if (mach.lookup_fileport(fp) != nullptr) return fail("moved fileport still present");
        if (mach.receive_message(recv_port, vm, scratch + 0x100U, 128U) != 0U) return fail("recv fileport msg");
        std::array<std::byte, 40> rmsg{};
        if (!vm.read(scratch + 0x100U, rmsg)) return fail("read rmsg");
        const std::uint32_t rfp = read_u32(rmsg, 28U);
        if (rfp == 0U || mach.lookup_fileport(rfp) == nullptr) return fail("received fileport missing");

        st = {};
        st.x[0] = rfp;
        if (!run_sys(st, vm, host, mach, kDarwinSysFileportMakefd) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("fileport_makefd");
        }
        const auto new_fd = static_cast<std::int32_t>(static_cast<std::uint32_t>(st.x[0]));
        if (new_fd < 10 || host.fds[new_fd]->tag != "/tmp/mock_fp.txt") return fail("adopted fd mismatch");
        if (mach.deallocate_port(rfp) != 0U) return fail("deallocate received fileport");
    }

    // 2. PROC_INFO_CALL_SETCONTROL / PROC_SELFSET_THREADNAME -> MachContext::thread_name
    {
        const std::string tname = "unit-thread-43";
        if (!vm.write(scratch + 0x200U, std::as_bytes(std::span{tname.c_str(), tname.size() + 1U}))) return fail("write tname");
        CpuState st{};
        st.x[0] = 5U; // PROC_INFO_CALL_SETCONTROL
        st.x[1] = mach.process_id();
        st.x[2] = 2U; // PROC_SELFSET_THREADNAME
        st.x[3] = 0U;
        st.x[4] = scratch + 0x200U;
        st.x[5] = tname.size();
        if (!run_sys(st, vm, host, mach, kDarwinSysProcInfo) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("PROC_SELFSET_THREADNAME");
        }
        if (mach.thread_name(mach.main_thread_identity().thread_id) != tname) return fail("thread_name mismatch");
    }

    // 3. mlock / munlock
    {
        CpuState st{};
        st.x[0] = scratch;
        st.x[1] = 0x4000U;
        if (!run_sys(st, vm, host, mach, kDarwinSysMlock) || (st.pstate & kA64PstateCarry) != 0U) return fail("mlock");
        st = {};
        st.x[0] = scratch;
        st.x[1] = 0x4000U;
        if (!run_sys(st, vm, host, mach, kDarwinSysMunlock) || (st.pstate & kA64PstateCarry) != 0U) return fail("munlock");
        st.x[0] = 0x900000ULL;
        st.x[1] = 0x1000U;
        if (!run_sys(st, vm, host, mach, kDarwinSysMlock) ||
            (st.pstate & kA64PstateCarry) == 0U || st.x[0] != kDarwinErrnoEnomem) {
            return fail("mlock unmapped != ENOMEM");
        }
    }

    // 4. fcntl F_GETPATH_NOFIRMLINK, F_PREALLOCATE, F_SETSIZE
    {
        CpuState st{};
        st.x[0] = 3U;
        st.x[1] = kDarwinFcntlGetpathNofirmlink;
        st.x[2] = scratch + 0x300U;
        if (!run_sys(st, vm, host, mach, kDarwinSysFcntl) || (st.pstate & kA64PstateCarry) != 0U) return fail("F_GETPATH_NOFIRMLINK");
        std::array<std::byte, 32> pbuf{};
        if (!vm.read(scratch + 0x300U, pbuf) || std::strcmp(reinterpret_cast<const char*>(pbuf.data()), "/tmp/mock_fp.txt") != 0) {
            return fail("F_GETPATH_NOFIRMLINK content");
        }

        std::array<std::byte, 32> fstore{};
        write_u64(fstore, 16U, 5000ULL);
        if (!vm.write(scratch + 0x400U, fstore)) return fail("write fstore");
        st = {};
        st.x[0] = 3U;
        st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlPreallocate);
        st.x[2] = scratch + 0x400U;
        if (!run_sys(st, vm, host, mach, kDarwinSysFcntl) || (st.pstate & kA64PstateCarry) != 0U) return fail("F_PREALLOCATE");
        if (!vm.read(scratch + 0x400U, fstore) || read_u64(fstore, 24U) != 8192ULL) return fail("F_PREALLOCATE bytesalloc");

        st = {};
        st.x[0] = 3U;
        st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlSetsize);
        st.x[2] = 4321ULL;
        if (!run_sys(st, vm, host, mach, kDarwinSysFcntl) || (st.pstate & kA64PstateCarry) != 0U) return fail("F_SETSIZE");
        if (host.fds[3]->size != 4321) return fail("F_SETSIZE size");
    }

    // 5. getpriority / setpriority + getrusage
    {
        CpuState st{};
        st.x[0] = 0U; st.x[1] = 0U; st.x[2] = 9U;
        if (!run_sys(st, vm, host, mach, kDarwinSysSetpriority) || (st.pstate & kA64PstateCarry) != 0U) return fail("setpriority");
        st = {}; st.x[0] = 0U; st.x[1] = 0U;
        if (!run_sys(st, vm, host, mach, kDarwinSysGetpriority) || st.x[0] != 9U) return fail("getpriority");

        const std::array marker{std::byte{1}};
        if (!vm.write(scratch + GuestAddressSpace::kPageSize, marker) ||
            !vm.advise_range(scratch + GuestAddressSpace::kPageSize, GuestAddressSpace::kPageSize, MemoryAdvice::free) ||
            vm.resident_page_count() != 1) return fail("prepare peak RSS after reclaim");
        st = {}; st.x[0] = 0U; st.x[1] = scratch + 0x500U;
        if (!run_sys(st, vm, host, mach, kDarwinSysGetrusage) || (st.pstate & kA64PstateCarry) != 0U) return fail("getrusage");
        std::array<std::byte, 80> ru{};
        if (!vm.read(scratch + 0x500U, ru) || read_u64(ru, 32U) != 0x8000ULL ||
            read_u64(ru, 64U) != vm.page_events().faults() || read_u64(ru, 64U) < 2 || read_u64(ru, 72U)) {
            return fail("getrusage preserves peak and minor faults across reclaim");
        }
    }

    return 0;
}
