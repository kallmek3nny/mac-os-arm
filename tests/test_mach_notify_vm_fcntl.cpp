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
    std::cerr << "test_mach_notify_vm_fcntl failed: " << msg << '\n';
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

class MockFcntlFileHost final : public DarwinHostServices {
public:
    std::vector<std::byte> file_data;
    std::int64_t cur_offset{0};

    MockFcntlFileHost() : file_data(64U, std::byte{0x5a}) {}

    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }

    HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        if (fd == 3) return {0U, kDarwinOpenReadWrite, 0U};
        if (fd == 4) return {0U, kDarwinOpenReadOnly, 0U};
        return {0U, 0U, kDarwinErrnoEbadf};
    }

    HostStatResult file_status(std::int32_t fd) override {
        if (fd != 3 && fd != 4) return {{}, kDarwinErrnoEbadf};
        HostStatResult r{};
        r.status.mode = static_cast<std::uint16_t>(kDarwinModeRegular | 0644U);
        r.status.inode = 77U;
        r.status.size = static_cast<std::int64_t>(file_data.size());
        return r;
    }

    HostSeekResult seek_status(std::int32_t fd) override {
        if (fd != 3 && fd != 4) return {0, 0, 0, false, kDarwinErrnoEbadf};
        return {cur_offset, static_cast<std::int64_t>(file_data.size()), 0U, false, 0U};
    }

    HostWriteResult write_at(std::int32_t fd, std::span<const std::byte> data, std::int64_t offset) override {
        if (fd != 3) return {0U, kDarwinErrnoEbadf};
        if (offset < 0 || static_cast<std::size_t>(offset) >= file_data.size()) return {0U, 0U};
        const std::size_t n = std::min<std::size_t>(data.size(), file_data.size() - static_cast<std::size_t>(offset));
        std::copy_n(data.begin(), n, file_data.begin() + static_cast<std::ptrdiff_t>(offset));
        return {n, 0U};
    }
};

bool mach_rpc(GuestAddressSpace& vm, MachContext& ctx, std::uint64_t msg_addr,
              std::vector<std::byte>& req, std::size_t rcv_size, std::vector<std::byte>& reply_out) {
    if (!vm.write(msg_addr, req)) return false;
    CpuState st{};
    st.x[0] = msg_addr;
    st.x[1] = 0x3U; // MACH_SEND_MSG | MACH_RCV_MSG
    st.x[2] = req.size();
    st.x[3] = rcv_size;
    st.x[4] = get_u32(req, 12U); // msgh_local_port
    st.x[5] = 0U;
    st.x[6] = 0U;
    st.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(-31)); // mach_msg_trap
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    if (!dispatch_mach_trap(st, vm, exec, ctx) || st.x[0] != 0U) return false;
    reply_out.resize(rcv_size);
    return static_cast<bool>(vm.read(msg_addr, reply_out));
}

} // namespace

int main() {
    GuestAddressSpace vm;
    constexpr std::uint64_t kMem = 0x100400000ULL;
    if (!vm.map(kMem, 65536U, Protection::read | Protection::write)) return fail("map mem");

    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    MachContext ctx;
    const auto reply_port = ctx.allocate_port(kMachPortRightReceive).value;
    const auto notify_port = ctx.allocate_port(kMachPortRightReceive).value;
    const auto target_port = ctx.allocate_port(kMachPortRightReceive, kMachPortDefaultQueueLimit, true).value;
    const std::uint64_t msg_addr = kMem;
    const std::uint64_t scratch = kMem + 0x2000U;

    // 1. Live MACH_NOTIFY_DEAD_NAME via fast trap -72 -> drop receive right -> receive msgh_id=72!
    {
        CpuState st{};
        st.x[0] = ctx.task_self_port();
        st.x[1] = target_port;
        st.x[2] = kMachNotifyDeadName;
        st.x[3] = 0U;
        st.x[4] = notify_port;
        st.x[5] = kMachMsgTypeMakeSendOnce;
        st.x[6] = scratch;
        st.x[16] = static_cast<std::uint64_t>(kMachTrapPortRequestNotification);
        if (!dispatch_mach_trap(st, vm, exec, ctx) || st.x[0] != 0U) return fail("request dead_name failed");

        // mach_port_type should report MACH_PORT_TYPE_DNREQUEST (0x80000000)
        const auto pt = ctx.port_type(target_port);
        if (!pt || (pt.value & 0x80000000U) == 0U) return fail("MACH_PORT_TYPE_DNREQUEST not set");

        // Drop receive right (keeps send right -> converts to dead name & fires MACH_NOTIFY_DEAD_NAME!)
        if (ctx.mod_port_refs(target_port, kMachPortRightReceive, -1) != 0U) return fail("drop receive");

        // Receive dead-name notification on notify_port!
        st = CpuState{};
        st.x[0] = msg_addr; st.x[1] = 0x2U /* MACH_RCV_MSG */; st.x[2] = 0U; st.x[3] = 64U;
        st.x[4] = notify_port; st.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(-31));
        if (!dispatch_mach_trap(st, vm, exec, ctx) || st.x[0] != 0U) return fail("rcv dead_name failed");
        std::array<std::byte, 44> notif{};
        if (!vm.read(msg_addr, notif)) return fail("read notif");
        if (get_u32(notif, 20U) != kMachNotifyDeadName || get_u32(notif, 32U) != target_port) {
            return fail("dead_name notification header/port mismatch");
        }
        // Dead name now has 2 urefs (1 original send + 1 from dead-name notification)
        if (ctx.port_refs(target_port, kMachPortRightDeadName).value != 2U) return fail("dead_name urefs != 2");
    }

    // 2. Immediate MACH_NOTIFY_SEND_POSSIBLE via MIG 3213
    {
        const auto sp_port = ctx.allocate_port(kMachPortRightReceive, kMachPortDefaultQueueLimit, true).value;
        std::vector<std::byte> req(60U, std::byte{0});
        put_u32(req, 0U, 0x80000000U | (kMachMsgTypeMakeSendOnce << 8U) | kMachMsgTypeCopySend);
        put_u32(req, 4U, 60U);
        put_u32(req, 8U, ctx.task_self_port());
        put_u32(req, 12U, reply_port);
        put_u32(req, 20U, 3213U); // mach_port_request_notification
        put_u32(req, 24U, 1U);
        put_u32(req, 28U, notify_port);
        req[38] = static_cast<std::byte>(kMachMsgTypeMakeSendOnce);
        req[44] = std::byte{1}; // little-endian NDR
        put_u32(req, 48U, sp_port);
        put_u32(req, 52U, kMachNotifySendPossible);
        put_u32(req, 56U, 1U); // arm immediate
        std::vector<std::byte> rep;
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, rep) || get_u32(rep, 20U) != 3313U) {
            return fail("MIG 3213 failed");
        }

        CpuState st{};
        st.x[0] = msg_addr; st.x[1] = 0x2U; st.x[2] = 0U; st.x[3] = 64U;
        st.x[4] = notify_port; st.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(-31));
        if (!dispatch_mach_trap(st, vm, exec, ctx) || st.x[0] != 0U) return fail("rcv send_possible failed");
        std::array<std::byte, 44> notif{};
        if (!vm.read(msg_addr, notif) || get_u32(notif, 20U) != kMachNotifySendPossible || get_u32(notif, 32U) != sp_port) {
            return fail("send_possible notification mismatch");
        }
    }

    // 3. Modern Mach VM MIGs: 4812 (machine_attribute), 4814 (page_query), 4819 (page_info), 4821 (remap_new)
    {
        constexpr std::uint64_t kSrcPage = 0x100600000ULL;
        if (!vm.map(kSrcPage, 16384U, Protection::read | Protection::write)) return fail("map src page");
        std::array<std::byte, 4> magic{std::byte{0xde}, std::byte{0xad}, std::byte{0xbe}, std::byte{0xef}};
        if (!vm.write(kSrcPage, magic)) return fail("write src magic");

        // 3a. mach_vm_machine_attribute (4812)
        std::vector<std::byte> req(56U, std::byte{0});
        put_u32(req, 0U, (kMachMsgTypeMakeSendOnce << 8U) | kMachMsgTypeCopySend);
        put_u32(req, 4U, 56U);
        put_u32(req, 8U, ctx.task_self_port());
        put_u32(req, 12U, reply_port);
        put_u32(req, 20U, 4812U);
        req[28] = std::byte{1};
        put_u64(req, 32U, kSrcPage);
        put_u64(req, 40U, 16384ULL);
        put_u32(req, 48U, 1U); // MATTR_CACHE
        put_u32(req, 52U, 8U); // MATTR_VAL_CACHE_SYNC
        std::vector<std::byte> rep;
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, rep) || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 8U) {
            return fail("mach_vm_machine_attribute failed");
        }

        // 3b. mach_vm_page_query (4814)
        req.assign(40U, std::byte{0});
        put_u32(req, 0U, (kMachMsgTypeMakeSendOnce << 8U) | kMachMsgTypeCopySend);
        put_u32(req, 4U, 40U);
        put_u32(req, 8U, ctx.task_self_port());
        put_u32(req, 12U, reply_port);
        put_u32(req, 20U, 4814U);
        req[28] = std::byte{1};
        put_u64(req, 32U, kSrcPage);
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, rep) || get_u32(rep, 32U) != 0U ||
            (get_u32(rep, 36U) & 0x1U) == 0U || get_u32(rep, 40U) != 1U) {
            return fail("mach_vm_page_query failed");
        }

        // 3c. mach_vm_page_info (4819)
        req.assign(48U, std::byte{0});
        put_u32(req, 0U, (kMachMsgTypeMakeSendOnce << 8U) | kMachMsgTypeCopySend);
        put_u32(req, 4U, 48U);
        put_u32(req, 8U, ctx.task_self_port());
        put_u32(req, 12U, reply_port);
        put_u32(req, 20U, 4819U);
        req[28] = std::byte{1};
        put_u64(req, 32U, kSrcPage);
        put_u32(req, 40U, 1U); // VM_PAGE_INFO_BASIC
        put_u32(req, 44U, 8U); // VM_PAGE_INFO_BASIC_COUNT
        if (!mach_rpc(vm, ctx, msg_addr, req, 96U, rep) || get_u32(rep, 32U) != 0U ||
            get_u32(rep, 36U) != 8U || (get_u32(rep, 40U) & 0x1U) == 0U || get_u32(rep, 44U) != 1U) {
            return fail("mach_vm_page_info failed");
        }

        // 3d. mach_vm_remap_new (4821): live shared write-through alias with cur=RO, max=RW!
        req.assign(100U, std::byte{0});
        put_u32(req, 0U, 0x80000000U | (kMachMsgTypeMakeSendOnce << 8U) | kMachMsgTypeCopySend);
        put_u32(req, 4U, 100U);
        put_u32(req, 8U, ctx.task_self_port());
        put_u32(req, 12U, reply_port);
        put_u32(req, 20U, 4821U);
        put_u32(req, 24U, 1U);
        put_u32(req, 28U, ctx.task_self_port());
        req[38] = static_cast<std::byte>(kMachMsgTypeCopySend);
        req[44] = std::byte{1};
        put_u64(req, 48U, 0ULL);      // target_address = 0 (ANYWHERE)
        put_u64(req, 56U, 16384ULL);  // size
        put_u64(req, 64U, 0ULL);      // mask
        put_u32(req, 72U, 1U);        // VM_FLAGS_ANYWHERE
        put_u64(req, 76U, kSrcPage);  // src_address
        put_u32(req, 84U, 0U);        // copy = FALSE (shared!)
        put_u32(req, 88U, 1U);        // cur_protection = VM_PROT_READ
        put_u32(req, 92U, 3U);        // max_protection = VM_PROT_READ | VM_PROT_WRITE
        put_u32(req, 96U, 1U);        // VM_INHERIT_COPY
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, rep) || get_u32(rep, 32U) != 0U ||
            get_u32(rep, 44U) != 1U || get_u32(rep, 48U) != 3U) {
            return fail("mach_vm_remap_new failed");
        }
        const std::uint64_t alias = get_u64(rep, 36U);
        std::array<std::byte, 4> seen{};
        if (!vm.read(alias, seen) || seen != magic) return fail("remap_new initial data mismatch");
        std::array<std::byte, 4> updated{std::byte{0x12}, std::byte{0x34}, std::byte{0x56}, std::byte{0x78}};
        if (!vm.write(kSrcPage, updated) || !vm.read(alias, seen) || seen != updated) {
            return fail("remap_new shared write-through failed");
        }
    }

    // 4. fcntl F_RDAHEAD, F_LOG2PHYS_EXT (20B pack(4)), F_PUNCHHOLE (zeros file!), F_TRIM_ACTIVE_FILE, F_SPECULATIVE_READ
    {
        MockFcntlFileHost host;
        CpuState st{};
        st.x[0] = 3U; st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlRdahead); st.x[2] = 1U;
        st.x[16] = kDarwinSysFcntl;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("F_RDAHEAD failed");
        }

        // F_LOG2PHYS_EXT (20 bytes)
        std::array<std::byte, 20> l2p{};
        put_u64(l2p, 4U, 32ULL);  // l2p_contigbytes
        put_u64(l2p, 12U, 16ULL); // l2p_devoffset (file offset)
        if (!vm.write(scratch, l2p)) return fail("write l2p");
        st = CpuState{};
        st.x[0] = 3U; st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlLog2physExt); st.x[2] = scratch;
        st.x[16] = kDarwinSysFcntl;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("F_LOG2PHYS_EXT failed");
        }
        if (!vm.read(scratch, l2p) || get_u64(l2p, 4U) == 0ULL || get_u64(l2p, 12U) != 77ULL * 4096ULL + 16ULL) {
            return fail("F_LOG2PHYS_EXT output mismatch");
        }

        // F_PUNCHHOLE zeroes bytes [16..32) without touching [0..16) or [32..64)
        std::array<std::byte, 24> ph{};
        put_u64(ph, 8U, 16ULL);
        put_u64(ph, 16U, 16ULL);
        if (!vm.write(scratch, ph)) return fail("write ph");
        st = CpuState{};
        st.x[0] = 3U; st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlPunchhole); st.x[2] = scratch;
        st.x[16] = kDarwinSysFcntl;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("F_PUNCHHOLE failed");
        }
        if (host.file_data[15] != std::byte{0x5a} || host.file_data[16] != std::byte{0} ||
            host.file_data[31] != std::byte{0} || host.file_data[32] != std::byte{0x5a}) {
            return fail("F_PUNCHHOLE byte range mismatch");
        }

        // F_PUNCHHOLE on O_RDONLY fd 4 -> EBADF
        st = CpuState{};
        st.x[0] = 4U; st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlPunchhole); st.x[2] = scratch;
        st.x[16] = kDarwinSysFcntl;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || (st.pstate & kA64PstateCarry) == 0U ||
            st.x[0] != kDarwinErrnoEbadf) {
            return fail("F_PUNCHHOLE on O_RDONLY != EBADF");
        }

        // F_TRIM_ACTIVE_FILE + F_SPECULATIVE_READ
        std::array<std::byte, 24> trim{};
        put_u64(trim, 0U, 0ULL); put_u64(trim, 8U, 32ULL);
        if (!vm.write(scratch, trim)) return fail("write trim");
        st = CpuState{};
        st.x[0] = 3U; st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlTrimActiveFile); st.x[2] = scratch;
        st.x[16] = kDarwinSysFcntl;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("F_TRIM_ACTIVE_FILE failed");
        }
        st = CpuState{};
        st.x[0] = 3U; st.x[1] = static_cast<std::uint64_t>(kDarwinFcntlSpeculativeRead); st.x[2] = scratch;
        st.x[16] = kDarwinSysFcntl;
        if (!dispatch_darwin_syscall(st, vm, exec, host, ctx) || (st.pstate & kA64PstateCarry) != 0U) {
            return fail("F_SPECULATIVE_READ failed");
        }
    }

    return 0;
}
