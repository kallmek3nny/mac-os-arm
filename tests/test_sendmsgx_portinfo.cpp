#include "macosarm/address_space.hpp"
#include "macosarm/darwin_io.hpp"
#include "macosarm/darwin_syscall.hpp"
#include "macosarm/execution.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <string_view>
#include <vector>

namespace {

using namespace macosarm;

class TestIoHost final : public DarwinHostServices {
public:
    struct Entry {
        bool cloexec{};
        std::shared_ptr<GuestIoObject> io;
    };

    std::int32_t alloc_fd(std::shared_ptr<GuestIoObject> io) {
        std::int32_t fd = 3;
        while (fds_.contains(fd)) ++fd;
        fds_.emplace(fd, Entry{false, std::move(io)});
        return fd;
    }

    GuestIoDescriptorBridge bridge() {
        return {
            [this](std::int32_t fd) -> std::shared_ptr<void> {
                const auto it = fds_.find(fd);
                if (it == fds_.end()) return nullptr;
                return std::make_shared<Entry>(Entry{false, it->second.io});
            },
            [this](std::shared_ptr<void> boxed) -> std::int32_t {
                auto e = std::static_pointer_cast<Entry>(std::move(boxed));
                return e ? alloc_fd(e->io) : -1;
            },
            [this](std::span<HostPollQuery> q) -> std::uint32_t {
                return query_descriptor_readiness(q);
            },
        };
    }

    HostWriteResult write(std::int32_t fd, std::span<const std::byte> data) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, kDarwinErrnoEbadf};
        return io_engine_.write(*it->second.io, data);
    }
    HostReadResult read(std::int32_t fd, std::span<std::byte> out) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, kDarwinErrnoEbadf};
        return io_engine_.read(*it->second.io, out);
    }
    HostCloseResult close(std::int32_t fd) override {
        return {fds_.erase(fd) ? 0U : kDarwinErrnoEbadf};
    }
    HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {false, 0, kDarwinErrnoEbadf};
        return {it->second.cloexec, it->second.io->status_flags(), 0};
    }
    HostPipeResult create_pipe() override {
        auto pair = io_engine_.create_pipe();
        if (pair.error) return {-1, -1, pair.error};
        return {alloc_fd(std::move(pair.read_end)), alloc_fd(std::move(pair.write_end)), 0};
    }
    std::uint32_t query_descriptor_readiness(std::span<HostPollQuery> queries) override {
        for (auto& q : queries) {
            q.revents = 0;
            if (q.fd < 0) continue;
            const auto it = fds_.find(q.fd);
            if (it == fds_.end()) { q.revents = kDarwinPollNval; continue; }
            io_engine_.query_object_readiness(*it->second.io, q);
        }
        return 0;
    }
    HostSocketResult create_socket(std::int32_t d, std::int32_t t, std::int32_t p) override {
        auto res = io_engine_.create_socket(d, t, p);
        if (res.error) return {-1, res.error};
        return {alloc_fd(std::move(res.object)), 0};
    }
    HostSocketPairResult create_socketpair(std::int32_t d, std::int32_t t, std::int32_t p) override {
        auto res = io_engine_.create_socketpair(d, t, p);
        if (res.error) return {-1, -1, res.error};
        return {alloc_fd(std::move(res.first)), alloc_fd(std::move(res.second)), 0};
    }
    HostCloseResult bind_socket(std::int32_t fd, std::span<const std::byte> a) override {
        const auto it = fds_.find(fd);
        return {it == fds_.end() ? kDarwinErrnoEbadf : io_engine_.bind(*it->second.io, a)};
    }
    HostSocketTransferResult send_socket(std::int32_t fd, std::span<const std::byte> d, std::uint32_t f,
                                         std::span<const std::byte> dest, std::span<const std::int32_t> fds) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, -1, 0, {}, {}, {}, kDarwinErrnoEbadf};
        return io_engine_.send(*it->second.io, d, f, dest, fds, bridge());
    }
    HostSocketTransferResult recv_socket(std::int32_t fd, std::span<std::byte> buf, std::uint32_t f,
                                         bool wa, bool wf) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, -1, 0, {}, {}, {}, kDarwinErrnoEbadf};
        return io_engine_.recv(*it->second.io, buf, f, wa, wf, bridge());
    }
    HostSocketTransferResult socket_address(std::int32_t fd, bool peer) override {
        const auto it = fds_.find(fd);
        if (it == fds_.end()) return {0, -1, 0, {}, {}, {}, kDarwinErrnoEbadf};
        return io_engine_.address(*it->second.io, peer);
    }

private:
    GuestIoEngine io_engine_{false};
    std::map<std::int32_t, Entry> fds_;
};

int fail(const char* msg) {
    std::cerr << "test_sendmsgx_portinfo failed: " << msg << '\n';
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

bool run_bsd(GuestAddressSpace& vm, DarwinHostServices& host, MachContext& ctx,
             std::uint64_t num, std::initializer_list<std::uint64_t> args, std::uint64_t& ret_out, bool& err_out) {
    CpuState st{};
    st.x[16] = num;
    std::size_t idx = 0U;
    for (const auto a : args) {
        if (idx < 8U) st.x[idx++] = a;
    }
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    if (!dispatch_darwin_syscall(st, vm, exec, host, ctx)) return false;
    err_out = (st.pstate & kA64PstateCarry) != 0U;
    ret_out = st.x[0];
    return true;
}

bool mach_rpc(GuestAddressSpace& vm, MachContext& ctx, std::uint64_t msg_addr,
              const std::vector<std::byte>& req, std::size_t rcv_size, std::vector<std::byte>& reply_out) {
    if (!vm.write(msg_addr, req)) return false;
    CpuState st{};
    st.x[0] = msg_addr;
    st.x[1] = 0x3U; // MACH_SEND_MSG | MACH_RCV_MSG
    st.x[2] = req.size();
    st.x[3] = rcv_size;
    st.x[4] = get_u32(req, 12U);
    st.x[5] = 0U;
    st.x[6] = 0U;
    st.x[16] = static_cast<std::uint64_t>(static_cast<std::int64_t>(-31));
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    if (!dispatch_mach_trap(st, vm, exec, ctx) || st.x[0] != 0U) return false;
    reply_out.resize(rcv_size);
    return static_cast<bool>(vm.read(msg_addr, reply_out));
}

void init_mig_req(std::vector<std::byte>& req, std::uint32_t remote, std::uint32_t reply_port,
                  std::uint32_t msg_id, bool with_ndr = true) {
    std::fill(req.begin(), req.end(), std::byte{0});
    put_u32(req, 0U, (kMachMsgTypeCopySend) | (kMachMsgTypeMakeSendOnce << 8U));
    put_u32(req, 4U, static_cast<std::uint32_t>(req.size()));
    put_u32(req, 8U, remote);
    put_u32(req, 12U, reply_port);
    put_u32(req, 20U, msg_id);
    if (with_ndr && req.size() >= 32U) req[28U] = std::byte{1};
}

int test_sendmsg_x_recvmsg_x() {
    GuestAddressSpace vm;
    const std::uint64_t base = 0x10000000ULL;
    if (!vm.map(base, 0x20000U, Protection::read | Protection::write)) return fail("map vm");

    TestIoHost host;
    MachContext ctx;
    std::uint64_t ret = 0U;
    bool err = false;

    // 1. Create AF_UNIX SOCK_DGRAM socketpair
    const std::uint64_t sv_addr = base + 0x100U;
    if (!run_bsd(vm, host, ctx, kDarwinSysSocketpair, {1U /* AF_UNIX */, 2U /* SOCK_DGRAM */, 0U, sv_addr}, ret, err) || err) {
        return fail("socketpair AF_UNIX SOCK_DGRAM");
    }
    std::array<std::byte, 8> sv_bytes{};
    if (!vm.read(sv_addr, sv_bytes)) return fail("read sv");
    const auto fd0 = static_cast<std::int32_t>(get_u32(sv_bytes, 0U));
    const auto fd1 = static_cast<std::int32_t>(get_u32(sv_bytes, 4U));

    // Create a pipe so we can pass its read end over SCM_RIGHTS in sendmsg_x[1]
    const auto p_res = host.create_pipe();
    if (!p_res) return fail("create_pipe");
    const std::array<std::byte, 4> pipe_msg{std::byte{'P'}, std::byte{'I'}, std::byte{'P'}, std::byte{'E'}};
    if (!host.write(p_res.write_fd, pipe_msg)) return fail("write pipe");

    // Prepare 3 msghdr_x entries (56 bytes each) on send side:
    // msg 0: 2 iovs ("hel" + "lo")
    // msg 1: 1 iov ("fd!") + SCM_RIGHTS passing p_res.read_fd
    // msg 2: 1 iov ("batch3")
    const std::uint64_t s_data = base + 0x1000U;
    const std::uint64_t s_iov = base + 0x2000U;
    const std::uint64_t s_ctrl = base + 0x2800U;
    const std::uint64_t s_msgs = base + 0x3000U;

    const std::string_view p0a = "hel", p0b = "lo", p1 = "fd!", p2 = "batch3";
    if (!vm.write(s_data + 0x00U, std::as_bytes(std::span{p0a.data(), p0a.size()}))) return fail("w p0a");
    if (!vm.write(s_data + 0x20U, std::as_bytes(std::span{p0b.data(), p0b.size()}))) return fail("w p0b");
    if (!vm.write(s_data + 0x40U, std::as_bytes(std::span{p1.data(), p1.size()}))) return fail("w p1");
    if (!vm.write(s_data + 0x60U, std::as_bytes(std::span{p2.data(), p2.size()}))) return fail("w p2");

    std::array<std::byte, 16> iov{};
    put_u64(iov, 0U, s_data + 0x00U); put_u64(iov, 8U, p0a.size());
    if (!vm.write(s_iov + 0x00U, iov)) return fail("w iov0a");
    put_u64(iov, 0U, s_data + 0x20U); put_u64(iov, 8U, p0b.size());
    if (!vm.write(s_iov + 0x10U, iov)) return fail("w iov0b");
    put_u64(iov, 0U, s_data + 0x40U); put_u64(iov, 8U, p1.size());
    if (!vm.write(s_iov + 0x20U, iov)) return fail("w iov1");
    put_u64(iov, 0U, s_data + 0x60U); put_u64(iov, 8U, p2.size());
    if (!vm.write(s_iov + 0x30U, iov)) return fail("w iov2");

    std::array<std::byte, 16> cmsg{};
    put_u32(cmsg, 0U, 16U);
    put_u32(cmsg, 4U, static_cast<std::uint32_t>(kDarwinSolSocket));
    put_u32(cmsg, 8U, static_cast<std::uint32_t>(kDarwinScmRights));
    put_u32(cmsg, 12U, static_cast<std::uint32_t>(p_res.read_fd));
    if (!vm.write(s_ctrl, cmsg)) return fail("w cmsg");

    std::array<std::byte, 56 * 3> send_hdrs{};
    // hdr 0
    put_u64(send_hdrs, 0U + 16U, s_iov + 0x00U);
    put_u32(send_hdrs, 0U + 24U, 2U);
    // hdr 1
    put_u64(send_hdrs, 56U + 16U, s_iov + 0x20U);
    put_u32(send_hdrs, 56U + 24U, 1U);
    put_u64(send_hdrs, 56U + 32U, s_ctrl);
    put_u32(send_hdrs, 56U + 40U, 16U);
    // hdr 2
    put_u64(send_hdrs, 112U + 16U, s_iov + 0x30U);
    put_u32(send_hdrs, 112U + 24U, 1U);
    if (!vm.write(s_msgs, send_hdrs)) return fail("w send_hdrs");

    if (!run_bsd(vm, host, ctx, kDarwinSysSendmsgX, {static_cast<std::uint64_t>(fd0), s_msgs, 3U, 0U}, ret, err) || err || ret != 3U) {
        return fail("sendmsg_x 3 msgs");
    }

    // Receive up to 4 messages via recvmsg_x (only 3 queued -> must return 3 without blocking!)
    const std::uint64_t r_data = base + 0x4000U;
    const std::uint64_t r_iov = base + 0x5000U;
    const std::uint64_t r_ctrl = base + 0x5800U;
    const std::uint64_t r_msgs = base + 0x6000U;

    std::array<std::byte, 56 * 4> recv_hdrs{};
    for (std::uint32_t i = 0U; i < 4U; ++i) {
        put_u64(iov, 0U, r_data + i * 0x40U);
        put_u64(iov, 8U, 32U);
        if (!vm.write(r_iov + i * 16U, iov)) return fail("w riov");
        put_u64(recv_hdrs, i * 56U + 16U, r_iov + i * 16U);
        put_u32(recv_hdrs, i * 56U + 24U, 1U);
        put_u64(recv_hdrs, i * 56U + 32U, r_ctrl + i * 32U);
        put_u32(recv_hdrs, i * 56U + 40U, 32U);
    }
    if (!vm.write(r_msgs, recv_hdrs)) return fail("w recv_hdrs");

    if (!run_bsd(vm, host, ctx, kDarwinSysRecvmsgX, {static_cast<std::uint64_t>(fd1), r_msgs, 4U, 0U}, ret, err) || err || ret != 3U) {
        return fail("recvmsg_x batch 3/4");
    }

    if (!vm.read(r_msgs, recv_hdrs)) return fail("r recv_hdrs");
    if (get_u64(recv_hdrs, 0U + 48U) != 5U) return fail("msg0 datalen != 5");
    if (get_u64(recv_hdrs, 56U + 48U) != 3U) return fail("msg1 datalen != 3");
    if (get_u32(recv_hdrs, 56U + 40U) != 16U) return fail("msg1 controllen != 16");
    if (get_u64(recv_hdrs, 112U + 48U) != 6U) return fail("msg2 datalen != 6");

    std::array<char, 16> out0{}, out1{}, out2{};
    if (!vm.read(r_data + 0x00U, std::as_writable_bytes(std::span{out0.data(), 5U}))) return fail("r out0");
    if (!vm.read(r_data + 0x40U, std::as_writable_bytes(std::span{out1.data(), 3U}))) return fail("r out1");
    if (!vm.read(r_data + 0x80U, std::as_writable_bytes(std::span{out2.data(), 6U}))) return fail("r out2");
    if (std::string_view{out0.data(), 5U} != "hello") return fail("msg0 payload mismatch");
    if (std::string_view{out1.data(), 3U} != "fd!") return fail("msg1 payload mismatch");
    if (std::string_view{out2.data(), 6U} != "batch3") return fail("msg2 payload mismatch");

    // Verify passed FD from SCM_RIGHTS in msg 1!
    std::array<std::byte, 16> rcmsg{};
    if (!vm.read(r_ctrl + 32U, rcmsg)) return fail("r rcmsg");
    const auto passed_fd = static_cast<std::int32_t>(get_u32(rcmsg, 12U));
    std::array<std::byte, 4> pipe_out{};
    const auto pr = host.read(passed_fd, pipe_out);
    if (!pr || pr.bytes_read != 4U || pipe_out != pipe_msg) return fail("passed SCM_RIGHTS fd read");

    // Error paths: cnt=0 on recvmsg_x -> EINVAL; bad flags -> EINVAL; MSG_SKIPCFIL on sendmsg_x -> EPERM; bad fd -> EBADF
    if (!run_bsd(vm, host, ctx, kDarwinSysRecvmsgX, {static_cast<std::uint64_t>(fd1), r_msgs, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
        return fail("recvmsg_x cnt=0 EINVAL");
    }
    if (!run_bsd(vm, host, ctx, kDarwinSysRecvmsgX, {static_cast<std::uint64_t>(fd1), r_msgs, 1U, 0x12340000U}, ret, err) || !err || ret != kDarwinErrnoEinval) {
        return fail("recvmsg_x bad flags EINVAL");
    }
    if (!run_bsd(vm, host, ctx, kDarwinSysSendmsgX, {static_cast<std::uint64_t>(fd0), s_msgs, 1U, kDarwinMsgSkipcfil}, ret, err) || !err || ret != kDarwinErrnoEperm) {
        return fail("sendmsg_x MSG_SKIPCFIL EPERM");
    }
    if (!run_bsd(vm, host, ctx, kDarwinSysSendmsgX, {static_cast<std::uint64_t>(fd0), s_msgs, 0U, 0U}, ret, err) || err || ret != 0U) {
        return fail("sendmsg_x cnt=0 == 0");
    }
    if (!run_bsd(vm, host, ctx, kDarwinSysRecvmsgX, {static_cast<std::uint64_t>(fd1), r_msgs, 1U, kDarwinMsgDontwait}, ret, err) || !err || ret != kDarwinErrnoEagain) {
        return fail("recvmsg_x empty DONTWAIT EAGAIN");
    }

    // Only MSG_DONTWAIT and MSG_NBIO are accepted; counts above UIO_MAXIOV are rejected and above 256 clamped.
    for (const std::uint32_t flag : {kDarwinMsgPeek, kDarwinMsgWaitall}) {
        if (!run_bsd(vm, host, ctx, kDarwinSysRecvmsgX, {static_cast<std::uint64_t>(fd1), r_msgs, 1U, flag}, ret, err) || !err || ret != kDarwinErrnoEinval) {
            return fail("recvmsg_x PEEK/WAITALL EINVAL");
        }
    }
    if (!run_bsd(vm, host, ctx, kDarwinSysRecvmsgX, {static_cast<std::uint64_t>(fd1), r_msgs, 1025U, kDarwinMsgDontwait}, ret, err) || !err || ret != kDarwinErrnoEinval) {
        return fail("recvmsg_x cnt=1025 EINVAL");
    }
    if (!run_bsd(vm, host, ctx, kDarwinSysRecvmsgX, {static_cast<std::uint64_t>(fd1), r_msgs, 1024U, kDarwinMsgDontwait}, ret, err) || !err || ret != kDarwinErrnoEagain) {
        return fail("recvmsg_x cnt=1024 empty EAGAIN");
    }

    // A zero-length datagram is a message, not the end of the batch.
    {
        const std::uint64_t batch = base + 0x8000U;
        const std::uint64_t batch_iov = base + 0x7000U;
        std::array<std::byte, 56 * 3> hdrs{};
        for (std::uint32_t i = 0U; i < 3U; ++i) {
            put_u64(iov, 0U, s_data);
            put_u64(iov, 8U, i == 1U ? 0U : 3U);
            if (!vm.write(batch_iov + i * 16U, iov)) return fail("w batch iov");
            put_u64(hdrs, i * 56U + 16U, batch_iov + i * 16U);
            put_u32(hdrs, i * 56U + 24U, 1U);
        }
        if (!vm.write(batch, hdrs)) return fail("w batch hdrs");
        if (!run_bsd(vm, host, ctx, kDarwinSysSendmsgX, {static_cast<std::uint64_t>(fd0), batch, 3U, 0U}, ret, err) || err || ret != 3U) {
            return fail("sendmsg_x with empty datagram");
        }
        if (!vm.write(r_msgs, recv_hdrs)) return fail("reset recv_hdrs");
        if (!run_bsd(vm, host, ctx, kDarwinSysRecvmsgX, {static_cast<std::uint64_t>(fd1), r_msgs, 4U, 0U}, ret, err) || err || ret != 3U) {
            return fail("recvmsg_x with empty datagram");
        }
        std::array<std::byte, 56 * 4> got{};
        if (!vm.read(r_msgs, got)) return fail("r batch hdrs");
        if (get_u64(got, 48U) != 3U || get_u64(got, 56U + 48U) != 0U || get_u64(got, 112U + 48U) != 3U) {
            return fail("empty datagram lengths");
        }
        // A copyin failure is reported even after a partial batch.
        const std::uint64_t edge = base + 0x20000U - 56U;
        if (!vm.write(edge, std::span{hdrs}.first(56U))) return fail("w edge hdr");
        if (!run_bsd(vm, host, ctx, kDarwinSysSendmsgX, {static_cast<std::uint64_t>(fd0), edge, 2U, 0U}, ret, err) || !err || ret != kDarwinErrnoEfault) {
            return fail("sendmsg_x partial EFAULT");
        }
    }

    (void)host.close(passed_fd);
    (void)host.close(p_res.read_fd);
    (void)host.close(p_res.write_fd);
    (void)host.close(fd0);
    (void)host.close(fd1);
    return 0;
}

int test_mach_port_introspection_and_guards() {
    GuestAddressSpace vm;
    const std::uint64_t msg_addr = 0x20000000ULL;
    if (!vm.map(msg_addr, 0x10000U, Protection::read | Protection::write)) return fail("map mach vm");

    MachContext ctx;
    const auto reply_alloc = ctx.allocate_port(kMachPortRightReceive);
    if (!reply_alloc) return fail("alloc reply");
    const std::uint32_t reply_port = reply_alloc.value;

    std::vector<std::byte> reply;

    // 1. task_set_port_space (3221)
    {
        std::vector<std::byte> req(36U);
        init_mig_req(req, ctx.task_self_port(), reply_port, 3221U);
        put_u32(req, 32U, 256U);
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, reply)) return fail("rpc 3221");
        if (get_u32(reply, 20U) != 3321U || get_u32(reply, 32U) != 0U) return fail("3221 reply");
    }

    // 2. mach_port_space_basic_info (3235) before & after allocating a port
    std::uint32_t inuse_before = 0U;
    {
        std::vector<std::byte> req(24U);
        init_mig_req(req, ctx.task_self_port(), reply_port, 3235U, false);
        if (!mach_rpc(vm, ctx, msg_addr, req, 80U, reply)) return fail("rpc 3235 before");
        if (get_u32(reply, 20U) != 3335U || get_u32(reply, 32U) != 0U) return fail("3235 before reply");
        const std::uint32_t table_size = get_u32(reply, 40U);
        if (get_u32(reply, 36U) != 0xffU) return fail("3235 genno_mask");
        inuse_before = get_u32(reply, 48U);
        if (table_size < inuse_before || inuse_before == 0U) return fail("3235 before values");
    }

    const auto target_alloc = ctx.allocate_port(kMachPortRightReceive);
    const auto notify_alloc = ctx.allocate_port(kMachPortRightReceive);
    if (!target_alloc || !notify_alloc) return fail("alloc target/notify");
    const std::uint32_t target = target_alloc.value;
    const std::uint32_t notify = notify_alloc.value;

    {
        std::vector<std::byte> req(24U);
        init_mig_req(req, ctx.task_self_port(), reply_port, 3235U, false);
        if (!mach_rpc(vm, ctx, msg_addr, req, 80U, reply)) return fail("rpc 3235 after");
        if (get_u32(reply, 48U) != inuse_before + 2U) return fail("3235 inuse delta != 2");
    }

    // 3. mach_port_get_srights (3222): 0 initially -> insert send -> 1 -> queue MOVE_SEND -> 2
    {
        std::vector<std::byte> req(36U);
        init_mig_req(req, ctx.task_self_port(), reply_port, 3222U);
        put_u32(req, 32U, target);
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, reply)) return fail("rpc 3222 initial");
        if (get_u32(reply, 20U) != 3322U || get_u32(reply, 32U) != 0U || get_u32(reply, 36U) != 0U) {
            return fail("3222 initial != 0");
        }
        if (ctx.insert_port_right(target, target, kMachMsgTypeMakeSend) != 0U) return fail("insert send");
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, reply)) return fail("rpc 3222 after send");
        if (get_u32(reply, 32U) != 0U || get_u32(reply, 36U) != 1U) return fail("3222 after send != 1");
    }

    // 4. mach_port_dnrequest_info (3224): 0/0 initially -> register DEAD_NAME -> total>=16, used==1 -> cancel -> 0/0
    {
        std::vector<std::byte> req(36U);
        init_mig_req(req, ctx.task_self_port(), reply_port, 3224U);
        put_u32(req, 32U, target);
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, reply)) return fail("rpc 3224 empty");
        if (get_u32(reply, 20U) != 3324U || get_u32(reply, 32U) != 0U ||
            get_u32(reply, 36U) != 0U || get_u32(reply, 40U) != 0U) {
            return fail("3224 empty != 0/0");
        }
        std::uint32_t prev = 0U;
        if (ctx.request_dead_name(target, kMachNotifyDeadName, 0U, notify, kMachMsgTypeMakeSendOnce, prev) != 0U) {
            return fail("request_dead_name");
        }
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, reply)) return fail("rpc 3224 active");
        if (get_u32(reply, 32U) != 0U || get_u32(reply, 36U) < 1U || get_u32(reply, 40U) != 1U) {
            return fail("3224 active != >=1/1");
        }
        if (ctx.request_dead_name(target, kMachNotifyDeadName, 0U, 0U, kMachMsgTypeMakeSendOnce, prev) != 0U) {
            return fail("cancel dead_name");
        }
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, reply)) return fail("rpc 3224 canceled");
        if (get_u32(reply, 32U) != 0U || get_u32(reply, 36U) != 0U || get_u32(reply, 40U) != 0U) {
            return fail("3224 canceled != 0/0");
        }
    }

    // 5. mach_port_guard_with_flags (3237) non-strict -> mach_port_swap_guard (3238) -> mach_port_unguard (3234)
    {
        const std::uint64_t g1 = 0x1122334455667788ULL;
        const std::uint64_t g2 = 0x8877665544332211ULL;
        std::vector<std::byte> req(52U);
        init_mig_req(req, ctx.task_self_port(), reply_port, 3237U);
        put_u32(req, 32U, target);
        put_u64(req, 36U, g1);
        put_u64(req, 44U, 0ULL); // non-strict
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, reply) || get_u32(reply, 20U) != 3337U || get_u32(reply, 32U) != 0U) {
            return fail("3237 non-strict");
        }

        // Wrong old_guard must fail with KERN_INVALID_ARGUMENT
        init_mig_req(req, ctx.task_self_port(), reply_port, 3238U);
        put_u32(req, 32U, target);
        put_u64(req, 36U, 0xdeadbeefULL);
        put_u64(req, 44U, g2);
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, reply) || get_u32(reply, 32U) != kMachKernInvalidArgument) {
            return fail("3238 wrong old_guard");
        }

        // Correct old_guard swaps to g2
        put_u64(req, 36U, g1);
        put_u64(req, 44U, g2);
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, reply) || get_u32(reply, 20U) != 3338U || get_u32(reply, 32U) != 0U) {
            return fail("3238 swap g1->g2");
        }

        // Unguard with g2 succeeds
        std::vector<std::byte> ureq(44U);
        init_mig_req(ureq, ctx.task_self_port(), reply_port, 3234U);
        put_u32(ureq, 32U, target);
        put_u64(ureq, 36U, g2);
        if (!mach_rpc(vm, ctx, msg_addr, ureq, 64U, reply) || get_u32(reply, 20U) != 3334U || get_u32(reply, 32U) != 0U) {
            return fail("3234 unguard g2");
        }

        // Guard strict via mach_port_guard (3233, strict=1) -> swap must fail -> unguard succeeds
        std::vector<std::byte> greq(48U);
        init_mig_req(greq, ctx.task_self_port(), reply_port, 3233U);
        put_u32(greq, 32U, target);
        put_u64(greq, 36U, g1);
        put_u32(greq, 44U, 1U); // strict
        if (!mach_rpc(vm, ctx, msg_addr, greq, 64U, reply) || get_u32(reply, 20U) != 3333U || get_u32(reply, 32U) != 0U) {
            return fail("3233 strict guard");
        }
        init_mig_req(req, ctx.task_self_port(), reply_port, 3238U);
        put_u32(req, 32U, target);
        put_u64(req, 36U, g1);
        put_u64(req, 44U, g2);
        if (!mach_rpc(vm, ctx, msg_addr, req, 64U, reply) || get_u32(reply, 32U) != kMachKernInvalidArgument) {
            return fail("3238 strict must reject swap");
        }
        init_mig_req(ureq, ctx.task_self_port(), reply_port, 3234U);
        put_u32(ureq, 32U, target);
        put_u64(ureq, 36U, g1);
        if (!mach_rpc(vm, ctx, msg_addr, ureq, 64U, reply) || get_u32(reply, 32U) != 0U) {
            return fail("3234 unguard strict");
        }
    }

    return 0;
}

} // namespace

int main() {
    if (const int r = test_sendmsg_x_recvmsg_x()) return r;
    if (const int r = test_mach_port_introspection_and_guards()) return r;
    return 0;
}
