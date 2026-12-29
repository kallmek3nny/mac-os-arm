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
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace macosarm;

int fail(const char* msg) {
    std::cerr << "test_eventlink_persona_coalition failed: " << msg << '\n';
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

class MockHost final : public DarwinHostServices {
public:
    std::uint64_t now_ns{5000000ULL};
    HostWriteResult write(std::int32_t, std::span<const std::byte>) override { return {0U, kDarwinErrnoEbadf}; }
    HostMonotonicTimeResult monotonic_time() override { return {now_ns, 0U}; }
};

bool mach_rpc(GuestAddressSpace& vm, MachContext& ctx, std::uint64_t msg_va,
              std::span<const std::byte> req, std::size_t rcv_cap, std::vector<std::byte>& reply_out) {
    if (!vm.write(msg_va, req)) return false;
    CpuState st{};
    st.x[0] = msg_va;
    st.x[1] = kMachSendMsg | kMachRcvMsg;
    st.x[2] = req.size();
    st.x[3] = rcv_cap;
    st.x[4] = get_u32(req, 12U);
    st.x[16] = static_cast<std::uint64_t>(-31); // mach_msg_trap
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto res = dispatch_mach_trap(st, vm, exec, ctx);
    if (!res || st.x[0] != 0U) return false;
    std::array<std::byte, 24> hdr{};
    if (!vm.read(msg_va, hdr)) return false;
    const std::uint32_t rsize = get_u32(hdr, 4U);
    if (rsize < 24U || rsize > rcv_cap) return false;
    reply_out.resize(rsize);
    return static_cast<bool>(vm.read(msg_va, reply_out));
}

SyscallDispatchResult run_sys(GuestAddressSpace& vm, DarwinHostServices& host, MachContext& ctx,
                              std::uint64_t num, std::initializer_list<std::uint64_t> args,
                              std::uint64_t& ret_out, bool& err_out,
                              const MachThreadIdentity* thread = nullptr, bool cooperative = false) {
    CpuState st{};
    st.x[16] = num;
    std::size_t idx = 0U;
    for (const auto a : args) {
        if (idx < 8U) st.x[idx++] = a;
    }
    const ExecutionResult exec{StopReason::supervisor_call, 1U, kDarwinSvcImmediate, VmError::none};
    const auto res = dispatch_darwin_syscall(st, vm, exec, host, ctx, thread, cooperative);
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

    const auto reply_alloc = ctx.allocate_port(kMachPortRightReceive);
    if (!reply_alloc) return fail("alloc reply port");
    const std::uint32_t reply_port = reply_alloc.value;
    const std::uint64_t msg_va = base + 0x1000U;
    std::vector<std::byte> reply;

    // 1. mach_eventlink_create (716200): invalid option -> KERN_INVALID_ARGUMENT, option=1 -> 2 ports
    {
        std::vector<std::byte> req(36U, std::byte{0});
        put_u32(req, 0U, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
        put_u32(req, 4U, 36U);
        put_u32(req, 8U, ctx.task_self_port());
        put_u32(req, 12U, reply_port);
        put_u32(req, 20U, 716200U);
        req[28U] = std::byte{1};
        put_u32(req, 32U, 0U /* bad option */);
        if (!mach_rpc(vm, ctx, msg_va, req, 128U, reply) || get_u32(reply, 20U) != 716300U || get_u32(reply, 32U) != kMachKernInvalidArgument) {
            return fail("eventlink_create bad option");
        }
        put_u32(req, 32U, 1U /* MELC_OPTION_NO_COPYIN */);
        if (!mach_rpc(vm, ctx, msg_va, req, 128U, reply) || reply.size() != 52U ||
            (get_u32(reply, 0U) & kMachMsgBitsComplex) == 0U || get_u32(reply, 24U) != 2U) {
            return fail("eventlink_create pair");
        }
        const std::uint32_t el0 = get_u32(reply, 28U);
        const std::uint32_t el1 = get_u32(reply, 40U);
        if (!ctx.is_eventlink_port(el0) || !ctx.is_eventlink_port(el1) || el0 == el1) {
            return fail("eventlink ports invalid");
        }

        // Wait before associate -> KERN_INVALID_ARGUMENT packed in bits [63:56]
        if (!run_sys(vm, host, ctx, kDarwinSysMachEventlinkWaitUntil, {el0, 0U, 0U, 1U, 1U /* NO_WAIT */}, ret, err) ||
            err || (ret >> 56U) != kMachKernInvalidArgument) {
            return fail("wait before associate");
        }

        // mach_eventlink_associate (716202): el0 -> main thread, el1 -> ASSOCIATE_ON_WAIT (option=1, thread=0)
        std::vector<std::byte> areq(84U, std::byte{0});
        put_u32(areq, 0U, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U) | kMachMsgBitsComplex);
        put_u32(areq, 4U, 84U);
        put_u32(areq, 8U, el0);
        put_u32(areq, 12U, reply_port);
        put_u32(areq, 20U, 716202U);
        put_u32(areq, 24U, 1U);
        put_u32(areq, 28U, ctx.thread_self_port());
        areq[38U] = std::byte{kMachMsgTypeCopySend};
        areq[44U] = std::byte{1}; // NDR
        put_u32(areq, 80U, 0U /* MELA_OPTION_NONE */);
        if (!mach_rpc(vm, ctx, msg_va, areq, 64U, reply) || get_u32(reply, 32U) != kMachKernSuccess) {
            return fail("eventlink_associate el0");
        }
        // Double associate -> KERN_NAME_EXISTS
        if (!mach_rpc(vm, ctx, msg_va, areq, 64U, reply) || get_u32(reply, 32U) != kMachKernNameExists) {
            return fail("eventlink_associate duplicate");
        }
        // Associate el1 with ASSOCIATE_ON_WAIT
        put_u32(areq, 8U, el1);
        put_u32(areq, 28U, 0U);
        put_u32(areq, 80U, 1U);
        if (!mach_rpc(vm, ctx, msg_va, areq, 64U, reply) || get_u32(reply, 32U) != kMachKernSuccess) {
            return fail("eventlink_associate el1 wild");
        }

        // Wait NO_WAIT before signal -> KERN_OPERATION_TIMED_OUT with count=0
        if (!run_sys(vm, host, ctx, kDarwinSysMachEventlinkWaitUntil, {el0, 0U, 0U, 1U, 1U}, ret, err) ||
            err || (ret >> 56U) != kMachKernOperationTimedOut || (ret & 0x00ffffffffffffffULL) != 0U) {
            return fail("wait NO_WAIT timed out");
        }
        // Signal el1 -> increments el0's sync counter to 1
        if (!run_sys(vm, host, ctx, kDarwinSysMachEventlinkSignal, {el1, 0U}, ret, err) || err || (ret >> 56U) != kMachKernSuccess) {
            return fail("eventlink_signal el1");
        }
        // Wait el0 with wait_count=0 -> succeeds with count=1!
        if (!run_sys(vm, host, ctx, kDarwinSysMachEventlinkWaitUntil, {el0, 0U, 0U, 1U, 0U}, ret, err) ||
            err || (ret >> 56U) != kMachKernSuccess || (ret & 0x00ffffffffffffffULL) != 1U) {
            return fail("wait el0 satisfied");
        }
        // Signal-and-wait on el0 with wait_count=1 + NO_WAIT: signals el1 (counter=1) and times out on el0!
        if (!run_sys(vm, host, ctx, kDarwinSysMachEventlinkSignalWaitUntil, {el0, 1U, 0U, 0U, 1U, 1U}, ret, err) ||
            err || (ret >> 56U) != kMachKernOperationTimedOut || (ret & 0x00ffffffffffffffULL) != 1U) {
            return fail("signal_wait_until el0 NO_WAIT");
        }
        // Wait on el1 (wild) with wait_count=0 -> satisfied with count=1!
        if (!run_sys(vm, host, ctx, kDarwinSysMachEventlinkWaitUntil, {el1, 0U, 0U, 1U, 0U}, ret, err) ||
            err || (ret >> 56U) != kMachKernSuccess || (ret & 0x00ffffffffffffffULL) != 1U) {
            return fail("wait el1 satisfied after signal_wait");
        }

        // Cooperative block & wakeup by peer signal!
        const auto main_id = ctx.main_thread_identity();
        const auto wres = run_sys(vm, host, ctx, kDarwinSysMachEventlinkWaitUntil,
                                  {el0, 1U, 0U, 1U, 0U}, ret, err, &main_id, true);
        if (!wres || wres.action != SyscallAction::block_thread) return fail("eventlink cooperative block");
        if (!run_sys(vm, host, ctx, kDarwinSysMachEventlinkSignal, {el1, 0U}, ret, err) || err || (ret >> 56U) != kMachKernSuccess) {
            return fail("peer signal waking blocked waiter");
        }
        const auto completed = ctx.take_wait_completion(main_id);
        if (!completed || !completed->result || *completed->result != kMachKernSuccess || completed->arguments[3] != 2U) {
            return fail("eventlink waiter completion mismatch");
        }

        // Disassociate el0 (716203)
        std::vector<std::byte> dreq(36U, std::byte{0});
        put_u32(dreq, 0U, kMachMsgTypeCopySend | (kMachMsgTypeMakeSendOnce << 8U));
        put_u32(dreq, 4U, 36U);
        put_u32(dreq, 8U, el0);
        put_u32(dreq, 12U, reply_port);
        put_u32(dreq, 20U, 716203U);
        dreq[28U] = std::byte{1};
        if (!mach_rpc(vm, ctx, msg_va, dreq, 64U, reply) || get_u32(reply, 32U) != kMachKernSuccess) {
            return fail("eventlink_disassociate el0");
        }
        // Destroy el0 (716201 with MOVE_SEND), then signal el1 -> KERN_TERMINATED, then destroy el1 -> KERN_SUCCESS
        std::vector<std::byte> kreq(24U, std::byte{0});
        put_u32(kreq, 0U, kMachMsgTypeMoveSend | (kMachMsgTypeMakeSendOnce << 8U));
        put_u32(kreq, 4U, 24U);
        put_u32(kreq, 8U, el0);
        put_u32(kreq, 12U, reply_port);
        put_u32(kreq, 20U, 716201U);
        if (!mach_rpc(vm, ctx, msg_va, kreq, 64U, reply) || get_u32(reply, 32U) != kMachKernSuccess) {
            return fail("eventlink_destroy el0");
        }
        if (!run_sys(vm, host, ctx, kDarwinSysMachEventlinkSignal, {el1, 0U}, ret, err) ||
            err || (ret >> 56U) != kMachKernTerminated) {
            return fail("signal terminated el1");
        }
        put_u32(kreq, 8U, el1);
        if (!mach_rpc(vm, ctx, msg_va, kreq, 64U, reply) || get_u32(reply, 32U) != kMachKernSuccess) {
            return fail("eventlink_destroy el1");
        }
    }

    // 2. persona (#494): GET, INFO (V1 & V2), PIDINFO, GETPATH, FIND, ALLOC/DEALLOC -> EPERM
    {
        const std::uint64_t id_va = base + 0x2000U;
        const std::uint64_t info_va = base + 0x2100U;
        const std::uint64_t len_va = base + 0x2300U;
        const std::uint64_t path_va = base + 0x2400U;

        if (!run_sys(vm, host, ctx, kDarwinSysPersona, {kDarwinPersonaOpGet, 0U, 0U, id_va, 0U, 0U}, ret, err) || err) {
            return fail("persona GET");
        }
        std::array<std::byte, 4> idb{};
        if (!vm.read(id_va, idb) || get_u32(idb, 0U) != kDarwinSyntheticUserId) return fail("persona id != 501");

        // V2 info
        std::array<std::byte, kDarwinPersonaInfoV2Size> pinfo{};
        put_u32(pinfo, 0U, kDarwinPersonaInfoV2);
        if (!vm.write(info_va, pinfo)) return fail("write pinfo v2");
        if (!run_sys(vm, host, ctx, kDarwinSysPersona, {kDarwinPersonaOpInfo, 0U, info_va, id_va, 0U, 0U}, ret, err) || err) {
            return fail("persona INFO v2");
        }
        if (!vm.read(info_va, pinfo) ||
            get_u32(pinfo, 0U) != kDarwinPersonaInfoV2 ||
            get_u32(pinfo, 4U) != kDarwinSyntheticUserId ||
            get_u32(pinfo, 8U) != static_cast<std::uint32_t>(kDarwinPersonaDefault) ||
            get_u32(pinfo, 344U) != kDarwinSyntheticUserId ||
            std::string_view{reinterpret_cast<const char*>(pinfo.data() + 88U)} != "macosarm") {
            return fail("persona INFO v2 fields");
        }

        // V1 info must not overwrite bytes [344..347]
        pinfo.fill(std::byte{0xaa});
        put_u32(pinfo, 0U, kDarwinPersonaInfoV1);
        if (!vm.write(info_va, pinfo)) return fail("write pinfo v1");
        if (!run_sys(vm, host, ctx, kDarwinSysPersona, {kDarwinPersonaOpInfo, 0U, info_va, id_va, 0U, 0U}, ret, err) || err) {
            return fail("persona INFO v1");
        }
        if (!vm.read(info_va, pinfo) || get_u32(pinfo, 344U) != 0xaaaaaaaaU) return fail("persona INFO v1 clobbered uid");

        // PIDINFO self ok, other pid EPERM
        put_u32(idb, 0U, ctx.process_id());
        if (!vm.write(id_va, idb)) return fail("write pid");
        if (!run_sys(vm, host, ctx, kDarwinSysPersona, {kDarwinPersonaOpPidinfo, 0U, info_va, id_va, 0U, 0U}, ret, err) || err) {
            return fail("persona PIDINFO self");
        }
        put_u32(idb, 0U, ctx.process_id() + 1U);
        if (!vm.write(id_va, idb)) return fail("write other pid");
        if (!run_sys(vm, host, ctx, kDarwinSysPersona, {kDarwinPersonaOpPidinfo, 0U, info_va, id_va, 0U, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEperm) {
            return fail("persona PIDINFO other EPERM");
        }

        // GETPATH
        put_u32(idb, 0U, kDarwinSyntheticUserId);
        if (!vm.write(id_va, idb)) return fail("write id getpath");
        if (!run_sys(vm, host, ctx, kDarwinSysPersona, {kDarwinPersonaOpGetpath, 0U, 0U, id_va, 0U, path_va}, ret, err) || err) {
            return fail("persona GETPATH");
        }
        std::array<char, 32> pstr{};
        if (!vm.read(path_va, std::as_writable_bytes(std::span{pstr})) || std::string_view{pstr.data()} != "/Users/macosarm") {
            return fail("persona GETPATH text");
        }

        // FIND by name + ALLOC EPERM
        std::array<std::byte, 8> lb{};
        put_u64(lb, 0U, 4U);
        if (!vm.write(len_va, lb)) return fail("write len");
        if (!run_sys(vm, host, ctx, kDarwinSysPersona, {kDarwinPersonaOpFind, 0U, info_va, id_va, len_va, 0U}, ret, err) || err) {
            return fail("persona FIND");
        }
        if (!vm.read(len_va, lb) || get_u64(lb, 0U) != 1U) return fail("persona FIND count");
        if (!run_sys(vm, host, ctx, kDarwinSysPersona, {kDarwinPersonaOpAlloc, 0U, info_va, id_va, 0U, 0U}, ret, err) ||
            !err || ret != kDarwinErrnoEperm) {
            return fail("persona ALLOC EPERM");
        }
    }

    // 3. coalition (#458, #459, #532, #556, #557)
    {
        const std::uint64_t cid_va = base + 0x3000U;
        const std::uint64_t sz_va = base + 0x3010U;
        const std::uint64_t buf_va = base + 0x3100U;
        std::array<std::byte, 8> u64b{};
        put_u64(u64b, 0U, 1ULL);
        if (!vm.write(cid_va, u64b)) return fail("write cid");
        put_u64(u64b, 0U, kDarwinCoalitionResourceUsageSize);
        if (!vm.write(sz_va, u64b)) return fail("write sz");
        ctx.set_slice_instructions(7777U);

        if (!run_sys(vm, host, ctx, kDarwinSysCoalitionInfo,
                     {kDarwinCoalitionInfoResourceUsage, cid_va, buf_va, sz_va}, ret, err) || err) {
            return fail("coalition_info resource usage");
        }
        std::array<std::byte, kDarwinCoalitionResourceUsageSize> cru{};
        if (!vm.read(buf_va, cru) ||
            get_u64(cru, 0U) != 1ULL ||
            get_u64(cru, 24U) != 7777ULL ||
            get_u64(cru, 184U) != 7ULL ||
            get_u64(cru, 248U) != 7777ULL ||
            get_u64(cru, 320U) == 0ULL) {
            return fail("coalition_info resource usage fields");
        }
        // Unknown coalition id -> ESRCH
        put_u64(u64b, 0U, 999ULL);
        if (!vm.write(cid_va, u64b)) return fail("write bad cid");
        if (!run_sys(vm, host, ctx, kDarwinSysCoalitionInfo,
                     {kDarwinCoalitionInfoResourceUsage, cid_va, buf_va, sz_va}, ret, err) ||
            !err || ret != kDarwinErrnoEsrch) {
            return fail("coalition_info bad cid ESRCH");
        }
        // Unprivileged coalition / policy -> EPERM
        for (const auto sys : {kDarwinSysCoalition, kDarwinSysCoalitionLedger, kDarwinSysCoalitionPolicySet, kDarwinSysCoalitionPolicyGet}) {
            if (!run_sys(vm, host, ctx, sys, {1U, cid_va, 0U, 0U}, ret, err) || !err || ret != kDarwinErrnoEperm) {
                return fail("coalition priv EPERM");
            }
        }
    }

    return 0;
}
