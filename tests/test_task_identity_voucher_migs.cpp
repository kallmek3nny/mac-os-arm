#include "macosarm/address_space.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <vector>

namespace {

using namespace macosarm;

constexpr std::uint64_t kMsgBase = 0x20000ULL;
constexpr std::array<std::byte, 8> kNdr{
    std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
    std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0},
};

void put_u32(std::vector<std::byte>& buf, std::size_t off, std::uint32_t v) {
    for (std::size_t i = 0U; i < 4U; ++i) buf[off + i] = static_cast<std::byte>((v >> (8U * i)) & 0xffU);
}

std::uint32_t get_u32(std::span<const std::byte> buf, std::size_t off) {
    std::uint32_t v = 0U;
    for (std::size_t i = 0U; i < 4U; ++i) v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(buf[off + i])) << (8U * i);
    return v;
}

std::uint64_t get_u64(std::span<const std::byte> buf, std::size_t off) {
    return static_cast<std::uint64_t>(get_u32(buf, off)) |
           (static_cast<std::uint64_t>(get_u32(buf, off + 4U)) << 32U);
}

std::uint32_t rpc(GuestAddressSpace& vm, MachContext& ctx, std::uint32_t reply_port,
                  const std::vector<std::byte>& req, std::vector<std::byte>& out, std::size_t rcv_size = 512U) {
    if (!vm.write(kMsgBase, req)) return 0xffffffffU;
    CpuState cpu{};
    cpu.x[0] = kMsgBase;
    cpu.x[1] = kMachSendMsg | kMachRcvMsg;
    cpu.x[2] = req.size();
    cpu.x[3] = rcv_size;
    cpu.x[4] = reply_port;
    cpu.x[5] = 0U;
    cpu.x[6] = 0U;
    cpu.x[16] = static_cast<std::uint64_t>(-31LL); // mach_msg_trap
    const ExecutionResult exec{StopReason::supervisor_call, 1, 0x80U, VmError::none};
    const auto r = dispatch_mach_trap(cpu, vm, exec, ctx);
    if (!r) return 0xfffffffeU;
    const auto kr = static_cast<std::uint32_t>(cpu.x[0]);
    if (kr != 0U) return kr;
    out.assign(rcv_size, std::byte{0});
    if (!vm.read(kMsgBase, out)) return 0xfffffffdU;
    return 0U;
}

std::vector<std::byte> make_hdr(std::uint32_t dest, std::uint32_t reply, std::uint32_t id,
                                std::size_t size, bool complex = false,
                                std::uint32_t remote_disp = kMachMsgTypeCopySend) {
    std::vector<std::byte> m(size, std::byte{0});
    const std::uint32_t bits = remote_disp | (kMachMsgTypeMakeSendOnce << 8U) |
                               (complex ? kMachMsgBitsComplex : 0U);
    put_u32(m, 0U, bits);
    put_u32(m, 4U, static_cast<std::uint32_t>(size));
    put_u32(m, 8U, dest);
    put_u32(m, 12U, reply);
    put_u32(m, 20U, id);
    return m;
}

int fail(const char* msg) {
    std::cerr << "test_task_identity_voucher_migs failed: " << msg << '\n';
    return 1;
}

} // namespace

int main() {
    GuestAddressSpace vm;
    if (!vm.map(kMsgBase, GuestAddressSpace::kPageSize, Protection::read | Protection::write)) {
        return fail("map msg page");
    }
    MachContext ctx;
    const auto reply_port = ctx.allocate_reply_port();
    if (!reply_port) return fail("allocate reply port");
    const std::uint32_t task = ctx.task_self_port();
    const std::uint32_t thread = ctx.thread_self_port();
    std::vector<std::byte> rep;

    // 1. mach_task_is_self (3455)
    {
        auto req = make_hdr(task, *reply_port, 3455U, 24U);
        if (rpc(vm, ctx, *reply_port, req, rep) != 0U) return fail("mach_task_is_self rpc");
        if (get_u32(rep, 20U) != 3555U || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 1U) {
            return fail("mach_task_is_self reply");
        }
    }

    // 2. task_set_phys_footprint_limit (3435)
    {
        auto req = make_hdr(task, *reply_port, 3435U, 36U);
        std::copy(kNdr.begin(), kNdr.end(), req.begin() + 24);
        put_u32(req, 32U, 256U);
        if (rpc(vm, ctx, *reply_port, req, rep) != 0U) return fail("footprint_limit 1");
        if (get_u32(rep, 32U) != 0U || std::bit_cast<std::int32_t>(get_u32(rep, 36U)) != -1) {
            return fail("footprint_limit old != -1");
        }
        put_u32(req, 32U, 512U);
        if (rpc(vm, ctx, *reply_port, req, rep) != 0U) return fail("footprint_limit 2");
        if (get_u32(rep, 32U) != 0U || std::bit_cast<std::int32_t>(get_u32(rep, 36U)) != 256) {
            return fail("footprint_limit old != 256");
        }
    }

    // 3. task_get_exc_guard_behavior (3452) / task_set_exc_guard_behavior (3453)
    {
        auto get_req = make_hdr(task, *reply_port, 3452U, 24U);
        if (rpc(vm, ctx, *reply_port, get_req, rep) != 0U || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 0U) {
            return fail("get_exc_guard default");
        }
        auto set_req = make_hdr(task, *reply_port, 3453U, 36U);
        std::copy(kNdr.begin(), kNdr.end(), set_req.begin() + 24);
        put_u32(set_req, 32U, 0x100U); // invalid bit > 0xff
        if (rpc(vm, ctx, *reply_port, set_req, rep) != 0U || get_u32(rep, 32U) != kMachKernInvalidValue) {
            return fail("set_exc_guard invalid bits");
        }
        put_u32(set_req, 32U, 0x11U); // VM_DELIVER | MP_DELIVER
        if (rpc(vm, ctx, *reply_port, set_req, rep) != 0U || get_u32(rep, 32U) != 0U) {
            return fail("set_exc_guard valid");
        }
        if (rpc(vm, ctx, *reply_port, get_req, rep) != 0U || get_u32(rep, 32U) != 0U || get_u32(rep, 36U) != 0x11U) {
            return fail("get_exc_guard roundtrip");
        }
    }

    // 4. task_inspect (3451) TASK_INSPECT_BASIC_COUNTS (flavor 1)
    {
        auto req = make_hdr(task, *reply_port, 3451U, 40U);
        std::copy(kNdr.begin(), kNdr.end(), req.begin() + 24);
        put_u32(req, 32U, 1U); // TASK_INSPECT_BASIC_COUNTS
        put_u32(req, 36U, 4U);
        if (rpc(vm, ctx, *reply_port, req, rep) != 0U || get_u32(rep, 32U) != 0U ||
            get_u32(rep, 36U) != 4U || get_u64(rep, 40U) == 0U || get_u64(rep, 48U) == 0U) {
            return fail("task_inspect basic counts");
        }
        put_u32(req, 36U, 2U); // too small
        if (rpc(vm, ctx, *reply_port, req, rep) != 0U || get_u32(rep, 32U) != kMachKernInvalidArgument) {
            return fail("task_inspect short count");
        }
        put_u32(req, 32U, 99U); // invalid flavor
        put_u32(req, 36U, 4U);
        if (rpc(vm, ctx, *reply_port, req, rep) != 0U || get_u32(rep, 32U) != kMachKernInvalidArgument) {
            return fail("task_inspect bad flavor");
        }
    }

    // 5. task_purgable_info (3438)
    {
        auto req = make_hdr(task, *reply_port, 3438U, 24U);
        if (rpc(vm, ctx, *reply_port, req, rep) != 0U ||
            get_u32(rep, 4U) != 308U || get_u32(rep, 20U) != 3538U || get_u32(rep, 32U) != 0U) {
            return fail("task_purgable_info");
        }
    }

    // 6. task_suspend2 (3436) & task_resume2 (3437)
    {
        auto susp = make_hdr(task, *reply_port, 3436U, 24U);
        if (rpc(vm, ctx, *reply_port, susp, rep) != 0U || (get_u32(rep, 0U) & kMachMsgBitsComplex) == 0U) {
            return fail("task_suspend2");
        }
        const std::uint32_t tok = get_u32(rep, 28U);
        if (tok == 0U || ctx.task_suspend_count() != 1U || !ctx.port_type(tok)) {
            return fail("task_suspend2 token state");
        }
        auto res = make_hdr(tok, *reply_port, 3437U, 24U, false, kMachMsgTypeMoveSendOnce);
        if (rpc(vm, ctx, *reply_port, res, rep) != 0U || get_u32(rep, 32U) != 0U || ctx.task_suspend_count() != 0U) {
            return fail("task_resume2");
        }
        // Second resume with already-consumed token must fail with SEND_INVALID_DEST
        if (rpc(vm, ctx, *reply_port, res, rep) != kMachSendInvalidDest) {
            return fail("task_resume2 double consume");
        }
        // Deallocating a second suspend token also releases suspend count
        if (rpc(vm, ctx, *reply_port, susp, rep) != 0U) return fail("task_suspend2 second");
        const std::uint32_t tok2 = get_u32(rep, 28U);
        if (ctx.task_suspend_count() != 1U || ctx.deallocate_port(tok2) != 0U || ctx.task_suspend_count() != 0U) {
            return fail("task_suspend2 deallocate release");
        }
    }

    // 7. task_create_identity_token (3457) & task_identity_token_get_task_port (3458)
    {
        auto create_req = make_hdr(task, *reply_port, 3457U, 24U);
        if (rpc(vm, ctx, *reply_port, create_req, rep) != 0U || (get_u32(rep, 0U) & kMachMsgBitsComplex) == 0U) {
            return fail("task_create_identity_token");
        }
        const std::uint32_t id_tok = get_u32(rep, 28U);
        if (id_tok == 0U || !ctx.port_type(id_tok)) return fail("identity token invalid");

        auto get_port = make_hdr(id_tok, *reply_port, 3458U, 36U);
        std::copy(kNdr.begin(), kNdr.end(), get_port.begin() + 24);
        for (std::uint32_t flavor = 0U; flavor <= 3U; ++flavor) {
            put_u32(get_port, 32U, flavor);
            if (rpc(vm, ctx, *reply_port, get_port, rep) != 0U ||
                (get_u32(rep, 0U) & kMachMsgBitsComplex) == 0U || get_u32(rep, 28U) != task) {
                return fail("identity_token_get_task_port valid flavor");
            }
        }
        put_u32(get_port, 32U, 4U); // invalid flavor
        if (rpc(vm, ctx, *reply_port, get_port, rep) != 0U || get_u32(rep, 32U) != kMachKernInvalidArgument) {
            return fail("identity_token_get_task_port bad flavor");
        }
        if (ctx.deallocate_port(id_tok) != 0U) return fail("identity token deallocate");
    }

    // 8. task & thread voucher MIGs (3439/3440/3441 & 3625/3626/3627)
    {
        const auto v_port = ctx.allocate_reply_port();
        if (!v_port) return fail("allocate voucher port fixture");

        auto tset = make_hdr(task, *reply_port, 3440U, 40U, true);
        put_u32(tset, 24U, 1U);
        put_u32(tset, 28U, *v_port);
        put_u32(tset, 36U, kMachMsgTypeCopySend << 16U);
        if (rpc(vm, ctx, *reply_port, tset, rep) != 0U || get_u32(rep, 32U) != 0U) {
            return fail("task_set_mach_voucher");
        }

        auto tget = make_hdr(task, *reply_port, 3439U, 36U);
        std::copy(kNdr.begin(), kNdr.end(), tget.begin() + 24);
        put_u32(tget, 32U, 0U);
        if (rpc(vm, ctx, *reply_port, tget, rep) != 0U || get_u32(rep, 28U) != *v_port) {
            return fail("task_get_mach_voucher");
        }

        // Thread EFFECTIVE voucher inherits task voucher when thread voucher is unset
        auto thget = make_hdr(thread, *reply_port, 3625U, 36U);
        std::copy(kNdr.begin(), kNdr.end(), thget.begin() + 24);
        put_u32(thget, 32U, 0U); // CURRENT -> 0
        if (rpc(vm, ctx, *reply_port, thget, rep) != 0U || get_u32(rep, 28U) != 0U) {
            return fail("thread_get_mach_voucher current empty");
        }
        put_u32(thget, 32U, 1U); // EFFECTIVE -> inherits task voucher
        if (rpc(vm, ctx, *reply_port, thget, rep) != 0U || get_u32(rep, 28U) != *v_port) {
            return fail("thread_get_mach_voucher effective fallback");
        }

        // Thread set & swap
        auto thset = make_hdr(thread, *reply_port, 3626U, 40U, true);
        put_u32(thset, 24U, 1U);
        put_u32(thset, 28U, *v_port);
        put_u32(thset, 36U, kMachMsgTypeCopySend << 16U);
        if (rpc(vm, ctx, *reply_port, thset, rep) != 0U || get_u32(rep, 32U) != 0U) {
            return fail("thread_set_mach_voucher");
        }
        auto thswap = make_hdr(thread, *reply_port, 3627U, 52U, true);
        put_u32(thswap, 24U, 2U);
        put_u32(thswap, 28U, 0U); // new = MACH_PORT_NULL
        put_u32(thswap, 36U, kMachMsgTypeCopySend << 16U);
        put_u32(thswap, 40U, *v_port);
        put_u32(thswap, 48U, kMachMsgTypeCopySend << 16U);
        if (rpc(vm, ctx, *reply_port, thswap, rep) != 0U || get_u32(rep, 28U) != *v_port) {
            return fail("thread_swap_mach_voucher");
        }

        // Task swap back to 0 returns old voucher
        auto tswap = make_hdr(task, *reply_port, 3441U, 52U, true);
        put_u32(tswap, 24U, 2U);
        put_u32(tswap, 28U, 0U);
        put_u32(tswap, 36U, kMachMsgTypeCopySend << 16U);
        put_u32(tswap, 40U, *v_port);
        put_u32(tswap, 48U, kMachMsgTypeCopySend << 16U);
        if (rpc(vm, ctx, *reply_port, tswap, rep) != 0U || get_u32(rep, 28U) != *v_port) {
            return fail("task_swap_mach_voucher");
        }
    }

    return 0;
}
