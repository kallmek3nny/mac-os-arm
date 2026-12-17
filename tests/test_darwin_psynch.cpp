#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>

namespace {

using namespace macosarm;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond << '\n';                           \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

struct FakeClockHost final : DarwinHostServices {
    std::uint64_t now_ns{1000000000ULL};
    HostWriteResult write(std::int32_t, std::span<const std::byte> bytes) override { return {bytes.size(), 0U}; }
    HostMonotonicTimeResult monotonic_time() override { return {now_ns, 0U}; }
};

SyscallDispatchResult call_bsd(CpuState& state, GuestAddressSpace& vm, DarwinHostServices& host,
                               MachContext& mach, std::uint64_t number,
                               const MachThreadIdentity* thread = nullptr, bool cooperative = true) {
    state.x[16] = number;
    state.pstate = 0;
    const ExecutionResult exec{StopReason::supervisor_call, 1, kDarwinSvcImmediate, VmError::none};
    return dispatch_darwin_syscall(state, vm, exec, host, mach, thread, cooperative);
}

bool has_carry(const CpuState& state) noexcept {
    return (state.pstate & kA64PstateCarry) != 0U;
}

int test_mutex_firstfit_and_seqfit() {
    GuestAddressSpace vm;
    FakeClockHost host;
    MachContext mach;
    const auto main_id = mach.main_thread_identity();
    const auto w1 = mach.allocate_worker_thread_identity();
    const auto w2 = mach.allocate_worker_thread_identity();
    CHECK(w1.has_value() && w2.has_value());

    constexpr std::uint64_t kMutex = 0x100008000ULL;
    constexpr std::uint32_t kFirstFit = 0x80U;

    // 1) FIRSTFIT: waiter parks, then mutexdrop wakes it with EBIT|KBIT and clears MTX_WAIT.
    {
        CpuState s1{};
        s1.pc = 0x1000;
        s1.x[0] = kMutex;
        s1.x[1] = 0x200U; // mgen
        s1.x[2] = 0x100U; // ugen
        s1.x[3] = 0;      // tid
        s1.x[4] = kFirstFit;
        const auto r1 = call_bsd(s1, vm, host, mach, kDarwinSysPsynchMutexwait, &*w1, true);
        CHECK(r1 && r1.action == SyscallAction::block_thread);

        CpuState s_drop{};
        s_drop.x[0] = kMutex;
        s_drop.x[1] = 0x200U;
        s_drop.x[2] = 0x100U;
        s_drop.x[4] = kFirstFit;
        const auto rd = call_bsd(s_drop, vm, host, mach, kDarwinSysPsynchMutexdrop, &main_id, true);
        CHECK(rd && rd.action == SyscallAction::resume && !has_carry(s_drop) && s_drop.x[0] == 0U);

        const auto done = mach.take_wait_completion(*w1);
        CHECK(done.has_value() && done->kind == MachWaitKind::psynch && done->result == 0U);
        CHECK(done->psynch_retval == (0x200U | 0x03U));
    }

    // 2) FIRSTFIT prepost: drop before waiter arrives, then waiter consumes prepost immediately.
    {
        CpuState s_drop{};
        s_drop.x[0] = kMutex;
        s_drop.x[1] = 0x300U;
        s_drop.x[2] = 0x200U;
        s_drop.x[4] = kFirstFit;
        const auto rd = call_bsd(s_drop, vm, host, mach, kDarwinSysPsynchMutexdrop, &main_id, true);
        CHECK(rd && !has_carry(s_drop));

        CpuState s1{};
        s1.x[0] = kMutex;
        s1.x[1] = 0x300U;
        s1.x[2] = 0x200U;
        s1.x[4] = kFirstFit;
        const auto r1 = call_bsd(s1, vm, host, mach, kDarwinSysPsynchMutexwait, &*w1, true);
        CHECK(r1 && r1.action == SyscallAction::resume && !has_carry(s1));
        CHECK(s1.x[0] == (0x300U | 0x03U));
    }

    // 3) FIRSTFIT psynch_cvclrprepost with _PTHREAD_MTX_OPT_MUTEX clears pending prepost.
    {
        CpuState s_drop{};
        s_drop.x[0] = kMutex;
        s_drop.x[1] = 0x400U;
        s_drop.x[2] = 0x300U;
        s_drop.x[4] = kFirstFit;
        CHECK(call_bsd(s_drop, vm, host, mach, kDarwinSysPsynchMutexdrop, &main_id, true));

        CpuState s_clr{};
        s_clr.x[0] = kMutex;
        s_clr.x[1] = 0x400U;
        s_clr.x[2] = 0x300U;
        s_clr.x[6] = 0x2000U | kFirstFit; // _PTHREAD_MTX_OPT_MUTEX | FIRSTFIT
        CHECK(call_bsd(s_clr, vm, host, mach, kDarwinSysPsynchCvclrprepost, &main_id, true));
        CHECK(!has_carry(s_clr) && s_clr.x[0] == 0U);

        // Now a waiter must park (no prepost left).
        CpuState s1{};
        s1.pc = 0x1010;
        s1.x[0] = kMutex;
        s1.x[1] = 0x400U;
        s1.x[2] = 0x300U;
        s1.x[4] = kFirstFit;
        const auto r1 = call_bsd(s1, vm, host, mach, kDarwinSysPsynchMutexwait, &*w1, true);
        CHECK(r1 && r1.action == SyscallAction::block_thread);
        CHECK(mach.discard_wait(*w1));
    }

    // 4) SEQFIT (fairshare): waiters enter out of order (0x300 then 0x200); drop with ugen=0x100 wakes 0x200 first!
    {
        constexpr std::uint64_t kFairMutex = 0x100008100ULL;
        CpuState sw2{};
        sw2.pc = 0x2000;
        sw2.x[0] = kFairMutex;
        sw2.x[1] = 0x300U;
        sw2.x[2] = 0x100U;
        sw2.x[4] = 0x40U; // FAIRSHARE
        CHECK(call_bsd(sw2, vm, host, mach, kDarwinSysPsynchMutexwait, &*w2, true).action == SyscallAction::block_thread);

        CpuState sw1{};
        sw1.pc = 0x2004;
        sw1.x[0] = kFairMutex;
        sw1.x[1] = 0x200U;
        sw1.x[2] = 0x100U;
        sw1.x[4] = 0x40U;
        CHECK(call_bsd(sw1, vm, host, mach, kDarwinSysPsynchMutexwait, &*w1, true).action == SyscallAction::block_thread);

        CpuState sd{};
        sd.x[0] = kFairMutex;
        sd.x[1] = 0x300U;
        sd.x[2] = 0x100U; // nextgen = 0x200 -> wakes w1!
        sd.x[4] = 0x40U;
        CHECK(call_bsd(sd, vm, host, mach, kDarwinSysPsynchMutexdrop, &main_id, true));

        const auto c1 = mach.take_wait_completion(*w1);
        CHECK(c1.has_value() && c1->result == 0U && c1->psynch_retval == (0x300U | 0x03U));
        CHECK(!mach.take_wait_completion(*w2).has_value());

        // Drop again with ugen=0x200 -> wakes w2!
        sd = {};
        sd.x[0] = kFairMutex;
        sd.x[1] = 0x300U;
        sd.x[2] = 0x200U;
        sd.x[4] = 0x40U;
        CHECK(call_bsd(sd, vm, host, mach, kDarwinSysPsynchMutexdrop, &main_id, true));
        const auto c2 = mach.take_wait_completion(*w2);
        CHECK(c2.has_value() && c2->result == 0U && c2->psynch_retval == (0x300U | 0x03U));
    }

    return 0;
}

int test_condvar_signal_broadcast_timeout() {
    GuestAddressSpace vm;
    FakeClockHost host;
    MachContext mach;
    const auto main_id = mach.main_thread_identity();
    const auto w1 = mach.allocate_worker_thread_identity();
    const auto w2 = mach.allocate_worker_thread_identity();
    CHECK(w1.has_value() && w2.has_value());

    constexpr std::uint64_t kCv = 0x100009000ULL;
    constexpr std::uint64_t kMtx = 0x100009100ULL;

    // 1) Broadcast wakes both waiters and sets CBIT when L == S.
    {
        CpuState sw1{};
        sw1.pc = 0x3000;
        sw1.x[0] = kCv;
        sw1.x[1] = (std::uint64_t{0x001U} << 32U) | 0x100U; // csgen=0x1 (CBIT), cgen=0x100
        sw1.x[2] = 0U;
        CHECK(call_bsd(sw1, vm, host, mach, kDarwinSysPsynchCvwait, &*w1, true).action == SyscallAction::block_thread);

        CpuState sw2{};
        sw2.pc = 0x3004;
        sw2.x[0] = kCv;
        sw2.x[1] = (std::uint64_t{0x001U} << 32U) | 0x200U; // csgen=0x1, cgen=0x200
        sw2.x[2] = 0U;
        CHECK(call_bsd(sw2, vm, host, mach, kDarwinSysPsynchCvwait, &*w2, true).action == SyscallAction::block_thread);

        CpuState sb{};
        sb.x[0] = kCv;
        sb.x[1] = (std::uint64_t{0x001U} << 32U) | 0x200U; // csgen=0x1, cgen=0x200
        sb.x[2] = (std::uint64_t{0U} << 32U) | 0x200U;     // cugen=0, diff=0x200
        CHECK(call_bsd(sb, vm, host, mach, kDarwinSysPsynchCvbroad, &main_id, true));
        CHECK(!has_carry(sb) && sb.x[0] == (0x200U | 0x01U)); // 2 woken + PTH_RWS_CV_CBIT

        const auto c1 = mach.take_wait_completion(*w1);
        const auto c2 = mach.take_wait_completion(*w2);
        CHECK(c1.has_value() && c1->result == 0U && c1->psynch_retval == 0U);
        CHECK(c2.has_value() && c2->result == 0U && c2->psynch_retval == 0U);
    }

    // 2) cvwait with relative timeout expires with ETIMEDOUT | ECVCLEARED (60 | 0x100).
    {
        CpuState sw{};
        sw.pc = 0x3010;
        sw.x[0] = kCv;
        sw.x[1] = (std::uint64_t{0x001U} << 32U) | 0x100U;
        sw.x[2] = 0U;
        sw.x[6] = 0;         // sec = 0
        sw.x[7] = 5000000U;  // nsec = 5ms
        CHECK(call_bsd(sw, vm, host, mach, kDarwinSysPsynchCvwait, &*w1, true).action == SyscallAction::block_thread);
        const auto next = mach.next_wait_deadline();
        CHECK(next.has_value() && *next == host.now_ns + 5000000ULL);

        host.now_ns += 5000000ULL;
        mach.expire_waits(host.now_ns);
        const auto done = mach.take_wait_completion(*w1);
        CHECK(done.has_value() && done->result == (kDarwinErrnoEtimedout | 0x100U));
    }

    // 3) cvwait atomically drops mutex for a parked mutex waiter + preposted cvsignal wakes cvwait immediately.
    {
        // Park w2 on kMtx (FIRSTFIT).
        CpuState sm{};
        sm.pc = 0x3020;
        sm.x[0] = kMtx;
        sm.x[1] = 0x200U;
        sm.x[2] = 0x100U;
        sm.x[4] = 0x80U;
        CHECK(call_bsd(sm, vm, host, mach, kDarwinSysPsynchMutexwait, &*w2, true).action == SyscallAction::block_thread);

        // Prepost a cvsignal at seq 0x100 before w1 enters cvwait.
        CpuState ss{};
        ss.x[0] = kCv;
        ss.x[1] = (std::uint64_t{0x001U} << 32U) | 0x100U;
        ss.x[2] = 0U;
        CHECK(call_bsd(ss, vm, host, mach, kDarwinSysPsynchCvsignal, &main_id, true));
        CHECK(!has_carry(ss) && (ss.x[0] & 0x02U) != 0U); // PTH_RWS_CV_PBIT (prepost only)

        // w1 calls cvwait with mutex=kMtx -> atomically wakes w2 on kMtx AND consumes prepost immediately!
        CpuState sw1{};
        sw1.pc = 0x3024;
        sw1.x[0] = kCv;
        sw1.x[1] = (std::uint64_t{0x001U} << 32U) | 0x100U;
        sw1.x[2] = 0U;
        sw1.x[3] = kMtx;
        sw1.x[4] = (std::uint64_t{0x100U} << 32U) | 0x200U;
        sw1.x[5] = 0x80U;
        const auto rw1 = call_bsd(sw1, vm, host, mach, kDarwinSysPsynchCvwait, &*w1, true);
        CHECK(rw1 && rw1.action == SyscallAction::resume && !has_carry(sw1));
        CHECK(sw1.x[0] == (0x100U | 0x01U)); // PTHRW_INC | PTH_RWS_CV_CBIT

        const auto cm = mach.take_wait_completion(*w2);
        CHECK(cm.has_value() && cm->result == 0U && cm->psynch_retval == (0x200U | 0x03U));
    }

    // 4) Invalid cvwait sequence (csgen >= lockseq) returns EINVAL; invalid thread_port returns ESRCH.
    {
        CpuState bad{};
        bad.x[0] = kCv;
        bad.x[1] = (std::uint64_t{0x200U} << 32U) | 0x100U;
        CHECK(call_bsd(bad, vm, host, mach, kDarwinSysPsynchCvwait, &*w1, true));
        CHECK(has_carry(bad) && bad.x[0] == kDarwinErrnoEinval);

        CpuState bad_sig{};
        bad_sig.x[0] = kCv;
        bad_sig.x[1] = (std::uint64_t{0x001U} << 32U) | 0x100U;
        bad_sig.x[3] = 0xdeadU; // invalid thread_port
        CHECK(call_bsd(bad_sig, vm, host, mach, kDarwinSysPsynchCvsignal, &main_id, true));
        CHECK(has_carry(bad_sig) && bad_sig.x[0] == kDarwinErrnoEsrch);
    }

    return 0;
}

int test_rwlock_readers_and_writers() {
    GuestAddressSpace vm;
    FakeClockHost host;
    MachContext mach;
    const auto main_id = mach.main_thread_identity();
    const auto r1 = mach.allocate_worker_thread_identity();
    const auto r2 = mach.allocate_worker_thread_identity();
    const auto wr = mach.allocate_worker_thread_identity();
    CHECK(r1.has_value() && r2.has_value() && wr.has_value());

    constexpr std::uint64_t kRw = 0x10000a000ULL;

    // Park two readers (0x200, 0x300) and one writer behind them (0x400).
    CpuState sr1{};
    sr1.pc = 0x4000;
    sr1.x[0] = kRw;
    sr1.x[1] = 0x200U | 0x80U; // IBIT init
    sr1.x[2] = 0x100U;
    sr1.x[3] = 0x100U;
    CHECK(call_bsd(sr1, vm, host, mach, kDarwinSysPsynchRwRdlock, &*r1, true).action == SyscallAction::block_thread);

    CpuState sr2{};
    sr2.pc = 0x4004;
    sr2.x[0] = kRw;
    sr2.x[1] = 0x300U;
    sr2.x[2] = 0x100U;
    sr2.x[3] = 0x100U;
    CHECK(call_bsd(sr2, vm, host, mach, kDarwinSysPsynchRwRdlock, &*r2, true).action == SyscallAction::block_thread);

    CpuState swr{};
    swr.pc = 0x4008;
    swr.x[0] = kRw;
    swr.x[1] = 0x400U;
    swr.x[2] = 0x100U;
    swr.x[3] = 0x100U;
    CHECK(call_bsd(swr, vm, host, mach, kDarwinSysPsynchRwWrlock, &*wr, true).action == SyscallAction::block_thread);

    // Unlock writer at ugen=0x100, lgen=0x400 (diff=3, all 3 waiters present):
    // Both readers (0x200, 0x300) wake with count=2 (0x200) | WBIT | KBIT (0x5), while writer stays parked!
    CpuState su{};
    su.x[0] = kRw;
    su.x[1] = 0x400U | 0x80U;
    su.x[2] = 0x100U;
    su.x[3] = 0x100U;
    CHECK(call_bsd(su, vm, host, mach, kDarwinSysPsynchRwUnlock, &main_id, true));
    CHECK(!has_carry(su) && su.x[0] == (0x200U | 0x04U | 0x01U));

    const auto c1 = mach.take_wait_completion(*r1);
    const auto c2 = mach.take_wait_completion(*r2);
    CHECK(c1.has_value() && c1->result == 0U && c1->psynch_retval == (0x200U | 0x04U | 0x01U));
    CHECK(c2.has_value() && c2->result == 0U && c2->psynch_retval == (0x200U | 0x04U | 0x01U));
    CHECK(!mach.take_wait_completion(*wr).has_value());

    // Now the last reader unlocks (ugen=0x300, lgen=0x400, diff=1) -> wakes the writer with 0x100 | EBIT | KBIT!
    su = {};
    su.x[0] = kRw;
    su.x[1] = 0x400U;
    su.x[2] = 0x300U;
    su.x[3] = 0x300U;
    CHECK(call_bsd(su, vm, host, mach, kDarwinSysPsynchRwUnlock, &*r2, true));
    CHECK(!has_carry(su) && su.x[0] == (0x100U | 0x02U | 0x01U));

    const auto cw = mach.take_wait_completion(*wr);
    CHECK(cw.has_value() && cw->result == 0U && cw->psynch_retval == (0x100U | 0x02U | 0x01U));

    // Legacy longrdlock / yieldwrlock return ESRCH.
    CpuState leg{};
    CHECK(call_bsd(leg, vm, host, mach, kDarwinSysPsynchRwLongrdlock, &main_id, true));
    CHECK(has_carry(leg) && leg.x[0] == kDarwinErrnoEsrch);
    CHECK(call_bsd(leg, vm, host, mach, kDarwinSysPsynchRwYieldwrlock, &main_id, true));
    CHECK(has_carry(leg) && leg.x[0] == kDarwinErrnoEsrch);

    return 0;
}

} // namespace

int main() {
    if (test_mutex_firstfit_and_seqfit() != 0) return 1;
    if (test_condvar_signal_broadcast_timeout() != 0) return 1;
    if (test_rwlock_readers_and_writers() != 0) return 1;
    std::cout << "Darwin psynch tests passed\n";
    return 0;
}
