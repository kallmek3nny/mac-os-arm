#include "darwin_psynch.hpp"

#include "macosarm/darwin_syscall.hpp"
#include "macosarm/mach_trap.hpp"
#include "mach_wait.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>

namespace macosarm {
namespace {

// Apple libpthread/kern/synch_internal.h & kern_synch.c constants.
constexpr std::uint32_t kPthRwCountShift = 8U;
constexpr std::uint32_t kPthRwInc = 1U << kPthRwCountShift;
constexpr std::uint32_t kPthRwBitMask = kPthRwInc - 1U;
constexpr std::uint32_t kPthRwCountMask = ~kPthRwBitMask;
constexpr std::uint32_t kPthRwMaxReaders = kPthRwCountMask;

// L word bits
constexpr std::uint32_t kPthRwlKbit = 0x01U;
constexpr std::uint32_t kPthRwlEbit = 0x02U;
constexpr std::uint32_t kPthRwlWbit = 0x04U;
constexpr std::uint32_t kPthRwlMtxWait = 0x20U;
constexpr std::uint32_t kPthRwlMbit = 0x40U;
constexpr std::uint32_t kPthRwlIbit = 0x80U;
constexpr std::uint32_t kPthRwRwlInit = kPthRwlIbit;

// S word bits
constexpr std::uint32_t kPthRwsSbit = 0x01U;
constexpr std::uint32_t kPthRwsCvCbit = 0x01U;
constexpr std::uint32_t kPthRwsCvPbit = 0x02U;
constexpr std::uint32_t kPthRwsWsvbit = 0x04U;
constexpr std::uint32_t kPthRwsCvMbit = kPthRwlMbit;
constexpr std::uint32_t kPthRwRwsSavemask = kPthRwsWsvbit;
constexpr std::uint32_t kPthRwRwsInit = kPthRwsSbit;

// Mutex option flags
constexpr std::uint32_t kPthreadMtxOptMutex = 0x2000U;
constexpr std::uint32_t kPthreadMtxOptPolicyFirstfit = 0x080U;
constexpr std::uint32_t kPthreadMtxOptPolicyMask = 0x1c0U;

// Error flags OR'd into condvar errno on timeout / EINTR
constexpr std::uint32_t kEcvCleared = 0x100U;
constexpr std::uint32_t kEcvPrepost = 0x200U;

// Wait queue types
constexpr std::uint16_t kKsynWqTypeMtx = 0x01U;
constexpr std::uint16_t kKsynWqTypeCvar = 0x02U;
constexpr std::uint16_t kKsynWqTypeRwlock = 0x04U;

// Wait queue kflags
constexpr std::uint16_t kKsynKwfInitCleared = 0x01U;
constexpr std::uint16_t kKsynKwfZeroedOut = 0x02U;
constexpr std::uint16_t kKsynKwfOverlapGuard = 0x08U;

// Queue indices
constexpr std::size_t kKsynQueueRead = 0U;
constexpr std::size_t kKsynQueueWrite = 1U;

// Wait element states
constexpr std::uint16_t kKweThreadInwait = 1U;
constexpr std::uint16_t kKweThreadPrepost = 2U;
constexpr std::uint16_t kKweThreadBroadcast = 3U;

// Interrupt wakeup types
constexpr std::uint32_t kKwqIntrNone = 0U;
constexpr std::uint32_t kKwqIntrRead = 1U;
constexpr std::uint32_t kKwqIntrWrite = 2U;

// RW lock unlock helpers
constexpr std::uint32_t kPthRwTypeRead = 0x01U;
constexpr std::uint32_t kPthRwTypeWrite = 0x04U;
constexpr std::uint32_t kPthRwTypeMask = 0xffU;
constexpr std::uint32_t kPthRwShftTypeRead = 0x0100U;
constexpr std::uint32_t kPthRwShftTypeWrite = 0x0400U;
constexpr std::uint32_t kPthRwShftTypeMask = 0xff00U;

constexpr std::uint32_t kKwUnlockPrepost = 0x01U;
constexpr std::uint32_t kKwUnlockPrepostReadlock = 0x08U;
constexpr std::uint32_t kKwUnlockPrepostWrlock = 0x20U;

[[nodiscard]] constexpr bool is_seqlower(std::uint32_t x, std::uint32_t y) noexcept {
    x &= kPthRwCountMask;
    y &= kPthRwCountMask;
    if (x < y) return (y - x) < (kPthRwMaxReaders / 2U);
    return (x - y) > (kPthRwMaxReaders / 2U);
}

[[nodiscard]] constexpr bool is_seqlower_eq(std::uint32_t x, std::uint32_t y) noexcept {
    if ((x & kPthRwCountMask) == (y & kPthRwCountMask)) return true;
    return is_seqlower(x, y);
}

[[nodiscard]] constexpr bool is_seqhigher(std::uint32_t x, std::uint32_t y) noexcept {
    x &= kPthRwCountMask;
    y &= kPthRwCountMask;
    if (x > y) return (x - y) < (kPthRwMaxReaders / 2U);
    return (y - x) > (kPthRwMaxReaders / 2U);
}

[[nodiscard]] constexpr bool is_seqhigher_eq(std::uint32_t x, std::uint32_t y) noexcept {
    if ((x & kPthRwCountMask) == (y & kPthRwCountMask)) return true;
    return is_seqhigher(x, y);
}

[[nodiscard]] constexpr std::uint32_t diff_genseq(std::uint32_t x, std::uint32_t y) noexcept {
    x &= kPthRwCountMask;
    y &= kPthRwCountMask;
    if (x == y) return 0U;
    if (x > y) return x - y;
    return (kPthRwMaxReaders - y) + x + kPthRwInc;
}

[[nodiscard]] constexpr std::uint32_t find_diff(std::uint32_t upto, std::uint32_t lowest) noexcept {
    if (upto == lowest) return 0U;
    const std::uint32_t diff = is_seqlower(upto, lowest)
        ? diff_genseq(lowest, upto)
        : diff_genseq(upto, lowest);
    return diff >> kPthRwCountShift;
}

void set_success(CpuState& state, std::uint64_t value) noexcept {
    state.x[0] = value;
    state.pstate &= ~kA64PstateCarry;
}

void set_error(CpuState& state, std::uint32_t error) noexcept {
    state.x[0] = error;
    state.pstate |= kA64PstateCarry;
}

void clear_prepost(GuestPsynchWaitQueue& kwq) noexcept {
    kwq.prepost.count = 0U;
    kwq.prepost.lseq = 0U;
    kwq.prepost.sseq = kPthRwRwsInit;
}

void mark_prepost(GuestPsynchWaitQueue& kwq, std::uint32_t count,
                  std::uint32_t lseq, std::uint32_t sseq) noexcept {
    kwq.prepost.count = count;
    kwq.prepost.lseq = lseq;
    kwq.prepost.sseq = sseq;
}

void clear_intr(GuestPsynchWaitQueue& kwq) noexcept {
    kwq.intr.type = kKwqIntrNone;
    kwq.intr.count = 0U;
    kwq.intr.seq = 0U;
    kwq.intr.returnbits = 0U;
}

void mark_intr(GuestPsynchWaitQueue& kwq, std::uint32_t type,
               std::uint32_t count, std::uint32_t seq, std::uint32_t returnbits) noexcept {
    kwq.intr.type = type;
    kwq.intr.count = count;
    kwq.intr.seq = seq;
    kwq.intr.returnbits = returnbits;
}

[[nodiscard]] bool kwq_is_used(const GuestPsynchWaitQueue& kwq) noexcept {
    return kwq.inqueue != 0U || kwq.prepost.count != 0U || kwq.intr.count != 0U;
}

void clear_reinit_bits(GuestPsynchWaitQueue& kwq) noexcept {
    if (kwq.type == kKsynWqTypeRwlock) {
        kwq.nextseqword = kPthRwRwsInit;
        kwq.kflags &= static_cast<std::uint16_t>(~kKsynKwfOverlapGuard);
    }
    clear_prepost(kwq);
    kwq.lastunlockseq = kPthRwRwlInit;
    kwq.lastseqword = kPthRwRwsInit;
    clear_intr(kwq);
    kwq.lword = 0U;
    kwq.uword = 0U;
    kwq.sword = kPthRwRwsInit;
}

void update_low_high(GuestPsynchWaitQueue& kwq, std::uint32_t lockseq) noexcept {
    if (kwq.inqueue == 1U) {
        kwq.lowseq = lockseq;
        kwq.highseq = lockseq;
    } else {
        if (is_seqlower(lockseq, kwq.lowseq)) kwq.lowseq = lockseq;
        if (is_seqhigher(lockseq, kwq.highseq)) kwq.highseq = lockseq;
    }
}

[[nodiscard]] std::uint32_t find_nextlowseq(const GuestPsynchWaitQueue& kwq) noexcept {
    std::uint32_t lowest = 0U;
    bool first = true;
    for (const auto& kq : kwq.queues) {
        if (!kq.list.empty()) {
            const std::uint32_t cur = kq.firstnum;
            if (first || is_seqlower(cur, lowest)) {
                lowest = cur;
                first = false;
            }
        }
    }
    return lowest;
}

[[nodiscard]] std::uint32_t find_nexthighseq(const GuestPsynchWaitQueue& kwq) noexcept {
    std::uint32_t highest = 0U;
    bool first = true;
    for (const auto& kq : kwq.queues) {
        if (!kq.list.empty()) {
            const std::uint32_t cur = kq.lastnum;
            if (first || is_seqhigher(cur, highest)) {
                highest = cur;
                first = false;
            }
        }
    }
    return highest;
}

[[nodiscard]] std::uint32_t ksyn_queue_insert(GuestPsynchWaitQueue& kwq, std::size_t kqi,
                                              GuestPsynchWaitElement elem, std::uint32_t mgen,
                                              bool firstfit) {
    auto& kq = kwq.queues[kqi];
    const std::uint32_t lockseq = mgen & kPthRwCountMask;
    elem.lockseq = lockseq;

    if (kq.list.empty()) {
        kq.list.push_back(elem);
        kq.firstnum = lockseq;
        kq.lastnum = lockseq;
    } else if (firstfit) {
        kq.list.push_back(elem);
        if (is_seqlower(lockseq, kq.firstnum)) kq.firstnum = lockseq;
        if (is_seqhigher(lockseq, kq.lastnum)) kq.lastnum = lockseq;
    } else if (lockseq == kq.firstnum || lockseq == kq.lastnum) {
        return kDarwinErrnoEbusy;
    } else if (is_seqlower(kq.lastnum, lockseq)) {
        kq.list.push_back(elem);
        kq.lastnum = lockseq;
    } else if (is_seqlower(lockseq, kq.firstnum)) {
        kq.list.push_front(elem);
        kq.firstnum = lockseq;
    } else {
        auto it = kq.list.begin();
        bool inserted = false;
        for (; it != kq.list.end(); ++it) {
            if ((it->lockseq & kPthRwCountMask) == lockseq) return kDarwinErrnoEbusy;
            if (is_seqhigher(it->lockseq, lockseq)) {
                kq.list.insert(it, elem);
                inserted = true;
                break;
            }
        }
        if (!inserted) return kDarwinErrnoEsrch;
    }

    ++kwq.inqueue;
    update_low_high(kwq, lockseq);
    return 0U;
}

void ksyn_queue_erase_at(GuestPsynchWaitQueue& kwq, std::size_t kqi, std::size_t index) noexcept {
    auto& kq = kwq.queues[kqi];
    const std::uint32_t curseq = kq.list[index].lockseq & kPthRwCountMask;
    kq.list.erase(kq.list.begin() + static_cast<std::ptrdiff_t>(index));
    if (!kq.list.empty()) {
        kq.firstnum = kq.list.front().lockseq & kPthRwCountMask;
        kq.lastnum = kq.list.back().lockseq & kPthRwCountMask;
    } else {
        kq.firstnum = 0U;
        kq.lastnum = 0U;
    }
    if (kwq.inqueue > 0U) --kwq.inqueue;
    if (kwq.inqueue > 0U) {
        if (kwq.lowseq == curseq) kwq.lowseq = find_nextlowseq(kwq);
        if (kwq.highseq == curseq) kwq.highseq = find_nexthighseq(kwq);
    } else {
        kwq.lowseq = 0U;
        kwq.highseq = 0U;
    }
}

[[nodiscard]] std::uint32_t final_wakeup_retval(std::uint16_t wq_type, std::uint32_t updateval) noexcept {
    if (wq_type == kKsynWqTypeMtx) {
        return updateval & ~kPthRwlMtxWait;
    }
    if (wq_type == kKsynWqTypeCvar) {
        return (updateval & kPthRwsCvMbit) != 0U ? (kPthRwInc | kPthRwsCvCbit) : 0U;
    }
    return updateval;
}

[[nodiscard]] bool ksyn_signal_at(MachContext& context, GuestPsynchWaitQueue& kwq,
                                  std::size_t kqi, std::size_t index, std::uint32_t updateval) noexcept {
    auto& kq = kwq.queues[kqi];
    if (index >= kq.list.size()) return false;
    const auto elem = kq.list[index];
    if (elem.state != kKweThreadInwait) return false;
    ksyn_queue_erase_at(kwq, kqi, index);
    return context.wake_psynch_waiter(elem.thread, final_wakeup_retval(kwq.type, updateval));
}

void ksyn_queue_free_items(MachContext& context, GuestPsynchWaitQueue& kwq,
                           std::size_t kqi, std::uint32_t upto, bool all) noexcept {
    auto& kq = kwq.queues[kqi];
    const std::uint32_t tseq = upto & kPthRwCountMask;
    while (!kq.list.empty()) {
        const auto& front = kq.list.front();
        if (!all && is_seqhigher(front.lockseq, tseq)) break;
        if (front.state == kKweThreadInwait) {
            (void)ksyn_signal_at(context, kwq, kqi, 0U, kPthRwInc | kPthRwsCvMbit | kPthRwlMtxWait);
        } else {
            ksyn_queue_erase_at(kwq, kqi, 0U);
            if (kwq.fakecount > 0U) --kwq.fakecount;
        }
    }
}

[[nodiscard]] GuestPsynchWaitQueue* ksyn_wqfind(MachContext& context, std::uint64_t uaddr,
                                                std::uint32_t mgen, std::uint32_t ugen,
                                                std::uint32_t sgen, std::uint16_t wqtype,
                                                std::uint32_t& out_error) {
    out_error = 0U;
    auto& table = context.psynch().queues;
    auto [it, inserted] = table.try_emplace(uaddr);
    auto& kwq = it->second;
    if (!inserted && kwq.type != wqtype) {
        if (!kwq_is_used(kwq)) {
            kwq = GuestPsynchWaitQueue{};
        } else {
            out_error = kDarwinErrnoEinval;
            return nullptr;
        }
    }
    if (kwq.type == 0U) {
        kwq.addr = uaddr;
        kwq.type = wqtype;
        clear_reinit_bits(kwq);
        kwq.lword = mgen;
        kwq.uword = ugen;
        kwq.sword = sgen;
        kwq.kflags = 0U;
    }
    return &kwq;
}

void ksyn_wqrelease(MachContext& context, std::uint64_t uaddr, bool qfreenow) noexcept {
    if (!qfreenow) return;
    auto& table = context.psynch().queues;
    const auto it = table.find(uaddr);
    if (it != table.end() && !kwq_is_used(it->second)) {
        table.erase(it);
    }
}

void update_cvkwq(GuestPsynchWaitQueue& kwq, std::uint32_t mgen, std::uint32_t ugen,
                  std::uint32_t rw_wc) noexcept {
    const bool sinit = (rw_wc & kPthRwsCvCbit) != 0U;
    if ((kwq.kflags & kKsynKwfZeroedOut) != 0U) {
        kwq.lword = mgen;
        kwq.uword = ugen;
        kwq.sword = rw_wc;
        kwq.kflags &= static_cast<std::uint16_t>(~kKsynKwfZeroedOut);
    } else {
        if (is_seqhigher(mgen, kwq.lword)) kwq.lword = mgen;
        if (is_seqhigher(ugen, kwq.uword)) kwq.uword = ugen;
        if (sinit && is_seqhigher(rw_wc, kwq.sword)) kwq.sword = rw_wc;
    }
    if (sinit && is_seqlower(kwq.lastunlockseq, rw_wc)) {
        kwq.lastunlockseq = rw_wc & kPthRwCountMask;
    }
}

[[nodiscard]] bool ksyn_check_init(GuestPsynchWaitQueue& kwq, std::uint32_t lgenval) noexcept {
    const bool res = (lgenval & kPthRwRwlInit) != 0U;
    if (res && (kwq.kflags & kKsynKwfInitCleared) == 0U) {
        clear_reinit_bits(kwq);
        kwq.kflags |= kKsynKwfInitCleared;
    }
    return res;
}

[[nodiscard]] bool kwq_handle_interrupted_wakeup(GuestPsynchWaitQueue& kwq, std::uint32_t type,
                                                 std::uint32_t lseq, std::uint32_t& retval) noexcept {
    if (kwq.intr.count != 0U && kwq.intr.type == type &&
        (kwq.intr.seq == 0U || is_seqlower_eq(lseq, kwq.intr.seq))) {
        --kwq.intr.count;
        retval = kwq.intr.returnbits;
        if (kwq.intr.count == 0U || kwq.intr.returnbits == 0U) {
            clear_intr(kwq);
        }
        return true;
    }
    return false;
}

[[nodiscard]] std::uint32_t ksyn_queue_count_tolowest(const GuestPsynchQueue& kq,
                                                      std::uint32_t upto) noexcept {
    if (kq.list.empty() || is_seqhigher(kq.firstnum, upto)) return 0U;
    if (upto == kq.firstnum) return 1U;
    std::uint32_t count = 0U;
    for (const auto& elem : kq.list) {
        const std::uint32_t curval = elem.lockseq & kPthRwCountMask;
        if (is_seqhigher(curval, upto)) break;
        ++count;
        if (upto == curval) break;
    }
    return count;
}

[[nodiscard]] bool find_seq_till(const GuestPsynchWaitQueue& kwq, std::uint32_t upto,
                                 std::uint32_t nwaiters, std::uint32_t& out_count) noexcept {
    std::uint32_t count = 0U;
    for (const auto& kq : kwq.queues) {
        count += ksyn_queue_count_tolowest(kq, upto);
        if (count >= nwaiters) break;
    }
    out_count = count;
    return count != 0U && count >= nwaiters;
}

void kwq_find_rw_lowest(const GuestPsynchWaitQueue& kwq, std::uint32_t flags, std::uint32_t premgen,
                        std::uint32_t& out_type, std::array<std::uint32_t, 2>& lowest) noexcept {
    std::uint32_t type = 0U;
    std::array<std::uint32_t, 2> numbers{};
    std::array<std::uint32_t, 2> typenum{};
    std::size_t count = 0U;

    if (!kwq.queues[kKsynQueueRead].list.empty() || (flags & kKwUnlockPrepostReadlock) != 0U) {
        type |= kPthRwShftTypeRead;
        std::uint32_t kw_fr = premgen;
        if (!kwq.queues[kKsynQueueRead].list.empty()) {
            kw_fr = kwq.queues[kKsynQueueRead].firstnum;
            if ((flags & kKwUnlockPrepostReadlock) != 0U && is_seqlower(premgen, kw_fr)) {
                kw_fr = premgen;
            }
        }
        lowest[kKsynQueueRead] = kw_fr;
        numbers[count] = kw_fr;
        typenum[count] = kPthRwTypeRead;
        ++count;
    } else {
        lowest[kKsynQueueRead] = 0U;
    }

    if (!kwq.queues[kKsynQueueWrite].list.empty() || (flags & kKwUnlockPrepostWrlock) != 0U) {
        type |= kPthRwShftTypeWrite;
        std::uint32_t kw_fwr = premgen;
        if (!kwq.queues[kKsynQueueWrite].list.empty()) {
            kw_fwr = kwq.queues[kKsynQueueWrite].firstnum;
            if ((flags & kKwUnlockPrepostWrlock) != 0U && is_seqlower(premgen, kw_fwr)) {
                kw_fwr = premgen;
            }
        }
        lowest[kKsynQueueWrite] = kw_fwr;
        numbers[count] = kw_fwr;
        typenum[count] = kPthRwTypeWrite;
        ++count;
    } else {
        lowest[kKsynQueueWrite] = 0U;
    }

    if (count > 0U) {
        std::uint32_t low = numbers[0];
        std::uint32_t lowtype = typenum[0];
        for (std::size_t i = 1U; i < count; ++i) {
            if (is_seqlower(numbers[i], low)) {
                low = numbers[i];
                lowtype = typenum[i];
            }
        }
        type |= lowtype;
    }
    out_type = type;
}

[[nodiscard]] std::uint32_t ksyn_wakeupreaders(MachContext& context, GuestPsynchWaitQueue& kwq,
                                               std::uint32_t limitread, bool allreaders,
                                               std::uint32_t updatebits) noexcept {
    auto& kq = kwq.queues[kKsynQueueRead];
    std::uint32_t failed = 0U;
    while (!kq.list.empty() && (allreaders || is_seqlower(kq.firstnum, limitread))) {
        if (!ksyn_signal_at(context, kwq, kKsynQueueRead, 0U, updatebits)) {
            ++failed;
        }
    }
    return failed;
}

void kwq_handle_unlock(MachContext& context, GuestPsynchWaitQueue& kwq, std::uint32_t rw_wc,
                       std::uint32_t& out_updatebits, std::uint32_t flags,
                       bool* out_block, std::uint32_t premgen) noexcept {
    kwq.lastseqword = rw_wc;
    kwq.lastunlockseq = rw_wc & kPthRwCountMask;
    kwq.kflags &= static_cast<std::uint16_t>(~kKsynKwfOverlapGuard);

    std::uint32_t rwtype = 0U;
    std::array<std::uint32_t, 2> lowest{};
    kwq_find_rw_lowest(kwq, flags, premgen, rwtype, lowest);

    const std::uint32_t low_writer = lowest[kKsynQueueWrite];
    std::uint32_t updatebits = 0U;
    bool block = true;

    if ((rwtype & kPthRwTypeMask) == kPthRwTypeRead) {
        bool allreaders = false;
        std::uint32_t limitrdnum = 0U;
        std::uint32_t numneeded = 0U;
        bool curthreturns = false;

        if ((rwtype & kPthRwShftTypeWrite) != 0U) {
            updatebits |= (kPthRwlWbit | kPthRwlKbit);
            limitrdnum = low_writer;
            numneeded = ksyn_queue_count_tolowest(kwq.queues[kKsynQueueRead], limitrdnum);
            if ((flags & kKwUnlockPrepostReadlock) != 0U && is_seqlower(premgen, limitrdnum)) {
                curthreturns = true;
                ++numneeded;
            }
        } else {
            allreaders = true;
            kwq.kflags |= kKsynKwfOverlapGuard;
            numneeded = static_cast<std::uint32_t>(kwq.queues[kKsynQueueRead].list.size());
            if ((flags & kKwUnlockPrepostReadlock) != 0U) {
                curthreturns = true;
                ++numneeded;
            }
        }

        updatebits += (numneeded << kPthRwCountShift);
        kwq.nextseqword = (rw_wc & kPthRwCountMask) + updatebits;
        if (curthreturns) block = false;

        const std::uint32_t nfailed = ksyn_wakeupreaders(context, kwq, limitrdnum, allreaders, updatebits);
        if (nfailed != 0U) {
            mark_intr(kwq, kKwqIntrRead, nfailed, limitrdnum, updatebits);
        }
    } else if ((rwtype & kPthRwTypeMask) == kPthRwTypeWrite) {
        updatebits |= kPthRwInc | kPthRwlKbit | kPthRwlEbit;
        if ((flags & kKwUnlockPrepostWrlock) != 0U && low_writer == premgen) {
            block = false;
            if (!kwq.queues[kKsynQueueWrite].list.empty()) {
                updatebits |= kPthRwlWbit;
            }
        } else {
            if (kwq.queues[kKsynQueueWrite].list.size() > 1U || (flags & kKwUnlockPrepostWrlock) != 0U) {
                updatebits |= kPthRwlWbit;
            }
            if (!ksyn_signal_at(context, kwq, kKsynQueueWrite, 0U, updatebits)) {
                mark_intr(kwq, kKwqIntrWrite, 1U, low_writer, updatebits);
            }
        }
        kwq.nextseqword = (rw_wc & kPthRwCountMask) + updatebits;
    }

    out_updatebits = updatebits;
    if (out_block != nullptr) *out_block = block;
}

[[nodiscard]] bool kwq_handle_overlap(GuestPsynchWaitQueue& kwq, std::uint32_t type,
                                      std::uint32_t lgenval, std::uint32_t rw_wc,
                                      std::uint32_t& retval) noexcept {
    if (type != kPthRwTypeRead) return false;
    if ((kwq.kflags & kKsynKwfOverlapGuard) != 0U &&
        (rw_wc & kPthRwRwsSavemask) == 0U &&
        (lgenval & kPthRwlWbit) == 0U) {
        if (is_seqlower_eq(rw_wc, kwq.nextseqword) || is_seqhigher_eq(kwq.lastseqword, rw_wc)) {
            kwq.nextseqword += kPthRwInc;
            retval = kPthRwInc | ((kwq.nextseqword & kPthRwBitMask) | kPthRwlMbit);
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool kwq_handle_preposted_wakeup(MachContext& context, GuestPsynchWaitQueue& kwq,
                                               std::uint32_t prepost_type, std::uint32_t lseq,
                                               std::uint32_t& retval) noexcept {
    if (kwq.prepost.count == 0U || !is_seqlower_eq(lseq, kwq.prepost.lseq)) {
        return false;
    }
    --kwq.prepost.count;
    if (kwq.prepost.count > 0U) {
        return false;
    }
    const std::uint32_t pp_sseq = kwq.prepost.sseq;
    clear_prepost(kwq);
    kwq.kflags &= static_cast<std::uint16_t>(~kKsynKwfInitCleared);
    std::uint32_t updatebits = 0U;
    bool should_block = true;
    kwq_handle_unlock(context, kwq, pp_sseq, updatebits, prepost_type | kKwUnlockPrepost,
                      &should_block, lseq);
    if (should_block) return false;
    retval = updatebits;
    return true;
}

void ksyn_prepost_cvar(GuestPsynchWaitQueue& kwq, std::uint16_t elem_state,
                       std::uint32_t lockseq) {
    GuestPsynchWaitElement elem{};
    elem.state = elem_state;
    elem.lockseq = lockseq & kPthRwCountMask;
    elem.count = 1U;
    if (ksyn_queue_insert(kwq, kKsynQueueWrite, elem, lockseq, false) == 0U) {
        ++kwq.fakecount;
    }
}

void ksyn_handle_cvbroad(MachContext& context, GuestPsynchWaitQueue& ckwq,
                         std::uint32_t upto, std::uint32_t& out_updatebits) {
    auto& kq = ckwq.queues[kKsynQueueWrite];
    std::uint32_t updatebits = 0U;
    std::size_t idx = 0U;
    while (idx < kq.list.size()) {
        if (is_seqhigher(kq.list[idx].lockseq, upto)) break;
        if (kq.list[idx].state == kKweThreadInwait) {
            (void)ksyn_signal_at(context, ckwq, kKsynQueueWrite, idx, kPthRwlMtxWait);
            updatebits += kPthRwInc;
        } else {
            ksyn_queue_erase_at(ckwq, kKsynQueueWrite, idx);
            if (ckwq.fakecount > 0U) --ckwq.fakecount;
        }
    }
    if (diff_genseq(ckwq.lword, ckwq.sword) != 0U) {
        ksyn_prepost_cvar(ckwq, kKweThreadBroadcast, upto);
    }
    out_updatebits |= updatebits;
}

void ksyn_cvupdate_fixup(MachContext& context, GuestPsynchWaitQueue& ckwq,
                         std::uint32_t& updatebits) noexcept {
    if ((ckwq.lword & kPthRwCountMask) == (ckwq.sword & kPthRwCountMask)) {
        if (ckwq.inqueue != 0U) {
            ksyn_queue_free_items(context, ckwq, kKsynQueueWrite, ckwq.lword, false);
        }
        ckwq.lword = 0U;
        ckwq.uword = 0U;
        ckwq.sword = 0U;
        ckwq.kflags |= kKsynKwfZeroedOut;
        updatebits |= kPthRwsCvCbit;
    } else if (ckwq.inqueue != 0U && ckwq.fakecount == ckwq.inqueue) {
        updatebits |= kPthRwsCvPbit;
    }
}

[[nodiscard]] std::optional<std::size_t> ksyn_queue_find_cvpreposeq(const GuestPsynchQueue& kq,
                                                                    std::uint32_t cgen) noexcept {
    const std::uint32_t lgen = cgen & kPthRwCountMask;
    for (std::size_t i = 0U; i < kq.list.size(); ++i) {
        if (is_seqhigher_eq(kq.list[i].lockseq, cgen)) {
            if (kq.list[i].state == kKweThreadInwait &&
                (kq.list[i].lockseq & kPthRwCountMask) != lgen) {
                return std::nullopt;
            }
            return i;
        }
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<std::size_t> ksyn_queue_find_signalseq(const GuestPsynchQueue& kq,
                                                                   std::uint32_t uptoseq,
                                                                   std::uint32_t signalseq) noexcept {
    std::optional<std::size_t> result;
    for (std::size_t i = 0U; i < kq.list.size(); ++i) {
        const auto& e = kq.list[i];
        if (e.state == kKweThreadPrepost && is_seqhigher(e.lockseq, uptoseq)) {
            return result;
        }
        if (e.state == kKweThreadPrepost || e.state == kKweThreadBroadcast) {
            if (is_seqlower(e.lockseq, uptoseq)) continue;
            return i;
        }
        if (e.state == kKweThreadInwait) {
            if (is_seqhigher(e.lockseq, uptoseq)) return result;
            if (is_seqhigher_eq(e.lockseq, signalseq)) return i;
            if (!result) result = i;
        }
    }
    return result;
}

[[nodiscard]] std::uint32_t psynch_mutexdrop_core(MachContext& context, std::uint64_t mutex,
                                                  std::uint32_t mgen, std::uint32_t ugen,
                                                  std::uint32_t flags) {
    std::uint32_t error = 0U;
    auto* kwq = ksyn_wqfind(context, mutex, mgen, ugen, 0U, kKsynWqTypeMtx, error);
    if (kwq == nullptr) return error;

    const bool firstfit = (flags & kPthreadMtxOptPolicyMask) == kPthreadMtxOptPolicyFirstfit;
    const std::uint32_t nextgen = (ugen + kPthRwInc) & kPthRwCountMask;
    kwq->lastunlockseq = ugen & kPthRwCountMask;

    while (true) {
        const std::uint32_t updatebits = (kwq->highseq & kPthRwCountMask) | kPthRwlEbit | kPthRwlKbit;
        if (firstfit) {
            if (kwq->inqueue == 0U) {
                mark_prepost(*kwq, kwq->prepost.count + 1U, mgen & kPthRwCountMask, 0U);
                break;
            }
            if (ksyn_signal_at(context, *kwq, kKsynQueueWrite, 0U, updatebits)) {
                break;
            }
            continue;
        }

        bool prepost = false;
        if (kwq->inqueue == 0U) {
            prepost = true;
        } else {
            const auto& kq = kwq->queues[kKsynQueueWrite];
            const std::uint32_t low_writer = kq.firstnum & kPthRwCountMask;
            if (low_writer == nextgen) {
                if (!ksyn_signal_at(context, *kwq, kKsynQueueWrite, 0U, updatebits | kPthRwlMtxWait)) {
                    mark_intr(*kwq, kKwqIntrWrite, 1U, nextgen, updatebits);
                }
            } else if (is_seqhigher(low_writer, nextgen)) {
                prepost = true;
            } else {
                std::optional<std::size_t> found;
                for (std::size_t i = 0U; i < kq.list.size(); ++i) {
                    if ((kq.list[i].lockseq & kPthRwCountMask) == nextgen) {
                        found = i;
                        break;
                    }
                }
                if (found) {
                    if (!ksyn_signal_at(context, *kwq, kKsynQueueWrite, *found, updatebits | kPthRwlMtxWait)) {
                        continue;
                    }
                } else {
                    prepost = true;
                }
            }
        }
        if (prepost && kwq->prepost.count == 0U) {
            mark_prepost(*kwq, 1U, nextgen & kPthRwCountMask, 0U);
        }
        break;
    }

    ksyn_wqrelease(context, mutex, true);
    return 0U;
}

[[nodiscard]] std::uint32_t psynch_cvsignal_core(MachContext& context, std::uint64_t cv,
                                                 std::uint32_t cgen, std::uint32_t cugen,
                                                 std::uint32_t csgen, bool broadcast,
                                                 std::uint32_t thread_port,
                                                 std::uint32_t& out_retval) {
    const std::uint32_t uptoseq = cgen & kPthRwCountMask;
    const std::uint32_t fromseq = (cugen & kPthRwCountMask) + kPthRwInc;
    if ((thread_port == 0U && is_seqhigher(fromseq, uptoseq)) || is_seqhigher(csgen, uptoseq)) {
        return kDarwinErrnoEinval;
    }

    std::optional<MachThreadIdentity> target_thread;
    if (thread_port != 0U) {
        target_thread = context.find_thread_by_port(thread_port);
        if (!target_thread) return kDarwinErrnoEsrch;
    }

    std::uint32_t error = 0U;
    auto* kwq = ksyn_wqfind(context, cv, cgen, cugen, csgen, kKsynWqTypeCvar, error);
    if (kwq == nullptr) return error;

    update_cvkwq(*kwq, cgen, cugen, csgen);
    std::uint32_t updatebits = 0U;

    if (!broadcast && diff_genseq(kwq->lword, kwq->sword) != 0U) {
        auto& kq = kwq->queues[kKsynQueueWrite];
        if (target_thread) {
            std::optional<std::size_t> found;
            for (std::size_t i = 0U; i < kq.list.size(); ++i) {
                if (kq.list[i].state == kKweThreadInwait && kq.list[i].thread == *target_thread) {
                    found = i;
                    break;
                }
            }
            if (!found) {
                broadcast = true;
            } else {
                const std::uint32_t seq = kq.list[*found].lockseq;
                if (!ksyn_signal_at(context, *kwq, kKsynQueueWrite, *found, kPthRwlMtxWait)) {
                    broadcast = true;
                } else if (is_seqhigher(seq, uptoseq) || is_seqlower(seq, fromseq)) {
                    broadcast = true;
                } else {
                    updatebits += kPthRwInc;
                }
            }
        } else {
            const auto found = ksyn_queue_find_signalseq(kq, uptoseq, fromseq);
            if (found) {
                auto& elem = kq.list[*found];
                if (elem.state == kKweThreadInwait) {
                    if (is_seqlower(elem.lockseq, fromseq)) {
                        broadcast = true;
                    } else {
                        (void)ksyn_signal_at(context, *kwq, kKsynQueueWrite, *found, kPthRwlMtxWait);
                        updatebits += kPthRwInc;
                    }
                } else if (elem.state == kKweThreadPrepost) {
                    elem.count += 1U;
                }
            } else {
                ksyn_prepost_cvar(*kwq, kKweThreadPrepost, uptoseq);
            }
        }
    }

    if (broadcast) {
        ksyn_handle_cvbroad(context, *kwq, uptoseq, updatebits);
    }

    kwq->sword += (updatebits & kPthRwCountMask);
    ksyn_cvupdate_fixup(context, *kwq, updatebits);
    out_retval = updatebits;
    ksyn_wqrelease(context, cv, true);
    return 0U;
}

[[nodiscard]] SyscallDispatchResult block_on_psynch(
    CpuState& state, MachContext& context, MachThreadIdentity caller, std::uint64_t syscall_number,
    GuestPsynchWaitQueue& kwq, std::size_t kqi, std::uint32_t mgen, bool firstfit,
    std::uint64_t deadline) {
    GuestPsynchWaitElement elem{};
    elem.state = kKweThreadInwait;
    elem.lockseq = mgen & kPthRwCountMask;
    elem.count = 1U;
    elem.thread = caller;
    if (const auto err = ksyn_queue_insert(kwq, kqi, elem, mgen, firstfit); err != 0U) {
        set_error(state, err);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }

    auto saved = capture_wait(state, caller, static_cast<std::int64_t>(syscall_number),
                              MachWaitKind::psynch, deadline);
    saved.psynch_addr = kwq.addr;
    saved.psynch_type = static_cast<std::uint8_t>(kwq.type);
    saved.psynch_queue = static_cast<std::uint8_t>(kqi);
    if (const auto err = context.begin_psynch_wait(saved); err != 0U) {
        // Roll back the queued wait element if WaitRecord registration failed.
        auto& kq = kwq.queues[kqi];
        for (std::size_t i = 0U; i < kq.list.size(); ++i) {
            if (kq.list[i].state == kKweThreadInwait && kq.list[i].thread == caller) {
                ksyn_queue_erase_at(kwq, kqi, i);
                break;
            }
        }
        set_error(state, err);
        return {SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    }
    return {SyscallDispatchError::none, SyscallAction::block_thread, syscall_number, 0};
}

} // namespace

std::uint32_t MachContext::begin_psynch_wait(const MachWaitContinuation& continuation) noexcept {
    if (continuation.kind != MachWaitKind::psynch || continuation.psynch_addr == 0U) {
        return kDarwinErrnoEinval;
    }
    const auto result = register_wait(continuation);
    return result == kMachKernSuccess ? 0U
        : (result == kMachKernResourceShortage ? kDarwinErrnoEnomem : kDarwinErrnoEinval);
}

bool MachContext::wake_psynch_waiter(MachThreadIdentity thread, std::uint32_t retval) noexcept {
    for (auto& wait : waits_) {
        if (wait && !wait->continuation.result &&
            wait->continuation.kind == MachWaitKind::psynch &&
            wait->continuation.thread == thread) {
            wait->continuation.psynch_retval = retval;
            wait->continuation.result = 0U;
            return true;
        }
    }
    return false;
}

std::uint32_t MachContext::abort_psynch_wait(const MachWaitContinuation& continuation,
                                             std::uint32_t error, bool discarding) noexcept {
    std::uint32_t final_error = error;
    auto it = psynch_.queues.find(continuation.psynch_addr);
    if (it == psynch_.queues.end()) return final_error;

    auto& kwq = it->second;
    const std::size_t kqi = continuation.psynch_queue < 2U ? continuation.psynch_queue : kKsynQueueWrite;
    auto& kq = kwq.queues[kqi];
    for (std::size_t i = 0U; i < kq.list.size(); ++i) {
        if (kq.list[i].state == kKweThreadInwait && kq.list[i].thread == continuation.thread) {
            ksyn_queue_erase_at(kwq, kqi, i);
            break;
        }
    }

    if (!discarding && continuation.psynch_type == kKsynWqTypeCvar) {
        kwq.sword += kPthRwInc;
        if ((kwq.lword & kPthRwCountMask) == (kwq.sword & kPthRwCountMask)) {
            final_error |= kEcvCleared;
            if (kwq.inqueue != 0U) {
                ksyn_queue_free_items(*this, kwq, kKsynQueueWrite, kwq.lword, true);
            }
            kwq.lword = 0U;
            kwq.uword = 0U;
            kwq.sword = 0U;
            kwq.kflags |= kKsynKwfZeroedOut;
        } else if (kwq.inqueue != 0U && kwq.fakecount == kwq.inqueue) {
            final_error |= kEcvPrepost;
        }
    }

    if (continuation.psynch_type != kKsynWqTypeRwlock && !kwq_is_used(kwq)) {
        psynch_.queues.erase(it);
    }
    return final_error;
}

bool is_darwin_psynch_syscall(std::uint64_t syscall_number) noexcept {
    switch (syscall_number) {
    case kDarwinSysPsynchRwLongrdlock:
    case kDarwinSysPsynchRwYieldwrlock:
    case kDarwinSysPsynchRwDowngrade:
    case kDarwinSysPsynchRwUpgrade:
    case kDarwinSysPsynchMutexwait:
    case kDarwinSysPsynchMutexdrop:
    case kDarwinSysPsynchCvbroad:
    case kDarwinSysPsynchCvsignal:
    case kDarwinSysPsynchCvwait:
    case kDarwinSysPsynchRwRdlock:
    case kDarwinSysPsynchRwWrlock:
    case kDarwinSysPsynchRwUnlock:
    case kDarwinSysPsynchRwUnlock2:
    case kDarwinSysPsynchCvclrprepost:
        return true;
    default:
        return false;
    }
}

SyscallDispatchResult dispatch_darwin_psynch(
    CpuState& state,
    GuestAddressSpace& /*address_space*/,
    DarwinHostServices& host,
    MachContext& context,
    const MachThreadIdentity* thread,
    bool cooperative,
    std::uint64_t syscall_number) {
    const auto caller = thread != nullptr ? *thread : context.main_thread_identity();
    const auto done_ok = [&](std::uint32_t value) {
        set_success(state, value);
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };
    const auto done_err = [&](std::uint32_t err) {
        set_error(state, err);
        return SyscallDispatchResult{SyscallDispatchError::none, SyscallAction::resume, syscall_number, 0};
    };

    if (const auto err = refresh_wait_deadlines(context, &host); err != MachTrapDispatchError::none) {
        return {SyscallDispatchError::host_clock_failure, SyscallAction::resume, syscall_number, 0};
    }

    switch (syscall_number) {
    case kDarwinSysPsynchRwLongrdlock:
    case kDarwinSysPsynchRwYieldwrlock:
        return done_err(kDarwinErrnoEsrch);
    case kDarwinSysPsynchRwDowngrade:
    case kDarwinSysPsynchRwUpgrade:
    case kDarwinSysPsynchRwUnlock2:
        return done_err(kDarwinErrnoEnotsup);

    case kDarwinSysPsynchMutexwait: {
        const std::uint64_t mutex = state.x[0];
        const auto mgen = static_cast<std::uint32_t>(state.x[1]);
        const auto ugen = static_cast<std::uint32_t>(state.x[2]);
        const auto flags = static_cast<std::uint32_t>(state.x[4]);
        const bool firstfit = (flags & kPthreadMtxOptPolicyMask) == kPthreadMtxOptPolicyFirstfit;
        const std::uint32_t lseq = mgen & kPthRwCountMask;

        std::uint32_t error = 0U;
        auto* kwq = ksyn_wqfind(context, mutex, mgen, ugen, 0U, kKsynWqTypeMtx, error);
        if (kwq == nullptr) return done_err(error);

        std::uint32_t retval = 0U;
        if (kwq_handle_interrupted_wakeup(*kwq, kKwqIntrWrite, lseq, retval)) {
            ksyn_wqrelease(context, mutex, true);
            return done_ok(retval);
        }

        if (kwq->prepost.count != 0U && (firstfit || lseq == kwq->prepost.lseq)) {
            --kwq->prepost.count;
            if (!firstfit) {
                if (kwq->prepost.count > 0U) {
                    kwq->prepost.lseq += kPthRwInc;
                    ksyn_wqrelease(context, mutex, true);
                    return done_err(kDarwinErrnoEinval);
                }
                clear_prepost(*kwq);
            }
            const std::uint32_t base = kwq->inqueue == 0U ? lseq : (kwq->highseq & kPthRwCountMask);
            const std::uint32_t updatebits = (base | kPthRwlKbit | kPthRwlEbit) & ~kPthRwlMtxWait;
            ksyn_wqrelease(context, mutex, true);
            return done_ok(updatebits);
        }

        if (!cooperative) {
            ksyn_wqrelease(context, mutex, true);
            return done_err(kDarwinErrnoEnotsup);
        }
        return block_on_psynch(state, context, caller, syscall_number, *kwq, kKsynQueueWrite,
                               mgen, firstfit, 0U);
    }

    case kDarwinSysPsynchMutexdrop: {
        const std::uint64_t mutex = state.x[0];
        const auto mgen = static_cast<std::uint32_t>(state.x[1]);
        const auto ugen = static_cast<std::uint32_t>(state.x[2]);
        const auto flags = static_cast<std::uint32_t>(state.x[4]);
        const auto err = psynch_mutexdrop_core(context, mutex, mgen, ugen, flags);
        return err != 0U ? done_err(err) : done_ok(0U);
    }

    case kDarwinSysPsynchCvbroad: {
        const std::uint64_t cv = state.x[0];
        const std::uint64_t cvlsgen = state.x[1];
        const std::uint64_t cvudgen = state.x[2];
        const auto diffgen = static_cast<std::uint32_t>(cvudgen & 0xffffffffULL);
        if ((diffgen >> kPthRwCountShift) > 65536U) return done_err(kDarwinErrnoEbusy);
        const auto csgen = static_cast<std::uint32_t>(cvlsgen >> 32U);
        const auto cgen = static_cast<std::uint32_t>(cvlsgen & 0xffffffffULL);
        const auto cugen = static_cast<std::uint32_t>(cvudgen >> 32U);
        std::uint32_t retval = 0U;
        const auto err = psynch_cvsignal_core(context, cv, cgen, cugen, csgen, true, 0U, retval);
        return err != 0U ? done_err(err) : done_ok(retval);
    }

    case kDarwinSysPsynchCvsignal: {
        const std::uint64_t cv = state.x[0];
        const std::uint64_t cvlsgen = state.x[1];
        const auto cvugen = static_cast<std::uint32_t>(state.x[2]);
        const auto thread_port = static_cast<std::uint32_t>(state.x[3]);
        const auto csgen = static_cast<std::uint32_t>(cvlsgen >> 32U);
        const auto cgen = static_cast<std::uint32_t>(cvlsgen & 0xffffffffULL);
        std::uint32_t retval = 0U;
        const auto err = psynch_cvsignal_core(context, cv, cgen, cvugen, csgen, false, thread_port, retval);
        return err != 0U ? done_err(err) : done_ok(retval);
    }

    case kDarwinSysPsynchCvwait: {
        const std::uint64_t cv = state.x[0];
        const std::uint64_t cvlsgen = state.x[1];
        const auto cvugen = static_cast<std::uint32_t>(state.x[2]);
        const std::uint64_t mutex = state.x[3];
        const std::uint64_t mugen = state.x[4];
        const auto flags = static_cast<std::uint32_t>(state.x[5]);
        const auto sec = static_cast<std::int64_t>(state.x[6]);
        const auto nsec = static_cast<std::uint32_t>(state.x[7]);

        const auto csgen = static_cast<std::uint32_t>(cvlsgen >> 32U);
        const auto cgen = static_cast<std::uint32_t>(cvlsgen & 0xffffffffULL);
        const auto ugen = static_cast<std::uint32_t>(mugen >> 32U);
        const auto mgen = static_cast<std::uint32_t>(mugen & 0xffffffffULL);
        const std::uint32_t lockseq = cgen & kPthRwCountMask;

        if (is_seqhigher_eq(csgen, lockseq)) return done_err(kDarwinErrnoEinval);

        if (mutex != 0U) {
            if (const auto merr = psynch_mutexdrop_core(context, mutex, mgen, ugen, flags); merr != 0U) {
                return done_err(merr);
            }
        }

        std::uint32_t error = 0U;
        auto* ckwq = ksyn_wqfind(context, cv, cgen, cvugen, csgen, kKsynWqTypeCvar, error);
        if (ckwq == nullptr) return done_err(error);

        update_cvkwq(*ckwq, cgen, cvugen, csgen);

        auto& kq = ckwq->queues[kKsynQueueWrite];
        if (const auto found = ksyn_queue_find_cvpreposeq(kq, lockseq)) {
            std::uint32_t updatebits = 0U;
            auto& elem = kq.list[*found];
            if (elem.state == kKweThreadPrepost) {
                if ((elem.lockseq & kPthRwCountMask) == lockseq) {
                    if (--elem.count == 0U) {
                        ksyn_queue_erase_at(*ckwq, kKsynQueueWrite, *found);
                        if (ckwq->fakecount > 0U) --ckwq->fakecount;
                    }
                } else {
                    const std::uint32_t target = elem.lockseq;
                    ksyn_handle_cvbroad(context, *ckwq, target, updatebits);
                }
            } else if (elem.state == kKweThreadBroadcast) {
                // Broadcast entry stays until L == S.
            } else if (elem.state == kKweThreadInwait) {
                ksyn_wqrelease(context, cv, true);
                return done_err(kDarwinErrnoEbusy);
            }
            updatebits |= kPthRwInc;
            ckwq->sword += kPthRwInc;
            ksyn_cvupdate_fixup(context, *ckwq, updatebits);
            ksyn_wqrelease(context, cv, true);
            return done_ok(updatebits);
        }

        const std::uint32_t rel_nsec = nsec & 0x3fffffffU;
        std::uint64_t deadline = 0U;
        if (sec < 0) {
            // Already-elapsed relative timeout: run cvcontinue timeout accounting immediately.
            std::uint32_t err_out = kDarwinErrnoEtimedout;
            ckwq->sword += kPthRwInc;
            if ((ckwq->lword & kPthRwCountMask) == (ckwq->sword & kPthRwCountMask)) {
                err_out |= kEcvCleared;
                if (ckwq->inqueue != 0U) {
                    ksyn_queue_free_items(context, *ckwq, kKsynQueueWrite, ckwq->lword, true);
                }
                ckwq->lword = ckwq->uword = ckwq->sword = 0U;
                ckwq->kflags |= kKsynKwfZeroedOut;
            } else if (ckwq->inqueue != 0U && ckwq->fakecount == ckwq->inqueue) {
                err_out |= kEcvPrepost;
            }
            ksyn_wqrelease(context, cv, true);
            return done_err(err_out);
        }
        if (sec > 0 || rel_nsec != 0U) {
            const auto now = host.monotonic_time();
            if (!now) return {SyscallDispatchError::host_clock_failure, SyscallAction::resume, syscall_number, 0};
            constexpr std::uint64_t kMaxU64 = std::numeric_limits<std::uint64_t>::max();
            const std::uint64_t sec_u = static_cast<std::uint64_t>(sec);
            const std::uint64_t sec_ns = sec_u > kMaxU64 / 1000000000ULL ? kMaxU64 : sec_u * 1000000000ULL;
            const std::uint64_t delta = sec_ns > kMaxU64 - rel_nsec ? kMaxU64 : sec_ns + rel_nsec;
            deadline = delta > kMaxU64 - now.nanoseconds ? kMaxU64 : now.nanoseconds + delta;
        }

        if (!cooperative) {
            ksyn_wqrelease(context, cv, true);
            return done_err(kDarwinErrnoEnotsup);
        }
        return block_on_psynch(state, context, caller, syscall_number, *ckwq, kKsynQueueWrite,
                               cgen, false, deadline);
    }

    case kDarwinSysPsynchCvclrprepost: {
        const std::uint64_t cv = state.x[0];
        const auto cvgen = static_cast<std::uint32_t>(state.x[1]);
        const auto cvugen = static_cast<std::uint32_t>(state.x[2]);
        const auto cvsgen = static_cast<std::uint32_t>(state.x[3]);
        const auto preposeq = static_cast<std::uint32_t>(state.x[5]);
        const auto flags = static_cast<std::uint32_t>(state.x[6]);
        const bool is_mutex = (flags & kPthreadMtxOptMutex) != 0U;
        const std::uint16_t wqtype = is_mutex ? kKsynWqTypeMtx : kKsynWqTypeCvar;

        std::uint32_t error = 0U;
        auto* kwq = ksyn_wqfind(context, cv, cvgen, cvugen, is_mutex ? 0U : cvsgen, wqtype, error);
        if (kwq == nullptr) return done_err(error);

        if (is_mutex) {
            const bool firstfit = (flags & kPthreadMtxOptPolicyMask) == kPthreadMtxOptPolicyFirstfit;
            if (firstfit && kwq->prepost.count != 0U && is_seqlower_eq(kwq->prepost.lseq, cvgen)) {
                clear_prepost(*kwq);
            }
        } else {
            ksyn_queue_free_items(context, *kwq, kKsynQueueWrite, preposeq, false);
        }
        ksyn_wqrelease(context, cv, true);
        return done_ok(0U);
    }

    case kDarwinSysPsynchRwRdlock:
    case kDarwinSysPsynchRwWrlock: {
        const bool is_read = syscall_number == kDarwinSysPsynchRwRdlock;
        const std::uint32_t type = is_read ? kPthRwTypeRead : kPthRwTypeWrite;
        const std::uint32_t prepost_type = is_read ? kKwUnlockPrepostReadlock : kKwUnlockPrepostWrlock;
        const std::size_t kqi = is_read ? kKsynQueueRead : kKsynQueueWrite;
        const std::uint32_t intr_type = is_read ? kKwqIntrRead : kKwqIntrWrite;

        const std::uint64_t rwlock = state.x[0];
        const auto lgenval = static_cast<std::uint32_t>(state.x[1]);
        const auto ugenval = static_cast<std::uint32_t>(state.x[2]);
        const auto rw_wc = static_cast<std::uint32_t>(state.x[3]);
        const std::uint32_t lockseq = lgenval & kPthRwCountMask;

        std::uint32_t error = 0U;
        auto* kwq = ksyn_wqfind(context, rwlock, lgenval, ugenval, rw_wc, kKsynWqTypeRwlock, error);
        if (kwq == nullptr) return done_err(error);

        (void)ksyn_check_init(*kwq, lgenval);
        std::uint32_t retval = 0U;
        if (kwq_handle_interrupted_wakeup(*kwq, intr_type, lockseq, retval) ||
            kwq_handle_overlap(*kwq, type, lgenval, rw_wc, retval) ||
            kwq_handle_preposted_wakeup(context, *kwq, prepost_type, lockseq, retval)) {
            return done_ok(retval);
        }

        if (!cooperative) return done_err(kDarwinErrnoEnotsup);
        return block_on_psynch(state, context, caller, syscall_number, *kwq, kqi,
                               lgenval, false, 0U);
    }

    case kDarwinSysPsynchRwUnlock: {
        const std::uint64_t rwlock = state.x[0];
        const auto lgenval = static_cast<std::uint32_t>(state.x[1]);
        const auto ugenval = static_cast<std::uint32_t>(state.x[2]);
        const auto rw_wc = static_cast<std::uint32_t>(state.x[3]);
        const std::uint32_t curgen = lgenval & kPthRwCountMask;

        std::uint32_t error = 0U;
        auto* kwq = ksyn_wqfind(context, rwlock, lgenval, ugenval, rw_wc, kKsynWqTypeRwlock, error);
        if (kwq == nullptr) return done_err(error);

        const bool isinit = ksyn_check_init(*kwq, lgenval);
        if (kwq->lastunlockseq != kPthRwRwlInit && is_seqlower(ugenval, kwq->lastunlockseq)) {
            return done_ok(0U);
        }

        const std::uint32_t diff = find_diff(lgenval, ugenval);
        std::uint32_t count = 0U;
        if (!find_seq_till(*kwq, curgen, diff, count) && (count == 0U || count < diff)) {
            std::uint32_t updatebits = 0U;
            if ((kwq->prepost.sseq & kPthRwsSbit) != 0U || is_seqhigher_eq(rw_wc, kwq->prepost.sseq)) {
                mark_prepost(*kwq, diff - count, curgen, rw_wc);
                updatebits = lgenval;
            }
            return done_ok(updatebits);
        }

        bool clearedkflags = false;
        if (isinit && (kwq->kflags & kKsynKwfInitCleared) != 0U) {
            kwq->kflags &= static_cast<std::uint16_t>(~kKsynKwfInitCleared);
            clearedkflags = true;
        }
        clear_prepost(*kwq);

        std::uint32_t updatebits = 0U;
        kwq_handle_unlock(context, *kwq, rw_wc, updatebits, 0U, nullptr, 0U);
        if (clearedkflags && kwq->intr.count > 0U) {
            kwq->kflags |= kKsynKwfInitCleared;
        }
        return done_ok(updatebits);
    }

    default:
        return done_err(kDarwinErrnoEnosys);
    }
}

} // namespace macosarm
