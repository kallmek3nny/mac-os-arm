#include "macosarm/sysv_ipc.hpp"

#include <algorithm>
#include <limits>

namespace macosarm {
namespace {

void write_u16(std::span<std::byte> out, std::size_t off, std::uint16_t v) noexcept {
    out[off] = static_cast<std::byte>(v & 0xffU);
    out[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
}

void write_u32(std::span<std::byte> out, std::size_t off, std::uint32_t v) noexcept {
    for (std::size_t i = 0; i < 4U; ++i) {
        out[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

void write_u64(std::span<std::byte> out, std::size_t off, std::uint64_t v) noexcept {
    for (std::size_t i = 0; i < 8U; ++i) {
        out[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
    }
}

std::uint16_t read_u16(std::span<const std::byte> in, std::size_t off) noexcept {
    return static_cast<std::uint16_t>(
        static_cast<std::uint32_t>(std::to_integer<unsigned char>(in[off])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(in[off + 1U])) << 8U));
}

std::uint32_t read_u32(std::span<const std::byte> in, std::size_t off) noexcept {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4U; ++i) {
        v |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(in[off + i])) << (i * 8U);
    }
    return v;
}

std::uint64_t read_u64(std::span<const std::byte> in, std::size_t off) noexcept {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        v |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(in[off + i])) << (i * 8U);
    }
    return v;
}

void encode_ipc_perm(std::span<std::byte> out, const SysvIpcPerm& p) noexcept {
    write_u32(out, 0x00U, p.uid);
    write_u32(out, 0x04U, p.gid);
    write_u32(out, 0x08U, p.cuid);
    write_u32(out, 0x0cU, p.cgid);
    write_u16(out, 0x10U, p.mode);
    write_u16(out, 0x12U, p.seq);
    write_u32(out, 0x14U, static_cast<std::uint32_t>(p.key));
}

void apply_ipc_perm_set(SysvIpcPerm& p, std::span<const std::byte> in) noexcept {
    p.uid = read_u32(in, 0x00U);
    p.gid = read_u32(in, 0x04U);
    p.mode = static_cast<std::uint16_t>(read_u16(in, 0x10U) & 0777U);
}

} // namespace

// ---------- System V Shared Memory ----------

SysvIpcRegistry::IdResult SysvIpcRegistry::shmget(
    std::int32_t key, std::uint64_t size, std::uint32_t flags,
    std::uint32_t pid, std::int64_t now_sec) {
    constexpr std::uint64_t kMaxShmSize = 256ULL * 1024ULL * 1024ULL;
    const bool create = (key == kDarwinIpcPrivate) || ((flags & kDarwinIpcCreat) != 0U);
    const bool excl = (key != kDarwinIpcPrivate) && ((flags & kDarwinIpcExcl) != 0U);

    std::lock_guard<std::mutex> lock(mutex_);
    if (key != kDarwinIpcPrivate) {
        if (const auto kit = shm_keys_.find(key); kit != shm_keys_.end()) {
            const auto sit = shms_.find(kit->second);
            if (sit != shms_.end() && !sit->second.removed) {
                if (create && excl) return {-1, kDarwinErrnoEexist};
                if (size > sit->second.requested_size) return {-1, kDarwinErrnoEinval};
                return {sit->second.id, 0U};
            }
        }
    }
    if (!create) return {-1, kDarwinErrnoEnoent};
    if (size == 0U || size > kMaxShmSize) return {-1, kDarwinErrnoEinval};

    const std::uint64_t mapped = ((size + kDarwinShmLba - 1ULL) / kDarwinShmLba) * kDarwinShmLba;
    ShmSegment seg{};
    seg.id = next_id_locked();
    seg.perm.mode = static_cast<std::uint16_t>(flags & 0777U);
    seg.perm.seq = static_cast<std::uint16_t>((static_cast<std::uint32_t>(seg.id) >> 16U) & 0xffffU);
    seg.perm.key = key;
    seg.requested_size = size;
    seg.mapped_size = mapped;
    seg.backing = std::make_shared<PosixShmBacking>(static_cast<std::size_t>(mapped));
    seg.cpid = pid;
    seg.ctime = now_sec;

    const std::int32_t id = seg.id;
    shms_.emplace(id, std::move(seg));
    if (key != kDarwinIpcPrivate) shm_keys_[key] = id;
    return {id, 0U};
}

SysvIpcRegistry::ShmAttachInfo SysvIpcRegistry::shmat_acquire(
    std::int32_t shmid, std::uint32_t pid, std::int64_t now_sec) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = shms_.find(shmid);
    if (it == shms_.end() || it->second.removed) return {{}, 0U, kDarwinErrnoEinval};
    auto& seg = it->second;
    if (seg.nattch < std::numeric_limits<std::uint16_t>::max()) ++seg.nattch;
    seg.lpid = pid;
    seg.atime = now_sec;
    return {seg.backing, seg.mapped_size, 0U};
}

void SysvIpcRegistry::shmat_note_inherited(std::int32_t shmid) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (const auto it = shms_.find(shmid); it != shms_.end()) {
        if (it->second.nattch < std::numeric_limits<std::uint16_t>::max()) ++it->second.nattch;
    }
}

std::uint32_t SysvIpcRegistry::shmdt_release(
    std::int32_t shmid, std::uint32_t pid, std::int64_t now_sec) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = shms_.find(shmid);
    if (it == shms_.end()) return 0U;
    auto& seg = it->second;
    if (seg.nattch > 0U) --seg.nattch;
    seg.lpid = pid;
    seg.dtime = now_sec;
    if (seg.removed && seg.nattch == 0U) {
        shms_.erase(it);
    }
    return 0U;
}

SysvIpcRegistry::ShmCtlResult SysvIpcRegistry::shmctl(
    std::int32_t shmid, std::uint32_t cmd,
    std::span<const std::byte> in_ds, std::int64_t now_sec) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = shms_.find(shmid);
    if (it == shms_.end() || it->second.removed) return {{}, kDarwinErrnoEinval};
    auto& seg = it->second;

    if (cmd == kDarwinIpcStat) {
        ShmCtlResult res{};
        encode_ipc_perm(std::span{res.ds}.first(24U), seg.perm);
        write_u64(res.ds, 0x18U, seg.requested_size);
        write_u32(res.ds, 0x20U, seg.lpid);
        write_u32(res.ds, 0x24U, seg.cpid);
        write_u16(res.ds, 0x28U, seg.nattch);
        write_u64(res.ds, 0x2cU, static_cast<std::uint64_t>(seg.atime));
        write_u64(res.ds, 0x34U, static_cast<std::uint64_t>(seg.dtime));
        write_u64(res.ds, 0x3cU, static_cast<std::uint64_t>(seg.ctime));
        return res;
    }
    if (cmd == kDarwinIpcSet) {
        if (in_ds.size() < kDarwinShmidDsSize) return {{}, kDarwinErrnoEinval};
        apply_ipc_perm_set(seg.perm, in_ds.first(24U));
        seg.ctime = now_sec;
        return {{}, 0U};
    }
    if (cmd == kDarwinIpcRmid) {
        if (seg.perm.key != kDarwinIpcPrivate) {
            if (const auto kit = shm_keys_.find(seg.perm.key); kit != shm_keys_.end() && kit->second == shmid) {
                shm_keys_.erase(kit);
            }
        }
        seg.removed = true;
        if (seg.nattch == 0U) shms_.erase(it);
        return {{}, 0U};
    }
    return {{}, kDarwinErrnoEinval};
}

// ---------- System V Semaphore Sets ----------

SysvIpcRegistry::IdResult SysvIpcRegistry::semget(
    std::int32_t key, std::int32_t nsems, std::uint32_t flags,
    std::uint32_t pid, std::int64_t now_sec) {
    static_cast<void>(pid);
    constexpr std::int32_t kMaxSemsPerSet = 250;
    const bool create = (key == kDarwinIpcPrivate) || ((flags & kDarwinIpcCreat) != 0U);
    const bool excl = (key != kDarwinIpcPrivate) && ((flags & kDarwinIpcExcl) != 0U);
    if (nsems < 0 || nsems > kMaxSemsPerSet) return {-1, kDarwinErrnoEinval};

    std::lock_guard<std::mutex> lock(mutex_);
    if (key != kDarwinIpcPrivate) {
        if (const auto kit = sem_keys_.find(key); kit != sem_keys_.end()) {
            const auto sit = sems_.find(kit->second);
            if (sit != sems_.end()) {
                if (create && excl) return {-1, kDarwinErrnoEexist};
                if (static_cast<std::size_t>(nsems) > sit->second.sems.size()) return {-1, kDarwinErrnoEinval};
                return {sit->second.id, 0U};
            }
        }
    }
    if (!create) return {-1, kDarwinErrnoEnoent};
    if (nsems <= 0) return {-1, kDarwinErrnoEinval};

    SemSet set{};
    set.id = next_id_locked();
    set.perm.mode = static_cast<std::uint16_t>(flags & 0777U);
    set.perm.seq = static_cast<std::uint16_t>((static_cast<std::uint32_t>(set.id) >> 16U) & 0xffffU);
    set.perm.key = key;
    set.sems.resize(static_cast<std::size_t>(nsems));
    set.ctime = now_sec;

    const std::int32_t id = set.id;
    sems_.emplace(id, std::move(set));
    if (key != kDarwinIpcPrivate) sem_keys_[key] = id;
    return {id, 0U};
}

SysvIpcRegistry::SemOpResult SysvIpcRegistry::semop(
    std::int32_t semid, std::span<const SysvSemBuf> ops,
    std::uint32_t pid, std::int64_t now_sec) {
    if (ops.empty() || ops.size() > 32U) return {false, false, kDarwinErrnoE2big};

    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sems_.find(semid);
    if (it == sems_.end()) return {false, false, kDarwinErrnoEinval};
    auto& set = it->second;

    std::vector<std::int32_t> scratch(set.sems.size());
    for (std::size_t i = 0; i < set.sems.size(); ++i) {
        scratch[i] = static_cast<std::int32_t>(set.sems[i].val);
    }

    bool any_modified = false;
    for (const auto& op : ops) {
        if (op.num >= set.sems.size()) return {false, false, kDarwinErrnoEinval};
        const bool nowait = (static_cast<std::uint16_t>(op.flg) & kDarwinIpcNowait) != 0U;
        if (op.op > 0) {
            const std::int32_t next = scratch[op.num] + op.op;
            if (next > static_cast<std::int32_t>(kDarwinSemValMax)) {
                return {false, false, kDarwinErrnoErange};
            }
            scratch[op.num] = next;
            any_modified = true;
        } else if (op.op == 0) {
            if (scratch[op.num] != 0) {
                return {!nowait, false, nowait ? kDarwinErrnoEagain : 0U};
            }
        } else {
            const std::int32_t need = -static_cast<std::int32_t>(op.op);
            if (scratch[op.num] < need) {
                return {!nowait, false, nowait ? kDarwinErrnoEagain : 0U};
            }
            scratch[op.num] -= need;
            any_modified = true;
        }
    }

    for (const auto& op : ops) {
        set.sems[op.num].val = static_cast<std::uint16_t>(scratch[op.num]);
        set.sems[op.num].pid = pid;
    }
    set.otime = now_sec;
    return {false, any_modified, 0U};
}

SysvIpcRegistry::SemCtlResult SysvIpcRegistry::semctl(
    std::int32_t semid, std::int32_t semnum, std::uint32_t cmd,
    std::int32_t setval_arg, std::span<const std::byte> in_ds,
    std::span<const std::uint16_t> in_all, std::uint32_t pid, std::int64_t now_sec) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sems_.find(semid);
    if (it == sems_.end()) return {0, {}, {}, false, false, kDarwinErrnoEinval};
    auto& set = it->second;

    if (cmd == kDarwinIpcRmid) {
        if (set.perm.key != kDarwinIpcPrivate) {
            if (const auto kit = sem_keys_.find(set.perm.key); kit != sem_keys_.end() && kit->second == semid) {
                sem_keys_.erase(kit);
            }
        }
        sems_.erase(it);
        return {0, {}, {}, true, true, 0U};
    }
    if (cmd == kDarwinIpcStat) {
        SemCtlResult res{};
        encode_ipc_perm(std::span{res.ds}.first(24U), set.perm);
        write_u16(res.ds, 0x1cU, static_cast<std::uint16_t>(set.sems.size()));
        write_u64(res.ds, 0x20U, static_cast<std::uint64_t>(set.otime));
        write_u64(res.ds, 0x2cU, static_cast<std::uint64_t>(set.ctime));
        return res;
    }
    if (cmd == kDarwinIpcSet) {
        if (in_ds.size() < kDarwinSemidDsSize) return {0, {}, {}, false, false, kDarwinErrnoEinval};
        apply_ipc_perm_set(set.perm, in_ds.first(24U));
        set.ctime = now_sec;
        return {};
    }
    if (cmd == kDarwinSemGetall) {
        SemCtlResult res{};
        res.all_vals.reserve(set.sems.size());
        for (const auto& s : set.sems) res.all_vals.push_back(s.val);
        return res;
    }
    if (cmd == kDarwinSemSetall) {
        if (in_all.size() != set.sems.size()) return {0, {}, {}, false, false, kDarwinErrnoEinval};
        for (const auto v : in_all) {
            if (v > kDarwinSemValMax) return {0, {}, {}, false, false, kDarwinErrnoErange};
        }
        for (std::size_t i = 0; i < set.sems.size(); ++i) {
            set.sems[i].val = in_all[i];
            set.sems[i].pid = pid;
        }
        set.ctime = now_sec;
        return {0, {}, {}, true, false, 0U};
    }

    if (semnum < 0 || static_cast<std::size_t>(semnum) >= set.sems.size()) {
        return {0, {}, {}, false, false, kDarwinErrnoEinval};
    }
    auto& entry = set.sems[static_cast<std::size_t>(semnum)];
    switch (cmd) {
    case kDarwinSemGetval: return {static_cast<std::int32_t>(entry.val), {}, {}, false, false, 0U};
    case kDarwinSemGetpid: return {static_cast<std::int32_t>(entry.pid), {}, {}, false, false, 0U};
    case kDarwinSemGetncnt:
    case kDarwinSemGetzcnt: return {0, {}, {}, false, false, 0U};
    case kDarwinSemSetval:
        if (setval_arg < 0 || setval_arg > static_cast<std::int32_t>(kDarwinSemValMax)) {
            return {0, {}, {}, false, false, kDarwinErrnoErange};
        }
        entry.val = static_cast<std::uint16_t>(setval_arg);
        entry.pid = pid;
        set.ctime = now_sec;
        return {0, {}, {}, true, false, 0U};
    default:
        return {0, {}, {}, false, false, kDarwinErrnoEinval};
    }
}

std::optional<std::size_t> SysvIpcRegistry::sem_count(std::int32_t semid) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = sems_.find(semid);
    if (it == sems_.end()) return std::nullopt;
    return it->second.sems.size();
}

// ---------- System V Message Queues ----------

SysvIpcRegistry::IdResult SysvIpcRegistry::msgget(
    std::int32_t key, std::uint32_t flags, std::int64_t now_sec) {
    const bool create = (key == kDarwinIpcPrivate) || ((flags & kDarwinIpcCreat) != 0U);
    const bool excl = (key != kDarwinIpcPrivate) && ((flags & kDarwinIpcExcl) != 0U);

    std::lock_guard<std::mutex> lock(mutex_);
    if (key != kDarwinIpcPrivate) {
        if (const auto kit = msg_keys_.find(key); kit != msg_keys_.end()) {
            const auto mit = msgs_.find(kit->second);
            if (mit != msgs_.end()) {
                if (create && excl) return {-1, kDarwinErrnoEexist};
                return {mit->second.id, 0U};
            }
        }
    }
    if (!create) return {-1, kDarwinErrnoEnoent};

    MsgQueue q{};
    q.id = next_id_locked();
    q.perm.mode = static_cast<std::uint16_t>(flags & 0777U);
    q.perm.seq = static_cast<std::uint16_t>((static_cast<std::uint32_t>(q.id) >> 16U) & 0xffffU);
    q.perm.key = key;
    q.ctime = now_sec;

    const std::int32_t id = q.id;
    msgs_.emplace(id, std::move(q));
    if (key != kDarwinIpcPrivate) msg_keys_[key] = id;
    return {id, 0U};
}

SysvIpcRegistry::MsgSendResult SysvIpcRegistry::msgsnd(
    std::int32_t msqid, std::int64_t mtype, std::span<const std::byte> payload,
    std::uint32_t flags, std::uint32_t pid, std::int64_t now_sec) {
    if (mtype <= 0) return {false, kDarwinErrnoEinval};

    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = msgs_.find(msqid);
    if (it == msgs_.end()) return {false, kDarwinErrnoEinval};
    auto& q = it->second;
    if (payload.size() > q.qbytes) return {false, kDarwinErrnoEinval};
    if (q.cbytes + payload.size() > q.qbytes) {
        const bool nowait = (flags & kDarwinIpcNowait) != 0U;
        return {!nowait, nowait ? kDarwinErrnoEagain : 0U};
    }
    QueuedMsg msg{};
    msg.mtype = mtype;
    msg.data.assign(payload.begin(), payload.end());
    q.cbytes += msg.data.size();
    q.messages.push_back(std::move(msg));
    q.lspid = pid;
    q.stime = now_sec;
    return {false, 0U};
}

SysvIpcRegistry::MsgRecvResult SysvIpcRegistry::msgrcv(
    std::int32_t msqid, std::size_t max_size, std::int64_t msgtyp,
    std::uint32_t flags, std::uint32_t pid, std::int64_t now_sec) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = msgs_.find(msqid);
    if (it == msgs_.end()) return {0, {}, false, kDarwinErrnoEinval};
    auto& q = it->second;

    auto match = q.messages.end();
    if (msgtyp == 0) {
        if (!q.messages.empty()) match = q.messages.begin();
    } else if (msgtyp > 0) {
        for (auto mi = q.messages.begin(); mi != q.messages.end(); ++mi) {
            if (mi->mtype == msgtyp) {
                match = mi;
                break;
            }
        }
    } else {
        const std::int64_t limit = (msgtyp == std::numeric_limits<std::int64_t>::min())
            ? std::numeric_limits<std::int64_t>::max()
            : -msgtyp;
        for (auto mi = q.messages.begin(); mi != q.messages.end(); ++mi) {
            if (mi->mtype <= limit && (match == q.messages.end() || mi->mtype < match->mtype)) {
                match = mi;
            }
        }
    }

    if (match == q.messages.end()) {
        const bool nowait = (flags & kDarwinIpcNowait) != 0U;
        return {0, {}, !nowait, nowait ? kDarwinErrnoEnomsg : 0U};
    }
    if (match->data.size() > max_size && (flags & kDarwinMsgNoerror) == 0U) {
        return {0, {}, false, kDarwinErrnoE2big};
    }

    MsgRecvResult res{};
    res.mtype = match->mtype;
    const std::size_t copy_n = std::min(match->data.size(), max_size);
    res.payload.assign(match->data.begin(), match->data.begin() + static_cast<std::ptrdiff_t>(copy_n));
    q.cbytes -= match->data.size();
    q.messages.erase(match);
    q.lrpid = pid;
    q.rtime = now_sec;
    return res;
}

SysvIpcRegistry::MsgCtlResult SysvIpcRegistry::msgctl(
    std::int32_t msqid, std::uint32_t cmd,
    std::span<const std::byte> in_ds, std::int64_t now_sec) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = msgs_.find(msqid);
    if (it == msgs_.end()) return {{}, false, kDarwinErrnoEinval};
    auto& q = it->second;

    if (cmd == kDarwinIpcStat) {
        MsgCtlResult res{};
        encode_ipc_perm(std::span{res.ds}.first(24U), q.perm);
        write_u64(res.ds, 0x20U, q.cbytes);
        write_u64(res.ds, 0x28U, q.messages.size());
        write_u64(res.ds, 0x30U, q.qbytes);
        write_u32(res.ds, 0x38U, q.lspid);
        write_u32(res.ds, 0x3cU, q.lrpid);
        write_u64(res.ds, 0x40U, static_cast<std::uint64_t>(q.stime));
        write_u64(res.ds, 0x4cU, static_cast<std::uint64_t>(q.rtime));
        write_u64(res.ds, 0x58U, static_cast<std::uint64_t>(q.ctime));
        return res;
    }
    if (cmd == kDarwinIpcSet) {
        if (in_ds.size() < kDarwinMsqidDsSize) return {{}, false, kDarwinErrnoEinval};
        apply_ipc_perm_set(q.perm, in_ds.first(24U));
        const std::uint64_t next_qbytes = read_u64(in_ds, 0x30U);
        if (next_qbytes > 0U && next_qbytes <= 4ULL * 1024ULL * 1024ULL) {
            q.qbytes = next_qbytes;
        }
        q.ctime = now_sec;
        return {{}, false, 0U};
    }
    if (cmd == kDarwinIpcRmid) {
        if (q.perm.key != kDarwinIpcPrivate) {
            if (const auto kit = msg_keys_.find(q.perm.key); kit != msg_keys_.end() && kit->second == msqid) {
                msg_keys_.erase(kit);
            }
        }
        msgs_.erase(it);
        return {{}, true, 0U};
    }
    return {{}, false, kDarwinErrnoEinval};
}

} // namespace macosarm
