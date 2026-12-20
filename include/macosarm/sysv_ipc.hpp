#pragma once

#include "macosarm/posix_shm.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <span>
#include <unordered_map>
#include <vector>

namespace macosarm {

// Exact Darwin XNU System V IPC constants (bsd/sys/{ipc,shm,sem,msg}.h, LP64 ARM64).
constexpr std::int32_t kDarwinIpcPrivate = 0;
constexpr std::uint32_t kDarwinIpcCreat = 001000U;
constexpr std::uint32_t kDarwinIpcExcl = 002000U;
constexpr std::uint32_t kDarwinIpcNowait = 004000U;

constexpr std::uint32_t kDarwinIpcRmid = 0U;
constexpr std::uint32_t kDarwinIpcSet = 1U;
constexpr std::uint32_t kDarwinIpcStat = 2U;

constexpr std::uint32_t kDarwinShmRdonly = 010000U;
constexpr std::uint32_t kDarwinShmRnd = 020000U;
constexpr std::uint64_t kDarwinShmLba = 16384ULL; // ARM64 16 KiB page

constexpr std::uint32_t kDarwinSemGetncnt = 3U;
constexpr std::uint32_t kDarwinSemGetpid = 4U;
constexpr std::uint32_t kDarwinSemGetval = 5U;
constexpr std::uint32_t kDarwinSemGetall = 6U;
constexpr std::uint32_t kDarwinSemGetzcnt = 7U;
constexpr std::uint32_t kDarwinSemSetval = 8U;
constexpr std::uint32_t kDarwinSemSetall = 9U;
constexpr std::int16_t kDarwinSemUndo = 010000;
constexpr std::uint16_t kDarwinSemValMax = 32767U;

constexpr std::uint32_t kDarwinMsgNoerror = 010000U;
constexpr std::size_t kDarwinShmidDsSize = 76U; // #pragma pack(4) __shmid_ds_new
constexpr std::size_t kDarwinSemidDsSize = 72U; // #pragma pack(4) __semid_ds_new
constexpr std::size_t kDarwinMsqidDsSize = 116U; // #pragma pack(4) __msqid_ds_new

// Darwin errnos used by System V IPC (bsd/sys/errno.h).
constexpr std::uint32_t kDarwinErrnoE2big = 7U;
constexpr std::uint32_t kDarwinErrnoEidrm = 90U;
constexpr std::uint32_t kDarwinErrnoEnomsg = 91U;

struct SysvIpcPerm {
    std::uint32_t uid{kDarwinSyntheticUserId};
    std::uint32_t gid{kDarwinSyntheticGroupId};
    std::uint32_t cuid{kDarwinSyntheticUserId};
    std::uint32_t cgid{kDarwinSyntheticGroupId};
    std::uint16_t mode{0600U};
    std::uint16_t seq{1U};
    std::int32_t key{0};
};

struct SysvSemBuf {
    std::uint16_t num{};
    std::int16_t op{};
    std::int16_t flg{};
};

// Shared cross-process System V IPC registry (SHM segments, semaphore sets, message queues).
class SysvIpcRegistry {
public:
    struct IdResult {
        std::int32_t id{-1};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
    };

    struct ShmAttachInfo {
        std::shared_ptr<PosixShmBacking> backing;
        std::uint64_t mapped_size{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
    };

    struct SemOpResult {
        bool would_block{};
        bool modified{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U && !would_block; }
    };

    struct SemCtlResult {
        std::int32_t value{};
        std::array<std::byte, kDarwinSemidDsSize> ds{};
        std::vector<std::uint16_t> all_vals{};
        bool modified{};
        bool removed{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
    };

    struct MsgSendResult {
        bool would_block{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U && !would_block; }
    };

    struct MsgRecvResult {
        std::int64_t mtype{};
        std::vector<std::byte> payload{};
        bool would_block{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U && !would_block; }
    };

    struct MsgCtlResult {
        std::array<std::byte, kDarwinMsqidDsSize> ds{};
        bool removed{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
    };

    struct ShmCtlResult {
        std::array<std::byte, kDarwinShmidDsSize> ds{};
        std::uint32_t error{};
        [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
    };

    // --- System V Shared Memory ---
    [[nodiscard]] IdResult shmget(
        std::int32_t key, std::uint64_t size, std::uint32_t flags,
        std::uint32_t pid, std::int64_t now_sec);
    [[nodiscard]] ShmAttachInfo shmat_acquire(
        std::int32_t shmid, std::uint32_t pid, std::int64_t now_sec);
    void shmat_note_inherited(std::int32_t shmid);
    [[nodiscard]] std::uint32_t shmdt_release(
        std::int32_t shmid, std::uint32_t pid, std::int64_t now_sec);
    [[nodiscard]] ShmCtlResult shmctl(
        std::int32_t shmid, std::uint32_t cmd,
        std::span<const std::byte> in_ds, std::int64_t now_sec);

    // --- System V Semaphore Sets ---
    [[nodiscard]] IdResult semget(
        std::int32_t key, std::int32_t nsems, std::uint32_t flags,
        std::uint32_t pid, std::int64_t now_sec);
    [[nodiscard]] SemOpResult semop(
        std::int32_t semid, std::span<const SysvSemBuf> ops,
        std::uint32_t pid, std::int64_t now_sec);
    [[nodiscard]] SemCtlResult semctl(
        std::int32_t semid, std::int32_t semnum, std::uint32_t cmd,
        std::int32_t setval_arg, std::span<const std::byte> in_ds,
        std::span<const std::uint16_t> in_all, std::uint32_t pid, std::int64_t now_sec);
    [[nodiscard]] std::optional<std::size_t> sem_count(std::int32_t semid) const;

    // --- System V Message Queues ---
    [[nodiscard]] IdResult msgget(
        std::int32_t key, std::uint32_t flags, std::int64_t now_sec);
    [[nodiscard]] MsgSendResult msgsnd(
        std::int32_t msqid, std::int64_t mtype, std::span<const std::byte> payload,
        std::uint32_t flags, std::uint32_t pid, std::int64_t now_sec);
    [[nodiscard]] MsgRecvResult msgrcv(
        std::int32_t msqid, std::size_t max_size, std::int64_t msgtyp,
        std::uint32_t flags, std::uint32_t pid, std::int64_t now_sec);
    [[nodiscard]] MsgCtlResult msgctl(
        std::int32_t msqid, std::uint32_t cmd,
        std::span<const std::byte> in_ds, std::int64_t now_sec);

private:
    struct ShmSegment {
        std::int32_t id{};
        SysvIpcPerm perm{};
        std::uint64_t requested_size{};
        std::uint64_t mapped_size{};
        std::shared_ptr<PosixShmBacking> backing;
        std::uint32_t lpid{};
        std::uint32_t cpid{};
        std::uint16_t nattch{};
        std::int64_t atime{};
        std::int64_t dtime{};
        std::int64_t ctime{};
        bool removed{};
    };

    struct SemEntry {
        std::uint16_t val{};
        std::uint32_t pid{};
    };

    struct SemSet {
        std::int32_t id{};
        SysvIpcPerm perm{};
        std::vector<SemEntry> sems;
        std::int64_t otime{};
        std::int64_t ctime{};
    };

    struct QueuedMsg {
        std::int64_t mtype{};
        std::vector<std::byte> data;
    };

    struct MsgQueue {
        std::int32_t id{};
        SysvIpcPerm perm{};
        std::deque<QueuedMsg> messages;
        std::uint64_t cbytes{};
        std::uint64_t qbytes{16384ULL};
        std::uint32_t lspid{};
        std::uint32_t lrpid{};
        std::int64_t stime{};
        std::int64_t rtime{};
        std::int64_t ctime{};
    };

    [[nodiscard]] std::int32_t next_id_locked() noexcept {
        const std::uint16_t slot = static_cast<std::uint16_t>(next_slot_++ & 0x7fffU);
        const std::uint16_t seq = static_cast<std::uint16_t>((next_seq_++ & 0x7fffU) | 1U);
        return static_cast<std::int32_t>((static_cast<std::uint32_t>(seq) << 16U) | slot);
    }

    mutable std::mutex mutex_;
    std::uint32_t next_slot_{1U};
    std::uint32_t next_seq_{1U};
    std::unordered_map<std::int32_t, ShmSegment> shms_;
    std::unordered_map<std::int32_t, std::int32_t> shm_keys_;
    std::unordered_map<std::int32_t, SemSet> sems_;
    std::unordered_map<std::int32_t, std::int32_t> sem_keys_;
    std::unordered_map<std::int32_t, MsgQueue> msgs_;
    std::unordered_map<std::int32_t, std::int32_t> msg_keys_;
};

} // namespace macosarm
