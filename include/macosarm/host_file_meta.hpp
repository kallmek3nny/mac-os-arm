#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace macosarm {

inline constexpr std::uint32_t kHostXattrNofollow        = 0x0001U;
inline constexpr std::uint32_t kHostXattrCreate          = 0x0002U;
inline constexpr std::uint32_t kHostXattrReplace         = 0x0004U;
inline constexpr std::uint32_t kHostXattrNosecurity      = 0x0008U;
inline constexpr std::uint32_t kHostXattrNodefault       = 0x0010U;
inline constexpr std::uint32_t kHostXattrShowcompression = 0x0020U;
inline constexpr std::size_t kHostXattrMaxNameLen        = 127U;
inline constexpr std::size_t kHostXattrMaxValueBytes     = 16U * 1024U * 1024U;

enum class FileLockKind : std::uint8_t {
    posix_pid = 0, // fcntl F_SETLK / F_SETLKW / F_GETLK (owner = pid)
    ofd       = 1, // fcntl F_OFD_SETLK / F_OFD_SETLKW / F_OFD_GETLK (owner = ofd_id)
    bsd_flock = 2, // flock(2) LOCK_SH / LOCK_EX / LOCK_UN (owner = ofd_id, whole file)
};

struct HostXattrReadResult {
    std::vector<std::byte> bytes;
    std::size_t total_size{};
    std::uint32_t error{};

    [[nodiscard]] explicit operator bool() const noexcept { return error == 0U; }
};

struct FileLockRequest {
    FileLockKind kind{FileLockKind::posix_pid};
    std::uint64_t owner_id{};
    std::int32_t holder_pid{};
    std::int16_t type{};   // 1 = F_RDLCK, 2 = F_UNLCK, 3 = F_WRLCK
    std::int64_t start{};  // normalized inclusive byte offset >= 0
    std::int64_t end{};    // normalized inclusive byte offset >= start (INT64_MAX = EOF)
};

struct FileLockQueryResult {
    bool conflict{};
    std::int16_t type{2}; // F_UNLCK if !conflict, else F_RDLCK (1) or F_WRLCK (3)
    std::int32_t pid{};
    std::int64_t start{};
    std::int64_t len{};   // 0 means to EOF (INT64_MAX)
};

// Normalize a Darwin struct flock range (l_start, l_len, l_whence) against
// current_offset and file_size into an inclusive [out_start, out_end] interval.
// Returns 0 on success or a Darwin errno (EINVAL / EOVERFLOW).
[[nodiscard]] std::uint32_t normalize_flock_range(
    std::int64_t l_start,
    std::int64_t l_len,
    std::int16_t l_whence,
    std::int64_t current_offset,
    std::int64_t file_size,
    std::int64_t& out_start,
    std::int64_t& out_end) noexcept;

// Thread-safe multi-process shared store for Darwin extended attributes (*xattr)
// and advisory file locks (POSIX fcntl, OFD fcntl, BSD flock). Shared across
// parent and spawned/forked/exec'd child ConsoleHosts.
class HostFileMetaStore {
public:
    [[nodiscard]] std::uint64_t allocate_ofd_id() noexcept;
    [[nodiscard]] static std::string unlinked_ofd_key(std::uint64_t ofd_id);

    // Extended attributes (keyed by canonical guest path or unlinked_ofd_key).
    [[nodiscard]] HostXattrReadResult get_xattr(
        std::string_view file_key,
        std::string_view name,
        std::uint32_t position,
        bool size_only,
        std::size_t max_size) const;

    [[nodiscard]] std::uint32_t set_xattr(
        std::string_view file_key,
        std::string_view name,
        std::span<const std::byte> value,
        std::uint32_t position,
        std::uint32_t options);

    [[nodiscard]] std::uint32_t remove_xattr(
        std::string_view file_key,
        std::string_view name);

    [[nodiscard]] HostXattrReadResult list_xattr(
        std::string_view file_key,
        bool size_only,
        std::size_t max_size) const;

    // Namespace lifecycle hooks.
    void move_path(std::string_view from, std::string_view to, bool include_descendants);
    void remove_xattrs(std::string_view path, bool include_descendants);
    void clone_xattrs(std::string_view from, std::string_view to, bool include_descendants);
    void swap_xattrs(std::string_view lhs, std::string_view rhs);
    void detach_unlinked_xattrs(std::string_view path, std::uint64_t ofd_id);

    // Advisory byte-range and whole-file locks.
    [[nodiscard]] FileLockQueryResult test_lock(
        std::string_view file_key,
        const FileLockRequest& request) const;

    // Returns 0 on success or kDarwinErrnoEagain (35) on lock conflict.
    [[nodiscard]] std::uint32_t set_lock(
        std::string_view file_key,
        const FileLockRequest& request);

    void release_posix_locks_for_file(std::string_view file_key, std::uint32_t pid);
    void release_all_posix_locks(std::uint32_t pid);
    void release_ofd(std::uint64_t ofd_id);

    // Vnode mutation event log for kqueue / libdispatch EVFILT_VNODE watchers.
    void record_vnode_event(std::string_view file_key, std::uint32_t notes);
    [[nodiscard]] std::uint64_t current_vnode_seq(std::string_view file_key) const;
    [[nodiscard]] std::pair<std::uint32_t, std::uint64_t> query_vnode_events(
        std::string_view file_key, std::uint64_t since_seq) const;

private:
    struct VnodeEventEntry {
        std::uint64_t seq{};
        std::uint32_t notes{};
    };
    struct VnodeEventLog {
        static constexpr std::size_t kMaxHistory = 256U;
        std::uint64_t latest_seq{};
        std::uint32_t overflow_notes{};
        std::vector<VnodeEventEntry> entries;
    };
    struct LockEntry {
        FileLockKind kind{FileLockKind::posix_pid};
        std::uint64_t owner_id{};
        std::int32_t holder_pid{};
        bool exclusive{};
        std::int64_t start{};
        std::int64_t end{};
    };

    static bool path_matches(std::string_view candidate, std::string_view root, bool include_descendants) noexcept;
    static std::uint32_t validate_xattr_name(std::string_view name) noexcept;
    static bool same_owner(const LockEntry& entry, FileLockKind kind, std::uint64_t owner_id) noexcept;
    static bool conflicts(const LockEntry& entry, const FileLockRequest& req) noexcept;

    mutable std::mutex mutex_;
    std::uint64_t next_ofd_id_{1U};
    std::map<std::string, std::map<std::string, std::vector<std::byte>>, std::less<>> xattrs_;
    std::map<std::string, std::vector<LockEntry>, std::less<>> locks_;
    std::map<std::string, VnodeEventLog, std::less<>> vnode_events_;
};

} // namespace macosarm
