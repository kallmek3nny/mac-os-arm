#include "macosarm/host_file_meta.hpp"

#include "macosarm/darwin_syscall.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace macosarm {
namespace {

constexpr std::string_view kResourceForkName = "com.apple.ResourceFork";

bool add_i64_checked(std::int64_t a, std::int64_t b, std::int64_t& out) noexcept {
    if ((b > 0 && a > std::numeric_limits<std::int64_t>::max() - b) ||
        (b < 0 && a < std::numeric_limits<std::int64_t>::min() - b)) {
        return false;
    }
    out = a + b;
    return true;
}

} // namespace

std::uint32_t normalize_flock_range(
    std::int64_t l_start,
    std::int64_t l_len,
    std::int16_t l_whence,
    std::int64_t current_offset,
    std::int64_t file_size,
    std::int64_t& out_start,
    std::int64_t& out_end) noexcept {
    std::int64_t base = 0;
    switch (l_whence) {
    case 0: // SEEK_SET
        base = 0;
        break;
    case 1: // SEEK_CUR
        base = current_offset < 0 ? 0 : current_offset;
        break;
    case 2: // SEEK_END
        base = file_size < 0 ? 0 : file_size;
        break;
    default:
        return kDarwinErrnoEinval;
    }

    std::int64_t anchor = 0;
    if (!add_i64_checked(base, l_start, anchor)) {
        return kDarwinErrnoEoverflow;
    }

    if (l_len == 0) {
        if (anchor < 0) return kDarwinErrnoEinval;
        out_start = anchor;
        out_end = std::numeric_limits<std::int64_t>::max();
        return 0U;
    }

    if (l_len > 0) {
        if (anchor < 0) return kDarwinErrnoEinval;
        std::int64_t end = 0;
        if (!add_i64_checked(anchor, l_len - 1, end)) {
            return kDarwinErrnoEoverflow;
        }
        out_start = anchor;
        out_end = end;
        return 0U;
    }

    // Negative length: [anchor + l_len, anchor - 1]
    std::int64_t start = 0;
    if (!add_i64_checked(anchor, l_len, start)) {
        return kDarwinErrnoEoverflow;
    }
    if (start < 0 || anchor <= 0) {
        return kDarwinErrnoEinval;
    }
    out_start = start;
    out_end = anchor - 1;
    return 0U;
}

std::uint64_t HostFileMetaStore::allocate_ofd_id() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return next_ofd_id_++;
}

std::string HostFileMetaStore::unlinked_ofd_key(std::uint64_t ofd_id) {
    return "#ofd:" + std::to_string(ofd_id);
}

bool HostFileMetaStore::path_matches(
    std::string_view candidate, std::string_view root, bool include_descendants) noexcept {
    if (candidate == root) return true;
    if (!include_descendants || root.empty()) return false;
    if (root == "/") return !candidate.empty() && candidate.front() == '/';
    return candidate.size() > root.size() &&
           candidate.compare(0U, root.size(), root) == 0 &&
           candidate[root.size()] == '/';
}

std::uint32_t HostFileMetaStore::validate_xattr_name(std::string_view name) noexcept {
    if (name.empty()) return kDarwinErrnoEinval;
    if (name.size() > kHostXattrMaxNameLen) return kDarwinErrnoEnametoolong;
    if (name.find('\0') != std::string_view::npos) return kDarwinErrnoEinval;
    return 0U;
}

bool HostFileMetaStore::same_owner(
    const LockEntry& entry, FileLockKind kind, std::uint64_t owner_id) noexcept {
    // In XNU kern_lockf.c, both F_OFD_* and BSD flock(2) share the F_FLOCK owner
    // domain keyed by open file description (fileglob*), while POSIX F_SETLK uses
    // F_POSIX keyed by process (proc*).
    const bool entry_is_ofd = entry.kind == FileLockKind::ofd || entry.kind == FileLockKind::bsd_flock;
    const bool req_is_ofd = kind == FileLockKind::ofd || kind == FileLockKind::bsd_flock;
    return entry_is_ofd == req_is_ofd && entry.owner_id == owner_id;
}

bool HostFileMetaStore::conflicts(const LockEntry& entry, const FileLockRequest& req) noexcept {
    if (same_owner(entry, req.kind, req.owner_id)) return false;
    const bool req_exclusive = (req.type == 3);
    if (!entry.exclusive && !req_exclusive) return false;
    return entry.start <= req.end && req.start <= entry.end;
}

HostXattrReadResult HostFileMetaStore::get_xattr(
    std::string_view file_key,
    std::string_view name,
    std::uint32_t position,
    bool size_only,
    std::size_t max_size) const {
    if (const auto err = validate_xattr_name(name); err != 0U) {
        return {{}, 0U, err};
    }
    if (position != 0U && name != kResourceForkName) {
        return {{}, 0U, kDarwinErrnoEinval};
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto fit = xattrs_.find(file_key);
    if (fit == xattrs_.end()) return {{}, 0U, kDarwinErrnoEnoattr};
    const auto ait = fit->second.find(std::string(name));
    if (ait == fit->second.end()) return {{}, 0U, kDarwinErrnoEnoattr};

    const auto& data = ait->second;
    const std::size_t off = std::min<std::size_t>(position, data.size());
    const std::size_t avail = data.size() - off;
    if (size_only) {
        return {{}, avail, 0U};
    }
    if (max_size < avail) {
        return {{}, 0U, kDarwinErrnoErange};
    }
    std::vector<std::byte> out(data.begin() + static_cast<std::ptrdiff_t>(off), data.end());
    return {std::move(out), avail, 0U};
}

std::uint32_t HostFileMetaStore::set_xattr(
    std::string_view file_key,
    std::string_view name,
    std::span<const std::byte> value,
    std::uint32_t position,
    std::uint32_t options) {
    if (const auto err = validate_xattr_name(name); err != 0U) {
        return err;
    }
    if ((options & kHostXattrCreate) != 0U && (options & kHostXattrReplace) != 0U) {
        return kDarwinErrnoEinval;
    }
    if (position != 0U && name != kResourceForkName) {
        return kDarwinErrnoEinval;
    }
    if (value.size() > kHostXattrMaxValueBytes ||
        position > kHostXattrMaxValueBytes ||
        value.size() > kHostXattrMaxValueBytes - position) {
        return kDarwinErrnoEinval;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    auto& file_map = xattrs_[std::string(file_key)];
    const auto existing = file_map.find(std::string(name));
    const bool exists = existing != file_map.end();
    if ((options & kHostXattrCreate) != 0U && exists) {
        return kDarwinErrnoEexist;
    }
    if ((options & kHostXattrReplace) != 0U && !exists) {
        return kDarwinErrnoEnoattr;
    }

    if (name == kResourceForkName && position > 0U) {
        auto& dst = file_map[std::string(name)];
        const std::size_t needed = static_cast<std::size_t>(position) + value.size();
        if (dst.size() < needed) {
            dst.resize(needed, std::byte{0});
        }
        std::copy(value.begin(), value.end(), dst.begin() + static_cast<std::ptrdiff_t>(position));
    } else {
        auto& dst = file_map[std::string(name)];
        dst.assign(value.begin(), value.end());
    }
    return 0U;
}

std::uint32_t HostFileMetaStore::remove_xattr(
    std::string_view file_key,
    std::string_view name) {
    if (const auto err = validate_xattr_name(name); err != 0U) {
        return err;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto fit = xattrs_.find(file_key);
    if (fit == xattrs_.end()) return kDarwinErrnoEnoattr;
    const auto ait = fit->second.find(std::string(name));
    if (ait == fit->second.end()) return kDarwinErrnoEnoattr;
    fit->second.erase(ait);
    if (fit->second.empty()) {
        xattrs_.erase(fit);
    }
    return 0U;
}

HostXattrReadResult HostFileMetaStore::list_xattr(
    std::string_view file_key,
    bool size_only,
    std::size_t max_size) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto fit = xattrs_.find(file_key);
    if (fit == xattrs_.end() || fit->second.empty()) {
        return {{}, 0U, 0U};
    }
    std::size_t total = 0U;
    for (const auto& [attr_name, _] : fit->second) {
        total += attr_name.size() + 1U;
    }
    if (size_only) {
        return {{}, total, 0U};
    }
    if (max_size < total) {
        return {{}, 0U, kDarwinErrnoErange};
    }
    std::vector<std::byte> out;
    out.reserve(total);
    for (const auto& [attr_name, _] : fit->second) {
        for (const char ch : attr_name) {
            out.push_back(static_cast<std::byte>(static_cast<unsigned char>(ch)));
        }
        out.push_back(std::byte{0});
    }
    return {std::move(out), total, 0U};
}

void HostFileMetaStore::move_path(std::string_view from, std::string_view to, bool include_descendants) {
    if (from == to) return;
    std::lock_guard<std::mutex> lock(mutex_);

    // Move xattrs matching `from` (and descendants if directory).
    std::vector<std::pair<std::string, std::map<std::string, std::vector<std::byte>>>> moved_x;
    for (auto it = xattrs_.begin(); it != xattrs_.end();) {
        if (path_matches(it->first, from, include_descendants)) {
            std::string dst = std::string(to) + it->first.substr(from.size());
            moved_x.emplace_back(std::move(dst), std::move(it->second));
            it = xattrs_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto& [dst, attrs] : moved_x) {
        xattrs_[dst] = std::move(attrs);
    }

    // Move lock keys matching `from` (and descendants if directory).
    std::vector<std::pair<std::string, std::vector<LockEntry>>> moved_l;
    for (auto it = locks_.begin(); it != locks_.end();) {
        if (path_matches(it->first, from, include_descendants)) {
            std::string dst = std::string(to) + it->first.substr(from.size());
            moved_l.emplace_back(std::move(dst), std::move(it->second));
            it = locks_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto& [dst, entries] : moved_l) {
        auto& target = locks_[dst];
        target.insert(target.end(), entries.begin(), entries.end());
    }

    // Move vnode event logs matching `from` and append NOTE_RENAME (0x20).
    std::vector<std::pair<std::string, VnodeEventLog>> moved_v;
    for (auto it = vnode_events_.begin(); it != vnode_events_.end();) {
        if (path_matches(it->first, from, include_descendants)) {
            std::string dst = std::string(to) + it->first.substr(from.size());
            moved_v.emplace_back(std::move(dst), std::move(it->second));
            it = vnode_events_.erase(it);
        } else {
            ++it;
        }
    }
    bool moved_exact = false;
    for (auto& [dst, log] : moved_v) {
        if (dst == to) moved_exact = true;
        if (log.entries.size() >= VnodeEventLog::kMaxHistory) {
            log.overflow_notes |= log.entries.front().notes;
            log.entries.erase(log.entries.begin());
        }
        log.entries.push_back({++log.latest_seq, 0x00000020U /* NOTE_RENAME */});
        vnode_events_[dst] = std::move(log);
    }
    if (!moved_exact && !to.empty()) {
        auto& log = vnode_events_[std::string(to)];
        if (log.entries.size() >= VnodeEventLog::kMaxHistory) {
            log.overflow_notes |= log.entries.front().notes;
            log.entries.erase(log.entries.begin());
        }
        log.entries.push_back({++log.latest_seq, 0x00000020U /* NOTE_RENAME */});
    }
}

void HostFileMetaStore::remove_xattrs(std::string_view path, bool include_descendants) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = xattrs_.begin(); it != xattrs_.end();) {
        if (path_matches(it->first, path, include_descendants)) {
            it = xattrs_.erase(it);
        } else {
            ++it;
        }
    }
}

void HostFileMetaStore::clone_xattrs(std::string_view from, std::string_view to, bool include_descendants) {
    if (from == to) return;
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::pair<std::string, std::map<std::string, std::vector<std::byte>>>> copied;
    for (const auto& [key, attrs] : xattrs_) {
        if (path_matches(key, from, include_descendants)) {
            std::string dst = std::string(to) + key.substr(from.size());
            copied.emplace_back(std::move(dst), attrs);
        }
    }
    for (auto& [dst, attrs] : copied) {
        xattrs_[dst] = std::move(attrs);
    }
}

void HostFileMetaStore::swap_xattrs(std::string_view lhs, std::string_view rhs) {
    if (lhs == rhs) return;
    std::lock_guard<std::mutex> lock(mutex_);
    const auto lit = xattrs_.find(lhs);
    const auto rit = xattrs_.find(rhs);
    std::map<std::string, std::vector<std::byte>> lval;
    std::map<std::string, std::vector<std::byte>> rval;
    const bool has_l = lit != xattrs_.end();
    const bool has_r = rit != xattrs_.end();
    if (has_l) {
        lval = std::move(lit->second);
        xattrs_.erase(lit);
    }
    if (has_r) {
        rval = std::move(rit->second);
        xattrs_.erase(rit);
    }
    if (has_l) xattrs_[std::string(rhs)] = std::move(lval);
    if (has_r) xattrs_[std::string(lhs)] = std::move(rval);
}

void HostFileMetaStore::detach_unlinked_xattrs(std::string_view path, std::uint64_t ofd_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string ofd_key = unlinked_ofd_key(ofd_id);
    const auto fit = xattrs_.find(path);
    if (fit != xattrs_.end() && !fit->second.empty()) {
        xattrs_[ofd_key] = fit->second;
    }
    VnodeEventLog log{};
    if (const auto vit = vnode_events_.find(path); vit != vnode_events_.end()) {
        log = vit->second;
    }
    if (log.entries.size() >= VnodeEventLog::kMaxHistory) {
        log.overflow_notes |= log.entries.front().notes;
        log.entries.erase(log.entries.begin());
    }
    log.entries.push_back({++log.latest_seq, 0x00000001U /* NOTE_DELETE */});
    vnode_events_[ofd_key] = std::move(log);
}

FileLockQueryResult HostFileMetaStore::test_lock(
    std::string_view file_key,
    const FileLockRequest& request) const {
    FileLockQueryResult out{};
    if (request.type != 1 && request.type != 3) {
        return out;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = locks_.find(file_key);
    if (it == locks_.end()) return out;
    for (const auto& entry : it->second) {
        if (conflicts(entry, request)) {
            out.conflict = true;
            out.type = entry.exclusive ? static_cast<std::int16_t>(3) : static_cast<std::int16_t>(1);
            out.pid = entry.holder_pid;
            out.start = entry.start;
            if (entry.end == std::numeric_limits<std::int64_t>::max()) {
                out.len = 0;
            } else {
                out.len = entry.end - entry.start + 1;
            }
            return out;
        }
    }
    return out;
}

std::uint32_t HostFileMetaStore::set_lock(
    std::string_view file_key,
    const FileLockRequest& request) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& list = locks_[std::string(file_key)];

    if (request.type != 2) { // F_RDLCK (1) or F_WRLCK (3)
        for (const auto& entry : list) {
            if (conflicts(entry, request)) {
                if (list.empty()) locks_.erase(std::string(file_key));
                return kDarwinErrnoEagain;
            }
        }
    }

    // Carve [request.start, request.end] out of any existing locks owned by the same owner.
    std::vector<LockEntry> updated;
    updated.reserve(list.size() + 2U);
    for (const auto& entry : list) {
        if (!same_owner(entry, request.kind, request.owner_id)) {
            updated.push_back(entry);
            continue;
        }
        if (entry.end < request.start || entry.start > request.end) {
            updated.push_back(entry);
            continue;
        }
        if (entry.start < request.start) {
            LockEntry left = entry;
            left.end = request.start - 1;
            updated.push_back(left);
        }
        if (entry.end > request.end) {
            LockEntry right = entry;
            right.start = request.end + 1;
            updated.push_back(right);
        }
    }

    if (request.type != 2) {
        updated.push_back(LockEntry{
            request.kind,
            request.owner_id,
            request.holder_pid,
            request.type == 3,
            request.start,
            request.end,
        });
    }

    // Coalesce adjacent/overlapping same-owner locks with identical exclusivity.
    std::sort(updated.begin(), updated.end(), [](const LockEntry& a, const LockEntry& b) {
        if (a.kind != b.kind) return a.kind < b.kind;
        if (a.owner_id != b.owner_id) return a.owner_id < b.owner_id;
        if (a.start != b.start) return a.start < b.start;
        return a.end < b.end;
    });

    std::vector<LockEntry> merged;
    merged.reserve(updated.size());
    for (const auto& entry : updated) {
        if (!merged.empty()) {
            auto& prev = merged.back();
            if (prev.kind == entry.kind &&
                prev.owner_id == entry.owner_id &&
                prev.exclusive == entry.exclusive &&
                (prev.end == std::numeric_limits<std::int64_t>::max() || prev.end + 1 >= entry.start)) {
                if (entry.end > prev.end) prev.end = entry.end;
                continue;
            }
        }
        merged.push_back(entry);
    }

    if (merged.empty()) {
        locks_.erase(std::string(file_key));
    } else {
        list = std::move(merged);
    }
    return 0U;
}

void HostFileMetaStore::release_posix_locks_for_file(std::string_view file_key, std::uint32_t pid) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = locks_.find(file_key);
    if (it == locks_.end()) return;
    auto& list = it->second;
    list.erase(
        std::remove_if(list.begin(), list.end(), [pid](const LockEntry& e) {
            return e.kind == FileLockKind::posix_pid && e.owner_id == static_cast<std::uint64_t>(pid);
        }),
        list.end());
    if (list.empty()) {
        locks_.erase(it);
    }
}

void HostFileMetaStore::release_all_posix_locks(std::uint32_t pid) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = locks_.begin(); it != locks_.end();) {
        auto& list = it->second;
        list.erase(
            std::remove_if(list.begin(), list.end(), [pid](const LockEntry& e) {
                return e.kind == FileLockKind::posix_pid && e.owner_id == static_cast<std::uint64_t>(pid);
            }),
            list.end());
        if (list.empty()) {
            it = locks_.erase(it);
        } else {
            ++it;
        }
    }
}

void HostFileMetaStore::release_ofd(std::uint64_t ofd_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string ofd_key = unlinked_ofd_key(ofd_id);
    xattrs_.erase(ofd_key);
    vnode_events_.erase(ofd_key);
    for (auto it = locks_.begin(); it != locks_.end();) {
        auto& list = it->second;
        list.erase(
            std::remove_if(list.begin(), list.end(), [ofd_id](const LockEntry& e) {
                return (e.kind == FileLockKind::ofd || e.kind == FileLockKind::bsd_flock) &&
                       e.owner_id == ofd_id;
            }),
            list.end());
        if (list.empty()) {
            it = locks_.erase(it);
        } else {
            ++it;
        }
    }
}

void HostFileMetaStore::record_vnode_event(std::string_view file_key, std::uint32_t notes) {
    if (file_key.empty() || notes == 0U) return;
    std::lock_guard<std::mutex> lock(mutex_);
    auto& log = vnode_events_[std::string(file_key)];
    if (log.entries.size() >= VnodeEventLog::kMaxHistory) {
        log.overflow_notes |= log.entries.front().notes;
        log.entries.erase(log.entries.begin());
    }
    log.entries.push_back({++log.latest_seq, notes});
}

std::uint64_t HostFileMetaStore::current_vnode_seq(std::string_view file_key) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = vnode_events_.find(file_key);
    return it == vnode_events_.end() ? 0ULL : it->second.latest_seq;
}

std::pair<std::uint32_t, std::uint64_t> HostFileMetaStore::query_vnode_events(
    std::string_view file_key, std::uint64_t since_seq) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = vnode_events_.find(file_key);
    if (it == vnode_events_.end()) return {0U, 0ULL};
    const auto& log = it->second;
    if (since_seq >= log.latest_seq) return {0U, log.latest_seq};
    std::uint32_t mask = 0U;
    if (!log.entries.empty() && since_seq + 1ULL < log.entries.front().seq) {
        mask |= log.overflow_notes;
    }
    for (const auto& ev : log.entries) {
        if (ev.seq > since_seq) mask |= ev.notes;
    }
    return {mask, log.latest_seq};
}

} // namespace macosarm
