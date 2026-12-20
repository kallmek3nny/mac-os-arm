#pragma once

#include "macosarm/address_space.hpp"
#include "macosarm/darwin_syscall.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace macosarm {

// Thread-safe live byte backing for Darwin POSIX shared memory objects (shm_open).
// Shared simultaneously by guest MAP_SHARED mappings (via MemoryBacking) and host
// daemons (such as HostMidiServer's Apple MIDI in/out ring buffers).
class PosixShmBacking final : public MemoryBacking {
public:
    explicit PosixShmBacking(std::size_t initial_size = 0U)
        : bytes_(initial_size, std::byte{0}) {}

    [[nodiscard]] std::size_t size() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return bytes_.size();
    }

    void resize(std::size_t new_size) {
        std::lock_guard<std::mutex> lock(mutex_);
        bytes_.resize(new_size, std::byte{0});
    }

    [[nodiscard]] VmResult probe(std::uint64_t offset, std::uint64_t size, bool) const noexcept override {
        if (size == 0U) return {};
        std::lock_guard<std::mutex> lock(mutex_);
        constexpr std::uint64_t kPage = GuestAddressSpace::kPageSize;
        const std::uint64_t padded = (static_cast<std::uint64_t>(bytes_.size()) + kPage - 1U) & ~(kPage - 1U);
        if (offset >= padded || size > padded - offset) {
            return {VmError::backing_unavailable};
        }
        return {};
    }

    [[nodiscard]] VmResult read(std::uint64_t offset, std::span<std::byte> out) const noexcept override {
        if (out.empty()) return {};
        std::lock_guard<std::mutex> lock(mutex_);
        constexpr std::uint64_t kPage = GuestAddressSpace::kPageSize;
        const std::uint64_t length = static_cast<std::uint64_t>(bytes_.size());
        const std::uint64_t padded = (length + kPage - 1U) & ~(kPage - 1U);
        if (offset >= padded || out.size() > padded - offset) {
            return {VmError::backing_unavailable};
        }
        const std::size_t backed = offset >= length
            ? 0U
            : static_cast<std::size_t>(std::min<std::uint64_t>(out.size(), length - offset));
        if (backed > 0U) {
            std::copy_n(bytes_.data() + static_cast<std::size_t>(offset), backed, out.data());
        }
        if (backed < out.size()) {
            std::fill(out.begin() + static_cast<std::ptrdiff_t>(backed), out.end(), std::byte{0});
        }
        return {};
    }

    [[nodiscard]] VmResult write(std::uint64_t offset, std::span<const std::byte> bytes) noexcept override {
        if (bytes.empty()) return {};
        std::lock_guard<std::mutex> lock(mutex_);
        constexpr std::uint64_t kPage = GuestAddressSpace::kPageSize;
        const std::uint64_t length = static_cast<std::uint64_t>(bytes_.size());
        const std::uint64_t padded = (length + kPage - 1U) & ~(kPage - 1U);
        if (offset >= padded || bytes.size() > padded - offset) {
            return {VmError::backing_unavailable};
        }
        const std::size_t backed = offset >= length
            ? 0U
            : static_cast<std::size_t>(std::min<std::uint64_t>(bytes.size(), length - offset));
        if (backed > 0U) {
            std::copy_n(bytes.data(), backed, bytes_.data() + static_cast<std::size_t>(offset));
        }
        return {};
    }

    [[nodiscard]] VmResult sync(std::uint64_t, std::uint64_t, bool, bool) noexcept override {
        return {};
    }

    // Host-side lock-guarded helpers for shared ring buffers (little-endian).
    [[nodiscard]] std::uint32_t load_u32(std::size_t offset) const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (offset + 4U > bytes_.size()) return 0U;
        std::uint32_t v = 0U;
        for (std::size_t i = 0U; i < 4U; ++i) {
            v |= static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes_[offset + i])) << (i * 8U);
        }
        return v;
    }

    void store_u32(std::size_t offset, std::uint32_t v) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (offset + 4U > bytes_.size()) return;
        for (std::size_t i = 0U; i < 4U; ++i) {
            bytes_[offset + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
        }
    }

    [[nodiscard]] std::uint32_t exchange_u32(std::size_t offset, std::uint32_t v) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (offset + 4U > bytes_.size()) return 0U;
        std::uint32_t old = 0U;
        for (std::size_t i = 0U; i < 4U; ++i) {
            old |= static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes_[offset + i])) << (i * 8U);
            bytes_[offset + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
        }
        return old;
    }

    [[nodiscard]] std::uint32_t fetch_add_u32(std::size_t offset, std::int32_t delta) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (offset + 4U > bytes_.size()) return 0U;
        std::uint32_t old = 0U;
        for (std::size_t i = 0U; i < 4U; ++i) {
            old |= static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes_[offset + i])) << (i * 8U);
        }
        const std::uint32_t next = static_cast<std::uint32_t>(
            static_cast<std::int64_t>(old) + static_cast<std::int64_t>(delta));
        for (std::size_t i = 0U; i < 4U; ++i) {
            bytes_[offset + i] = static_cast<std::byte>((next >> (i * 8U)) & 0xffU);
        }
        return old;
    }

    [[nodiscard]] bool read_bytes(std::size_t offset, std::span<std::byte> out) const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (offset > bytes_.size() || out.size() > bytes_.size() - offset) return false;
        std::copy_n(bytes_.data() + offset, out.size(), out.data());
        return true;
    }

    [[nodiscard]] bool write_bytes(std::size_t offset, std::span<const std::byte> in) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (offset > bytes_.size() || in.size() > bytes_.size() - offset) return false;
        std::copy_n(in.data(), in.size(), bytes_.data() + offset);
        return true;
    }

    [[nodiscard]] std::size_t read_file_slice(std::size_t offset, std::span<std::byte> out) const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (offset >= bytes_.size() || out.empty()) return 0U;
        const std::size_t take = std::min(out.size(), bytes_.size() - offset);
        std::copy_n(bytes_.data() + offset, take, out.data());
        return take;
    }

    [[nodiscard]] std::size_t write_file_slice(std::size_t offset, std::span<const std::byte> in) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (in.empty()) return 0U;
        if (offset > bytes_.size() || in.size() > bytes_.size() - offset) {
            bytes_.resize(offset + in.size(), std::byte{0});
        }
        std::copy_n(in.data(), in.size(), bytes_.data() + offset);
        return in.size();
    }

private:
    mutable std::mutex mutex_;
    std::vector<std::byte> bytes_;
};

// In-process POSIX shared memory namespace shared by guest syscalls and host daemons.
struct PosixSemState {
    std::uint64_t id{};
    std::uint32_t value{};
    std::mutex mutex;

    PosixSemState(std::uint64_t sem_id, std::uint32_t initial_value) noexcept
        : id(sem_id), value(initial_value) {}
};

class PosixSemRegistry {
public:
    static constexpr std::uint32_t kSemValueMax = 32767U;

    struct OpenResult {
        std::shared_ptr<PosixSemState> state{};
        std::uint32_t error{};
    };

    [[nodiscard]] OpenResult open_semaphore(
        std::string_view name, std::uint32_t flags, std::uint32_t initial_value) {
        if (name.empty()) return {{}, kDarwinErrnoEinval};
        if (name.size() > 255U) return {{}, kDarwinErrnoEnametoolong};
        const bool create = (flags & kDarwinOpenCreate) != 0U;
        const bool excl = (flags & kDarwinOpenExclusive) != 0U;

        std::lock_guard<std::mutex> lock(mutex_);
        const std::string key(name);
        if (const auto it = named_.find(key); it != named_.end()) {
            if (create && excl) return {{}, kDarwinErrnoEexist};
            return {it->second, 0U};
        }
        if (!create) return {{}, kDarwinErrnoEnoent};
        if (initial_value > kSemValueMax) return {{}, kDarwinErrnoEinval};
        auto st = std::make_shared<PosixSemState>(next_id_++, initial_value);
        named_.emplace(key, st);
        return {std::move(st), 0U};
    }

    [[nodiscard]] std::uint32_t unlink_semaphore(std::string_view name) {
        if (name.empty()) return kDarwinErrnoEinval;
        if (name.size() > 255U) return kDarwinErrnoEnametoolong;
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = named_.find(std::string(name));
        if (it == named_.end()) return kDarwinErrnoEnoent;
        named_.erase(it);
        return 0U;
    }

private:
    mutable std::mutex mutex_;
    std::unordered_map<std::string, std::shared_ptr<PosixSemState>> named_;
    std::uint64_t next_id_{1ULL};
};

class PosixShmRegistry {
public:
    struct OpenResult {
        std::shared_ptr<PosixShmBacking> backing{};
        std::uint64_t identity{};
        std::uint32_t error{};
    };

    [[nodiscard]] OpenResult open_object(std::string_view name, std::uint32_t flags) {
        if (name.empty()) return {{}, 0U, kDarwinErrnoEinval};
        if (name.size() > 255U) return {{}, 0U, kDarwinErrnoEnametoolong};
        const std::uint32_t acc = flags & kDarwinOpenAccessMode;
        if (acc != kDarwinOpenReadOnly && acc != kDarwinOpenReadWrite) {
            return {{}, 0U, kDarwinErrnoEinval};
        }
        const bool create = (flags & kDarwinOpenCreate) != 0U;
        const bool excl = (flags & kDarwinOpenExclusive) != 0U;
        const bool trunc = (flags & kDarwinOpenTruncate) != 0U;

        std::lock_guard<std::mutex> lock(mutex_);
        const std::string key(name);
        if (const auto it = objects_.find(key); it != objects_.end()) {
            if (create && excl) return {{}, 0U, kDarwinErrnoEexist};
            if (trunc && acc == kDarwinOpenReadWrite) {
                it->second.backing->resize(0U);
            }
            return {it->second.backing, it->second.identity, 0U};
        }
        if (!create) return {{}, 0U, kDarwinErrnoEnoent};
        Entry entry{std::make_shared<PosixShmBacking>(0U), next_identity_++};
        auto [inserted, ok] = objects_.emplace(key, std::move(entry));
        static_cast<void>(ok);
        return {inserted->second.backing, inserted->second.identity, 0U};
    }

    [[nodiscard]] std::shared_ptr<PosixShmBacking> create_or_reset_host(
        std::string_view name, std::size_t size_bytes) {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::string key(name);
        auto backing = std::make_shared<PosixShmBacking>(size_bytes);
        objects_[key] = Entry{backing, next_identity_++};
        return backing;
    }

    [[nodiscard]] std::shared_ptr<PosixShmBacking> lookup_host(std::string_view name) const {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = objects_.find(std::string(name));
        return it != objects_.end() ? it->second.backing : nullptr;
    }

    [[nodiscard]] std::uint32_t unlink_object(std::string_view name) {
        if (name.empty()) return kDarwinErrnoEinval;
        if (name.size() > 255U) return kDarwinErrnoEnametoolong;
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = objects_.find(std::string(name));
        if (it == objects_.end()) return kDarwinErrnoEnoent;
        objects_.erase(it);
        return 0U;
    }

    [[nodiscard]] PosixSemRegistry& semaphores() noexcept { return semaphores_; }
    [[nodiscard]] const PosixSemRegistry& semaphores() const noexcept { return semaphores_; }

private:
    struct Entry {
        std::shared_ptr<PosixShmBacking> backing;
        std::uint64_t identity{};
    };

    mutable std::mutex mutex_;
    std::unordered_map<std::string, Entry> objects_;
    std::uint64_t next_identity_{0x7000000000000001ULL};
    PosixSemRegistry semaphores_;
};

} // namespace macosarm
