#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace macosarm {

enum class Protection : std::uint8_t {
    none = 0,
    read = 1u << 0,
    write = 1u << 1,
    execute = 1u << 2,
};

[[nodiscard]] constexpr Protection operator|(Protection lhs, Protection rhs) noexcept {
    return static_cast<Protection>(static_cast<std::uint8_t>(lhs) | static_cast<std::uint8_t>(rhs));
}

[[nodiscard]] constexpr bool has_protection(Protection value, Protection required) noexcept {
    const auto v = static_cast<std::uint8_t>(value);
    const auto r = static_cast<std::uint8_t>(required);
    return (v & r) == r;
}

class MemoryBacking;
class PrivatePageFixups;

enum class MappingSource { anonymous, file_snapshot };
enum class AccessPattern { normal, random, sequential };
enum class MemoryAdvice {
    normal, random, sequential, will_need, dont_need, free, reusable, reuse, can_reuse, zero,
};

enum class PurgeableState : std::uint8_t { nonvolatile, volatile_memory, empty };
struct PurgeableObject {
    PurgeableState state{};
    std::uint8_t queue{}; // fifo[0..7], obsolete, lifo[0..7]
    bool debug_empty{};
    bool debug_fault{};

    [[nodiscard]] bool faults_on_access() const noexcept {
        return debug_fault && state != PurgeableState::nonvolatile;
    }
};

struct PageStatus {
    bool resident{};
    bool referenced{};
    bool modified{};
    bool copied{};
    bool external{};
};

// Events observable in this guest's page store. Untouched reservations and
// reads satisfied directly by immutable cache data never allocate a frame.
struct VmPageEvents {
    std::uint64_t zero_fills{};
    std::uint64_t cow_faults{};
    std::uint64_t purges{};
    [[nodiscard]] std::uint64_t faults() const noexcept { return zero_fills + cow_faults; }
};

struct Mapping {
    std::uint64_t base{};
    std::uint64_t size{};
    Protection protection{Protection::none};
    Protection maximum_protection{Protection::none};
    // Stable backing allocation identity, preserved through mprotect splits.
    std::uint64_t allocation_id{};
    // Reserved file pages beyond EOF still fault after protection changes.
    bool backing_available{true};
    // Live data backing and the file offset corresponding to base. Splitting
    // a mapping must advance the offset along with its virtual base.
    std::shared_ptr<MemoryBacking> backing{};
    std::uint64_t backing_offset{};
    MappingSource source{MappingSource::anonymous};
    AccessPattern access_pattern{AccessPattern::normal};
    // Immutable file bytes retained for private mappings. An ordinary guest
    // page shadows the source on its first write.
    std::shared_ptr<const std::byte> private_file{};
    // Splits preserve the allocation ID. Updates cover all surviving fragments
    // of that allocation; removing the last mapping removes the state too.
    std::optional<PurgeableObject> purgeable{};
    // Immutable, prevalidated transforms for private data pages. A split
    // keeps the original guest addresses, as does an inherited fork mapping.
    std::shared_ptr<const PrivatePageFixups> private_fixups{};
};

enum class VmError {
    none,
    zero_size,
    unaligned,
    address_overflow,
    overlap,
    unmapped,
    protection,
    not_exact_mapping,
    resource_exhausted,
    backing_unavailable,
    not_supported,
};

struct VmResult {
    VmError error{VmError::none};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == VmError::none;
    }
};

// The loader validates the whole input before publishing any mappings. On
// first access only pages with fixups need a local, fully transformed copy.
class PrivatePageFixups {
public:
    virtual ~PrivatePageFixups() = default;
    [[nodiscard]] virtual bool contains(std::uint64_t page_base) const noexcept = 0;
    [[nodiscard]] virtual VmResult apply(std::uint64_t page_base, std::span<std::byte> page) const noexcept = 0;
};

// Live data backing retained by mappings independently of guest descriptors.
// Access probes do not mutate bytes; implementations bound all native I/O.
class MemoryBacking {
public:
    virtual ~MemoryBacking() = default;
    [[nodiscard]] virtual VmResult probe(std::uint64_t offset, std::uint64_t size, bool writing) const noexcept = 0;
    [[nodiscard]] virtual VmResult read(std::uint64_t offset, std::span<std::byte> out) const noexcept = 0;
    [[nodiscard]] virtual VmResult write(std::uint64_t offset, std::span<const std::byte> bytes) noexcept = 0;
    [[nodiscard]] virtual VmResult sync(std::uint64_t offset, std::uint64_t size, bool synchronous, bool invalidate) noexcept = 0;
};

class GuestAddressSpace {
public:
    static constexpr std::uint64_t kPageSize = 0x4000;
    GuestAddressSpace() = default;
    GuestAddressSpace(const GuestAddressSpace&) = delete;
    GuestAddressSpace& operator=(const GuestAddressSpace&) = delete;
    GuestAddressSpace(GuestAddressSpace&&) noexcept = default;
    GuestAddressSpace& operator=(GuestAddressSpace&&) noexcept = default;

    [[nodiscard]] VmResult map(std::uint64_t base, std::uint64_t size, Protection protection);
    [[nodiscard]] std::optional<std::uint64_t> find_free_range(
        std::uint64_t minimum, std::uint64_t size, std::uint64_t alignment = kPageSize) const noexcept;
    [[nodiscard]] VmResult map(std::uint64_t base, std::uint64_t size,
                                Protection protection, Protection maximum_protection);
    [[nodiscard]] VmResult map(std::uint64_t base, std::uint64_t size,
                                Protection protection, Protection maximum_protection, bool backing_available,
                                MappingSource source = MappingSource::anonymous);
    // Retained, data-only backing. Availability is checked on each access;
    // executable backing requires a separate code-invalidation contract.
    [[nodiscard]] VmResult map_backed(std::uint64_t base, std::uint64_t size,
                                      Protection protection, Protection maximum_protection,
                                      std::shared_ptr<MemoryBacking> backing, std::uint64_t backing_offset);
    // The owner must keep at least size immutable bytes alive from contents.get().
    [[nodiscard]] VmResult map_private_file(std::uint64_t base, std::uint64_t size,
        Protection protection, Protection maximum_protection, std::shared_ptr<const std::byte> contents,
        std::shared_ptr<const PrivatePageFixups> fixups = {});
    // Atomically install a fully prepared, contiguous range. Replacement
    // preserves outside fragments and gives each new allocation a fresh ID.
    // On failure this address space and the prepared data remain unchanged.
    [[nodiscard]] VmResult install_range(std::uint64_t base, std::uint64_t size,
                                         GuestAddressSpace&& prepared, bool overwrite);
    [[nodiscard]] VmResult unmap(std::uint64_t base, std::uint64_t size);
    // Range removal for Darwin munmap: accepts page-aligned subranges,
    // splits surviving mappings, and treats holes as already unmapped.
    // Unlike unmap(), this is not an exact-mapping operation.
    [[nodiscard]] VmResult unmap_range(std::uint64_t base, std::uint64_t size);
    // Apply several page-aligned removals as one mapping-table transaction.
    // Holes are tolerated and overlapping ranges are coalesced.
    [[nodiscard]] VmResult unmap_ranges(
        std::span<const std::pair<std::uint64_t, std::uint64_t>> ranges);
    // Reclaim only if *every* page still belongs to the original map call.
    // Reject guest-replaced mappings without touching any of their pages.
    [[nodiscard]] VmResult unmap_allocation(
        std::uint64_t base, std::uint64_t size, std::uint64_t allocation_id);
    [[nodiscard]] std::optional<std::uint64_t> allocation_id_at(
        std::uint64_t address) const noexcept;
    void set_shared_cache_base(std::uint64_t address) noexcept;
    [[nodiscard]] std::optional<std::uint64_t> shared_cache_base() const noexcept;
    [[nodiscard]] std::shared_ptr<MemoryBacking> backing_at(std::uint64_t address) const noexcept;
    [[nodiscard]] VmResult protect(std::uint64_t base, std::uint64_t size, Protection protection);
    // Transactional subrange permissions for BSD mprotect; reject holes
    // or requests beyond the original mapping maximum before mutation.
    [[nodiscard]] VmResult protect_range(std::uint64_t base, std::uint64_t size,
                                          Protection protection, bool make_private = false);
    // Host-only tightening of maximum protection. Cannot grant new rights or
    // remove rights required by current protection. Transactional across
    // contiguous fragments; preserves original allocation IDs for reaping.
    [[nodiscard]] VmResult restrict_maximum_protection_range(
        std::uint64_t base, std::uint64_t size, Protection maximum_protection,
        bool clamp_current = false);

    // Host population path for loaders and file mappings. This ignores guest write permission
    // but still requires the complete destination range to already be mapped.
    [[nodiscard]] VmResult load_bytes(std::uint64_t address, std::span<const std::byte> bytes);

    [[nodiscard]] VmResult read(std::uint64_t address, std::span<std::byte> out) const;
    // Instruction fetch requires execute permission, not ordinary read permission.
    [[nodiscard]] VmResult fetch_code(std::uint64_t address, std::span<std::byte> out) const;
    [[nodiscard]] VmResult write(std::uint64_t address, std::span<const std::byte> bytes);
    // Side-effect-free permission and range check for kernel-style guest copyout.
    [[nodiscard]] VmResult probe_write(std::uint64_t address, std::size_t size) const;
    // Mapping coverage only: PROT_NONE and pages past EOF are still mapped.
    [[nodiscard]] VmResult probe_mapped(std::uint64_t address, std::uint64_t size) const noexcept;
    [[nodiscard]] VmResult sync_range(std::uint64_t base, std::uint64_t size, bool synchronous, bool invalidate);
    // Advice preserves mappings and ownership. Destructive operations preflight
    // the full range; only anonymous local pages can be reclaimed or zeroed.
    [[nodiscard]] VmResult advise_range(std::uint64_t base, std::uint64_t size, MemoryAdvice advice);
    [[nodiscard]] VmResult mark_purgeable(std::uint64_t base) noexcept;
    [[nodiscard]] VmResult purgeable_control(std::uint64_t address, std::optional<PurgeableObject> requested,
                                              PurgeableState& previous) noexcept;
    void purge_volatile_memory() noexcept;
    // Observes modeled residency without faulting pages in or reading backing.
    [[nodiscard]] PageStatus page_status(std::uint64_t address) const noexcept;

    [[nodiscard]] std::vector<Mapping> mappings() const;
    [[nodiscard]] std::size_t resident_page_count() const noexcept { return pages_.size(); }
    // Guest accounting covers materialized local pages, including private
    // snapshots. Unfaulted file views and host-owned backings are external.
    [[nodiscard]] std::uint64_t resident_bytes() const noexcept { return pages_.size() * kPageSize; }
    [[nodiscard]] std::uint64_t peak_resident_bytes() const noexcept { return peak_pages_ * kPageSize; }
    [[nodiscard]] std::uint64_t resident_bytes_in(const Mapping& mapping) const noexcept;
    [[nodiscard]] std::uint64_t volatile_page_count() const noexcept;
    [[nodiscard]] const VmPageEvents& page_events() const noexcept { return page_events_; }
    [[nodiscard]] std::uint64_t virtual_bytes() const noexcept;
    [[nodiscard]] std::size_t region_count() const noexcept { return mappings_.size(); }
    // Host diagnostic: resident pages whose bytes are shared until the next write.
    [[nodiscard]] std::size_t shared_resident_page_count() const noexcept;

    // Monotonic code-invalidation epoch for translating execution backends.
    // It advances whenever a successful operation may change what an
    // instruction fetch observes: creating an executable mapping, removing or
    // re-protecting a range that was or becomes executable, and loader or
    // guest stores that touch currently executable bytes. A backend that
    // caches translated code must discard it when this value differs from the
    // one it translated against. Reads, fetches, failed operations, and
    // traffic confined to non-executable memory never advance it, so ordinary
    // data mmap/munmap/mprotect keeps translated code warm.
    [[nodiscard]] std::uint64_t code_generation() const noexcept {
        return code_generation_;
    }

    // Fork shares private page bytes until a write, with independent page
    // status and mappings. Live MAP_SHARED backings stay shared across writes.
    [[nodiscard]] GuestAddressSpace clone() const;

private:
    using PageBytes = std::array<std::byte, kPageSize>;
    struct Page {
        std::shared_ptr<PageBytes> bytes;
        mutable bool referenced{};
        bool modified{};
    };

    // Check every contiguous fragment before a guest operation; protection
    // splits do not turn neighboring virtual pages into holes.
    [[nodiscard]] VmResult validate_range(std::uint64_t address, std::uint64_t size,
                                          Protection required, bool write_backing = false) const noexcept;
    // True when any currently mapped byte of the range is executable. Holes
    // are skipped; callers perform their own coverage validation.
    [[nodiscard]] bool range_has_execute(std::uint64_t address,
                                         std::uint64_t size) const noexcept;
    void advance_code_generation() noexcept { ++code_generation_; }
    [[nodiscard]] Mapping* find_exact_mapping(std::uint64_t base, std::uint64_t size);
    [[nodiscard]] VmResult copy_out(std::uint64_t address, std::span<std::byte> out) const;
    [[nodiscard]] VmResult copy_into(std::uint64_t address, std::span<const std::byte> bytes, bool guest_write);
    [[nodiscard]] VmResult populate_page(std::uint64_t base, const Mapping& mapping, bool full_page, Page*& page) const;
    void discard_purgeable_pages(std::optional<std::uint64_t> allocation_id) noexcept;

    std::map<std::uint64_t, Mapping> mappings_;
    std::uint64_t next_allocation_id_{1};
    std::uint64_t shared_cache_address_{};
    std::optional<std::uint64_t> shared_cache_allocation_{};
    std::uint64_t code_generation_{0};
    // Reading a private file can fault in a clean, relocated page without
    // changing the logical contents or permissions of the address space.
    mutable std::unordered_map<std::uint64_t, Page> pages_;
    mutable std::size_t peak_pages_{};
    mutable VmPageEvents page_events_{};
};

[[nodiscard]] std::string_view vm_error_name(VmError error) noexcept;

} // namespace macosarm
