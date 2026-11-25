#include "macosarm/address_space.hpp"

#include <algorithm>
#include <limits>
#include <new>

namespace macosarm {
namespace {

[[nodiscard]] bool range_overflows(std::uint64_t base, std::uint64_t size) noexcept {
    return size > std::numeric_limits<std::uint64_t>::max() - base;
}

[[nodiscard]] std::uint64_t page_base(std::uint64_t address) noexcept {
    return address & ~(GuestAddressSpace::kPageSize - 1);
}

[[nodiscard]] Mapping slice_mapping(const Mapping& mapping, std::uint64_t base, std::uint64_t size) {
    auto result = mapping;
    result.base = base;
    result.size = size;
    if (result.backing) result.backing_offset += base - mapping.base;
    return result;
}

} // namespace

VmResult GuestAddressSpace::map(std::uint64_t base, std::uint64_t size, Protection protection) {
    return map(base, size, protection, protection);
}

VmResult GuestAddressSpace::map(std::uint64_t base, std::uint64_t size,
                                 Protection protection, Protection maximum_protection) {
    return map(base, size, protection, maximum_protection, true);
}

VmResult GuestAddressSpace::map(std::uint64_t base, std::uint64_t size,
                                 Protection protection, Protection maximum_protection, bool backing_available,
                                 MappingSource source) {
    if (size == 0) {
        return {VmError::zero_size};
    }
    if ((base % kPageSize) != 0 || (size % kPageSize) != 0) {
        return {VmError::unaligned};
    }
    if (range_overflows(base, size)) {
        return {VmError::address_overflow};
    }

    const std::uint64_t end = base + size;
    auto next = mappings_.lower_bound(base);
    if (next != mappings_.end() && next->second.base < end) {
        return {VmError::overlap};
    }
    if (next != mappings_.begin()) {
        const auto previous = std::prev(next);
        if (previous->second.base + previous->second.size > base) {
            return {VmError::overlap};
        }
    }

    if (!has_protection(maximum_protection, protection)) {
        return {VmError::protection};
    }
    if (next_allocation_id_ == std::numeric_limits<std::uint64_t>::max()) {
        return {VmError::resource_exhausted};
    }
    mappings_.emplace(base, Mapping{
        base, size, protection, maximum_protection, next_allocation_id_, backing_available, {}, 0, source});
    ++next_allocation_id_;
    // A backend may still hold a cached fault translation for an address that
    // was previously unmapped or non-executable; new code must be refetched.
    if (has_protection(protection, Protection::execute)) {
        advance_code_generation();
    }
    return {};
}

VmResult GuestAddressSpace::map_backed(
    std::uint64_t base, std::uint64_t size, Protection protection, Protection maximum_protection,
    std::shared_ptr<MemoryBacking> backing, std::uint64_t backing_offset) {
    if (!backing) return {VmError::backing_unavailable};
    if (backing_offset % kPageSize != 0) return {VmError::unaligned};
    if (range_overflows(backing_offset, size)) return {VmError::address_overflow};
    if (has_protection(maximum_protection, Protection::execute)) return {VmError::protection};
    const auto result = map(base, size, protection, maximum_protection);
    if (!result) return result;
    auto& mapping = mappings_.at(base);
    mapping.backing = std::move(backing);
    mapping.backing_offset = backing_offset;
    return {};
}

VmResult GuestAddressSpace::install_range(
    std::uint64_t base, std::uint64_t size, GuestAddressSpace&& prepared, bool overwrite) {
    if (size == 0) return {VmError::zero_size};
    if ((base % kPageSize) != 0 || (size % kPageSize) != 0) return {VmError::unaligned};
    if (range_overflows(base, size)) return {VmError::address_overflow};
    if (&prepared == this || prepared.mappings_.empty()) return {VmError::not_exact_mapping};
    const auto end = base + size;
    auto cursor = base;
    for (const auto& [key, mapping] : prepared.mappings_) {
        if (key != cursor || mapping.size > end - cursor) return {VmError::not_exact_mapping};
        cursor += mapping.size;
    }
    if (cursor != end) return {VmError::not_exact_mapping};
    for (const auto& [address, page] : prepared.pages_) {
        static_cast<void>(page);
        if (address < base || address >= end) return {VmError::not_exact_mapping};
    }
    if (!overwrite) {
        for (const auto& [key, mapping] : mappings_) {
            static_cast<void>(key);
            if (mapping.base < end && base < mapping.base + mapping.size) return {VmError::overlap};
        }
    }
    try {
        auto updated = mappings_;
        for (const auto& [key, mapping] : mappings_) {
            const auto last = mapping.base + mapping.size;
            if (last <= base || mapping.base >= end) continue;
            updated.erase(key);
            if (mapping.base < base) {
                const auto left = slice_mapping(mapping, mapping.base, base - mapping.base);
                updated.emplace(left.base, left);
            }
            if (last > end) {
                const auto right = slice_mapping(mapping, end, last - end);
                updated.emplace(right.base, right);
            }
        }
        std::map<std::uint64_t, std::uint64_t> identities;
        auto next_id = next_allocation_id_;
        for (const auto& [key, mapping] : prepared.mappings_) {
            auto identity = identities.find(mapping.allocation_id);
            if (identity == identities.end()) {
                if (next_id == std::numeric_limits<std::uint64_t>::max()) return {VmError::resource_exhausted};
                identity = identities.emplace(mapping.allocation_id, next_id++).first;
            }
            auto installed = mapping;
            installed.allocation_id = identity->second;
            updated.emplace(key, installed);
        }
        if (prepared.pages_.size() > pages_.max_size() - pages_.size()) return {VmError::resource_exhausted};
        // All potentially allocating work precedes publication. Reserved
        // buckets and transferred nodes make the page commit allocation-free.
        pages_.reserve(pages_.size() + prepared.pages_.size());
        const bool changed_code = range_has_execute(base, size) || prepared.range_has_execute(base, size);
        for (auto it = pages_.begin(); it != pages_.end();) {
            if (it->first >= base && it->first < end) it = pages_.erase(it);
            else ++it;
        }
        while (!prepared.pages_.empty()) {
            pages_.insert(prepared.pages_.extract(prepared.pages_.begin()));
        }
        mappings_.swap(updated);
        next_allocation_id_ = next_id;
        prepared.mappings_.clear();
        if (changed_code) advance_code_generation();
        return {};
    } catch (const std::bad_alloc&) {
        return {VmError::resource_exhausted};
    }
}

VmResult GuestAddressSpace::unmap(std::uint64_t base, std::uint64_t size) {
    Mapping* mapping = find_exact_mapping(base, size);
    if (mapping == nullptr) {
        return {VmError::not_exact_mapping};
    }
    // Nothing after this point can fail, so invalidating first is safe.
    if (has_protection(mapping->protection, Protection::execute)) {
        advance_code_generation();
    }

    const std::uint64_t end = base + size;
    for (auto it = pages_.begin(); it != pages_.end();) {
        if (it->first >= base && it->first < end) {
            it = pages_.erase(it);
        } else {
            ++it;
        }
    }
    mappings_.erase(base);
    return {};
}

VmResult GuestAddressSpace::unmap_range(std::uint64_t base, std::uint64_t size) {
    // Validate the entire range before changing any mappings or resident
    // pages. BSD munmap performs page rounding before reaching this API.
    if (size == 0) {
        return {VmError::zero_size};
    }
    if ((base % kPageSize) != 0 || (size % kPageSize) != 0) {
        return {VmError::unaligned};
    }
    if (range_overflows(base, size)) {
        return {VmError::address_overflow};
    }

    const std::uint64_t end = base + size;
    // Validation is complete. Drop translated code before any executable
    // byte disappears; holes and purely data ranges keep the cache warm.
    // unmap_allocation() funnels through here and inherits this behavior.
    if (range_has_execute(base, size)) {
        advance_code_generation();
    }
    auto it = mappings_.lower_bound(base);
    if (it != mappings_.begin()) {
        --it; // The preceding mapping can straddle the removal start.
    }

    while (it != mappings_.end() && it->second.base < end) {
        const Mapping current = it->second;
        const std::uint64_t current_end = current.base + current.size;
        if (current_end <= base) {
            ++it;
            continue;
        }

        // map::erase invalidates only the erased iterator. Untouched left and
        // right fragments retain their existing protection and resident data.
        it = mappings_.erase(it);
        if (current.base < base) {
            mappings_.emplace(
                current.base,
                slice_mapping(current, current.base, base - current.base));
        }
        if (current_end > end) {
            mappings_.emplace(
                end,
                slice_mapping(current, end, current_end - end));
            break;
        }
    }

    for (auto page = pages_.begin(); page != pages_.end();) {
        if (page->first >= base && page->first < end) {
            page = pages_.erase(page);
        } else {
            ++page;
        }
    }
    // vm_map_remove(..., VM_MAP_REMOVE_NO_FLAGS) tolerates holes.
    return {};
}

std::optional<std::uint64_t> GuestAddressSpace::allocation_id_at(
    std::uint64_t address) const noexcept {
    auto it = mappings_.upper_bound(address);
    if (it == mappings_.begin()) return std::nullopt;
    --it;
    if (address >= it->second.base + it->second.size) return std::nullopt;
    return it->second.allocation_id;
}

std::shared_ptr<MemoryBacking> GuestAddressSpace::backing_at(std::uint64_t address) const noexcept {
    auto it = mappings_.upper_bound(address);
    if (it == mappings_.begin()) return {};
    --it;
    if (address >= it->second.base + it->second.size) return {};
    return it->second.backing;
}

VmResult GuestAddressSpace::unmap_allocation(
    std::uint64_t base, std::uint64_t size, std::uint64_t allocation_id) {
    if (size == 0) return {VmError::zero_size};
    if ((base % kPageSize) != 0 || (size % kPageSize) != 0) {
        return {VmError::unaligned};
    }
    if (range_overflows(base, size)) return {VmError::address_overflow};
    if (allocation_id == 0) return {VmError::not_exact_mapping};

    const std::uint64_t end = base + size;
    std::uint64_t cursor = base;
    auto it = mappings_.upper_bound(base);
    if (it != mappings_.begin()) --it;
    while (cursor < end) {
        while (it != mappings_.end() &&
               it->second.base + it->second.size <= cursor) ++it;
        if (it == mappings_.end() || it->second.base > cursor ||
            it->second.allocation_id != allocation_id) {
            return {VmError::not_exact_mapping};
        }
        cursor = std::min(end, it->second.base + it->second.size);
        ++it;
    }
    return unmap_range(base, size);
}

VmResult GuestAddressSpace::protect(std::uint64_t base, std::uint64_t size, Protection protection) {
    Mapping* mapping = find_exact_mapping(base, size);
    if (mapping == nullptr) {
        return {VmError::not_exact_mapping};
    }
    // The exact-map API also serves trusted callers and historically permits
    // broader protection changes. Preserve this legacy Mach contract, but
    // never let that path restore a sealed max-NONE guard page.
    // Guest BSD mprotect uses protect_range(), which enforces all max rights.
    if (mapping->maximum_protection == Protection::none &&
        protection != Protection::none) {
        return {VmError::protection};
    }
    if (mapping->backing && !has_protection(mapping->maximum_protection, protection)) return {VmError::protection};
    // Validation is complete. Gaining or losing execute rights changes what
    // an instruction fetch observes, so translated code must be refetched.
    if (has_protection(mapping->protection, Protection::execute) ||
        has_protection(protection, Protection::execute)) {
        advance_code_generation();
    }
    mapping->protection = protection;
    return {};
}

VmResult GuestAddressSpace::protect_range(
    std::uint64_t base, std::uint64_t size, Protection protection) {

    if (size == 0) {
        return {VmError::zero_size};
    }
    if ((base % kPageSize) != 0 || (size % kPageSize) != 0) {
        return {VmError::unaligned};
    }
    if (range_overflows(base, size)) {
        return {VmError::address_overflow};
    }
    const std::uint64_t end = base + size;

    // Validate complete coverage and maximum rights before changing any
    // existing mappings or resident guest pages. This includes gaps between
    // individually mapped regions.
    std::uint64_t cursor = base;
    auto it = mappings_.upper_bound(base);
    if (it != mappings_.begin()) {
        --it;
    }
    while (cursor < end) {
        while (it != mappings_.end() &&
               it->second.base + it->second.size <= cursor) {
            ++it;
        }
        if (it == mappings_.end() || it->second.base > cursor) {
            return {VmError::unmapped};
        }
        if (!has_protection(it->second.maximum_protection, protection)) {
            return {VmError::protection};
        }
        cursor = std::min(end, it->second.base + it->second.size);
        ++it;
    }

    // Decide invalidation against the pre-change protections: the range can
    // lose execute rights (current state) or gain them (requested state).
    const bool touches_code = has_protection(protection, Protection::execute) ||
                              range_has_execute(base, size);

    // Copy/split into a temporary map, then publish atomically: even an
    // allocation exception cannot leave partially changed VM protections.
    auto updated = mappings_;
    for (const auto& [key, mapping] : mappings_) {
        const std::uint64_t mapping_end = mapping.base + mapping.size;
        if (mapping_end <= base || mapping.base >= end) {
            continue;
        }
        const std::uint64_t change_start = std::max(base, mapping.base);
        const std::uint64_t change_end = std::min(end, mapping_end);
        updated.erase(key);
        if (mapping.base < change_start) {
            updated.emplace(mapping.base, slice_mapping(mapping, mapping.base, change_start - mapping.base));
        }
        auto changed = slice_mapping(mapping, change_start, change_end - change_start);
        changed.protection = protection;
        updated.emplace(change_start, std::move(changed));
        if (change_end < mapping_end) {
            updated.emplace(change_end, slice_mapping(mapping, change_end, mapping_end - change_end));
        }
    }
    mappings_.swap(updated);
    // Advance only after the noexcept publish, so a throwing copy leaves both
    // the protections and the code epoch untouched.
    if (touches_code) {
        advance_code_generation();
    }
    return {};
}


VmResult GuestAddressSpace::restrict_maximum_protection_range(
    std::uint64_t base, std::uint64_t size, Protection maximum_protection) {
    if (size == 0) return {VmError::zero_size};
    if ((base % kPageSize) != 0 || (size % kPageSize) != 0) {
        return {VmError::unaligned};
    }
    if (range_overflows(base, size)) return {VmError::address_overflow};

    // Reject holes, rights escalation, and restrictions that would revoke
    // currently active rights before making any mapping changes.
    const std::uint64_t end = base + size;
    std::uint64_t cursor = base;
    auto it = mappings_.upper_bound(base);
    if (it != mappings_.begin()) --it;
    while (cursor < end) {
        while (it != mappings_.end() &&
               it->second.base + it->second.size <= cursor) ++it;
        if (it == mappings_.end() || it->second.base > cursor) {
            return {VmError::unmapped};
        }
        if (!has_protection(it->second.maximum_protection, maximum_protection) ||
            !has_protection(maximum_protection, it->second.protection)) {
            return {VmError::protection};
        }
        cursor = std::min(end, it->second.base + it->second.size);
        ++it;
    }

    auto updated = mappings_;
    for (const auto& [key, mapping] : mappings_) {
        const std::uint64_t mapping_end = mapping.base + mapping.size;
        if (mapping_end <= base || mapping.base >= end) continue;
        const std::uint64_t first = std::max(base, mapping.base);
        const std::uint64_t last = std::min(end, mapping_end);
        updated.erase(key);
        if (mapping.base < first) {
            updated.emplace(mapping.base, slice_mapping(mapping, mapping.base, first - mapping.base));
        }
        auto changed = slice_mapping(mapping, first, last - first);
        changed.maximum_protection = maximum_protection;
        updated.emplace(first, std::move(changed));
        if (last < mapping_end) {
            updated.emplace(last, slice_mapping(mapping, last, mapping_end - last));
        }
    }
    mappings_.swap(updated);
    return {};
}

VmResult GuestAddressSpace::load_bytes(std::uint64_t address, std::span<const std::byte> bytes) {
    if (bytes.empty()) {
        return {};
    }
    const VmResult validation = validate_range(address, bytes.size(), Protection::none, true);
    if (!validation) {
        return validation;
    }
    // Validation is complete. Advance before copying: copy_into() can throw
    // after storing a prefix, and a spurious epoch bump only forces a retranslate.
    if (range_has_execute(address, bytes.size())) {
        advance_code_generation();
    }
    return copy_into(address, bytes, false);
}

VmResult GuestAddressSpace::read(std::uint64_t address, std::span<std::byte> out) const {
    if (out.empty()) {
        return {};
    }
    const VmResult validation = validate_range(address, out.size(), Protection::read);
    if (!validation) {
        return validation;
    }
    return copy_out(address, out);
}

VmResult GuestAddressSpace::fetch_code(std::uint64_t address, std::span<std::byte> out) const {
    if (out.empty()) {
        return {};
    }
    const VmResult validation = validate_range(address, out.size(), Protection::execute);
    if (!validation) {
        return validation;
    }
    return copy_out(address, out);
}

VmResult GuestAddressSpace::write(std::uint64_t address, std::span<const std::byte> bytes) {
    if (bytes.empty()) {
        return {};
    }
    const VmResult validation = validate_range(address, bytes.size(), Protection::write);
    if (!validation) {
        return validation;
    }
    // Validation is complete. Advance before copying: copy_into() can throw
    // after storing a prefix, and a spurious epoch bump only forces a retranslate.
    if (range_has_execute(address, bytes.size())) {
        advance_code_generation();
    }
    return copy_into(address, bytes, true);
}

VmResult GuestAddressSpace::probe_write(std::uint64_t address, std::size_t size) const {
    if (size == 0) {
        return {};
    }
    return validate_range(address, size, Protection::write);
}

VmResult GuestAddressSpace::probe_mapped(std::uint64_t address, std::uint64_t size) const noexcept {
    if (size == 0) return {};
    if (range_overflows(address, size)) return {VmError::address_overflow};
    const auto end = address + size;
    auto cursor = address;
    auto it = mappings_.upper_bound(address);
    if (it != mappings_.begin()) --it;
    while (cursor < end) {
        while (it != mappings_.end() && it->second.base + it->second.size <= cursor) ++it;
        if (it == mappings_.end() || it->second.base > cursor) return {VmError::unmapped};
        cursor = std::min(end, it->second.base + it->second.size);
        ++it;
    }
    return {};
}

VmResult GuestAddressSpace::sync_range(
    std::uint64_t base, std::uint64_t size, bool synchronous, bool invalidate) {
    if (size == 0) return {VmError::zero_size};
    if (base % kPageSize != 0 || size % kPageSize != 0) return {VmError::unaligned};
    const auto covered = probe_mapped(base, size);
    if (!covered) return covered;
    const auto end = base + size;
    auto it = mappings_.upper_bound(base);
    if (it != mappings_.begin()) --it;
    for (; it != mappings_.end() && it->second.base < end; ++it) {
        const auto& mapping = it->second;
        if (mapping.base + mapping.size <= base || !mapping.backing) continue;
        const auto first = std::max(base, mapping.base);
        const auto last = std::min(end, mapping.base + mapping.size);
        const auto result = mapping.backing->sync(mapping.backing_offset + first - mapping.base,
                                                  last - first, synchronous, invalidate);
        if (!result) return result;
    }
    return {};
}

VmResult GuestAddressSpace::advise_range(std::uint64_t base, std::uint64_t size, MemoryAdvice advice) {
    if (size == 0) return {};
    if (base % kPageSize != 0 || size % kPageSize != 0) return {VmError::unaligned};
    const auto covered = probe_mapped(base, size);
    if (!covered) return covered;
    const auto end = base + size;
    for (const auto& [key, mapping] : mappings_) {
        static_cast<void>(key);
        if (mapping.base >= end || mapping.base + mapping.size <= base) continue;
        if ((advice == MemoryAdvice::reusable || advice == MemoryAdvice::zero) &&
            !has_protection(mapping.protection, Protection::write)) return {VmError::protection};
        if (advice == MemoryAdvice::zero) {
            if (has_protection(mapping.protection, Protection::execute) || mapping.backing) return {VmError::protection};
            if (mapping.source == MappingSource::file_snapshot) return {VmError::not_supported};
        }
    }

    if (advice == MemoryAdvice::normal || advice == MemoryAdvice::random || advice == MemoryAdvice::sequential) {
        const auto pattern = advice == MemoryAdvice::normal ? AccessPattern::normal :
                             advice == MemoryAdvice::random ? AccessPattern::random : AccessPattern::sequential;
        auto updated = mappings_;
        for (const auto& [key, mapping] : mappings_) {
            const auto last = mapping.base + mapping.size;
            if (last <= base || mapping.base >= end) continue;
            const auto first = std::max(base, mapping.base), finish = std::min(end, last);
            updated.erase(key);
            if (mapping.base < first) updated.emplace(mapping.base, slice_mapping(mapping, mapping.base, first - mapping.base));
            auto changed = slice_mapping(mapping, first, finish - first);
            changed.access_pattern = pattern;
            updated.emplace(first, std::move(changed));
            if (finish < last) updated.emplace(finish, slice_mapping(mapping, finish, last - finish));
        }
        mappings_.swap(updated);
        return {};
    }
    // WILLNEED is non-binding; local snapshots are already populated and live
    // file views have no guest page cache. REUSE/CAN_REUSE validate coverage;
    // this model eagerly reclaims reusable pages and has no malloc VM tags.
    if (advice == MemoryAdvice::will_need || advice == MemoryAdvice::reuse || advice == MemoryAdvice::can_reuse) return {};

    bool changed_code = false;
    for (auto it = pages_.begin(); it != pages_.end();) {
        if (it->first < base || it->first >= end) { ++it; continue; }
        const auto mapped = std::prev(mappings_.upper_bound(it->first));
        const auto& mapping = mapped->second;
        if (advice == MemoryAdvice::dont_need) {
            it->second->referenced = false;
        } else if (advice == MemoryAdvice::zero) {
            it->second->bytes.fill(std::byte{0});
            it->second->modified = true;
        } else if ((advice == MemoryAdvice::free || advice == MemoryAdvice::reusable) &&
                   !mapping.backing && mapping.source == MappingSource::anonymous) {
            changed_code |= has_protection(mapping.protection, Protection::execute);
            it = pages_.erase(it);
            continue;
        }
        ++it;
    }
    if (changed_code) advance_code_generation();
    return {};
}

PageStatus GuestAddressSpace::page_status(std::uint64_t address) const noexcept {
    auto mapped = mappings_.upper_bound(address);
    if (mapped == mappings_.begin()) return {};
    --mapped;
    if (address >= mapped->second.base + mapped->second.size) return {};
    if (mapped->second.backing) return {false, false, false, false, true};
    const auto page = pages_.find(page_base(address));
    if (page == pages_.end()) return {};
    return {true, page->second->referenced, page->second->modified,
            mapped->second.source == MappingSource::file_snapshot, false};
}

std::vector<Mapping> GuestAddressSpace::mappings() const {
    std::vector<Mapping> result;
    result.reserve(mappings_.size());
    for (const auto& [base, mapping] : mappings_) {
        (void)base;
        result.push_back(mapping);
    }
    return result;
}

VmResult GuestAddressSpace::validate_range(
    std::uint64_t address, std::uint64_t size, Protection required, bool write_backing) const noexcept {
    if (size == 0) {
        return {};
    }
    if (range_overflows(address, size)) {
        return {VmError::unmapped};
    }

    const std::uint64_t end = address + size;
    std::uint64_t cursor = address;
    auto it = mappings_.upper_bound(address);
    if (it != mappings_.begin()) {
        --it;
    }

    // A contiguous VM span may contain several mapping records after a
    // page-granular mprotect or an adjacent independent map. Validate the
    // entire span before copying any data, including mixed-rights pages.
    while (cursor < end) {
        while (it != mappings_.end() &&
               it->second.base + it->second.size <= cursor) {
            ++it;
        }
        if (it == mappings_.end() || it->second.base > cursor) {
            return {VmError::unmapped};
        }
        if (!has_protection(it->second.protection, required)) {
            return {VmError::protection};
        }
        if (!it->second.backing_available) return {VmError::backing_unavailable};
        const auto last = std::min(end, it->second.base + it->second.size);
        if (it->second.backing) {
            const auto result = it->second.backing->probe(
                it->second.backing_offset + cursor - it->second.base, last - cursor,
                write_backing || has_protection(required, Protection::write));
            if (!result) return result;
        }
        cursor = last;
        ++it;
    }
    return {};
}

bool GuestAddressSpace::range_has_execute(
    std::uint64_t address, std::uint64_t size) const noexcept {
    if (size == 0) {
        return false;
    }
    // Clamp instead of wrapping so an oversized length still inspects only
    // mappings that actually exist above the start address.
    const std::uint64_t end = range_overflows(address, size)
        ? std::numeric_limits<std::uint64_t>::max()
        : address + size;
    auto it = mappings_.upper_bound(address);
    if (it != mappings_.begin()) {
        --it; // The preceding mapping can straddle the range start.
    }
    for (; it != mappings_.end() && it->second.base < end; ++it) {
        if (it->second.base + it->second.size <= address) {
            continue;
        }
        if (has_protection(it->second.protection, Protection::execute)) {
            return true;
        }
    }
    return false;
}

Mapping* GuestAddressSpace::find_exact_mapping(std::uint64_t base, std::uint64_t size) {
    const auto it = mappings_.find(base);
    if (it == mappings_.end() || it->second.size != size) {
        return nullptr;
    }
    return &it->second;
}

VmResult GuestAddressSpace::copy_out(std::uint64_t address, std::span<std::byte> out) const {
    std::size_t copied = 0;
    while (copied < out.size()) {
        const std::uint64_t current = address + copied;
        const std::uint64_t current_page = page_base(current);
        const std::size_t page_offset = static_cast<std::size_t>(current - current_page);
        const std::size_t chunk = std::min<std::size_t>(kPageSize - page_offset, out.size() - copied);

        auto mapped = mappings_.upper_bound(current);
        if (mapped == mappings_.begin()) return {VmError::unmapped};
        --mapped;
        if (mapped->second.backing) {
            const auto result = mapped->second.backing->read(
                mapped->second.backing_offset + current - mapped->second.base, out.subspan(copied, chunk));
            if (!result) return result;
        } else {
            const auto page = pages_.find(current_page);
            if (page == pages_.end()) std::fill_n(out.data() + copied, chunk, std::byte{0});
            else {
                std::copy_n(page->second->bytes.data() + page_offset, chunk, out.data() + copied);
                page->second->referenced = true;
            }
        }
        copied += chunk;
    }
    return {};
}

VmResult GuestAddressSpace::copy_into(std::uint64_t address, std::span<const std::byte> bytes, bool guest_write) {
    std::size_t copied = 0;
    while (copied < bytes.size()) {
        const std::uint64_t current = address + copied;
        const std::uint64_t current_page = page_base(current);
        const std::size_t page_offset = static_cast<std::size_t>(current - current_page);
        const std::size_t chunk = std::min<std::size_t>(kPageSize - page_offset, bytes.size() - copied);

        auto mapped = mappings_.upper_bound(current);
        if (mapped == mappings_.begin()) return {VmError::unmapped};
        --mapped;
        if (mapped->second.backing) {
            const auto result = mapped->second.backing->write(
                mapped->second.backing_offset + current - mapped->second.base, bytes.subspan(copied, chunk));
            if (!result) return result;
        } else {
            Page& page = page_for_write(current_page);
            std::copy_n(bytes.data() + copied, chunk, page.bytes.data() + page_offset);
            if (guest_write) page.referenced = page.modified = true;
        }
        copied += chunk;
    }
    return {};
}

GuestAddressSpace::Page& GuestAddressSpace::page_for_write(std::uint64_t base) {
    const auto found = pages_.find(base);
    if (found != pages_.end()) return *found->second;
    // Allocate before publishing: an allocation failure must not leave a null
    // resident-page entry that a later write or residency query could observe.
    auto page = std::make_unique<Page>();
    return *pages_.emplace(base, std::move(page)).first->second;
}

std::string_view vm_error_name(VmError error) noexcept {
    switch (error) {
    case VmError::none: return "none";
    case VmError::zero_size: return "zero_size";
    case VmError::unaligned: return "unaligned";
    case VmError::address_overflow: return "address_overflow";
    case VmError::overlap: return "overlap";
    case VmError::unmapped: return "unmapped";
    case VmError::protection: return "protection";
    case VmError::not_exact_mapping: return "not_exact_mapping";
    case VmError::resource_exhausted: return "resource_exhausted";
    case VmError::backing_unavailable: return "backing_unavailable";
    case VmError::not_supported: return "not_supported";
    }
    return "unknown";
}

} // namespace macosarm
