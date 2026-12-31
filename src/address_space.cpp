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
    if (mapping.private_file) {
        result.private_file = std::shared_ptr<const std::byte>(mapping.private_file,
                                                             mapping.private_file.get() + (base - mapping.base));
    }
    return result;
}

} // namespace

void GuestAddressSpace::set_shared_cache_base(std::uint64_t address) noexcept {
    shared_cache_address_ = address;
    shared_cache_allocation_ = allocation_id_at(address);
}

std::optional<std::uint64_t> GuestAddressSpace::shared_cache_base() const noexcept {
    if (!shared_cache_allocation_ || allocation_id_at(shared_cache_address_) != shared_cache_allocation_) {
        return std::nullopt;
    }
    return shared_cache_address_;
}

std::optional<std::uint64_t> GuestAddressSpace::find_free_range(
    std::uint64_t minimum, std::uint64_t size, std::uint64_t alignment) const noexcept {
    if (size == 0 || size % kPageSize != 0 || minimum % kPageSize != 0 ||
        alignment < kPageSize || (alignment & (alignment - 1)) != 0) return std::nullopt;
    const auto mask = alignment - 1;
    const auto align = [mask](std::uint64_t address) -> std::optional<std::uint64_t> {
        if (range_overflows(address, mask)) return std::nullopt;
        return (address + mask) & ~mask;
    };
    auto candidate = align(minimum);
    for (const auto& [base, mapping] : mappings_) {
        if (!candidate) return std::nullopt;
        if (base > *candidate && size <= base - *candidate) return candidate;
        if (base + mapping.size > *candidate) candidate = align(base + mapping.size);
    }
    return candidate && !range_overflows(*candidate, size) ? candidate : std::nullopt;
}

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

VmResult GuestAddressSpace::map_private_file(std::uint64_t base, std::uint64_t size,
    Protection protection, Protection maximum_protection, std::shared_ptr<const std::byte> contents,
    std::shared_ptr<const PrivatePageFixups> fixups) {
    if (!contents || size > std::numeric_limits<std::size_t>::max()) return {VmError::backing_unavailable};
    // Executable views may be aliased directly by Mach text remapping.
    if (fixups && has_protection(maximum_protection, Protection::execute)) return {VmError::protection};
    const auto result = map(base, size, protection, maximum_protection, true, MappingSource::file_snapshot);
    if (result) {
        auto& mapping = mappings_.at(base);
        mapping.private_file = std::move(contents);
        mapping.private_fixups = std::move(fixups);
    }
    return result;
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
        if (overwrite) {
            for (auto it = pages_.begin(); it != pages_.end();) {
                if (it->first >= base && it->first < end) it = pages_.erase(it);
                else ++it;
            }
        }
        while (!prepared.pages_.empty()) {
            pages_.insert(prepared.pages_.extract(prepared.pages_.begin()));
        }
        peak_pages_ = std::max(peak_pages_, pages_.size());
        mappings_.swap(updated);
        next_allocation_id_ = next_id;
        // Publish staging activity exactly once, only after the mapping commit.
        page_events_.zero_fills += prepared.page_events_.zero_fills;
        page_events_.cow_faults += prepared.page_events_.cow_faults;
        prepared.page_events_ = {};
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

    const std::pair range{base, size};
    return unmap_ranges(std::span<const std::pair<std::uint64_t, std::uint64_t>>{&range, 1});
}

VmResult GuestAddressSpace::unmap_ranges(
    std::span<const std::pair<std::uint64_t, std::uint64_t>> ranges) {
    try {
        std::vector<std::pair<std::uint64_t, std::uint64_t>> normalized;
        normalized.reserve(ranges.size());
        for (const auto& [base, size] : ranges) {
            if (size == 0) continue;
            if ((base % kPageSize) != 0 || (size % kPageSize) != 0) return {VmError::unaligned};
            if (range_overflows(base, size)) return {VmError::address_overflow};
            normalized.emplace_back(base, base + size);
        }
        std::sort(normalized.begin(), normalized.end());
        std::size_t count = 0;
        for (const auto& range : normalized) {
            if (count != 0 && range.first <= normalized[count - 1].second) {
                normalized[count - 1].second = std::max(normalized[count - 1].second, range.second);
            } else {
                normalized[count++] = range;
            }
        }
        normalized.resize(count);

        bool invalidates_code = false;
        for (const auto& [base, end] : normalized) {
            invalidates_code |= range_has_execute(base, end - base);
        }

        auto updated = mappings_;
        for (const auto& [base, end] : normalized) {
            auto it = updated.lower_bound(base);
            if (it != updated.begin()) --it;
            while (it != updated.end() && it->second.base < end) {
                const Mapping current = it->second;
                const std::uint64_t current_end = current.base + current.size;
                if (current_end <= base) {
                    ++it;
                    continue;
                }
                it = updated.erase(it);
                if (current.base < base) {
                    updated.emplace(current.base, slice_mapping(current, current.base, base - current.base));
                }
                if (current_end > end) {
                    updated.emplace(end, slice_mapping(current, end, current_end - end));
                    break;
                }
            }
        }
        mappings_.swap(updated);

        for (auto page = pages_.begin(); page != pages_.end();) {
            const auto next = std::upper_bound(normalized.begin(), normalized.end(), page->first,
                [](std::uint64_t address, const auto& range) { return address < range.first; });
            if (next != normalized.begin() && page->first < std::prev(next)->second) {
                page = pages_.erase(page);
            } else {
                ++page;
            }
        }
        if (invalidates_code) advance_code_generation();
        // vm_map_remove(..., VM_MAP_REMOVE_NO_FLAGS) tolerates holes.
        return {};
    } catch (const std::bad_alloc&) {
        return {VmError::resource_exhausted};
    }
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
    if ((mapping->backing || mapping->private_file) &&
        !has_protection(mapping->maximum_protection, protection)) return {VmError::protection};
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
    std::uint64_t base, std::uint64_t size, Protection protection, bool make_private) {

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
        auto maximum = it->second.maximum_protection;
        if (make_private) {
            // Immutable file views already copy on write. Live shared
            // backings would require a separate snapshot operation.
            if (maximum == Protection::none || it->second.backing) return {VmError::protection};
            maximum = maximum | Protection::write;
        }
        if (!has_protection(maximum, protection)) {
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
        if (make_private) changed.maximum_protection = changed.maximum_protection | Protection::write;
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
    std::uint64_t base, std::uint64_t size, Protection maximum_protection, bool clamp_current) {
    if (size == 0) return {VmError::zero_size};
    if ((base % kPageSize) != 0 || (size % kPageSize) != 0) {
        return {VmError::unaligned};
    }
    if (range_overflows(base, size)) return {VmError::address_overflow};

    // Reject holes, rights escalation, and (unless clamp_current is set, as in
    // Mach vm_protect set_maximum=TRUE) restrictions that revoke active rights.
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
            (!clamp_current && !has_protection(maximum_protection, it->second.protection))) {
            return {VmError::protection};
        }
        cursor = std::min(end, it->second.base + it->second.size);
        ++it;
    }

    bool code_changed = false;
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
        if (clamp_current) {
            const auto clamped = static_cast<Protection>(
                static_cast<std::uint8_t>(changed.protection) &
                static_cast<std::uint8_t>(maximum_protection));
            if (has_protection(changed.protection, Protection::execute) !=
                has_protection(clamped, Protection::execute)) {
                code_changed = true;
            }
            changed.protection = clamped;
        }
        updated.emplace(first, std::move(changed));
        if (last < mapping_end) {
            updated.emplace(last, slice_mapping(mapping, last, mapping_end - last));
        }
    }
    mappings_.swap(updated);
    if (code_changed) ++code_generation_;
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

    // Reserve one zero frame before changing any page. Shared frames must
    // remain intact in the other address spaces. Sparse pages stay sparse.
    std::shared_ptr<PageBytes> zero_frame;
    if (advice == MemoryAdvice::zero) {
        for (const auto& [address, page] : pages_) {
            if (address >= base && address < end && page.bytes.use_count() > 1) {
                try { zero_frame = std::make_shared<PageBytes>(); }
                catch (const std::bad_alloc&) { return {VmError::resource_exhausted}; }
                break;
            }
        }
    }
    bool changed_code = false;
    for (auto it = pages_.begin(); it != pages_.end();) {
        if (it->first < base || it->first >= end) { ++it; continue; }
        const auto mapped = std::prev(mappings_.upper_bound(it->first));
        const auto& mapping = mapped->second;
        if (advice == MemoryAdvice::dont_need) {
            it->second.referenced = false;
        } else if (advice == MemoryAdvice::zero) {
            if (it->second.bytes.use_count() > 1) it->second.bytes = zero_frame;
            else it->second.bytes->fill(std::byte{0});
            it->second.modified = true;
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

VmResult GuestAddressSpace::mark_purgeable(std::uint64_t base) noexcept {
    const auto it = mappings_.find(base);
    if (it == mappings_.end()) return {VmError::unmapped};
    const auto& allocation = it->second;
    if (!allocation.backing_available || allocation.backing || allocation.source != MappingSource::anonymous ||
        allocation.purgeable) {
        return {VmError::not_supported};
    }
    for (auto& entry : mappings_) {
        if (entry.second.allocation_id == allocation.allocation_id) entry.second.purgeable.emplace();
    }
    return {};
}

void GuestAddressSpace::discard_purgeable_pages(std::optional<std::uint64_t> allocation_id) noexcept {
    // Clearing a small object should not scan all the cache's resident pages.
    // For large sparse objects and purge-all, walk just the resident pages.
    bool changed_code = false;
    if (allocation_id) {
        std::uint64_t page_count = 0;
        for (const auto& [base, mapping] : mappings_) {
            if (mapping.allocation_id == *allocation_id) page_count += mapping.size / kPageSize;
        }
        if (page_count < pages_.size()) {
            for (const auto& [base, mapping] : mappings_) {
                if (mapping.allocation_id != *allocation_id) continue;
                for (auto address = base; address < base + mapping.size; address += kPageSize) {
                    if (pages_.erase(address)) {
                        ++page_events_.purges;
                        changed_code |= has_protection(mapping.protection, Protection::execute);
                    }
                }
            }
            if (changed_code) advance_code_generation();
            return;
        }
    }
    for (auto it = pages_.begin(); it != pages_.end();) {
        const auto& mapping = std::prev(mappings_.upper_bound(it->first))->second;
        const bool discard = allocation_id ? mapping.allocation_id == *allocation_id :
            mapping.purgeable && mapping.purgeable->state == PurgeableState::volatile_memory;
        if (!discard) {
            ++it;
            continue;
        }
        changed_code |= has_protection(mapping.protection, Protection::execute);
        it = pages_.erase(it);
        ++page_events_.purges;
    }
    if (changed_code) advance_code_generation();
}

void GuestAddressSpace::purge_volatile_memory() noexcept {
    discard_purgeable_pages(std::nullopt);
    for (auto& entry : mappings_) {
        auto& object = entry.second.purgeable;
        if (object && object->state == PurgeableState::volatile_memory) object->state = PurgeableState::empty;
    }
}

VmResult GuestAddressSpace::purgeable_control(std::uint64_t address, std::optional<PurgeableObject> requested,
                                               PurgeableState& previous) noexcept {
    auto it = mappings_.upper_bound(address);
    if (it == mappings_.begin()) return {VmError::unmapped};
    const auto& mapping = std::prev(it)->second;
    if (address - mapping.base >= mapping.size) return {VmError::unmapped};
    if (requested && !has_protection(mapping.protection, Protection::write)) return {VmError::protection};
    if (!mapping.purgeable) return {VmError::not_supported};
    previous = mapping.purgeable->state;
    if (!requested) return {};
    if (requested->queue >= 17 || requested->state > PurgeableState::empty) return {VmError::not_supported};
    requested->debug_empty |= mapping.purgeable->debug_empty;
    requested->debug_fault |= mapping.purgeable->debug_fault;
    if (requested->state == PurgeableState::volatile_memory &&
        (previous == PurgeableState::empty || requested->debug_empty)) requested->state = PurgeableState::empty;
    const bool fault_changed = mapping.purgeable->faults_on_access() != requested->faults_on_access();
    const auto generation = code_generation_;
    if (requested->state == PurgeableState::empty) discard_purgeable_pages(mapping.allocation_id);
    for (auto& entry : mappings_) {
        if (entry.second.allocation_id != mapping.allocation_id) continue;
        entry.second.purgeable = requested;
        if (fault_changed && code_generation_ == generation && has_protection(entry.second.protection, Protection::execute)) {
            advance_code_generation();
        }
    }
    return {};
}

PageStatus GuestAddressSpace::page_status(std::uint64_t address) const noexcept {
    auto mapped = mappings_.upper_bound(address);
    if (mapped == mappings_.begin()) return {};
    --mapped;
    if (address >= mapped->second.base + mapped->second.size) return {};
    if (mapped->second.backing) return {false, false, false, false, true};
    const auto page = pages_.find(page_base(address));
    if (page == pages_.end()) return {false, false, false, false, bool(mapped->second.private_file)};
    return {true, page->second.referenced, page->second.modified,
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

std::uint64_t GuestAddressSpace::virtual_bytes() const noexcept {
    std::uint64_t total = 0;
    for (const auto& entry : mappings_) total += entry.second.size;
    return total;
}

std::uint64_t GuestAddressSpace::resident_bytes_in(const Mapping& mapping) const noexcept {
    std::uint64_t count = 0;
    const auto size = mapping.size / kPageSize;
    if (size < pages_.size()) {
        for (std::uint64_t i = 0; i < size; ++i) count += pages_.contains(mapping.base + i * kPageSize);
    } else {
        for (const auto& page : pages_) {
            count += page.first >= mapping.base && page.first - mapping.base < mapping.size;
        }
    }
    return count * kPageSize;
}

std::uint64_t GuestAddressSpace::volatile_page_count() const noexcept {
    std::uint64_t total = 0;
    for (const auto& entry : mappings_) {
        const auto& mapping = entry.second;
        if (mapping.purgeable && mapping.purgeable->state == PurgeableState::volatile_memory) {
            total += resident_bytes_in(mapping) / kPageSize;
        }
    }
    return total;
}

std::size_t GuestAddressSpace::shared_resident_page_count() const noexcept {
    return static_cast<std::size_t>(std::count_if(pages_.begin(), pages_.end(),
        [](const auto& entry) { return entry.second.bytes.use_count() > 1; }));
}

GuestAddressSpace GuestAddressSpace::clone() const {
    GuestAddressSpace copy;
    copy.mappings_ = mappings_;
    copy.next_allocation_id_ = next_allocation_id_;
    copy.shared_cache_address_ = shared_cache_address_;
    copy.shared_cache_allocation_ = shared_cache_allocation_;
    copy.code_generation_ = code_generation_;
    copy.pages_ = pages_;
    copy.peak_pages_ = copy.pages_.size(); // the child's lifetime begins at fork
    return copy;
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
        if (!it->second.backing_available || (it->second.purgeable && it->second.purgeable->faults_on_access())) {
            return {VmError::backing_unavailable};
        }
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
            const auto found = pages_.find(current_page);
            auto* page = found == pages_.end() ? nullptr : &found->second;
            if (!page && mapped->second.private_fixups && mapped->second.private_fixups->contains(current_page)) {
                const auto result = populate_page(current_page, mapped->second, false, page);
                if (!result) return result;
            }
            if (page) {
                std::copy_n(page->bytes->data() + page_offset, chunk, out.data() + copied);
                page->referenced = true;
            } else if (mapped->second.private_file) {
                const auto offset = current - mapped->second.base;
                std::copy_n(mapped->second.private_file.get() + offset, chunk, out.data() + copied);
            } else {
                std::fill_n(out.data() + copied, chunk, std::byte{0});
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
            const auto found = pages_.find(current_page);
            auto* page = found == pages_.end() ? nullptr : &found->second;
            if (!page) {
                const auto result = populate_page(current_page, mapped->second, chunk == kPageSize, page);
                if (!result) return result;
            } else if (page->bytes.use_count() > 1) {
                // Fork shares a materialized page until either side writes.
                page->bytes = chunk == kPageSize ? std::make_shared_for_overwrite<PageBytes>()
                                                 : std::make_shared<PageBytes>(*page->bytes);
                ++page_events_.cow_faults;
            }
            std::copy_n(bytes.data() + copied, chunk, page->bytes->data() + page_offset);
            if (guest_write) page->referenced = page->modified = true;
        }
        copied += chunk;
    }
    return {};
}

VmResult GuestAddressSpace::populate_page(std::uint64_t base, const Mapping& mapping, bool full_page, Page*& page) const {
    // Publish only after the private copy and every fixup have succeeded. A
    // full replacement needs no data from the immutable file or its chains.
    try {
        auto bytes = full_page || mapping.private_file ? std::make_shared_for_overwrite<PageBytes>()
                                                        : std::make_shared<PageBytes>();
        if (!full_page && mapping.private_file) {
            std::copy_n(mapping.private_file.get() + (base - mapping.base), kPageSize, bytes->data());
            if (mapping.private_fixups && mapping.private_fixups->contains(base)) {
                const auto result = mapping.private_fixups->apply(base, *bytes);
                if (!result) return result;
            }
        }
        page = &pages_.emplace(base, Page{std::move(bytes)}).first->second;
    } catch (const std::bad_alloc&) {
        return {VmError::resource_exhausted};
    }
    if (mapping.private_file) ++page_events_.cow_faults;
    else ++page_events_.zero_fills;
    peak_pages_ = std::max(peak_pages_, pages_.size());
    return {};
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
