#pragma once

#include "macosarm/address_space.hpp"
#include "macosarm/dyld_auth_slot.hpp"
#include "macosarm/macho.hpp"
#include "macosarm/pointer_auth.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace macosarm::dyld {

enum class SharedCacheArchitecture {
    arm64,
    arm64e,
};

enum class SharedCacheError {
    none,
    truncated,
    invalid_magic,
    unsupported_architecture,
    invalid_header,
    invalid_mapping_table,
    overlapping_mappings,
    invalid_image_table,
    image_header_outside_cache,
    invalid_image_header,
    invalid_path,
    invalid_subcache_metadata,
    invalid_slide_table,
};

struct SharedCacheMapping {
    std::uint64_t address{};
    std::uint64_t size{};
    std::uint64_t file_offset{};
    std::uint32_t max_protection{};
    std::uint32_t initial_protection{};
    std::uint64_t slide_info_offset{};
    std::uint64_t slide_info_size{};
};

struct SharedCacheImage {
    std::string path;
    std::uint64_t header_address{};
    std::optional<std::uint64_t> header_file_offset;
    // Set when the image header is in a modern split-cache member.
    std::optional<std::string> required_subcache;
    std::size_t header_size{};
};

struct SharedCacheMember {
    std::string suffix;
    std::uint64_t address{};
    std::array<std::byte, 16> uuid{};
};

struct SharedCacheIndex {
    SharedCacheArchitecture architecture{};
    std::array<std::byte, 16> uuid{};
    std::uint64_t shared_region_start{};
    std::uint64_t shared_region_size{};
    std::uint64_t dynamic_data_offset{};
    std::uint64_t dynamic_data_max_size{};
    std::vector<SharedCacheMapping> mappings;
    std::vector<SharedCacheImage> images;
    std::vector<SharedCacheMember> subcaches;
};

struct SharedCacheIndexResult {
    SharedCacheIndex index;
    SharedCacheError error{SharedCacheError::none};
    std::size_t error_offset{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == SharedCacheError::none;
    }
};

[[nodiscard]] SharedCacheIndexResult parse_shared_cache_index(
    std::span<const std::byte> bytes);

// Read only the header and load commands backed by a single validated mapping.
[[nodiscard]] std::span<const std::byte> shared_cache_image_header(
    std::span<const std::byte> bytes, const SharedCacheIndex& index, std::uint64_t address) noexcept;

// Translate a recorded LINKEDIT range through its segment in the unslid cache.
[[nodiscard]] std::optional<std::uint64_t> shared_cache_linkedit_address(
    const macho::Image& image, const macho::FileRange& range) noexcept;

[[nodiscard]] std::span<const std::byte> shared_cache_bytes(
    std::span<const std::byte> bytes, const SharedCacheIndex& index,
    std::uint64_t address, std::uint64_t size) noexcept;

enum class SharedCacheSlideError {
    none,
    unsupported_version,
    malformed_info,
    malformed_chain,
    address_overflow,
    target_outside_cache,
    pointer_auth_required,
    pointer_auth_failure,
    fixup_limit,
    fixup_page_limit,
};

struct SharedCachePointerFixup {
    std::uint64_t address{};
    std::uint64_t value{};
};

struct SharedCacheSlideResult {
    std::vector<SharedCachePointerFixup> fixups;
    SharedCacheSlideError error{SharedCacheSlideError::none};
    std::size_t mapping_index{};
    std::vector<AuthenticatedFixupSlot> authenticated_slots{};
    std::size_t fixup_page_count{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == SharedCacheSlideError::none;
    }
};

struct SharedCacheSlideConfig {
    std::uint64_t slide{};
    std::size_t max_fixups{1U << 20};
    const PointerAuthenticator* pointer_auth{};
    std::size_t max_fixup_pages{16384};
    // Still validate every chain and charge the full budgets at load time.
    // Only retained, non-executable file views can defer page population.
    bool defer_fixup_pages{};
};

// Decode ARM64 v2, v3 and v5 chains without mutating the input. Both the slot address and the
// replacement value refer to the slid guest address space.
[[nodiscard]] SharedCacheSlideResult decode_shared_cache_slide(
    std::span<const std::byte> bytes, const SharedCacheIndex& index, const SharedCacheSlideConfig& config = {});
[[nodiscard]] std::string_view shared_cache_slide_error_name(SharedCacheSlideError error) noexcept;

struct SharedCacheMapResult {
    SharedCacheSlideError slide_error{SharedCacheSlideError::none};
    VmError vm_error{VmError::none};
    std::size_t mapping_index{};
    std::vector<AuthenticatedFixupSlot> authenticated_slots{};
    std::size_t fixup_count{};
    std::size_t fixup_page_count{};

    [[nodiscard]] explicit operator bool() const noexcept {
        return slide_error == SharedCacheSlideError::none && vm_error == VmError::none;
    }
};

// Validate slide chains before mapping, and roll back the member on failure.
// A supplied owner retains the immutable input; guest writes copy their page.
// Without an owner, copy the bytes into the guest eagerly.
[[nodiscard]] SharedCacheMapResult map_shared_cache_member(
    std::span<const std::byte> bytes, const SharedCacheIndex& index,
    GuestAddressSpace& address_space, const SharedCacheSlideConfig& config = {},
    std::uint64_t max_mapping_bytes = 256ULL * 1024 * 1024,
    const std::shared_ptr<const void>& bytes_owner = {});

// Borrow the index for the load. If supplied, the owner keeps bytes alive in
// the guest address space for as long as any of its private mappings survive.
struct SharedCacheFileView {
    std::span<const std::byte> bytes;
    const SharedCacheIndex* index{};
    std::shared_ptr<const void> bytes_owner{};
};

struct SharedCacheSetResult {
    SharedCacheMapResult mapping;
    std::string detail;

    [[nodiscard]] explicit operator bool() const noexcept {
        return mapping && detail.empty();
    }
};

[[nodiscard]] SharedCacheSetResult map_shared_cache_set(
    std::span<const SharedCacheFileView> members, GuestAddressSpace& address_space,
    SharedCacheSlideConfig fixups, std::uint64_t max_bytes, bool retain_authenticated_slots);

void unmap_shared_cache_set(std::span<const SharedCacheFileView> members,
                            GuestAddressSpace& address_space, std::uint64_t slide);

[[nodiscard]] std::string_view shared_cache_error_name(SharedCacheError error) noexcept;

} // namespace macosarm::dyld
