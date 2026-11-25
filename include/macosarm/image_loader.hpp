#pragma once

#include "macosarm/address_space.hpp"
#include "macosarm/macho.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace macosarm {

enum class LoadError {
    none,
    wrong_file_type,
    missing_entry_point,
    missing_text_segment,
    malformed_segment,
    unaligned_segment,
    bad_entry_point,
    vm_failure,
    address_space_exhausted,
    unsupported_relocations,
};

struct LoadedImage {
    std::uint64_t preferred_load_address{};
    std::uint64_t entry_address{};
    std::size_t mapped_segments{};
    // Upward displacement from the file's preferred addresses. The historical
    // preferred_load_address field contains the actual mapped header address.
    std::uint64_t slide{};
};

struct LoadResult {
    LoadedImage image;
    LoadError error{LoadError::none};
    VmError vm_error{VmError::none};

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == LoadError::none;
    }
};

// Maps a parsed image at its preferred virtual addresses. If LC_MAIN is present,
// the returned entry address is validated against an executable segment; images
// without LC_MAIN map with entry_address == 0. Segment starts must be page
// aligned; vmsize rounds up for mapping, with overflow and overlap checks.
// File-size and entry-point validation use the original, unrounded vmsize.
[[nodiscard]] LoadResult load_image(
    const macho::Image& image,
    std::span<const std::byte> file_bytes,
    GuestAddressSpace& address_space);

// Strict process bootstrap path. Only MH_EXECUTE with a valid LC_MAIN is accepted.
[[nodiscard]] LoadResult load_executable(
    const macho::Image& image,
    std::span<const std::byte> file_bytes,
    GuestAddressSpace& address_space);

// Shared-image path for dyld bring-up. MH_DYLIB and MH_DYLINKER do not require LC_MAIN.
[[nodiscard]] LoadResult load_shared_image(
    const macho::Image& image,
    std::span<const std::byte> file_bytes,
    GuestAddressSpace& address_space);

[[nodiscard]] std::string_view load_error_name(LoadError error) noexcept;

} // namespace macosarm
