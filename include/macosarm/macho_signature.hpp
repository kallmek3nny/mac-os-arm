#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>

namespace macosarm::macho {

// Immutable, guest-page-padded slice. Only the leading RX __TEXT pages
// may be fetched as instructions. covered_end is relative to the slice.
struct VerifiedDylib {
    std::shared_ptr<const std::byte> contents;
    std::uint64_t file_start{};
    std::uint64_t size{};
    std::uint64_t text_size{};
    std::uint64_t covered_end{};
};

// Checks the embedded SHA-256 CodeDirectory against the selected ARM64
// dylib. This checks page integrity, without establishing publisher trust.
[[nodiscard]] std::optional<VerifiedDylib> verify_dylib(std::span<const std::byte> file,
    std::uint64_t file_start, std::uint64_t blob_offset, std::uint64_t blob_size);

} // namespace macosarm::macho
