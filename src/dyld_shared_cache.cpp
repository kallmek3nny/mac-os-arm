#include "macosarm/dyld_shared_cache.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <bitset>
#include <limits>
#include <new>
#include <unordered_set>
#include <utility>

namespace macosarm::dyld {
namespace {

constexpr std::size_t kCacheMagicSize = 16;
constexpr std::size_t kMappingRecordSize = 32;
constexpr std::size_t kMappingSlideRecordSize = 56;
constexpr std::size_t kImageRecordSize = 32;
constexpr std::size_t kSubcacheRecordV1Size = 24;
constexpr std::size_t kSubcacheRecordSize = 56;
constexpr std::size_t kMachHeader64Size = 32;
constexpr std::uint64_t kMaxMappings = 256;
constexpr std::uint64_t kMaxImages = 65536;
constexpr std::uint64_t kMaxSubcaches = 256;
constexpr std::size_t kMaxPath = 4096;

// These offsets are the offsets in Apple's dyld_cache_header. The parser uses
// offsets instead of host structs so the input remains explicitly bounded and
// independent of host alignment and endianness.
constexpr std::size_t kMappingOffset = 16;
constexpr std::size_t kMappingCount = 20;
constexpr std::size_t kImagesOffsetOld = 24;
constexpr std::size_t kImagesCountOld = 28;
constexpr std::size_t kLegacySlideInfoOffset = 56;
constexpr std::size_t kLegacySlideInfoSize = 64;
constexpr std::size_t kCacheUuid = 88;
constexpr std::size_t kSharedRegionStart = 224;
constexpr std::size_t kSharedRegionSize = 232;
constexpr std::size_t kMappingSlideOffset = 0x138;
constexpr std::size_t kMappingSlideCount = 0x13c;
constexpr std::size_t kSubcacheArrayOffset = 392;
constexpr std::size_t kSubcacheArrayCount = 396;
constexpr std::size_t kImagesOffset = 448;
constexpr std::size_t kImagesCount = 452;
constexpr std::size_t kCacheSubtype = 456;
constexpr std::size_t kDynamicDataOffset = 0x1f0;
constexpr std::size_t kDynamicDataMaxSize = 0x1f8;

constexpr std::uint32_t kMachMagic64 = 0xfeedfacfU;
constexpr std::uint32_t kCpuTypeArm64 = 0x0100000cU;

struct Range {
    std::uint64_t start{};
    std::uint64_t size{};
};

[[nodiscard]] SharedCacheIndexResult fail(SharedCacheError error,
                                           std::size_t offset = 0) {
    return {{}, error, offset};
}

[[nodiscard]] bool bounded(std::uint64_t offset, std::uint64_t size,
                           std::size_t total) noexcept {
    const auto total64 = static_cast<std::uint64_t>(total);
    return offset <= total64 && size <= total64 - offset;
}

[[nodiscard]] bool checked_end(std::uint64_t start, std::uint64_t size,
                               std::uint64_t& end) noexcept {
    if (size > std::numeric_limits<std::uint64_t>::max() - start) return false;
    end = start + size;
    return true;
}

[[nodiscard]] bool table_size(std::uint64_t count, std::size_t record_size,
                              std::uint64_t& size) noexcept {
    const auto width = static_cast<std::uint64_t>(record_size);
    if (count > std::numeric_limits<std::uint64_t>::max() / width) return false;
    size = count * width;
    return true;
}

[[nodiscard]] std::uint32_t read_u32(std::span<const std::byte> bytes,
                                     std::size_t offset) noexcept {
    std::uint32_t value = 0;
    for (std::size_t index = 0; index < 4; ++index) {
        value |= static_cast<std::uint32_t>(
                     std::to_integer<unsigned char>(bytes[offset + index]))
                 << (index * 8);
    }
    return value;
}

[[nodiscard]] std::uint64_t read_u64(std::span<const std::byte> bytes,
                                     std::size_t offset) noexcept {
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < 8; ++index) {
        value |= static_cast<std::uint64_t>(
                     std::to_integer<unsigned char>(bytes[offset + index]))
                 << (index * 8);
    }
    return value;
}

[[nodiscard]] bool has_header_field(std::uint64_t mapping_offset,
                                    std::size_t offset,
                                    std::size_t size) noexcept {
    return mapping_offset >= offset + size;
}

[[nodiscard]] std::optional<std::string> bounded_string(
    std::span<const std::byte> bytes, std::uint64_t offset) {
    if (offset >= bytes.size()) {
        return std::nullopt;
    }
    const auto remaining = bytes.subspan(static_cast<std::size_t>(offset));
    const std::string_view text(reinterpret_cast<const char*>(remaining.data()),
                                std::min(remaining.size(), kMaxPath + 1));
    const auto end = text.find('\0');
    if (end == std::string_view::npos || end == 0 || text.front() != '/') {
        return std::nullopt;
    }
    return std::string(text.substr(0, end));
}

[[nodiscard]] bool prefix_is(std::span<const std::byte> bytes,
                             std::string_view text) noexcept {
    if (bytes.size() < text.size()) return false;
    for (std::size_t index = 0; index < text.size(); ++index) {
        if (std::to_integer<unsigned char>(bytes[index]) !=
            static_cast<unsigned char>(text[index])) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] std::optional<SharedCacheArchitecture> cache_architecture(
    std::span<const std::byte> bytes) noexcept {
    if (bytes.size() < kCacheMagicSize || bytes[15] != std::byte{0} || !prefix_is(bytes, "dyld_v")) {
        return std::nullopt;
    }

    const auto version = std::to_integer<unsigned char>(bytes[6]);
    if (version != static_cast<unsigned char>('0') &&
        version != static_cast<unsigned char>('1')) {
        return std::nullopt;
    }
    if (prefix_is(bytes.subspan(7), "   arm64")) {
        return SharedCacheArchitecture::arm64;
    }
    if (prefix_is(bytes.subspan(7), "  arm64e")) {
        return SharedCacheArchitecture::arm64e;
    }
    return std::nullopt;
}

[[nodiscard]] bool ranges_overlap(const Range& left, const Range& right) noexcept {
    std::uint64_t left_end = 0;
    return checked_end(left.start, left.size, left_end) && left_end > right.start;
}

[[nodiscard]] auto find_mapping(const SharedCacheIndex& index, std::uint64_t address) noexcept {
    return std::find_if(index.mappings.begin(), index.mappings.end(), [&](const auto& mapping) {
        return address >= mapping.address && address - mapping.address < mapping.size;
    });
}

[[nodiscard]] std::span<const std::byte> read_image_header(
    std::span<const std::byte> bytes, const SharedCacheMapping& mapping, std::uint64_t delta) noexcept {
    if (!bounded(mapping.file_offset, mapping.size, bytes.size()) || delta >= mapping.size ||
        mapping.size - delta < kMachHeader64Size) {
        return {};
    }
    const auto file_offset = static_cast<std::size_t>(mapping.file_offset + delta);
    const auto commands_size = read_u32(bytes, file_offset + 20);
    if (read_u32(bytes, file_offset) != kMachMagic64 || read_u32(bytes, file_offset + 4) != kCpuTypeArm64 ||
        commands_size > mapping.size - delta - kMachHeader64Size) {
        return {};
    }
    return bytes.subspan(file_offset, kMachHeader64Size + commands_size);
}

} // namespace

SharedCacheIndexResult parse_shared_cache_index(std::span<const std::byte> bytes) {
    if (bytes.size() < kCacheMagicSize) return fail(SharedCacheError::truncated);

    const auto architecture = cache_architecture(bytes);
    if (!architecture.has_value()) {
        if (prefix_is(bytes, "dyld_v")) return fail(SharedCacheError::unsupported_architecture);
        return fail(SharedCacheError::invalid_magic);
    }

    if (bytes.size() < kImagesCountOld + sizeof(std::uint32_t)) {
        return fail(SharedCacheError::truncated);
    }
    const auto mapping_offset = static_cast<std::uint64_t>(read_u32(bytes, kMappingOffset));
    const auto mapping_count = static_cast<std::uint64_t>(read_u32(bytes, kMappingCount));
    if (mapping_offset < kImagesCountOld + sizeof(std::uint32_t)) {
        return fail(SharedCacheError::invalid_header, kMappingOffset);
    }

    std::uint64_t mapping_bytes = 0;
    if (mapping_count == 0 || mapping_count > kMaxMappings ||
        !table_size(mapping_count, kMappingRecordSize, mapping_bytes) ||
        !bounded(mapping_offset, mapping_bytes, bytes.size())) {
        return fail(SharedCacheError::invalid_mapping_table,
                    static_cast<std::size_t>(mapping_offset));
    }

    SharedCacheIndexResult result;
    result.index.architecture = *architecture;
    if (has_header_field(mapping_offset, kCacheUuid, result.index.uuid.size())) {
        std::copy_n(bytes.data() + kCacheUuid, result.index.uuid.size(), result.index.uuid.begin());
    }
    result.index.mappings.reserve(static_cast<std::size_t>(mapping_count));
    std::vector<Range> vm_ranges;
    std::vector<Range> file_ranges;
    vm_ranges.reserve(static_cast<std::size_t>(mapping_count));
    file_ranges.reserve(static_cast<std::size_t>(mapping_count));

    for (std::size_t index = 0; index < mapping_count; ++index) {
        const auto record_offset = static_cast<std::size_t>(mapping_offset) +
                                    index * kMappingRecordSize;
        const auto address = read_u64(bytes, record_offset);
        const auto size = read_u64(bytes, record_offset + 8);
        const auto file_offset = read_u64(bytes, record_offset + 16);
        if (size == 0) return fail(SharedCacheError::invalid_mapping_table, record_offset);

        std::uint64_t ignored_end = 0;
        if (!checked_end(address, size, ignored_end) ||
            !checked_end(file_offset, size, ignored_end) ||
            !bounded(file_offset, size, bytes.size())) {
            return fail(SharedCacheError::invalid_mapping_table, record_offset);
        }

        const auto max_protection = read_u32(bytes, record_offset + 24);
        const auto initial_protection = read_u32(bytes, record_offset + 28);
        if ((max_protection & ~7U) != 0 || (initial_protection & ~max_protection) != 0) {
            return fail(SharedCacheError::invalid_mapping_table, record_offset);
        }
        result.index.mappings.push_back({address, size, file_offset, max_protection, initial_protection});
        vm_ranges.push_back({address, size});
        file_ranges.push_back({file_offset, size});
    }

    const auto check_overlaps = [](std::vector<Range>& ranges) -> bool {
        std::sort(ranges.begin(), ranges.end(), [](const Range& left, const Range& right) {
            return left.start < right.start;
        });
        for (std::size_t index = 1; index < ranges.size(); ++index) {
            if (ranges_overlap(ranges[index - 1], ranges[index])) return false;
        }
        return true;
    };
    if (!check_overlaps(vm_ranges) || !check_overlaps(file_ranges)) {
        return fail(SharedCacheError::overlapping_mappings);
    }

    if (has_header_field(mapping_offset, kLegacySlideInfoSize, sizeof(std::uint64_t))) {
        const auto size = read_u64(bytes, kLegacySlideInfoSize);
        if (size != 0) {
            const auto offset = read_u64(bytes, kLegacySlideInfoOffset);
            if (mapping_count < 2 || !bounded(offset, size, bytes.size())) {
                return fail(SharedCacheError::invalid_slide_table, kLegacySlideInfoOffset);
            }
            result.index.mappings[1].slide_info_offset = offset;
            result.index.mappings[1].slide_info_size = size;
        }
    }
    if (has_header_field(mapping_offset, kMappingSlideCount, sizeof(std::uint32_t))) {
        const auto offset = read_u32(bytes, kMappingSlideOffset);
        const auto count = read_u32(bytes, kMappingSlideCount);
        if (count != 0) {
            const auto size = std::uint64_t{count} * kMappingSlideRecordSize;
            if (count != mapping_count || offset < mapping_offset + mapping_bytes ||
                !bounded(offset, size, bytes.size())) {
                return fail(SharedCacheError::invalid_slide_table, offset);
            }
            for (std::size_t index = 0; index < count; ++index) {
                const auto row = static_cast<std::size_t>(offset) + index * kMappingSlideRecordSize;
                auto& mapping = result.index.mappings[index];
                const auto info_offset = read_u64(bytes, row + 24);
                const auto info_size = read_u64(bytes, row + 32);
                if (mapping.address != read_u64(bytes, row) || mapping.size != read_u64(bytes, row + 8) ||
                    mapping.file_offset != read_u64(bytes, row + 16) ||
                    mapping.max_protection != read_u32(bytes, row + 48) ||
                    mapping.initial_protection != read_u32(bytes, row + 52) ||
                    (info_size != 0 && !bounded(info_offset, info_size, bytes.size()))) {
                    return fail(SharedCacheError::invalid_slide_table, row);
                }
                mapping.slide_info_offset = info_offset;
                mapping.slide_info_size = info_size;
            }
        }
    }

    auto& subcaches = result.index.subcaches;
    std::uint64_t shared_region_start = 0;
    std::uint64_t shared_region_size = 0;
    const bool has_shared_region = has_header_field(mapping_offset, kSharedRegionSize,
                                                    sizeof(std::uint64_t));
    if (has_shared_region) {
        shared_region_start = read_u64(bytes, kSharedRegionStart);
        shared_region_size = read_u64(bytes, kSharedRegionSize);
        std::uint64_t shared_region_end = 0;
        if (shared_region_size != 0 &&
            !checked_end(shared_region_start, shared_region_size, shared_region_end)) {
            return fail(SharedCacheError::invalid_subcache_metadata, kSharedRegionStart);
        }
        result.index.shared_region_start = shared_region_start;
        result.index.shared_region_size = shared_region_size;
    }
    if (has_header_field(mapping_offset, kDynamicDataMaxSize, sizeof(std::uint64_t))) {
        result.index.dynamic_data_offset = read_u64(bytes, kDynamicDataOffset);
        result.index.dynamic_data_max_size = read_u64(bytes, kDynamicDataMaxSize);
    }

    const bool has_subcache_array =
        has_header_field(mapping_offset, kSubcacheArrayCount, sizeof(std::uint32_t));
    if (has_subcache_array) {
        const auto subcache_offset = static_cast<std::uint64_t>(
            read_u32(bytes, kSubcacheArrayOffset));
        const auto subcache_count = static_cast<std::uint64_t>(
            read_u32(bytes, kSubcacheArrayCount));
        const bool has_suffixes =
            has_header_field(mapping_offset, kCacheSubtype, sizeof(std::uint32_t));
        const auto record_size = has_suffixes ? kSubcacheRecordSize : kSubcacheRecordV1Size;
        std::uint64_t subcache_bytes = 0;
        if (subcache_count > kMaxSubcaches || (subcache_count != 0 &&
                (subcache_offset < mapping_offset + mapping_bytes || shared_region_size == 0)) ||
            !table_size(subcache_count, record_size, subcache_bytes) ||
            !bounded(subcache_offset, subcache_bytes, bytes.size())) {
            return fail(SharedCacheError::invalid_subcache_metadata,
                        static_cast<std::size_t>(subcache_offset));
        }
        subcaches.reserve(static_cast<std::size_t>(subcache_count));
        for (std::size_t index = 0; index < subcache_count; ++index) {
            const auto record_offset = static_cast<std::size_t>(subcache_offset) +
                                        index * record_size;
            const auto vm_offset = read_u64(bytes, record_offset + 16);
            if (vm_offset == 0 || vm_offset >= shared_region_size ||
                (!subcaches.empty() && shared_region_start + vm_offset <= subcaches.back().address)) {
                return fail(SharedCacheError::invalid_subcache_metadata, record_offset);
            }
            std::string suffix = "." + std::to_string(index + 1);
            if (has_suffixes) {
                const auto suffix_start = record_offset + 24;
                const auto suffix_end = std::find(
                    bytes.begin() + static_cast<std::ptrdiff_t>(suffix_start),
                    bytes.begin() + static_cast<std::ptrdiff_t>(suffix_start + 32),
                    std::byte{0});
                if (suffix_end == bytes.begin() + static_cast<std::ptrdiff_t>(suffix_start + 32) ||
                    suffix_end == bytes.begin() + static_cast<std::ptrdiff_t>(suffix_start)) {
                    return fail(SharedCacheError::invalid_subcache_metadata, suffix_start);
                }
                suffix.assign(reinterpret_cast<const char*>(&*(
                                  bytes.begin() + static_cast<std::ptrdiff_t>(suffix_start))),
                              static_cast<std::size_t>(suffix_end -
                                                        (bytes.begin() + static_cast<std::ptrdiff_t>(suffix_start))));
                if (suffix.size() < 2 || suffix.front() != '.' ||
                    suffix.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") !=
                        std::string::npos || suffix == ".." ||
                    std::any_of(subcaches.begin(), subcaches.end(), [&](const auto& previous) {
                        return previous.suffix == suffix;
                    })) {
                    return fail(SharedCacheError::invalid_subcache_metadata, suffix_start);
                }
            }
            SharedCacheMember member{std::move(suffix), shared_region_start + vm_offset, {}};
            std::copy_n(bytes.data() + record_offset, member.uuid.size(), member.uuid.begin());
            subcaches.push_back(std::move(member));
        }
    }

    const bool has_modern_images =
        has_header_field(mapping_offset, kImagesCount, sizeof(std::uint32_t));
    const auto images_offset = static_cast<std::uint64_t>(read_u32(
        bytes, has_modern_images ? kImagesOffset : kImagesOffsetOld));
    const auto images_count = static_cast<std::uint64_t>(read_u32(
        bytes, has_modern_images ? kImagesCount : kImagesCountOld));
    std::uint64_t image_bytes = 0;
    if (images_count > kMaxImages || (images_count != 0 && images_offset < mapping_offset + mapping_bytes) ||
        !table_size(images_count, kImageRecordSize, image_bytes) ||
        !bounded(images_offset, image_bytes, bytes.size())) {
        return fail(SharedCacheError::invalid_image_table,
                    static_cast<std::size_t>(images_offset));
    }

    result.index.images.reserve(static_cast<std::size_t>(images_count));
    std::unordered_set<std::string_view> seen_paths;
    for (std::size_t index = 0; index < images_count; ++index) {
        const auto record_offset = static_cast<std::size_t>(images_offset) +
                                   index * kImageRecordSize;
        const auto header_address = read_u64(bytes, record_offset);
        const auto path_offset = static_cast<std::uint64_t>(
            read_u32(bytes, record_offset + 24));
        auto path = bounded_string(bytes, path_offset);
        if (!path.has_value()) {
            return fail(SharedCacheError::invalid_path,
                        static_cast<std::size_t>(path_offset));
        }

        SharedCacheImage image{std::move(*path), header_address, std::nullopt, std::nullopt, 0};
        const auto mapping = find_mapping(result.index, header_address);
        if (mapping == result.index.mappings.end()) {
            const auto next_member = std::upper_bound(subcaches.begin(), subcaches.end(), header_address,
                [](std::uint64_t address, const auto& member) { return address < member.address; });
            if (next_member == subcaches.begin() || header_address - shared_region_start >= shared_region_size) {
                return fail(SharedCacheError::image_header_outside_cache, record_offset);
            }
            image.required_subcache = (next_member - 1)->suffix;
        } else {
            const auto delta = header_address - mapping->address;
            const auto file_offset = mapping->file_offset + delta;
            const auto header = read_image_header(bytes, *mapping, delta);
            if (header.empty()) {
                return fail(SharedCacheError::invalid_image_header,
                            static_cast<std::size_t>(file_offset));
            }
            image.header_file_offset = file_offset;
            image.header_size = header.size();
        }
        result.index.images.push_back(std::move(image));
        if (!seen_paths.insert(result.index.images.back().path).second) {
            return fail(SharedCacheError::invalid_path, static_cast<std::size_t>(path_offset));
        }
    }

    return result;
}

std::span<const std::byte> shared_cache_image_header(
    std::span<const std::byte> bytes, const SharedCacheIndex& index, std::uint64_t address) noexcept {
    const auto mapping = find_mapping(index, address);
    if (mapping == index.mappings.end()) {
        return {};
    }
    return read_image_header(bytes, *mapping, address - mapping->address);
}

std::optional<std::uint64_t> shared_cache_linkedit_address(
    const macho::Image& image, const macho::FileRange& range) noexcept {
    const auto linkedit = std::find_if(image.segments.begin(), image.segments.end(),
        [](const auto& segment) { return segment.name == "__LINKEDIT"; });
    if (!range.present || range.size == 0 || linkedit == image.segments.end() ||
        range.offset < linkedit->file_offset) {
        return std::nullopt;
    }
    const auto delta = range.offset - linkedit->file_offset;
    const auto limit = std::min(linkedit->file_size, linkedit->vm_size);
    std::uint64_t address = 0;
    std::uint64_t end = 0;
    if (delta > limit || range.size > limit - delta ||
        !checked_end(linkedit->vm_address, delta, address) || !checked_end(address, range.size, end)) {
        return std::nullopt;
    }
    return address;
}

std::span<const std::byte> shared_cache_bytes(
    std::span<const std::byte> bytes, const SharedCacheIndex& index, std::uint64_t address, std::uint64_t size) noexcept {
    const auto mapping = find_mapping(index, address);
    if (mapping == index.mappings.end() || !bounded(mapping->file_offset, mapping->size, bytes.size())) {
        return {};
    }
    const auto delta = address - mapping->address;
    if (size > mapping->size - delta) {
        return {};
    }
    return bytes.subspan(static_cast<std::size_t>(mapping->file_offset + delta), static_cast<std::size_t>(size));
}

namespace {

[[nodiscard]] std::uint16_t slide_start(std::span<const std::byte> info, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(std::to_integer<unsigned>(info[offset]) |
                                     (std::to_integer<unsigned>(info[offset + 1]) << 8));
}

struct SlideProgress {
    std::size_t count{};
    std::size_t pages{};
    std::uint64_t last_page{};
};

template <class Emit>
[[nodiscard]] SharedCacheSlideError decode_slide_mapping(
    std::span<const std::byte> bytes, Range region, const SharedCacheMapping& mapping,
    const SharedCacheSlideConfig& config, SlideProgress& progress,
    std::vector<AuthenticatedFixupSlot>* authenticated_slots, Emit&& emit,
    std::optional<std::uint64_t> only_page = {}) {
    using Error = SharedCacheSlideError;
    if (!bounded(mapping.slide_info_offset, mapping.slide_info_size, bytes.size()) ||
        !bounded(mapping.file_offset, mapping.size, bytes.size()) || mapping.slide_info_size < 4) {
        return Error::malformed_info;
    }
    const auto info = bytes.subspan(static_cast<std::size_t>(mapping.slide_info_offset),
                                  static_cast<std::size_t>(mapping.slide_info_size));
    const auto version = read_u32(info, 0);
    if (version != 2 && version != 3 && version != 5) {
        return Error::unsupported_version;
    }
    const bool legacy = version == 2;
    const std::size_t header_size = legacy ? 40 : 24;
    if (info.size() < header_size) {
        return Error::malformed_info;
    }
    const auto page_size = read_u32(info, 4);
    const auto starts_offset = legacy ? read_u32(info, 8) : header_size;
    const auto page_count = read_u32(info, legacy ? 12 : 8);
    if ((page_size != 0x1000 && page_size != 0x4000) || config.slide % page_size != 0 ||
        mapping.address % page_size != 0 || std::uint64_t{page_count} * page_size != mapping.size ||
        starts_offset < header_size || !bounded(starts_offset, std::uint64_t{page_count} * 2, info.size())) {
        return Error::malformed_info;
    }
    std::uint64_t base = 0;
    std::uint64_t end = 0;
    if (!checked_end(mapping.address, config.slide, base) || !checked_end(base, mapping.size, end)) {
        return Error::address_overflow;
    }
    const auto value_add = read_u64(info, legacy ? 32 : 16);
    const auto extra_offset = legacy ? read_u32(info, 16) : 0;
    const auto extra_count = legacy ? read_u32(info, 20) : 0;
    const auto delta_mask = legacy ? read_u64(info, 24) : 0;
    const int delta_shift = legacy ? std::countr_zero(delta_mask) - 2 : 0;
    if (legacy && (delta_mask == 0 || delta_shift < 0 ||
        !bounded(extra_offset, std::uint64_t{extra_count} * 2, info.size()) ||
        (extra_count != 0 && extra_offset < header_size))) {
        return Error::malformed_info;
    }

    constexpr std::uint64_t untagged_mask = 0x00ffffffffffffffULL;
    const auto decode_chain = [&](std::uint64_t page_delta, std::uint64_t offset,
                                  std::bitset<0x4000 / 4>& occupied) -> Error {
        while (true) {
            if (offset % (legacy ? 4 : 8) != 0 || offset > page_size - 8) {
                return Error::malformed_chain;
            }
            if (legacy) {
                const auto word = static_cast<std::size_t>(offset / 4);
                if (occupied[word] || occupied[word + 1]) {
                    return Error::malformed_chain;
                }
                occupied.set(word).set(word + 1);
            }
            if (progress.count >= config.max_fixups) {
                return Error::fixup_limit;
            }
            const auto delta = page_delta + offset;
            const auto slot = base + delta;
            const auto guest_page = slot & ~(GuestAddressSpace::kPageSize - 1);
            if (!progress.count || progress.last_page != guest_page) {
                if (progress.pages >= config.max_fixup_pages) {
                    return Error::fixup_page_limit;
                }
                ++progress.pages;
                progress.last_page = guest_page;
            }
            const auto raw = read_u64(bytes, static_cast<std::size_t>(mapping.file_offset + delta));
            const bool authenticated = !legacy && (raw >> 63) != 0;
            const bool version5 = version == 5;
            std::uint64_t target = raw & ~delta_mask;
            std::uint64_t add = target != 0 ? value_add : 0;
            if (version5) {
                if (!authenticated && ((raw >> 42) & 0x3ffU) != 0) {
                    return Error::malformed_chain;
                }
                target = raw & ((1ULL << 34) - 1);
                if (!authenticated) target |= ((raw >> 34) & 0xffU) << 56;
                add = value_add;
            } else if (version == 3) {
                if (((raw >> 62) & 1U) != 0) return Error::malformed_chain;
                target = authenticated ? static_cast<std::uint32_t>(raw)
                    : (raw & ((1ULL << 43) - 1)) | (((raw >> 43) & 0xffU) << 56);
                add = authenticated ? value_add : 0;
            }
            const auto tag = target & ~untagged_mask;
            target &= untagged_mask;
            if (!checked_end(target, add, target)) {
                return Error::address_overflow;
            }
            if (!legacy || target != 0 || tag != 0) {
                if (region.size != 0 && (target < region.start || target - region.start >= region.size)) {
                    return Error::target_outside_cache;
                }
                if (!checked_end(target, config.slide, target) || target > untagged_mask) {
                    return Error::address_overflow;
                }
            }
            target |= tag;
            if (authenticated) {
                if (config.pointer_auth == nullptr) {
                    return Error::pointer_auth_required;
                }
                const auto diversity = static_cast<std::uint16_t>(raw >> (version5 ? 34 : 32));
                const bool address_diversity = ((raw >> (version5 ? 50 : 48)) & 1U) != 0;
                const auto key = version5 ? (((raw >> 51) & 1U) != 0 ? PointerAuthKey::data_a : PointerAuthKey::instruction_a)
                                          : static_cast<PointerAuthKey>((raw >> 49) & 3U);
                const auto discriminator = address_diversity
                    ? PointerAuthenticator::blend_discriminator(slot, diversity) : diversity;
                const auto signed_pointer = config.pointer_auth->sign(target, key, discriminator);
                if (!signed_pointer) {
                    return Error::pointer_auth_failure;
                }
                target = signed_pointer.pointer;
                if (authenticated_slots) authenticated_slots->push_back({slot, key, diversity, address_diversity});
            }
            emit(slot, target);
            ++progress.count;
            const auto next = legacy ? (raw & delta_mask) >> delta_shift
                : ((raw >> (version5 ? 52 : 51)) & 0x7ffU) * 8;
            if (next == 0) {
                return Error::none;
            }
            if (next >= page_size - offset) return Error::malformed_chain;
            offset += next;
        }
    };

    std::size_t first = 0, last = page_count;
    if (only_page) {
        constexpr auto guest_size = GuestAddressSpace::kPageSize;
        if (*only_page % guest_size || *only_page < base || *only_page >= end || end - *only_page < guest_size) {
            return Error::malformed_info;
        }
        // Four 4 KiB slide chains can occupy the same 16 KiB guest frame.
        first = static_cast<std::size_t>((*only_page - base) / page_size);
        last = first + guest_size / page_size;
    }
    for (std::size_t page = first; page < last; ++page) {
        const auto entry = slide_start(info, starts_offset + 2 * page);
        if (entry == (legacy ? 0x4000 : 0xffff)) continue;
        const auto page_delta = std::uint64_t{page_size} * page;
        std::bitset<0x4000 / 4> occupied;
        if (!legacy || (entry & 0x8000U) == 0) {
            const auto error = decode_chain(page_delta, entry * (legacy ? 4U : 1U), occupied);
            if (error != Error::none) return error;
            continue;
        }
        if ((entry & 0x4000U) != 0) return Error::malformed_chain;
        for (std::size_t extra = entry & 0x3fffU;; ++extra) {
            if (extra >= extra_count) return Error::malformed_chain;
            const auto start = slide_start(info, extra_offset + 2 * extra);
            if ((start & 0x4000U) != 0) return Error::malformed_chain;
            const auto error = decode_chain(page_delta, (start & 0x3fffU) * 4U, occupied);
            if (error != Error::none) return error;
            if ((start & 0x8000U) != 0) break;
        }
    }
    return Error::none;
}

} // namespace

SharedCacheSlideResult decode_shared_cache_slide(
    std::span<const std::byte> bytes, const SharedCacheIndex& index, const SharedCacheSlideConfig& config) {
    SharedCacheSlideResult result;
    SlideProgress progress;
    for (std::size_t mapping_index = 0; mapping_index < index.mappings.size(); ++mapping_index) {
        const auto& mapping = index.mappings[mapping_index];
        if (mapping.slide_info_size == 0) {
            continue;
        }
        const auto error = decode_slide_mapping(bytes, {index.shared_region_start, index.shared_region_size},
            mapping, config, progress, &result.authenticated_slots,
            [&](std::uint64_t slot, std::uint64_t target) { result.fixups.push_back({slot, target}); });
        if (error != SharedCacheSlideError::none) {
            return {{}, error, mapping_index};
        }
    }
    result.fixup_page_count = progress.pages;
    return result;
}

namespace {

void put_slide_pointer(std::span<std::byte> page, std::uint64_t slot, std::uint64_t target) noexcept {
    const auto offset = slot & (GuestAddressSpace::kPageSize - 1);
    for (std::size_t i = 0; i < sizeof(target); ++i) {
        page[offset + i] = static_cast<std::byte>((target >> (8 * i)) & 0xffU);
    }
}

// Retain only the file, the mapping's bounds, this process's signer and a
// bit per guest page. The caller's index and authenticator can go away as
// soon as the cache is mapped. No signed bytes are shared across exec.
class DeferredSlidePages final : public PrivatePageFixups {
public:
    DeferredSlidePages(std::span<const std::byte> bytes, const std::shared_ptr<const void>& owner,
                       Range region, const SharedCacheMapping& mapping, const SharedCacheSlideConfig& config)
        : file_(owner, bytes.data()), size_(bytes.size()), region_(region), mapping_(mapping), slide_(config.slide),
          present_(static_cast<std::size_t>(mapping.size / GuestAddressSpace::kPageSize)) {
        if (config.pointer_auth) signer_ = *config.pointer_auth;
    }

    void mark(std::uint64_t slot) noexcept {
        present_[(slot - mapping_.address - slide_) / GuestAddressSpace::kPageSize] = true;
    }

    [[nodiscard]] bool contains(std::uint64_t base) const noexcept override {
        const auto offset = base - (mapping_.address + slide_);
        return offset < mapping_.size && present_[offset / GuestAddressSpace::kPageSize];
    }

    [[nodiscard]] VmResult apply(std::uint64_t base, std::span<std::byte> page) const noexcept override {
        if (page.size() != GuestAddressSpace::kPageSize || !contains(base)) return {VmError::backing_unavailable};
        SharedCacheSlideConfig config;
        config.slide = slide_;
        config.pointer_auth = signer_ ? &*signer_ : nullptr;
        config.max_fixup_pages = 1;
        config.max_fixups = page.size() / sizeof(std::uint64_t);
        SlideProgress progress;
        const auto error = decode_slide_mapping({file_.get(), size_}, region_, mapping_, config, progress, nullptr,
            [&](std::uint64_t slot, std::uint64_t target) { put_slide_pointer(page, slot, target); }, base);
        if (error != SharedCacheSlideError::none || !progress.pages) return {VmError::backing_unavailable};
        return {};
    }

private:
    std::shared_ptr<const std::byte> file_;
    std::size_t size_;
    Range region_;
    SharedCacheMapping mapping_;
    std::uint64_t slide_;
    std::optional<PointerAuthenticator> signer_;
    std::vector<bool> present_;
};

// Chains advance in slide-page order. Several 4 KiB chains (including v2
// extras) can share one 16 KiB guest page. Keep that page until all of its
// slots have been visited, preserving every byte outside the pointer fields.
struct SlidePageWriter {
    GuestAddressSpace& prepared;
    std::span<const std::byte> source;
    std::uint64_t base;
    std::array<std::byte, GuestAddressSpace::kPageSize> page{};
    std::optional<std::uint64_t> current{};
    VmResult status{};

    void flush() {
        if (current && status) status = prepared.load_bytes(*current, page);
    }

    void operator()(std::uint64_t slot, std::uint64_t target) {
        constexpr auto mask = GuestAddressSpace::kPageSize - 1;
        const auto address = slot & ~mask;
        if (address != current) {
            flush();
            current = address;
            std::copy_n(source.data() + (address - base), page.size(), page.data());
        }
        put_slide_pointer(page, slot, target);
    }
};

SharedCacheMapResult map_cache_member(
    std::span<const std::byte> bytes, const SharedCacheIndex& index,
    GuestAddressSpace& address_space, const SharedCacheSlideConfig& config, std::uint64_t max_mapping_bytes,
    const std::shared_ptr<const void>& bytes_owner, bool retain_authenticated_slots) {
    std::uint64_t remaining = max_mapping_bytes;
    for (std::size_t index_number = 0; index_number < index.mappings.size(); ++index_number) {
        const auto size = index.mappings[index_number].size;
        if (size > remaining) {
            return {SharedCacheSlideError::none, VmError::resource_exhausted, index_number};
        }
        remaining -= size;
    }

    struct Rollback {
        GuestAddressSpace& address_space;
        const SharedCacheIndex& index;
        std::uint64_t slide;
        std::size_t mapped{};

        ~Rollback() {
            while (mapped != 0) {
                const auto& mapping = index.mappings[--mapped];
                (void)address_space.unmap(mapping.address + slide, mapping.size);
            }
        }
    } rollback{address_space, index, config.slide};

    std::size_t mapping_index = 0;
    try {
        SharedCacheMapResult result;
        SlideProgress progress;
        const Range region{index.shared_region_start, index.shared_region_size};
        const auto map_source = [&](GuestAddressSpace& vm, const SharedCacheMapping& mapping,
                                    std::span<const std::byte> contents,
                                    std::shared_ptr<const PrivatePageFixups> fixups = {}) -> VmResult {
            const auto address = mapping.address + config.slide;
            const auto protection = static_cast<Protection>(mapping.initial_protection);
            const auto maximum = static_cast<Protection>(mapping.max_protection);
            if (bytes_owner) {
                return vm.map_private_file(address, mapping.size, protection, maximum,
                    std::shared_ptr<const std::byte>(bytes_owner, contents.data()), std::move(fixups));
            }
            return vm.map(address, mapping.size, protection, maximum, true, MappingSource::file_snapshot);
        };
        // Validate and patch in isolated mappings. install_range transfers the
        // page nodes without copying, only after all chains have succeeded.
        std::vector<GuestAddressSpace> prepared(index.mappings.size());
        for (const auto& mapping : index.mappings) {
            std::uint64_t address = 0;
            if (!checked_end(mapping.address, config.slide, address)) {
                return {SharedCacheSlideError::none, VmError::address_overflow, mapping_index};
            }
            if (!bounded(mapping.file_offset, mapping.size, bytes.size())) {
                return {SharedCacheSlideError::none, VmError::backing_unavailable, mapping_index};
            }
            if (!mapping.slide_info_size) {
                ++mapping_index;
                continue;
            }
            const auto contents = bytes.subspan(static_cast<std::size_t>(mapping.file_offset),
                static_cast<std::size_t>(mapping.size));
            auto& staging = prepared[mapping_index];
            std::shared_ptr<DeferredSlidePages> deferred;
            if (config.defer_fixup_pages && bytes_owner &&
                !has_protection(static_cast<Protection>(mapping.max_protection), Protection::execute)) {
                deferred = std::make_shared<DeferredSlidePages>(bytes, bytes_owner, region, mapping, config);
            }
            const auto mapped = map_source(staging, mapping, contents, deferred);
            if (!mapped) {
                return {SharedCacheSlideError::none, mapped.error, mapping_index};
            }
            auto* slots = retain_authenticated_slots ? &result.authenticated_slots : nullptr;
            if (deferred) {
                const auto error = decode_slide_mapping(bytes, region, mapping, config, progress, slots,
                    [&](std::uint64_t slot, std::uint64_t) { deferred->mark(slot); });
                if (error != SharedCacheSlideError::none) return {error, VmError::none, mapping_index};
                ++mapping_index;
                continue;
            }
            if (!bytes_owner) {
                const auto loaded = staging.load_bytes(address, contents);
                if (!loaded) {
                    return {SharedCacheSlideError::none, loaded.error, mapping_index};
                }
            }
            SlidePageWriter writer{staging, contents, address};
            const auto error = decode_slide_mapping(bytes, region, mapping, config, progress, slots, writer);
            if (error != SharedCacheSlideError::none) return {error, VmError::none, mapping_index};
            writer.flush();
            if (!writer.status) return {SharedCacheSlideError::none, writer.status.error, mapping_index};
            ++mapping_index;
        }
        for (mapping_index = 0; mapping_index < prepared.size(); ++mapping_index) {
            const auto& mapping = index.mappings[mapping_index];
            const auto address = mapping.address + config.slide;
            if (!mapping.slide_info_size) {
                // Untouched text and LINKEDIT can be mapped directly after validation.
                const auto contents = bytes.subspan(static_cast<std::size_t>(mapping.file_offset),
                    static_cast<std::size_t>(mapping.size));
                const auto mapped = map_source(address_space, mapping, contents);
                if (!mapped) return {SharedCacheSlideError::none, mapped.error, mapping_index};
                ++rollback.mapped;
                if (!bytes_owner) {
                    const auto loaded = address_space.load_bytes(address, contents);
                    if (!loaded) return {SharedCacheSlideError::none, loaded.error, mapping_index};
                }
                continue;
            }
            const auto installed = address_space.install_range(address, mapping.size, std::move(prepared[mapping_index]), false);
            if (!installed) return {SharedCacheSlideError::none, installed.error, mapping_index};
            ++rollback.mapped;
        }
        rollback.mapped = 0;
        result.fixup_count = progress.count;
        result.fixup_page_count = progress.pages;
        return result;
    } catch (const std::bad_alloc&) {
        return {SharedCacheSlideError::none, VmError::resource_exhausted, mapping_index};
    }
}

} // namespace

SharedCacheMapResult map_shared_cache_member(
    std::span<const std::byte> bytes, const SharedCacheIndex& index,
    GuestAddressSpace& address_space, const SharedCacheSlideConfig& config, std::uint64_t max_mapping_bytes,
    const std::shared_ptr<const void>& bytes_owner) {
    return map_cache_member(bytes, index, address_space, config, max_mapping_bytes, bytes_owner, true);
}

void unmap_shared_cache_set(std::span<const SharedCacheFileView> members,
                            GuestAddressSpace& address_space, std::uint64_t slide) {
    for (auto member = members.rbegin(); member != members.rend(); ++member) {
        for (const auto& mapping : member->index->mappings) {
            (void)address_space.unmap(mapping.address + slide, mapping.size);
        }
    }
}

SharedCacheSetResult map_shared_cache_set(std::span<const SharedCacheFileView> members,
    GuestAddressSpace& address_space, SharedCacheSlideConfig fixups, std::uint64_t max_bytes,
    bool retain_authenticated_slots) {
    SharedCacheSetResult result;
    if (members.empty() || members.front().index == nullptr) {
        result.detail = "missing main cache";
        return result;
    }
    const auto& main = *members.front().index;
    if (members.size() - 1 != main.subcaches.size()) {
        result.detail = "incomplete cache set";
        return result;
    }
    std::uint64_t remaining = max_bytes;
    for (std::size_t index = 0; index < members.size(); ++index) {
        const auto* member = members[index].index;
        if (member == nullptr || member->mappings.empty() || member->architecture != main.architecture) {
            result.detail = "invalid cache member " + std::to_string(index);
            return result;
        }
        if (index != 0) {
            const auto& expected = main.subcaches[index - 1];
            if (member->uuid != expected.uuid || member->mappings.front().address != expected.address ||
                member->mappings.front().file_offset != 0) {
                result.detail = "cache member identity mismatch for " + expected.suffix;
                return result;
            }
        }
        for (const auto& mapping : member->mappings) {
            if (mapping.size > remaining) {
                result.mapping.vm_error = VmError::resource_exhausted;
                return result;
            }
            remaining -= mapping.size;
        }
    }
    for (std::size_t index = 0; index < members.size(); ++index) {
        const auto& member = members[index];
        auto mapped = map_cache_member(member.bytes, *member.index, address_space, fixups,
                                       max_bytes, member.bytes_owner, retain_authenticated_slots);
        if (!mapped) {
            unmap_shared_cache_set(members.first(index), address_space, fixups.slide);
            result.detail = "cache member " + std::to_string(index) +
                " mapping " + std::to_string(mapped.mapping_index);
            result.mapping.slide_error = mapped.slide_error;
            result.mapping.vm_error = mapped.vm_error;
            result.mapping.mapping_index = mapped.mapping_index;
            result.mapping.authenticated_slots.clear();
            result.mapping.fixup_count = result.mapping.fixup_page_count = 0;
            return result;
        }
        fixups.max_fixups -= mapped.fixup_count;
        fixups.max_fixup_pages -= mapped.fixup_page_count;
        if (retain_authenticated_slots && !mapped.authenticated_slots.empty()) {
            try {
                auto& slots = result.mapping.authenticated_slots;
                if (slots.empty()) slots = std::move(mapped.authenticated_slots);
                else slots.insert(slots.end(), mapped.authenticated_slots.begin(), mapped.authenticated_slots.end());
            } catch (const std::bad_alloc&) {
                unmap_shared_cache_set(members.first(index + 1), address_space, fixups.slide);
                result.mapping = {SharedCacheSlideError::none, VmError::resource_exhausted, 0};
                return result;
            }
        }
        result.mapping.fixup_count += mapped.fixup_count;
        result.mapping.fixup_page_count += mapped.fixup_page_count;
    }
    return result;
}

std::string_view shared_cache_error_name(SharedCacheError error) noexcept {
    switch (error) {
    case SharedCacheError::none: return "none";
    case SharedCacheError::truncated: return "truncated";
    case SharedCacheError::invalid_magic: return "invalid_magic";
    case SharedCacheError::unsupported_architecture: return "unsupported_architecture";
    case SharedCacheError::invalid_header: return "invalid_header";
    case SharedCacheError::invalid_mapping_table: return "invalid_mapping_table";
    case SharedCacheError::overlapping_mappings: return "overlapping_mappings";
    case SharedCacheError::invalid_image_table: return "invalid_image_table";
    case SharedCacheError::image_header_outside_cache: return "image_header_outside_cache";
    case SharedCacheError::invalid_image_header: return "invalid_image_header";
    case SharedCacheError::invalid_path: return "invalid_path";
    case SharedCacheError::invalid_subcache_metadata: return "invalid_subcache_metadata";
    case SharedCacheError::invalid_slide_table: return "invalid_slide_table";
    }
    return "unknown";
}

std::string_view shared_cache_slide_error_name(SharedCacheSlideError error) noexcept {
    switch (error) {
    case SharedCacheSlideError::none: return "none";
    case SharedCacheSlideError::unsupported_version: return "unsupported_version";
    case SharedCacheSlideError::malformed_info: return "malformed_info";
    case SharedCacheSlideError::malformed_chain: return "malformed_chain";
    case SharedCacheSlideError::address_overflow: return "address_overflow";
    case SharedCacheSlideError::target_outside_cache: return "target_outside_cache";
    case SharedCacheSlideError::pointer_auth_required: return "pointer_auth_required";
    case SharedCacheSlideError::pointer_auth_failure: return "pointer_auth_failure";
    case SharedCacheSlideError::fixup_limit: return "fixup_limit";
    case SharedCacheSlideError::fixup_page_limit: return "fixup_page_limit";
    }
    return "unknown";
}

} // namespace macosarm::dyld
