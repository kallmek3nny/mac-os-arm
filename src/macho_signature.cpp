#include "macosarm/macho_signature.hpp"
#include "macosarm/address_space.hpp"
#include "macosarm/macho.hpp"
#include "macosarm/macho_container.hpp"

#include <algorithm>
#include <array>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#elif defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#elif defined(MACOSARM_USE_OPENSSL)
#include <openssl/sha.h>
#elif defined(MACOSARM_USE_LIBCRYPTO3)
// OpenSSL 3 <openssl/sha.h> one-shot C ABI. The link must resolve this
// symbol; a missing digest provider can never turn into successful validation.
extern "C" unsigned char* SHA256(const unsigned char*, std::size_t, unsigned char*);
#endif

namespace macosarm::macho {
namespace {
using Bytes = std::span<const std::byte>;

std::uint32_t be32(Bytes bytes, std::size_t offset) {
    std::uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) value = (value << 8) | std::to_integer<unsigned>(bytes[offset + i]);
    return value;
}

bool matches_sha256(Bytes bytes, Bytes expected) {
    std::array<unsigned char, 32> digest{};
    const auto* input = reinterpret_cast<const unsigned char*>(bytes.data());
#if defined(_WIN32)
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<unsigned char*>(input),
                   static_cast<ULONG>(bytes.size()), digest.data(), static_cast<ULONG>(digest.size())) != 0) return false;
#elif defined(__APPLE__)
    if (!CC_SHA256(input, static_cast<CC_LONG>(bytes.size()), digest.data())) return false;
#elif defined(MACOSARM_USE_OPENSSL) || defined(MACOSARM_USE_LIBCRYPTO3)
    if (!SHA256(input, bytes.size(), digest.data())) return false;
#else
    (void)input;
    return false;
#endif
    return std::equal(expected.begin(), expected.end(), std::as_bytes(std::span{digest}).begin());
}

// Embedded signatures use big-endian offsets relative to their enclosing
// blob. Ignore auxiliary slots and any padding after the SuperBlob.
Bytes primary_directory(Bytes signature) {
    if (signature.size() < 12 || be32(signature, 0) != 0xfade0cc0U) return {};
    const auto length = be32(signature, 4), count = be32(signature, 8);
    if (length < 12 || length > signature.size() || count > (length - 12) / 8) return {};
    Bytes directory;
    for (std::size_t i = 0; i < count; ++i) {
        const auto slot = be32(signature, 12 + 8 * i), offset = be32(signature, 16 + 8 * i);
        if (offset < 12 + 8 * count || offset > length - 8) return {};
        const auto size = be32(signature, offset + 4);
        if (size < 8 || size > length - offset) return {};
        if (slot == 0) {
            if (!directory.empty() || be32(signature, offset) != 0xfade0c02U) return {};
            directory = signature.subspan(offset, size);
        }
    }
    return directory;
}
} // namespace

std::optional<VerifiedDylib> verify_dylib(Bytes file, std::uint64_t file_start,
        std::uint64_t blob_offset, std::uint64_t blob_size) {
    constexpr auto page = GuestAddressSpace::kPageSize;
    const auto slice = select_arm64_slice(file);
    if (!slice || slice.container_offset != file_start || file_start % page != 0 ||
        blob_offset > slice.bytes.size() || blob_size > slice.bytes.size() - blob_offset) return std::nullopt;
    const auto parsed = parse(slice.bytes);
    const auto& image = parsed.image;
    const auto& signature = image.code_signature;
    if (!parsed || image.file_type != kMhDylib || image.encryption_info.crypt_id || !signature.present ||
        signature.offset != blob_offset || signature.size != blob_size) return std::nullopt;
    const auto text = std::find_if(image.segments.begin(), image.segments.end(),
        [](const Segment& s) { return s.name == "__TEXT"; });
    if (text == image.segments.end() || text->file_offset != 0 || text->initial_protection != 5 ||
        text->file_size == 0 || text->file_size % page != 0 || text->file_size > text->vm_size ||
        text->file_size > blob_offset) return std::nullopt;

    const auto cd = primary_directory(slice.bytes.subspan(signature.offset, signature.size));
    if (cd.size() < 44 || cd[36] != std::byte{32} || cd[37] != std::byte{2}) return std::nullopt;
    const auto version = be32(cd, 8), hashes = be32(cd, 16), special = be32(cd, 24);
    const auto slots = be32(cd, 28), limit = be32(cd, 32), shift = std::to_integer<unsigned>(cd[39]);
    // Only contiguous, 32-bit code limits with 4K or 16K hash pages.
    if (version < 0x20001 || (version >= 0x20100 && (cd.size() < 48 || be32(cd, 44) != 0)) ||
        (shift != 12 && shift != 14) || limit != blob_offset || hashes < 44 || hashes > cd.size() ||
        special > (hashes - 44) / 32 || slots > (cd.size() - hashes) / 32) return std::nullopt;
    const std::size_t chunk = std::size_t{1} << shift;
    if (slots != (limit + chunk - 1) / chunk) return std::nullopt;
    for (std::size_t i = 0; i < slots; ++i) {
        const auto offset = i * chunk;
        if (!matches_sha256(slice.bytes.subspan(offset, std::min(chunk, limit - offset)),
                            cd.subspan(hashes + 32 * i, 32))) return std::nullopt;
    }
    const auto size = (slice.bytes.size() + page - 1) & ~(page - 1);
    auto bytes = std::make_shared<std::byte[]>(size);
    std::copy(slice.bytes.begin(), slice.bytes.end(), bytes.get());
    return VerifiedDylib{{bytes, bytes.get()}, file_start, size, text->file_size, slots * chunk};
}
} // namespace macosarm::macho
