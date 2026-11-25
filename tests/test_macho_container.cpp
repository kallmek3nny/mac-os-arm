#include "macosarm/macho_container.hpp"
#include "macosarm/macho.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {

int failures = 0;

void expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

void put(std::vector<std::byte>& bytes, std::size_t at, std::uint64_t value,
         std::size_t width = 4, bool little = false) {
    for (std::size_t index = 0; index < width; ++index) {
        const std::size_t shift = little ? index : width - 1 - index;
        bytes.at(at + index) = static_cast<std::byte>((value >> (shift * 8)) & 0xff);
    }
}

void thin_header(std::vector<std::byte>& bytes, std::size_t at, std::uint32_t cpu, std::uint32_t subtype) {
    put(bytes, at, macosarm::macho::kMhMagic64, 4, true);
    put(bytes, at + 4, cpu, 4, true);
    put(bytes, at + 8, subtype, 4, true);
}

std::vector<std::byte> container(bool wide, bool little) {
    std::vector<std::byte> bytes(0x500);
    put(bytes, 0, wide ? 0xcafebabf : 0xcafebabe, 4, little);
    put(bytes, 4, 2, 4, little);
    const std::size_t stride = wide ? 32 : 20;
    for (std::size_t index = 0; index < 2; ++index) {
        const std::size_t at = 8 + index * stride;
        const std::uint32_t cpu = index == 0 ? 0x01000007 : macosarm::macho::kCpuTypeArm64;
        put(bytes, at, cpu, 4, little);
        put(bytes, at + 8, 0x100 + index * 0x100, wide ? 8 : 4, little);
        put(bytes, at + (wide ? 16 : 12), 0x80, wide ? 8 : 4, little);
        put(bytes, at + (wide ? 24 : 16), 8, 4, little);
        thin_header(bytes, 0x100 + index * 0x100, cpu, 0);
    }
    bytes[0x230] = std::byte{0x5a};
    return bytes;
}

} // namespace

int main() {
    namespace m = macosarm::macho;
    for (const bool wide : {false, true}) {
        for (const bool little : {false, true}) {
            const auto file = container(wide, little);
            const auto before = file;
            const auto result = m::select_arm64_slice(file);
            expect(result && result.universal && result.container_offset == 0x200 &&
                       result.bytes.data() == file.data() + 0x200 && result.bytes.size() == 0x80 &&
                       result.bytes[0x30] == std::byte{0x5a} && file == before,
                   "FAT/FAT64 in either byte order borrows the exact, unchanged ARM64 slice");

            const std::size_t arm = 8 + (wide ? 32 : 20);
            const std::size_t size_field = arm + (wide ? 16 : 12);
            const std::size_t align_field = arm + (wide ? 24 : 16);
            const auto rejected = [](const std::vector<std::byte>& bytes, m::SliceError error) {
                const auto selected = m::select_arm64_slice(bytes);
                return !selected && selected.error == error && selected.bytes.empty();
            };
            auto bad = file;
            put(bad, 4, 0, 4, little);
            expect(rejected(bad, m::SliceError::invalid_architecture_count), "empty fat table is rejected");
            put(bad, 4, m::kMaxUniversalArchitectures + 1, 4, little);
            expect(rejected(bad, m::SliceError::invalid_architecture_count), "fat table work is bounded");
            bad = file;
            bad.resize(arm + 4);
            expect(rejected(bad, m::SliceError::truncated), "truncated architecture record is rejected");
            bad.resize(4);
            expect(rejected(bad, m::SliceError::truncated), "truncated universal header is rejected");

            bad = file;
            put(bad, arm + 8, 8, wide ? 8 : 4, little);
            expect(rejected(bad, m::SliceError::invalid_range), "slice cannot overlap the fat table");
            bad = file;
            put(bad, size_field, 0, wide ? 8 : 4, little);
            expect(rejected(bad, m::SliceError::invalid_range), "empty architecture slice is rejected");
            bad = file;
            put(bad, size_field, 0x301, wide ? 8 : 4, little);
            expect(rejected(bad, m::SliceError::invalid_range), "slice ending past EOF is rejected");
            put(bad, size_field, 0x300, wide ? 8 : 4, little);
            expect(static_cast<bool>(m::select_arm64_slice(bad)), "slice ending exactly at EOF is accepted");
            bad = file;
            put(bad, 8 + 8, 0x600, wide ? 8 : 4, little);
            expect(rejected(bad, m::SliceError::invalid_range), "unselected architecture range is validated");
            bad = file;
            put(bad, arm + 8, wide ? 0xfffffffffffffff0ULL : 0xfffffff0ULL, wide ? 8 : 4, little);
            expect(rejected(bad, m::SliceError::invalid_range), "slice offset addition cannot wrap");

            bad = file;
            put(bad, align_field, 64, 4, little);
            expect(rejected(bad, m::SliceError::invalid_alignment), "oversized alignment shift is rejected");
            bad = file;
            put(bad, arm + 8, 0x201, wide ? 8 : 4, little);
            expect(rejected(bad, m::SliceError::invalid_alignment), "misaligned slice offset is rejected");
            bad = file;
            put(bad, arm + 8, 0x100, wide ? 8 : 4, little);
            expect(rejected(bad, m::SliceError::overlapping_slices), "overlapping architecture slices are rejected");

            bad = file;
            put(bad, arm, 0x01000007, 4, little);
            expect(rejected(bad, m::SliceError::no_arm64_slice), "x86-only container reports no ARM64 slice");
            bad = file;
            put(bad, arm + 4, 99, 4, little);
            expect(rejected(bad, m::SliceError::no_arm64_slice), "unknown ARM64 subtype is not selected");
            bad = file;
            put(bad, 0x204, 0x01000007, 4, true);
            expect(rejected(bad, m::SliceError::invalid_architecture), "selected inner CPU must match its table");
            bad = file;
            put(bad, 0x208, 2, 4, true);
            expect(rejected(bad, m::SliceError::invalid_architecture), "selected inner subtype must match its table");
            bad = file;
            put(bad, size_field, 28, wide ? 8 : 4, little);
            expect(rejected(bad, m::SliceError::invalid_architecture), "selected ARM64 header must fit the slice");
            bad = file;
            put(bad, 0x200, 0xcafebabe);
            expect(rejected(bad, m::SliceError::invalid_architecture), "nested fat container cannot masquerade as ARM64");

            auto preferred = file;
            put(preferred, 8, m::kCpuTypeArm64, 4, little);
            put(preferred, 12, 2, 4, little);
            thin_header(preferred, 0x100, m::kCpuTypeArm64, 2);
            expect(m::select_arm64_slice(preferred).container_offset == 0x200,
                   "generic ARM64 is preferred over an earlier ARM64e slice");
            preferred = file;
            put(preferred, arm + 4, 0x80000002U, 4, little);
            thin_header(preferred, 0x200, m::kCpuTypeArm64, 0x80000002U);
            expect(static_cast<bool>(m::select_arm64_slice(preferred)),
                   "ARM64e capability bits are preserved when it is the available slice");
            if (wide) {
                bad = file;
                put(bad, arm + 28, 1, 4, little);
                expect(rejected(bad, m::SliceError::invalid_architecture), "FAT64 reserved field must be zero");
            }
        }
    }

    for (const std::size_t size : {0U, 3U, 32U}) {
        std::vector<std::byte> thin(size);
        if (size >= 32) {
            thin_header(thin, 0, m::kCpuTypeArm64, 0);
        }
        const auto selected = m::select_arm64_slice(thin);
        expect(selected && !selected.universal && selected.bytes.data() == thin.data() &&
                   selected.bytes.size() == thin.size(),
               "thin and invalid non-universal inputs pass through to the Mach-O parser unchanged");
    }
    if (failures != 0) {
        return EXIT_FAILURE;
    }
    std::cout << "universal Mach-O selection tests passed\n";
    return EXIT_SUCCESS;
}
