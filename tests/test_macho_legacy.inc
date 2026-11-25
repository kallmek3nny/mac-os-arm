#include "macosarm/macho.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

int failures = 0;

void expect(bool condition, const std::string& label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

void put_u32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i) {
        bytes.at(offset + i) = static_cast<std::byte>((value >> (i * 8)) & 0xffU);
    }
}

void put_u64(std::vector<std::byte>& bytes, std::size_t offset, std::uint64_t value) {
    for (std::size_t i = 0; i < 8; ++i) {
        bytes.at(offset + i) = static_cast<std::byte>((value >> (i * 8)) & 0xffU);
    }
}

void put_name(std::vector<std::byte>& bytes, std::size_t offset, const std::string& name) {
    for (std::size_t i = 0; i < name.size() && i < 16; ++i) {
        bytes.at(offset + i) = static_cast<std::byte>(static_cast<unsigned char>(name[i]));
    }
}

void put_string(std::vector<std::byte>& bytes, std::size_t offset, const std::string& value) {
    for (std::size_t i = 0; i < value.size(); ++i) {
        bytes.at(offset + i) = static_cast<std::byte>(static_cast<unsigned char>(value[i]));
    }
    bytes.at(offset + value.size()) = std::byte{0};
}

// dyld rejects an image with no __LINKEDIT segment or no LINKEDIT content, and the small images these load-command
// and segment tests build carry neither. parse_linked parses a copy that gains a read-only __LINKEDIT segment holding
// one 8-byte LC_FUNCTION_STARTS blob. Both commands follow the image's last load command, over 88 bytes that must be
// zero, and the blob sits at the first 8-byte boundary at or past the end of the file. The segment takes the first
// 16 KiB page above every segment's vm range, or the page below them all when none is free above. An image whose
// command region cannot be walked, that has no zeroed room for the two commands, or that already names a __LINKEDIT
// segment is parsed unchanged, so each rejection these tests expect still comes from the commands they build.
macosarm::macho::ParseResult parse_linked(const std::vector<std::byte>& image) {
    namespace parser = macosarm::macho;
    constexpr std::size_t kHeaderBytes = 32;
    constexpr std::size_t kSegmentBytes = 72;
    constexpr std::size_t kAddedBytes = kSegmentBytes + 16;
    constexpr std::uint64_t kPage = 0x4000;
    constexpr std::uint64_t kBlobBytes = 8;
    constexpr std::uint64_t kNoAddress = ~std::uint64_t{0};
    const auto read_le = [&image](std::size_t offset, std::size_t width) {
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < width; ++i) {
            value |= static_cast<std::uint64_t>(std::to_integer<unsigned>(image[offset + i])) << (i * 8);
        }
        return value;
    };
    if (image.size() < kHeaderBytes) {
        return parser::parse(image);
    }
    const auto command_count = static_cast<std::uint32_t>(read_le(16, 4));
    const auto command_bytes = static_cast<std::uint32_t>(read_le(20, 4));
    const std::size_t commands_end = kHeaderBytes + static_cast<std::size_t>(command_bytes);
    if (commands_end + kAddedBytes > image.size()) {
        return parser::parse(image);
    }
    std::uint64_t lowest = kNoAddress;
    std::uint64_t highest = 0;
    std::size_t cursor = kHeaderBytes;
    for (std::uint32_t index = 0; index < command_count; ++index) {
        if (commands_end - cursor < 8) {
            return parser::parse(image);
        }
        const std::uint64_t command = read_le(cursor, 4);
        const auto size = static_cast<std::size_t>(read_le(cursor + 4, 4));
        if (size < 8 || size > commands_end - cursor) {
            return parser::parse(image);
        }
        if (command == parser::kLcSegment64 && size >= kSegmentBytes) {
            std::string name;
            for (std::size_t i = 0; i < 16 && image[cursor + 8 + i] != std::byte{0}; ++i) {
                name.push_back(static_cast<char>(std::to_integer<unsigned char>(image[cursor + 8 + i])));
            }
            if (name == "__LINKEDIT") {
                return parser::parse(image);
            }
            const std::uint64_t vm_address = read_le(cursor + 24, 8);
            const std::uint64_t vm_size = read_le(cursor + 32, 8);
            const std::uint64_t vm_end = vm_size > kNoAddress - vm_address ? kNoAddress : vm_address + vm_size;
            lowest = vm_address < lowest ? vm_address : lowest;
            highest = vm_end > highest ? vm_end : highest;
        }
        cursor += size;
    }
    if (cursor != commands_end) {
        return parser::parse(image);
    }
    for (std::size_t offset = commands_end; offset < commands_end + kAddedBytes; ++offset) {
        if (image[offset] != std::byte{0}) {
            return parser::parse(image);
        }
    }
    std::uint64_t linkedit_address = 0;
    if (highest <= kNoAddress - 2 * kPage) {
        linkedit_address = (highest + kPage - 1) & ~(kPage - 1);
    } else if (lowest >= 2 * kPage) {
        linkedit_address = (lowest & ~(kPage - 1)) - kPage;
    } else {
        return parser::parse(image);
    }

    std::vector<std::byte> linked = image;
    const std::uint64_t blob_offset = (static_cast<std::uint64_t>(image.size()) + kBlobBytes - 1) & ~(kBlobBytes - 1);
    linked.resize(static_cast<std::size_t>(blob_offset + kBlobBytes), std::byte{0});
    put_u32(linked, 16, command_count + 2);
    put_u32(linked, 20, command_bytes + static_cast<std::uint32_t>(kAddedBytes));
    const std::size_t segment = commands_end;
    put_u32(linked, segment, parser::kLcSegment64);
    put_u32(linked, segment + 4, static_cast<std::uint32_t>(kSegmentBytes));
    put_name(linked, segment + 8, "__LINKEDIT");
    put_u64(linked, segment + 24, linkedit_address);
    put_u64(linked, segment + 32, kPage);
    put_u64(linked, segment + 40, blob_offset);
    put_u64(linked, segment + 48, kBlobBytes);
    put_u32(linked, segment + 56, 1);
    put_u32(linked, segment + 60, 1);
    const std::size_t starts = segment + kSegmentBytes;
    put_u32(linked, starts, parser::kLcFunctionStarts);
    put_u32(linked, starts + 4, 16);
    put_u32(linked, starts + 8, static_cast<std::uint32_t>(blob_offset));
    put_u32(linked, starts + 12, static_cast<std::uint32_t>(kBlobBytes));
    return parser::parse(linked);
}

std::vector<std::byte> valid_image() {
    constexpr std::uint32_t command_bytes = 72 + 24;
    std::vector<std::byte> bytes(0x200, std::byte{0});

    put_u32(bytes, 0, macosarm::macho::kMhMagic64);
    put_u32(bytes, 4, static_cast<std::uint32_t>(macosarm::macho::kCpuTypeArm64));
    put_u32(bytes, 8, static_cast<std::uint32_t>(macosarm::macho::kCpuSubtypeArm64All));
    put_u32(bytes, 12, macosarm::macho::kMhExecute);
    put_u32(bytes, 16, 2);
    put_u32(bytes, 20, command_bytes);
    put_u32(bytes, 24, 0x00200000U);
    put_u32(bytes, 28, 0);

    const std::size_t segment = 32;
    put_u32(bytes, segment, macosarm::macho::kLcSegment64);
    put_u32(bytes, segment + 4, 72);
    put_name(bytes, segment + 8, "__TEXT");
    put_u64(bytes, segment + 24, 0x100000000ULL);
    put_u64(bytes, segment + 32, 0x200ULL);
    put_u64(bytes, segment + 40, 0);
    put_u64(bytes, segment + 48, 0x200ULL);
    put_u32(bytes, segment + 56, 5);
    put_u32(bytes, segment + 60, 5);
    put_u32(bytes, segment + 64, 0);
    put_u32(bytes, segment + 68, 0);

    const std::size_t main = segment + 72;
    put_u32(bytes, main, macosarm::macho::kLcMain);
    put_u32(bytes, main + 4, 24);
    put_u64(bytes, main + 8, 0x100ULL);
    put_u64(bytes, main + 16, 0);

    return bytes;
}

std::vector<std::byte> metadata_image() {
    constexpr std::uint32_t command_bytes = 72 + 24 + 32 + 56 + 40 + 16 + 16 + 72;
    std::vector<std::byte> bytes(0x400, std::byte{0});

    put_u32(bytes, 0, macosarm::macho::kMhMagic64);
    put_u32(bytes, 4, static_cast<std::uint32_t>(macosarm::macho::kCpuTypeArm64));
    put_u32(bytes, 8, static_cast<std::uint32_t>(macosarm::macho::kCpuSubtypeArm64e));
    put_u32(bytes, 12, macosarm::macho::kMhExecute);
    put_u32(bytes, 16, 8);
    put_u32(bytes, 20, command_bytes);
    put_u32(bytes, 24, 0x00200000U);
    put_u32(bytes, 28, 0);

    constexpr std::size_t segment = 32;
    put_u32(bytes, segment, macosarm::macho::kLcSegment64);
    put_u32(bytes, segment + 4, 72);
    put_name(bytes, segment + 8, "__TEXT");
    put_u64(bytes, segment + 24, 0x100000000ULL);
    put_u64(bytes, segment + 32, 0x400ULL);
    put_u64(bytes, segment + 40, 0);
    put_u64(bytes, segment + 48, 0x320ULL);
    put_u32(bytes, segment + 56, 5);
    put_u32(bytes, segment + 60, 5);

    constexpr std::size_t main = 104;
    put_u32(bytes, main, macosarm::macho::kLcMain);
    put_u32(bytes, main + 4, 24);
    put_u64(bytes, main + 8, 0x300ULL);

    constexpr std::size_t dylinker = 128;
    put_u32(bytes, dylinker, macosarm::macho::kLcLoadDylinker);
    put_u32(bytes, dylinker + 4, 32);
    put_u32(bytes, dylinker + 8, 12);
    put_string(bytes, dylinker + 12, "/usr/lib/dyld");

    constexpr std::size_t dylib = 160;
    put_u32(bytes, dylib, macosarm::macho::kLcLoadDylib);
    put_u32(bytes, dylib + 4, 56);
    put_u32(bytes, dylib + 8, 24);
    put_u32(bytes, dylib + 12, 7);
    put_u32(bytes, dylib + 16, 0x00010002U);
    put_u32(bytes, dylib + 20, 0x00010000U);
    put_string(bytes, dylib + 24, "/usr/lib/libSystem.B.dylib");

    constexpr std::size_t rpath = 216;
    put_u32(bytes, rpath, macosarm::macho::kLcRpath);
    put_u32(bytes, rpath + 4, 40);
    put_u32(bytes, rpath + 8, 12);
    put_string(bytes, rpath + 12, "@loader_path/Frameworks");

    constexpr std::size_t exports = 256;
    put_u32(bytes, exports, macosarm::macho::kLcDyldExportsTrie);
    put_u32(bytes, exports + 4, 16);
    put_u32(bytes, exports + 8, 0x320);
    put_u32(bytes, exports + 12, 0x10);

    constexpr std::size_t fixups = 272;
    put_u32(bytes, fixups, macosarm::macho::kLcDyldChainedFixups);
    put_u32(bytes, fixups + 4, 16);
    put_u32(bytes, fixups + 8, 0x340);
    put_u32(bytes, fixups + 12, 0x20);

    // dyld walks LINKEDIT blobs from the start of the __LINKEDIT segment, so the exports trie at 0x320 and the
    // chained fixups at 0x340 sit in a read-only __LINKEDIT that begins at the first blob and runs to the end of the
    // file, while __TEXT's file range stops where __LINKEDIT starts. The segment command follows every command the
    // malformed-command tests below rewrite in place, and its own page keeps the two vm ranges apart.
    constexpr std::size_t linkedit = 288;
    put_u32(bytes, linkedit, macosarm::macho::kLcSegment64);
    put_u32(bytes, linkedit + 4, 72);
    put_name(bytes, linkedit + 8, "__LINKEDIT");
    put_u64(bytes, linkedit + 24, 0x100004000ULL);
    put_u64(bytes, linkedit + 32, 0x4000ULL);
    put_u64(bytes, linkedit + 40, 0x320ULL);
    put_u64(bytes, linkedit + 48, 0xe0ULL);
    put_u32(bytes, linkedit + 56, 1);
    put_u32(bytes, linkedit + 60, 1);

    return bytes;
}

std::vector<std::byte> dylib_image() {
    constexpr std::uint32_t command_bytes = 72 + 56;
    std::vector<std::byte> bytes(0x400, std::byte{0});

    put_u32(bytes, 0, macosarm::macho::kMhMagic64);
    put_u32(bytes, 4, static_cast<std::uint32_t>(macosarm::macho::kCpuTypeArm64));
    put_u32(bytes, 8, static_cast<std::uint32_t>(macosarm::macho::kCpuSubtypeArm64e));
    put_u32(bytes, 12, macosarm::macho::kMhDylib);
    put_u32(bytes, 16, 2);
    put_u32(bytes, 20, command_bytes);

    constexpr std::size_t segment = 32;
    put_u32(bytes, segment, macosarm::macho::kLcSegment64);
    put_u32(bytes, segment + 4, 72);
    put_name(bytes, segment + 8, "__TEXT");
    put_u64(bytes, segment + 24, 0x180000000ULL);
    put_u64(bytes, segment + 32, 0x400ULL);
    put_u64(bytes, segment + 40, 0);
    put_u64(bytes, segment + 48, 0x400ULL);
    put_u32(bytes, segment + 56, 5);
    put_u32(bytes, segment + 60, 5);

    constexpr std::size_t identity = 104;
    put_u32(bytes, identity, macosarm::macho::kLcIdDylib);
    put_u32(bytes, identity + 4, 56);
    put_u32(bytes, identity + 8, 24);
    put_u32(bytes, identity + 12, 9);
    put_u32(bytes, identity + 16, 0x00020304U);
    put_u32(bytes, identity + 20, 0x00020000U);
    put_string(bytes, identity + 24, "@rpath/libPhase13.dylib");

    return bytes;
}

} // namespace

int main() {
    {
        auto bytes = valid_image();
        const auto result = parse_linked(bytes);
        expect(static_cast<bool>(result), "valid arm64 Mach-O parses");
        expect(result.image.segments.size() == 2 && result.image.segments[1].name == "__LINKEDIT",
               "TEXT and the appended __LINKEDIT segment parsed");
        expect(!result.image.segments.empty() && result.image.segments[0].name == "__TEXT", "segment name parsed");
        expect(!result.image.segments.empty() && result.image.segments[0].vm_address == 0x100000000ULL,
               "segment vmaddr parsed");
        expect(result.image.has_entry_point, "LC_MAIN detected");
        expect(result.image.entry_file_offset == 0x100ULL, "entry file offset parsed");
    }

    {
        const auto result = parse_linked(metadata_image());
        expect(static_cast<bool>(result), "dyld metadata image parses");
        expect(result.image.cpu_subtype == macosarm::macho::kCpuSubtypeArm64e, "arm64e subtype preserved");
        expect(result.image.has_dynamic_linker, "dynamic linker detected");
        expect(result.image.dynamic_linker == "/usr/lib/dyld", "dynamic linker path parsed");
        expect(result.image.dependencies.size() == 1, "dylib dependency parsed");
        expect(result.image.dependencies[0].path == "/usr/lib/libSystem.B.dylib", "dylib path parsed");
        expect(result.image.dependencies[0].timestamp == 7, "dylib timestamp parsed");
        expect(result.image.dependencies[0].current_version == 0x00010002U, "dylib current version parsed");
        expect(result.image.dependencies[0].compatibility_version == 0x00010000U,
               "dylib compatibility version parsed");
        expect(result.image.dependencies[0].kind == macosarm::macho::DylibLoadKind::normal,
               "dylib load kind parsed");
        expect(result.image.runpaths.size() == 1 && result.image.runpaths[0] == "@loader_path/Frameworks",
               "LC_RPATH parsed");
        expect(result.image.exports_trie.present && result.image.exports_trie.offset == 0x320 &&
                   result.image.exports_trie.size == 0x10,
               "exports trie range parsed");
        expect(result.image.chained_fixups.present && result.image.chained_fixups.offset == 0x340 &&
                   result.image.chained_fixups.size == 0x20,
               "chained fixups range parsed");
        expect(macosarm::macho::dylib_load_kind_name(result.image.dependencies[0].kind) == "normal",
               "dylib load kind has stable name");
    }

    {
        const auto result = parse_linked(dylib_image());
        expect(static_cast<bool>(result), "MH_DYLIB image parses");
        expect(result.image.file_type == macosarm::macho::kMhDylib, "dylib file type preserved");
        expect(result.image.has_dylib_identity, "LC_ID_DYLIB detected");
        expect(result.image.dylib_identity.install_name == "@rpath/libPhase13.dylib",
               "dylib install name parsed");
        expect(result.image.dylib_identity.timestamp == 9, "dylib identity timestamp parsed");
        expect(result.image.dylib_identity.current_version == 0x00020304U,
               "dylib identity current version parsed");
        expect(result.image.dylib_identity.compatibility_version == 0x00020000U,
               "dylib identity compatibility version parsed");
        expect(!result.image.has_entry_point, "dylib does not require LC_MAIN");
    }

    {
        auto bytes = valid_image();
        put_u32(bytes, 12, macosarm::macho::kMhDylinker);
        const auto result = parse_linked(bytes);
        expect(static_cast<bool>(result), "MH_DYLINKER image parses");
        expect(result.image.file_type == macosarm::macho::kMhDylinker, "dylinker file type preserved");
    }

    {
        // One __TEXT segment at 0x100000000 with vmsize 0x200 carrying a single section_64.
        const auto section_image = [](std::uint64_t address, std::uint64_t size) {
            constexpr std::uint32_t segment_bytes = 72 + 80;
            std::vector<std::byte> bytes(0x200, std::byte{0});
            put_u32(bytes, 0, macosarm::macho::kMhMagic64);
            put_u32(bytes, 4, static_cast<std::uint32_t>(macosarm::macho::kCpuTypeArm64));
            put_u32(bytes, 8, static_cast<std::uint32_t>(macosarm::macho::kCpuSubtypeArm64All));
            put_u32(bytes, 12, macosarm::macho::kMhExecute);
            put_u32(bytes, 16, 2);
            put_u32(bytes, 20, segment_bytes + 24);
            put_u32(bytes, 24, 0x00200000U);

            constexpr std::size_t segment = 32;
            put_u32(bytes, segment, macosarm::macho::kLcSegment64);
            put_u32(bytes, segment + 4, segment_bytes);
            put_name(bytes, segment + 8, "__TEXT");
            put_u64(bytes, segment + 24, 0x100000000ULL);
            put_u64(bytes, segment + 32, 0x200ULL);
            put_u64(bytes, segment + 40, 0);
            put_u64(bytes, segment + 48, 0x200ULL);
            put_u32(bytes, segment + 56, 5);
            put_u32(bytes, segment + 60, 5);
            put_u32(bytes, segment + 64, 1);

            constexpr std::size_t section = segment + 72;
            put_name(bytes, section, "__text");
            put_name(bytes, section + 16, "__TEXT");
            put_u64(bytes, section + 32, address);
            put_u64(bytes, section + 40, size);

            constexpr std::size_t main = segment + segment_bytes;
            put_u32(bytes, main, macosarm::macho::kLcMain);
            put_u32(bytes, main + 4, 24);
            put_u64(bytes, main + 8, 0x100ULL);
            return bytes;
        };
        const auto rejected = [](const macosarm::macho::ParseResult& result, const std::string& message) {
            return result.error == macosarm::macho::ErrorCode::malformed_segment && result.message == message;
        };

        expect(static_cast<bool>(parse_linked(section_image(0x100000100ULL, 0x100ULL))),
               "section_64 ending exactly at its segment end parses");
        expect(static_cast<bool>(parse_linked(section_image(0x100000200ULL, 0))),
               "empty section_64 at its segment end parses");
        expect(rejected(parse_linked(section_image(0x0fffffff0ULL, 0x10ULL)),
                        "section_64 starts before its segment"),
               "section_64 starting before its segment rejected");
        expect(rejected(parse_linked(section_image(0x100000100ULL, 0x101ULL)),
                        "section_64 ends beyond its segment"),
               "section_64 ending past its segment rejected");
        expect(rejected(parse_linked(section_image(0x100000300ULL, 0)),
                        "section_64 ends beyond its segment"),
               "section_64 starting past its segment rejected");
        expect(rejected(parse_linked(section_image(0x100000000ULL, 0x8000000000000000ULL)),
                        "section_64 size is too large"),
               "section_64 size with the sign bit set rejected");

        // dyld's validSegments requires cmdsize == 72 + nsects * 80. Clearing nsects leaves 80 bytes of padding past
        // an empty section table, and raising it to 2 overruns the unchanged 152-byte command.
        auto padded = section_image(0x100000100ULL, 0x100ULL);
        put_u32(padded, 32 + 64, 0);
        expect(rejected(parse_linked(padded), "LC_SEGMENT_64 cmdsize does not match its section table"),
               "segment command padded past its section table rejected");
        auto overrun = section_image(0x100000100ULL, 0x100ULL);
        put_u32(overrun, 32 + 64, 2);
        expect(rejected(parse_linked(overrun), "LC_SEGMENT_64 cmdsize does not match its section table"),
               "segment command too small for its section table rejected");
    }

    {
        std::vector<std::byte> bytes(8, std::byte{0});
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::truncated, "short header rejected");
    }

    {
        auto bytes = valid_image();
        put_u32(bytes, 0, 0xfeedfaceU);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::bad_magic, "32-bit/bad magic rejected");
    }

    {
        auto bytes = valid_image();
        put_u32(bytes, 4, 0x01000007U);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::unsupported_cpu, "x86_64 image rejected");
    }

    {
        auto bytes = valid_image();
        put_u32(bytes, 12, 8);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::unsupported_file_type,
               "unsupported Mach-O file type rejected");
    }

    {
        auto bytes = valid_image();
        put_u32(bytes, 20, 0xfffffff0U);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_load_commands,
               "oversized command region rejected");
    }

    {
        auto bytes = valid_image();
        put_u32(bytes, 32 + 4, 4);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_load_commands,
               "undersized load command rejected");
    }

    {
        // dyld's forEachLoadCommand rejects a cmdsize that is not a multiple of 4. The appended command uses an
        // unrecognized cmd that the parser skips, so the aligned control parses and only the misaligned size fails.
        auto bytes = valid_image();
        constexpr std::size_t extra = 32 + 72 + 24;
        put_u32(bytes, 16, 3);
        put_u32(bytes, 20, 72 + 24 + 12);
        put_u32(bytes, extra, 0x7fffU);
        put_u32(bytes, extra + 4, 12);
        expect(parse_linked(bytes).error == macosarm::macho::ErrorCode::none,
               "4-byte-aligned unrecognized load command accepted");

        put_u32(bytes, 20, 72 + 24 + 10);
        put_u32(bytes, extra + 4, 10);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_load_commands &&
                   result.message == "load-command size is not a multiple of 4",
               "load command with cmdsize not a multiple of 4 rejected");
    }

    {
        // dyld's validStructureLoadCommands rejects any load command carrying LC_REQ_DYLD that it does not recognize.
        // The control uses the same unrecognized cmd without the required bit, which the parser skips, so only the
        // required bit makes the second parse fail.
        auto bytes = valid_image();
        constexpr std::size_t extra = 32 + 72 + 24;
        put_u32(bytes, 16, 3);
        put_u32(bytes, 20, 72 + 24 + 16);
        put_u32(bytes, extra, 0x7fffU);
        put_u32(bytes, extra + 4, 16);
        expect(parse_linked(bytes).error == macosarm::macho::ErrorCode::none,
               "unrecognized optional load command skipped");

        put_u32(bytes, extra, 0x7fffU | macosarm::macho::kLcReqDyld);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_load_commands &&
                   result.message == "unknown required load command",
               "unrecognized LC_REQ_DYLD load command rejected");
    }

    {
        // LC_SUB_UMBRELLA, LC_SUB_CLIENT and LC_SUB_LIBRARY carry one lc_str right after the load-command header, and
        // dyld's validStructureLoadCommands runs stringOverflow on it. The parser accepts a NUL-terminated string inside
        // the command and rejects a command too short for the offset, an offset at or past cmdsize and a string whose
        // only NUL lies past cmdsize, even when that NUL is still inside the file.
        constexpr std::size_t extra = 32 + 72 + 24;
        constexpr std::uint32_t sub_commands[] = {0x13U, 0x14U, 0x15U};
        for (const std::uint32_t command : sub_commands) {
            const std::string label = "LC_SUB command " + std::to_string(command);
            auto bytes = valid_image();
            const auto rejected = [&bytes]() {
                const auto result = parse_linked(bytes);
                return result.error == macosarm::macho::ErrorCode::malformed_load_commands &&
                       result.message == "load-command string extends past its command";
            };
            put_u32(bytes, 16, 3);
            put_u32(bytes, 20, 72 + 24 + 24);
            put_u32(bytes, extra, command);
            put_u32(bytes, extra + 4, 24);
            put_u32(bytes, extra + 8, 12);
            put_string(bytes, extra + 12, "Umbrella");
            expect(parse_linked(bytes).error == macosarm::macho::ErrorCode::none,
                   label + " with a terminated string accepted");

            // "Umbrella" fills bytes 12 to 19, so a 16-byte command cuts it before its NUL at byte 20.
            put_u32(bytes, 20, 72 + 24 + 16);
            put_u32(bytes, extra + 4, 16);
            expect(rejected(), label + " string running past cmdsize rejected");

            put_u32(bytes, 20, 72 + 24 + 24);
            put_u32(bytes, extra + 4, 24);
            put_u32(bytes, extra + 8, 24);
            expect(rejected(), label + " string offset at cmdsize rejected");

            put_u32(bytes, extra + 8, 0xffffffffU);
            expect(rejected(), label + " string offset past the image rejected");

            put_u32(bytes, 20, 72 + 24 + 8);
            put_u32(bytes, extra + 4, 8);
            expect(rejected(), label + " command without room for its string offset rejected");
        }
    }

    {
        // LC_LINKER_OPTION is a 12-byte linker_option_command of cmd, cmdsize and count, followed by count
        // NUL-terminated strings. dyld's validSemanticsLinkerOptions walks those strings from the header's end
        // and rejects the command once a string's NUL would land past cmdsize. Empty strings still count, so
        // "-lz", its NUL and eight zero padding bytes hold nine options in a 24-byte command, and a tenth
        // would start at cmdsize. A command too small to hold count is rejected even when the bytes after it
        // read as a zero count.
        constexpr std::size_t extra = 32 + 72 + 24;
        constexpr std::uint32_t kDashLz = 0x007a6c2dU;  // "-lz" and its NUL, little-endian
        constexpr std::uint32_t kDashLzz = 0x7a7a6c2dU; // "-lzz" with no NUL
        struct LinkerOptionCase {
            std::uint32_t command_size;
            std::uint32_t count;
            std::uint32_t first_option_bytes;
            bool accepted;
            const char* label;
        };
        const LinkerOptionCase cases[] = {
            {24, 0, kDashLz, true, "LC_LINKER_OPTION with no options accepted"},
            {24, 1, kDashLz, true, "LC_LINKER_OPTION with one terminated option accepted"},
            {24, 9, kDashLz, true, "LC_LINKER_OPTION whose empty padding options end at cmdsize accepted"},
            {24, 10, kDashLz, false, "LC_LINKER_OPTION with an option starting at cmdsize rejected"},
            {24, 0xffffffffU, kDashLz, false, "LC_LINKER_OPTION with a huge option count rejected"},
            {16, 1, kDashLz, true, "LC_LINKER_OPTION option ending on its last byte accepted"},
            {16, 1, kDashLzz, false, "LC_LINKER_OPTION option whose NUL lies past cmdsize rejected"},
            {8, 0, kDashLz, false, "LC_LINKER_OPTION too small for its count rejected"},
        };
        auto bytes = valid_image();
        put_u32(bytes, 16, 3);
        put_u32(bytes, extra, 0x2dU);
        put_u32(bytes, extra + 16, 0);
        put_u32(bytes, extra + 20, 0);
        for (const LinkerOptionCase& test_case : cases) {
            put_u32(bytes, 20, 72 + 24 + test_case.command_size);
            put_u32(bytes, extra + 4, test_case.command_size);
            put_u32(bytes, extra + 8, test_case.count);
            put_u32(bytes, extra + 12, test_case.first_option_bytes);
            const auto result = parse_linked(bytes);
            if (test_case.accepted) {
                expect(result.error == macosarm::macho::ErrorCode::none, test_case.label);
            } else {
                expect(result.error == macosarm::macho::ErrorCode::malformed_load_commands &&
                           result.message == "malformed LC_LINKER_OPTION command",
                       test_case.label);
            }
        }
    }

    {
        // LC_FILESET_ENTRY carries its entry_id lc_str after vmaddr and fileoff, behind a 32-byte fixed part. The parser
        // used to skip it unchecked; dyld string-checks it like the LC_SUB_* commands.
        constexpr std::size_t extra = 32 + 72 + 24;
        auto bytes = valid_image();
        const auto rejected = [&bytes]() {
            const auto result = parse_linked(bytes);
            return result.error == macosarm::macho::ErrorCode::malformed_load_commands &&
                   result.message == "load-command string extends past its command";
        };
        put_u32(bytes, 16, 3);
        put_u32(bytes, 20, 72 + 24 + 48);
        put_u32(bytes, extra, 0x35U | macosarm::macho::kLcReqDyld);
        put_u32(bytes, extra + 4, 48);
        put_u64(bytes, extra + 8, 0x100000000ULL);
        put_u64(bytes, extra + 16, 0);
        put_u32(bytes, extra + 24, 32);
        put_string(bytes, extra + 32, "com.example");
        expect(parse_linked(bytes).error == macosarm::macho::ErrorCode::none,
               "LC_FILESET_ENTRY with a terminated entry_id accepted");

        // "com.example" fills bytes 32 to 42, so a 40-byte command cuts it before its NUL at byte 43.
        put_u32(bytes, 20, 72 + 24 + 40);
        put_u32(bytes, extra + 4, 40);
        expect(rejected(), "LC_FILESET_ENTRY entry_id running past cmdsize rejected");

        put_u32(bytes, 20, 72 + 24 + 48);
        put_u32(bytes, extra + 4, 48);
        put_u32(bytes, extra + 24, 48);
        expect(rejected(), "LC_FILESET_ENTRY entry_id offset at cmdsize rejected");

        put_u32(bytes, 20, 72 + 24 + 24);
        put_u32(bytes, extra + 4, 24);
        expect(rejected(), "LC_FILESET_ENTRY without room for its entry_id offset rejected");
    }

    {
        auto bytes = valid_image();
        put_u64(bytes, 32 + 40, 0x1f0);
        put_u64(bytes, 32 + 48, 0x40);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_segment, "segment past EOF rejected");
    }

    {
        auto bytes = valid_image();
        put_u32(bytes, 32 + 64, 1);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_segment, "section table overflow rejected");
    }

    {
        // dyld rejects a segment that maps more file bytes than it reserves in memory.
        auto bytes = valid_image();
        put_u64(bytes, 32 + 32, 0x100ULL);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_segment,
               "segment filesize larger than vmsize rejected");
    }

    {
        // dyld rejects a segment whose [vmaddr, vmaddr + vmsize) range wraps past 2^64, including one that ends
        // exactly at 2^64. Only __TEXT's vmaddr moves, so its file range and LC_MAIN offset stay valid.
        const auto parse_with_text_address = [](std::uint64_t vm_address) {
            auto bytes = valid_image();
            put_u64(bytes, 32 + 24, vm_address);
            return parse_linked(bytes);
        };
        expect(parse_with_text_address(0xffffffffffffff00ULL).error == macosarm::macho::ErrorCode::malformed_segment,
               "segment vm range wrapping 64 bits rejected");
        expect(parse_with_text_address(0xfffffffffffffe00ULL).error == macosarm::macho::ErrorCode::malformed_segment,
               "segment vm range ending exactly at 2^64 rejected");
        expect(static_cast<bool>(parse_with_text_address(0xfffffffffffffdffULL)),
               "segment vm range ending at the last 64-bit address accepted");
    }

    {
        // A non-mapped segment with vmsize 0 and initprot 0, such as the __LLVM bitcode segment, may still carry
        // file bytes whatever its flags. Current dyld rejects the same segment once any initprot bit is set, even
        // with the SG_NORELOC flag older dyld exempted. It follows LC_MAIN at offset 128 and maps file bytes
        // 0x200-0x240 appended past the 0x200-byte image, as its file content may not overlap __TEXT's.
        const auto parse_with_unallocated_segment = [](std::uint32_t initial_protection, std::uint32_t flags) {
            auto bytes = valid_image();
            bytes.resize(0x240, std::byte{0});
            put_u32(bytes, 16, 3);
            put_u32(bytes, 20, 72 + 24 + 72);
            constexpr std::size_t extra = 32 + 72 + 24;
            put_u32(bytes, extra, macosarm::macho::kLcSegment64);
            put_u32(bytes, extra + 4, 72);
            put_name(bytes, extra + 8, "__LLVM");
            put_u64(bytes, extra + 24, 0x100000200ULL);
            put_u64(bytes, extra + 32, 0);
            put_u64(bytes, extra + 40, 0x200ULL);
            put_u64(bytes, extra + 48, 0x40ULL);
            put_u32(bytes, extra + 56, 3);
            put_u32(bytes, extra + 60, initial_protection);
            put_u32(bytes, extra + 64, 0);
            put_u32(bytes, extra + 68, flags);
            return parse_linked(bytes);
        };
        constexpr std::uint32_t kSgNoReloc = 0x4U;
        for (const std::uint32_t flags : {0U, kSgNoReloc}) {
            const auto accepted = parse_with_unallocated_segment(0U, flags);
            const std::string label = "vmsize 0, initprot 0 segment with flags " + std::to_string(flags);
            expect(static_cast<bool>(accepted), label + " may carry file bytes");
            // parse_linked appends its __LINKEDIT segment after __LLVM, so the image has three segments.
            expect(accepted.image.segments.size() == 3 && accepted.image.segments[1].name == "__LLVM" &&
                       accepted.image.segments[1].vm_size == 0 &&
                       accepted.image.segments[1].file_size == 0x40ULL,
                   label + " keeps its parsed sizes");
            for (const std::uint32_t initial_protection : {1U, 3U}) {
                const auto rejected = parse_with_unallocated_segment(initial_protection, flags);
                expect(rejected.error == macosarm::macho::ErrorCode::malformed_segment &&
                           rejected.message == "LC_SEGMENT_64 filesize exceeds vmsize",
                       "vmsize 0 segment with file bytes, initprot " + std::to_string(initial_protection) +
                           " and flags " + std::to_string(flags) + " is rejected");
            }
        }
    }

    {
        // dyld rejects a segment whose non-empty vm or file range intersects an earlier segment's, while empty
        // ranges never overlap. A second segment follows LC_MAIN at offset 128 in an image grown to 0x400 bytes,
        // so __TEXT keeps vm range [0x100000000, 0x100000200) and file range [0, 0x200).
        const auto parse_with_second_segment = [](std::uint64_t vm_address, std::uint64_t vm_size,
                                                  std::uint64_t file_offset, std::uint64_t file_size) {
            auto bytes = valid_image();
            bytes.resize(0x400, std::byte{0});
            put_u32(bytes, 16, 3);
            put_u32(bytes, 20, 72 + 24 + 72);
            constexpr std::size_t extra = 32 + 72 + 24;
            put_u32(bytes, extra, macosarm::macho::kLcSegment64);
            put_u32(bytes, extra + 4, 72);
            put_name(bytes, extra + 8, "__DATA");
            put_u64(bytes, extra + 24, vm_address);
            put_u64(bytes, extra + 32, vm_size);
            put_u64(bytes, extra + 40, file_offset);
            put_u64(bytes, extra + 48, file_size);
            put_u32(bytes, extra + 56, 3);
            put_u32(bytes, extra + 60, 3);
            put_u32(bytes, extra + 64, 0);
            put_u32(bytes, extra + 68, 0);
            return parse_linked(bytes);
        };
        const auto rejected = [](const macosarm::macho::ParseResult& result, const std::string& message) {
            return result.error == macosarm::macho::ErrorCode::malformed_segment && result.message == message;
        };
        const std::string vm_overlap = "LC_SEGMENT_64 vm range overlaps an earlier segment";
        const std::string file_overlap = "LC_SEGMENT_64 file range overlaps an earlier segment";

        expect(static_cast<bool>(parse_with_second_segment(0x100000200ULL, 0x200ULL, 0x200ULL, 0x200ULL)),
               "segment starting exactly at the earlier segment's vm and file ends parses");
        expect(static_cast<bool>(parse_with_second_segment(0x0ffffff00ULL, 0x100ULL, 0x200ULL, 0x100ULL)),
               "segment ending exactly at the earlier segment's vm start parses");
        expect(static_cast<bool>(parse_with_second_segment(0, 0x100000000ULL, 0, 0)),
               "__PAGEZERO-style segment with an empty file range may share fileoff 0");
        expect(static_cast<bool>(parse_with_second_segment(0x100000100ULL, 0, 0x100ULL, 0)),
               "empty segment inside the earlier segment's ranges parses");
        expect(rejected(parse_with_second_segment(0x1000001ffULL, 0x200ULL, 0x200ULL, 0x200ULL), vm_overlap),
               "segment starting inside the earlier segment's vm range rejected");
        expect(rejected(parse_with_second_segment(0x0ffffff00ULL, 0x101ULL, 0x200ULL, 0x100ULL), vm_overlap),
               "segment ending inside the earlier segment's vm range rejected");
        expect(rejected(parse_with_second_segment(0x0fffff000ULL, 0x2000ULL, 0x200ULL, 0x200ULL), vm_overlap),
               "segment enclosing the earlier segment's vm range rejected");
        expect(rejected(parse_with_second_segment(0x100000200ULL, 0x200ULL, 0x1ffULL, 0x200ULL), file_overlap),
               "segment starting inside the earlier segment's file range rejected");
        expect(rejected(parse_with_second_segment(0x100000200ULL, 0x200ULL, 0x100ULL, 0x40ULL), file_overlap),
               "segment inside the earlier segment's file range rejected");
    }

    {
        // dyld rejects a segment whose initprot sets bits outside VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE.
        // It skips that test for __TEXT and __LINKEDIT, which it holds to exact protections instead. A second
        // segment follows LC_MAIN at offset 128 in an image grown to 0x400 bytes, clear of __TEXT's ranges.
        const auto parse_with_second_protection = [](const char* name, std::uint32_t initial_protection) {
            auto bytes = valid_image();
            bytes.resize(0x400, std::byte{0});
            put_u32(bytes, 16, 3);
            put_u32(bytes, 20, 72 + 24 + 72);
            constexpr std::size_t extra = 32 + 72 + 24;
            put_u32(bytes, extra, macosarm::macho::kLcSegment64);
            put_u32(bytes, extra + 4, 72);
            put_name(bytes, extra + 8, name);
            put_u64(bytes, extra + 24, 0x100000200ULL);
            put_u64(bytes, extra + 32, 0x200ULL);
            put_u64(bytes, extra + 40, 0x200ULL);
            put_u64(bytes, extra + 48, 0x200ULL);
            put_u32(bytes, extra + 56, 7);
            put_u32(bytes, extra + 60, initial_protection);
            put_u32(bytes, extra + 64, 0);
            put_u32(bytes, extra + 68, 0);
            if (std::string(name) == "__LINKEDIT") {
                // parse_linked leaves an image that already has a __LINKEDIT segment alone, so give this one the
                // LINKEDIT blob dyld requires: 8 bytes of function starts at the segment's file offset.
                constexpr std::size_t starts = extra + 72;
                put_u32(bytes, 16, 4);
                put_u32(bytes, 20, 72 + 24 + 72 + 16);
                put_u32(bytes, starts, macosarm::macho::kLcFunctionStarts);
                put_u32(bytes, starts + 4, 16);
                put_u32(bytes, starts + 8, 0x200);
                put_u32(bytes, starts + 12, 8);
            }
            return parse_linked(bytes);
        };
        const auto rejected = [](const macosarm::macho::ParseResult& result) {
            return result.error == macosarm::macho::ErrorCode::malformed_segment &&
                   result.message == "LC_SEGMENT_64 initprot has invalid bits set";
        };

        expect(static_cast<bool>(parse_with_second_protection("__DATA", 0x7U)),
               "segment initprot using only read, write and execute bits parses");
        expect(static_cast<bool>(parse_with_second_protection("__DATA", 0U)),
               "segment initprot with no bits set parses");
        expect(rejected(parse_with_second_protection("__DATA", 0x8U)),
               "segment initprot with the first bit past VM_PROT_EXECUTE rejected");
        expect(rejected(parse_with_second_protection("__DATA", 0x80000003U)),
               "segment initprot with the top bit set rejected");
        expect(static_cast<bool>(parse_with_second_protection("__LINKEDIT", 0x9U)),
               "__LINKEDIT initprot skips the invalid-bits test");

        auto bytes = valid_image();
        put_u32(bytes, 32 + 60, 0xdU);
        expect(static_cast<bool>(parse_linked(bytes)), "__TEXT initprot skips the invalid-bits test");
    }

    {
        auto bytes = valid_image();
        put_u64(bytes, 32 + 72 + 8, 0x400);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_load_commands,
               "entrypoint past EOF rejected");
    }

    {
        // dyld rejects an LC_MAIN whose cmdsize is not exactly sizeof(entry_point_command), so a truncated and a
        // padded command both fail even when sizeofcmds changes with them and keeps the command region consistent.
        for (const std::uint32_t main_size : {16U, 32U}) {
            auto bytes = valid_image();
            put_u32(bytes, 20, 72U + main_size);
            put_u32(bytes, 32 + 72 + 4, main_size);
            const auto result = parse_linked(bytes);
            expect(result.error == macosarm::macho::ErrorCode::malformed_load_commands &&
                       result.message == "LC_MAIN cmdsize is not sizeof(entry_point_command)",
                   "LC_MAIN cmdsize " + std::to_string(main_size) + " rejected");
        }
    }

    {
        auto bytes = metadata_image();
        put_u32(bytes, 128 + 8, 32);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_dynamic_linker,
               "dynamic linker path outside command rejected");
    }

    {
        auto bytes = metadata_image();
        put_u32(bytes, 160 + 8, 56);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_dylib,
               "dylib path outside command rejected");
    }

    {
        auto bytes = metadata_image();
        put_u32(bytes, 216 + 8, 40);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_runpath,
               "runpath outside command rejected");
    }

    {
        // dyld's stringOverflow also rejects a path with no NUL before the end of its load command. Each case fills
        // everything from the minimum path offset to cmdsize with non-NUL bytes, so the path cannot terminate.
        struct UnterminatedPathCase {
            std::vector<std::byte> (*image)();
            std::size_t command;
            std::size_t path_offset;
            std::size_t command_size;
            macosarm::macho::ErrorCode error;
            const char* label;
        };
        const UnterminatedPathCase cases[] = {
            {metadata_image, 128, 12, 32, macosarm::macho::ErrorCode::malformed_dynamic_linker,
             "unterminated dynamic linker path rejected"},
            {metadata_image, 160, 24, 56, macosarm::macho::ErrorCode::malformed_dylib,
             "unterminated dylib path rejected"},
            {metadata_image, 216, 12, 40, macosarm::macho::ErrorCode::malformed_runpath,
             "unterminated runpath rejected"},
            {dylib_image, 104, 24, 56, macosarm::macho::ErrorCode::malformed_dylib_identity,
             "unterminated dylib identity path rejected"},
        };
        for (const auto& item : cases) {
            auto bytes = item.image();
            for (std::size_t i = item.command + item.path_offset; i < item.command + item.command_size; ++i) {
                bytes.at(i) = std::byte{0x61};
            }
            expect(parse_linked(bytes).error == item.error, item.label);
        }
    }

    {
        auto bytes = metadata_image();
        put_u32(bytes, 256 + 8, 0x3f0);
        put_u32(bytes, 256 + 12, 0x40);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_linkedit_data,
               "linkedit range past EOF rejected");
    }

    {
        auto bytes = metadata_image();
        put_u32(bytes, 272, macosarm::macho::kLcDyldExportsTrie);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::duplicate_exports_trie,
               "duplicate exports trie rejected");
    }

    {
        auto bytes = metadata_image();
        put_u32(bytes, 160, macosarm::macho::kLcLoadDylinker);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::duplicate_dynamic_linker,
               "duplicate dynamic linker rejected");
    }

    {
        auto bytes = dylib_image();
        put_u32(bytes, 104 + 8, 56);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_dylib_identity,
               "dylib identity path outside command rejected");
    }

    {
        auto bytes = dylib_image();
        put_u32(bytes, 104, 0x99);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::missing_dylib_identity,
               "MH_DYLIB without LC_ID_DYLIB rejected");
    }

    {
        auto bytes = dylib_image();
        put_u32(bytes, 16, 3);
        put_u32(bytes, 20, 72 + 56 + 56);
        constexpr std::size_t duplicate = 160;
        put_u32(bytes, duplicate, macosarm::macho::kLcIdDylib);
        put_u32(bytes, duplicate + 4, 56);
        put_u32(bytes, duplicate + 8, 24);
        put_string(bytes, duplicate + 24, "@rpath/libDuplicate.dylib");
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::duplicate_dylib_identity,
               "duplicate LC_ID_DYLIB rejected");
    }

    {
        auto bytes = dylib_image();
        put_u32(bytes, 12, macosarm::macho::kMhExecute);
        const auto result = parse_linked(bytes);
        expect(result.error == macosarm::macho::ErrorCode::malformed_dylib_identity,
               "LC_ID_DYLIB in executable rejected");
    }

    {
        // dyld's validStructureLoadCommands holds LC_SEGMENT to a 56-byte segment_command plus 68 bytes per 32-bit
        // section, LC_ENCRYPTION_INFO to its 20-byte encryption_info_command, and LC_FUNCTION_VARIANTS and
        // LC_FUNCTION_VARIANT_FIXUPS to a 16-byte linkedit_data_command. The parser models none of them, so each is
        // appended after LC_MAIN at offset 128 and ends before the 0x100 entry point, leaving its cmdsize and nsects
        // as the only fields that decide whether the image parses.
        using macosarm::macho::ErrorCode;
        constexpr std::uint32_t kLcSegment = 0x01U;
        constexpr std::uint32_t kLcEncryptionInfo = 0x21U;
        constexpr std::uint32_t kLcFunctionVariants = 0x37U;
        constexpr std::uint32_t kLcFunctionVariantFixups = 0x38U;
        const auto parse_with_extra_command = [](std::uint32_t command, std::uint32_t command_size,
                                                 std::uint32_t section_count = 0) {
            auto bytes = valid_image();
            put_u32(bytes, 16, 3);
            put_u32(bytes, 20, 72 + 24 + command_size);
            constexpr std::size_t extra = 32 + 72 + 24;
            put_u32(bytes, extra, command);
            put_u32(bytes, extra + 4, command_size);
            if (section_count != 0) {
                put_u32(bytes, extra + 48, section_count);
            }
            return parse_linked(bytes);
        };
        const auto rejected = [](const macosarm::macho::ParseResult& result, ErrorCode error,
                                 const std::string& message) {
            return result.error == error && result.message == message;
        };
        const std::string segment_error = "LC_SEGMENT size does not match number of sections";
        const std::string encryption_error = "LC_ENCRYPTION_INFO cmdsize is not 20";
        const std::string variant_error = "function-variant command cmdsize is not 16";

        expect(static_cast<bool>(parse_with_extra_command(kLcSegment, 56)),
               "LC_SEGMENT with no sections and a 56-byte cmdsize parses");
        expect(static_cast<bool>(parse_with_extra_command(kLcSegment, 56 + 68, 1)),
               "LC_SEGMENT with one section and a 124-byte cmdsize parses");
        expect(rejected(parse_with_extra_command(kLcSegment, 56 + 68), ErrorCode::malformed_segment, segment_error),
               "LC_SEGMENT cmdsize larger than its sections rejected");
        expect(rejected(parse_with_extra_command(kLcSegment, 56, 1), ErrorCode::malformed_segment, segment_error),
               "LC_SEGMENT cmdsize smaller than its sections rejected");
        expect(rejected(parse_with_extra_command(kLcSegment, 52), ErrorCode::malformed_segment, segment_error),
               "LC_SEGMENT cmdsize below segment_command rejected");
        // 0x40000000 sections of 68 bytes total 0x1100000000 bytes, which wraps to 0 in 32 bits and would match 56.
        expect(rejected(parse_with_extra_command(kLcSegment, 56, 0x40000000U), ErrorCode::malformed_segment,
                        segment_error),
               "LC_SEGMENT nsects whose section bytes wrap 32 bits rejected");

        expect(static_cast<bool>(parse_with_extra_command(kLcEncryptionInfo, 20)),
               "LC_ENCRYPTION_INFO with a 20-byte cmdsize parses");
        expect(rejected(parse_with_extra_command(kLcEncryptionInfo, 16), ErrorCode::malformed_encryption_info,
                        encryption_error),
               "LC_ENCRYPTION_INFO cmdsize below encryption_info_command rejected");
        expect(rejected(parse_with_extra_command(kLcEncryptionInfo, 24), ErrorCode::malformed_encryption_info,
                        encryption_error),
               "LC_ENCRYPTION_INFO cmdsize above encryption_info_command rejected");

        for (const std::uint32_t command : {kLcFunctionVariants, kLcFunctionVariantFixups}) {
            const std::string name =
                command == kLcFunctionVariants ? "LC_FUNCTION_VARIANTS" : "LC_FUNCTION_VARIANT_FIXUPS";
            expect(static_cast<bool>(parse_with_extra_command(command, 16)), name + " with a 16-byte cmdsize parses");
            expect(rejected(parse_with_extra_command(command, 8), ErrorCode::malformed_linkedit_data, variant_error),
                   name + " cmdsize below linkedit_data_command rejected");
            expect(rejected(parse_with_extra_command(command, 24), ErrorCode::malformed_linkedit_data, variant_error),
                   name + " cmdsize above linkedit_data_command rejected");
        }
    }

    expect(macosarm::macho::error_name(macosarm::macho::ErrorCode::malformed_dynamic_linker) ==
               "malformed_dynamic_linker",
           "dyld parser errors have stable names");
    expect(macosarm::macho::error_name(macosarm::macho::ErrorCode::missing_dylib_identity) ==
               "missing_dylib_identity",
           "dylib identity errors have stable names");
    expect(macosarm::macho::error_name(macosarm::macho::ErrorCode::missing_linked_dylib) ==
               "missing_linked_dylib",
           "linked dylib errors have stable names");

    if (failures != 0) {
        std::cerr << failures << " test(s) failed\n";
        return EXIT_FAILURE;
    }

    std::cout << "all Mach-O parser tests passed\n";
    return EXIT_SUCCESS;
}
