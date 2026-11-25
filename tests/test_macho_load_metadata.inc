#include "macosarm/macho.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

int meta_failures = 0;

void meta_expect(bool condition, const std::string& label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++meta_failures;
    }
}

void meta_put_u32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i) {
        bytes.at(offset + i) = static_cast<std::byte>((value >> (i * 8U)) & 0xffU);
    }
}

void meta_put_u64(std::vector<std::byte>& bytes, std::size_t offset, std::uint64_t value) {
    for (std::size_t i = 0; i < 8; ++i) {
        bytes.at(offset + i) = static_cast<std::byte>((value >> (i * 8U)) & 0xffU);
    }
}

// Load-command offsets inside load_metadata_image(); linkedit payloads sit in 0x360-0x400.
constexpr std::size_t kMetaSymtab = 128;
constexpr std::size_t kMetaDysymtab = 152;
constexpr std::size_t kMetaUuid = 232;
constexpr std::size_t kMetaBuild = 256;
constexpr std::size_t kMetaSource = 288;
constexpr std::size_t kMetaSignature = 304;
constexpr std::size_t kMetaStarts = 320;
constexpr std::size_t kMetaDataInCode = 336;
constexpr std::size_t kMetaLinkedit = 352;

void meta_command(std::vector<std::byte>& bytes, std::size_t at, std::uint32_t command, std::uint32_t size,
                  std::uint32_t first, std::uint32_t second) {
    meta_put_u32(bytes, at, command);
    meta_put_u32(bytes, at + 4, size);
    meta_put_u32(bytes, at + 8, first);
    meta_put_u32(bytes, at + 12, second);
}

std::vector<std::byte> load_metadata_image() {
    using namespace macosarm::macho;
    std::vector<std::byte> bytes(0x400, std::byte{0});
    meta_put_u32(bytes, 0, kMhMagic64);
    meta_put_u32(bytes, 4, static_cast<std::uint32_t>(kCpuTypeArm64));
    meta_put_u32(bytes, 8, static_cast<std::uint32_t>(kCpuSubtypeArm64e));
    meta_put_u32(bytes, 12, kMhExecute);
    meta_put_u32(bytes, 16, 11U);
    meta_put_u32(bytes, 20, 72U + 24U + 24U + 80U + 24U + 32U + 16U * 4U + 72U);

    meta_command(bytes, 32, kLcSegment64, 72, 0, 0);
    meta_put_u64(bytes, 32 + 24, 0x100000000ULL);
    meta_put_u64(bytes, 32 + 32, 0x400ULL);
    meta_put_u64(bytes, 32 + 48, 0x360ULL);
    meta_put_u32(bytes, 32 + 56, 5);
    meta_put_u32(bytes, 32 + 60, 5);
    meta_command(bytes, 104, kLcMain, 24, 0x300, 0);

    meta_command(bytes, kMetaSymtab, kLcSymtab, 24, 0x360, 2);
    meta_put_u32(bytes, kMetaSymtab + 16, 0x380);
    meta_put_u32(bytes, kMetaSymtab + 20, 0x20);
    meta_command(bytes, kMetaDysymtab, kLcDysymtab, 80, 0, 1);
    meta_put_u32(bytes, kMetaDysymtab + 16, 1);
    meta_put_u32(bytes, kMetaDysymtab + 20, 1);
    meta_put_u32(bytes, kMetaDysymtab + 24, 2);
    meta_put_u32(bytes, kMetaDysymtab + 56, 0x3a0);
    meta_put_u32(bytes, kMetaDysymtab + 60, 2);

    meta_put_u32(bytes, kMetaUuid, kLcUuid);
    meta_put_u32(bytes, kMetaUuid + 4, 24);
    for (std::size_t i = 0; i < 16; ++i) {
        bytes.at(kMetaUuid + 8 + i) = static_cast<std::byte>(0xa0U + i);
    }

    meta_command(bytes, kMetaBuild, kLcBuildVersion, 32, 1, 0x001b0000U);
    meta_put_u32(bytes, kMetaBuild + 16, 0x001b0100U);
    meta_put_u32(bytes, kMetaBuild + 20, 1);
    meta_put_u32(bytes, kMetaBuild + 24, 3);
    meta_put_u32(bytes, kMetaBuild + 28, 0x04d20000U);
    meta_put_u32(bytes, kMetaSource, kLcSourceVersion);
    meta_put_u32(bytes, kMetaSource + 4, 16);
    meta_put_u64(bytes, kMetaSource + 8, 0x0000010203040506ULL);

    meta_command(bytes, kMetaSignature, kLcCodeSignature, 16, 0x3c0, 0x40);
    meta_command(bytes, kMetaStarts, kLcFunctionStarts, 16, 0x3a8, 8);
    meta_command(bytes, kMetaDataInCode, kLcDataInCode, 16, 0x3b0, 8);
    meta_command(bytes, kMetaLinkedit, kLcSegment64, 72, 0, 0);
    const std::string linkedit_name = "__LINKEDIT";
    for (std::size_t i = 0; i < linkedit_name.size(); ++i) {
        bytes.at(kMetaLinkedit + 8 + i) = static_cast<std::byte>(linkedit_name[i]);
    }
    meta_put_u64(bytes, kMetaLinkedit + 24, 0x100000400ULL);
    meta_put_u64(bytes, kMetaLinkedit + 32, 0x400ULL);
    meta_put_u64(bytes, kMetaLinkedit + 40, 0x360ULL);
    meta_put_u64(bytes, kMetaLinkedit + 48, 0xa0ULL);
    meta_put_u32(bytes, kMetaLinkedit + 56, 1);
    meta_put_u32(bytes, kMetaLinkedit + 60, 1);
    return bytes;
}

// Appends a 24-byte LC_UUID after an image's last load command and counts it in ncmds and sizeofcmds. The
// metadata image's load commands end at 0x1a8, well below its 0x360 linkedit payloads. A fixture that writes
// another command over the LC_UUID at kMetaUuid calls this to keep the LC_UUID dyld requires, from the fall 2025
// epoch for MH_EXECUTE and from the fall 2021 epoch for MH_DYLIB and MH_DYLINKER.
void meta_append_uuid(std::vector<std::byte>& bytes) {
    using namespace macosarm::macho;
    const auto read_header_word = [&bytes](std::size_t at) {
        std::uint32_t value = 0;
        for (std::size_t i = 0; i < 4; ++i) {
            value |= static_cast<std::uint32_t>(bytes.at(at + i)) << (8U * i);
        }
        return value;
    };
    const std::uint32_t command_count = read_header_word(16);
    const std::uint32_t commands_size = read_header_word(20);
    const std::size_t at = 32U + commands_size;
    meta_put_u32(bytes, at, kLcUuid);
    meta_put_u32(bytes, at + 4, 24);
    for (std::size_t i = 0; i < 16; ++i) {
        bytes.at(at + 8 + i) = static_cast<std::byte>(0xb0U + i);
    }
    meta_put_u32(bytes, 16, command_count + 1U);
    meta_put_u32(bytes, 20, commands_size + 24U);
}

std::uint32_t meta_get_u32(const std::vector<std::byte>& bytes, std::size_t offset) {
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(bytes.at(offset + i)) << (8U * i);
    }
    return value;
}

// Appends a dylib_command naming path after an image's last load command and counts it in ncmds and sizeofcmds.
// The name starts straight after the 24-byte dylib_command, whose timestamp and versions stay 0, and cmdsize rounds
// the command up to a multiple of 8 that leaves at least one NUL after the name.
void meta_append_dylib(std::vector<std::byte>& bytes, std::uint32_t command, const std::string& path) {
    const std::uint32_t command_count = meta_get_u32(bytes, 16);
    const std::uint32_t commands_size = meta_get_u32(bytes, 20);
    const std::size_t at = 32U + commands_size;
    const std::size_t size = (24U + path.size() + 8U) & ~static_cast<std::size_t>(7);
    meta_command(bytes, at, command, static_cast<std::uint32_t>(size), 24U, 0U);
    for (std::size_t i = 16; i < size; ++i) {
        bytes.at(at + i) = std::byte{0};
    }
    for (std::size_t i = 0; i < path.size(); ++i) {
        bytes.at(at + 24 + i) = static_cast<std::byte>(path[i]);
    }
    meta_put_u32(bytes, 16, command_count + 1U);
    meta_put_u32(bytes, 20, commands_size + static_cast<std::uint32_t>(size));
}

// MH_DYLDLINK, and the install names meta_link_dyld_managed gives a libSystem dylib and links an executable against.
constexpr std::uint32_t kMetaDyldLinkFlag = 0x4U;
const char* const kMetaLibSystemComponent = "/usr/lib/system/libmeta.dylib";
const char* const kMetaLibSystem = "/usr/lib/libSystem.B.dylib";

// Gives a dyld-managed image the dylib commands that dyld's validSemanticsInstallName and validSemanticsLinkedDylibs
// check before any segment rule. An MH_DYLIB gets an LC_ID_DYLIB in /usr/lib/system/, the libSystem directory whose
// dylibs may link nothing even from the spring 2025 epoch, and an MH_EXECUTE with MH_DYLDLINK set links libSystem.
// Either command is 56 bytes. Static executables and MH_DYLINKER images are not dyld-managed and are left alone.
void meta_link_dyld_managed(std::vector<std::byte>& bytes) {
    using namespace macosarm::macho;
    const std::uint32_t file_type = meta_get_u32(bytes, 12);
    if (file_type == kMhDylib) {
        meta_append_dylib(bytes, kLcIdDylib, kMetaLibSystemComponent);
    } else if (file_type == kMhExecute && (meta_get_u32(bytes, 24) & kMetaDyldLinkFlag) != 0) {
        meta_append_dylib(bytes, kLcLoadDylib, kMetaLibSystem);
    }
}

} // namespace

int macho_load_metadata_main() {
    namespace m = macosarm::macho;

    {
        const auto result = m::parse(load_metadata_image());
        meta_expect(static_cast<bool>(result), "load-command metadata image parses");
        const auto& image = result.image;
        const auto& symbols = image.symbol_table;
        meta_expect(symbols.present && symbols.symbol_offset == 0x360 && symbols.symbol_count == 2 &&
                        symbols.string_offset == 0x380 && symbols.string_size == 0x20,
                    "LC_SYMTAB ranges are preserved");
        const auto& dynamic = image.dynamic_symbol_table;
        meta_expect(dynamic.present && dynamic.local_symbol_count == 1 && dynamic.external_symbol_index == 1 &&
                        dynamic.external_symbol_count == 1 && dynamic.undefined_symbol_index == 2 &&
                        dynamic.indirect_symbol_offset == 0x3a0 && dynamic.indirect_symbol_count == 2,
                    "LC_DYSYMTAB partitions and indirect table are preserved");
        bool uuid_matches = image.has_uuid;
        for (std::size_t i = 0; i < image.uuid.size(); ++i) {
            uuid_matches = uuid_matches && image.uuid[i] == static_cast<std::uint8_t>(0xa0U + i);
        }
        meta_expect(uuid_matches, "LC_UUID bytes are preserved in file order");
        meta_expect(image.build_versions.size() == 1 && image.build_versions[0].platform == 1 &&
                        image.build_versions[0].minimum_os == 0x001b0000U &&
                        image.build_versions[0].sdk == 0x001b0100U && image.build_versions[0].tools.size() == 1 &&
                        image.build_versions[0].tools[0].tool == 3 &&
                        image.build_versions[0].tools[0].version == 0x04d20000U,
                    "LC_BUILD_VERSION platform, versions and tools are preserved");
        meta_expect(image.has_source_version && image.source_version == 0x0000010203040506ULL,
                    "LC_SOURCE_VERSION is preserved");
        meta_expect(image.code_signature.present && image.code_signature.offset == 0x3c0 &&
                        image.code_signature.size == 0x40,
                    "LC_CODE_SIGNATURE range is preserved");
        meta_expect(image.function_starts.present && image.function_starts.offset == 0x3a8 &&
                        image.function_starts.size == 8,
                    "LC_FUNCTION_STARTS range is preserved");
        meta_expect(image.data_in_code.present && image.data_in_code.offset == 0x3b0 && image.data_in_code.size == 8,
                    "LC_DATA_IN_CODE range is preserved");
    }

    // Each case changes one field of the valid image, so parsing must stop at that command with its own error.
    using Bytes = std::vector<std::byte>;
    const auto expect_error = [](auto mutate, m::ErrorCode expected, const std::string& label) {
        Bytes bytes = load_metadata_image();
        mutate(bytes);
        const auto result = m::parse(bytes);
        meta_expect(!result && result.error == expected,
                    label + " (got " + std::string(m::error_name(result.error)) + ")");
    };
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSymtab + 12, 0x100); }, m::ErrorCode::malformed_symbol_table,
                 "LC_SYMTAB symbol entries past the image are rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSymtab + 20, 0x100); }, m::ErrorCode::malformed_symbol_table,
                 "LC_SYMTAB string table past the image is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 60, 0x40); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB indirect table past the image is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaBuild + 20, 2); }, m::ErrorCode::malformed_build_version,
                 "LC_BUILD_VERSION tool table past its command is rejected");
    // cmdsize must equal build_version_command plus the tool table, so ntools = 0 leaves the 8-byte tool entry
    // as trailing bytes that dyld's load-command structure check rejects.
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaBuild + 20, 0); }, m::ErrorCode::malformed_build_version,
                 "LC_BUILD_VERSION cmdsize past its tool table is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSignature + 12, 0x100); }, m::ErrorCode::malformed_linkedit_data,
                 "LC_CODE_SIGNATURE range past the image is rejected");
    // LC_UUID must be exactly 24 bytes, so the second copy reuses the 24-byte LC_MAIN at offset 104, ahead of the
    // original LC_UUID, where only the duplicate rule can reject it.
    expect_error([](Bytes& b) { meta_put_u32(b, 104, m::kLcUuid); }, m::ErrorCode::duplicate_load_command,
                 "a second LC_UUID is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSignature, m::kLcSourceVersion); },
                 m::ErrorCode::duplicate_load_command, "a second LC_SOURCE_VERSION is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDataInCode, m::kLcFunctionStarts); },
                 m::ErrorCode::duplicate_load_command, "a second LC_FUNCTION_STARTS is rejected");
    // The 16-byte LC_SOURCE_VERSION slot is smaller than each fixed-size command below.
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSource, m::kLcUuid); }, m::ErrorCode::malformed_uuid,
                 "a 16-byte LC_UUID is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSource, m::kLcSymtab); }, m::ErrorCode::malformed_symbol_table,
                 "a 16-byte LC_SYMTAB is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSource, m::kLcDysymtab); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "a 16-byte LC_DYSYMTAB is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSource, m::kLcBuildVersion); },
                 m::ErrorCode::malformed_build_version, "a 16-byte LC_BUILD_VERSION is rejected");

    // Ranges are summed in 64 bits, so offsets and counts near UINT32_MAX cannot wrap back inside the image.
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSymtab + 8, 0xfffffff0U); }, m::ErrorCode::malformed_symbol_table,
                 "LC_SYMTAB symoff wrapping 32 bits is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSymtab + 16, 0xfffffff0U); }, m::ErrorCode::malformed_symbol_table,
                 "LC_SYMTAB stroff wrapping 32 bits is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 56, 0xfffffffcU); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB indirectsymoff wrapping 32 bits is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaBuild + 20, 0x20000000U); }, m::ErrorCode::malformed_build_version,
                 "LC_BUILD_VERSION ntools whose table size wraps 32 bits is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDataInCode + 8, 0xfffffffcU); },
                 m::ErrorCode::malformed_linkedit_data, "LC_DATA_IN_CODE dataoff wrapping 32 bits is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDataInCode + 12, 0x100); }, m::ErrorCode::malformed_linkedit_data,
                 "LC_DATA_IN_CODE range past the image is rejected");
    // cmdsize values that still cover load_command but not the command's own fixed layout.
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaUuid + 4, 16); }, m::ErrorCode::malformed_uuid,
                 "LC_UUID cmdsize below uuid_command is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSource + 4, 8); }, m::ErrorCode::malformed_source_version,
                 "LC_SOURCE_VERSION cmdsize below source_version_command is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDataInCode + 4, 8); }, m::ErrorCode::malformed_linkedit_data,
                 "LC_DATA_IN_CODE cmdsize below linkedit_data_command is rejected");
    // LC_SYMTAB must be exactly 24 bytes, so the second copy reuses the 24-byte LC_UUID slot, where only the
    // duplicate rule can reject it.
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaUuid, m::kLcSymtab); }, m::ErrorCode::duplicate_load_command,
                 "a second LC_SYMTAB is rejected");
    // A 104-byte LC_SYMTAB over the LC_DYSYMTAB slot leaves ten load commands that still end exactly at
    // sizeofcmds, so only the exact-size rule can reject the oversized cmdsize.
    expect_error(
        [](Bytes& b) {
            meta_put_u32(b, 16, 10U);
            meta_put_u32(b, kMetaSymtab + 4, 104);
        },
        m::ErrorCode::malformed_symbol_table, "LC_SYMTAB cmdsize above symtab_command is rejected");
    // A 104-byte LC_DYSYMTAB over the LC_UUID slot leaves ten load commands that still end exactly at
    // sizeofcmds, so only the exact-size rule can reject the oversized cmdsize.
    expect_error(
        [](Bytes& b) {
            meta_put_u32(b, 16, 10U);
            meta_put_u32(b, kMetaDysymtab + 4, 104);
        },
        m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB cmdsize above dysymtab_command is rejected");
    // A 56-byte LC_UUID over the LC_BUILD_VERSION slot leaves ten load commands that still end exactly at
    // sizeofcmds, so only the exact-size rule can reject the oversized cmdsize.
    expect_error(
        [](Bytes& b) {
            meta_put_u32(b, 16, 10U);
            meta_put_u32(b, kMetaUuid + 4, 56);
        },
        m::ErrorCode::malformed_uuid, "LC_UUID cmdsize above uuid_command is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaStarts, m::kLcCodeSignature); }, m::ErrorCode::duplicate_load_command,
                 "a second LC_CODE_SIGNATURE is rejected");

    // LC_DYSYMTAB partitions index the LC_SYMTAB nlist array, so they need that table and must fit inside its
    // nsyms. The valid image already ends the undefined partition exactly at nsyms; LC_SYMSEG (0x3) is skipped.
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaSymtab, 0x3U); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB without LC_SYMTAB is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 12, 3); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB local symbols past nsyms are rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 28, 1); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB undefined symbols past nsyms are rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 16, 0xffffffffU); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB iextdefsym wrapping 32 bits is rejected");

    // dyld also needs the partitions back to back from index 0. Each image below keeps every partition inside
    // nsyms = 2 and still ends the undefined partition at nsyms, so only one of those ordering rules can reject it.
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 8, 1); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB ilocalsym other than 0 is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 12, 0); },
                 m::ErrorCode::malformed_dynamic_symbol_table,
                 "LC_DYSYMTAB iextdefsym other than nlocalsym is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 20, 0); },
                 m::ErrorCode::malformed_dynamic_symbol_table,
                 "LC_DYSYMTAB iundefsym other than iextdefsym + nextdefsym is rejected");

    // The other LC_DYSYMTAB file tables hold 8-byte table-of-contents and relocation entries, 56-byte modules and
    // 4-byte external references. Each table below starts at offset 0 and each count is the smallest past 0x400.
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 36, 0x81); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB table of contents past the image is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 44, 19); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB module table past the image is rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 52, 0x101); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB external refs past the image are rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 68, 0x81); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB external relocs past the image are rejected");
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 76, 0x81); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB local relocs past the image are rejected");
    // 0x20000000 eight-byte entries total exactly 2^32 bytes, which a 32-bit size would wrap to 0.
    expect_error([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 36, 0x20000000U); },
                 m::ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB ntoc wrapping 32 bits is rejected");
    {
        // Tables that end exactly at the end of the file are still inside it. The table of contents, module table
        // and external references sit outside dyld's LINKEDIT blob walk, so all three may end at 0x400 even where
        // they overlap other tables. Local and external relocations are LINKEDIT blobs, which may not overlap, so
        // the code signature shrinks into the 8-byte gap at 0x3b8 and frees 0x3c0-0x400 for two 0x20-byte
        // relocation tables. Each case ends one of them at the image end, with the other just below it.
        for (const bool local_last : {false, true}) {
            Bytes bytes = load_metadata_image();
            meta_put_u32(bytes, kMetaDysymtab + 36, 0x80);
            meta_put_u32(bytes, kMetaDysymtab + 40, 0x3c8);
            meta_put_u32(bytes, kMetaDysymtab + 44, 1);
            meta_put_u32(bytes, kMetaDysymtab + 52, 0x100);
            meta_put_u32(bytes, kMetaSignature + 8, 0x3b8U);
            meta_put_u32(bytes, kMetaSignature + 12, 8U);
            meta_put_u32(bytes, kMetaDysymtab + 64, local_last ? 0x3c0U : 0x3e0U);
            meta_put_u32(bytes, kMetaDysymtab + 68, 4);
            meta_put_u32(bytes, kMetaDysymtab + 72, local_last ? 0x3e0U : 0x3c0U);
            meta_put_u32(bytes, kMetaDysymtab + 76, 4);
            const auto result = m::parse(bytes);
            meta_expect(static_cast<bool>(result),
                        std::string("LC_DYSYMTAB file tables ending at the image end parse with ") +
                            (local_last ? "local" : "external") + " relocations last (got " +
                            std::string(m::error_name(result.error)) + ": " + result.message + ")");
        }
    }
    {
        // dyld counts the dynamic symbol table as iundefsym + nundefsym and rejects an image whose LC_SYMTAB nsyms
        // differs. An empty external partition with the undefined partition moved down to index 1 keeps every
        // partition contiguous and inside nsyms = 2, so only that count rule can reject it.
        Bytes bytes = load_metadata_image();
        meta_put_u32(bytes, kMetaDysymtab + 20, 0);
        meta_put_u32(bytes, kMetaDysymtab + 24, 1);
        const auto result = m::parse(bytes);
        const std::string reported(result.message);
        meta_expect(!result && result.error == m::ErrorCode::malformed_dynamic_symbol_table &&
                        reported.find("LC_DYSYMTAB symbol count differs from LC_SYMTAB nsyms") != std::string::npos,
                    "LC_DYSYMTAB whose undefined partition ends before nsyms is rejected (got " +
                        std::string(m::error_name(result.error)) + ": " + reported + ")");
    }
    {
        // dyld rejects LC_DYSYMTAB local or external relocations beside LC_DYLD_CHAINED_FIXUPS at every SDK epoch.
        // LC_DYLD_CHAINED_FIXUPS reuses the LC_DATA_IN_CODE slot and range, and one 8-byte relocation entry at
        // offset 0 stays inside the image, so only the fixup-encoding conflict can reject it.
        const auto chained_image = [](std::size_t count_field, std::uint32_t relocation_count) {
            Bytes bytes = load_metadata_image();
            meta_command(bytes, kMetaDataInCode, m::kLcDyldChainedFixups, 16, 0x3b0, 8);
            meta_put_u32(bytes, kMetaDysymtab + count_field, relocation_count);
            return bytes;
        };
        // nextrel sits at LC_DYSYMTAB +68 and nlocrel at +76.
        const auto plain = m::parse(chained_image(76, 0));
        meta_expect(static_cast<bool>(plain),
                    "LC_DYLD_CHAINED_FIXUPS beside empty LC_DYSYMTAB relocation tables parses (got " +
                        std::string(m::error_name(plain.error)) + ")");
        const auto expect_conflict = [&](std::size_t count_field, const std::string& message,
                                         const std::string& label) {
            const auto result = m::parse(chained_image(count_field, 1));
            const std::string reported(result.message);
            meta_expect(!result && result.error == m::ErrorCode::malformed_linkedit_data &&
                            reported.find(message) != std::string::npos,
                        label + " (got " + std::string(m::error_name(result.error)) + ": " + reported + ")");
        };
        expect_conflict(76, "image contains both LC_DYLD_CHAINED_FIXUPS and local relocations",
                        "LC_DYLD_CHAINED_FIXUPS beside a local relocation is rejected");
        expect_conflict(68, "image contains both LC_DYLD_CHAINED_FIXUPS and external relocations",
                        "LC_DYLD_CHAINED_FIXUPS beside an external relocation is rejected");
    }

    {
        // Zippered images carry one LC_BUILD_VERSION per platform, so only a repeated platform is a duplicate.
        Bytes bytes = load_metadata_image();
        meta_command(bytes, kMetaUuid, m::kLcBuildVersion, 24, 6, 0x000e0000U);
        meta_put_u32(bytes, kMetaUuid + 16, 0x000e0000U);
        meta_put_u32(bytes, kMetaUuid + 20, 0);
        // The replaced LC_UUID moves after the last load command, as a macOS 27 SDK MH_EXECUTE needs one.
        meta_append_uuid(bytes);
        const auto zippered = m::parse(bytes);
        meta_expect(static_cast<bool>(zippered) && zippered.image.has_uuid &&
                        zippered.image.build_versions.size() == 2 && zippered.image.build_versions[0].platform == 6 &&
                        zippered.image.build_versions[0].tools.empty() &&
                        zippered.image.build_versions[1].platform == 1,
                    "LC_BUILD_VERSION accepts one command per platform");
        meta_put_u32(bytes, kMetaUuid + 8, 1);
        const auto repeated = m::parse(bytes);
        meta_expect(!repeated && repeated.error == m::ErrorCode::duplicate_load_command,
                    "LC_BUILD_VERSION repeating a platform is rejected (got " +
                        std::string(m::error_name(repeated.error)) + ")");
    }

    {
        // dyld's validSemanticsUUID requires an LC_UUID from the fall 2025 epoch for MH_EXECUTE but from the fall
        // 2021 epoch for MH_DYLIB, and an image naming no platform has no epoch. Each case starts from the macOS
        // metadata image, sets its file type and its LC_BUILD_VERSION minos and sdk, and may retag its LC_UUID as
        // LC_SYMSEG (0x3), which the parser skips, so ncmds and sizeofcmds stay unchanged. An sdk of 0 retags the
        // LC_BUILD_VERSION the same way. The image's first segment is unnamed, so a dyld-managed MH_DYLIB that passes
        // the LC_UUID rule stops at the later missing-__TEXT check, which shows the LC_UUID rule did not reject it.
        struct UuidRuleCase {
            std::uint32_t file_type;
            std::uint32_t sdk;
            bool with_uuid;
            m::ErrorCode error;
            const char* message;
            const char* label;
        };
        const char* const missing_uuid_message = "missing LC_UUID load command";
        const char* const missing_text_message = "missing __TEXT segment";
        const UuidRuleCase uuid_rule_cases[] = {
            {m::kMhExecute, 0x001b0100U, false, m::ErrorCode::missing_uuid, missing_uuid_message,
             "macOS 27.1 SDK MH_EXECUTE without LC_UUID is rejected"},
            {m::kMhExecute, 0x001a0000U, false, m::ErrorCode::missing_uuid, missing_uuid_message,
             "macOS 26.0 SDK, the fall 2025 epoch, rejects an MH_EXECUTE without LC_UUID"},
            {m::kMhExecute, 0x000f0400U, false, m::ErrorCode::none, "",
             "macOS 15.4 SDK, a spring 2025 release, accepts an MH_EXECUTE without LC_UUID"},
            {m::kMhExecute, 0x000c0000U, false, m::ErrorCode::none, "",
             "macOS 12.0 SDK, the fall 2021 dylib epoch, accepts an MH_EXECUTE without LC_UUID"},
            {m::kMhExecute, 0U, false, m::ErrorCode::none, "",
             "an MH_EXECUTE naming no platform needs no LC_UUID"},
            {m::kMhExecute, 0x001b0100U, true, m::ErrorCode::none, "",
             "macOS 27.1 SDK MH_EXECUTE with LC_UUID parses"},
            {m::kMhDylib, 0x000c0000U, false, m::ErrorCode::missing_uuid, missing_uuid_message,
             "macOS 12.0 SDK, the fall 2021 epoch, rejects an MH_DYLIB without LC_UUID"},
            {m::kMhDylib, 0x001b0100U, false, m::ErrorCode::missing_uuid, missing_uuid_message,
             "macOS 27.1 SDK MH_DYLIB without LC_UUID is rejected"},
            {m::kMhDylib, 0x000b0300U, false, m::ErrorCode::malformed_segment, missing_text_message,
             "macOS 11.3 SDK, a spring 2021 release, lets an MH_DYLIB without LC_UUID reach the __TEXT check"},
            {m::kMhDylib, 0x000c0000U, true, m::ErrorCode::malformed_segment, missing_text_message,
             "a macOS 12.0 SDK MH_DYLIB with LC_UUID reaches the __TEXT check"},
            {m::kMhDylib, 0U, false, m::ErrorCode::malformed_segment, missing_text_message,
             "an MH_DYLIB naming no platform reaches the __TEXT check without LC_UUID"},
        };
        for (const UuidRuleCase& rule_case : uuid_rule_cases) {
            Bytes uuid_bytes = load_metadata_image();
            meta_put_u32(uuid_bytes, 12, rule_case.file_type);
            if (rule_case.sdk == 0U) {
                meta_put_u32(uuid_bytes, kMetaBuild, 0x3U);
            } else {
                meta_put_u32(uuid_bytes, kMetaBuild + 12, rule_case.sdk);
                meta_put_u32(uuid_bytes, kMetaBuild + 16, rule_case.sdk);
            }
            if (!rule_case.with_uuid) {
                meta_put_u32(uuid_bytes, kMetaUuid, 0x3U);
            }
            // dyld's install-name rule runs straight after the LC_UUID rule, so each MH_DYLIB gets the LC_ID_DYLIB it
            // needs to reach the missing-__TEXT check.
            meta_link_dyld_managed(uuid_bytes);
            const auto uuid_result = m::parse(uuid_bytes);
            const std::string reported(uuid_result.message);
            const bool matched =
                rule_case.error == m::ErrorCode::none
                    ? (static_cast<bool>(uuid_result) && uuid_result.image.has_uuid == rule_case.with_uuid)
                    : (!uuid_result && uuid_result.error == rule_case.error && reported == rule_case.message);
            meta_expect(matched, std::string(rule_case.label) + " (got " +
                                     std::string(m::error_name(uuid_result.error)) + ": " + reported + ")");
        }
    }

    {
        // dyld requires each section_64 to keep [addr, addr + size) inside its segment's [vmaddr, vmaddr + vmsize)
        // and rejects a size with the sign bit set. Both sections of this __TEXT segment lie inside it and __const
        // ends exactly at vmaddr + vmsize. Each case below rewrites one section's addr and size.
        constexpr std::size_t kSegment = 32;
        constexpr std::size_t kText = kSegment + 72;
        constexpr std::size_t kConst = kText + 80;
        constexpr std::uint64_t kBase = 0x100000000ULL;
        const auto put_name = [](Bytes& bytes, std::size_t at, const std::string& name) {
            for (std::size_t i = 0; i < name.size(); ++i) {
                bytes.at(at + i) = static_cast<std::byte>(name[i]);
            }
        };
        const auto section_image = [&]() {
            Bytes bytes(0x408, std::byte{0});
            meta_put_u32(bytes, 0, m::kMhMagic64);
            meta_put_u32(bytes, 4, static_cast<std::uint32_t>(m::kCpuTypeArm64));
            meta_put_u32(bytes, 8, static_cast<std::uint32_t>(m::kCpuSubtypeArm64e));
            meta_put_u32(bytes, 12, m::kMhExecute);
            meta_put_u32(bytes, 16, 4U);
            meta_put_u32(bytes, 20, 72U + 2U * 80U + 24U + 72U + 16U);

            meta_command(bytes, kSegment, m::kLcSegment64, 72U + 2U * 80U, 0, 0);
            put_name(bytes, kSegment + 8, "__TEXT");
            meta_put_u64(bytes, kSegment + 24, kBase);
            meta_put_u64(bytes, kSegment + 32, 0x400ULL);
            meta_put_u64(bytes, kSegment + 48, 0x400ULL);
            meta_put_u32(bytes, kSegment + 56, 5);
            meta_put_u32(bytes, kSegment + 60, 5);
            meta_put_u32(bytes, kSegment + 64, 2);

            put_name(bytes, kText, "__text");
            put_name(bytes, kText + 16, "__TEXT");
            meta_put_u64(bytes, kText + 32, kBase + 0x100ULL);
            meta_put_u64(bytes, kText + 40, 0x100ULL);
            meta_put_u32(bytes, kText + 48, 0x100);
            meta_put_u32(bytes, kText + 52, 2);
            meta_put_u32(bytes, kText + 64, 0x80000400U); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS

            put_name(bytes, kConst, "__const");
            put_name(bytes, kConst + 16, "__TEXT");
            meta_put_u64(bytes, kConst + 32, kBase + 0x300ULL);
            meta_put_u64(bytes, kConst + 40, 0x100ULL);
            meta_put_u32(bytes, kConst + 48, 0x300);
            meta_put_u32(bytes, kConst + 52, 3);

            meta_command(bytes, kConst + 80, m::kLcMain, 24, 0x180, 0);
            constexpr std::size_t linkedit = kConst + 80 + 24;
            meta_command(bytes, linkedit, m::kLcSegment64, 72, 0, 0);
            put_name(bytes, linkedit + 8, "__LINKEDIT");
            meta_put_u64(bytes, linkedit + 24, kBase + 0x400);
            meta_put_u64(bytes, linkedit + 32, 8);
            meta_put_u64(bytes, linkedit + 40, 0x400);
            meta_put_u64(bytes, linkedit + 48, 8);
            meta_put_u32(bytes, linkedit + 56, 1);
            meta_put_u32(bytes, linkedit + 60, 1);
            meta_command(bytes, linkedit + 72, m::kLcFunctionStarts, 16, 0x400, 8);
            return bytes;
        };

        const auto valid = m::parse(section_image());
        meta_expect(static_cast<bool>(valid) && valid.image.segments.size() == 2 &&
                        valid.image.segments[0].name == "__TEXT" && valid.image.segments[0].vm_size == 0x400ULL,
                    "section_64 table inside its segment parses (got " + std::string(m::error_name(valid.error)) + ")");
        const auto expect_section = [&](std::size_t section, std::uint64_t address, std::uint64_t size, bool accepted,
                                        const std::string& label) {
            Bytes bytes = section_image();
            meta_put_u64(bytes, section + 32, address);
            meta_put_u64(bytes, section + 40, size);
            const auto result = m::parse(bytes);
            meta_expect(accepted ? static_cast<bool>(result)
                                 : !result && result.error == m::ErrorCode::malformed_segment,
                        label + " (got " + std::string(m::error_name(result.error)) + ")");
        };
        expect_section(kConst, kBase + 0x400ULL, 0, true, "an empty section_64 at its segment end parses");
        expect_section(kText, kBase - 0x10ULL, 0x20ULL, false, "a section_64 starting before its segment is rejected");
        expect_section(kConst, kBase + 0x300ULL, 0x101ULL, false,
                       "a section_64 ending one byte past its segment is rejected");
        expect_section(kConst, kBase + 0x401ULL, 0, false, "an empty section_64 past its segment end is rejected");
        expect_section(kText, kBase + 0x100ULL, 0x8000000000000000ULL, false,
                       "a section_64 size with the sign bit set is rejected");
        // Summing addr + size here wraps to 0x100, so only a subtraction-based bound rejects this range.
        expect_section(kConst, 0xffffffffffffff00ULL, 0x200ULL, false,
                       "a section_64 whose addr + size wraps 64 bits is rejected");
    }

    {
        // dyld's validStructureLinkedit sorts the LINKEDIT blobs by file offset and rejects a blob that overlaps the
        // blob or __LINKEDIT start before it, runs past the end of __LINKEDIT, or sits off its alignment. The metadata
        // image packs 0x360-0x400 with a 0x20-byte symbol table, 0x20 bytes of strings, an 8-byte indirect symbol
        // table, 8 bytes each of function starts and data in code and, after an 8-byte gap, a 0x40-byte code
        // signature. linkedit_size 0 keeps the default __LINKEDIT range. Otherwise the existing r-- __LINKEDIT
        // segment maps linkedit_size bytes from linkedit_offset. mutate then moves blobs, and sdk
        // sets the minimum OS and SDK of the macOS LC_BUILD_VERSION.
        struct LinkeditCase {
            std::uint32_t linkedit_offset;
            std::uint32_t linkedit_size;
            void (*mutate)(Bytes&);
            std::uint32_t sdk;
            const char* error;
            const char* label;
        };
        constexpr std::uint32_t kLinkeditMacOs1013Sdk = 0x000a0d00U;
        constexpr std::uint32_t kLinkeditMacOs1014Sdk = 0x000a0e00U;
        constexpr std::uint32_t kLinkeditMacOs1015Sdk = 0x000a0f00U;
        constexpr std::uint32_t kLinkeditMacOs27Sdk = 0x001b0100U;
        void (*const misalign_starts)(Bytes&) = [](Bytes& b) {
            meta_put_u32(b, kMetaStarts + 8, 0x3acU);
            meta_put_u32(b, kMetaStarts + 12, 4U);
        };
        void (*const misalign_signature)(Bytes&) = [](Bytes& b) {
            meta_put_u32(b, kMetaSignature + 8, 0x3c4U);
            meta_put_u32(b, kMetaSignature + 12, 0x3cU);
        };
        const LinkeditCase linkedit_cases[] = {
            {0, 0, nullptr, kLinkeditMacOs27Sdk, "", "LINKEDIT blobs packed in file-offset order parse"},
            {0x360, 0xa0, nullptr, kLinkeditMacOs27Sdk, "", "a __LINKEDIT segment holding every blob parses"},
            {0x370, 0x90, nullptr, kLinkeditMacOs27Sdk, "LINKEDIT overlap of start of LINKEDIT and symbol table",
             "a symbol table before the start of __LINKEDIT is rejected"},
            {0x360, 0x54, nullptr, kLinkeditMacOs27Sdk,
             "LINKEDIT content 'data in code' extends beyond end of segment",
             "data in code past the end of __LINKEDIT is rejected"},
            {0, 0, [](Bytes& b) { meta_put_u32(b, kMetaSymtab + 20, 0x24U); }, kLinkeditMacOs27Sdk,
             "LINKEDIT overlap of symbol table strings and indirect symbol table",
             "strings running into the indirect symbol table are rejected"},
            {0, 0, [](Bytes& b) { meta_put_u32(b, kMetaDataInCode + 8, 0x3a8U); }, kLinkeditMacOs27Sdk,
             "LINKEDIT overlap of function starts and data in code",
             "data in code at the function starts offset is rejected"},
            {0, 0, [](Bytes& b) { meta_put_u32(b, kMetaSignature + 8, 0x3a8U); }, kLinkeditMacOs27Sdk,
             "LINKEDIT overlap of code signature and function starts",
             "blobs at one offset keep load-command order, so the earlier code signature is named first"},
            {0, 0,
             [](Bytes& b) {
                 meta_put_u32(b, kMetaSymtab + 16, 0x381U);
                 meta_put_u32(b, kMetaSymtab + 20, 0x1fU);
             },
             kLinkeditMacOs27Sdk, "", "a string table at an odd offset parses"},
            {0, 0, misalign_starts, kLinkeditMacOs27Sdk, "mis-aligned LINKEDIT content 'function starts'",
             "macOS 27 SDK function starts off 8-byte alignment are rejected"},
            {0, 0, misalign_starts, kLinkeditMacOs1014Sdk, "mis-aligned LINKEDIT content 'function starts'",
             "macOS 10.14 SDK function starts off 8-byte alignment are rejected"},
            {0, 0, misalign_starts, kLinkeditMacOs1013Sdk, "",
             "macOS 10.13 SDK function starts off 8-byte alignment parse"},
            {0, 0, misalign_signature, kLinkeditMacOs1014Sdk, "", "macOS 10.14 SDK accepts a misaligned code signature"},
            {0, 0, misalign_signature, kLinkeditMacOs1015Sdk, "mis-aligned code signature",
             "macOS 10.15 SDK rejects a misaligned code signature"},
        };
        for (const LinkeditCase& linkedit_case : linkedit_cases) {
            Bytes linkedit_bytes = load_metadata_image();
            if (linkedit_case.linkedit_size != 0) {
                meta_put_u64(linkedit_bytes, kMetaLinkedit + 40, linkedit_case.linkedit_offset);
                meta_put_u64(linkedit_bytes, kMetaLinkedit + 48, linkedit_case.linkedit_size);
            }
            if (linkedit_case.mutate != nullptr) {
                linkedit_case.mutate(linkedit_bytes);
            }
            meta_put_u32(linkedit_bytes, kMetaBuild + 12, linkedit_case.sdk);
            meta_put_u32(linkedit_bytes, kMetaBuild + 16, linkedit_case.sdk);
            const auto linkedit_result = m::parse(linkedit_bytes);
            const std::string linkedit_expected = linkedit_case.error;
            const bool linkedit_matched =
                linkedit_expected.empty()
                    ? static_cast<bool>(linkedit_result)
                    : (!linkedit_result && linkedit_result.error == m::ErrorCode::malformed_linkedit_data &&
                       linkedit_result.message == linkedit_expected);
            meta_expect(linkedit_matched, std::string(linkedit_case.label) + " (got " +
                                              std::string(m::error_name(linkedit_result.error)) + ": " +
                                              linkedit_result.message + ")");
        }
    }

    {
        // These structural LINKEDIT requirements apply even without an SDK epoch. Keep the symbol/metadata blobs
        // valid while removing their segment, then keep the segment while removing every blob dyld walks.
        for (const std::uint32_t sdk : {0U, 0x000a0d00U, 0x001b0100U}) {
            const auto base_image = [sdk]() {
                Bytes bytes = load_metadata_image();
                meta_put_u32(bytes, kMetaBuild + 12, sdk);
                meta_put_u32(bytes, kMetaBuild + 16, sdk);
                if (sdk == 0) {
                    meta_put_u32(bytes, kMetaBuild, 0x3U);
                }
                return bytes;
            };
            const auto expect_linkedit = [sdk](const Bytes& bytes, const std::string& message,
                                              const std::string& label) {
                const auto result = m::parse(bytes);
                meta_expect(!result && result.error == m::ErrorCode::malformed_linkedit_data &&
                                result.message == message,
                            label + " at SDK " + std::to_string(sdk) + " (got " +
                                std::string(m::error_name(result.error)) + ": " + result.message + ")");
            };
            const std::string missing_range = "bad or unknown fileoffset/size for LINKEDIT";
            Bytes missing = base_image();
            meta_put_u32(missing, kMetaLinkedit, 0x3U);
            expect_linkedit(missing, missing_range, "LINKEDIT blobs without a __LINKEDIT segment are rejected");

            Bytes zero_offset = base_image();
            meta_put_u64(zero_offset, 32 + 48, 0); // Avoid an earlier file-range overlap error.
            meta_put_u64(zero_offset, kMetaLinkedit + 40, 0);
            expect_linkedit(zero_offset, missing_range, "__LINKEDIT at file offset zero is rejected");
            meta_put_u64(zero_offset, kMetaLinkedit + 48, 0);
            expect_linkedit(zero_offset, missing_range, "__LINKEDIT with a zero file end is rejected");

            Bytes empty = base_image();
            for (const std::size_t command :
                 {kMetaSymtab, kMetaDysymtab, kMetaSignature, kMetaStarts, kMetaDataInCode}) {
                meta_put_u32(empty, command, 0x3U);
            }
            const std::string no_blobs = "malformed mach-o has no LINKEDIT information";
            expect_linkedit(empty, no_blobs, "__LINKEDIT without metadata blobs is rejected");
            // Empty commands and excluded blobs do not count as LINKEDIT information.
            meta_command(empty, kMetaStarts, m::kLcFunctionStarts, 16, 0x3a8, 0);
            meta_command(empty, kMetaDataInCode, m::kLcDylibCodeSignDrs, 16, 0x3b0, 8);
            meta_command(empty, kMetaSignature, m::kLcLinkerOptimizationHint, 16, 0x3c0, 8);
            expect_linkedit(empty, no_blobs, "zero-size and excluded LINKEDIT blobs do not satisfy the requirement");
        }
    }

    {
        // dyld holds __TEXT to exactly r-x and __LINKEDIT to exactly r-- once an LC_BUILD_VERSION platform opts the
        // image into those format rules. Each case names the metadata image's first segment (or uses its existing
        // __LINKEDIT), sets its initprot and
        // rewrites the platform, minimum OS and SDK of its LC_BUILD_VERSION. maxprot is rwx, so only initprot varies.
        constexpr std::uint32_t kR = 0x1;
        constexpr std::uint32_t kRw = 0x3;
        constexpr std::uint32_t kRx = 0x5;
        constexpr std::uint32_t kRwx = 0x7;
        constexpr std::uint32_t kMacOs = 1;
        constexpr std::uint32_t kIos = 2;
        constexpr std::uint32_t kTvOs = 3;
        constexpr std::uint32_t kWatchOs = 4;
        constexpr std::uint32_t kMacCatalyst = 6;
        constexpr std::uint32_t kVisionOs = 11;
        constexpr std::uint32_t kMacOsSdk = 0x001b0100U;
        const std::string text_error = "__TEXT segment initprot is not r-x";
        const std::string linkedit_error = "__LINKEDIT segment initprot is not r--";
        const auto protection_image = [](const std::string& name, std::uint32_t initial_protection,
                                         std::uint32_t platform, std::uint32_t sdk) {
            Bytes bytes = load_metadata_image();
            const std::size_t segment = name == "__LINKEDIT" ? kMetaLinkedit : 32;
            for (std::size_t i = 0; i < name.size(); ++i) {
                bytes.at(segment + 8 + i) = static_cast<std::byte>(name[i]);
            }
            meta_put_u32(bytes, segment + 56, 0x7U);
            meta_put_u32(bytes, segment + 60, initial_protection);
            meta_put_u32(bytes, kMetaBuild + 8, platform);
            meta_put_u32(bytes, kMetaBuild + 12, sdk);
            meta_put_u32(bytes, kMetaBuild + 16, sdk);
            return bytes;
        };
        const auto expect_protection = [](const Bytes& bytes, const std::string& error, const std::string& label) {
            const auto result = m::parse(bytes);
            const bool matched = error.empty() ? static_cast<bool>(result)
                                               : (!result && result.error == m::ErrorCode::malformed_segment &&
                                                  result.message == error);
            meta_expect(matched, label + " (got " + std::string(m::error_name(result.error)) + ")");
        };

        // macOS opts in to both rules from the 10.15 SDK, so the metadata image's macOS 27.1 SDK applies them.
        expect_protection(protection_image("__TEXT", kRx, kMacOs, kMacOsSdk), "",
                          "macOS 27 SDK __TEXT r-x parses");
        expect_protection(protection_image("__TEXT", kRwx, kMacOs, kMacOsSdk), text_error,
                          "macOS 27 SDK __TEXT rwx is rejected");
        // 0xd adds a bit past VM_PROT_EXECUTE that the invalid-bits test skips for __TEXT; the exact rule rejects it.
        expect_protection(protection_image("__TEXT", 0xdU, kMacOs, kMacOsSdk), text_error,
                          "macOS 27 SDK __TEXT r-x plus an invalid bit is rejected");
        expect_protection(protection_image("__LINKEDIT", kR, kMacOs, kMacOsSdk), "",
                          "macOS 27 SDK __LINKEDIT r-- parses");
        expect_protection(protection_image("__LINKEDIT", kRw, kMacOs, kMacOsSdk), linkedit_error,
                          "macOS 27 SDK __LINKEDIT rw- is rejected");
        expect_protection(protection_image("__LINKEDIT", 0x9U, kMacOs, kMacOsSdk), linkedit_error,
                          "macOS 27 SDK __LINKEDIT r-- plus an invalid bit is rejected");
        // Only the exact segment names are held to these protections.
        expect_protection(protection_image("__DATA_DIRTY", kRwx, kMacOs, kMacOsSdk), "",
                          "macOS 27 SDK __DATA_DIRTY rwx parses");
        expect_protection(protection_image("__TEXT_EXEC", kRwx, kMacOs, kMacOsSdk), "",
                          "macOS 27 SDK __TEXT_EXEC rwx parses");

        // From the fall 2025 epoch dyld also holds __DATA and __DATA_CONST to exactly rw-. The macOS 26.0 SDK opens
        // that epoch, while the macOS 15.4 SDK only reaches spring 2025 and skips the rule. Each __DATA_CONST case
        // here sets SG_READ_ONLY, so only its initprot decides the result.
        constexpr std::uint32_t kSgReadOnlyFlag = 0x10U;
        const std::string data_error = "__DATA segment initprot is not rw-";
        const std::string data_const_error = "__DATA_CONST segment initprot is not rw-";
        const auto read_only_data_const = [&](std::uint32_t initial_protection, std::uint32_t sdk) {
            Bytes bytes = protection_image("__DATA_CONST", initial_protection, kMacOs, sdk);
            meta_put_u32(bytes, 32 + 68, kSgReadOnlyFlag);
            return bytes;
        };
        expect_protection(protection_image("__DATA", kRw, kMacOs, kMacOsSdk), "",
                          "macOS 27 SDK __DATA rw- parses");
        expect_protection(protection_image("__DATA", kRwx, kMacOs, kMacOsSdk), data_error,
                          "macOS 27 SDK __DATA rwx is rejected");
        expect_protection(protection_image("__DATA", kR, kMacOs, kMacOsSdk), data_error,
                          "macOS 27 SDK __DATA r-- is rejected");
        expect_protection(protection_image("__DATA", kRwx, kMacOs, 0x001a0000U), data_error,
                          "macOS 26.0 SDK __DATA rwx is rejected");
        expect_protection(protection_image("__DATA", kRwx, kMacOs, 0x000f0400U), "",
                          "macOS 15.4 SDK __DATA rwx parses");
        expect_protection(read_only_data_const(kRw, kMacOsSdk), "",
                          "macOS 27 SDK __DATA_CONST rw- with SG_READ_ONLY parses");
        expect_protection(read_only_data_const(kRwx, kMacOsSdk), data_const_error,
                          "macOS 27 SDK __DATA_CONST rwx is rejected");
        expect_protection(read_only_data_const(kR, kMacOsSdk), data_const_error,
                          "macOS 27 SDK __DATA_CONST r-- is rejected");
        expect_protection(read_only_data_const(kRwx, 0x001a0000U), data_const_error,
                          "macOS 26.0 SDK __DATA_CONST rwx is rejected");
        expect_protection(read_only_data_const(kRwx, 0x000f0400U), "",
                          "macOS 15.4 SDK __DATA_CONST rwx parses");

        // The fall 2025 rule also requires SG_READ_ONLY on __DATA_CONST unless dyld waives it. The metadata image
        // is an MH_EXECUTE without LC_LOAD_DYLINKER, a static executable that dyld waives. Replacing its LC_UUID
        // with an LC_LOAD_DYLINKER makes it a dynamic executable, which must set the flag unless the header also
        // sets MH_DYLIB_IN_CACHE.
        constexpr std::uint32_t kDylibInCacheFlag = 0x80000000U;
        const std::string read_only_error = "__DATA_CONST segment is missing SG_READ_ONLY";
        const auto data_const_image = [&](std::uint32_t segment_flags, std::uint32_t header_flags, bool dynamic,
                                          std::uint32_t sdk) {
            Bytes bytes = protection_image("__DATA_CONST", kRw, kMacOs, sdk);
            meta_put_u32(bytes, 24, header_flags);
            meta_put_u32(bytes, 32 + 68, segment_flags);
            if (dynamic) {
                meta_command(bytes, kMetaUuid, m::kLcLoadDylinker, 24, 12, 0);
                for (std::size_t i = 16; i < 24; ++i) {
                    bytes.at(kMetaUuid + i) = std::byte{0};
                }
                const std::string path = "/usr/dyld";
                for (std::size_t i = 0; i < path.size(); ++i) {
                    bytes.at(kMetaUuid + 12 + i) = static_cast<std::byte>(path[i]);
                }
                // From the fall 2025 epoch dyld rejects an MH_EXECUTE without LC_UUID before any segment rule,
                // so the replaced LC_UUID moves after the last load command.
                meta_append_uuid(bytes);
            }
            return bytes;
        };
        expect_protection(data_const_image(0U, 0U, false, kMacOsSdk), "",
                          "macOS 27 SDK static executable __DATA_CONST without SG_READ_ONLY parses");
        expect_protection(data_const_image(0U, 0U, true, kMacOsSdk), read_only_error,
                          "macOS 27 SDK dynamic executable __DATA_CONST without SG_READ_ONLY is rejected");
        expect_protection(data_const_image(kSgReadOnlyFlag, 0U, true, kMacOsSdk), "",
                          "macOS 27 SDK dynamic executable __DATA_CONST with SG_READ_ONLY parses");
        expect_protection(data_const_image(0U, 0U, true, 0x001a0000U), read_only_error,
                          "macOS 26.0 SDK dynamic executable __DATA_CONST without SG_READ_ONLY is rejected");
        expect_protection(data_const_image(0U, 0U, true, 0x000f0400U), "",
                          "macOS 15.4 SDK dynamic executable __DATA_CONST without SG_READ_ONLY parses");
        {
            // MH_DYLIB_IN_CACHE waives SG_READ_ONLY, so this dynamic executable passes every __DATA_CONST rule. From
            // the fall 2021 epoch dyld's validSemanticsMain, which runs after the segment rules, then rejects a main
            // executable that sets MH_DYLIB_IN_CACHE, so the image fails there rather than on SG_READ_ONLY.
            const auto in_cache_data_const = m::parse(data_const_image(0U, kDylibInCacheFlag, true, kMacOsSdk));
            meta_expect(!in_cache_data_const &&
                            in_cache_data_const.error == m::ErrorCode::malformed_header_flags &&
                            in_cache_data_const.message == "MH_EXECUTE has MH_DYLIB_IN_CACHE bit set",
                        "MH_DYLIB_IN_CACHE waives SG_READ_ONLY on a dynamic executable's __DATA_CONST (got " +
                            std::string(m::error_name(in_cache_data_const.error)) + ": " +
                            in_cache_data_const.message + ")");
        }
        {
            // The LC_LOAD_DYLINKER fixture parses and records the path that removes the static-executable waiver.
            const auto parsed = m::parse(data_const_image(kSgReadOnlyFlag, 0U, true, kMacOsSdk));
            meta_expect(parsed && parsed.image.has_dynamic_linker && parsed.image.dynamic_linker == "/usr/dyld",
                        "dynamic executable fixture records its LC_LOAD_DYLINKER path");
        }
        {
            // The static-executable waiver never covers an MH_DYLIB, so only an LC_SEGMENT_SPLIT_INFO holding data,
            // as built for the shared cache, waives SG_READ_ONLY on its __DATA_CONST. The metadata image's first
            // segment is now __DATA_CONST, so a dylib that passes the __DATA_CONST rules stops at the later
            // missing-__TEXT check. Retagging LC_DATA_IN_CODE as LC_SEGMENT_SPLIT_INFO keeps its 8-byte linkedit
            // payload at 0x3b0, and a split-info size of 0 empties it.
            const std::string missing_text_error = "missing __TEXT segment";
            const auto dylib_image = [&](std::uint32_t segment_flags, bool split_info, std::uint32_t split_info_size) {
                Bytes bytes = protection_image("__DATA_CONST", kRw, kMacOs, kMacOsSdk);
                meta_put_u32(bytes, 12, m::kMhDylib);
                meta_put_u32(bytes, 32 + 68, segment_flags);
                if (split_info) {
                    meta_put_u32(bytes, kMetaDataInCode, m::kLcSegmentSplitInfo);
                    meta_put_u32(bytes, kMetaDataInCode + 12, split_info_size);
                }
                // dyld checks the LC_ID_DYLIB and linked dylibs before any segment rule.
                meta_link_dyld_managed(bytes);
                return bytes;
            };
            expect_protection(dylib_image(0U, false, 0U), read_only_error,
                              "macOS 27 SDK MH_DYLIB __DATA_CONST without SG_READ_ONLY is rejected");
            expect_protection(dylib_image(kSgReadOnlyFlag, false, 0U), missing_text_error,
                              "macOS 27 SDK MH_DYLIB __DATA_CONST with SG_READ_ONLY passes the __DATA_CONST rules");
            expect_protection(dylib_image(0U, true, 8U), missing_text_error,
                              "LC_SEGMENT_SPLIT_INFO data waives SG_READ_ONLY on an MH_DYLIB's __DATA_CONST");
            expect_protection(dylib_image(0U, true, 0U), read_only_error,
                              "an empty LC_SEGMENT_SPLIT_INFO does not waive SG_READ_ONLY on an MH_DYLIB");
            {
                // Split info never waives the flag on an MH_EXECUTE, so a dynamic executable still needs it.
                Bytes executable = data_const_image(0U, 0U, true, kMacOsSdk);
                meta_put_u32(executable, kMetaDataInCode, m::kLcSegmentSplitInfo);
                expect_protection(executable, read_only_error,
                                  "LC_SEGMENT_SPLIT_INFO does not waive SG_READ_ONLY on a dynamic executable");
            }
        }

        // Older macOS SDKs skip both rules.
        expect_protection(protection_image("__TEXT", kRwx, kMacOs, 0x000a0e00U), "",
                          "macOS 10.14 SDK __TEXT rwx parses");
        expect_protection(protection_image("__LINKEDIT", kRw, kMacOs, 0x000a0e00U), "",
                          "macOS 10.14 SDK __LINKEDIT rw- parses");
        expect_protection(protection_image("__TEXT", kRwx, kMacOs, 0x000a0f00U), text_error,
                          "macOS 10.15 SDK __TEXT rwx is rejected");
        expect_protection(protection_image("__LINKEDIT", kRw, kMacOs, 0x000a0f00U), linkedit_error,
                          "macOS 10.15 SDK __LINKEDIT rw- is rejected");
        // iOS and tvOS always hold __TEXT to r-x, and hold __LINKEDIT to r-- from the 13 SDK.
        expect_protection(protection_image("__TEXT", kRwx, kIos, 0x000c0000U), text_error,
                          "iOS 12 SDK __TEXT rwx is rejected");
        expect_protection(protection_image("__LINKEDIT", kRw, kIos, 0x000c0000U), "",
                          "iOS 12 SDK __LINKEDIT rw- parses");
        expect_protection(protection_image("__LINKEDIT", kRw, kIos, 0x000d0000U), linkedit_error,
                          "iOS 13 SDK __LINKEDIT rw- is rejected");
        expect_protection(protection_image("__TEXT", kRwx, kTvOs, 0x000c0000U), text_error,
                          "tvOS 12 SDK __TEXT rwx is rejected");
        expect_protection(protection_image("__LINKEDIT", kRw, kTvOs, 0x000c0000U), "",
                          "tvOS 12 SDK __LINKEDIT rw- parses");
        expect_protection(protection_image("__LINKEDIT", kRw, kTvOs, 0x000d0000U), linkedit_error,
                          "tvOS 13 SDK __LINKEDIT rw- is rejected");
        // watchOS always holds __TEXT to r-x, and holds __LINKEDIT to r-- from the 9 SDK.
        expect_protection(protection_image("__TEXT", kRwx, kWatchOs, 0x00080000U), text_error,
                          "watchOS 8 SDK __TEXT rwx is rejected");
        expect_protection(protection_image("__LINKEDIT", kRw, kWatchOs, 0x00080000U), "",
                          "watchOS 8 SDK __LINKEDIT rw- parses");
        expect_protection(protection_image("__LINKEDIT", kRw, kWatchOs, 0x00090000U), linkedit_error,
                          "watchOS 9 SDK __LINKEDIT rw- is rejected");
        // Any other nonzero platform applies both rules, while platform 0 carries no platform information.
        expect_protection(protection_image("__TEXT", kRwx, kVisionOs, 0x00010000U), text_error,
                          "visionOS 1 SDK __TEXT rwx is rejected");
        expect_protection(protection_image("__LINKEDIT", kRw, kVisionOs, 0x00010000U), linkedit_error,
                          "visionOS 1 SDK __LINKEDIT rw- is rejected");
        expect_protection(protection_image("__TEXT", kRwx, 0U, kMacOsSdk), "",
                          "platform 0 __TEXT rwx parses");
        expect_protection(protection_image("__LINKEDIT", kRw, 0U, kMacOsSdk), "",
                          "platform 0 __LINKEDIT rw- parses");
        {
            // Without LC_BUILD_VERSION neither rule applies. LC_SYMSEG (0x3) replaces that command and is skipped.
            Bytes text = protection_image("__TEXT", kRwx, kMacOs, kMacOsSdk);
            meta_put_u32(text, kMetaBuild, 0x3U);
            expect_protection(text, "", "__TEXT rwx without LC_BUILD_VERSION parses");
            Bytes linkedit = protection_image("__LINKEDIT", kRw, kMacOs, kMacOsSdk);
            meta_put_u32(linkedit, kMetaBuild, 0x3U);
            expect_protection(linkedit, "", "__LINKEDIT rw- without LC_BUILD_VERSION parses");
        }

        // A zippered image carries one LC_BUILD_VERSION per platform, and either one opting in applies a rule. The
        // first command replaces LC_UUID, ahead of the metadata image's own LC_BUILD_VERSION.
        const auto zippered = [&](const std::string& name, std::uint32_t initial_protection, std::uint32_t first,
                                  std::uint32_t first_sdk, std::uint32_t second, std::uint32_t second_sdk) {
            Bytes bytes = protection_image(name, initial_protection, second, second_sdk);
            meta_command(bytes, kMetaUuid, m::kLcBuildVersion, 24, first, first_sdk);
            meta_put_u32(bytes, kMetaUuid + 16, first_sdk);
            meta_put_u32(bytes, kMetaUuid + 20, 0);
            // The replaced LC_UUID moves after the last load command, as a macOS 27 SDK MH_EXECUTE needs one.
            meta_append_uuid(bytes);
            return bytes;
        };
        expect_protection(zippered("__TEXT", kRwx, kMacCatalyst, 0x000d0000U, kMacOs, 0x000a0e00U), text_error,
                          "zippered Catalyst 13 and macOS 10.14 SDKs reject __TEXT rwx");
        expect_protection(zippered("__LINKEDIT", kRw, kMacCatalyst, 0x000d0000U, kMacOs, 0x000a0e00U),
                          linkedit_error, "zippered Catalyst 13 and macOS 10.14 SDKs reject __LINKEDIT rw-");
        expect_protection(zippered("__LINKEDIT", kRw, kMacOs, kMacOsSdk, kMacCatalyst, 0x000c0000U), linkedit_error,
                          "a later Catalyst 12 SDK keeps the macOS 27 SDK __LINKEDIT rule");
        expect_protection(zippered("__TEXT", kRwx, kMacOs, 0x000a0e00U, kMacCatalyst, 0x000c0000U), text_error,
                          "zippered macOS 10.14 and Catalyst 12 SDKs reject __TEXT rwx");
        expect_protection(zippered("__LINKEDIT", kRw, kMacOs, 0x000a0e00U, kMacCatalyst, 0x000c0000U), "",
                          "zippered macOS 10.14 and Catalyst 12 SDKs accept __LINKEDIT rw-");

        // On ARM64 each LC_VERSION_MIN_* names its device platform and opts the image in like an LC_BUILD_VERSION
        // naming that platform. Each case skips the metadata image's LC_BUILD_VERSION as LC_SYMSEG (0x3) and writes
        // one 16-byte version_min_command (cmd, cmdsize, version, sdk) over its LC_SOURCE_VERSION.
        const auto version_min_image = [&](const std::string& name, std::uint32_t initial_protection,
                                           std::uint32_t command, std::uint32_t version, std::uint32_t sdk) {
            Bytes bytes = protection_image(name, initial_protection, kMacOs, kMacOsSdk);
            meta_put_u32(bytes, kMetaBuild, 0x3U);
            meta_command(bytes, kMetaSource, command, 16, version, sdk);
            return bytes;
        };
        {
            const auto parsed = m::parse(version_min_image("__TEXT", kRx, m::kLcVersionMinIphoneos, 0x000c0100U,
                                                           0x000d0200U));
            const auto& mins = parsed.image.version_mins;
            meta_expect(static_cast<bool>(parsed) && parsed.image.build_versions.empty() &&
                            !parsed.image.has_source_version && mins.size() == 1 &&
                            mins[0].command == m::kLcVersionMinIphoneos && mins[0].version == 0x000c0100U &&
                            mins[0].sdk == 0x000d0200U,
                        "LC_VERSION_MIN_IPHONEOS command, version and sdk are preserved (got " +
                            std::string(m::error_name(parsed.error)) + ")");

            // A second LC_VERSION_MIN_* over LC_FUNCTION_STARTS may name another platform, but dyld's
            // PlatformAndVersions::zip joins a platform only with itself or macOS with Mac Catalyst, which no
            // LC_VERSION_MIN_* names. Two of them naming distinct platforms are incompatible in either order.
            const auto expect_incompatible = [](const Bytes& bytes, const std::string& label) {
                const auto result = m::parse(bytes);
                meta_expect(!result && result.error == m::ErrorCode::incompatible_platforms,
                            label + " (got " + std::string(m::error_name(result.error)) + ")");
            };
            Bytes pair = version_min_image("__TEXT", kRx, m::kLcVersionMinIphoneos, 0x000c0000U, 0x000d0000U);
            meta_command(pair, kMetaStarts, m::kLcVersionMinMacosx, 16, 0x000a0e00U, 0U);
            expect_incompatible(pair, "LC_VERSION_MIN_IPHONEOS then LC_VERSION_MIN_MACOSX is rejected");
            Bytes reversed = version_min_image("__TEXT", kRx, m::kLcVersionMinMacosx, 0x000a0e00U, 0U);
            meta_command(reversed, kMetaStarts, m::kLcVersionMinIphoneos, 16, 0x000c0000U, 0x000d0000U);
            expect_incompatible(reversed, "LC_VERSION_MIN_MACOSX then LC_VERSION_MIN_IPHONEOS is rejected");

            // LC_BUILD_VERSION pairs follow the same rule, so Mac Catalyst fails beside any platform but macOS. The
            // platform check runs before the format rules, so __TEXT rwx, which the iOS rule also rejects, still
            // reports the incompatible pair.
            expect_incompatible(zippered("__TEXT", kRx, kIos, 0x000d0000U, kMacOs, kMacOsSdk),
                                "LC_BUILD_VERSION iOS with macOS is rejected");
            expect_incompatible(zippered("__TEXT", kRx, kTvOs, 0x000d0000U, kIos, 0x000d0000U),
                                "LC_BUILD_VERSION tvOS with iOS is rejected");
            expect_incompatible(zippered("__TEXT", kRx, kMacCatalyst, 0x000d0000U, kVisionOs, 0x00010000U),
                                "LC_BUILD_VERSION Mac Catalyst with visionOS is rejected");
            expect_incompatible(zippered("__TEXT", kRwx, kIos, 0x000d0000U, kMacOs, kMacOsSdk),
                                "an incompatible LC_BUILD_VERSION pair is reported before the __TEXT rule");

            // Repeating a platform fails earlier, while the load commands are still being parsed.
            meta_put_u32(pair, kMetaStarts, m::kLcVersionMinIphoneos);
            const auto repeated = m::parse(pair);
            meta_expect(!repeated && repeated.error == m::ErrorCode::duplicate_load_command,
                        "a second LC_VERSION_MIN_IPHONEOS is rejected (got " +
                            std::string(m::error_name(repeated.error)) + ")");

            // cmdsize 8 still covers load_command but not the version and sdk fields.
            Bytes truncated = version_min_image("__TEXT", kRx, m::kLcVersionMinWatchos, 0x00080000U, 0x00090000U);
            meta_put_u32(truncated, kMetaSource + 4, 8);
            const auto short_command = m::parse(truncated);
            meta_expect(!short_command && short_command.error == m::ErrorCode::malformed_version_min,
                        "LC_VERSION_MIN_* cmdsize below version_min_command is rejected (got " +
                            std::string(m::error_name(short_command.error)) + ")");

            // dyld requires cmdsize == sizeof(version_min_command), so a 32-byte command whose extra bytes cover the
            // next load-command slot is rejected while the parser is still on the version_min_command.
            Bytes oversized = version_min_image("__TEXT", kRx, m::kLcVersionMinWatchos, 0x00080000U, 0x00090000U);
            meta_put_u32(oversized, kMetaSource + 4, 32);
            const auto long_command = m::parse(oversized);
            meta_expect(!long_command && long_command.error == m::ErrorCode::malformed_version_min,
                        "LC_VERSION_MIN_* cmdsize above version_min_command is rejected (got " +
                            std::string(m::error_name(long_command.error)) + ")");
        }

        // An old LC_VERSION_MIN_MACOSX with sdk 0 predates that field, so its minimum OS stands in for the SDK.
        expect_protection(version_min_image("__TEXT", kRwx, m::kLcVersionMinMacosx, 0x000a0e00U, 0x000a0f00U),
                          text_error, "LC_VERSION_MIN_MACOSX 10.15 SDK __TEXT rwx is rejected");
        expect_protection(version_min_image("__LINKEDIT", kRw, m::kLcVersionMinMacosx, 0x000a0e00U, 0x000a0f00U),
                          linkedit_error, "LC_VERSION_MIN_MACOSX 10.15 SDK __LINKEDIT rw- is rejected");
        expect_protection(version_min_image("__TEXT", kRwx, m::kLcVersionMinMacosx, 0x000a0e00U, 0x000a0e00U), "",
                          "LC_VERSION_MIN_MACOSX 10.14 SDK __TEXT rwx parses");
        expect_protection(version_min_image("__TEXT", kRwx, m::kLcVersionMinMacosx, 0x000a0f00U, 0U), text_error,
                          "LC_VERSION_MIN_MACOSX 10.15 minimum OS without an SDK rejects __TEXT rwx");
        expect_protection(version_min_image("__LINKEDIT", kRw, m::kLcVersionMinMacosx, 0x000a0e00U, 0U), "",
                          "LC_VERSION_MIN_MACOSX 10.14 minimum OS without an SDK accepts __LINKEDIT rw-");
        // iOS, tvOS and watchOS keep the LC_BUILD_VERSION thresholds above.
        expect_protection(version_min_image("__TEXT", kRwx, m::kLcVersionMinIphoneos, 0x000c0000U, 0x000c0000U),
                          text_error, "LC_VERSION_MIN_IPHONEOS 12 SDK __TEXT rwx is rejected");
        expect_protection(version_min_image("__LINKEDIT", kRw, m::kLcVersionMinIphoneos, 0x000c0000U, 0x000c0000U),
                          "", "LC_VERSION_MIN_IPHONEOS 12 SDK __LINKEDIT rw- parses");
        expect_protection(version_min_image("__LINKEDIT", kRw, m::kLcVersionMinIphoneos, 0x000c0000U, 0x000d0000U),
                          linkedit_error, "LC_VERSION_MIN_IPHONEOS 13 SDK __LINKEDIT rw- is rejected");
        expect_protection(version_min_image("__TEXT", kRwx, m::kLcVersionMinTvos, 0x000c0000U, 0x000c0000U),
                          text_error, "LC_VERSION_MIN_TVOS 12 SDK __TEXT rwx is rejected");
        expect_protection(version_min_image("__LINKEDIT", kRw, m::kLcVersionMinTvos, 0x000c0000U, 0x000d0000U),
                          linkedit_error, "LC_VERSION_MIN_TVOS 13 SDK __LINKEDIT rw- is rejected");
        expect_protection(version_min_image("__TEXT", kRwx, m::kLcVersionMinWatchos, 0x00080000U, 0x00080000U),
                          text_error, "LC_VERSION_MIN_WATCHOS 8 SDK __TEXT rwx is rejected");
        expect_protection(version_min_image("__LINKEDIT", kRw, m::kLcVersionMinWatchos, 0x00080000U, 0x00080000U),
                          "", "LC_VERSION_MIN_WATCHOS 8 SDK __LINKEDIT rw- parses");
        expect_protection(version_min_image("__LINKEDIT", kRw, m::kLcVersionMinWatchos, 0x00080000U, 0x00090000U),
                          linkedit_error, "LC_VERSION_MIN_WATCHOS 9 SDK __LINKEDIT rw- is rejected");
    }

    // LC_DYLD_INFO and LC_DYLD_INFO_ONLY carry one 48-byte dyld_info_command: cmd, cmdsize and the (offset, size)
    // pairs of the rebase, bind, weak-bind and lazy-bind opcode streams and the export trie. Each layout writes it
    // over 48 bytes of existing commands, so sizeofcmds stays 392 and only ncmds changes. The streams sit in
    // 0x3c0-0x400, which the replaced LC_CODE_SIGNATURE no longer claims, and the export trie ends exactly at the
    // end of the image. The zero-size weak-bind stream keeps an offset past the image because dyld never walks an
    // empty stream.
    {
        const auto put_dyld_info = [](Bytes& b, std::size_t at, std::uint32_t command) {
            constexpr std::uint32_t streams[10] = {0x3c0, 8, 0x3c8, 0x10, 0xfffffff0U, 0, 0x3d8, 8, 0x3e0, 0x20};
            meta_put_u32(b, at, command);
            meta_put_u32(b, at + 4, 48);
            for (std::size_t i = 0; i < 10; ++i) {
                meta_put_u32(b, at + 8 + i * 4, streams[i]);
            }
        };
        // One command over LC_SOURCE_VERSION, LC_CODE_SIGNATURE and LC_FUNCTION_STARTS leaves nine load commands.
        const auto dyld_info_image = [&](std::uint32_t command) {
            Bytes b = load_metadata_image();
            meta_put_u32(b, 16, 9U);
            put_dyld_info(b, kMetaSource, command);
            return b;
        };
        const auto range_is = [](const m::FileRange& range, std::uint64_t offset, std::uint64_t size, bool present) {
            return range.offset == offset && range.size == size && range.present == present;
        };

        meta_expect(!m::parse(load_metadata_image()).image.dyld_info.present,
                    "an image without LC_DYLD_INFO reports no dyld info");
        {
            const auto parsed = m::parse(dyld_info_image(m::kLcDyldInfoOnly));
            const auto& info = parsed.image.dyld_info;
            meta_expect(static_cast<bool>(parsed) && info.present && info.command == m::kLcDyldInfoOnly &&
                            range_is(info.rebase, 0x3c0, 8, true) && range_is(info.bind, 0x3c8, 0x10, true) &&
                            range_is(info.lazy_bind, 0x3d8, 8, true) &&
                            range_is(info.export_trie, 0x3e0, 0x20, true),
                        "LC_DYLD_INFO_ONLY command and stream ranges are preserved (got " +
                            std::string(m::error_name(parsed.error)) + ")");
            meta_expect(range_is(info.weak_bind, 0xfffffff0U, 0, false),
                        "a zero-size LC_DYLD_INFO stream keeps its raw offset and is not present");
        }
        {
            const auto plain = m::parse(dyld_info_image(m::kLcDyldInfo));
            meta_expect(static_cast<bool>(plain) && plain.image.dyld_info.present &&
                            plain.image.dyld_info.command == m::kLcDyldInfo,
                        "LC_DYLD_INFO parses and stays distinct from LC_DYLD_INFO_ONLY (got " +
                            std::string(m::error_name(plain.error)) + ")");
        }

        // Each case mutates the LC_DYLD_INFO_ONLY layout and must stop with that rule's own error and message.
        const auto expect_rejected = [&](auto mutate, m::ErrorCode expected, const std::string& message,
                                         const std::string& label) {
            Bytes bytes = dyld_info_image(m::kLcDyldInfoOnly);
            mutate(bytes);
            const auto result = m::parse(bytes);
            const std::string reported(result.message);
            meta_expect(!result && result.error == expected && reported.find(message) != std::string::npos,
                        label + " (got " + std::string(m::error_name(result.error)) + ": " + reported + ")");
        };
        const auto malformed = m::ErrorCode::malformed_linkedit_data;
        const std::string size_error = "LC_DYLD_INFO cmdsize is not 48";
        const std::string range_error = "LC_DYLD_INFO stream range exceeds image size";
        const std::string both_error = "image contains both LC_DYLD_INFO_ONLY and LC_DYLD_CHAINED_FIXUPS";

        // dyld requires cmdsize == sizeof(dyld_info_command); both wrong sizes still end inside sizeofcmds.
        expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaSource + 4, 40); }, malformed, size_error,
                        "LC_DYLD_INFO cmdsize below dyld_info_command is rejected");
        expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaSource + 4, 56); }, malformed, size_error,
                        "LC_DYLD_INFO cmdsize above dyld_info_command is rejected");

        // The pairs follow cmd and cmdsize: rebase at +8, bind +16, weak bind +24, lazy bind +32, export trie +40.
        expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaSource + 20, 0x100); }, malformed, range_error,
                        "LC_DYLD_INFO bind stream past the image is rejected");
        expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaSource + 44, 0x21); }, malformed, range_error,
                        "LC_DYLD_INFO export trie one byte past the image is rejected");
        expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaSource + 8, 0xfffffff8U); }, malformed, range_error,
                        "LC_DYLD_INFO rebase offset wrapping 32 bits is rejected");
        expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaSource + 28, 1); }, malformed, range_error,
                        "a nonzero LC_DYLD_INFO weak-bind stream at its raw offset past the image is rejected");

        // Two commands over LC_BUILD_VERSION through LC_DATA_IN_CODE leave eight load commands.
        expect_rejected(
            [&](Bytes& b) {
                meta_put_u32(b, 16, 8U);
                put_dyld_info(b, kMetaBuild, m::kLcDyldInfo);
                put_dyld_info(b, kMetaSignature, m::kLcDyldInfoOnly);
            },
            m::ErrorCode::duplicate_load_command, "multiple LC_DYLD_INFO commands",
            "LC_DYLD_INFO then LC_DYLD_INFO_ONLY is rejected as a duplicate");

        {
            // From the fall 2018 epoch, LC_DYSYMTAB local or external relocations beside LC_DYLD_INFO_ONLY encode the
            // fixups twice. One 8-byte relocation entry at offset 0 stays inside the image, so only that rule can
            // reject it. nextrel sits at LC_DYSYMTAB +68 and nlocrel at +76. set_sdk sets the macOS LC_BUILD_VERSION
            // minimum OS and SDK to one version, and the macOS 10.14 SDK opens the fall 2018 epoch.
            const auto set_sdk = [](Bytes& b, std::uint32_t sdk) {
                meta_put_u32(b, kMetaBuild + 12, sdk);
                meta_put_u32(b, kMetaBuild + 16, sdk);
            };
            const std::string local_error = "image contains both LC_DYLD_INFO_ONLY and local relocations";
            const std::string external_error = "image contains both LC_DYLD_INFO_ONLY and external relocations";
            expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 76, 1); }, malformed, local_error,
                            "LC_DYLD_INFO_ONLY beside a local relocation is rejected");
            expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaDysymtab + 68, 1); }, malformed, external_error,
                            "LC_DYLD_INFO_ONLY beside an external relocation is rejected");
            expect_rejected(
                [&](Bytes& b) {
                    set_sdk(b, 0x000a0e00U);
                    meta_put_u32(b, kMetaDysymtab + 76, 1);
                },
                malformed, local_error, "a macOS 10.14 SDK rejects LC_DYLD_INFO_ONLY beside a local relocation");
            const auto expect_relocations_parse = [](const Bytes& bytes, const std::string& label) {
                const auto parsed = m::parse(bytes);
                meta_expect(static_cast<bool>(parsed), label + " (got " + std::string(m::error_name(parsed.error)) +
                                                           ": " + std::string(parsed.message) + ")");
            };
            Bytes older_sdk = dyld_info_image(m::kLcDyldInfoOnly);
            set_sdk(older_sdk, 0x000a0d00U);
            meta_put_u32(older_sdk, kMetaDysymtab + 72, 0x3a8);
            meta_put_u32(older_sdk, kMetaDysymtab + 76, 1);
            expect_relocations_parse(older_sdk,
                                     "a macOS 10.13 SDK keeps LC_DYLD_INFO_ONLY beside a local relocation");
            Bytes plain_info = dyld_info_image(m::kLcDyldInfo);
            meta_put_u32(plain_info, kMetaDysymtab + 64, 0x3a8);
            meta_put_u32(plain_info, kMetaDysymtab + 68, 1);
            expect_relocations_parse(plain_info, "plain LC_DYLD_INFO beside an external relocation parses");
        }

        // LC_DYLD_INFO_ONLY opcodes beside LC_DYLD_CHAINED_FIXUPS encode the fixups twice, whichever command
        // comes first and even when every opcode stream is empty. The chained-fixups payload reuses the
        // LC_DATA_IN_CODE range.
        const auto add_fixups = [](Bytes& b) {
            meta_command(b, kMetaDataInCode, m::kLcDyldChainedFixups, 16, 0x3b0, 8);
        };
        expect_rejected(add_fixups, malformed, both_error,
                        "LC_DYLD_INFO_ONLY then LC_DYLD_CHAINED_FIXUPS is rejected");
        // LC_DYLD_CHAINED_FIXUPS over LC_SOURCE_VERSION, then LC_DYLD_INFO_ONLY over the three commands after it.
        expect_rejected(
            [&](Bytes& b) {
                meta_command(b, kMetaSource, m::kLcDyldChainedFixups, 16, 0x3b0, 8);
                put_dyld_info(b, kMetaSignature, m::kLcDyldInfoOnly);
            },
            malformed, both_error, "LC_DYLD_CHAINED_FIXUPS then LC_DYLD_INFO_ONLY is rejected");
        expect_rejected(
            [&](Bytes& b) {
                add_fixups(b);
                for (std::size_t field = 12; field < 48; field += 8) {
                    meta_put_u32(b, kMetaSource + field, 0);
                }
            },
            malformed, both_error, "LC_DYLD_INFO_ONLY with only empty streams beside chained fixups is rejected");

        // dyld's check counts only LC_DYLD_INFO_ONLY, so a plain LC_DYLD_INFO may sit beside chained fixups.
        {
            Bytes legacy = dyld_info_image(m::kLcDyldInfo);
            add_fixups(legacy);
            const auto beside = m::parse(legacy);
            meta_expect(static_cast<bool>(beside) && beside.image.dyld_info.command == m::kLcDyldInfo &&
                            range_is(beside.image.chained_fixups, 0x3b0, 8, true),
                        "LC_DYLD_INFO beside LC_DYLD_CHAINED_FIXUPS parses (got " +
                            std::string(m::error_name(beside.error)) + ")");
        }
    }

    // LC_ENCRYPTION_INFO_64 is one 24-byte encryption_info_command_64: cmd, cmdsize, cryptoff, cryptsize, cryptid and
    // pad. Each layout writes it over the 24-byte LC_UUID and appends that LC_UUID after the last load command,
    // as a macOS 27 SDK MH_EXECUTE needs one. Its [0x200, 0x300) range sits inside the first segment's file range.
    {
        const auto put_encryption = [](Bytes& b, std::size_t at, std::uint32_t crypt_id) {
            meta_command(b, at, m::kLcEncryptionInfo64, 24, 0x200, 0x100);
            meta_put_u32(b, at + 16, crypt_id);
            meta_put_u32(b, at + 20, 0);
        };
        const auto encryption_image = [&](std::uint32_t crypt_id) {
            Bytes b = load_metadata_image();
            put_encryption(b, kMetaUuid, crypt_id);
            meta_append_uuid(b);
            return b;
        };

        meta_expect(!m::parse(load_metadata_image()).image.encryption_info.present,
                    "an image without LC_ENCRYPTION_INFO_64 reports no encryption info");
        {
            const auto parsed = m::parse(encryption_image(0));
            const auto& encryption = parsed.image.encryption_info;
            meta_expect(static_cast<bool>(parsed) && encryption.present && encryption.crypt_offset == 0x200 &&
                            encryption.crypt_size == 0x100 && encryption.crypt_id == 0,
                        "LC_ENCRYPTION_INFO_64 range and plaintext cryptid are preserved (got " +
                            std::string(m::error_name(parsed.error)) + ")");
        }
        // xnu decrypts cryptid 1 (com.apple.unfree) and 0x10 (com.apple.null) and rejects every other nonzero id.
        constexpr std::uint32_t decrypted_ids[] = {1U, 0x10U};
        for (const std::uint32_t crypt_id : decrypted_ids) {
            const auto parsed = m::parse(encryption_image(crypt_id));
            meta_expect(static_cast<bool>(parsed) && parsed.image.encryption_info.present &&
                            parsed.image.encryption_info.crypt_id == crypt_id,
                        "LC_ENCRYPTION_INFO_64 cryptid " + std::to_string(crypt_id) + " parses (got " +
                            std::string(m::error_name(parsed.error)) + ")");
        }

        // Each case mutates the plaintext layout and must stop with that rule's own error and message.
        const auto expect_rejected = [&](auto mutate, m::ErrorCode expected, const std::string& message,
                                         const std::string& label) {
            Bytes bytes = encryption_image(0);
            mutate(bytes);
            const auto result = m::parse(bytes);
            const std::string reported(result.message);
            meta_expect(!result && result.error == expected && reported.find(message) != std::string::npos,
                        label + " (got " + std::string(m::error_name(result.error)) + ": " + reported + ")");
        };
        const auto malformed = m::ErrorCode::malformed_encryption_info;
        const std::string size_error = "LC_ENCRYPTION_INFO_64 cmdsize is not 24";
        const std::string id_error = "LC_ENCRYPTION_INFO_64 cryptid is not 0, 1 or 0x10";

        // Both wrong sizes still end inside sizeofcmds, so only the encryption rule can reject them.
        expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaUuid + 4, 16); }, malformed, size_error,
                        "LC_ENCRYPTION_INFO_64 cmdsize below encryption_info_command_64 is rejected");
        expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaUuid + 4, 32); }, malformed, size_error,
                        "LC_ENCRYPTION_INFO_64 cmdsize above encryption_info_command_64 is rejected");
        expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaUuid + 16, 2); }, malformed, id_error,
                        "LC_ENCRYPTION_INFO_64 cryptid 2 is rejected");
        expect_rejected([](Bytes& b) { meta_put_u32(b, kMetaUuid + 16, 0x11); }, malformed, id_error,
                        "LC_ENCRYPTION_INFO_64 cryptid 0x11 is rejected");
        // Writing a second command over the 24-byte LC_MAIN at offset 104 makes the LC_UUID slot the duplicate.
        expect_rejected([&](Bytes& b) { put_encryption(b, 104, 0); }, m::ErrorCode::duplicate_load_command,
                        "multiple LC_ENCRYPTION_INFO_64 load commands",
                        "a second LC_ENCRYPTION_INFO_64 is rejected as a duplicate");
    }

    // LC_SEGMENT_SPLIT_INFO, LC_DYLIB_CODE_SIGN_DRS, LC_LINKER_OPTIMIZATION_HINT and LC_ATOM_INFO are 16-byte
    // linkedit_data_commands. Each layout rewrites the cmd of the LC_DATA_IN_CODE slot, so ncmds, sizeofcmds and the
    // [0x3b0, 0x3b8) range stay unchanged and only the destination field differs.
    {
        struct LinkeditCase {
            std::uint32_t command;
            m::FileRange m::Image::*range;
            const char* name;
        };
        const LinkeditCase cases[] = {
            {m::kLcSegmentSplitInfo, &m::Image::segment_split_info, "LC_SEGMENT_SPLIT_INFO"},
            {m::kLcDylibCodeSignDrs, &m::Image::dylib_code_sign_drs, "LC_DYLIB_CODE_SIGN_DRS"},
            {m::kLcLinkerOptimizationHint, &m::Image::linker_optimization_hint, "LC_LINKER_OPTIMIZATION_HINT"},
            {m::kLcAtomInfo, &m::Image::atom_info, "LC_ATOM_INFO"},
        };
        const auto linkedit_image = [](std::uint32_t command) {
            Bytes b = load_metadata_image();
            meta_put_u32(b, kMetaDataInCode, command);
            return b;
        };
        const auto expect_rejected = [](const Bytes& bytes, m::ErrorCode expected, const std::string& message,
                                        const std::string& label) {
            const auto result = m::parse(bytes);
            const std::string reported(result.message);
            meta_expect(!result && result.error == expected && reported.find(message) != std::string::npos,
                        label + " (got " + std::string(m::error_name(result.error)) + ": " + reported + ")");
        };

        const auto baseline = m::parse(load_metadata_image());
        meta_expect(!baseline.image.segment_split_info.present && !baseline.image.dylib_code_sign_drs.present &&
                        !baseline.image.linker_optimization_hint.present && !baseline.image.atom_info.present,
                    "an image without the newer linkedit commands reports none of their ranges");
        for (const LinkeditCase& entry : cases) {
            const std::string name(entry.name);
            const auto parsed = m::parse(linkedit_image(entry.command));
            const m::FileRange& range = parsed.image.*(entry.range);
            meta_expect(static_cast<bool>(parsed) && range.present && range.offset == 0x3b0 && range.size == 8 &&
                            !parsed.image.data_in_code.present,
                        name + " range is preserved in its own field (got " +
                            std::string(m::error_name(parsed.error)) + ")");

            // The LC_FUNCTION_STARTS slot becomes the first copy, so the LC_DATA_IN_CODE slot is the duplicate.
            Bytes duplicate = linkedit_image(entry.command);
            meta_put_u32(duplicate, kMetaStarts, entry.command);
            expect_rejected(duplicate, m::ErrorCode::duplicate_load_command, "duplicate dyld linkedit command",
                            "a second " + name + " is rejected as a duplicate");
            Bytes past = linkedit_image(entry.command);
            meta_put_u32(past, kMetaDataInCode + 12, 0x100);
            expect_rejected(past, m::ErrorCode::malformed_linkedit_data, "dyld linkedit range exceeds image size",
                            name + " range past the image is rejected");
            Bytes undersized = linkedit_image(entry.command);
            meta_put_u32(undersized, kMetaDataInCode + 4, 8);
            expect_rejected(undersized, m::ErrorCode::malformed_linkedit_data,
                            "dyld linkedit command cmdsize is not 16",
                            name + " cmdsize below linkedit_data_command is rejected");
            // A 32-byte command over the LC_FUNCTION_STARTS and LC_DATA_IN_CODE slots leaves ten load commands that
            // still end exactly at sizeofcmds, so only the exact-size rule can reject the oversized cmdsize.
            Bytes oversized = load_metadata_image();
            meta_put_u32(oversized, 16, 10U);
            meta_command(oversized, kMetaStarts, entry.command, 32, 0x3b0, 8);
            expect_rejected(oversized, m::ErrorCode::malformed_linkedit_data,
                            "dyld linkedit command cmdsize is not 16",
                            name + " cmdsize above linkedit_data_command is rejected");
        }
    }

    {
        // From the fall 2025 epoch, a linked dylib or LC_RPATH path may not repeat an earlier one. path_image appends
        // the commands after LC_DATA_IN_CODE, in the free bytes ahead of the entry point, and sets the macOS
        // LC_BUILD_VERSION minimum OS and SDK to one version.
        struct PathCommand {
            std::uint32_t command;
            std::string path;
        };
        const auto path_image = [](const std::vector<PathCommand>& commands, std::uint32_t sdk) {
            std::vector<std::byte> bytes = load_metadata_image();
            meta_put_u32(bytes, kMetaBuild + 12, sdk);
            meta_put_u32(bytes, kMetaBuild + 16, sdk);
            std::size_t at = 32U + meta_get_u32(bytes, 20);
            for (const PathCommand& entry : commands) {
                const std::size_t fixed = entry.command == m::kLcRpath ? 12U : 24U;
                const std::size_t size = (fixed + entry.path.size() + 8U) & ~static_cast<std::size_t>(7);
                meta_command(bytes, at, entry.command, static_cast<std::uint32_t>(size),
                             static_cast<std::uint32_t>(fixed), 0);
                for (std::size_t i = 0; i < entry.path.size(); ++i) {
                    bytes.at(at + fixed + i) = static_cast<std::byte>(entry.path[i]);
                }
                at += size;
            }
            meta_put_u32(bytes, 16, static_cast<std::uint32_t>(11U + commands.size()));
            meta_put_u32(bytes, 20, static_cast<std::uint32_t>(at - 32U));
            return bytes;
        };
        const auto expect_duplicate = [](const std::vector<std::byte>& bytes, const std::string& message,
                                         const std::string& label) {
            const auto parsed = m::parse(bytes);
            meta_expect(!static_cast<bool>(parsed) && parsed.error == m::ErrorCode::duplicate_load_command &&
                            parsed.message == message,
                        label + " (got " + std::string(m::error_name(parsed.error)) + ": " +
                            std::string(parsed.message) + ")");
        };
        const auto expect_parses = [](const std::vector<std::byte>& bytes, std::size_t dependencies,
                                      std::size_t runpaths, const std::string& label) {
            const auto parsed = m::parse(bytes);
            meta_expect(static_cast<bool>(parsed) && parsed.image.dependencies.size() == dependencies &&
                            parsed.image.runpaths.size() == runpaths,
                        label + " (got " + std::string(m::error_name(parsed.error)) + ": " +
                            std::string(parsed.message) + ")");
        };
        constexpr std::uint32_t kMacOs15 = 0x000f0000U;
        constexpr std::uint32_t kMacOs15_4 = 0x000f0400U;
        constexpr std::uint32_t kMacOs26 = 0x001a0000U;
        constexpr std::uint32_t kMacOs27_1 = 0x001b0100U;
        const std::string dylib_a = "@rpath/a.dylib";
        const std::string dylib_b = "@rpath/b.dylib";
        const std::string runpath = "@loader_path/a";
        const std::string dylib_error = "duplicate linked dylib '" + dylib_a + "'";
        const std::string runpath_error = "duplicate LC_RPATH '" + runpath + "'";
        expect_duplicate(path_image({{m::kLcLoadDylib, dylib_a}, {m::kLcLoadDylib, dylib_a}}, kMacOs27_1), dylib_error,
                         "a repeated LC_LOAD_DYLIB path is rejected");
        expect_duplicate(path_image({{m::kLcLoadDylib, dylib_a}, {m::kLcLoadWeakDylib, dylib_a}}, kMacOs27_1),
                         dylib_error, "an LC_LOAD_WEAK_DYLIB repeating an LC_LOAD_DYLIB path is rejected");
        expect_duplicate(path_image({{m::kLcReexportDylib, dylib_a}, {m::kLcLoadUpwardDylib, dylib_a}}, kMacOs27_1),
                         dylib_error, "an LC_LOAD_UPWARD_DYLIB repeating an LC_REEXPORT_DYLIB path is rejected");
        expect_duplicate(path_image({{m::kLcLoadDylib, dylib_a}, {m::kLcLoadDylib, dylib_b},
                                     {m::kLcLoadDylib, dylib_a}},
                                    kMacOs27_1),
                         dylib_error, "a dylib path repeated after a different one is rejected");
        expect_duplicate(path_image({{m::kLcRpath, runpath}, {m::kLcRpath, runpath}}, kMacOs27_1), runpath_error,
                         "a repeated LC_RPATH path is rejected");
        expect_duplicate(path_image({{m::kLcLoadDylib, dylib_a}, {m::kLcLoadDylib, dylib_a}}, kMacOs26), dylib_error,
                         "the macOS 26.0 SDK, the fall 2025 release, rejects a repeated dylib path");
        expect_parses(path_image({{m::kLcLoadDylib, dylib_a}, {m::kLcLoadDylib, dylib_b}, {m::kLcRpath, runpath}},
                                 kMacOs27_1),
                      2, 1, "distinct dylib and LC_RPATH paths parse");
        expect_parses(path_image({{m::kLcLoadDylib, dylib_a}, {m::kLcLazyLoadDylib, dylib_a},
                                  {m::kLcLazyLoadDylib, dylib_a}},
                                 kMacOs27_1),
                      3, 0, "LC_LAZY_LOAD_DYLIB paths are left out of the duplicate check");
        expect_parses(path_image({{m::kLcLoadDylib, dylib_a}, {m::kLcLoadDylib, dylib_a}, {m::kLcRpath, runpath},
                                  {m::kLcRpath, runpath}},
                                 kMacOs15_4),
                      2, 2, "the macOS 15.4 SDK, a spring 2025 release, still allows repeated paths");
        // A Mac Catalyst LC_BUILD_VERSION over the LC_UUID slot zips with the macOS one, and the zippered image keeps
        // the macOS SDK, so a Mac Catalyst 26 SDK does not bring in the rule.
        std::vector<std::byte> zippered =
            path_image({{m::kLcLoadDylib, dylib_a}, {m::kLcLoadDylib, dylib_a}}, kMacOs15);
        meta_command(zippered, kMetaUuid, m::kLcBuildVersion, 24, 6, kMacOs26);
        meta_put_u32(zippered, kMetaUuid + 16, kMacOs26);
        meta_put_u32(zippered, kMetaUuid + 20, 0);
        expect_parses(zippered, 2, 0, "a zippered macOS 15 image ignores its Mac Catalyst 26 SDK");
    }

    {
        // From the spring 2025 epoch, dyld's validSemanticsLinkedDylibs requires a dyld-managed image to link at least
        // one dylib through LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB or LC_LOAD_UPWARD_DYLIB, unless its
        // install name starts with its platform's libSystem directory. Each case starts from the metadata image, names
        // its first segment __TEXT so the later segment rules hold, and sets the file type, header flags and the
        // LC_BUILD_VERSION platform, minimum OS and SDK. It then appends an LC_ID_DYLIB when given an install name,
        // followed by the listed dylib commands, after LC_DATA_IN_CODE and ahead of the entry point.
        constexpr std::uint32_t kMhDyldLink = 0x4U;
        constexpr std::uint32_t kMacOs = 1U;
        constexpr std::uint32_t kDriverKit = 10U;
        constexpr std::uint32_t kMacOsExclaveCore = 15U;
        constexpr std::uint32_t kMacOsExclaveKit = 16U;
        constexpr std::uint32_t kMacOs15_3 = 0x000f0300U;
        constexpr std::uint32_t kMacOs15_4 = 0x000f0400U;
        constexpr std::uint32_t kMacOs27_1 = 0x001b0100U;
        constexpr std::uint32_t kDriverKit24 = 0x00180000U;
        constexpr std::uint32_t kDriverKit24_4 = 0x00180400U;
        struct LinkRuleDylib {
            std::uint32_t command;
            std::string path;
        };
        const auto link_rule_image = [](std::uint32_t file_type, std::uint32_t flags, std::uint32_t platform,
                                        std::uint32_t sdk, const std::string& install_name,
                                        const std::vector<LinkRuleDylib>& dylibs) {
            Bytes bytes = load_metadata_image();
            const std::string text = "__TEXT";
            for (std::size_t i = 0; i < text.size(); ++i) {
                bytes.at(32 + 8 + i) = static_cast<std::byte>(text[i]);
            }
            meta_put_u32(bytes, 12, file_type);
            meta_put_u32(bytes, 24, flags);
            meta_put_u32(bytes, kMetaBuild + 8, platform);
            meta_put_u32(bytes, kMetaBuild + 12, sdk);
            meta_put_u32(bytes, kMetaBuild + 16, sdk);
            if (!install_name.empty()) {
                meta_append_dylib(bytes, m::kLcIdDylib, install_name);
            }
            for (const LinkRuleDylib& entry : dylibs) {
                meta_append_dylib(bytes, entry.command, entry.path);
            }
            return bytes;
        };
        const std::string link_rule_error = "missing LC_LOAD_DYLIB (must link with at least libSystem.dylib)";
        const auto expect_link_rejected = [&link_rule_error](const Bytes& bytes, const std::string& label) {
            const auto result = m::parse(bytes);
            meta_expect(!result && result.error == m::ErrorCode::missing_linked_dylib &&
                            result.message == link_rule_error,
                        label + " (got " + std::string(m::error_name(result.error)) + ": " +
                            std::string(result.message) + ")");
        };
        const auto expect_link_parses = [](const Bytes& bytes, std::size_t dependencies, const std::string& label) {
            const auto result = m::parse(bytes);
            meta_expect(static_cast<bool>(result) && result.image.dependencies.size() == dependencies,
                        label + " (got " + std::string(m::error_name(result.error)) + ": " +
                            std::string(result.message) + ")");
        };
        const std::string libsystem = kMetaLibSystem;
        const std::string outside = "/usr/lib/libmeta.dylib";

        // An MH_EXECUTE has no install name, so on macOS a dyld-managed one must link a dylib from the spring 2025
        // epoch. The macOS 15.4 SDK is that release and the macOS 15.3 SDK is the fall 2024 one before it.
        expect_link_rejected(link_rule_image(m::kMhExecute, kMhDyldLink, kMacOs, kMacOs27_1, "", {}),
                             "a macOS 27.1 SDK MH_DYLDLINK MH_EXECUTE that links no dylib is rejected");
        expect_link_rejected(link_rule_image(m::kMhExecute, kMhDyldLink, kMacOs, kMacOs15_4, "", {}),
                             "the macOS 15.4 SDK, the spring 2025 release, requires a linked dylib");
        expect_link_parses(link_rule_image(m::kMhExecute, kMhDyldLink, kMacOs, kMacOs15_3, "", {}), 0,
                           "the macOS 15.3 SDK, a fall 2024 release, lets an executable link no dylib");
        // Static executables and MH_DYLINKER images are not dyld-managed, so neither needs a linked dylib.
        expect_link_parses(link_rule_image(m::kMhExecute, 0U, kMacOs, kMacOs27_1, "", {}), 0,
                           "a static MH_EXECUTE need not link a dylib");
        expect_link_parses(link_rule_image(m::kMhDylinker, kMhDyldLink, kMacOs, kMacOs27_1, "", {}), 0,
                           "an MH_DYLINKER need not link a dylib even with MH_DYLDLINK");

        // Each of the four counted commands satisfies the rule on its own, here in a dylib outside /usr/lib/system/.
        struct LinkRuleKind {
            std::uint32_t command;
            const char* name;
        };
        const std::vector<LinkRuleKind> counted = {{m::kLcLoadDylib, "LC_LOAD_DYLIB"},
                                                   {m::kLcLoadWeakDylib, "LC_LOAD_WEAK_DYLIB"},
                                                   {m::kLcReexportDylib, "LC_REEXPORT_DYLIB"},
                                                   {m::kLcLoadUpwardDylib, "LC_LOAD_UPWARD_DYLIB"}};
        for (const LinkRuleKind& kind : counted) {
            const Bytes linked =
                link_rule_image(m::kMhDylib, 0U, kMacOs, kMacOs27_1, outside, {{kind.command, libsystem}});
            expect_link_parses(linked, 1,
                               std::string("a dylib that links libSystem only through ") + kind.name + " parses");
        }

        // LC_LAZY_LOAD_DYLIB is not counted, so a lazy link alone leaves an image without a linked dylib.
        expect_link_rejected(
            link_rule_image(m::kMhExecute, kMhDyldLink, kMacOs, kMacOs27_1, "", {{m::kLcLazyLoadDylib, libsystem}}),
            "an MH_DYLDLINK MH_EXECUTE linked only through LC_LAZY_LOAD_DYLIB is rejected");
        expect_link_rejected(
            link_rule_image(m::kMhDylib, 0U, kMacOs, kMacOs27_1, outside, {{m::kLcLazyLoadDylib, libsystem}}),
            "a dylib linked only through LC_LAZY_LOAD_DYLIB is rejected");
        expect_link_parses(link_rule_image(m::kMhExecute, kMhDyldLink, kMacOs, kMacOs27_1, "",
                                           {{m::kLcLazyLoadDylib, "/usr/lib/liblazy.dylib"},
                                            {m::kLcLoadDylib, libsystem}}),
                           2, "a lazy link ahead of an LC_LOAD_DYLIB parses");

        // On macOS, a dylib whose install name starts with /usr/lib/system/ may link nothing, at any depth below it.
        expect_link_parses(link_rule_image(m::kMhDylib, 0U, kMacOs, kMacOs27_1, kMetaLibSystemComponent, {}), 0,
                           "a macOS dylib in /usr/lib/system/ may link nothing");
        expect_link_parses(
            link_rule_image(m::kMhDylib, 0U, kMacOs, kMacOs27_1, "/usr/lib/system/introspection/libmeta.dylib", {}), 0,
            "a macOS dylib below /usr/lib/system/ may link nothing");
        expect_link_rejected(link_rule_image(m::kMhDylib, 0U, kMacOs, kMacOs27_1, outside, {}),
                             "a macOS dylib outside /usr/lib/system/ that links nothing is rejected");
        expect_link_rejected(
            link_rule_image(m::kMhDylib, 0U, kMacOs, kMacOs27_1, "/usr/lib/systemx/libmeta.dylib", {}),
            "the libSystem directory prefix includes its trailing slash");
        expect_link_parses(link_rule_image(m::kMhDylib, 0U, kMacOs, kMacOs15_3, outside, {}), 0,
                           "the macOS 15.3 SDK lets a dylib outside /usr/lib/system/ link nothing");

        // DriverKit keeps its libSystem under /System/DriverKit, so only that directory exempts a DriverKit dylib.
        // The DriverKit 24.4 SDK is the spring 2025 release and the DriverKit 24.0 SDK the fall 2024 one.
        const std::string driverkit_component = "/System/DriverKit/usr/lib/system/libmeta.dylib";
        expect_link_parses(link_rule_image(m::kMhDylib, 0U, kDriverKit, kDriverKit24_4, driverkit_component, {}), 0,
                           "a DriverKit dylib in /System/DriverKit/usr/lib/system/ may link nothing");
        expect_link_rejected(
            link_rule_image(m::kMhDylib, 0U, kDriverKit, kDriverKit24_4, kMetaLibSystemComponent, {}),
            "a DriverKit dylib in /usr/lib/system/ that links nothing is rejected");
        expect_link_parses(link_rule_image(m::kMhDylib, 0U, kDriverKit, kDriverKit24, kMetaLibSystemComponent, {}), 0,
                           "the DriverKit 24.0 SDK lets a dylib outside its libSystem directory link nothing");

        // The ExclaveKit platforms keep libSystem under /System/ExclaveKit.
        const std::string exclavekit_component = "/System/ExclaveKit/usr/lib/system/libmeta.dylib";
        expect_link_parses(
            link_rule_image(m::kMhDylib, 0U, kMacOsExclaveKit, kMacOs27_1, exclavekit_component, {}), 0,
            "a macOS ExclaveKit dylib in /System/ExclaveKit/usr/lib/system/ may link nothing");
        expect_link_rejected(
            link_rule_image(m::kMhDylib, 0U, kMacOsExclaveKit, kMacOs27_1, kMetaLibSystemComponent, {}),
            "a macOS ExclaveKit dylib in /usr/lib/system/ that links nothing is rejected");
        // The ExclaveCore platforms have an empty libSystem directory, which every install name starts with, even the
        // empty one an MH_EXECUTE has.
        expect_link_parses(link_rule_image(m::kMhExecute, kMhDyldLink, kMacOsExclaveCore, kMacOs27_1, "", {}), 0,
                           "a macOS ExclaveCore MH_DYLDLINK MH_EXECUTE may link nothing");
        expect_link_parses(link_rule_image(m::kMhDylib, 0U, kMacOsExclaveCore, kMacOs27_1, outside, {}), 0,
                           "a macOS ExclaveCore dylib outside /usr/lib/system/ may link nothing");
    }

    {
        // dyld's validSemanticsSegments requires a dyld-managed image, an MH_DYLIB or an MH_EXECUTE with MH_DYLDLINK
        // set, to map its mach_header_64 and load commands through its __TEXT segment. Each case starts from the
        // metadata image, whose first segment covers file bytes 0-0x360 and vm bytes 0-0x400 with initprot r-x.
        // Its header plus sizeofcmds ends at 0x1a8. It names that segment, sets the file type and flags and rewrites the
        // segment's vmsize, fileoff and filesize.
        constexpr std::uint32_t kMhDyldLink = 0x4U;
        constexpr std::uint32_t kMhDylibInCache = 0x80000000U;
        // placement_image appends meta_link_dyld_managed's 56-byte dylib command to each dyld-managed image, so
        // the header plus sizeofcmds of each MH_DYLDLINK MH_EXECUTE below ends at 0x1e0.
        constexpr std::uint64_t kHeaderAndCommands = 0x1e0U;
        const auto placement_image = [](const std::string& name, std::uint32_t file_type, std::uint32_t flags,
                                        std::uint64_t file_offset, std::uint64_t file_size, std::uint64_t vm_size) {
            std::vector<std::byte> bytes = load_metadata_image();
            for (std::size_t i = 0; i < name.size(); ++i) {
                bytes.at(32 + 8 + i) = static_cast<std::byte>(name[i]);
            }
            meta_put_u32(bytes, 12, file_type);
            meta_put_u32(bytes, 24, flags);
            meta_put_u64(bytes, 32 + 32, vm_size);
            meta_put_u64(bytes, 32 + 40, file_offset);
            meta_put_u64(bytes, 32 + 48, file_size);
            // dyld checks the LC_ID_DYLIB and linked dylibs before any segment rule.
            meta_link_dyld_managed(bytes);
            return bytes;
        };
        const auto expect_placement = [](const std::vector<std::byte>& bytes, const std::string& error,
                                         const std::string& label) {
            const auto result = m::parse(bytes);
            const bool matched = error.empty() ? static_cast<bool>(result)
                                               : (!result && result.error == m::ErrorCode::malformed_segment &&
                                                  result.message == error);
            meta_expect(matched, label + " (got " + std::string(m::error_name(result.error)) + ": " +
                                     std::string(result.message) + ")");
        };
        const std::string missing_error = "missing __TEXT segment";
        const std::string offset_error = "__TEXT segment fileoffset is not zero";
        const std::string file_size_error = "load commands do not fit in __TEXT segment filesize";
        const std::string vm_size_error = "load commands do not fit in __TEXT segment vmsize";

        expect_placement(placement_image("__TEXT", m::kMhExecute, kMhDyldLink, 0U, 0x360U, 0x400U), "",
                         "an MH_DYLDLINK MH_EXECUTE whose __TEXT maps its load commands parses");
        expect_placement(placement_image("", m::kMhExecute, kMhDyldLink, 0U, 0x360U, 0x400U), missing_error,
                         "an MH_DYLDLINK MH_EXECUTE without a __TEXT segment is rejected");
        // Only the exact segment name counts as __TEXT.
        expect_placement(placement_image("__TEXT_EXEC", m::kMhExecute, kMhDyldLink, 0U, 0x360U, 0x400U),
                         missing_error, "an MH_DYLDLINK MH_EXECUTE with only __TEXT_EXEC is rejected");
        expect_placement(placement_image("", m::kMhDylib, 0U, 0U, 0x360U, 0x400U), missing_error,
                         "an MH_DYLIB without a __TEXT segment is rejected even without MH_DYLDLINK");
        {
            // With its LC_ID_DYLIB, an MH_DYLIB whose __TEXT maps its load commands parses.
            expect_placement(placement_image("__TEXT", m::kMhDylib, 0U, 0U, 0x360U, 0x400U), "",
                             "an MH_DYLIB whose __TEXT maps its load commands parses");
            // dyld checks the install name and linked dylibs before the __TEXT rule, so without the dylib command
            // meta_link_dyld_managed adds, a dyld-managed image fails on those rules even when it has no __TEXT.
            std::vector<std::byte> unlinked_bytes = load_metadata_image();
            meta_put_u32(unlinked_bytes, 24, kMhDyldLink);
            const auto unlinked = m::parse(unlinked_bytes);
            meta_expect(!unlinked && unlinked.error == m::ErrorCode::missing_linked_dylib,
                        "an MH_DYLDLINK MH_EXECUTE that links no dylib fails before the __TEXT check (got " +
                            std::string(m::error_name(unlinked.error)) + ")");
            std::vector<std::byte> unnamed_bytes = load_metadata_image();
            meta_put_u32(unnamed_bytes, 12, m::kMhDylib);
            const auto dylib = m::parse(unnamed_bytes);
            meta_expect(!dylib && dylib.error == m::ErrorCode::missing_dylib_identity,
                        "an MH_DYLIB without LC_ID_DYLIB fails before the __TEXT check (got " +
                            std::string(m::error_name(dylib.error)) + ")");
        }
        // Static executables and MH_DYLINKER images are not dyld-managed, so neither needs a __TEXT at offset 0.
        expect_placement(placement_image("", m::kMhExecute, 0U, 0U, 0x360U, 0x400U), "",
                         "a static MH_EXECUTE without a __TEXT segment parses");
        expect_placement(placement_image("__TEXT", m::kMhExecute, 0U, 0x10U, 0x350U, 0x400U), "",
                         "a static MH_EXECUTE with a __TEXT at file offset 0x10 parses");
        expect_placement(placement_image("", m::kMhDylinker, kMhDyldLink, 0U, 0x360U, 0x400U), "",
                         "an MH_DYLINKER without a __TEXT segment parses even with MH_DYLDLINK");

        expect_placement(placement_image("__TEXT", m::kMhExecute, kMhDyldLink, 0x10U, 0x350U, 0x400U), offset_error,
                         "an MH_DYLDLINK MH_EXECUTE with __TEXT at file offset 0x10 is rejected");
        {
            // A shared-cache image's __TEXT may start past file offset 0, so this MH_EXECUTE passes every
            // validSemanticsSegments rule. validSemanticsMain runs after them and, from the fall 2021 epoch, rejects
            // a main executable that sets MH_DYLIB_IN_CACHE, so the image fails there instead of on its __TEXT offset.
            const auto in_cache_text = m::parse(
                placement_image("__TEXT", m::kMhExecute, kMhDyldLink | kMhDylibInCache, 0x10U, 0x350U, 0x400U));
            meta_expect(!in_cache_text && in_cache_text.error == m::ErrorCode::malformed_header_flags &&
                            in_cache_text.message == "MH_EXECUTE has MH_DYLIB_IN_CACHE bit set",
                        "an MH_DYLIB_IN_CACHE MH_EXECUTE passes the __TEXT file offset rule (got " +
                            std::string(m::error_name(in_cache_text.error)) + ": " + in_cache_text.message + ")");
        }

        expect_placement(placement_image("__TEXT", m::kMhExecute, kMhDyldLink, 0U, kHeaderAndCommands, 0x400U), "",
                         "a __TEXT filesize exactly covering the header and load commands parses");
        expect_placement(placement_image("__TEXT", m::kMhExecute, kMhDyldLink, 0U, kHeaderAndCommands - 1U, 0x400U),
                         file_size_error, "a __TEXT filesize one byte short of the load commands is rejected");
        expect_placement(placement_image("__TEXT", m::kMhExecute, kMhDyldLink, 0U, kHeaderAndCommands,
                                         kHeaderAndCommands),
                         "", "a __TEXT vmsize exactly covering the header and load commands parses");
        {
            // filesize may only exceed vmsize in a vmsize 0, initprot 0 segment, and only an image without
            // LC_BUILD_VERSION may give __TEXT that initprot, so this is the one way vmsize alone falls short.
            // LC_SYMSEG (0x3) replaces LC_BUILD_VERSION and is skipped.
            std::vector<std::byte> unmapped = placement_image("__TEXT", m::kMhExecute, kMhDyldLink, 0U, 0x360U, 0U);
            meta_put_u32(unmapped, 32 + 60, 0U);
            meta_put_u32(unmapped, kMetaBuild, 0x3U);
            expect_placement(unmapped, vm_size_error,
                             "an unmapped __TEXT whose vmsize misses the load commands is rejected");
        }
    }

    {
        // From the fall 2025 epoch, dyld's validSemanticsSegments rejects a dyld-managed image that names two
        // segments alike. Its segment-order rule covers every image outside the shared cache, from the fall 2025
        // epoch for MH_EXECUTE and from the fall 2019 epoch for MH_DYLIB and MH_DYLINKER, but never compares the
        // last segment with the one before it. Each case starts from the metadata image, names its segment __TEXT,
        // sets the file type, header flags and macOS minimum OS and SDK, and appends a 72-byte LC_SEGMENT_64
        // without sections for each extra segment after LC_DATA_IN_CODE, ahead of the entry point. Each extra
        // segment is rw- and reserves 0x4000 vm bytes. The image grows to 0x500 bytes so an extra segment may map
        // file bytes past __LINKEDIT's 0x400 end.
        constexpr std::uint32_t kMhDyldLink = 0x4U;
        constexpr std::uint32_t kMhDylibInCache = 0x80000000U;
        constexpr std::uint32_t kMacOs10_14 = 0x000a0e00U;
        constexpr std::uint32_t kMacOs10_15 = 0x000a0f00U;
        constexpr std::uint32_t kMacOs15_4 = 0x000f0400U;
        constexpr std::uint32_t kMacOs26 = 0x001a0000U;
        constexpr std::uint32_t kMacOs27_1 = 0x001b0100U;
        constexpr m::ErrorCode kParses = m::ErrorCode::none;
        constexpr m::ErrorCode kMalformed = m::ErrorCode::malformed_segment;
        struct ExtraSegment {
            std::string name;
            std::uint64_t vm_address;
            std::uint64_t file_offset;
            std::uint64_t file_size;
        };
        const auto segment_image = [](std::uint32_t file_type, std::uint32_t flags, std::uint32_t sdk,
                                      const std::vector<ExtraSegment>& extras) {
            std::vector<std::byte> bytes = load_metadata_image();
            bytes.resize(0x500, std::byte{0});
            const std::string text = "__TEXT";
            for (std::size_t i = 0; i < text.size(); ++i) {
                bytes.at(32 + 8 + i) = static_cast<std::byte>(text[i]);
            }
            meta_put_u32(bytes, 12, file_type);
            meta_put_u32(bytes, 24, flags);
            meta_put_u32(bytes, kMetaBuild + 12, sdk);
            meta_put_u32(bytes, kMetaBuild + 16, sdk);
            std::size_t at = 32U + meta_get_u32(bytes, 20);
            for (const ExtraSegment& extra : extras) {
                meta_command(bytes, at, m::kLcSegment64, 72, 0, 0);
                for (std::size_t i = 0; i < extra.name.size(); ++i) {
                    bytes.at(at + 8 + i) = static_cast<std::byte>(extra.name[i]);
                }
                meta_put_u64(bytes, at + 24, extra.vm_address);
                meta_put_u64(bytes, at + 32, 0x4000U);
                meta_put_u64(bytes, at + 40, extra.file_offset);
                meta_put_u64(bytes, at + 48, extra.file_size);
                meta_put_u32(bytes, at + 56, 3);
                meta_put_u32(bytes, at + 60, 3);
                at += 72;
            }
            meta_put_u32(bytes, 16, static_cast<std::uint32_t>(11U + extras.size()));
            meta_put_u32(bytes, 20, static_cast<std::uint32_t>(at - 32U));
            // dyld checks the LC_ID_DYLIB and linked dylibs before any segment rule.
            meta_link_dyld_managed(bytes);
            return bytes;
        };
        const auto expect_segments = [](const std::vector<std::byte>& bytes, m::ErrorCode expected,
                                        const std::string& message, const std::string& label) {
            const auto result = m::parse(bytes);
            const bool matched = expected == m::ErrorCode::none
                                     ? static_cast<bool>(result)
                                     : (!result && result.error == expected && result.message == message);
            meta_expect(matched, label + " (got " + std::string(m::error_name(result.error)) + ": " +
                                     std::string(result.message) + ")");
        };
        const std::string duplicate_error = "duplicate segment name '__SEG_A'";
        const std::string vm_order_error = "segment '__SEG_B' vm address out of order";
        const std::string file_order_error = "segment '__SEG_A' file offset out of order";
        const std::vector<ExtraSegment> repeated = {{"__SEG_A", 0x100004000ULL, 0U, 0U},
                                                    {"__SEG_A", 0x100008000ULL, 0U, 0U}};
        const std::vector<ExtraSegment> vm_reversed = {{"__SEG_A", 0x100008000ULL, 0U, 0U},
                                                       {"__SEG_B", 0x100004000ULL, 0U, 0U},
                                                       {"__SEG_C", 0x10000c000ULL, 0U, 0U}};

        expect_segments(segment_image(m::kMhExecute, kMhDyldLink, kMacOs27_1, repeated), kMalformed, duplicate_error,
                        "an MH_DYLDLINK MH_EXECUTE that repeats a segment name is rejected");
        expect_segments(segment_image(m::kMhDylib, 0U, kMacOs27_1, repeated), kMalformed, duplicate_error,
                        "an MH_DYLIB that repeats a segment name is rejected even without MH_DYLDLINK");
        expect_segments(segment_image(m::kMhExecute, kMhDyldLink, kMacOs26, repeated), kMalformed, duplicate_error,
                        "the macOS 26.0 SDK, the fall 2025 release, rejects a repeated segment name");
        expect_segments(segment_image(m::kMhExecute, kMhDyldLink, kMacOs15_4, repeated), kParses, "",
                        "the macOS 15.4 SDK, a spring 2025 release, still allows a repeated segment name");
        // Static executables and MH_DYLINKER images are not dyld-managed, so either may repeat a segment name.
        expect_segments(segment_image(m::kMhExecute, 0U, kMacOs27_1, repeated), kParses, "",
                        "a static MH_EXECUTE may repeat a segment name");
        expect_segments(segment_image(m::kMhDylinker, 0U, kMacOs27_1, repeated), kParses, "",
                        "an MH_DYLINKER may repeat a segment name");

        // In vm_reversed, __SEG_B starts below __SEG_A's vm address, so the order rule names __SEG_B. The rule holds
        // static and dyld-managed images alike.
        expect_segments(segment_image(m::kMhExecute, 0U, kMacOs27_1, vm_reversed), kMalformed, vm_order_error,
                        "a static MH_EXECUTE segment below the previous segment's vm address is rejected");
        expect_segments(segment_image(m::kMhExecute, kMhDyldLink, kMacOs26, vm_reversed), kMalformed, vm_order_error,
                        "the macOS 26.0 SDK holds an MH_DYLDLINK MH_EXECUTE to segment order");
        expect_segments(segment_image(m::kMhExecute, kMhDyldLink, kMacOs15_4, vm_reversed), kParses, "",
                        "the macOS 15.4 SDK leaves an MH_EXECUTE's segment order unchecked");
        expect_segments(segment_image(m::kMhDylinker, 0U, kMacOs10_15, vm_reversed), kMalformed, vm_order_error,
                        "the macOS 10.15 SDK, the fall 2019 release, holds an MH_DYLINKER to segment order");
        expect_segments(segment_image(m::kMhDylinker, 0U, kMacOs10_14, vm_reversed), kParses, "",
                        "the macOS 10.14 SDK leaves an MH_DYLINKER's segment order unchecked");
        expect_segments(segment_image(m::kMhDylib, 0U, kMacOs15_4, vm_reversed), kMalformed, vm_order_error,
                        "the macOS 15.4 SDK holds an MH_DYLIB to segment order");
        // A shared-cache image skips the order rule, so with its LC_ID_DYLIB this MH_DYLIB parses.
        expect_segments(segment_image(m::kMhDylib, kMhDylibInCache, kMacOs27_1, vm_reversed), kParses, "",
                        "an MH_DYLIB_IN_CACHE MH_DYLIB skips the segment-order rule");

        // The rule never compares the last segment with the one before it, so with two segments past __TEXT only
        // __TEXT and the first of them are compared.
        expect_segments(segment_image(m::kMhExecute, 0U, kMacOs27_1,
                                      {{"__SEG_A", 0x100004000ULL, 0U, 0U},
                                       {"__SEG_B", 0x10000c000ULL, 0U, 0U},
                                       {"__SEG_C", 0x100008000ULL, 0U, 0U}}),
                        kParses, "", "a last segment below its predecessor's vm address parses");
        expect_segments(segment_image(m::kMhExecute, 0U, kMacOs27_1,
                                      {{"__SEG_A", 0x100008000ULL, 0U, 0U}, {"__SEG_B", 0x100004000ULL, 0U, 0U}}),
                        kParses, "", "a three-segment image compares only __TEXT and the segment after it");

        // A segment that maps file bytes may not start before the previous segment's file offset, which the rule
        // reports against that previous segment. A zero-fill segment's file offset is not compared.
        expect_segments(segment_image(m::kMhExecute, 0U, kMacOs27_1,
                                      {{"__SEG_A", 0x100004000ULL, 0x480U, 0x40U},
                                       {"__SEG_B", 0x100008000ULL, 0x400U, 0x40U},
                                       {"__SEG_C", 0x10000c000ULL, 0U, 0U}}),
                        kMalformed, file_order_error,
                        "a segment that starts before the previous segment's file offset is rejected");
        expect_segments(segment_image(m::kMhExecute, 0U, kMacOs27_1,
                                      {{"__SEG_A", 0x100004000ULL, 0x400U, 0x40U},
                                       {"__SEG_B", 0x100008000ULL, 0U, 0U},
                                       {"__SEG_C", 0x10000c000ULL, 0U, 0U}}),
                        kParses, "", "a zero-fill segment's file offset is left out of the order check");
    }

    {
        // dyld's validSemanticsMain checks a main executable's entry-point commands after every segment rule. Each
        // case edits the metadata image, whose 24-byte LC_MAIN sits at offset 104 and whose 16-byte
        // LC_SOURCE_VERSION sits at kMetaSource. A thread_command holds cmd, cmdsize, flavor and count. Only its
        // flavor is read, so a 16- or 24-byte LC_UNIXTHREAD stands in for a full ARM_THREAD_STATE64 register set.
        constexpr std::size_t kEntryMain = 104;
        constexpr std::uint32_t kEntrySymseg = 0x3U;
        constexpr std::uint32_t kEntryLoadFvmlib = 0x6U;
        constexpr std::uint32_t kEntryThreadState32 = 1U;
        constexpr std::uint32_t kEntryThreadState32Count = 17U;
        constexpr std::uint32_t kEntryThreadState64 = 6U;
        constexpr std::uint32_t kEntryThreadState64Count = 68U;
        static_assert(kEntryLoadFvmlib == kEntryThreadState64, "LC_LOADFVMLIB's cmd reads as ARM_THREAD_STATE64");
        constexpr std::uint32_t kEntryMacOs = 1U;
        constexpr std::uint32_t kEntryDriverKit = 10U;
        constexpr std::uint32_t kEntryMacOs11_3 = 0x000b0300U;
        constexpr std::uint32_t kEntryMacOs12 = 0x000c0000U;
        constexpr std::uint32_t kEntryMacOs27_1 = 0x001b0100U;
        constexpr std::uint32_t kEntryDriverKit26 = 0x001a0000U;
        constexpr std::uint32_t kEntryDylibInCache = 0x80000000U;
        const std::string invalid_thread = "invalid LC_UNIXTHREAD";
        const std::string multiple_threads = "multiple LC_UNIXTHREAD load commands";
        const std::string main_and_thread = "can't have LC_MAIN and LC_UNIXTHREAD load commands";
        const std::string missing_entry = "missing LC_MAIN or LC_UNIXTHREAD in main executable";
        const std::string driverkit_entry = "LC_MAIN not allowed for driverkit";
        const std::string dylib_in_cache = "MH_EXECUTE has MH_DYLIB_IN_CACHE bit set";

        // The metadata image, with its LC_BUILD_VERSION naming one platform and the same minimum OS and SDK.
        const auto entry_image = [](std::uint32_t platform, std::uint32_t sdk) {
            std::vector<std::byte> bytes = load_metadata_image();
            meta_put_u32(bytes, kMetaBuild + 8, platform);
            meta_put_u32(bytes, kMetaBuild + 12, sdk);
            meta_put_u32(bytes, kMetaBuild + 16, sdk);
            return bytes;
        };
        // Writes an LC_UNIXTHREAD whose count matches its ARM_THREAD_STATE64 or ARM_THREAD_STATE flavor.
        const auto put_entry_thread = [&](std::vector<std::byte>& bytes, std::size_t at, std::uint32_t size,
                                          std::uint32_t flavor) {
            const std::uint32_t count =
                flavor == kEntryThreadState64 ? kEntryThreadState64Count : kEntryThreadState32Count;
            meta_command(bytes, at, m::kLcUnixThread, size, flavor, count);
        };
        // ErrorCode::none expects the image to parse; any other code also expects dyld's message.
        const auto expect_entry = [](const std::vector<std::byte>& bytes, m::ErrorCode error,
                                     const std::string& message, const std::string& label) {
            const auto result = m::parse(bytes);
            const bool matched = error == m::ErrorCode::none
                                     ? static_cast<bool>(result)
                                     : !result && result.error == error && result.message == message;
            meta_expect(matched, label + " (got " + std::string(m::error_name(result.error)) + ": " +
                                     result.message + ")");
        };

        // A valid LC_UNIXTHREAD may replace LC_MAIN. Only LC_MAIN records an entry point, because LC_UNIXTHREAD
        // gives its pc as a vm address rather than a file offset.
        expect_entry(entry_image(kEntryMacOs, kEntryMacOs27_1), m::ErrorCode::none, "",
                     "a main executable with LC_MAIN parses");
        {
            std::vector<std::byte> bytes = entry_image(kEntryMacOs, kEntryMacOs27_1);
            put_entry_thread(bytes, kEntryMain, 24U, kEntryThreadState64);
            const auto parsed = m::parse(bytes);
            meta_expect(static_cast<bool>(parsed) && !parsed.image.has_entry_point,
                        "an ARM_THREAD_STATE64 LC_UNIXTHREAD replaces LC_MAIN without an entry point (got " +
                            std::string(m::error_name(parsed.error)) + ": " + parsed.message + ")");
        }
        // Any thread-state flavor but ARM_THREAD_STATE64 gives dyld no pc on ARM64.
        {
            std::vector<std::byte> bytes = entry_image(kEntryMacOs, kEntryMacOs27_1);
            put_entry_thread(bytes, kEntryMain, 24U, kEntryThreadState32);
            expect_entry(bytes, m::ErrorCode::malformed_entry_point, invalid_thread,
                         "an ARM_THREAD_STATE LC_UNIXTHREAD is rejected");
        }
        // An 8-byte LC_UNIXTHREAD has no flavor, so it is rejected rather than taking one from the next command,
        // here a 16-byte LC_LOADFVMLIB whose cmd equals ARM_THREAD_STATE64. ncmds counts the extra command.
        {
            std::vector<std::byte> bytes = entry_image(kEntryMacOs, kEntryMacOs27_1);
            meta_put_u32(bytes, kEntryMain, m::kLcUnixThread);
            meta_put_u32(bytes, kEntryMain + 4, 8U);
            meta_command(bytes, kEntryMain + 8, kEntryLoadFvmlib, 16U, 0U, 0U);
            meta_put_u32(bytes, 16, 12U);
            expect_entry(bytes, m::ErrorCode::malformed_entry_point, invalid_thread,
                         "an 8-byte LC_UNIXTHREAD is rejected without reading the next command");
        }

        // A second LC_UNIXTHREAD, written over LC_SOURCE_VERSION, is an error. Each fault replaces the one before
        // it, so the last faulty LC_UNIXTHREAD picks the message.
        const auto two_threads = [&](std::uint32_t first_flavor, std::uint32_t second_flavor) {
            std::vector<std::byte> bytes = entry_image(kEntryMacOs, kEntryMacOs27_1);
            put_entry_thread(bytes, kEntryMain, 24U, first_flavor);
            put_entry_thread(bytes, kMetaSource, 16U, second_flavor);
            return bytes;
        };
        expect_entry(two_threads(kEntryThreadState64, kEntryThreadState64), m::ErrorCode::duplicate_entry_point,
                     multiple_threads, "two valid LC_UNIXTHREAD commands are rejected");
        expect_entry(two_threads(kEntryThreadState32, kEntryThreadState64), m::ErrorCode::duplicate_entry_point,
                     multiple_threads, "a valid second LC_UNIXTHREAD replaces the first one's flavor error");
        expect_entry(two_threads(kEntryThreadState64, kEntryThreadState32), m::ErrorCode::malformed_entry_point,
                     invalid_thread, "an invalid second LC_UNIXTHREAD replaces the repeat error");

        // LC_MAIN may not sit beside LC_UNIXTHREAD, though an invalid LC_UNIXTHREAD is reported first.
        {
            std::vector<std::byte> bytes = entry_image(kEntryMacOs, kEntryMacOs27_1);
            put_entry_thread(bytes, kMetaSource, 16U, kEntryThreadState64);
            expect_entry(bytes, m::ErrorCode::duplicate_entry_point, main_and_thread,
                         "LC_MAIN beside a valid LC_UNIXTHREAD is rejected");
            put_entry_thread(bytes, kMetaSource, 16U, kEntryThreadState32);
            expect_entry(bytes, m::ErrorCode::malformed_entry_point, invalid_thread,
                         "LC_MAIN beside an invalid LC_UNIXTHREAD reports the invalid flavor");
        }

        // Every main executable but a DriverKit one needs LC_MAIN or LC_UNIXTHREAD, and the rule has no epoch.
        // LC_SYMSEG, which the parser skips, replaces LC_MAIN.
        const auto without_entry = [&](std::uint32_t platform, std::uint32_t sdk) {
            std::vector<std::byte> bytes = entry_image(platform, sdk);
            meta_command(bytes, kEntryMain, kEntrySymseg, 24U, 0U, 0U);
            return bytes;
        };
        expect_entry(without_entry(kEntryMacOs, kEntryMacOs27_1), m::ErrorCode::missing_entry_point, missing_entry,
                     "a macOS 27.1 SDK main executable without an entry-point command is rejected");
        expect_entry(without_entry(kEntryMacOs, kEntryMacOs11_3), m::ErrorCode::missing_entry_point, missing_entry,
                     "a macOS 11.3 SDK main executable without an entry-point command is rejected");

        // A DriverKit main executable may carry neither command, and dyld's message names LC_MAIN for either one.
        expect_entry(without_entry(kEntryDriverKit, kEntryDriverKit26), m::ErrorCode::none, "",
                     "a DriverKit main executable without an entry-point command parses");
        expect_entry(entry_image(kEntryDriverKit, kEntryDriverKit26), m::ErrorCode::malformed_entry_point,
                     driverkit_entry, "a DriverKit main executable with LC_MAIN is rejected");
        {
            std::vector<std::byte> bytes = entry_image(kEntryDriverKit, kEntryDriverKit26);
            put_entry_thread(bytes, kEntryMain, 24U, kEntryThreadState64);
            expect_entry(bytes, m::ErrorCode::malformed_entry_point, driverkit_entry,
                         "a DriverKit main executable with LC_UNIXTHREAD is rejected");
        }

        // From the fall 2021 epoch a main executable may not set MH_DYLIB_IN_CACHE, which is checked before its
        // entry-point commands. The macOS 11.3 SDK is the spring 2021 release and macOS 12.0 the fall 2021 one.
        const auto in_cache = [&](std::uint32_t sdk) {
            std::vector<std::byte> bytes = entry_image(kEntryMacOs, sdk);
            meta_put_u32(bytes, 24, kEntryDylibInCache);
            return bytes;
        };
        expect_entry(in_cache(kEntryMacOs11_3), m::ErrorCode::none, "",
                     "a macOS 11.3 SDK main executable may set MH_DYLIB_IN_CACHE");
        expect_entry(in_cache(kEntryMacOs12), m::ErrorCode::malformed_header_flags, dylib_in_cache,
                     "a macOS 12.0 SDK main executable may not set MH_DYLIB_IN_CACHE");
        {
            std::vector<std::byte> bytes = in_cache(kEntryMacOs27_1);
            meta_command(bytes, kEntryMain, kEntrySymseg, 24U, 0U, 0U);
            expect_entry(bytes, m::ErrorCode::malformed_header_flags, dylib_in_cache,
                         "MH_DYLIB_IN_CACHE is reported before a missing entry-point command");
        }
    }

    if (meta_failures != 0) {
        std::cerr << meta_failures << " Mach-O load-command metadata test(s) failed\n";
        return EXIT_FAILURE;
    }

    std::cout << "Mach-O load-command metadata tests passed\n";
    return EXIT_SUCCESS;
}
