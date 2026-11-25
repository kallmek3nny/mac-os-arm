#include "macosarm/macho.hpp"
#include "macosarm/macho_container.hpp"

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {

// LC_BUILD_VERSION packs X.Y.Z as xxxx.yy.zz nibbles.
void print_version(std::uint32_t version) {
    std::cout << (version >> 16) << '.' << ((version >> 8) & 0xffU) << '.' << (version & 0xffU);
}

void print_range(const char* name, const macosarm::macho::FileRange& range) {
    if (range.present) {
        std::cout << name << " file=0x" << std::hex << range.offset << "+0x" << range.size << std::dec << '\n';
    }
}

void print_load_metadata(const macosarm::macho::Image& image) {
    if (image.has_uuid) {
        std::cout << "uuid=" << std::hex << std::uppercase << std::setfill('0');
        for (std::size_t i = 0; i < image.uuid.size(); ++i) {
            if (i == 4 || i == 6 || i == 8 || i == 10) {
                std::cout << '-';
            }
            std::cout << std::setw(2) << static_cast<unsigned>(image.uuid[i]);
        }
        std::cout << std::nouppercase << std::setfill(' ') << std::dec << '\n';
    }
    for (const auto& build : image.build_versions) {
        std::cout << "build platform=" << build.platform << " minos=";
        print_version(build.minimum_os);
        std::cout << " sdk=";
        print_version(build.sdk);
        std::cout << " tools=" << build.tools.size() << '\n';
    }
    // LC_VERSION_MIN_* names its platform through the load command itself and packs both versions like
    // LC_BUILD_VERSION. The original LC_VERSION_MIN_MACOSX had no sdk field, so old macOS images report sdk=0.0.0.
    for (const auto& version_min : image.version_mins) {
        const char* platform = "unknown";
        switch (version_min.command) {
        case macosarm::macho::kLcVersionMinMacosx:
            platform = "macos";
            break;
        case macosarm::macho::kLcVersionMinIphoneos:
            platform = "ios";
            break;
        case macosarm::macho::kLcVersionMinTvos:
            platform = "tvos";
            break;
        case macosarm::macho::kLcVersionMinWatchos:
            platform = "watchos";
            break;
        default:
            break;
        }
        std::cout << "version_min platform=" << platform << " minos=";
        print_version(version_min.version);
        std::cout << " sdk=";
        print_version(version_min.sdk);
        std::cout << '\n';
    }
    if (image.has_source_version) {
        // LC_SOURCE_VERSION packs A.B.C.D.E as 24.10.10.10.10 bits.
        const std::uint64_t version = image.source_version;
        std::cout << "source_version=" << (version >> 40) << '.' << ((version >> 30) & 0x3ffU) << '.'
                  << ((version >> 20) & 0x3ffU) << '.' << ((version >> 10) & 0x3ffU) << '.' << (version & 0x3ffU)
                  << '\n';
    }
    if (image.symbol_table.present) {
        const auto& symbols = image.symbol_table;
        std::cout << "symtab symbols=" << symbols.symbol_count << " symoff=0x" << std::hex << symbols.symbol_offset
                  << " stroff=0x" << symbols.string_offset << " strsize=0x" << symbols.string_size << std::dec
                  << '\n';
    }
    if (image.dynamic_symbol_table.present) {
        const auto& dynamic = image.dynamic_symbol_table;
        std::cout << "dysymtab local=" << dynamic.local_symbol_index << '+' << dynamic.local_symbol_count
                  << " external=" << dynamic.external_symbol_index << '+' << dynamic.external_symbol_count
                  << " undefined=" << dynamic.undefined_symbol_index << '+' << dynamic.undefined_symbol_count
                  << " indirect=" << dynamic.indirect_symbol_count << '\n';
    }
    print_range("exports_trie", image.exports_trie);
    print_range("chained_fixups", image.chained_fixups);
    print_range("code_signature", image.code_signature);
    print_range("function_starts", image.function_starts);
    print_range("data_in_code", image.data_in_code);
    print_range("segment_split_info", image.segment_split_info);
    print_range("dylib_code_sign_drs", image.dylib_code_sign_drs);
    print_range("linker_optimization_hint", image.linker_optimization_hint);
    print_range("atom_info", image.atom_info);
    // LC_DYLD_INFO and LC_DYLD_INFO_ONLY carry the rebase, bind, weak-bind and lazy-bind opcode streams and the export
    // trie that predate chained fixups. parse() marks only nonzero-size streams present, matching the streams dyld
    // walks, so an empty stream prints no line.
    if (image.dyld_info.present) {
        const auto& info = image.dyld_info;
        std::cout << "dyld_info command="
                  << (info.command == macosarm::macho::kLcDyldInfoOnly ? "LC_DYLD_INFO_ONLY" : "LC_DYLD_INFO") << '\n';
        print_range("dyld_info_rebase", info.rebase);
        print_range("dyld_info_bind", info.bind);
        print_range("dyld_info_weak_bind", info.weak_bind);
        print_range("dyld_info_lazy_bind", info.lazy_bind);
        print_range("dyld_info_export_trie", info.export_trie);
    }
    // LC_ENCRYPTION_INFO_64 marks the file range [cryptoff, cryptoff + cryptsize) that cryptid protects; parse()
    // accepts only cryptid 0 (plaintext), 1 (com.apple.unfree) and 0x10 (com.apple.null).
    if (image.encryption_info.present) {
        const auto& encryption = image.encryption_info;
        std::cout << "encryption_info file=0x" << std::hex << encryption.crypt_offset << "+0x" << encryption.crypt_size
                  << " cryptid=0x" << encryption.crypt_id << std::dec << '\n';
    }
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: macho-inspect <arm64-mach-o>\n";
        return 2;
    }

    std::ifstream input(argv[1], std::ios::binary);
    if (!input) {
        std::cerr << "error: unable to open '" << argv[1] << "'\n";
        return 2;
    }

    const std::vector<char> raw((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    std::vector<std::byte> bytes;
    bytes.reserve(raw.size());
    for (const char value : raw) {
        bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }

    const auto slice = macosarm::macho::select_arm64_slice(bytes);
    if (!slice) {
        std::cerr << "slice error [" << macosarm::macho::slice_error_name(slice.error) << "]\n";
        return 1;
    }
    const auto result = macosarm::macho::parse(slice.bytes);
    if (!result) {
        std::cerr << "parse error [" << macosarm::macho::error_name(result.error) << "]: " << result.message << '\n';
        return 1;
    }

    if (slice.universal) {
        std::cout << "container=fat slice_offset=0x" << std::hex << slice.container_offset
                  << " slice_size=0x" << slice.bytes.size() << std::dec << '\n';
    }
    std::cout << "cpu=arm64\n";
    std::cout << "subtype=" << result.image.cpu_subtype << '\n';
    std::cout << "segments=" << result.image.segments.size() << '\n';
    std::cout << "has_entry=" << (result.image.has_entry_point ? "yes" : "no") << '\n';
    if (result.image.has_entry_point) {
        std::cout << "entry_file_offset=0x" << std::hex << result.image.entry_file_offset << std::dec << '\n';
    }
    for (const auto& segment : result.image.segments) {
        std::cout << "segment " << segment.name
                  << " vm=0x" << std::hex << segment.vm_address
                  << " size=0x" << segment.vm_size
                  << " file=0x" << segment.file_offset
                  << "+0x" << segment.file_size << std::dec << '\n';
    }
    print_load_metadata(result.image);
    return 0;
}
