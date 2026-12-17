#include "macosarm/dyld_exports.hpp"
#include "macosarm/dyld_shared_cache.hpp"
#include "macosarm/macho.hpp"
#include "macosarm/macho_container.hpp"
#include "shared_cache_file.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using macosarm::SharedCacheFile;

// LC_BUILD_VERSION packs X.Y.Z as xxxx.yy.zz nibbles.
void print_version(std::uint32_t version) {
    std::cout << (version >> 16) << '.' << ((version >> 8) & 0xffU) << '.' << (version & 0xffU);
}

void print_range(const char* name, const macosarm::macho::FileRange& range) {
    if (range.present) {
        std::cout << name << " file=0x" << std::hex << range.offset << "+0x" << range.size << std::dec << '\n';
    }
}

void print_uuid(const auto& uuid) {
    std::cout << std::hex << std::uppercase << std::setfill('0');
    for (std::size_t i = 0; i < uuid.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            std::cout << '-';
        }
        std::cout << std::setw(2) << static_cast<unsigned>(uuid[i]);
    }
    std::cout << std::nouppercase << std::setfill(' ') << std::dec << '\n';
}

void print_load_metadata(const macosarm::macho::Image& image) {
    if (image.has_uuid) {
        std::cout << "uuid=";
        print_uuid(image.uuid);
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

class CacheMemberFile {
public:
    CacheMemberFile(const std::filesystem::path& path, const macosarm::dyld::SharedCacheIndex& main_index,
                    const macosarm::dyld::SharedCacheMember& member)
        : file_(std::filesystem::path(path).concat(member.suffix)) {
        if (file_.bytes().empty()) {
            std::cerr << "error: unable to map required shared-cache member " << member.suffix << '\n';
            return;
        }
        parsed_ = macosarm::dyld::parse_shared_cache_index(file_.bytes());
        if (!parsed_) {
            std::cerr << "shared-cache member " << member.suffix << " error ["
                      << macosarm::dyld::shared_cache_error_name(parsed_.error) << "]\n";
            return;
        }
        const auto& mappings = parsed_.index.mappings;
        valid_ = parsed_.index.architecture == main_index.architecture && parsed_.index.uuid == member.uuid &&
            mappings.front().address == member.address && mappings.front().file_offset == 0;
        if (!valid_) {
            std::cerr << "error: shared-cache member identity mismatch for " << member.suffix << '\n';
        }
    }

    [[nodiscard]] explicit operator bool() const noexcept { return valid_; }
    [[nodiscard]] std::span<const std::byte> bytes() const noexcept { return file_.bytes(); }
    [[nodiscard]] const macosarm::dyld::SharedCacheIndex& index() const noexcept { return parsed_.index; }

private:
    SharedCacheFile file_;
    macosarm::dyld::SharedCacheIndexResult parsed_;
    bool valid_{};
};

int inspect_cache_linkedit(
    std::span<const std::byte> bytes, const macosarm::dyld::SharedCacheIndex& main_index,
    const std::filesystem::path& path, const macosarm::dyld::SharedCacheImage& image,
    const macosarm::macho::Image& macho_image, std::string_view symbol_name) {
    using namespace macosarm::dyld;
    constexpr auto max_range_bytes = 64U * 1024U * 1024U;
    const bool starts = symbol_name == "--function-starts";
    const auto& range = starts ? macho_image.function_starts : image_export_range(macho_image);
    const auto address = shared_cache_linkedit_address(macho_image, range);
    if (!address || range.size > max_range_bytes) {
        std::cerr << "error: invalid or unavailable shared-cache LINKEDIT range\n";
        return 1;
    }

    auto payload = shared_cache_bytes(bytes, main_index, *address, range.size);
    std::optional<CacheMemberFile> member;
    if (payload.empty()) {
        const auto next_member = std::upper_bound(main_index.subcaches.begin(), main_index.subcaches.end(), *address,
            [](std::uint64_t value, const auto& member) { return value < member.address; });
        if (next_member == main_index.subcaches.begin()) {
            std::cerr << "error: LINKEDIT range is outside the shared-cache mappings\n";
            return 1;
        }
        member.emplace(path, main_index, *(next_member - 1));
        if (!*member) {
            return 1;
        }
        payload = shared_cache_bytes(member->bytes(), member->index(), *address, range.size);
        if (payload.empty()) {
            std::cerr << "error: LINKEDIT range is outside the shared-cache member mappings\n";
            return 1;
        }
    }
    if (starts) {
        const auto records = macosarm::macho::decode_function_starts(macho_image, payload);
        if (!records || !macho_image.has_uuid) {
            std::cerr << "error: invalid function starts or missing UUID\n";
            return 1;
        }
        std::cout << "cache_uuid=";
        print_uuid(main_index.uuid);
        std::cout << "uuid=";
        print_uuid(macho_image.uuid);
        for (const auto pc : *records) {
            std::cout << "0x" << std::hex << pc << '\n';
        }
        return 0;
    }
    const auto exports = parse_exports_trie(payload);
    if (!exports) {
        std::cerr << "shared-cache export error [" << export_trie_error_name(exports.error) << "]\n";
        return 1;
    }
    const auto symbol = std::find_if(exports.symbols.begin(), exports.symbols.end(),
        [&](const auto& entry) { return entry.name == symbol_name; });
    if (symbol == exports.symbols.end()) {
        std::cerr << "error: symbol unavailable in the selected image's export trie\n";
        return 1;
    }

    std::uint64_t value = symbol->value;
    if (symbol->kind == ExportKind::regular) {
        if (value > std::numeric_limits<std::uint64_t>::max() - image.header_address) {
            std::cerr << "error: shared-cache export address overflows\n";
            return 1;
        }
        value += image.header_address;
        if (std::none_of(macho_image.segments.begin(), macho_image.segments.end(), [&](const auto& segment) {
                return value >= segment.vm_address && value - segment.vm_address < segment.vm_size;
            })) {
            std::cerr << "error: shared-cache export is outside the image segments\n";
            return 1;
        }
    } else if (symbol->kind != ExportKind::absolute) {
        std::cerr << "error: shared-cache export requires " << export_kind_name(symbol->kind) << " resolution\n";
        return 1;
    }
    std::cout << "export=" << symbol->name << " vm=0x" << std::hex << value << std::dec << '\n';
    return 0;
}

int inspect_cache_image(
    std::span<const std::byte> header, const macosarm::dyld::SharedCacheImage& image,
    std::uint64_t file_offset, std::string_view member_suffix, std::span<const std::byte> main_bytes,
    const macosarm::dyld::SharedCacheIndex& main_index, const std::filesystem::path& path,
    std::string_view symbol_name) {
    if (header.empty()) {
        std::cerr << "error: shared-cache member does not contain the indexed Mach-O header\n";
        return 1;
    }
    const auto parsed = macosarm::macho::parse_load_command_metadata(header);
    if (!parsed) {
        std::cerr << "embedded Mach-O error [" << macosarm::macho::error_name(parsed.error)
                  << "]: " << parsed.message << '\n';
        return 1;
    }
    if (!symbol_name.empty()) {
        return inspect_cache_linkedit(main_bytes, main_index, path, image, parsed.image, symbol_name);
    }

    std::cout << "image=" << image.path << " vm=0x" << std::hex << image.header_address
              << " file=0x" << file_offset << std::dec;
    if (!member_suffix.empty()) {
        std::cout << " member=" << member_suffix;
    }
    std::cout << '\n';
    if (parsed.image.has_dylib_identity) {
        std::cout << "install_name=" << parsed.image.dylib_identity.install_name << '\n';
    }
    for (const auto& runpath : parsed.image.runpaths) {
        std::cout << "runpath=" << runpath << '\n';
    }
    for (const auto& dependency : parsed.image.dependencies) {
        std::cout << "dependency " << macosarm::macho::dylib_load_kind_name(dependency.kind)
                  << ' ' << dependency.path << '\n';
    }
    return 0;
}

int inspect_subcache_image(
    const std::filesystem::path& path, std::span<const std::byte> main_bytes,
    const macosarm::dyld::SharedCacheIndex& main_index,
    const macosarm::dyld::SharedCacheImage& image, std::string_view symbol_name) {
    const auto member = std::find_if(main_index.subcaches.begin(), main_index.subcaches.end(),
        [&](const auto& entry) { return image.required_subcache == entry.suffix; });
    if (member == main_index.subcaches.end()) {
        std::cerr << "error: shared-cache image has no declared member\n";
        return 1;
    }
    const CacheMemberFile file(path, main_index, *member);
    if (!file) {
        return 1;
    }

    const auto header = macosarm::dyld::shared_cache_image_header(file.bytes(), file.index(), image.header_address);
    const auto file_offset = header.empty() ? 0 : static_cast<std::uint64_t>(header.data() - file.bytes().data());
    return inspect_cache_image(header, image, file_offset, member->suffix, main_bytes, main_index, path, symbol_name);
}

int inspect_cache(const std::filesystem::path& path, std::string_view install_name, std::string_view symbol_name) {
    const SharedCacheFile file(path);
    if (file.bytes().empty()) {
        std::cerr << "error: unable to map shared-cache file\n";
        return 2;
    }
    const auto result = macosarm::dyld::parse_shared_cache_index(file.bytes());
    if (!result) {
        std::cerr << "shared-cache error [" << macosarm::dyld::shared_cache_error_name(result.error)
                  << "] at file offset 0x" << std::hex << result.error_offset << std::dec << '\n';
        return 1;
    }
    const auto& index = result.index;
    if (!install_name.empty()) {
        for (const auto& image : index.images) {
            if (image.path != install_name) {
                continue;
            }
            if (image.header_file_offset) {
                return inspect_cache_image(
                    file.bytes().subspan(static_cast<std::size_t>(*image.header_file_offset), image.header_size),
                    image, *image.header_file_offset, {}, file.bytes(), index, path, symbol_name);
            }
            return inspect_subcache_image(path, file.bytes(), index, image, symbol_name);
        }
        std::cerr << "error: install name unavailable in shared-cache index\n";
        return 1;
    }
    const auto architecture = index.architecture == macosarm::dyld::SharedCacheArchitecture::arm64e
        ? "arm64e" : "arm64";
    std::cout << "cpu=" << architecture << " mappings=" << index.mappings.size()
              << " images=" << index.images.size() << '\n';
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    const bool cache = argc >= 2 && std::string_view(argv[1]) == "--shared-cache";
    if (cache && argc >= 3 && argc <= 5 && (argc != 5 || (argv[3][0] != '\0' && argv[4][0] != '\0'))) {
        return inspect_cache(argv[2], argc >= 4 ? std::string_view(argv[3]) : std::string_view{},
                             argc == 5 ? std::string_view(argv[4]) : std::string_view{});
    }
    if (cache || argc != 2) {
        std::cerr << "usage: macho-inspect <arm64-mach-o>\n"
                     "       macho-inspect --shared-cache <cache-file> [install-name [symbol | --function-starts]]\n";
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
