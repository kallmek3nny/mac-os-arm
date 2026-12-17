#include "macosarm/macho.hpp"

#include <limits>
#include <utility>

namespace macosarm::macho {
namespace {

class Reader {
public:
    explicit Reader(std::span<const std::byte> bytes) : bytes_(bytes) {}

    [[nodiscard]] bool contains(std::size_t offset, std::size_t size) const noexcept {
        return offset <= bytes_.size() && size <= bytes_.size() - offset;
    }

    [[nodiscard]] bool read_u32(std::size_t offset, std::uint32_t& out) const noexcept {
        if (!contains(offset, 4)) {
            return false;
        }
        out = 0;
        for (std::size_t i = 0; i < 4; ++i) {
            out |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes_[offset + i])) << (i * 8);
        }
        return true;
    }

    [[nodiscard]] bool read_i32(std::size_t offset, std::int32_t& out) const noexcept {
        std::uint32_t value = 0;
        if (!read_u32(offset, value)) {
            return false;
        }
        out = static_cast<std::int32_t>(value);
        return true;
    }

    [[nodiscard]] bool read_u64(std::size_t offset, std::uint64_t& out) const noexcept {
        if (!contains(offset, 8)) {
            return false;
        }
        out = 0;
        for (std::size_t i = 0; i < 8; ++i) {
            out |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(bytes_[offset + i])) << (i * 8);
        }
        return true;
    }

    [[nodiscard]] std::string read_fixed_string(std::size_t offset, std::size_t size) const {
        if (!contains(offset, size)) {
            return {};
        }
        std::string value;
        value.reserve(size);
        for (std::size_t i = 0; i < size; ++i) {
            const auto ch = static_cast<char>(std::to_integer<unsigned char>(bytes_[offset + i]));
            if (ch == '\0') {
                break;
            }
            value.push_back(ch);
        }
        return value;
    }

    [[nodiscard]] bool read_cstring(std::size_t offset, std::size_t end, std::string& out) const {
        if (offset >= end || end > bytes_.size()) {
            return false;
        }
        out.clear();
        for (std::size_t cursor = offset; cursor < end; ++cursor) {
            const auto ch = static_cast<char>(std::to_integer<unsigned char>(bytes_[cursor]));
            if (ch == '\0') {
                return !out.empty();
            }
            out.push_back(ch);
        }
        out.clear();
        return false;
    }

private:
    std::span<const std::byte> bytes_;
};

[[nodiscard]] ParseResult fail(ErrorCode code, std::string message) {
    ParseResult result;
    result.error = code;
    result.message = std::move(message);
    return result;
}

[[nodiscard]] bool add_overflows(std::uint64_t a, std::uint64_t b) noexcept {
    return b > std::numeric_limits<std::uint64_t>::max() - a;
}

[[nodiscard]] bool command_string(
    const Reader& reader,
    std::size_t cursor,
    std::uint32_t command_size,
    std::uint32_t string_offset,
    std::uint32_t minimum_offset,
    std::string& out) {
    if (string_offset < minimum_offset || string_offset >= command_size) {
        return false;
    }
    const std::size_t start = cursor + static_cast<std::size_t>(string_offset);
    const std::size_t end = cursor + static_cast<std::size_t>(command_size);
    return reader.read_cstring(start, end, out);
}

[[nodiscard]] bool linkedit_range_valid(
    std::size_t image_size,
    std::uint32_t offset,
    std::uint32_t size) noexcept {
    const std::uint64_t end = static_cast<std::uint64_t>(offset) + static_cast<std::uint64_t>(size);
    return static_cast<std::uint64_t>(offset) <= image_size && end <= image_size;
}

[[nodiscard]] bool dylib_kind_for_command(std::uint32_t command, DylibLoadKind& kind) noexcept {
    switch (command) {
    case kLcLoadDylib:
        kind = DylibLoadKind::normal;
        return true;
    case kLcLoadWeakDylib:
        kind = DylibLoadKind::weak;
        return true;
    case kLcReexportDylib:
        kind = DylibLoadKind::reexport;
        return true;
    case kLcLazyLoadDylib:
        kind = DylibLoadKind::lazy;
        return true;
    case kLcLoadUpwardDylib:
        kind = DylibLoadKind::upward;
        return true;
    default:
        return false;
    }
}

[[nodiscard]] bool supported_file_type(std::uint32_t file_type) noexcept {
    return file_type == kMhExecute || file_type == kMhDylib || file_type == kMhDylinker;
}

ParseResult parse_image(std::span<const std::byte> bytes, bool standalone) {
    constexpr std::size_t kHeaderSize = 32;
    constexpr std::size_t kLoadCommandHeaderSize = 8;
    constexpr std::size_t kSegment64Size = 72;
    constexpr std::size_t kEntryPointSize = 24;
    constexpr std::size_t kDylinkerCommandSize = 12;
    constexpr std::size_t kDylibCommandSize = 24;
    constexpr std::size_t kRpathCommandSize = 12;
    constexpr std::size_t kLinkeditDataCommandSize = 16;

    const Reader reader(bytes);
    if (!reader.contains(0, kHeaderSize)) {
        return fail(ErrorCode::truncated, "file is smaller than a mach_header_64");
    }

    std::uint32_t magic = 0;
    std::int32_t cpu_type = 0;
    std::int32_t cpu_subtype = 0;
    std::uint32_t file_type = 0;
    std::uint32_t command_count = 0;
    std::uint32_t commands_size = 0;
    std::uint32_t flags = 0;

    if (!reader.read_u32(0, magic) || !reader.read_i32(4, cpu_type) ||
        !reader.read_i32(8, cpu_subtype) || !reader.read_u32(12, file_type) ||
        !reader.read_u32(16, command_count) || !reader.read_u32(20, commands_size) ||
        !reader.read_u32(24, flags)) {
        return fail(ErrorCode::truncated, "unable to read mach_header_64");
    }

    if (magic != kMhMagic64) {
        return fail(ErrorCode::bad_magic, "not a little-endian 64-bit Mach-O image");
    }
    if (cpu_type != kCpuTypeArm64) {
        return fail(ErrorCode::unsupported_cpu, "image is not ARM64");
    }
    if (!supported_file_type(file_type)) {
        return fail(ErrorCode::unsupported_file_type, "unsupported Mach-O file type");
    }
    if (!reader.contains(kHeaderSize, commands_size)) {
        return fail(ErrorCode::malformed_load_commands, "load-command region extends past end of file");
    }

    ParseResult result;
    result.image.cpu_type = cpu_type;
    result.image.cpu_subtype = cpu_subtype;
    result.image.file_type = file_type;
    // LC_SEGMENT_64 flags, one entry per result.image.segments entry, for the format rules that run once every
    // load command has been parsed.
    std::vector<std::uint32_t> segment_flag_values;
    result.image.flags = flags;

    std::size_t cursor = kHeaderSize;
    const std::size_t commands_end = kHeaderSize + static_cast<std::size_t>(commands_size);

    for (std::uint32_t index = 0; index < command_count; ++index) {
        if (cursor > commands_end || commands_end - cursor < kLoadCommandHeaderSize) {
            return fail(ErrorCode::malformed_load_commands, "load-command header exceeds declared command region");
        }

        std::uint32_t command = 0;
        std::uint32_t command_size = 0;
        if (!reader.read_u32(cursor, command) || !reader.read_u32(cursor + 4, command_size)) {
            return fail(ErrorCode::malformed_load_commands, "truncated load-command header");
        }
        if (command_size < kLoadCommandHeaderSize || command_size > commands_end - cursor) {
            return fail(ErrorCode::malformed_load_commands, "invalid load-command size");
        }
        // dyld's forEachLoadCommand rejects any cmdsize that is not a multiple of 4 before it dispatches the command,
        // so a misaligned size fails even for load commands this parser otherwise skips.
        if (command_size % 4 != 0) {
            return fail(ErrorCode::malformed_load_commands, "load-command size is not a multiple of 4");
        }

        if (command == kLcSegment64) {
            if (command_size < kSegment64Size) {
                return fail(ErrorCode::malformed_segment, "LC_SEGMENT_64 is smaller than segment_command_64");
            }

            Segment segment;
            segment.name = reader.read_fixed_string(cursor + 8, 16);
            std::uint32_t max_protection = 0;
            std::uint32_t initial_protection = 0;
            std::uint32_t section_count = 0;
            std::uint32_t segment_flags = 0;

            if (!reader.read_u64(cursor + 24, segment.vm_address) ||
                !reader.read_u64(cursor + 32, segment.vm_size) ||
                !reader.read_u64(cursor + 40, segment.file_offset) ||
                !reader.read_u64(cursor + 48, segment.file_size) ||
                !reader.read_u32(cursor + 56, max_protection) ||
                !reader.read_u32(cursor + 60, initial_protection) ||
                !reader.read_u32(cursor + 64, section_count) ||
                !reader.read_u32(cursor + 68, segment_flags)) {
                return fail(ErrorCode::malformed_segment, "truncated LC_SEGMENT_64");
            }
            segment.max_protection = max_protection;
            segment.initial_protection = initial_protection;

            // dyld rejects a segment that maps more file bytes than it reserves in memory. Its only exception is a
            // non-mapped segment, such as an __LLVM bitcode or Go __DWARF segment, that has both vmsize 0 and
            // initprot 0. Older dyld exempted any vmsize-0 SG_NORELOC segment instead, but current dyld ignores the
            // segment flags here, so a vmsize-0 segment with file bytes and any initprot bit set is rejected.
            const bool unmapped_file_content =
                segment.file_size > segment.vm_size && segment.vm_size == 0 && initial_protection == 0;
            if (segment.file_size > segment.vm_size && !unmapped_file_content) {
                return fail(ErrorCode::malformed_segment, "LC_SEGMENT_64 filesize exceeds vmsize");
            }
            // dyld rejects a segment whose initprot sets bits outside VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE.
            // dyld instead holds __TEXT and __LINKEDIT to exact r-x and r-- protections on newer binaries, so the
            // invalid-bits test skips those two names. The exact-protection rule runs once every load command is
            // parsed, because it depends on LC_BUILD_VERSION platforms that may follow the segments.
            constexpr std::uint32_t kVmProtAll = 0x7;
            if ((segment.initial_protection & ~kVmProtAll) != 0 && segment.name != "__TEXT" &&
                segment.name != "__LINKEDIT") {
                return fail(ErrorCode::malformed_segment, "LC_SEGMENT_64 initprot has invalid bits set");
            }
            // dyld rejects a segment whose [vmaddr, vmaddr + vmsize) range wraps past the top of the 64-bit address
            // space, including one ending exactly at 2^64, because that end address does not fit in 64 bits.
            if (add_overflows(segment.vm_address, segment.vm_size)) {
                return fail(ErrorCode::malformed_segment, "LC_SEGMENT_64 vm range wraps");
            }

            constexpr std::uint64_t kSection64Size = 80;
            const std::uint64_t required_size =
                kSegment64Size + static_cast<std::uint64_t>(section_count) * kSection64Size;
            // dyld's segment validation rejects an LC_SEGMENT_64 whose cmdsize is not sizeof(segment_command_64) plus
            // nsects * sizeof(section_64), so a padded command cannot carry bytes past its section table. The sum is
            // taken in 64 bits, so no nsects value wraps the total onto cmdsize.
            if (required_size != command_size) {
                return fail(ErrorCode::malformed_segment, "LC_SEGMENT_64 cmdsize does not match its section table");
            }
            // dyld rejects a section_64 whose size sets the sign bit or whose [addr, addr + size) range leaves its
            // segment's [vmaddr, vmaddr + vmsize) range. The section table already fits inside command_size.
            for (std::uint32_t section_index = 0; section_index < section_count; ++section_index) {
                const std::size_t section_header = cursor + kSegment64Size +
                                                   static_cast<std::size_t>(section_index) *
                                                       static_cast<std::size_t>(kSection64Size);
                std::uint64_t section_address = 0;
                std::uint64_t section_size = 0;
                if (!reader.read_u64(section_header + 32, section_address) ||
                    !reader.read_u64(section_header + 40, section_size)) {
                    return fail(ErrorCode::malformed_segment, "truncated section_64");
                }
                if (section_size > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
                    return fail(ErrorCode::malformed_segment, "section_64 size is too large");
                }
                if (section_address < segment.vm_address) {
                    return fail(ErrorCode::malformed_segment, "section_64 starts before its segment");
                }
                const std::uint64_t section_start = section_address - segment.vm_address;
                if (section_start > segment.vm_size || section_size > segment.vm_size - section_start) {
                    return fail(ErrorCode::malformed_segment, "section_64 ends beyond its segment");
                }
            }
            if (segment.file_size != 0) {
                if (add_overflows(segment.file_offset, segment.file_size) ||
                    (standalone && segment.file_offset + segment.file_size > bytes.size())) {
                    return fail(ErrorCode::malformed_segment, "segment file range exceeds image size");
                }
            }
            // dyld rejects a segment whose non-empty [vmaddr, vmaddr + vmsize) or [fileoff, fileoff + filesize) range
            // intersects another segment's. Empty ranges never overlap, so __PAGEZERO and __TEXT may share fileoff 0.
            // Measuring the start distance against the lower range's size never computes an end that could wrap.
            const auto ranges_overlap = [](std::uint64_t start_a, std::uint64_t size_a, std::uint64_t start_b,
                                           std::uint64_t size_b) {
                if (size_a == 0 || size_b == 0) {
                    return false;
                }
                return start_a <= start_b ? start_b - start_a < size_a : start_a - start_b < size_b;
            };
            for (const Segment& earlier : result.image.segments) {
                if (ranges_overlap(earlier.vm_address, earlier.vm_size, segment.vm_address, segment.vm_size)) {
                    return fail(ErrorCode::malformed_segment, "LC_SEGMENT_64 vm range overlaps an earlier segment");
                }
                if (standalone && ranges_overlap(earlier.file_offset, earlier.file_size, segment.file_offset, segment.file_size)) {
                    return fail(ErrorCode::malformed_segment, "LC_SEGMENT_64 file range overlaps an earlier segment");
                }
            }
            segment_flag_values.push_back(segment_flags);
            result.image.segments.push_back(std::move(segment));
        } else if (command == kLcMain) {
            // dyld requires cmdsize to equal sizeof(entry_point_command) exactly, so padded or oversized LC_MAIN
            // commands are rejected rather than silently accepted with trailing bytes.
            if (command_size != kEntryPointSize) {
                return fail(ErrorCode::malformed_load_commands, "LC_MAIN cmdsize is not sizeof(entry_point_command)");
            }
            if (result.image.has_entry_point) {
                return fail(ErrorCode::duplicate_entry_point, "multiple LC_MAIN commands are not supported");
            }
            if (!reader.read_u64(cursor + 8, result.image.entry_file_offset)) {
                return fail(ErrorCode::malformed_load_commands, "truncated LC_MAIN");
            }
            if (standalone && result.image.entry_file_offset >= bytes.size()) {
                return fail(ErrorCode::malformed_load_commands, "LC_MAIN entry offset exceeds image size");
            }
            result.image.has_entry_point = true;
        } else if (command == kLcUnixThread && file_type == kMhDylinker) {
            constexpr std::uint32_t arm_thread_state64 = 6;
            constexpr std::uint32_t register_words = 68;
            constexpr std::size_t pc_offset = 16 + 32 * sizeof(std::uint64_t);
            std::uint32_t flavor = 0;
            std::uint32_t count = 0;
            if (result.image.has_dylinker_entry) {
                return fail(ErrorCode::duplicate_entry_point, "multiple dylinker LC_UNIXTHREAD commands");
            }
            if (command_size != 16 + register_words * sizeof(std::uint32_t) ||
                !reader.read_u32(cursor + 8, flavor) || flavor != arm_thread_state64 ||
                !reader.read_u32(cursor + 12, count) || count != register_words ||
                !reader.read_u64(cursor + pc_offset, result.image.dylinker_entry_address) ||
                (result.image.dylinker_entry_address & 3U) != 0) {
                return fail(ErrorCode::malformed_entry_point, "invalid ARM64 dylinker LC_UNIXTHREAD");
            }
            result.image.has_dylinker_entry = true;
        } else if (command == kLcIdDylib) {
            if (result.image.file_type != kMhDylib) {
                return fail(ErrorCode::malformed_dylib_identity, "LC_ID_DYLIB is only valid in MH_DYLIB images");
            }
            if (command_size < kDylibCommandSize) {
                return fail(ErrorCode::malformed_dylib_identity, "LC_ID_DYLIB is too small");
            }
            if (result.image.has_dylib_identity) {
                return fail(ErrorCode::duplicate_dylib_identity, "multiple LC_ID_DYLIB commands are not supported");
            }

            std::uint32_t path_offset = 0;
            DylibIdentity identity;
            if (!reader.read_u32(cursor + 8, path_offset) ||
                !reader.read_u32(cursor + 12, identity.timestamp) ||
                !reader.read_u32(cursor + 16, identity.current_version) ||
                !reader.read_u32(cursor + 20, identity.compatibility_version) ||
                !command_string(reader, cursor, command_size, path_offset,
                                static_cast<std::uint32_t>(kDylibCommandSize), identity.install_name)) {
                return fail(ErrorCode::malformed_dylib_identity, "invalid LC_ID_DYLIB command");
            }
            result.image.dylib_identity = std::move(identity);
            result.image.has_dylib_identity = true;
        } else if (command == kLcLoadDylinker) {
            if (command_size < kDylinkerCommandSize) {
                return fail(ErrorCode::malformed_dynamic_linker, "LC_LOAD_DYLINKER is too small");
            }
            if (result.image.has_dynamic_linker) {
                return fail(ErrorCode::duplicate_dynamic_linker, "multiple LC_LOAD_DYLINKER commands are not supported");
            }
            std::uint32_t path_offset = 0;
            if (!reader.read_u32(cursor + 8, path_offset) ||
                !command_string(reader, cursor, command_size, path_offset,
                                static_cast<std::uint32_t>(kDylinkerCommandSize),
                                result.image.dynamic_linker)) {
                return fail(ErrorCode::malformed_dynamic_linker, "invalid LC_LOAD_DYLINKER path");
            }
            result.image.has_dynamic_linker = true;
        } else if (command == kLcRpath) {
            if (command_size < kRpathCommandSize) {
                return fail(ErrorCode::malformed_runpath, "LC_RPATH is too small");
            }
            std::uint32_t path_offset = 0;
            std::string path;
            if (!reader.read_u32(cursor + 8, path_offset) ||
                !command_string(reader, cursor, command_size, path_offset,
                                static_cast<std::uint32_t>(kRpathCommandSize), path)) {
                return fail(ErrorCode::malformed_runpath, "invalid LC_RPATH path");
            }
            result.image.runpaths.push_back(std::move(path));
        } else if (command == kLcSymtab) {
            constexpr std::size_t kSymtabCommandSize = 24;
            constexpr std::uint64_t kNlist64Size = 16;
            // symtab_command is cmd, cmdsize, symoff, nsyms, stroff and strsize. dyld's load-command structure check
            // rejects any cmdsize other than sizeof(symtab_command), so a larger command cannot carry trailing bytes.
            if (command_size != kSymtabCommandSize) {
                return fail(ErrorCode::malformed_symbol_table, "LC_SYMTAB cmdsize is not 24");
            }
            if (result.image.symbol_table.present) {
                return fail(ErrorCode::duplicate_load_command, "multiple LC_SYMTAB commands are not supported");
            }
            SymbolTable& table = result.image.symbol_table;
            if (!reader.read_u32(cursor + 8, table.symbol_offset) ||
                !reader.read_u32(cursor + 12, table.symbol_count) ||
                !reader.read_u32(cursor + 16, table.string_offset) ||
                !reader.read_u32(cursor + 20, table.string_size)) {
                return fail(ErrorCode::malformed_symbol_table, "truncated LC_SYMTAB");
            }
            // dyld's validStructureLinkedit rejects an LC_SYMTAB with more than 0x10000000 symbols. The range check
            // below already rejects any larger count unless the file is over 4 GiB.
            constexpr std::uint32_t kDyldMaxSymbolCount = 0x10000000U;
            if (table.symbol_count > kDyldMaxSymbolCount) {
                return fail(ErrorCode::malformed_symbol_table, "LC_SYMTAB symbol table too large");
            }
            const std::uint64_t symbols_end = static_cast<std::uint64_t>(table.symbol_offset) +
                                              static_cast<std::uint64_t>(table.symbol_count) * kNlist64Size;
            if (standalone && (symbols_end > bytes.size() ||
                !linkedit_range_valid(bytes.size(), table.string_offset, table.string_size))) {
                return fail(ErrorCode::malformed_symbol_table, "LC_SYMTAB range exceeds image size");
            }
            table.present = true;
        } else if (command == kLcDysymtab) {
            constexpr std::size_t kDysymtabCommandSize = 80;
            constexpr std::uint64_t kIndirectSymbolSize = 4;
            // dysymtab_command is cmd, cmdsize and eighteen uint32_t index, offset and count fields. dyld's load-command
            // structure check rejects any cmdsize other than sizeof(dysymtab_command), so a larger command cannot carry
            // trailing bytes.
            if (command_size != kDysymtabCommandSize) {
                return fail(ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB cmdsize is not 80");
            }
            if (result.image.dynamic_symbol_table.present) {
                return fail(ErrorCode::duplicate_load_command, "multiple LC_DYSYMTAB commands are not supported");
            }
            DynamicSymbolTable& table = result.image.dynamic_symbol_table;
            if (!reader.read_u32(cursor + 8, table.local_symbol_index) ||
                !reader.read_u32(cursor + 12, table.local_symbol_count) ||
                !reader.read_u32(cursor + 16, table.external_symbol_index) ||
                !reader.read_u32(cursor + 20, table.external_symbol_count) ||
                !reader.read_u32(cursor + 24, table.undefined_symbol_index) ||
                !reader.read_u32(cursor + 28, table.undefined_symbol_count) ||
                !reader.read_u32(cursor + 56, table.indirect_symbol_offset) ||
                !reader.read_u32(cursor + 60, table.indirect_symbol_count) ||
                !reader.read_u32(cursor + 64, table.external_relocation_offset) ||
                !reader.read_u32(cursor + 68, table.external_relocation_count) ||
                !reader.read_u32(cursor + 72, table.local_relocation_offset) ||
                !reader.read_u32(cursor + 76, table.local_relocation_count)) {
                return fail(ErrorCode::malformed_dynamic_symbol_table, "truncated LC_DYSYMTAB");
            }
            // Each LC_DYSYMTAB file table is an (offset, count) pair of fixed-size entries, summed in 64 bits so
            // counts near UINT32_MAX cannot wrap back inside the image.
            struct DysymtabTable {
                std::size_t field;
                std::uint64_t entry_size;
                const char* message;
            };
            constexpr DysymtabTable kDysymtabTables[] = {
                {32, 8, "LC_DYSYMTAB table of contents exceeds image size"},
                {40, 56, "LC_DYSYMTAB module table exceeds image size"},
                {48, 4, "LC_DYSYMTAB external reference table exceeds image size"},
                {56, kIndirectSymbolSize, "LC_DYSYMTAB indirect symbol table exceeds image size"},
                {64, 8, "LC_DYSYMTAB external relocation table exceeds image size"},
                {72, 8, "LC_DYSYMTAB local relocation table exceeds image size"},
            };
            for (const auto& file_table : kDysymtabTables) {
                std::uint32_t table_offset = 0;
                std::uint32_t entry_count = 0;
                if (!reader.read_u32(cursor + file_table.field, table_offset) ||
                    !reader.read_u32(cursor + file_table.field + 4, entry_count)) {
                    return fail(ErrorCode::malformed_dynamic_symbol_table, "truncated LC_DYSYMTAB");
                }
                const std::uint64_t table_end = static_cast<std::uint64_t>(table_offset) +
                                                static_cast<std::uint64_t>(entry_count) * file_table.entry_size;
                if (standalone && table_end > bytes.size()) {
                    return fail(ErrorCode::malformed_dynamic_symbol_table, file_table.message);
                }
            }
            table.present = true;
        } else if (command == kLcUuid) {
            constexpr std::size_t kUuidCommandSize = 24;
            // uuid_command is cmd, cmdsize and a 16-byte uuid. dyld's load-command structure check rejects any cmdsize
            // other than sizeof(uuid_command), so a larger command cannot carry trailing bytes past the uuid.
            if (command_size != kUuidCommandSize) {
                return fail(ErrorCode::malformed_uuid, "LC_UUID cmdsize is not 24");
            }
            if (result.image.has_uuid) {
                return fail(ErrorCode::duplicate_load_command, "multiple LC_UUID commands are not supported");
            }
            std::uint64_t low = 0;
            std::uint64_t high = 0;
            if (!reader.read_u64(cursor + 8, low) || !reader.read_u64(cursor + 16, high)) {
                return fail(ErrorCode::malformed_uuid, "truncated LC_UUID");
            }
            for (std::size_t i = 0; i < 8; ++i) {
                result.image.uuid[i] = static_cast<std::uint8_t>((low >> (i * 8)) & 0xffU);
                result.image.uuid[i + 8] = static_cast<std::uint8_t>((high >> (i * 8)) & 0xffU);
            }
            result.image.has_uuid = true;
        } else if (command == kLcBuildVersion) {
            constexpr std::uint64_t kBuildVersionCommandSize = 24;
            constexpr std::uint64_t kBuildToolVersionSize = 8;
            if (command_size < kBuildVersionCommandSize) {
                return fail(ErrorCode::malformed_build_version, "LC_BUILD_VERSION is too small");
            }
            BuildVersion build;
            std::uint32_t tool_count = 0;
            if (!reader.read_u32(cursor + 8, build.platform) ||
                !reader.read_u32(cursor + 12, build.minimum_os) ||
                !reader.read_u32(cursor + 16, build.sdk) ||
                !reader.read_u32(cursor + 20, tool_count)) {
                return fail(ErrorCode::malformed_build_version, "truncated LC_BUILD_VERSION");
            }
            // dyld's load-command structure check requires cmdsize to equal sizeof(build_version_command) plus
            // ntools * sizeof(build_tool_version), so a command can neither cut its tool table short nor carry
            // trailing bytes past it. dyld sums in size_t, so no ntools value wraps the total onto cmdsize.
            if (kBuildVersionCommandSize + static_cast<std::uint64_t>(tool_count) * kBuildToolVersionSize != command_size) {
                return fail(ErrorCode::malformed_build_version, "LC_BUILD_VERSION size does not match its tool table");
            }
            for (const auto& existing : result.image.build_versions) {
                if (existing.platform == build.platform) {
                    return fail(ErrorCode::duplicate_load_command, "multiple LC_BUILD_VERSION commands name one platform");
                }
            }
            build.tools.reserve(tool_count);
            for (std::uint32_t tool = 0; tool < tool_count; ++tool) {
                const std::size_t entry = cursor + static_cast<std::size_t>(kBuildVersionCommandSize) +
                                          static_cast<std::size_t>(tool) * static_cast<std::size_t>(kBuildToolVersionSize);
                BuildTool tool_version;
                if (!reader.read_u32(entry, tool_version.tool) || !reader.read_u32(entry + 4, tool_version.version)) {
                    return fail(ErrorCode::malformed_build_version, "truncated LC_BUILD_VERSION tool entry");
                }
                build.tools.push_back(tool_version);
            }
            result.image.build_versions.push_back(std::move(build));
        } else if (command == kLcVersionMinMacosx || command == kLcVersionMinIphoneos ||
                   command == kLcVersionMinTvos || command == kLcVersionMinWatchos) {
            // version_min_command is cmd, cmdsize, version and sdk. dyld treats only x86 images as old simulator
            // binaries, so on ARM64 each of these commands names its device platform. dyld's load-command structure
            // check rejects any cmdsize other than sizeof(version_min_command), so a larger command cannot carry
            // trailing bytes past the sdk field.
            constexpr std::size_t kVersionMinCommandSize = 16;
            if (command_size != kVersionMinCommandSize) {
                return fail(ErrorCode::malformed_version_min, "LC_VERSION_MIN_* cmdsize is not 16");
            }
            VersionMin version_min;
            version_min.command = command;
            if (!reader.read_u32(cursor + 8, version_min.version) || !reader.read_u32(cursor + 12, version_min.sdk)) {
                return fail(ErrorCode::malformed_version_min, "truncated LC_VERSION_MIN_*");
            }
            for (const auto& existing : result.image.version_mins) {
                if (existing.command == command) {
                    return fail(ErrorCode::duplicate_load_command, "multiple LC_VERSION_MIN_* commands name one platform");
                }
            }
            result.image.version_mins.push_back(version_min);
        } else if (command == kLcSourceVersion) {
            constexpr std::size_t kSourceVersionCommandSize = 16;
            if (command_size < kSourceVersionCommandSize) {
                return fail(ErrorCode::malformed_source_version, "LC_SOURCE_VERSION is too small");
            }
            if (result.image.has_source_version) {
                return fail(ErrorCode::duplicate_load_command, "multiple LC_SOURCE_VERSION commands are not supported");
            }
            if (!reader.read_u64(cursor + 8, result.image.source_version)) {
                return fail(ErrorCode::malformed_source_version, "truncated LC_SOURCE_VERSION");
            }
            result.image.has_source_version = true;
        } else if (command == kLcEncryptionInfo64) {
            // encryption_info_command_64 is cmd, cmdsize, cryptoff, cryptsize, cryptid and pad. dyld's load-command
            // structure check rejects any cmdsize other than sizeof(encryption_info_command_64) and a second
            // encryption command. xnu's set_code_unprotect treats cryptid 0 as plaintext, maps cryptid 1
            // (com.apple.unfree) and 0x10 (com.apple.null) through a decrypter, and rejects every other cryptid.
            constexpr std::size_t kEncryptionInfo64CommandSize = 24;
            constexpr std::uint32_t kCryptIdUnfree = 1;
            constexpr std::uint32_t kCryptIdNull = 0x10;
            if (command_size != kEncryptionInfo64CommandSize) {
                return fail(ErrorCode::malformed_encryption_info, "LC_ENCRYPTION_INFO_64 cmdsize is not 24");
            }
            if (result.image.encryption_info.present) {
                return fail(ErrorCode::duplicate_load_command, "multiple LC_ENCRYPTION_INFO_64 load commands");
            }
            EncryptionInfo& encryption = result.image.encryption_info;
            if (!reader.read_u32(cursor + 8, encryption.crypt_offset) ||
                !reader.read_u32(cursor + 12, encryption.crypt_size) ||
                !reader.read_u32(cursor + 16, encryption.crypt_id)) {
                return fail(ErrorCode::malformed_encryption_info, "truncated LC_ENCRYPTION_INFO_64");
            }
            if (encryption.crypt_id != 0 && encryption.crypt_id != kCryptIdUnfree &&
                encryption.crypt_id != kCryptIdNull) {
                return fail(ErrorCode::malformed_encryption_info, "LC_ENCRYPTION_INFO_64 cryptid is not 0, 1 or 0x10");
            }
            encryption.present = true;
        } else if (command == kLcDyldInfo || command == kLcDyldInfoOnly) {
            // dyld_info_command is cmd, cmdsize and five (offset, size) pairs: rebase, bind, weak bind, lazy bind and
            // export trie. dyld's load-command structure check rejects any cmdsize other than sizeof(dyld_info_command)
            // and rejects a second LC_DYLD_INFO or LC_DYLD_INFO_ONLY. dyld only walks a stream whose size is nonzero,
            // so only those streams must fit inside the image; a zero-size stream keeps its raw offset unchecked.
            constexpr std::size_t kDyldInfoCommandSize = 48;
            if (command_size != kDyldInfoCommandSize) {
                return fail(ErrorCode::malformed_linkedit_data, "LC_DYLD_INFO cmdsize is not 48");
            }
            if (result.image.dyld_info.present) {
                return fail(ErrorCode::duplicate_load_command, "multiple LC_DYLD_INFO commands are not supported");
            }
            DyldInfo& info = result.image.dyld_info;
            info.command = command;
            FileRange* const streams[] = {&info.rebase, &info.bind, &info.weak_bind, &info.lazy_bind, &info.export_trie};
            std::size_t field = 8;
            for (FileRange* stream : streams) {
                std::uint32_t stream_offset = 0;
                std::uint32_t stream_size = 0;
                if (!reader.read_u32(cursor + field, stream_offset) ||
                    !reader.read_u32(cursor + field + 4, stream_size)) {
                    return fail(ErrorCode::malformed_linkedit_data, "truncated LC_DYLD_INFO");
                }
                if (standalone && stream_size != 0 && !linkedit_range_valid(bytes.size(), stream_offset, stream_size)) {
                    return fail(ErrorCode::malformed_linkedit_data, "LC_DYLD_INFO stream range exceeds image size");
                }
                stream->offset = stream_offset;
                stream->size = stream_size;
                stream->present = stream_size != 0;
                field += 8;
            }
            info.present = true;
        } else if (command == kLcDyldExportsTrie || command == kLcDyldChainedFixups || command == kLcCodeSignature ||
                   command == kLcFunctionStarts || command == kLcDataInCode || command == kLcSegmentSplitInfo ||
                   command == kLcDylibCodeSignDrs || command == kLcLinkerOptimizationHint ||
                   command == kLcAtomInfo) {
            // linkedit_data_command is cmd, cmdsize, dataoff and datasize. dyld's load-command structure check rejects
            // any cmdsize other than sizeof(linkedit_data_command) for every command in this group, so a larger
            // command cannot carry trailing bytes past datasize.
            if (command_size != kLinkeditDataCommandSize) {
                return fail(ErrorCode::malformed_linkedit_data, "dyld linkedit command cmdsize is not 16");
            }
            std::uint32_t data_offset = 0;
            std::uint32_t data_size = 0;
            if (!reader.read_u32(cursor + 8, data_offset) ||
                !reader.read_u32(cursor + 12, data_size) ||
                (standalone && !linkedit_range_valid(bytes.size(), data_offset, data_size))) {
                return fail(ErrorCode::malformed_linkedit_data, "dyld linkedit range exceeds image size");
            }

            FileRange* destination = nullptr;
            ErrorCode duplicate_error = ErrorCode::duplicate_load_command;
            if (command == kLcDyldExportsTrie) {
                destination = &result.image.exports_trie;
                duplicate_error = ErrorCode::duplicate_exports_trie;
            } else if (command == kLcDyldChainedFixups) {
                destination = &result.image.chained_fixups;
                duplicate_error = ErrorCode::duplicate_chained_fixups;
            } else if (command == kLcCodeSignature) {
                destination = &result.image.code_signature;
            } else if (command == kLcFunctionStarts) {
                destination = &result.image.function_starts;
            } else if (command == kLcDataInCode) {
                destination = &result.image.data_in_code;
            } else if (command == kLcSegmentSplitInfo) {
                destination = &result.image.segment_split_info;
            } else if (command == kLcDylibCodeSignDrs) {
                destination = &result.image.dylib_code_sign_drs;
            } else if (command == kLcLinkerOptimizationHint) {
                destination = &result.image.linker_optimization_hint;
            } else {
                destination = &result.image.atom_info;
            }
            if (destination->present) {
                return fail(duplicate_error, "duplicate dyld linkedit command");
            }
            destination->offset = data_offset;
            destination->size = data_size;
            destination->present = true;
        } else {
            DylibLoadKind kind = DylibLoadKind::normal;
            if (dylib_kind_for_command(command, kind)) {
                if (command_size < kDylibCommandSize) {
                    return fail(ErrorCode::malformed_dylib, "dylib load command is too small");
                }

                std::uint32_t path_offset = 0;
                DylibDependency dependency;
                dependency.kind = kind;
                if (!reader.read_u32(cursor + 8, path_offset) ||
                    !reader.read_u32(cursor + 12, dependency.timestamp) ||
                    !reader.read_u32(cursor + 16, dependency.current_version) ||
                    !reader.read_u32(cursor + 20, dependency.compatibility_version) ||
                    !command_string(reader, cursor, command_size, path_offset,
                                    static_cast<std::uint32_t>(kDylibCommandSize), dependency.path)) {
                    return fail(ErrorCode::malformed_dylib, "invalid dylib load command");
                }
                result.image.dependencies.push_back(std::move(dependency));
            } else if (command == 0x13U || command == 0x14U || command == 0x15U || command == (0x35U | kLcReqDyld)) {
                // LC_SUB_UMBRELLA, LC_SUB_CLIENT and LC_SUB_LIBRARY carry one lc_str right after the load-command
                // header, and LC_FILESET_ENTRY carries its entry_id after vmaddr and fileoff. dyld's
                // validStructureLoadCommands runs stringOverflow on each, so the string must start inside the command
                // and end with a NUL before cmdsize.
                const bool fileset_entry = command == (0x35U | kLcReqDyld);
                const std::uint32_t string_field = fileset_entry ? 24U : 8U;
                const std::uint32_t fixed_size = fileset_entry ? 32U : 12U;
                std::uint32_t string_offset = 0;
                std::string ignored;
                if (command_size < fixed_size || !reader.read_u32(cursor + string_field, string_offset) ||
                    !command_string(reader, cursor, command_size, string_offset, fixed_size, ignored)) {
                    return fail(ErrorCode::malformed_load_commands, "load-command string extends past its command");
                }
            } else if (command == 0x01U) {
                // LC_SEGMENT is a 56-byte segment_command followed by nsects 68-byte 32-bit sections, and dyld's
                // validStructureLoadCommands requires cmdsize to equal exactly that total. The total is formed in 64
                // bits so a huge nsects cannot wrap around to a matching size.
                std::uint32_t section_count = 0;
                if (command_size < 56U || !reader.read_u32(cursor + 48, section_count) ||
                    command_size != 56ULL + static_cast<std::uint64_t>(section_count) * 68ULL) {
                    return fail(ErrorCode::malformed_segment, "LC_SEGMENT size does not match number of sections");
                }
            } else if (command == 0x21U) {
                // dyld requires LC_ENCRYPTION_INFO's cmdsize to equal sizeof(encryption_info_command), which is 20.
                if (command_size != 20U) {
                    return fail(ErrorCode::malformed_encryption_info, "LC_ENCRYPTION_INFO cmdsize is not 20");
                }
            } else if (command == 0x37U || command == 0x38U) {
                // LC_FUNCTION_VARIANTS and LC_FUNCTION_VARIANT_FIXUPS use linkedit_data_command, and dyld requires
                // their cmdsize to equal its 16 bytes. Their tables are not parsed here.
                if (command_size != kLinkeditDataCommandSize) {
                    return fail(ErrorCode::malformed_linkedit_data, "function-variant command cmdsize is not 16");
                }
            } else if (command == 0x2dU) {
                // LC_LINKER_OPTION is a 12-byte linker_option_command of cmd, cmdsize and count, followed by count
                // NUL-terminated option strings. dyld's validSemanticsLinkerOptions walks those strings from the
                // header's end and rejects the command once a string's NUL would land past cmdsize. An empty string
                // is still one option, and bytes after the last counted string are padding. A command too small to
                // hold count is rejected instead of reading count from the bytes that follow it.
                constexpr std::uint32_t kLinkerOptionHeaderSize = 12U;
                std::uint32_t option_count = 0;
                if (command_size < kLinkerOptionHeaderSize || !reader.read_u32(cursor + 8, option_count)) {
                    return fail(ErrorCode::malformed_load_commands, "malformed LC_LINKER_OPTION command");
                }
                // Each counted option moves past its NUL, so even a huge count stops within cmdsize bytes.
                const std::size_t options_end = cursor + static_cast<std::size_t>(command_size);
                std::size_t option = cursor + kLinkerOptionHeaderSize;
                for (std::uint32_t remaining = option_count; remaining != 0; --remaining) {
                    while (option < options_end && bytes[option] != std::byte{0}) {
                        ++option;
                    }
                    if (option >= options_end) {
                        return fail(ErrorCode::malformed_load_commands, "malformed LC_LINKER_OPTION command");
                    }
                    ++option;
                }
            } else if ((command & kLcReqDyld) != 0) {
                // dyld's validStructureLoadCommands rejects any command carrying LC_REQ_DYLD that its checker does not
                // recognize. Every required command it accepts is handled above, so an image cannot demand loader
                // behavior this parser would silently skip.
                return fail(ErrorCode::malformed_load_commands, "unknown required load command");
            }
        }

        cursor += command_size;
    }

    if (cursor != commands_end) {
        return fail(ErrorCode::malformed_load_commands, "load-command count does not consume declared command region");
    }
    if (!standalone) {
        return result;
    }
    // The linkedit checks after the platform block below need the enforcement epoch dyld's Policy takes from the
    // image's platform and SDK, so that block records it here. It starts at 0, below every epoch.
    std::uint32_t linkedit_policy_epoch = 0;
    // dyld holds __TEXT to exactly r-x and __LINKEDIT to exactly r-- once any platform the image names opts it into
    // those format rules, following its enforceFormat thresholds. macOS opts in to both from the 10.15 SDK. iOS,
    // tvOS, Mac Catalyst and watchOS always opt in for __TEXT, and opt in for __LINKEDIT from the iOS/tvOS 13 and
    // watchOS 9 SDKs. Any other nonzero platform opts in to both, while platform 0 carries no platform information.
    // As in dyld's forEachSupportedPlatform, each LC_VERSION_MIN_* names its device platform on ARM64, and an
    // LC_VERSION_MIN_MACOSX whose sdk field is 0 predates that field, so its minimum OS stands in for the SDK. An
    // image that names no platform through LC_BUILD_VERSION or LC_VERSION_MIN_* skips both rules.
    {
        constexpr std::uint32_t kPlatformMacOs = 1;
        constexpr std::uint32_t kPlatformIos = 2;
        constexpr std::uint32_t kPlatformTvOs = 3;
        constexpr std::uint32_t kPlatformWatchOs = 4;
        constexpr std::uint32_t kPlatformMacCatalyst = 6;
        constexpr std::uint32_t kVmProtRead = 0x1;
        constexpr std::uint32_t kVmProtExecute = 0x4;
        bool exact_text_protection = false;
        bool exact_linkedit_protection = false;
        // dyld's validSemanticsPlatform zips every platform the image names into one. Naming a platform again keeps
        // it, and macOS with Mac Catalyst zips into one zippered image, but any other pair of distinct platforms is
        // incompatible, so the image fails before any format rule applies. Platform 0 carries no platform
        // information and never conflicts. PLATFORM_ZIPPERED, which dyld zips with macOS or Mac Catalyst only when
        // it comes first, is treated here like any other unknown platform, so the outcome does not depend on
        // load-command order.
        std::uint32_t zipped_platform = 0;
        bool platforms_incompatible = false;
        // dyld's Policy takes its enforcement epoch from the SDK of the one platform the image zips into. Naming a
        // platform again replaces its SDK, and a zippered macOS and Mac Catalyst image keeps the macOS SDK, so once
        // macOS is named a Mac Catalyst SDK no longer counts.
        std::uint32_t policy_platform = 0;
        std::uint32_t policy_sdk = 0;
        const auto apply_platform = [&](std::uint32_t platform, std::uint32_t sdk) {
            if (platform != 0 && platform != zipped_platform) {
                if (zipped_platform == 0) {
                    zipped_platform = platform;
                } else if ((zipped_platform != kPlatformMacOs && zipped_platform != kPlatformMacCatalyst) ||
                           (platform != kPlatformMacOs && platform != kPlatformMacCatalyst)) {
                    platforms_incompatible = true;
                }
            }
            if (platform != 0 && (platform != kPlatformMacCatalyst || policy_platform != kPlatformMacOs)) {
                policy_platform = platform;
                policy_sdk = sdk;
            }
            switch (platform) {
            case 0:
                break;
            case kPlatformMacOs:
                if (sdk >= 0x000a0f00U) {
                    exact_text_protection = true;
                    exact_linkedit_protection = true;
                }
                break;
            case kPlatformIos:
            case kPlatformTvOs:
            case kPlatformMacCatalyst:
                exact_text_protection = true;
                exact_linkedit_protection = exact_linkedit_protection || sdk >= 0x000d0000U;
                break;
            case kPlatformWatchOs:
                exact_text_protection = true;
                exact_linkedit_protection = exact_linkedit_protection || sdk >= 0x00090000U;
                break;
            default:
                exact_text_protection = true;
                exact_linkedit_protection = true;
                break;
            }
        };
        for (const BuildVersion& build : result.image.build_versions) {
            apply_platform(build.platform, build.sdk);
        }
        for (const VersionMin& version_min : result.image.version_mins) {
            switch (version_min.command) {
            case kLcVersionMinMacosx:
                apply_platform(kPlatformMacOs, version_min.sdk != 0 ? version_min.sdk : version_min.version);
                break;
            case kLcVersionMinIphoneos:
                apply_platform(kPlatformIos, version_min.sdk);
                break;
            case kLcVersionMinTvos:
                apply_platform(kPlatformTvOs, version_min.sdk);
                break;
            case kLcVersionMinWatchos:
                apply_platform(kPlatformWatchOs, version_min.sdk);
                break;
            default:
                break;
            }
        }
        if (platforms_incompatible) {
            return fail(ErrorCode::incompatible_platforms, "image names incompatible platforms");
        }
        // dyld's Platform::epoch turns that SDK into a release epoch valued year * 10, plus 5 for a fall release,
        // keeping the year in a uint16_t. macOS before 11.0 counts years from 2004 by minor version and takes a .4 or
        // later patch as the spring before that year. Later releases add the major version to the year 1.0 shipped,
        // except that platforms moved to version 26 in fall 2025 count 26 on from 2025 and cap older majors at 2026.
        // A minor version at or past the platform's spring minor is the spring release of the following year.
        // firmware and sepOS always count as fall 2020 and unknown platforms have no epoch, so neither gets there.
        const auto policy_epoch = [&](std::uint32_t platform, std::uint32_t sdk) -> std::uint32_t {
            const std::uint32_t sdk_major = sdk >> 16;
            const std::uint32_t sdk_minor = (sdk >> 8) & 0xffU;
            std::uint32_t base_year = 0;
            bool aligned_in_2025 = true;
            std::uint32_t spring_minor = 4;
            switch (platform) {
            case kPlatformMacOs:
            case 15U:         // PLATFORM_MACOS_EXCLAVECORE
            case 16U:         // PLATFORM_MACOS_EXCLAVEKIT
            case 0xff000001U: // PLATFORM_ZIPPERED
                if (sdk < 0x000b0000U) {
                    auto ten_year = static_cast<std::uint16_t>(2004U + ((sdk - 0x000a0000U) >> 8));
                    const bool ten_spring = (sdk & 0xffU) >= 4U;
                    if (ten_spring) {
                        --ten_year;
                    }
                    return static_cast<std::uint32_t>(ten_year) * 10U + (ten_spring ? 0U : 5U);
                }
                base_year = 2009;
                spring_minor = sdk_major <= 13U ? 3U : 4U;
                break;
            case kPlatformIos:
            case kPlatformTvOs:
            case kPlatformMacCatalyst:
            case 7U:  // PLATFORM_IOSSIMULATOR
            case 8U:  // PLATFORM_TVOSSIMULATOR
            case 17U: // PLATFORM_IOS_EXCLAVECORE
            case 18U: // PLATFORM_IOS_EXCLAVEKIT
            case 19U: // PLATFORM_TVOS_EXCLAVECORE
            case 20U: // PLATFORM_TVOS_EXCLAVEKIT
                base_year = 2006;
                break;
            case kPlatformWatchOs:
            case 9U:  // PLATFORM_WATCHOSSIMULATOR
            case 21U: // PLATFORM_WATCHOS_EXCLAVECORE
            case 22U: // PLATFORM_WATCHOS_EXCLAVEKIT
                base_year = 2013;
                break;
            case 11U: // PLATFORM_VISIONOS
            case 12U: // PLATFORM_VISIONOSSIMULATOR
            case 23U: // PLATFORM_VISIONOS_EXCLAVECORE
            case 24U: // PLATFORM_VISIONOS_EXCLAVEKIT
                base_year = 2022;
                spring_minor = sdk_major == 1U ? 1U : 4U;
                break;
            case 5U: // PLATFORM_BRIDGEOS
                base_year = 2015;
                aligned_in_2025 = false;
                spring_minor = sdk_major <= 8U ? 3U : 4U;
                break;
            case 10U: // PLATFORM_DRIVERKIT
                base_year = 2000;
                aligned_in_2025 = false;
                break;
            default:
                return 0;
            }
            std::uint16_t year = 0;
            if (aligned_in_2025 && sdk_major >= 26U) {
                year = static_cast<std::uint16_t>(2000U + (sdk_major - 1U));
            } else {
                year = static_cast<std::uint16_t>(base_year + sdk_major);
                if (aligned_in_2025 && year > 2026) {
                    year = 2026;
                }
            }
            const bool spring = sdk_minor >= spring_minor;
            if (spring) {
                ++year;
            }
            return static_cast<std::uint32_t>(year) * 10U + (spring ? 0U : 5U);
        };
        // dyld's validSemanticsUUID runs next, straight after its platform check. A second LC_UUID was already
        // rejected as each load command was parsed, and from here dyld's Policy requires an image to carry one.
        // It enforces that from the fall 2021 epoch for MH_DYLIB and MH_DYLINKER images, but only from the fall
        // 2025 epoch for MH_EXECUTE, because dyld did not validate main executables until then. An image that
        // names no platform has no epoch, so it is never required to carry an LC_UUID.
        constexpr std::uint32_t kFall2021Epoch = 2021U * 10U + 5U;
        constexpr std::uint32_t kFall2025Epoch = 2025U * 10U + 5U;
        const std::uint32_t uuid_epoch = file_type == kMhExecute ? kFall2025Epoch : kFall2021Epoch;
        if (!result.image.has_uuid && policy_epoch(policy_platform, policy_sdk) >= uuid_epoch) {
            return fail(ErrorCode::missing_uuid, "missing LC_UUID load command");
        }
        // dyld's validSemanticsInstallName runs next. A second LC_ID_DYLIB, and an LC_ID_DYLIB outside an MH_DYLIB,
        // were already rejected as each load command was parsed, so all that is left is that every MH_DYLIB needs
        // one. That rule has no epoch, and dyld applies it before any linked-dylib, LC_RPATH or segment rule.
        if (file_type == kMhDylib && !result.image.has_dylib_identity) {
            return fail(ErrorCode::missing_dylib_identity, "MH_DYLIB image is missing LC_ID_DYLIB");
        }
        // MH_DYLIB images, and MH_EXECUTE images with MH_DYLDLINK set, are dyld-managed. MH_DYLINKER images and
        // static executables are not. Only dyld-managed images must link a dylib or map their load commands in
        // __TEXT.
        constexpr std::uint32_t kMhDyldLink = 0x4U;
        const bool dyld_managed = file_type == kMhDylib || (file_type == kMhExecute && (flags & kMhDyldLink) != 0);
        // From the fall 2025 epoch, dyld's validSemanticsLinkedDylibs, which runs before its segment rules, rejects a
        // dylib path that repeats an earlier one. It compares LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB
        // and LC_LOAD_UPWARD_DYLIB paths and leaves LC_LAZY_LOAD_DYLIB out. dyld only remembers the first 256 dylib
        // paths, so a repeat after those is not caught, but it still counts every one of those commands.
        const bool unique_linked_paths = policy_epoch(policy_platform, policy_sdk) >= kFall2025Epoch;
        std::size_t linked_dylib_count = 0;
        std::vector<const std::string*> linked_paths;
        for (const DylibDependency& dependency : result.image.dependencies) {
            if (dependency.kind == DylibLoadKind::lazy) {
                continue;
            }
            ++linked_dylib_count;
            if (!unique_linked_paths || linked_paths.size() == 256) {
                continue;
            }
            for (const std::string* earlier : linked_paths) {
                if (*earlier == dependency.path) {
                    return fail(ErrorCode::duplicate_load_command, "duplicate linked dylib '" + dependency.path + "'");
                }
            }
            linked_paths.push_back(&dependency.path);
        }
        // validSemanticsLinkedDylibs then requires, from the spring 2025 epoch, a dyld-managed image to link at least
        // one dylib through those four commands, so an image linked only through LC_LAZY_LOAD_DYLIB fails too. The
        // dylibs that make up libSystem sit at the bottom of the graph and may link nothing, so an image whose install
        // name starts with its platform's libSystem directory is exempt: /System/DriverKit/usr/lib/system/ for
        // DriverKit, /System/ExclaveKit/usr/lib/system/ for the ExclaveKit platforms and /usr/lib/system/ for the
        // rest, including a zippered macOS and Mac Catalyst image. The ExclaveCore platforms have an empty libSystem
        // directory, which every install name starts with, even the empty one an MH_EXECUTE has, so they are always
        // exempt. dyld's empty firmware and sepOS directories never matter, as neither platform reaches the epoch.
        constexpr std::uint32_t kSpring2025Epoch = 2025U * 10U;
        if (dyld_managed && linked_dylib_count == 0 && policy_epoch(policy_platform, policy_sdk) >= kSpring2025Epoch) {
            std::string_view libsystem_directory = "/usr/lib/system/";
            switch (zipped_platform) {
            case 10U: // PLATFORM_DRIVERKIT
                libsystem_directory = "/System/DriverKit/usr/lib/system/";
                break;
            case 15U: // PLATFORM_MACOS_EXCLAVECORE
            case 17U: // PLATFORM_IOS_EXCLAVECORE
            case 19U: // PLATFORM_TVOS_EXCLAVECORE
            case 21U: // PLATFORM_WATCHOS_EXCLAVECORE
            case 23U: // PLATFORM_VISIONOS_EXCLAVECORE
                libsystem_directory = std::string_view();
                break;
            case 16U: // PLATFORM_MACOS_EXCLAVEKIT
            case 18U: // PLATFORM_IOS_EXCLAVEKIT
            case 20U: // PLATFORM_TVOS_EXCLAVEKIT
            case 22U: // PLATFORM_WATCHOS_EXCLAVEKIT
            case 24U: // PLATFORM_VISIONOS_EXCLAVEKIT
                libsystem_directory = "/System/ExclaveKit/usr/lib/system/";
                break;
            default:
                break;
            }
            const std::string_view install_name = result.image.has_dylib_identity
                                                      ? std::string_view(result.image.dylib_identity.install_name)
                                                      : std::string_view();
            if (!install_name.starts_with(libsystem_directory)) {
                return fail(ErrorCode::missing_linked_dylib,
                            "missing LC_LOAD_DYLIB (must link with at least libSystem.dylib)");
            }
        }
        // From the fall 2025 epoch, dyld's validSemanticsRPath then rejects an LC_RPATH path that repeats an earlier
        // one. dyld only remembers the first 64 LC_RPATH paths, so a repeat after those is not caught.
        if (policy_epoch(policy_platform, policy_sdk) >= kFall2025Epoch) {
            const std::vector<std::string>& image_runpaths = result.image.runpaths;
            for (std::size_t index = 0; index < image_runpaths.size() && index < 64; ++index) {
                for (std::size_t earlier = 0; earlier < index; ++earlier) {
                    if (image_runpaths[earlier] == image_runpaths[index]) {
                        return fail(ErrorCode::duplicate_load_command,
                                    "duplicate LC_RPATH '" + image_runpaths[index] + "'");
                    }
                }
            }
        }
        // In the same per-segment pass, dyld's validSegment holds __DATA and __DATA_CONST to exactly rw- from the
        // fall 2025 epoch in every image but a dylib stub, which this parser never accepts. A __DATA_CONST segment
        // must also set SG_READ_ONLY so dyld can make it read-only once fixups are applied. dyld waives the flag for
        // an MH_DYLIB whose LC_SEGMENT_SPLIT_INFO holds data, as built for the shared cache, for any image that
        // MH_DYLIB_IN_CACHE marks as already in the shared cache, and for an MH_EXECUTE without LC_LOAD_DYLINKER,
        // a static executable that no dynamic linker makes read-only. Its MH_DSYM waiver cannot reach an image this
        // parser accepts. The flag's own spring 2025 threshold never applies alone, because dyld only checks it
        // inside the fall 2025 rule and validates with a Policy whose image path is never a shared-cache path.
        constexpr std::uint32_t kMhDylibInCache = 0x80000000U;
        constexpr std::uint32_t kVmProtWrite = 0x2;
        constexpr std::uint32_t kSgReadOnly = 0x10U;
        const bool exact_data_protection = policy_epoch(policy_platform, policy_sdk) >= kFall2025Epoch;
        const bool data_const_read_only_waived =
            (file_type == kMhDylib && result.image.segment_split_info.present &&
             result.image.segment_split_info.size != 0) ||
            (flags & kMhDylibInCache) != 0 || (file_type == kMhExecute && !result.image.has_dynamic_linker);
        const std::vector<Segment>& parsed_segments = result.image.segments;
        for (std::size_t index = 0; index < parsed_segments.size(); ++index) {
            const Segment& segment = parsed_segments[index];
            if (exact_text_protection && segment.name == "__TEXT" &&
                segment.initial_protection != (kVmProtRead | kVmProtExecute)) {
                return fail(ErrorCode::malformed_segment, "__TEXT segment initprot is not r-x");
            }
            if (exact_linkedit_protection && segment.name == "__LINKEDIT" &&
                segment.initial_protection != kVmProtRead) {
                return fail(ErrorCode::malformed_segment, "__LINKEDIT segment initprot is not r--");
            }
            if (exact_data_protection && segment.name == "__DATA" &&
                segment.initial_protection != (kVmProtRead | kVmProtWrite)) {
                return fail(ErrorCode::malformed_segment, "__DATA segment initprot is not rw-");
            }
            if (exact_data_protection && segment.name == "__DATA_CONST") {
                if (segment.initial_protection != (kVmProtRead | kVmProtWrite)) {
                    return fail(ErrorCode::malformed_segment, "__DATA_CONST segment initprot is not rw-");
                }
                if ((segment_flag_values[index] & kSgReadOnly) == 0 && !data_const_read_only_waived) {
                    return fail(ErrorCode::malformed_segment, "__DATA_CONST segment is missing SG_READ_ONLY");
                }
            }
        }
        // dyld's validSemanticsSegments then requires every dyld-managed image to have a __TEXT segment that maps the
        // mach_header_64 and its load commands. dyld checks the last segment named __TEXT. That segment must start at
        // file offset 0 unless MH_DYLIB_IN_CACHE marks a shared-cache image, and its filesize and vmsize must each
        // cover the header plus sizeofcmds. This parser records only LC_SEGMENT_64 segments, so a 32-bit LC_SEGMENT
        // named __TEXT is not considered.
        if (dyld_managed) {
            const Segment* text = nullptr;
            for (const Segment& segment : result.image.segments) {
                if (segment.name == "__TEXT") {
                    text = &segment;
                }
            }
            if (text == nullptr) {
                return fail(ErrorCode::malformed_segment, "missing __TEXT segment");
            }
            if ((flags & kMhDylibInCache) == 0 && text->file_offset != 0) {
                return fail(ErrorCode::malformed_segment, "__TEXT segment fileoffset is not zero");
            }
            const auto header_and_commands_size = static_cast<std::uint64_t>(commands_end);
            if (text->file_size < header_and_commands_size) {
                return fail(ErrorCode::malformed_segment, "load commands do not fit in __TEXT segment filesize");
            }
            if (text->vm_size < header_and_commands_size) {
                return fail(ErrorCode::malformed_segment, "load commands do not fit in __TEXT segment vmsize");
            }
        }
        // validSemanticsSegments goes on to reject, from the fall 2025 epoch, a dyld-managed image that gives two
        // segments the same name. The vm and file overlap checks dyld makes in that pass already ran as each segment
        // was parsed. Its segment-order rule then covers every image outside the shared cache, from the fall 2025
        // epoch for MH_EXECUTE and from the fall 2019 epoch for MH_DYLIB and MH_DYLINKER, dyld-managed or not.
        // That rule walks neighbouring segments in load-command order but stops before the final pair, so it
        // compares nothing until an image has three segments and never compares the last segment with the one
        // before it. A segment holding file bytes may not start before the previous segment's file offset, and no
        // segment may start below the previous segment's vm address. dyld's exemptions for an MH_FILESET
        // __PRELINK_INFO and for legacy x86_64 executables cannot reach an ARM64 image this parser accepts.
        constexpr std::uint32_t kFall2019Epoch = 2019U * 10U + 5U;
        const std::uint32_t enforcement_epoch = policy_epoch(policy_platform, policy_sdk);
        linkedit_policy_epoch = enforcement_epoch;
        const std::vector<Segment>& image_segments = result.image.segments;
        if (dyld_managed && enforcement_epoch >= kFall2025Epoch) {
            for (std::size_t index = 1; index < image_segments.size(); ++index) {
                for (std::size_t earlier = 0; earlier < index; ++earlier) {
                    if (image_segments[earlier].name == image_segments[index].name) {
                        return fail(ErrorCode::malformed_segment,
                                    "duplicate segment name '" + std::string(image_segments[index].name) + "'");
                    }
                }
            }
        }
        const std::uint32_t order_epoch = file_type == kMhExecute ? kFall2025Epoch : kFall2019Epoch;
        if (enforcement_epoch >= order_epoch && (flags & kMhDylibInCache) == 0) {
            for (std::size_t index = 1; index + 1 < image_segments.size(); ++index) {
                const Segment& previous = image_segments[index - 1];
                const Segment& current = image_segments[index];
                if (current.file_size != 0 && current.file_offset < previous.file_offset) {
                    return fail(ErrorCode::malformed_segment,
                                "segment '" + std::string(previous.name) + "' file offset out of order");
                }
                if (current.vm_address < previous.vm_address) {
                    return fail(ErrorCode::malformed_segment,
                                "segment '" + std::string(current.name) + "' vm address out of order");
                }
            }
        }
        // dyld's validSemantics ends with validSemanticsMain, which only an MH_EXECUTE reaches. From the fall 2021
        // epoch its Policy rejects a main executable that MH_DYLIB_IN_CACHE marks as already in the shared cache.
        // It then walks the load commands for an entry point. A second LC_MAIN was already rejected as each load
        // command was parsed. A second LC_UNIXTHREAD is an error, and so is one dyld takes no pc from, which on ARM64
        // is any thread-state flavor but ARM_THREAD_STATE64. Each error replaces the one before it, so the last
        // LC_UNIXTHREAD at fault picks the message. dyld reads the flavor without checking cmdsize, so an 8-byte
        // LC_UNIXTHREAD is rejected here instead of reading its flavor from the bytes after it. An image may not
        // carry both LC_MAIN and LC_UNIXTHREAD, a DriverKit image may carry neither, and every other main executable
        // needs one. Only LC_MAIN sets the entry point, because LC_UNIXTHREAD gives its pc as a vm address rather
        // than a file offset.
        if (file_type == kMhExecute) {
            constexpr std::uint32_t kArmThreadState64 = 6U;
            constexpr std::uint32_t kPlatformDriverKit = 10U;
            if ((flags & kMhDylibInCache) != 0 && enforcement_epoch >= kFall2021Epoch) {
                return fail(ErrorCode::malformed_header_flags, "MH_EXECUTE has MH_DYLIB_IN_CACHE bit set");
            }
            bool has_unix_thread = false;
            ErrorCode thread_error = ErrorCode::none;
            const char* thread_message = "";
            for (std::size_t thread_cursor = kHeaderSize; thread_cursor < commands_end;) {
                std::uint32_t entry_command = 0;
                std::uint32_t entry_command_size = 0;
                if (!reader.read_u32(thread_cursor, entry_command) ||
                    !reader.read_u32(thread_cursor + 4, entry_command_size) || entry_command_size < 8U) {
                    break;
                }
                if (entry_command == kLcUnixThread) {
                    if (has_unix_thread) {
                        thread_error = ErrorCode::duplicate_entry_point;
                        thread_message = "multiple LC_UNIXTHREAD load commands";
                    }
                    has_unix_thread = true;
                    std::uint32_t flavor = 0;
                    if (entry_command_size < 12U || !reader.read_u32(thread_cursor + 8, flavor) ||
                        flavor != kArmThreadState64) {
                        thread_error = ErrorCode::malformed_entry_point;
                        thread_message = "invalid LC_UNIXTHREAD";
                    }
                }
                thread_cursor += entry_command_size;
            }
            if (thread_error != ErrorCode::none) {
                return fail(thread_error, thread_message);
            }
            if (result.image.has_entry_point && has_unix_thread) {
                return fail(ErrorCode::duplicate_entry_point, "can't have LC_MAIN and LC_UNIXTHREAD load commands");
            }
            const bool has_entry_command = result.image.has_entry_point || has_unix_thread;
            if (zipped_platform == kPlatformDriverKit) {
                if (has_entry_command) {
                    return fail(ErrorCode::malformed_entry_point, "LC_MAIN not allowed for driverkit");
                }
            } else if (!has_entry_command) {
                return fail(ErrorCode::missing_entry_point, "missing LC_MAIN or LC_UNIXTHREAD in main executable");
            }
        }
    }
    // LC_DYSYMTAB only partitions the LC_SYMTAB nlist array, so it needs that
    // table, and its local, external and undefined ranges must stay inside the
    // declared symbol count.
    if (result.image.dynamic_symbol_table.present) {
        if (!result.image.symbol_table.present) {
            return fail(ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB requires LC_SYMTAB");
        }
        const DynamicSymbolTable& dynamic = result.image.dynamic_symbol_table;
        const std::uint64_t symbol_count = result.image.symbol_table.symbol_count;
        const auto partition_fits = [symbol_count](std::uint32_t index, std::uint32_t count) {
            return static_cast<std::uint64_t>(index) + static_cast<std::uint64_t>(count) <= symbol_count;
        };
        if (!partition_fits(dynamic.local_symbol_index, dynamic.local_symbol_count) ||
            !partition_fits(dynamic.external_symbol_index, dynamic.external_symbol_count) ||
            !partition_fits(dynamic.undefined_symbol_index, dynamic.undefined_symbol_count)) {
            return fail(ErrorCode::malformed_dynamic_symbol_table,
                        "LC_DYSYMTAB symbol partition exceeds LC_SYMTAB symbol count");
        }
        // dyld's validStructureLinkedit also rejects more than 0x10000000 indirect symbols. The indirect table's
        // range check already rejects any larger count unless the file is over 1 GiB. dyld then requires the three
        // partitions to sit back to back from index 0, checked in this order: ilocalsym must be 0, iextdefsym must
        // equal nlocalsym and iundefsym must equal iextdefsym + nextdefsym. These rules apply at every epoch. The
        // partition check above keeps the sum inside 32 bits.
        constexpr std::uint32_t kDyldMaxIndirectSymbolCount = 0x10000000U;
        if (dynamic.indirect_symbol_count > kDyldMaxIndirectSymbolCount) {
            return fail(ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB indirect symbol table too large");
        }
        if (dynamic.local_symbol_index != 0) {
            return fail(ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB ilocalsym is not 0");
        }
        if (dynamic.external_symbol_index != dynamic.local_symbol_count) {
            return fail(ErrorCode::malformed_dynamic_symbol_table, "LC_DYSYMTAB iextdefsym is not nlocalsym");
        }
        if (static_cast<std::uint64_t>(dynamic.external_symbol_index) + dynamic.external_symbol_count !=
            dynamic.undefined_symbol_index) {
            return fail(ErrorCode::malformed_dynamic_symbol_table,
                        "LC_DYSYMTAB iundefsym is not iextdefsym + nextdefsym");
        }
        // dyld's validStructureLinkedit counts the dynamic symbol table as iundefsym + nundefsym and rejects an
        // image whose LC_SYMTAB nsyms differs, so the undefined partition must end exactly at nsyms. The partition
        // check above already keeps that sum inside 32 bits.
        if (static_cast<std::uint64_t>(dynamic.undefined_symbol_index) + dynamic.undefined_symbol_count !=
            symbol_count) {
            return fail(ErrorCode::malformed_dynamic_symbol_table,
                        "LC_DYSYMTAB symbol count differs from LC_SYMTAB nsyms");
        }
    }
    // From the fall 2018 epoch, dyld's enforceOneFixupEncoding policy makes validStructureLinkedit reject LC_DYSYMTAB
    // local or external relocations beside LC_DYLD_INFO_ONLY, which would encode the fixups twice. dyld checks this
    // after the symbol count and before the chained-fixups conflicts, and ignores empty relocation tables. Only
    // LC_DYLD_INFO_ONLY sets dyld's hasDyldInfo, so relocations beside a plain LC_DYLD_INFO stay legal.
    constexpr std::uint32_t kFall2018Epoch = 2018U * 10U + 5U;
    if (linkedit_policy_epoch >= kFall2018Epoch && result.image.dyld_info.present &&
        result.image.dyld_info.command == kLcDyldInfoOnly && result.image.dynamic_symbol_table.present) {
        const DynamicSymbolTable& dynamic = result.image.dynamic_symbol_table;
        if (dynamic.local_relocation_count != 0) {
            return fail(ErrorCode::malformed_linkedit_data,
                        "image contains both LC_DYLD_INFO_ONLY and local relocations");
        }
        if (dynamic.external_relocation_count != 0) {
            return fail(ErrorCode::malformed_linkedit_data,
                        "image contains both LC_DYLD_INFO_ONLY and external relocations");
        }
    }
    // dyld's validStructureLinkedit also rejects LC_DYSYMTAB local or external relocations beside
    // LC_DYLD_CHAINED_FIXUPS, which would encode the fixups twice. It ignores empty relocation tables and, unlike
    // dyld's LC_DYLD_INFO_ONLY relocation rule, which waits for the fall 2018 SDK epoch, applies at every epoch.
    if (result.image.chained_fixups.present && result.image.dynamic_symbol_table.present) {
        const DynamicSymbolTable& dynamic = result.image.dynamic_symbol_table;
        if (dynamic.local_relocation_count != 0) {
            return fail(ErrorCode::malformed_linkedit_data,
                        "image contains both LC_DYLD_CHAINED_FIXUPS and local relocations");
        }
        if (dynamic.external_relocation_count != 0) {
            return fail(ErrorCode::malformed_linkedit_data,
                        "image contains both LC_DYLD_CHAINED_FIXUPS and external relocations");
        }
    }
    // dyld's linkedit check rejects an image whose fixups are encoded both as LC_DYLD_INFO_ONLY opcodes and as
    // LC_DYLD_CHAINED_FIXUPS, whichever command comes first and even when either payload is empty. A plain
    // LC_DYLD_INFO does not count, so it may sit beside chained fixups.
    if (result.image.dyld_info.present && result.image.dyld_info.command == kLcDyldInfoOnly &&
        result.image.chained_fixups.present) {
        return fail(ErrorCode::malformed_linkedit_data,
                    "image contains both LC_DYLD_INFO_ONLY and LC_DYLD_CHAINED_FIXUPS");
    }
    // validStructureLinkedit ends by gathering every non-empty LINKEDIT blob in load-command order, sorting the blobs
    // by file offset and walking them from the start of the __LINKEDIT segment. A blob may not start before the end
    // of the blob before it, or before the segment, may not run past the end of the segment's file range, and must
    // sit on its alignment: 1 for the string table, 4 for the indirect symbol table and 8 for every other blob. The
    // overlap and end rules apply at every epoch. Alignment applies from the fall 2018 epoch, but a code signature
    // only has to be aligned from the fall 2019 epoch. LC_DYLIB_CODE_SIGN_DRS and LC_LINKER_OPTIMIZATION_HINT
    // payloads are not part of the walk. Before the walk, dyld rejects an image with no __LINKEDIT segment, one whose
    // __LINKEDIT segment has a file offset or end of 0, and one with no LINKEDIT blobs at all. None of these rules has
    // an epoch.
    {
        struct LinkeditBlob {
            const char* name;
            std::uint32_t alignment;
            std::uint64_t offset;
            std::uint64_t size;
        };
        constexpr std::uint32_t kBlobPointerAlignment = 8;
        constexpr std::uint64_t kBlobNlist64Size = 16;
        constexpr std::uint64_t kBlobRelocationSize = 8;
        constexpr std::uint64_t kBlobIndirectEntrySize = 4;
        constexpr std::uint32_t kCodeSignatureAlignmentEpoch = 2019U * 10U + 5U;
        std::vector<LinkeditBlob> blobs;
        const auto add_blob = [&blobs](const char* blob_name, std::uint32_t blob_alignment, std::uint64_t blob_offset,
                                       std::uint64_t blob_size) {
            if (blob_size != 0) {
                blobs.push_back({blob_name, blob_alignment, blob_offset, blob_size});
            }
        };
        std::size_t blob_cursor = kHeaderSize;
        for (std::uint32_t blob_index = 0; blob_index < command_count; ++blob_index) {
            std::uint32_t blob_command = 0;
            std::uint32_t blob_command_size = 0;
            if (!reader.read_u32(blob_cursor, blob_command) || !reader.read_u32(blob_cursor + 4, blob_command_size) ||
                blob_command_size < 8U) {
                break;
            }
            const auto field = [&reader, blob_cursor](std::size_t field_offset) {
                std::uint32_t value = 0;
                return reader.read_u32(blob_cursor + field_offset, value) ? value : 0U;
            };
            switch (blob_command) {
            case kLcSymtab:
                add_blob("symbol table", kBlobPointerAlignment, field(8), field(12) * kBlobNlist64Size);
                add_blob("symbol table strings", 1, field(16), field(20));
                break;
            case kLcDysymtab:
                add_blob("local relocations", kBlobPointerAlignment, field(72), field(76) * kBlobRelocationSize);
                add_blob("external relocations", kBlobPointerAlignment, field(64), field(68) * kBlobRelocationSize);
                add_blob("indirect symbol table", 4, field(56), field(60) * kBlobIndirectEntrySize);
                break;
            case kLcDyldInfo:
            case kLcDyldInfoOnly:
                add_blob("rebase opcodes", kBlobPointerAlignment, field(8), field(12));
                add_blob("bind opcodes", kBlobPointerAlignment, field(16), field(20));
                add_blob("weak bind opcodes", kBlobPointerAlignment, field(24), field(28));
                add_blob("lazy bind opcodes", kBlobPointerAlignment, field(32), field(36));
                add_blob("exports trie", kBlobPointerAlignment, field(40), field(44));
                break;
            case kLcSegmentSplitInfo:
                add_blob("shared cache info", kBlobPointerAlignment, field(8), field(12));
                break;
            case kLcAtomInfo:
                add_blob("atom info", kBlobPointerAlignment, field(8), field(12));
                break;
            case kLcFunctionStarts:
                add_blob("function starts", kBlobPointerAlignment, field(8), field(12));
                break;
            case kLcDataInCode:
                add_blob("data in code", kBlobPointerAlignment, field(8), field(12));
                break;
            case kLcCodeSignature:
                add_blob("code signature", kBlobPointerAlignment, field(8), field(12));
                break;
            case kLcDyldExportsTrie:
                add_blob("exports trie", kBlobPointerAlignment, field(8), field(12));
                break;
            case kLcDyldChainedFixups:
                add_blob("chained fixups", kBlobPointerAlignment, field(8), field(12));
                break;
            default:
                break;
            }
            blob_cursor += blob_command_size;
        }
        // A stable insertion sort keeps blobs that share a file offset in load-command order, as dyld's bubble sort
        // does, so an overlap names the same two blobs dyld names.
        for (std::size_t index = 1; index < blobs.size(); ++index) {
            const LinkeditBlob blob = blobs[index];
            std::size_t slot = index;
            while (slot > 0 && blobs[slot - 1].offset > blob.offset) {
                blobs[slot] = blobs[slot - 1];
                --slot;
            }
            blobs[slot] = blob;
        }
        // dyld takes the LINKEDIT range from the first segment named __LINKEDIT in load-command order. This parser
        // records only LC_SEGMENT_64 segments, so a 32-bit LC_SEGMENT named __LINKEDIT is not considered. dyld's
        // waivers for MH_OBJECT, MH_PRELOAD and MH_FILESET files cannot reach an image this parser accepts.
        std::uint64_t linkedit_start = 0;
        std::uint64_t linkedit_end = 0;
        for (const Segment& linkedit_segment : result.image.segments) {
            if (linkedit_segment.name == "__LINKEDIT") {
                linkedit_start = linkedit_segment.file_offset;
                linkedit_end = linkedit_segment.file_offset + linkedit_segment.file_size;
                break;
            }
        }
        if (linkedit_start == 0 || linkedit_end == 0) {
            return fail(ErrorCode::malformed_linkedit_data, "bad or unknown fileoffset/size for LINKEDIT");
        }
        if (blobs.empty()) {
            return fail(ErrorCode::malformed_linkedit_data, "malformed mach-o has no LINKEDIT information");
        }
        std::uint64_t previous_end = linkedit_start;
        const char* previous_name = "start of LINKEDIT";
        for (const LinkeditBlob& blob : blobs) {
            if (blob.offset < previous_end) {
                return fail(ErrorCode::malformed_linkedit_data,
                            "LINKEDIT overlap of " + std::string(previous_name) + " and " + blob.name);
            }
            if (add_overflows(blob.offset, blob.size) || blob.offset + blob.size > linkedit_end) {
                return fail(ErrorCode::malformed_linkedit_data,
                            "LINKEDIT content '" + std::string(blob.name) + "' extends beyond end of segment");
            }
            if (blob.offset % blob.alignment != 0) {
                if (std::string_view(blob.name) == "code signature") {
                    if (linkedit_policy_epoch >= kCodeSignatureAlignmentEpoch) {
                        return fail(ErrorCode::malformed_linkedit_data, "mis-aligned code signature");
                    }
                } else if (linkedit_policy_epoch >= kFall2018Epoch) {
                    return fail(ErrorCode::malformed_linkedit_data,
                                "mis-aligned LINKEDIT content '" + std::string(blob.name) + "'");
                }
            }
            previous_end = blob.offset + blob.size;
            previous_name = blob.name;
        }
    }

    return result;
}

} // namespace

ParseResult parse(std::span<const std::byte> bytes) {
    return parse_image(bytes, true);
}

ParseResult parse_load_command_metadata(std::span<const std::byte> header_and_commands) {
    return parse_image(header_and_commands, false);
}

std::string_view error_name(ErrorCode error) noexcept {
    switch (error) {
    case ErrorCode::none: return "none";
    case ErrorCode::truncated: return "truncated";
    case ErrorCode::bad_magic: return "bad_magic";
    case ErrorCode::unsupported_cpu: return "unsupported_cpu";
    case ErrorCode::unsupported_file_type: return "unsupported_file_type";
    case ErrorCode::malformed_load_commands: return "malformed_load_commands";
    case ErrorCode::malformed_segment: return "malformed_segment";
    case ErrorCode::malformed_dynamic_linker: return "malformed_dynamic_linker";
    case ErrorCode::malformed_dylib: return "malformed_dylib";
    case ErrorCode::malformed_dylib_identity: return "malformed_dylib_identity";
    case ErrorCode::malformed_runpath: return "malformed_runpath";
    case ErrorCode::malformed_linkedit_data: return "malformed_linkedit_data";
    case ErrorCode::missing_dylib_identity: return "missing_dylib_identity";
    case ErrorCode::duplicate_entry_point: return "duplicate_entry_point";
    case ErrorCode::duplicate_dynamic_linker: return "duplicate_dynamic_linker";
    case ErrorCode::duplicate_dylib_identity: return "duplicate_dylib_identity";
    case ErrorCode::duplicate_exports_trie: return "duplicate_exports_trie";
    case ErrorCode::duplicate_chained_fixups: return "duplicate_chained_fixups";
    case ErrorCode::malformed_symbol_table: return "malformed_symbol_table";
    case ErrorCode::malformed_dynamic_symbol_table: return "malformed_dynamic_symbol_table";
    case ErrorCode::malformed_uuid: return "malformed_uuid";
    case ErrorCode::malformed_build_version: return "malformed_build_version";
    case ErrorCode::malformed_source_version: return "malformed_source_version";
    case ErrorCode::duplicate_load_command: return "duplicate_load_command";
    case ErrorCode::malformed_version_min: return "malformed_version_min";
    case ErrorCode::incompatible_platforms: return "incompatible_platforms";
    case ErrorCode::malformed_encryption_info: return "malformed_encryption_info";
    case ErrorCode::missing_uuid: return "missing_uuid";
    case ErrorCode::malformed_header_flags: return "malformed_header_flags";
    case ErrorCode::malformed_entry_point: return "malformed_entry_point";
    case ErrorCode::missing_entry_point: return "missing_entry_point";
    case ErrorCode::missing_linked_dylib: return "missing_linked_dylib";
    }
    return "unknown";
}

std::string_view dylib_load_kind_name(DylibLoadKind kind) noexcept {
    switch (kind) {
    case DylibLoadKind::normal: return "normal";
    case DylibLoadKind::weak: return "weak";
    case DylibLoadKind::reexport: return "reexport";
    case DylibLoadKind::lazy: return "lazy";
    case DylibLoadKind::upward: return "upward";
    }
    return "unknown";
}

} // namespace macosarm::macho
