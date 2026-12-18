#include "macosarm/host_fonts.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <fstream>
#include <map>
#include <utility>

namespace macosarm {
namespace {

constexpr std::uint32_t kTagSfntTrueType = 0x00010000U;
constexpr std::uint32_t kTagSfntAppleTrue = 0x74727565U; // 'true'
constexpr std::uint32_t kTagSfntOpenType = 0x4F54544FU;  // 'OTTO'
constexpr std::uint32_t kTagTtcf = 0x74746366U;          // 'ttcf'
constexpr std::uint32_t kTagHead = 0x68656164U;          // 'head'
constexpr std::uint32_t kTagCmap = 0x636D6170U;          // 'cmap'
constexpr std::uint32_t kTagName = 0x6E616D65U;          // 'name'
constexpr std::uint32_t kTagDsig = 0x44534947U;          // 'DSIG'
constexpr std::uint32_t kTagFvar = 0x66766172U;          // 'fvar'
constexpr std::uint32_t kTagAvar = 0x61766172U;          // 'avar'
constexpr std::uint32_t kTagGvar = 0x67766172U;          // 'gvar'
constexpr std::uint32_t kTagCvar = 0x63766172U;          // 'cvar'
constexpr std::uint32_t kTagStat = 0x53544154U;          // 'STAT'

[[nodiscard]] std::uint16_t read_be16(std::span<const std::byte> data, std::size_t off) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(data[off])) << 8U) |
        static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(data[off + 1U])));
}

[[nodiscard]] std::uint32_t read_be32(std::span<const std::byte> data, std::size_t off) noexcept {
    return (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[off])) << 24U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[off + 1U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[off + 2U])) << 8U) |
           static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[off + 3U]));
}

void append_be16(std::vector<std::byte>& out, std::uint16_t v) {
    out.push_back(static_cast<std::byte>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<std::byte>(v & 0xFFU));
}

void append_be32(std::vector<std::byte>& out, std::uint32_t v) {
    out.push_back(static_cast<std::byte>((v >> 24U) & 0xFFU));
    out.push_back(static_cast<std::byte>((v >> 16U) & 0xFFU));
    out.push_back(static_cast<std::byte>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<std::byte>(v & 0xFFU));
}

void write_be32(std::vector<std::byte>& out, std::size_t off, std::uint32_t v) noexcept {
    out[off + 0U] = static_cast<std::byte>((v >> 24U) & 0xFFU);
    out[off + 1U] = static_cast<std::byte>((v >> 16U) & 0xFFU);
    out[off + 2U] = static_cast<std::byte>((v >> 8U) & 0xFFU);
    out[off + 3U] = static_cast<std::byte>(v & 0xFFU);
}

[[nodiscard]] std::uint32_t sfnt_checksum(std::span<const std::byte> bytes) noexcept {
    std::uint32_t sum = 0U;
    std::size_t i = 0U;
    while (i + 4U <= bytes.size()) {
        sum += read_be32(bytes, i);
        i += 4U;
    }
    if (i < bytes.size()) {
        std::uint32_t tail = 0U;
        for (std::size_t j = 0U; i + j < bytes.size(); ++j) {
            tail |= static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[i + j])) << (24U - j * 8U);
        }
        sum += tail;
    }
    return sum;
}

void pad_to_4(std::vector<std::byte>& out) {
    while ((out.size() % 4U) != 0U) {
        out.push_back(std::byte{0});
    }
}

struct ParsedSfnt {
    std::uint32_t sfnt_version{};
    std::map<std::uint32_t, std::vector<std::byte>> tables;
};

[[nodiscard]] std::optional<ParsedSfnt> parse_sfnt_face0(std::span<const std::byte> bytes) {
    if (bytes.size() < 12U) return std::nullopt;
    std::size_t dir_off = 0U;
    const std::uint32_t magic = read_be32(bytes, 0U);
    if (magic == kTagTtcf) {
        if (bytes.size() < 16U) return std::nullopt;
        const std::uint32_t num_fonts = read_be32(bytes, 8U);
        if (num_fonts == 0U) return std::nullopt;
        dir_off = read_be32(bytes, 12U);
    } else if (magic != kTagSfntTrueType && magic != kTagSfntAppleTrue && magic != kTagSfntOpenType) {
        return std::nullopt;
    }
    if (dir_off > bytes.size() || bytes.size() - dir_off < 12U) return std::nullopt;

    ParsedSfnt parsed;
    parsed.sfnt_version = read_be32(bytes, dir_off);
    if (parsed.sfnt_version != kTagSfntTrueType &&
        parsed.sfnt_version != kTagSfntAppleTrue &&
        parsed.sfnt_version != kTagSfntOpenType) {
        return std::nullopt;
    }
    const std::uint16_t num_tables = read_be16(bytes, dir_off + 4U);
    if (num_tables == 0U || num_tables > 256U) return std::nullopt;
    const std::size_t records_size = static_cast<std::size_t>(num_tables) * 16U;
    if (bytes.size() - (dir_off + 12U) < records_size) return std::nullopt;

    for (std::uint16_t i = 0U; i < num_tables; ++i) {
        const std::size_t rec = dir_off + 12U + static_cast<std::size_t>(i) * 16U;
        const std::uint32_t tag = read_be32(bytes, rec);
        const std::uint32_t offset = read_be32(bytes, rec + 8U);
        const std::uint32_t length = read_be32(bytes, rec + 12U);
        if (offset > bytes.size() || length > bytes.size() - offset) return std::nullopt;
        if (tag == kTagName || tag == kTagDsig || tag == kTagFvar ||
            tag == kTagAvar || tag == kTagGvar || tag == kTagCvar || tag == kTagStat) {
            continue;
        }
        std::vector<std::byte> copy(length);
        if (length != 0U) {
            std::copy_n(bytes.data() + offset, length, copy.data());
        }
        if (tag == kTagHead) {
            if (copy.size() < 54U) return std::nullopt;
            write_be32(copy, 8U, 0U); // zero checkSumAdjustment
        }
        parsed.tables.try_emplace(tag, std::move(copy));
    }
    if (!parsed.tables.contains(kTagHead) || !parsed.tables.contains(kTagCmap)) {
        return std::nullopt;
    }
    return parsed;
}

[[nodiscard]] std::vector<std::byte> build_name_table(const HostFontFaceSpec& face) {
    struct NameEntry {
        std::uint16_t name_id;
        std::string text;
    };
    const std::string full_name = face.subfamily.empty()
        ? face.family
        : (face.family + " " + face.subfamily);
    const std::array<NameEntry, 6> entries = {{
        {1U, face.family},
        {2U, face.subfamily.empty() ? "Regular" : face.subfamily},
        {3U, face.postscript_name + ";1.0"},
        {4U, full_name},
        {5U, "Version 1.0"},
        {6U, face.postscript_name},
    }};

    struct NameRecord {
        std::uint16_t platform_id;
        std::uint16_t encoding_id;
        std::uint16_t language_id;
        std::uint16_t name_id;
        std::uint16_t length;
        std::uint16_t offset;
    };

    std::vector<NameRecord> records;
    records.reserve(entries.size() * 2U);
    std::vector<std::byte> storage;

    // Platform 1 (Macintosh Roman, English)
    for (const auto& entry : entries) {
        const auto off = static_cast<std::uint16_t>(storage.size());
        for (char c : entry.text) {
            const auto ch = static_cast<unsigned char>(c);
            storage.push_back(static_cast<std::byte>(ch < 0x80U ? ch : static_cast<unsigned char>('?')));
        }
        const auto len = static_cast<std::uint16_t>(storage.size() - off);
        records.push_back({1U, 0U, 0U, entry.name_id, len, off});
    }
    // Platform 3 (Windows Unicode BMP, en-US)
    for (const auto& entry : entries) {
        const auto off = static_cast<std::uint16_t>(storage.size());
        for (char c : entry.text) {
            const auto ch = static_cast<unsigned char>(c);
            storage.push_back(std::byte{0});
            storage.push_back(static_cast<std::byte>(ch < 0x80U ? ch : static_cast<unsigned char>('?')));
        }
        const auto len = static_cast<std::uint16_t>(storage.size() - off);
        records.push_back({3U, 1U, 0x0409U, entry.name_id, len, off});
    }

    std::sort(records.begin(), records.end(), [](const NameRecord& a, const NameRecord& b) {
        if (a.platform_id != b.platform_id) return a.platform_id < b.platform_id;
        if (a.encoding_id != b.encoding_id) return a.encoding_id < b.encoding_id;
        if (a.language_id != b.language_id) return a.language_id < b.language_id;
        return a.name_id < b.name_id;
    });

    std::vector<std::byte> out;
    const auto string_offset = static_cast<std::uint16_t>(6U + 12U * records.size());
    out.reserve(static_cast<std::size_t>(string_offset) + storage.size());
    append_be16(out, 0U); // format 0
    append_be16(out, static_cast<std::uint16_t>(records.size()));
    append_be16(out, string_offset);
    for (const auto& rec : records) {
        append_be16(out, rec.platform_id);
        append_be16(out, rec.encoding_id);
        append_be16(out, rec.language_id);
        append_be16(out, rec.name_id);
        append_be16(out, rec.length);
        append_be16(out, rec.offset);
    }
    out.insert(out.end(), storage.begin(), storage.end());
    return out;
}

void append_sfnt_header(std::vector<std::byte>& out, std::uint32_t sfnt_version, std::uint16_t num_tables) {
    std::uint16_t power = 1U;
    std::uint16_t entry_selector = 0U;
    while (static_cast<std::uint32_t>(power) * 2U <= num_tables) {
        power = static_cast<std::uint16_t>(power * 2U);
        ++entry_selector;
    }
    const auto search_range = static_cast<std::uint16_t>(power * 16U);
    const auto range_shift = static_cast<std::uint16_t>(num_tables * 16U - search_range);
    append_be32(out, sfnt_version);
    append_be16(out, num_tables);
    append_be16(out, search_range);
    append_be16(out, entry_selector);
    append_be16(out, range_shift);
}

[[nodiscard]] std::shared_ptr<const std::vector<std::byte>> read_host_file_bytes(
    const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return nullptr;
    const std::streamoff size = in.tellg();
    if (size <= 0 || size > 64 * 1024 * 1024) return nullptr;
    in.seekg(0, std::ios::beg);
    auto buffer = std::make_shared<std::vector<std::byte>>(static_cast<std::size_t>(size));
    if (!in.read(reinterpret_cast<char*>(buffer->data()), size)) return nullptr;
    return buffer;
}

#if !defined(_WIN32)
[[nodiscard]] std::optional<std::filesystem::path> first_existing_file(
    std::initializer_list<std::filesystem::path> candidates) {
    std::error_code ec;
    for (const auto& candidate : candidates) {
        if (!candidate.empty() && std::filesystem::is_regular_file(candidate, ec) && !ec) {
            return candidate;
        }
        ec.clear();
    }
    return std::nullopt;
}
#endif

} // namespace

std::optional<std::vector<std::byte>> build_virtual_font_package(
    const std::vector<HostFontSourceGroup>& groups) {
    if (groups.empty()) return std::nullopt;

    std::vector<ParsedSfnt> parsed_groups;
    parsed_groups.reserve(groups.size());

    struct FacePlacement {
        std::size_t group_index{};
        HostFontFaceSpec spec;
        std::vector<std::byte> name_table;
    };
    std::vector<FacePlacement> faces;

    for (std::size_t gi = 0U; gi < groups.size(); ++gi) {
        const auto& grp = groups[gi];
        if (grp.faces.empty()) continue;
        auto parsed = parse_sfnt_face0(grp.sfnt_bytes);
        if (!parsed) return std::nullopt;
        const std::size_t parsed_idx = parsed_groups.size();
        parsed_groups.push_back(std::move(*parsed));
        for (const auto& f : grp.faces) {
            if (f.postscript_name.empty() || f.family.empty()) return std::nullopt;
            faces.push_back(FacePlacement{parsed_idx, f, build_name_table(f)});
        }
    }
    if (faces.empty()) return std::nullopt;

    struct TablePlacement {
        std::uint32_t checksum{};
        std::uint32_t offset{};
        std::uint32_t length{};
    };

    if (faces.size() == 1U) {
        const auto& face = faces[0];
        auto& tables = parsed_groups[face.group_index].tables;
        tables.emplace(kTagName, face.name_table);
        const auto num_tables = static_cast<std::uint16_t>(tables.size());

        std::vector<std::byte> out;
        append_sfnt_header(out, parsed_groups[face.group_index].sfnt_version, num_tables);
        std::size_t data_offset = 12U + static_cast<std::size_t>(num_tables) * 16U;
        std::size_t head_offset = 0U;
        std::vector<std::byte> body;
        for (const auto& [tag, data] : tables) {
            if (tag == kTagHead) head_offset = data_offset;
            const std::uint32_t csum = sfnt_checksum(data);
            append_be32(out, tag);
            append_be32(out, csum);
            append_be32(out, static_cast<std::uint32_t>(data_offset));
            append_be32(out, static_cast<std::uint32_t>(data.size()));
            body.insert(body.end(), data.begin(), data.end());
            pad_to_4(body);
            data_offset = 12U + static_cast<std::size_t>(num_tables) * 16U + body.size();
        }
        out.insert(out.end(), body.begin(), body.end());
        if (head_offset + 12U <= out.size()) {
            const std::uint32_t file_sum = sfnt_checksum(out);
            write_be32(out, head_offset + 8U, 0xB1B0AFBAU - file_sum);
        }
        return out;
    }

    // Multi-face TrueType Collection ('ttcf' v1.0) sharing glyph/metric tables per source group.
    const std::size_t num_fonts = faces.size();
    const std::size_t ttc_header_size = 12U + 4U * num_fonts;
    std::vector<std::uint32_t> face_dir_offsets;
    face_dir_offsets.reserve(num_fonts);

    std::size_t cursor = ttc_header_size;
    for (const auto& face : faces) {
        face_dir_offsets.push_back(static_cast<std::uint32_t>(cursor));
        const std::size_t table_count = parsed_groups[face.group_index].tables.size() + 1U; // + 'name'
        cursor += 12U + 16U * table_count;
    }

    std::vector<std::byte> body;
    std::vector<std::map<std::uint32_t, TablePlacement>> shared_locs(parsed_groups.size());
    for (std::size_t gi = 0U; gi < parsed_groups.size(); ++gi) {
        for (const auto& [tag, data] : parsed_groups[gi].tables) {
            const auto off = static_cast<std::uint32_t>(cursor + body.size());
            shared_locs[gi].emplace(tag, TablePlacement{
                sfnt_checksum(data), off, static_cast<std::uint32_t>(data.size())});
            body.insert(body.end(), data.begin(), data.end());
            pad_to_4(body);
        }
    }

    std::vector<TablePlacement> name_locs;
    name_locs.reserve(num_fonts);
    for (const auto& face : faces) {
        const auto off = static_cast<std::uint32_t>(cursor + body.size());
        name_locs.push_back(TablePlacement{
            sfnt_checksum(face.name_table), off, static_cast<std::uint32_t>(face.name_table.size())});
        body.insert(body.end(), face.name_table.begin(), face.name_table.end());
        pad_to_4(body);
    }

    std::vector<std::byte> out;
    out.reserve(cursor + body.size());
    append_be32(out, kTagTtcf);
    append_be32(out, 0x00010000U); // version 1.0
    append_be32(out, static_cast<std::uint32_t>(num_fonts));
    for (std::uint32_t off : face_dir_offsets) {
        append_be32(out, off);
    }

    for (std::size_t fi = 0U; fi < num_fonts; ++fi) {
        const auto& face = faces[fi];
        const auto& parsed = parsed_groups[face.group_index];
        std::map<std::uint32_t, TablePlacement> dir = shared_locs[face.group_index];
        dir.emplace(kTagName, name_locs[fi]);
        append_sfnt_header(out, parsed.sfnt_version, static_cast<std::uint16_t>(dir.size()));
        for (const auto& [tag, loc] : dir) {
            append_be32(out, tag);
            append_be32(out, loc.checksum);
            append_be32(out, loc.offset);
            append_be32(out, loc.length);
        }
    }
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

HostFontBridge::HostFontBridge() {
    discover_host_fonts();
    rebuild_advertised_paths();
}

void HostFontBridge::set_host_font_paths(std::filesystem::path ui_regular,
                                         std::filesystem::path ui_bold,
                                         std::filesystem::path ui_italic,
                                         std::filesystem::path ui_bold_italic,
                                         std::filesystem::path mono_regular,
                                         std::filesystem::path mono_bold,
                                         std::filesystem::path serif_regular,
                                         std::filesystem::path serif_bold) {
    std::scoped_lock lock(mutex_);
#if defined(__APPLE__)
    allow_macos_verbatim_ = false;
#endif
    host_paths_.clear();
    host_raw_cache_.clear();
    virtual_file_cache_.clear();
    if (!ui_regular.empty()) host_paths_[HostSlot::ui_regular] = std::move(ui_regular);
    if (!ui_bold.empty()) host_paths_[HostSlot::ui_bold] = std::move(ui_bold);
    if (!ui_italic.empty()) host_paths_[HostSlot::ui_italic] = std::move(ui_italic);
    if (!ui_bold_italic.empty()) host_paths_[HostSlot::ui_bold_italic] = std::move(ui_bold_italic);
    if (!mono_regular.empty()) host_paths_[HostSlot::mono_regular] = std::move(mono_regular);
    if (!mono_bold.empty()) host_paths_[HostSlot::mono_bold] = std::move(mono_bold);
    if (!serif_regular.empty()) host_paths_[HostSlot::serif_regular] = std::move(serif_regular);
    if (!serif_bold.empty()) host_paths_[HostSlot::serif_bold] = std::move(serif_bold);
    rebuild_advertised_paths();
}

void HostFontBridge::discover_host_fonts() {
#if defined(_WIN32)
    std::filesystem::path fonts_dir = "C:/Windows/Fonts";
    if (const char* windir = std::getenv("WINDIR"); windir != nullptr && *windir != '\0') {
        fonts_dir = std::filesystem::path(windir) / "Fonts";
    }
    const auto assign = [&](HostSlot slot, std::initializer_list<const char*> names) {
        std::error_code ec;
        for (const char* name : names) {
            const auto candidate = fonts_dir / name;
            if (std::filesystem::is_regular_file(candidate, ec) && !ec) {
                host_paths_[slot] = candidate;
                return;
            }
            ec.clear();
        }
    };
    assign(HostSlot::ui_regular, {"segoeui.ttf", "arial.ttf", "calibri.ttf", "tahoma.ttf"});
    assign(HostSlot::ui_bold, {"segoeuib.ttf", "arialbd.ttf", "calibrib.ttf", "tahomabd.ttf"});
    assign(HostSlot::ui_italic, {"segoeuii.ttf", "ariali.ttf", "calibrii.ttf"});
    assign(HostSlot::ui_bold_italic, {"segoeuiz.ttf", "arialbi.ttf", "calibriz.ttf"});
    assign(HostSlot::mono_regular, {"consola.ttf", "cour.ttf", "lucon.ttf"});
    assign(HostSlot::mono_bold, {"consolab.ttf", "courbd.ttf"});
    assign(HostSlot::mono_italic, {"consolai.ttf", "couri.ttf"});
    assign(HostSlot::mono_bold_italic, {"consolaz.ttf", "courbi.ttf"});
    assign(HostSlot::serif_regular, {"times.ttf", "georgia.ttf"});
    assign(HostSlot::serif_bold, {"timesbd.ttf", "georgiab.ttf"});
    assign(HostSlot::serif_italic, {"timesi.ttf", "georgiai.ttf"});
    assign(HostSlot::serif_bold_italic, {"timesbi.ttf", "georgiaz.ttf"});
    assign(HostSlot::arial_regular, {"arial.ttf", "segoeui.ttf"});
    assign(HostSlot::arial_bold, {"arialbd.ttf", "segoeuib.ttf"});
    assign(HostSlot::arial_italic, {"ariali.ttf", "segoeuii.ttf"});
    assign(HostSlot::arial_bold_italic, {"arialbi.ttf", "segoeuiz.ttf"});
#elif defined(__APPLE__)
    const auto assign = [&](HostSlot slot, std::initializer_list<std::filesystem::path> paths) {
        if (auto found = first_existing_file(paths)) host_paths_[slot] = std::move(*found);
    };
    assign(HostSlot::ui_regular, {"/System/Library/Fonts/SFNS.ttf", "/System/Library/Fonts/Helvetica.ttc"});
    assign(HostSlot::ui_bold, {"/System/Library/Fonts/SFNS.ttf", "/System/Library/Fonts/Helvetica.ttc"});
    assign(HostSlot::ui_italic, {"/System/Library/Fonts/SFNSItalic.ttf", "/System/Library/Fonts/Helvetica.ttc"});
    assign(HostSlot::ui_bold_italic, {"/System/Library/Fonts/SFNSItalic.ttf", "/System/Library/Fonts/Helvetica.ttc"});
    assign(HostSlot::mono_regular, {"/System/Library/Fonts/SFNSMono.ttf", "/System/Library/Fonts/Menlo.ttc"});
    assign(HostSlot::mono_bold, {"/System/Library/Fonts/SFNSMono.ttf", "/System/Library/Fonts/Menlo.ttc"});
    assign(HostSlot::serif_regular, {"/System/Library/Fonts/Times.ttc", "/System/Library/Fonts/Supplemental/Times New Roman.ttf"});
    assign(HostSlot::arial_regular, {"/System/Library/Fonts/Supplemental/Arial.ttf", "/System/Library/Fonts/Helvetica.ttc"});
#else
    const auto assign = [&](HostSlot slot, std::initializer_list<std::filesystem::path> paths) {
        if (auto found = first_existing_file(paths)) host_paths_[slot] = std::move(*found);
    };
    assign(HostSlot::ui_regular, {
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
    });
    assign(HostSlot::ui_bold, {
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/truetype/ubuntu/Ubuntu-B.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
    });
    assign(HostSlot::ui_italic, {
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Italic.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Italic.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSansOblique.ttf",
    });
    assign(HostSlot::ui_bold_italic, {
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-BoldOblique.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-BoldItalic.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-BoldItalic.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSansBoldOblique.ttf",
    });
    assign(HostSlot::mono_regular, {
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
        "/usr/share/fonts/truetype/freefont/FreeMono.ttf",
    });
    assign(HostSlot::mono_bold, {
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationMono-Bold.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-B.ttf",
        "/usr/share/fonts/truetype/freefont/FreeMonoBold.ttf",
    });
    assign(HostSlot::serif_regular, {
        "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSerif-Regular.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSerif.ttf",
    });
    assign(HostSlot::serif_bold, {
        "/usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSerif-Bold.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSerif-Bold.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSerifBold.ttf",
    });
    if (!host_paths_.contains(HostSlot::ui_regular)) {
        // Bounded fallback search under /usr/share/fonts for any TrueType font.
        std::error_code ec;
        std::size_t scanned = 0U;
        if (std::filesystem::is_directory("/usr/share/fonts", ec) && !ec) {
            for (std::filesystem::recursive_directory_iterator it("/usr/share/fonts", ec), end;
                 !ec && it != end && scanned < 512U; it.increment(ec), ++scanned) {
                if (it->is_regular_file(ec) && !ec) {
                    const auto ext = it->path().extension().string();
                    if (ext == ".ttf" || ext == ".TTF") {
                        host_paths_[HostSlot::ui_regular] = it->path();
                        break;
                    }
                }
                ec.clear();
            }
        }
    }
#endif
}

void HostFontBridge::rebuild_advertised_paths() {
    advertised_paths_.clear();
    if (!host_paths_.contains(HostSlot::ui_regular)) return;
    advertised_paths_ = {
        "/System/Library/Fonts/SFNS.ttf",
        "/System/Library/Fonts/SFNSItalic.ttf",
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/SFNSMonoItalic.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
        "/System/Library/Fonts/HelveticaNeue.ttc",
        "/System/Library/Fonts/LucidaGrande.ttc",
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/Monaco.ttf",
        "/System/Library/Fonts/Courier.ttc",
        "/System/Library/Fonts/Times.ttc",
        "/System/Library/Fonts/Arial.ttf",
        "/System/Library/Fonts/Arial-Bold.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
        "/System/Library/Fonts/Supplemental/Arial Italic.ttf",
        "/System/Library/Fonts/Supplemental/Arial Bold Italic.ttf",
        "/System/Library/Fonts/Supplemental/Times New Roman.ttf",
        "/System/Library/Fonts/Supplemental/Times New Roman Bold.ttf",
        "/System/Library/Fonts/Supplemental/Times New Roman Italic.ttf",
        "/System/Library/Fonts/Supplemental/Times New Roman Bold Italic.ttf",
        "/System/Library/Fonts/Supplemental/Courier New.ttf",
        "/System/Library/Fonts/Supplemental/Courier New Bold.ttf",
        "/System/Library/Fonts/Supplemental/Courier New Italic.ttf",
        "/System/Library/Fonts/Supplemental/Courier New Bold Italic.ttf",
    };
}

bool HostFontBridge::has_virtual_font(std::string_view guest_path) const {
    if (advertised_paths_.empty()) return false;
    return std::find(advertised_paths_.begin(), advertised_paths_.end(), guest_path) != advertised_paths_.end();
}

std::shared_ptr<const std::vector<std::byte>> HostFontBridge::load_host_slot_locked(HostSlot slot) const {
    const auto resolve_slot = [this](HostSlot requested) -> std::optional<HostSlot> {
        if (host_paths_.contains(requested)) return requested;
        switch (requested) {
        case HostSlot::ui_bold:
        case HostSlot::ui_italic:
        case HostSlot::arial_regular:
        case HostSlot::mono_regular:
        case HostSlot::serif_regular:
            return host_paths_.contains(HostSlot::ui_regular) ? std::optional(HostSlot::ui_regular) : std::nullopt;
        case HostSlot::ui_bold_italic:
            if (host_paths_.contains(HostSlot::ui_bold)) return HostSlot::ui_bold;
            if (host_paths_.contains(HostSlot::ui_italic)) return HostSlot::ui_italic;
            return host_paths_.contains(HostSlot::ui_regular) ? std::optional(HostSlot::ui_regular) : std::nullopt;
        case HostSlot::arial_bold:
            if (host_paths_.contains(HostSlot::ui_bold)) return HostSlot::ui_bold;
            return host_paths_.contains(HostSlot::ui_regular) ? std::optional(HostSlot::ui_regular) : std::nullopt;
        case HostSlot::arial_italic:
            if (host_paths_.contains(HostSlot::ui_italic)) return HostSlot::ui_italic;
            return host_paths_.contains(HostSlot::ui_regular) ? std::optional(HostSlot::ui_regular) : std::nullopt;
        case HostSlot::arial_bold_italic:
            if (host_paths_.contains(HostSlot::ui_bold_italic)) return HostSlot::ui_bold_italic;
            if (host_paths_.contains(HostSlot::arial_bold)) return HostSlot::arial_bold;
            if (host_paths_.contains(HostSlot::ui_bold)) return HostSlot::ui_bold;
            return host_paths_.contains(HostSlot::ui_regular) ? std::optional(HostSlot::ui_regular) : std::nullopt;
        case HostSlot::mono_bold:
            if (host_paths_.contains(HostSlot::mono_regular)) return HostSlot::mono_regular;
            if (host_paths_.contains(HostSlot::ui_bold)) return HostSlot::ui_bold;
            return host_paths_.contains(HostSlot::ui_regular) ? std::optional(HostSlot::ui_regular) : std::nullopt;
        case HostSlot::mono_italic:
            if (host_paths_.contains(HostSlot::mono_regular)) return HostSlot::mono_regular;
            if (host_paths_.contains(HostSlot::ui_italic)) return HostSlot::ui_italic;
            return host_paths_.contains(HostSlot::ui_regular) ? std::optional(HostSlot::ui_regular) : std::nullopt;
        case HostSlot::mono_bold_italic:
            if (host_paths_.contains(HostSlot::mono_bold)) return HostSlot::mono_bold;
            if (host_paths_.contains(HostSlot::mono_regular)) return HostSlot::mono_regular;
            return host_paths_.contains(HostSlot::ui_regular) ? std::optional(HostSlot::ui_regular) : std::nullopt;
        case HostSlot::serif_bold:
            if (host_paths_.contains(HostSlot::serif_regular)) return HostSlot::serif_regular;
            if (host_paths_.contains(HostSlot::ui_bold)) return HostSlot::ui_bold;
            return host_paths_.contains(HostSlot::ui_regular) ? std::optional(HostSlot::ui_regular) : std::nullopt;
        case HostSlot::serif_italic:
            if (host_paths_.contains(HostSlot::serif_regular)) return HostSlot::serif_regular;
            if (host_paths_.contains(HostSlot::ui_italic)) return HostSlot::ui_italic;
            return host_paths_.contains(HostSlot::ui_regular) ? std::optional(HostSlot::ui_regular) : std::nullopt;
        case HostSlot::serif_bold_italic:
            if (host_paths_.contains(HostSlot::serif_bold)) return HostSlot::serif_bold;
            if (host_paths_.contains(HostSlot::serif_regular)) return HostSlot::serif_regular;
            return host_paths_.contains(HostSlot::ui_regular) ? std::optional(HostSlot::ui_regular) : std::nullopt;
        case HostSlot::ui_regular:
            return std::nullopt;
        }
        return std::nullopt;
    };

    const auto actual = resolve_slot(slot);
    if (!actual) return nullptr;
    if (const auto it = host_raw_cache_.find(*actual); it != host_raw_cache_.end()) {
        return it->second;
    }
    auto loaded = read_host_file_bytes(host_paths_.at(*actual));
    host_raw_cache_.emplace(*actual, loaded);
    return loaded;
}

std::shared_ptr<const std::vector<std::byte>> HostFontBridge::synthesize_locked(std::string_view guest_path) const {
#if defined(__APPLE__)
    if (allow_macos_verbatim_) {
        std::error_code ec;
        const std::filesystem::path host_exact{guest_path};
        if (std::filesystem::is_regular_file(host_exact, ec) && !ec) {
            if (auto exact = read_host_file_bytes(host_exact)) return exact;
        }
    }
#endif
    struct GroupBuilder {
        std::vector<std::shared_ptr<const std::vector<std::byte>>> keepers;
        std::vector<HostFontSourceGroup> groups;

        bool add(const HostFontBridge& self, HostSlot slot, std::vector<HostFontFaceSpec> faces) {
            auto bytes = self.load_host_slot_locked(slot);
            if (!bytes || bytes->empty()) return false;
            keepers.push_back(bytes);
            groups.push_back(HostFontSourceGroup{*bytes, std::move(faces)});
            return true;
        }

        [[nodiscard]] std::shared_ptr<const std::vector<std::byte>> finish() const {
            auto built = build_virtual_font_package(groups);
            if (!built) return nullptr;
            return std::make_shared<const std::vector<std::byte>>(std::move(*built));
        }
    };

    GroupBuilder builder;
    if (guest_path == "/System/Library/Fonts/SFNS.ttf") {
        if (!builder.add(*this, HostSlot::ui_regular, {
                {".AppleSystemUIFont", "Regular", ".SFNS-Regular"},
                {".AppleSystemUIFont", "Medium", ".SFNS-Medium"},
                {".AppleSystemUIFont", "Light", ".SFNS-Light"},
                {".AppleSystemUIFont", "Thin", ".SFNS-Thin"},
                {".AppleSystemUIFont", "Ultralight", ".SFNS-Ultralight"},
            })) return nullptr;
        (void)builder.add(*this, HostSlot::ui_bold, {
            {".AppleSystemUIFont", "Bold", ".SFNS-Bold"},
            {".AppleSystemUIFont", "Semibold", ".SFNS-Semibold"},
            {".AppleSystemUIFont", "Heavy", ".SFNS-Heavy"},
            {".AppleSystemUIFont", "Black", ".SFNS-Black"},
        });
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/SFNSItalic.ttf") {
        if (!builder.add(*this, HostSlot::ui_italic, {
                {".AppleSystemUIFont", "Italic", ".SFNS-RegularItalic"},
                {".AppleSystemUIFont", "Medium Italic", ".SFNS-MediumItalic"},
                {".AppleSystemUIFont", "Light Italic", ".SFNS-LightItalic"},
                {".AppleSystemUIFont", "Thin Italic", ".SFNS-ThinItalic"},
                {".AppleSystemUIFont", "Ultralight Italic", ".SFNS-UltralightItalic"},
            })) return nullptr;
        (void)builder.add(*this, HostSlot::ui_bold_italic, {
            {".AppleSystemUIFont", "Bold Italic", ".SFNS-BoldItalic"},
            {".AppleSystemUIFont", "Semibold Italic", ".SFNS-SemiboldItalic"},
            {".AppleSystemUIFont", "Heavy Italic", ".SFNS-HeavyItalic"},
            {".AppleSystemUIFont", "Black Italic", ".SFNS-BlackItalic"},
        });
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/SFNSMono.ttf") {
        if (!builder.add(*this, HostSlot::mono_regular, {
                {".AppleSystemUIFontMonospaced", "Regular", ".SFNSMono-Regular"},
                {".AppleSystemUIFontMonospaced", "Medium", ".SFNSMono-Medium"},
                {".AppleSystemUIFontMonospaced", "Light", ".SFNSMono-Light"},
                {".AppleSystemUIFontMonospaced", "Regular", ".AppleSystemUIFontMonospaced-Regular"},
            })) return nullptr;
        (void)builder.add(*this, HostSlot::mono_bold, {
            {".AppleSystemUIFontMonospaced", "Bold", ".SFNSMono-Bold"},
            {".AppleSystemUIFontMonospaced", "Semibold", ".SFNSMono-Semibold"},
            {".AppleSystemUIFontMonospaced", "Heavy", ".SFNSMono-Heavy"},
            {".AppleSystemUIFontMonospaced", "Bold", ".AppleSystemUIFontMonospaced-Bold"},
        });
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/SFNSMonoItalic.ttf") {
        if (!builder.add(*this, HostSlot::mono_italic, {
                {".AppleSystemUIFontMonospaced", "Italic", ".SFNSMono-RegularItalic"},
                {".AppleSystemUIFontMonospaced", "Medium Italic", ".SFNSMono-MediumItalic"},
                {".AppleSystemUIFontMonospaced", "Light Italic", ".SFNSMono-LightItalic"},
            })) return nullptr;
        (void)builder.add(*this, HostSlot::mono_bold_italic, {
            {".AppleSystemUIFontMonospaced", "Bold Italic", ".SFNSMono-BoldItalic"},
            {".AppleSystemUIFontMonospaced", "Semibold Italic", ".SFNSMono-SemiboldItalic"},
            {".AppleSystemUIFontMonospaced", "Heavy Italic", ".SFNSMono-HeavyItalic"},
        });
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Helvetica.ttc") {
        if (!builder.add(*this, HostSlot::arial_regular, {
                {"Helvetica", "Regular", "Helvetica"},
                {"Helvetica", "Light", "Helvetica-Light"},
            })) return nullptr;
        (void)builder.add(*this, HostSlot::arial_bold, {
            {"Helvetica", "Bold", "Helvetica-Bold"},
        });
        (void)builder.add(*this, HostSlot::arial_italic, {
            {"Helvetica", "Oblique", "Helvetica-Oblique"},
            {"Helvetica", "Light Oblique", "Helvetica-LightOblique"},
        });
        (void)builder.add(*this, HostSlot::arial_bold_italic, {
            {"Helvetica", "Bold Oblique", "Helvetica-BoldOblique"},
        });
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/HelveticaNeue.ttc") {
        if (!builder.add(*this, HostSlot::ui_regular, {
                {"Helvetica Neue", "Regular", "HelveticaNeue"},
                {"Helvetica Neue", "Medium", "HelveticaNeue-Medium"},
                {"Helvetica Neue", "Light", "HelveticaNeue-Light"},
                {"Helvetica Neue", "Thin", "HelveticaNeue-Thin"},
                {"Helvetica Neue", "UltraLight", "HelveticaNeue-UltraLight"},
            })) return nullptr;
        (void)builder.add(*this, HostSlot::ui_bold, {
            {"Helvetica Neue", "Bold", "HelveticaNeue-Bold"},
        });
        (void)builder.add(*this, HostSlot::ui_italic, {
            {"Helvetica Neue", "Italic", "HelveticaNeue-Italic"},
            {"Helvetica Neue", "Medium Italic", "HelveticaNeue-MediumItalic"},
            {"Helvetica Neue", "Light Italic", "HelveticaNeue-LightItalic"},
            {"Helvetica Neue", "Thin Italic", "HelveticaNeue-ThinItalic"},
            {"Helvetica Neue", "UltraLight Italic", "HelveticaNeue-UltraLightItalic"},
        });
        (void)builder.add(*this, HostSlot::ui_bold_italic, {
            {"Helvetica Neue", "Bold Italic", "HelveticaNeue-BoldItalic"},
        });
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/LucidaGrande.ttc") {
        if (!builder.add(*this, HostSlot::ui_regular, {
                {"Lucida Grande", "Regular", "LucidaGrande"},
                {".Lucida Grande UI", "Regular", ".LucidaGrandeUI"},
            })) return nullptr;
        (void)builder.add(*this, HostSlot::ui_bold, {
            {"Lucida Grande", "Bold", "LucidaGrande-Bold"},
            {".Lucida Grande UI", "Bold", ".LucidaGrandeUI-Bold"},
        });
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Menlo.ttc") {
        if (!builder.add(*this, HostSlot::mono_regular, {{"Menlo", "Regular", "Menlo-Regular"}})) return nullptr;
        (void)builder.add(*this, HostSlot::mono_bold, {{"Menlo", "Bold", "Menlo-Bold"}});
        (void)builder.add(*this, HostSlot::mono_italic, {{"Menlo", "Italic", "Menlo-Italic"}});
        (void)builder.add(*this, HostSlot::mono_bold_italic, {{"Menlo", "Bold Italic", "Menlo-BoldItalic"}});
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Monaco.ttf") {
        if (!builder.add(*this, HostSlot::mono_regular, {{"Monaco", "Regular", "Monaco"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Courier.ttc") {
        if (!builder.add(*this, HostSlot::mono_regular, {{"Courier", "Regular", "Courier"}})) return nullptr;
        (void)builder.add(*this, HostSlot::mono_bold, {{"Courier", "Bold", "Courier-Bold"}});
        (void)builder.add(*this, HostSlot::mono_italic, {{"Courier", "Oblique", "Courier-Oblique"}});
        (void)builder.add(*this, HostSlot::mono_bold_italic, {{"Courier", "Bold Oblique", "Courier-BoldOblique"}});
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Times.ttc") {
        if (!builder.add(*this, HostSlot::serif_regular, {{"Times", "Roman", "Times-Roman"}})) return nullptr;
        (void)builder.add(*this, HostSlot::serif_bold, {{"Times", "Bold", "Times-Bold"}});
        (void)builder.add(*this, HostSlot::serif_italic, {{"Times", "Italic", "Times-Italic"}});
        (void)builder.add(*this, HostSlot::serif_bold_italic, {{"Times", "Bold Italic", "Times-BoldItalic"}});
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Arial.ttf" ||
        guest_path == "/System/Library/Fonts/Arial.ttf") {
        if (!builder.add(*this, HostSlot::arial_regular, {{"Arial", "Regular", "ArialMT"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Arial Bold.ttf" ||
        guest_path == "/System/Library/Fonts/Arial-Bold.ttf") {
        if (!builder.add(*this, HostSlot::arial_bold, {{"Arial", "Bold", "Arial-BoldMT"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Arial Italic.ttf") {
        if (!builder.add(*this, HostSlot::arial_italic, {{"Arial", "Italic", "Arial-ItalicMT"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Arial Bold Italic.ttf") {
        if (!builder.add(*this, HostSlot::arial_bold_italic, {{"Arial", "Bold Italic", "Arial-BoldItalicMT"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Times New Roman.ttf") {
        if (!builder.add(*this, HostSlot::serif_regular, {{"Times New Roman", "Regular", "TimesNewRomanPSMT"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Times New Roman Bold.ttf") {
        if (!builder.add(*this, HostSlot::serif_bold, {{"Times New Roman", "Bold", "TimesNewRomanPS-BoldMT"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Times New Roman Italic.ttf") {
        if (!builder.add(*this, HostSlot::serif_italic, {{"Times New Roman", "Italic", "TimesNewRomanPS-ItalicMT"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Times New Roman Bold Italic.ttf") {
        if (!builder.add(*this, HostSlot::serif_bold_italic, {{"Times New Roman", "Bold Italic", "TimesNewRomanPS-BoldItalicMT"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Courier New.ttf") {
        if (!builder.add(*this, HostSlot::mono_regular, {{"Courier New", "Regular", "CourierNewPSMT"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Courier New Bold.ttf") {
        if (!builder.add(*this, HostSlot::mono_bold, {{"Courier New", "Bold", "CourierNewPS-BoldMT"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Courier New Italic.ttf") {
        if (!builder.add(*this, HostSlot::mono_italic, {{"Courier New", "Italic", "CourierNewPS-ItalicMT"}})) return nullptr;
        return builder.finish();
    }
    if (guest_path == "/System/Library/Fonts/Supplemental/Courier New Bold Italic.ttf") {
        if (!builder.add(*this, HostSlot::mono_bold_italic, {{"Courier New", "Bold Italic", "CourierNewPS-BoldItalicMT"}})) return nullptr;
        return builder.finish();
    }
    return nullptr;
}

std::shared_ptr<const std::vector<std::byte>> HostFontBridge::get_virtual_font_bytes(
    std::string_view guest_path) const {
    if (!has_virtual_font(guest_path)) return nullptr;
    std::scoped_lock lock(mutex_);
    const std::string key(guest_path);
    if (const auto it = virtual_file_cache_.find(key); it != virtual_file_cache_.end()) {
        return it->second;
    }
    auto built = synthesize_locked(guest_path);
    virtual_file_cache_.emplace(key, built);
    return built;
}

} // namespace macosarm
