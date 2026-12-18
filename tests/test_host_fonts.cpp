#include "macosarm/host_fonts.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failures = 0;

void expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++g_failures;
    }
}

std::uint16_t be16(std::span<const std::byte> b, std::size_t off) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(b[off])) << 8U) |
        static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(b[off + 1U])));
}

std::uint32_t be32(std::span<const std::byte> b, std::size_t off) {
    return (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off])) << 24U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 1U])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 2U])) << 8U) |
           static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[off + 3U]));
}

void push_be16(std::vector<std::byte>& out, std::uint16_t v) {
    out.push_back(static_cast<std::byte>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<std::byte>(v & 0xFFU));
}

void push_be32(std::vector<std::byte>& out, std::uint32_t v) {
    out.push_back(static_cast<std::byte>((v >> 24U) & 0xFFU));
    out.push_back(static_cast<std::byte>((v >> 16U) & 0xFFU));
    out.push_back(static_cast<std::byte>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<std::byte>(v & 0xFFU));
}

std::uint32_t table_checksum(std::span<const std::byte> b) {
    std::uint32_t sum = 0U;
    std::size_t i = 0U;
    while (i + 4U <= b.size()) {
        sum += be32(b, i);
        i += 4U;
    }
    if (i < b.size()) {
        std::uint32_t tail = 0U;
        for (std::size_t j = 0U; i + j < b.size(); ++j) {
            tail |= static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[i + j])) << (24U - j * 8U);
        }
        sum += tail;
    }
    return sum;
}

std::vector<std::byte> make_minimal_sfnt(std::uint8_t glyf_marker, bool include_dsig_and_fvar) {
    struct Tbl {
        std::uint32_t tag;
        std::vector<std::byte> data;
    };
    std::vector<std::byte> head(54U, std::byte{0});
    head[12] = std::byte{0x5F};
    head[13] = std::byte{0x0F};
    head[14] = std::byte{0x3C};
    head[15] = std::byte{0xF5}; // SFNT magicNumber

    std::vector<std::byte> cmap(16U, std::byte{0});
    std::vector<std::byte> glyf(20U, static_cast<std::byte>(glyf_marker));
    std::vector<std::byte> orig_name(12U, std::byte{0x22});

    std::vector<Tbl> tbls = {
        {0x636D6170U, cmap}, // 'cmap'
        {0x676C7966U, glyf}, // 'glyf'
        {0x68656164U, head}, // 'head'
        {0x6E616D65U, orig_name}, // 'name'
    };
    if (include_dsig_and_fvar) {
        tbls.push_back({0x44534947U, std::vector<std::byte>(8U, std::byte{0xAA})}); // 'DSIG'
        tbls.push_back({0x66766172U, std::vector<std::byte>(16U, std::byte{0xBB})}); // 'fvar'
    }
    std::sort(tbls.begin(), tbls.end(), [](const Tbl& a, const Tbl& b) { return a.tag < b.tag; });

    std::vector<std::byte> out;
    push_be32(out, 0x00010000U);
    push_be16(out, static_cast<std::uint16_t>(tbls.size()));
    push_be16(out, 64U);
    push_be16(out, 2U);
    push_be16(out, static_cast<std::uint16_t>(tbls.size() * 16U - 64U));

    std::size_t off = 12U + tbls.size() * 16U;
    std::vector<std::byte> body;
    for (const auto& t : tbls) {
        push_be32(out, t.tag);
        push_be32(out, table_checksum(t.data));
        push_be32(out, static_cast<std::uint32_t>(off + body.size()));
        push_be32(out, static_cast<std::uint32_t>(t.data.size()));
        body.insert(body.end(), t.data.begin(), t.data.end());
        while ((body.size() % 4U) != 0U) body.push_back(std::byte{0});
    }
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::string extract_postscript_name_from_sfnt_at(std::span<const std::byte> data, std::size_t dir_off) {
    if (dir_off + 12U > data.size()) return {};
    const std::uint16_t num_tables = be16(data, dir_off + 4U);
    for (std::uint16_t i = 0U; i < num_tables; ++i) {
        const std::size_t rec = dir_off + 12U + static_cast<std::size_t>(i) * 16U;
        if (rec + 16U > data.size()) return {};
        if (be32(data, rec) != 0x6E616D65U) continue; // 'name'
        const std::uint32_t off = be32(data, rec + 8U);
        const std::uint32_t len = be32(data, rec + 12U);
        if (off + 6U > data.size() || off + len > data.size()) return {};
        const std::uint16_t count = be16(data, off + 2U);
        const std::uint16_t str_off = be16(data, off + 4U);
        for (std::uint16_t r = 0U; r < count; ++r) {
            const std::size_t roff = off + 6U + static_cast<std::size_t>(r) * 12U;
            if (roff + 12U > off + len) return {};
            const std::uint16_t plat = be16(data, roff);
            const std::uint16_t name_id = be16(data, roff + 6U);
            const std::uint16_t slen = be16(data, roff + 8U);
            const std::uint16_t soff = be16(data, roff + 10U);
            if (plat == 1U && name_id == 6U) {
                const std::size_t abs_off = off + str_off + soff;
                if (abs_off + slen > data.size()) return {};
                std::string s;
                s.reserve(slen);
                for (std::size_t k = 0U; k < slen; ++k) {
                    s.push_back(static_cast<char>(std::to_integer<unsigned char>(data[abs_off + k])));
                }
                return s;
            }
        }
    }
    return {};
}

bool sfnt_has_table(std::span<const std::byte> data, std::size_t dir_off, std::uint32_t wanted_tag,
                    std::uint32_t* out_offset = nullptr) {
    if (dir_off + 12U > data.size()) return false;
    const std::uint16_t num_tables = be16(data, dir_off + 4U);
    for (std::uint16_t i = 0U; i < num_tables; ++i) {
        const std::size_t rec = dir_off + 12U + static_cast<std::size_t>(i) * 16U;
        if (rec + 16U > data.size()) return false;
        if (be32(data, rec) == wanted_tag) {
            if (out_offset) *out_offset = be32(data, rec + 8U);
            return true;
        }
    }
    return false;
}

} // namespace

int main() {
    const auto regular_sfnt = make_minimal_sfnt(0x11U, true);
    const auto bold_sfnt = make_minimal_sfnt(0x22U, false);

    // 1. Single-face repackaging produces a valid SFNT, strips DSIG/fvar, and fixes checkSumAdjustment.
    {
        const auto single = macosarm::build_virtual_font_package({
            {regular_sfnt, {{"Arial", "Regular", "ArialMT"}}},
        });
        expect(single.has_value(), "single-face SFNT builds cleanly");
        if (single) {
            expect(be32(*single, 0U) == 0x00010000U, "single-face output uses TrueType SFNT header");
            expect(table_checksum(*single) == 0xB1B0AFBAU, "single-face head.checkSumAdjustment yields 0xB1B0AFBA");
            expect(extract_postscript_name_from_sfnt_at(*single, 0U) == "ArialMT",
                   "single-face name table carries requested PostScript name");
            expect(!sfnt_has_table(*single, 0U, 0x44534947U), "DSIG table is stripped on repackaging");
            expect(!sfnt_has_table(*single, 0U, 0x66766172U), "fvar table is stripped on repackaging");
            expect(sfnt_has_table(*single, 0U, 0x676C7966U), "glyf table is preserved");
        }
    }

    // 2. Multi-face repackaging emits a shared-table TrueType Collection ('ttcf').
    {
        const auto ttc = macosarm::build_virtual_font_package({
            {regular_sfnt, {
                {".AppleSystemUIFont", "Regular", ".SFNS-Regular"},
                {".AppleSystemUIFont", "Medium", ".SFNS-Medium"},
            }},
            {bold_sfnt, {
                {".AppleSystemUIFont", "Bold", ".SFNS-Bold"},
            }},
        });
        expect(ttc.has_value(), "multi-face TTC builds cleanly");
        if (ttc) {
            expect(be32(*ttc, 0U) == 0x74746366U, "multi-face output has 'ttcf' magic");
            expect(be32(*ttc, 4U) == 0x00010000U, "TTC version is 1.0");
            expect(be32(*ttc, 8U) == 3U, "TTC declares 3 faces");
            const std::uint32_t off0 = be32(*ttc, 12U);
            const std::uint32_t off1 = be32(*ttc, 16U);
            const std::uint32_t off2 = be32(*ttc, 20U);
            expect(extract_postscript_name_from_sfnt_at(*ttc, off0) == ".SFNS-Regular", "face 0 PS name");
            expect(extract_postscript_name_from_sfnt_at(*ttc, off1) == ".SFNS-Medium", "face 1 PS name");
            expect(extract_postscript_name_from_sfnt_at(*ttc, off2) == ".SFNS-Bold", "face 2 PS name");

            std::uint32_t glyf0 = 0U, glyf1 = 0U, glyf2 = 0U;
            expect(sfnt_has_table(*ttc, off0, 0x676C7966U, &glyf0) &&
                   sfnt_has_table(*ttc, off1, 0x676C7966U, &glyf1) &&
                   sfnt_has_table(*ttc, off2, 0x676C7966U, &glyf2),
                   "all TTC faces expose glyf table");
            expect(glyf0 == glyf1 && glyf0 != glyf2,
                   "faces in the same source group share glyf bytes while bold uses its own glyf table");
            expect(std::to_integer<std::uint8_t>((*ttc)[glyf0]) == 0x11U &&
                   std::to_integer<std::uint8_t>((*ttc)[glyf2]) == 0x22U,
                   "shared glyf payloads retain original source markers");

            // 3. Passing a TTC as input extracts face 0 cleanly.
            const auto from_ttc = macosarm::build_virtual_font_package({
                {*ttc, {{"Monaco", "Regular", "Monaco"}}},
            });
            expect(from_ttc.has_value() &&
                   extract_postscript_name_from_sfnt_at(*from_ttc, 0U) == "Monaco",
                   "TTC input face 0 repackages into standalone SFNT");
        }
    }

    // 4. Malformed inputs are rejected.
    {
        const std::array<std::byte, 8> junk{};
        expect(!macosarm::build_virtual_font_package({{junk, {{"Bad", "Regular", "Bad"}}}}).has_value(),
               "truncated SFNT input is rejected");
        expect(!macosarm::build_virtual_font_package({}).has_value(),
               "empty group list is rejected");
    }

    // 5. HostFontBridge lazily synthesizes and caches macOS system fonts from temporary host TTFs.
    {
        const auto tmp_dir = std::filesystem::temp_directory_path() / "macosarm_test_host_fonts";
        std::error_code ec;
        std::filesystem::create_directories(tmp_dir, ec);
        const auto reg_path = tmp_dir / "reg.ttf";
        const auto bold_path = tmp_dir / "bold.ttf";
        {
            std::ofstream out(reg_path, std::ios::binary);
            out.write(reinterpret_cast<const char*>(regular_sfnt.data()),
                      static_cast<std::streamsize>(regular_sfnt.size()));
        }
        {
            std::ofstream out(bold_path, std::ios::binary);
            out.write(reinterpret_cast<const char*>(bold_sfnt.data()),
                      static_cast<std::streamsize>(bold_sfnt.size()));
        }

        macosarm::HostFontBridge bridge;
        bridge.set_host_font_paths(reg_path, bold_path);
        expect(bridge.has_virtual_font("/System/Library/Fonts/SFNS.ttf"), "SFNS.ttf is advertised");
        expect(bridge.has_virtual_font("/System/Library/Fonts/Helvetica.ttc"), "Helvetica.ttc is advertised");
        expect(bridge.has_virtual_font("/System/Library/Fonts/Menlo.ttc"), "Menlo.ttc is advertised");
        expect(bridge.has_virtual_font("/System/Library/Fonts/Supplemental/Arial.ttf"), "Supplemental/Arial.ttf is advertised");
        expect(!bridge.has_virtual_font("/System/Library/Fonts/DoesNotExist.ttf"), "unknown font path is not advertised");

        const auto sfns1 = bridge.get_virtual_font_bytes("/System/Library/Fonts/SFNS.ttf");
        const auto sfns2 = bridge.get_virtual_font_bytes("/System/Library/Fonts/SFNS.ttf");
        expect(sfns1 != nullptr && sfns1 == sfns2, "SFNS.ttf is synthesized and cached by pointer identity");
        if (sfns1) {
            expect(be32(*sfns1, 0U) == 0x74746366U && be32(*sfns1, 8U) == 9U,
                   "SFNS.ttf TTC contains all 9 system UI font weights");
            expect(extract_postscript_name_from_sfnt_at(*sfns1, be32(*sfns1, 12U)) == ".SFNS-Regular",
                   "SFNS.ttf face 0 is .SFNS-Regular");
            expect(extract_postscript_name_from_sfnt_at(*sfns1, be32(*sfns1, 12U + 5U * 4U)) == ".SFNS-Bold",
                   "SFNS.ttf bold weight face is .SFNS-Bold");
        }

        const auto arial = bridge.get_virtual_font_bytes("/System/Library/Fonts/Supplemental/Arial.ttf");
        expect(arial != nullptr && be32(*arial, 0U) == 0x00010000U &&
               extract_postscript_name_from_sfnt_at(*arial, 0U) == "ArialMT",
               "Supplemental/Arial.ttf is a valid single-face ArialMT SFNT");

        const auto menlo = bridge.get_virtual_font_bytes("/System/Library/Fonts/Menlo.ttc");
        expect(menlo != nullptr && be32(*menlo, 0U) == 0x74746366U &&
               extract_postscript_name_from_sfnt_at(*menlo, be32(*menlo, 12U)) == "Menlo-Regular",
               "Menlo.ttc contains Menlo-Regular");

        std::filesystem::remove_all(tmp_dir, ec);
    }

    if (g_failures == 0) {
        std::cout << "test_host_fonts: all checks passed\n";
        return EXIT_SUCCESS;
    }
    return EXIT_FAILURE;
}
