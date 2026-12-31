#include "macosarm/msl_translator.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace macosarm {
namespace {

enum class ScalarType : std::uint8_t { f32, u32, i32 };

struct StructField {
    std::string name;
    ScalarType scalar_type{ScalarType::f32};
    std::uint32_t slot_offset{};
    std::uint32_t components{1U};
};

struct MslStructDef {
    std::string name;
    std::vector<StructField> fields;
    std::uint32_t total_slots{};
};

struct MslParam {
    std::string name;
    std::string base_type; // "float", "uint", "int", "float4", "float4x4", struct name, etc.
    bool is_device_ptr{};
    bool is_const{};
    bool is_constant_ref{};
    bool is_tid{};
    bool is_grid{};
    bool is_tex_read{};
    bool is_tex_write{};
    bool is_sampler{};
    bool is_stage_in{};
    std::uint32_t buffer_index{};
    std::uint32_t texture_index{};
    std::uint8_t lanes{1};
    std::uint8_t stride_words{1};
};

[[nodiscard]] bool is_ident_start(char c) noexcept {
    return std::isalpha(static_cast<unsigned char>(c)) || c == '_';
}

[[nodiscard]] bool is_ident_char(char c) noexcept {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

[[nodiscard]] std::string trim(std::string_view s) {
    std::size_t a = 0U, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1U]))) --b;
    return std::string(s.substr(a, b - a));
}

[[nodiscard]] std::size_t find_matching(
    std::string_view s, std::size_t open_pos, char open_ch, char close_ch) noexcept {
    int depth = 0;
    for (std::size_t i = open_pos; i < s.size(); ++i) {
        if (s[i] == '/' && i + 1U < s.size() && s[i + 1U] == '/') {
            while (i < s.size() && s[i] != '\n') ++i;
            continue;
        }
        if (s[i] == '/' && i + 1U < s.size() && s[i + 1U] == '*') {
            i += 2U;
            while (i + 1U < s.size() && !(s[i] == '*' && s[i + 1U] == '/')) ++i;
            ++i;
            continue;
        }
        if (s[i] == open_ch) ++depth;
        else if (s[i] == close_ch) {
            if (--depth == 0) return i;
        }
    }
    return std::string_view::npos;
}

[[nodiscard]] std::unordered_map<std::string, MslStructDef> parse_structs(std::string_view src) {
    std::unordered_map<std::string, MslStructDef> out;
    std::size_t pos = 0U;
    while (pos < src.size()) {
        const auto kw = src.find("struct", pos);
        if (kw == std::string_view::npos) break;
        const bool left_ok = (kw == 0U || !is_ident_char(src[kw - 1U]));
        const std::size_t after = kw + 6U;
        const bool right_ok = (after < src.size() && std::isspace(static_cast<unsigned char>(src[after])));
        if (!left_ok || !right_ok) { pos = after; continue; }
        std::size_t p = after;
        while (p < src.size() && std::isspace(static_cast<unsigned char>(src[p]))) ++p;
        const std::size_t name_st = p;
        while (p < src.size() && is_ident_char(src[p])) ++p;
        if (p == name_st) { pos = p; continue; }
        const std::string sname(src.substr(name_st, p - name_st));
        while (p < src.size() && std::isspace(static_cast<unsigned char>(src[p]))) ++p;
        if (p >= src.size() || src[p] != '{') { pos = p; continue; }
        const auto close_b = find_matching(src, p, '{', '}');
        if (close_b == std::string_view::npos) break;

        MslStructDef def{};
        def.name = sname;
        const std::string_view body = src.substr(p + 1U, close_b - p - 1U);
        std::size_t fpos = 0U;
        while (fpos < body.size()) {
            const auto semi = body.find(';', fpos);
            if (semi == std::string_view::npos) break;
            std::string decl = trim(body.substr(fpos, semi - fpos));
            fpos = semi + 1U;
            if (decl.empty()) continue;
            while (true) {
                const auto a = decl.find("[[");
                if (a == std::string::npos) break;
                const auto b = decl.find("]]", a + 2U);
                if (b == std::string::npos) break;
                decl.erase(a, b + 2U - a);
            }
            decl = trim(decl);
            if (decl.empty()) continue;
            std::size_t t_end = 0U;
            while (t_end < decl.size() && !std::isspace(static_cast<unsigned char>(decl[t_end]))) ++t_end;
            const std::string ftype = decl.substr(0U, t_end);
            const std::string fname = trim(decl.substr(t_end));
            if (fname.empty() || !is_ident_start(fname[0])) continue;
            StructField sf{};
            sf.name = fname;
            sf.slot_offset = def.total_slots;
            if (ftype == "uint" || ftype == "uint32_t") { sf.scalar_type = ScalarType::u32; sf.components = 1U; }
            else if (ftype == "int" || ftype == "int32_t") { sf.scalar_type = ScalarType::i32; sf.components = 1U; }
            else if (ftype == "float" || ftype == "half") { sf.scalar_type = ScalarType::f32; sf.components = 1U; }
            else if (ftype == "float2" || ftype == "half2") { sf.scalar_type = ScalarType::f32; sf.components = 2U; }
            else if (ftype == "float3" || ftype == "half3") { sf.scalar_type = ScalarType::f32; sf.components = 3U; }
            else if (ftype == "float4" || ftype == "half4") { sf.scalar_type = ScalarType::f32; sf.components = 4U; }
            else if (ftype == "uint2") { sf.scalar_type = ScalarType::u32; sf.components = 2U; }
            else if (ftype == "uint4") { sf.scalar_type = ScalarType::u32; sf.components = 4U; }
            else { continue; }
            def.total_slots += sf.components;
            def.fields.push_back(std::move(sf));
        }
        if (!def.fields.empty()) out.emplace(sname, std::move(def));
        pos = close_b + 1U;
    }
    return out;
}

[[nodiscard]] bool extract_function(
    std::string_view src,
    std::string_view entry_name,
    std::string& out_return_type,
    std::string& out_params,
    std::string& out_body) {
    std::size_t pos = 0U;
    while (pos < src.size()) {
        const auto found = src.find(entry_name, pos);
        if (found == std::string_view::npos) return false;
        const bool left_ok = (found == 0U || !is_ident_char(src[found - 1U]));
        const std::size_t after = found + entry_name.size();
        const bool right_ok = (after < src.size() && !is_ident_char(src[after]));
        if (left_ok && right_ok) {
            std::size_t p = after;
            while (p < src.size() && std::isspace(static_cast<unsigned char>(src[p]))) ++p;
            if (p < src.size() && src[p] == '(') {
                const auto close_paren = find_matching(src, p, '(', ')');
                if (close_paren != std::string_view::npos) {
                    std::size_t b = close_paren + 1U;
                    while (b < src.size() && std::isspace(static_cast<unsigned char>(src[b]))) ++b;
                    if (b < src.size() && src[b] == '{') {
                        const auto close_brace = find_matching(src, b, '{', '}');
                        if (close_brace != std::string_view::npos) {
                            // Extract identifier immediately before entry_name as return type.
                            std::size_t re = found;
                            while (re > 0U && std::isspace(static_cast<unsigned char>(src[re - 1U]))) --re;
                            std::size_t rs = re;
                            while (rs > 0U && is_ident_char(src[rs - 1U])) --rs;
                            out_return_type = std::string(src.substr(rs, re - rs));
                            out_params = std::string(src.substr(p + 1U, close_paren - p - 1U));
                            out_body = std::string(src.substr(b + 1U, close_brace - b - 1U));
                            return true;
                        }
                    }
                }
            }
        }
        pos = after;
    }
    return false;
}

[[nodiscard]] std::vector<MslParam> parse_params(std::string_view param_list) {
    std::vector<MslParam> out;
    std::size_t start = 0U;
    int bracket = 0;
    int angle = 0;
    for (std::size_t i = 0U; i <= param_list.size(); ++i) {
        if (i < param_list.size()) {
            if (param_list[i] == '[' || param_list[i] == '(') ++bracket;
            else if (param_list[i] == ']' || param_list[i] == ')') --bracket;
            else if (param_list[i] == '<') ++angle;
            else if (param_list[i] == '>') --angle;
        }
        if (i == param_list.size() || (param_list[i] == ',' && bracket == 0 && angle == 0)) {
            std::string seg = trim(param_list.substr(start, i - start));
            start = i + 1U;
            if (seg.empty()) continue;

            MslParam p{};
            if (seg.find("[[thread_position_in_grid]]") != std::string::npos) {
                p.is_tid = true;
            } else if (seg.find("[[threads_per_grid]]") != std::string::npos) {
                p.is_grid = true;
            } else if (seg.find("[[stage_in]]") != std::string::npos) {
                p.is_stage_in = true;
            }
            if (const auto bpos = seg.find("[[buffer("); bpos != std::string::npos) {
                p.buffer_index = static_cast<std::uint32_t>(std::strtoul(seg.c_str() + bpos + 9U, nullptr, 10));
            }
            if (const auto tpos = seg.find("[[texture("); tpos != std::string::npos) {
                p.texture_index = static_cast<std::uint32_t>(std::strtoul(seg.c_str() + tpos + 10U, nullptr, 10));
            }
            if (seg.find("texture2d<") != std::string::npos) {
                if (seg.find("access::write") != std::string::npos ||
                    seg.find("access::read_write") != std::string::npos) {
                    p.is_tex_write = true;
                } else {
                    p.is_tex_read = true;
                }
            }
            if (seg.find("device") != std::string::npos && seg.find('*') != std::string::npos) {
                p.is_device_ptr = true;
            }
            if (seg.find("const ") != std::string::npos || seg.find("const\t") != std::string::npos) {
                p.is_const = true;
            }
            if (seg.find("constant ") != std::string::npos && !p.is_device_ptr) {
                p.is_constant_ref = true;
            }

            std::string head = seg;
            if (const auto attr = head.find("[["); attr != std::string::npos) {
                head = trim(head.substr(0U, attr));
            }
            std::size_t end = head.size();
            while (end > 0U && std::isspace(static_cast<unsigned char>(head[end - 1U]))) --end;
            std::size_t id_start = end;
            while (id_start > 0U && is_ident_char(head[id_start - 1U])) --id_start;
            p.name = head.substr(id_start, end - id_start);

            std::string type_part = trim(head.substr(0U, id_start));
            while (!type_part.empty() &&
                   (type_part.back() == '*' || type_part.back() == '&' ||
                    std::isspace(static_cast<unsigned char>(type_part.back())))) {
                type_part.pop_back();
            }
            if (p.is_tex_read || p.is_tex_write) {
                p.base_type = "texture2d";
            } else {
                std::size_t te = type_part.size();
                while (te > 0U && std::isspace(static_cast<unsigned char>(type_part[te - 1U]))) --te;
                std::size_t ts = te;
                while (ts > 0U && is_ident_char(type_part[ts - 1U])) --ts;
                p.base_type = type_part.substr(ts, te - ts);
                if (p.is_device_ptr) {
                    if (p.base_type == "float2") p.lanes = p.stride_words = 2;
                    if (p.base_type == "packed_float3") p.lanes = p.stride_words = 3;
                    if (p.base_type == "float3") { p.lanes = 3; p.stride_words = 4; }
                    if (p.base_type == "float4") p.lanes = p.stride_words = 4;
                }
                if (p.base_type == "sampler") p.is_sampler = true;
                else if (p.base_type == "half") p.base_type = "float";
                else if (p.base_type == "half2") p.base_type = "float2";
                else if (p.base_type == "half3") p.base_type = "float3";
                else if (p.base_type == "half4") p.base_type = "float4";
                else if (p.base_type.empty()) p.base_type = "float";
            }
            if (!p.name.empty()) out.push_back(std::move(p));
        }
    }
    return out;
}

// ---------- Multi-Character MSL Tokenizer ----------
struct Tok {
    enum class Kind { eof, ident, number, sym };
    Kind kind{Kind::eof};
    std::string text;
};

[[nodiscard]] std::vector<Tok> tokenize(std::string_view s) {
    std::vector<Tok> out;
    std::size_t i = 0U;
    while (i < s.size()) {
        if (std::isspace(static_cast<unsigned char>(s[i]))) { ++i; continue; }
        if (i + 1U < s.size() && s[i] == '/' && s[i + 1U] == '/') {
            while (i < s.size() && s[i] != '\n') ++i;
            continue;
        }
        if (i + 1U < s.size() && s[i] == '/' && s[i + 1U] == '*') {
            i += 2U;
            while (i + 1U < s.size() && !(s[i] == '*' && s[i + 1U] == '/')) ++i;
            i = std::min(s.size(), i + 2U);
            continue;
        }
        if (is_ident_start(s[i])) {
            const std::size_t st = i;
            while (i < s.size() && is_ident_char(s[i])) ++i;
            out.push_back({Tok::Kind::ident, std::string(s.substr(st, i - st))});
        } else if (std::isdigit(static_cast<unsigned char>(s[i])) ||
                   (s[i] == '.' && i + 1U < s.size() && std::isdigit(static_cast<unsigned char>(s[i + 1U])))) {
            const std::size_t st = i;
            if (s[i] == '0' && i + 1U < s.size() && (s[i + 1U] == 'x' || s[i + 1U] == 'X')) {
                i += 2U;
                while (i < s.size() && std::isxdigit(static_cast<unsigned char>(s[i]))) ++i;
                while (i < s.size() && (s[i] == 'u' || s[i] == 'U')) ++i;
            } else {
                while (i < s.size() && (std::isdigit(static_cast<unsigned char>(s[i])) || s[i] == '.')) ++i;
                if (i < s.size() && (s[i] == 'e' || s[i] == 'E')) {
                    ++i;
                    if (i < s.size() && (s[i] == '+' || s[i] == '-')) ++i;
                    while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i]))) ++i;
                }
                while (i < s.size() && (s[i] == 'f' || s[i] == 'F' || s[i] == 'u' || s[i] == 'U' || s[i] == 'h')) ++i;
            }
            out.push_back({Tok::Kind::number, std::string(s.substr(st, i - st))});
        } else {
            if (i + 1U < s.size()) {
                const std::string_view two = s.substr(i, 2U);
                if (two == "<=" || two == ">=" || two == "==" || two == "!=" ||
                    two == "&&" || two == "||" || two == "<<" || two == ">>" ||
                    two == "+=" || two == "-=" || two == "*=" || two == "/=" ||
                    two == "++" || two == "--") {
                    out.push_back({Tok::Kind::sym, std::string(two)});
                    i += 2U;
                    continue;
                }
            }
            out.push_back({Tok::Kind::sym, std::string(1U, s[i++])});
        }
    }
    out.push_back({Tok::Kind::eof, {}});
    return out;
}

struct UniformBinding {
    std::uint32_t slot{};
    ScalarType scalar_type{ScalarType::f32};
};

struct UniformLayout {
    std::unordered_map<std::string, UniformBinding> scalars;
    std::unordered_map<std::string, UniformBinding> struct_fields;
    std::uint32_t total_slots{};
};

[[nodiscard]] UniformLayout build_uniform_layout(
    const std::vector<MslParam>& params,
    const std::unordered_map<std::string, MslStructDef>& structs) {
    UniformLayout layout{};
    for (const auto& p : params) {
        if (!p.is_constant_ref) continue;
        if (const auto sit = structs.find(p.base_type); sit != structs.end()) {
            const std::uint32_t base = layout.total_slots;
            for (const auto& f : sit->second.fields) {
                if (base + f.slot_offset < 16U) {
                    layout.struct_fields[p.name + "." + f.name] = {base + f.slot_offset, f.scalar_type};
                }
            }
            layout.total_slots += sit->second.total_slots;
        } else if (layout.total_slots < 16U) {
            ScalarType st = ScalarType::f32;
            if (p.base_type == "uint" || p.base_type == "uint32_t") st = ScalarType::u32;
            else if (p.base_type == "int" || p.base_type == "int32_t") st = ScalarType::i32;
            layout.scalars[p.name] = {layout.total_slots++, st};
        }
    }
    return layout;
}

[[nodiscard]] std::string hlsl_uniform_expr(const UniformBinding& b) {
    static constexpr char kSwiz[4] = {'x', 'y', 'z', 'w'};
    const std::string raw = "_u[" + std::to_string(b.slot / 4U) + "]." + kSwiz[b.slot % 4U];
    if (b.scalar_type == ScalarType::u32) return "asuint(" + raw + ")";
    if (b.scalar_type == ScalarType::i32) return "asint(" + raw + ")";
    return raw;
}

struct GraphicsHlslContext {
    GpuShaderStage stage{GpuShaderStage::compute};
    std::unordered_set<std::string> sample_texs;
    std::unordered_set<std::string> stage_in_structs;
    std::string mvp_param;
    bool explicit_mvp{};
    bool returns_struct{};
    std::string vs_out_struct_type;
    std::unordered_set<std::string> vs_out_vars;
    std::unordered_map<std::string, std::string> direct_aliases;
    std::unordered_set<std::string> padded_float3_buffers;
};

[[nodiscard]] std::string map_graphics_field(std::string_view f) {
    if (f == "position") return "pos";
    if (f == "color") return "col";
    if (f == "texcoord" || f == "texCoord") return "uv";
    return std::string(f);
}

// Unified token-aware MSL -> HLSL 5.0 body translator (compute, vertex, & fragment).
[[nodiscard]] std::string lower_msl_tokens_to_hlsl(
    const std::vector<Tok>& toks,
    std::size_t begin,
    std::size_t end,
    const UniformLayout& uniforms,
    const std::unordered_map<std::string, std::uint32_t>& read_texs,
    const std::unordered_map<std::string, std::uint32_t>& write_texs,
    const GraphicsHlslContext& gfx = {}) {
    auto find_close_paren = [&](std::size_t open_idx) -> std::size_t {
        int depth = 0;
        for (std::size_t k = open_idx; k < end; ++k) {
            if (toks[k].text == "(") ++depth;
            else if (toks[k].text == ")") {
                if (--depth == 0) return k;
            }
        }
        return end;
    };

    std::ostringstream out;
    bool prev_alnum = false;
    for (std::size_t i = begin; i < end; ++i) {
        const auto& t = toks[i];
        if (t.kind == Tok::Kind::eof) break;

        // A Metal device float3 has 16-byte stride. Keep the fourth word
        // outside the value being loaded or assigned, including compound stores.
        if (i + 1 < end && toks[i + 1].text == "[" && gfx.padded_float3_buffers.contains(t.text)) {
            std::size_t close = i + 2;
            unsigned depth = 1;
            for (; close < end; ++close) {
                if (toks[close].text == "[") ++depth;
                if (toks[close].text == "]" && --depth == 0) break;
            }
            if (close == end) return {};
            if (prev_alnum) out << ' ';
            out << t.text << '[' << lower_msl_tokens_to_hlsl(toks, i + 2, close, uniforms, read_texs, write_texs, gfx)
                << "].value";
            i = close;
            prev_alnum = true;
            continue;
        }

        // Vertex shader return rewriting
        if (gfx.stage == GpuShaderStage::vertex && t.kind == Tok::Kind::ident && t.text == "return") {
            std::size_t semi = i + 1U;
            while (semi < end && toks[semi].text != ";") ++semi;
            const std::string expr = lower_msl_tokens_to_hlsl(
                toks, i + 1U, semi, uniforms, read_texs, write_texs, gfx);
            if (prev_alnum) out << ' ';
            if (gfx.returns_struct) {
                if (!gfx.explicit_mvp) {
                    out << "{ VSOut _vr = " << expr << "; _vr.pos = mul(_mvp, _vr.pos); return _vr; }";
                } else {
                    out << "return " << expr << ";";
                }
            } else {
                out << "{ VSOut _vr; ";
                if (gfx.explicit_mvp) out << "_vr.pos = (float4)(" << expr << "); ";
                else out << "_vr.pos = mul(_mvp, (float4)(" << expr << ")); ";
                out << "_vr.col = input.col; _vr.uv = input.uv; return _vr; }";
            }
            i = semi;
            prev_alnum = false;
            continue;
        }

        // Fragment shader return rewriting (casts scalar `return 0;` cleanly to float4)
        if (gfx.stage == GpuShaderStage::fragment && t.kind == Tok::Kind::ident && t.text == "return") {
            std::size_t semi = i + 1U;
            while (semi < end && toks[semi].text != ";") ++semi;
            const std::string expr = lower_msl_tokens_to_hlsl(
                toks, i + 1U, semi, uniforms, read_texs, write_texs, gfx);
            if (prev_alnum) out << ' ';
            out << "return (float4)(" << expr << ");";
            i = semi;
            prev_alnum = false;
            continue;
        }

        // Vertex shader matrix multiply: mvp * <rhs> -> mul(_mvp, <rhs>)
        if (gfx.stage == GpuShaderStage::vertex && !gfx.mvp_param.empty() &&
            t.kind == Tok::Kind::ident && t.text == gfx.mvp_param &&
            i + 2U < end && toks[i + 1U].text == "*") {
            std::size_t rhs_start = i + 2U;
            std::size_t rhs_end = rhs_start;
            if (rhs_start < end && toks[rhs_start].text == "(") {
                rhs_end = std::min(end, find_close_paren(rhs_start) + 1U);
            } else if (rhs_start < end) {
                rhs_end = rhs_start + 1U;
                while (rhs_end < end) {
                    if (toks[rhs_end].text == "(") {
                        rhs_end = std::min(end, find_close_paren(rhs_end) + 1U);
                    } else if (toks[rhs_end].text == "." && rhs_end + 1U < end) {
                        rhs_end += 2U;
                    } else {
                        break;
                    }
                }
            }
            const std::string rhs = lower_msl_tokens_to_hlsl(
                toks, rhs_start, rhs_end, uniforms, read_texs, write_texs, gfx);
            if (prev_alnum) out << ' ';
            out << "mul(_mvp, " << rhs << ")";
            i = rhs_end - 1U;
            prev_alnum = false;
            continue;
        }

        // Fragment shader texture sample: tex.sample(samp, uv_expr) -> _tex0.Sample(_samp0, uv_expr)
        if (t.kind == Tok::Kind::ident && gfx.sample_texs.count(t.text) &&
            i + 3U < end && toks[i + 1U].text == "." && toks[i + 2U].text == "sample" && toks[i + 3U].text == "(") {
            const std::size_t close_p = find_close_paren(i + 3U);
            int depth = 0;
            std::size_t comma = end;
            for (std::size_t k = i + 4U; k < close_p; ++k) {
                if (toks[k].text == "(") ++depth;
                else if (toks[k].text == ")") --depth;
                else if (toks[k].text == "," && depth == 0) { comma = k; break; }
            }
            if (comma < close_p) {
                const std::string uv = lower_msl_tokens_to_hlsl(
                    toks, comma + 1U, close_p, uniforms, read_texs, write_texs, gfx);
                if (prev_alnum) out << ' ';
                out << "_tex0.Sample(_samp0, " << uv << ")";
                i = close_p;
                prev_alnum = false;
                continue;
            }
        }

        // Compute tex.read(coord) -> tex.Load(int3(int2(coord), 0))
        if (t.kind == Tok::Kind::ident && read_texs.count(t.text) &&
            i + 3U < end && toks[i + 1U].text == "." && toks[i + 2U].text == "read" && toks[i + 3U].text == "(") {
            const std::size_t close_p = find_close_paren(i + 3U);
            const std::string coord = lower_msl_tokens_to_hlsl(
                toks, i + 4U, close_p, uniforms, read_texs, write_texs, gfx);
            if (prev_alnum) out << ' ';
            out << t.text << ".Load(int3(int2(" << coord << "), 0))";
            i = close_p;
            prev_alnum = false;
            continue;
        }

        // Compute tex.write(val, coord) -> tex[uint2(coord)] = (val)
        if (t.kind == Tok::Kind::ident && write_texs.count(t.text) &&
            i + 3U < end && toks[i + 1U].text == "." && toks[i + 2U].text == "write" && toks[i + 3U].text == "(") {
            const std::size_t close_p = find_close_paren(i + 3U);
            int depth = 0;
            std::size_t comma = end;
            for (std::size_t k = i + 4U; k < close_p; ++k) {
                if (toks[k].text == "(") ++depth;
                else if (toks[k].text == ")") --depth;
                else if (toks[k].text == "," && depth == 0) { comma = k; break; }
            }
            if (comma < close_p) {
                const std::string val = lower_msl_tokens_to_hlsl(
                    toks, i + 4U, comma, uniforms, read_texs, write_texs, gfx);
                const std::string coord = lower_msl_tokens_to_hlsl(
                    toks, comma + 1U, close_p, uniforms, read_texs, write_texs, gfx);
                if (prev_alnum) out << ' ';
                out << t.text << "[uint2(" << coord << ")] = (" << val << ")";
                i = close_p;
                prev_alnum = false;
                continue;
            }
        }

        // Stage-in struct field access: in.color -> input.col, in.uv -> input.uv
        if (t.kind == Tok::Kind::ident && gfx.stage_in_structs.count(t.text) &&
            i + 2U < end && toks[i + 1U].text == "." && toks[i + 2U].kind == Tok::Kind::ident) {
            if (prev_alnum) out << ' ';
            out << "input." << map_graphics_field(toks[i + 2U].text);
            i += 2U;
            prev_alnum = true;
            continue;
        }

        // Vertex output struct declaration: `VSOut o;` -> `VSOut o; o.pos = input.pos; o.col = input.col; o.uv = input.uv;`
        if (gfx.stage == GpuShaderStage::vertex && !gfx.vs_out_struct_type.empty() &&
            t.kind == Tok::Kind::ident && t.text == gfx.vs_out_struct_type &&
            i + 2U < end && toks[i + 1U].kind == Tok::Kind::ident && toks[i + 2U].text == ";") {
            const std::string vname = toks[i + 1U].text;
            if (prev_alnum) out << ' ';
            out << "VSOut " << vname << "; " << vname << ".pos = input.pos; "
                << vname << ".col = input.col; " << vname << ".uv = input.uv;";
            i += 2U;
            prev_alnum = false;
            continue;
        }

        // Vertex output struct field alias: out.position -> out.pos, out.color -> out.col
        if (gfx.stage == GpuShaderStage::vertex && t.kind == Tok::Kind::ident && gfx.vs_out_vars.count(t.text) &&
            i + 2U < end && toks[i + 1U].text == "." && toks[i + 2U].kind == Tok::Kind::ident) {
            if (prev_alnum) out << ' ';
            out << t.text << "." << map_graphics_field(toks[i + 2U].text);
            i += 2U;
            prev_alnum = true;
            continue;
        }

        // Compute uniform struct field access: params.field
        if (t.kind == Tok::Kind::ident && i + 2U < end && toks[i + 1U].text == "." && toks[i + 2U].kind == Tok::Kind::ident) {
            const std::string key = t.text + "." + toks[i + 2U].text;
            if (const auto fit = uniforms.struct_fields.find(key); fit != uniforms.struct_fields.end()) {
                if (prev_alnum) out << ' ';
                out << hlsl_uniform_expr(fit->second);
                i += 2U;
                prev_alnum = true;
                continue;
            }
        }

        // Single-argument MSL vector broadcast constructor: float3(x) -> ((float3)(x))
        // (HLSL 5.0 rejects 1-arg vector constructors like float3(s), requiring a cast).
        if (t.kind == Tok::Kind::ident && (i == begin || toks[i - 1U].text != ".") &&
            i + 1U < end && toks[i + 1U].text == "(") {
            std::string hlsl_vec;
            if (t.text == "float2" || t.text == "half2") hlsl_vec = "float2";
            else if (t.text == "float3" || t.text == "half3") hlsl_vec = "float3";
            else if (t.text == "float4" || t.text == "half4") hlsl_vec = "float4";
            else if (t.text == "uint2") hlsl_vec = "uint2";
            else if (t.text == "uint3") hlsl_vec = "uint3";
            else if (t.text == "uint4") hlsl_vec = "uint4";
            else if (t.text == "int2") hlsl_vec = "int2";
            else if (t.text == "int3") hlsl_vec = "int3";
            else if (t.text == "int4") hlsl_vec = "int4";
            if (!hlsl_vec.empty()) {
                const std::size_t close_p = find_close_paren(i + 1U);
                int depth = 0;
                bool has_comma = false;
                for (std::size_t k = i + 2U; k < close_p; ++k) {
                    if (toks[k].text == "(") ++depth;
                    else if (toks[k].text == ")") --depth;
                    else if (toks[k].text == "," && depth == 0) { has_comma = true; break; }
                }
                if (!has_comma && close_p < end) {
                    const std::string inner = lower_msl_tokens_to_hlsl(
                        toks, i + 2U, close_p, uniforms, read_texs, write_texs, gfx);
                    if (prev_alnum) out << ' ';
                    out << "((" << hlsl_vec << ")(" << inner << "))";
                    i = close_p;
                    prev_alnum = false;
                    continue;
                }
            }
        }

        // Direct parameter alias (graphics stage) or scalar uniform (compute stage)
        if (t.kind == Tok::Kind::ident && (i == begin || toks[i - 1U].text != ".")) {
            if (const auto ait = gfx.direct_aliases.find(t.text); ait != gfx.direct_aliases.end()) {
                if (prev_alnum) out << ' ';
                out << ait->second;
                prev_alnum = true;
                continue;
            }
            if (gfx.stage == GpuShaderStage::compute) {
                if (const auto sit = uniforms.scalars.find(t.text); sit != uniforms.scalars.end()) {
                    if (prev_alnum) out << ' ';
                    out << hlsl_uniform_expr(sit->second);
                    prev_alnum = true;
                    continue;
                }
            }
        }

        std::string text = t.text;
        if (t.kind == Tok::Kind::ident && (i == begin || toks[i - 1U].text != ".")) {
            if (text == "fma") text = "mad";
            else if (text == "fract") text = "frac";
            else if (text == "mix") text = "lerp";
            else if (text == "fabs") text = "abs";
            else if (text == "half") text = "float";
            else if (text == "half2") text = "float2";
            else if (text == "half3") text = "float3";
            else if (text == "half4") text = "float4";
            else if (gfx.stage == GpuShaderStage::vertex && !gfx.vs_out_struct_type.empty() &&
                     text == gfx.vs_out_struct_type) {
                text = "VSOut";
            }
        }
        const bool cur_alnum = (t.kind == Tok::Kind::ident || t.kind == Tok::Kind::number);
        if (prev_alnum && cur_alnum) out << ' ';
        out << text;
        prev_alnum = cur_alnum;
    }
    return out.str();
}

// ---------- Structured Portable MSL Compiler -> GpuIrInstruction (Compute, Vertex, Fragment) ----------
class MslIrCompiler {
public:
    enum class ValKind : std::uint8_t { f32, u32, i32, vec2, vec3, vec4, uvec2, mat4, vs_out };

    struct Val {
        ValKind kind{ValKind::f32};
        std::uint8_t reg{}; // vec2/3/4: f[reg..reg+N-1]; uvec2: r[reg..reg+1]; mat4: buf slot
    };

    struct VsOutRegs {
        std::uint8_t pos_reg{}; // vec4
        std::uint8_t col_reg{}; // vec4
        std::uint8_t uv_reg{};  // vec2
    };

    struct BufInfo {
        std::uint8_t slot{};
        ScalarType scalar_type{ScalarType::f32};
        std::uint8_t lanes{1};
        std::uint8_t stride_words{1};
        bool read_only{};
    };

    struct LoopCtx {
        std::vector<std::size_t> break_jmps;
        std::vector<std::size_t> continue_jmps;
    };

    MslIrCompiler(
        GpuShaderStage stage,
        const std::vector<MslParam>& params,
        const UniformLayout& uniforms,
        std::string return_type,
        bool explicit_mvp,
        std::vector<Tok> toks)
        : stage_(stage), uniforms_(uniforms), return_type_(std::move(return_type)),
          explicit_mvp_(explicit_mvp), toks_(std::move(toks)) {
        if (stage_ == GpuShaderStage::compute) {
            ir_.push_back({GpuIrOp::get_tid_x, 0, 0, 0, 0});
            ir_.push_back({GpuIrOp::get_tid_y, 1, 0, 0, 0});
            ir_.push_back({GpuIrOp::get_tid_z, 2, 0, 0, 0});
            ir_.push_back({GpuIrOp::get_grid_x, 3, 0, 0, 0});
            ir_.push_back({GpuIrOp::get_grid_y, 4, 0, 0, 0});
            ir_.push_back({GpuIrOp::get_grid_z, 5, 0, 0, 0});

            for (const auto& p : params) {
                if (p.is_tid) {
                    tid_name_ = p.name;
                    tid_is_vec_ = (p.base_type == "uint2" || p.base_type == "uint3");
                } else if (p.is_grid) {
                    grid_name_ = p.name;
                    grid_is_vec_ = (p.base_type == "uint2" || p.base_type == "uint3");
                } else if (p.is_device_ptr && p.buffer_index < 8U) {
                    ScalarType st = ScalarType::f32;
                    if (p.base_type == "uint" || p.base_type == "uint32_t") st = ScalarType::u32;
                    else if (p.base_type == "int" || p.base_type == "int32_t") st = ScalarType::i32;
                    buf_slots_[p.name] = {static_cast<std::uint8_t>(p.buffer_index), st, p.lanes, p.stride_words, p.is_const};
                } else if (p.is_tex_read && p.texture_index < 4U) {
                    read_tex_slots_[p.name] = static_cast<std::uint8_t>(p.texture_index & 3U);
                } else if (p.is_tex_write && p.texture_index < 4U) {
                    write_tex_slots_[p.name] = static_cast<std::uint8_t>(p.texture_index & 3U);
                }
            }
        } else if (stage_ == GpuShaderStage::vertex) {
            // HostGpuDevice vertex IR slots: 0=in_pos(4), 1=in_col(4), 2=in_uv(2), 3=mvp(16), 4=out_pos(4), 5=out_col(4), 6=out_uv(2)
            in_pos_reg_ = load_vec_from_slot(0U, 4U);
            in_col_reg_ = load_vec_from_slot(1U, 4U);
            in_uv_reg_ = load_vec_from_slot(2U, 2U);
            if (!return_type_.empty() && return_type_ != "float4" && return_type_ != "half4" && return_type_ != "void") {
                vs_out_struct_type_ = return_type_;
            }
            for (const auto& p : params) {
                if (p.is_stage_in || (p.base_type != "float4" && p.base_type != "float2" &&
                                      p.base_type != "float4x4" && !p.is_constant_ref && !p.is_device_ptr)) {
                    stage_in_names_.insert(p.name);
                } else if (p.base_type == "float4x4" || p.name == "mvp") {
                    local_vars_[p.name] = {ValKind::mat4, 3U};
                } else if (p.name == "pos" || p.name == "position") {
                    local_vars_[p.name] = {ValKind::vec4, in_pos_reg_};
                } else if (p.name == "col" || p.name == "color") {
                    local_vars_[p.name] = {ValKind::vec4, in_col_reg_};
                } else if (p.name == "uv" || p.name == "texcoord" || p.base_type == "float2") {
                    local_vars_[p.name] = {ValKind::vec2, in_uv_reg_};
                }
            }
        } else if (stage_ == GpuShaderStage::fragment) {
            // HostGpuDevice fragment IR slots: 0=in_col(4), 1=in_uv(2), 2=tint(4), 3=out_col(4)
            in_col_reg_ = load_vec_from_slot(0U, 4U);
            in_uv_reg_ = load_vec_from_slot(1U, 2U);
            in_tint_reg_ = load_vec_from_slot(2U, 4U);
            for (const auto& p : params) {
                if (p.is_tex_read) {
                    sample_tex_names_.insert(p.name);
                } else if (p.is_sampler) {
                    // sampler parameter accepted silently
                } else if (p.is_stage_in || (p.base_type != "float4" && p.base_type != "float2" &&
                                             p.base_type != "float3" && p.base_type != "float" && !p.is_constant_ref)) {
                    stage_in_names_.insert(p.name);
                } else if (p.is_constant_ref || p.name == "tint") {
                    local_vars_[p.name] = {ValKind::vec4, in_tint_reg_};
                } else if (p.name == "col" || p.name == "color" || p.base_type == "float4") {
                    local_vars_[p.name] = {ValKind::vec4, in_col_reg_};
                } else if (p.name == "uv" || p.name == "texcoord" || p.base_type == "float2") {
                    local_vars_[p.name] = {ValKind::vec2, in_uv_reg_};
                }
            }
        }
    }

    [[nodiscard]] bool compile() {
        while (peek().kind != Tok::Kind::eof) {
            reset_temps();
            if (match(";")) continue;
            if (!parse_stmt()) return false;
        }
        ir_.push_back({GpuIrOp::ret, 0, 0, 0, 0});
        return !reg_overflow_;
    }

    [[nodiscard]] std::vector<GpuIrInstruction> take_ir() { return std::move(ir_); }

private:
    static constexpr std::uint8_t kFirstVarUreg = 6U;
    static constexpr std::uint8_t kMaxVarUreg = 63U;
    static constexpr std::uint8_t kFirstTempUreg = 64U;
    static constexpr std::uint8_t kMaxTempUreg = 127U;
    static constexpr std::uint8_t kFirstVarFreg = 0U;
    static constexpr std::uint8_t kMaxVarFreg = 63U;
    static constexpr std::uint8_t kFirstTempFreg = 64U;
    static constexpr std::uint8_t kMaxTempFreg = 127U;

    const Tok& peek(std::size_t ahead = 0U) const noexcept {
        return (pos_ + ahead < toks_.size()) ? toks_[pos_ + ahead] : toks_.back();
    }
    Tok consume() noexcept {
        return (pos_ < toks_.size()) ? toks_[pos_++] : toks_.back();
    }
    bool match(std::string_view s) noexcept {
        if (peek().text == s) { consume(); return true; }
        return false;
    }

    void reset_temps() noexcept {
        next_temp_ureg_ = kFirstTempUreg;
        next_temp_freg_ = kFirstTempFreg;
    }

    std::uint8_t alloc_var_ureg(std::uint8_t count = 1U) noexcept {
        if (next_var_ureg_ + count - 1U > kMaxVarUreg) { reg_overflow_ = true; return kMaxVarUreg; }
        const std::uint8_t r = next_var_ureg_;
        next_var_ureg_ = static_cast<std::uint8_t>(next_var_ureg_ + count);
        return r;
    }
    std::uint8_t alloc_var_freg(std::uint8_t count = 1U) noexcept {
        if (next_var_freg_ + count - 1U > kMaxVarFreg) { reg_overflow_ = true; return kMaxVarFreg; }
        const std::uint8_t r = next_var_freg_;
        next_var_freg_ = static_cast<std::uint8_t>(next_var_freg_ + count);
        return r;
    }
    std::uint8_t alloc_temp_ureg(std::uint8_t count = 1U) noexcept {
        if (next_temp_ureg_ + count - 1U > kMaxTempUreg) { reg_overflow_ = true; return kFirstTempUreg; }
        const std::uint8_t r = next_temp_ureg_;
        next_temp_ureg_ = static_cast<std::uint8_t>(next_temp_ureg_ + count);
        return r;
    }
    std::uint8_t alloc_temp_freg(std::uint8_t count = 1U) noexcept {
        if (next_temp_freg_ + count - 1U > kMaxTempFreg) { reg_overflow_ = true; return kFirstTempFreg; }
        const std::uint8_t r = next_temp_freg_;
        next_temp_freg_ = static_cast<std::uint8_t>(next_temp_freg_ + count);
        return r;
    }

    std::uint8_t load_vec_from_slot(std::uint8_t slot, std::uint8_t count) {
        const std::uint8_t base = alloc_var_freg(count);
        for (std::uint8_t c = 0U; c < count; ++c) {
            const std::uint8_t idx = emit_imm_u32(c);
            ir_.push_back({GpuIrOp::load_f32, static_cast<std::uint8_t>(base + c), slot, idx, 0});
        }
        return base;
    }

    void store_vec_to_slot(std::uint8_t slot, std::uint8_t base_freg, std::uint8_t count) {
        for (std::uint8_t c = 0U; c < count; ++c) {
            const std::uint8_t idx = emit_imm_u32(c);
            ir_.push_back({GpuIrOp::store_f32, slot, idx, static_cast<std::uint8_t>(base_freg + c), 0});
        }
    }

    std::uint8_t emit_mvp_mul_vec4(std::uint8_t mat_slot, std::uint8_t v_base) {
        // Column-major 4x4: out[row] = sum_{col=0..3} m[col*4 + row] * v[col]
        const std::uint8_t out_base = alloc_temp_freg(4U);
        for (std::uint8_t row = 0U; row < 4U; ++row) {
            std::uint8_t acc = 0U;
            for (std::uint8_t col = 0U; col < 4U; ++col) {
                const std::uint8_t midx = emit_imm_u32(static_cast<std::uint32_t>(col * 4U + row));
                const std::uint8_t mval = alloc_temp_freg();
                ir_.push_back({GpuIrOp::load_f32, mval, mat_slot, midx, 0});
                const std::uint8_t prod = alloc_temp_freg();
                ir_.push_back({GpuIrOp::mul_f32, prod, mval, static_cast<std::uint8_t>(v_base + col), 0});
                if (col == 0U) {
                    acc = prod;
                } else {
                    const std::uint8_t sum = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::add_f32, sum, acc, prod, 0});
                    acc = sum;
                }
            }
            ir_.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(out_base + row), acc, 0, 0});
        }
        return out_base;
    }

    std::uint8_t emit_imm_u32(std::uint32_t v) {
        const std::uint8_t r = alloc_temp_ureg();
        ir_.push_back({GpuIrOp::mov_imm_u32, r, 0, 0, v});
        return r;
    }
    std::uint8_t emit_imm_f32(float v) {
        const std::uint8_t r = alloc_temp_freg();
        ir_.push_back({GpuIrOp::mov_imm_f32, r, 0, 0, std::bit_cast<std::uint32_t>(v)});
        return r;
    }

    static bool is_int_kind(ValKind k) noexcept { return k == ValKind::u32 || k == ValKind::i32; }
    static bool is_fvec_kind(ValKind k) noexcept {
        return k == ValKind::vec2 || k == ValKind::vec3 || k == ValKind::vec4;
    }
    static std::uint8_t fvec_len(ValKind k) noexcept {
        if (k == ValKind::vec2) return 2U;
        if (k == ValKind::vec3) return 3U;
        if (k == ValKind::vec4) return 4U;
        return 1U;
    }
    static ValKind fvec_kind_for_len(std::uint8_t n) noexcept {
        if (n == 2U) return ValKind::vec2;
        if (n == 3U) return ValKind::vec3;
        if (n == 4U) return ValKind::vec4;
        return ValKind::f32;
    }

    std::uint8_t to_f32(Val v) {
        if (v.kind == ValKind::f32 || is_fvec_kind(v.kind)) return v.reg;
        const std::uint8_t f = alloc_temp_freg();
        ir_.push_back({v.kind == ValKind::i32 ? GpuIrOp::i32_to_f32 : GpuIrOp::u32_to_f32, f, v.reg, 0, 0});
        return f;
    }
    std::uint8_t to_u32(Val v) {
        if (v.kind == ValKind::u32 || v.kind == ValKind::i32 || v.kind == ValKind::uvec2) return v.reg;
        const std::uint8_t r = alloc_temp_ureg();
        ir_.push_back({GpuIrOp::f32_to_u32, r, v.reg, 0, 0});
        return r;
    }
    std::uint8_t to_i32(Val v) {
        if (v.kind == ValKind::u32 || v.kind == ValKind::i32 || v.kind == ValKind::uvec2) return v.reg;
        const std::uint8_t r = alloc_temp_ureg();
        ir_.push_back({GpuIrOp::f32_to_i32, r, v.reg, 0, 0});
        return r;
    }
    std::uint8_t to_fvec(Val v, std::uint8_t n) {
        if (fvec_len(v.kind) == n && is_fvec_kind(v.kind)) return v.reg;
        const std::uint8_t base = alloc_temp_freg(n);
        if (is_fvec_kind(v.kind)) {
            const std::uint8_t avail = fvec_len(v.kind);
            for (std::uint8_t c = 0U; c < n; ++c) {
                ir_.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(base + c),
                    static_cast<std::uint8_t>(v.reg + std::min<std::uint8_t>(c, avail - 1U)), 0, 0});
            }
            return base;
        }
        const std::uint8_t s = to_f32(v);
        for (std::uint8_t c = 0U; c < n; ++c) {
            ir_.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(base + c), s, 0, 0});
        }
        return base;
    }
    std::uint8_t to_vec4(Val v) { return to_fvec(v, 4U); }
    std::uint8_t to_vec2(Val v) { return to_fvec(v, 2U); }
    std::uint8_t to_uvec2(Val v) {
        if (v.kind == ValKind::uvec2) return v.reg;
        const std::uint8_t s = to_u32(v);
        const std::uint8_t base = alloc_temp_ureg(2U);
        ir_.push_back({GpuIrOp::mov_u32, base, s, 0, 0});
        ir_.push_back({GpuIrOp::mov_u32, static_cast<std::uint8_t>(base + 1U), s, 0, 0});
        return base;
    }

    std::uint8_t to_bool_u32(Val v) {
        if (v.kind == ValKind::f32) {
            const std::uint8_t z = emit_imm_f32(0.0f);
            const std::uint8_t dst = alloc_temp_ureg();
            ir_.push_back({GpuIrOp::cmp_f32, dst, v.reg, z, 1U});
            return dst;
        }
        const std::uint8_t z = emit_imm_u32(0U);
        const std::uint8_t dst = alloc_temp_ureg();
        ir_.push_back({GpuIrOp::cmp_u32, dst, to_u32(v), z, 1U});
        return dst;
    }

    bool is_type_keyword(std::string_view t) const noexcept {
        if (!vs_out_struct_type_.empty() && t == vs_out_struct_type_) return true;
        return t == "const" || t == "float" || t == "half" || t == "uint" || t == "int" ||
               t == "uint32_t" || t == "int32_t" || t == "float2" || t == "half2" ||
               t == "float3" || t == "half3" || t == "float4" || t == "half4" || t == "uint2";
    }

    static int swizzle_char(char ch) noexcept {
        if (ch == 'x' || ch == 'r') return 0;
        if (ch == 'y' || ch == 'g') return 1;
        if (ch == 'z' || ch == 'b') return 2;
        if (ch == 'w' || ch == 'a') return 3;
        return -1;
    }

    bool parse_stmt() {
        if (match(";")) return true;
        if (match("{")) {
            const auto saved_vars = local_vars_;
            while (peek().kind != Tok::Kind::eof && peek().text != "}") {
                reset_temps();
                if (!parse_stmt()) return false;
            }
            if (!match("}")) return false;
            local_vars_ = saved_vars;
            return true;
        }
        if (match("return")) {
            if (match(";")) {
                ir_.push_back({GpuIrOp::ret, 0, 0, 0, 0});
                return true;
            }
            Val ret_v{};
            if (!parse_expr(ret_v) || !match(";")) return false;
            if (stage_ == GpuShaderStage::fragment) {
                const std::uint8_t c4 = to_vec4(ret_v);
                store_vec_to_slot(3U, c4, 4U);
            } else if (stage_ == GpuShaderStage::vertex) {
                if (ret_v.kind == ValKind::vs_out) {
                    const auto& o = vs_out_vars_[ret_v.reg];
                    const std::uint8_t p4 = explicit_mvp_ ? o.pos_reg : emit_mvp_mul_vec4(3U, o.pos_reg);
                    store_vec_to_slot(4U, p4, 4U);
                    store_vec_to_slot(5U, o.col_reg, 4U);
                    store_vec_to_slot(6U, o.uv_reg, 2U);
                } else {
                    const std::uint8_t raw = to_vec4(ret_v);
                    const std::uint8_t p4 = explicit_mvp_ ? raw : emit_mvp_mul_vec4(3U, raw);
                    store_vec_to_slot(4U, p4, 4U);
                    store_vec_to_slot(5U, in_col_reg_, 4U);
                    store_vec_to_slot(6U, in_uv_reg_, 2U);
                }
            }
            ir_.push_back({GpuIrOp::ret, 0, 0, 0, 0});
            return true;
        }
        if (match("break")) {
            if (loops_.empty() || !match(";")) return false;
            loops_.back().break_jmps.push_back(ir_.size());
            ir_.push_back({GpuIrOp::jmp, 0, 0, 0, 0});
            return true;
        }
        if (match("continue")) {
            if (loops_.empty() || !match(";")) return false;
            loops_.back().continue_jmps.push_back(ir_.size());
            ir_.push_back({GpuIrOp::jmp, 0, 0, 0, 0});
            return true;
        }
        if (match("if")) {
            if (!match("(")) return false;
            Val cond{};
            if (!parse_expr(cond) || !match(")")) return false;
            const std::uint8_t c = to_bool_u32(cond);
            const std::size_t jz_idx = ir_.size();
            ir_.push_back({GpuIrOp::jmp_if_z, 0, c, 0, 0});
            reset_temps();
            if (!parse_stmt()) return false;
            if (match("else")) {
                const std::size_t jmp_end_idx = ir_.size();
                ir_.push_back({GpuIrOp::jmp, 0, 0, 0, 0});
                ir_[jz_idx].imm = static_cast<std::uint32_t>(ir_.size());
                reset_temps();
                if (!parse_stmt()) return false;
                ir_[jmp_end_idx].imm = static_cast<std::uint32_t>(ir_.size());
            } else {
                ir_[jz_idx].imm = static_cast<std::uint32_t>(ir_.size());
            }
            return true;
        }
        if (match("while")) {
            if (!match("(")) return false;
            const std::uint32_t head_pc = static_cast<std::uint32_t>(ir_.size());
            reset_temps();
            Val cond{};
            if (!parse_expr(cond) || !match(")")) return false;
            const std::uint8_t c = to_bool_u32(cond);
            const std::size_t jz_exit = ir_.size();
            ir_.push_back({GpuIrOp::jmp_if_z, 0, c, 0, 0});
            loops_.push_back({});
            reset_temps();
            if (!parse_stmt()) return false;
            const auto loop_ctx = loops_.back();
            loops_.pop_back();
            for (const auto ci : loop_ctx.continue_jmps) ir_[ci].imm = head_pc;
            ir_.push_back({GpuIrOp::jmp, 0, 0, 0, head_pc});
            const std::uint32_t exit_pc = static_cast<std::uint32_t>(ir_.size());
            ir_[jz_exit].imm = exit_pc;
            for (const auto bi : loop_ctx.break_jmps) ir_[bi].imm = exit_pc;
            return true;
        }
        if (match("for")) {
            if (!match("(")) return false;
            const auto saved_vars = local_vars_;
            reset_temps();
            if (!match(";")) {
                if (peek().kind == Tok::Kind::ident && is_type_keyword(peek().text)) {
                    if (!parse_var_decl(true)) return false;
                } else {
                    if (!parse_simple_stmt() || !match(";")) return false;
                }
            }
            const std::uint32_t cond_pc = static_cast<std::uint32_t>(ir_.size());
            std::optional<std::size_t> jz_exit;
            reset_temps();
            if (!match(";")) {
                Val cond{};
                if (!parse_expr(cond) || !match(";")) return false;
                const std::uint8_t c = to_bool_u32(cond);
                jz_exit = ir_.size();
                ir_.push_back({GpuIrOp::jmp_if_z, 0, c, 0, 0});
            }
            const std::size_t step_start = pos_;
            int depth = 0;
            while (peek().kind != Tok::Kind::eof && !(peek().text == ")" && depth == 0)) {
                if (peek().text == "(") ++depth;
                else if (peek().text == ")") --depth;
                consume();
            }
            const std::size_t step_end = pos_;
            if (!match(")")) return false;

            loops_.push_back({});
            reset_temps();
            if (!parse_stmt()) return false;
            const auto loop_ctx = loops_.back();
            loops_.pop_back();

            const std::uint32_t step_pc = static_cast<std::uint32_t>(ir_.size());
            for (const auto ci : loop_ctx.continue_jmps) ir_[ci].imm = step_pc;
            if (step_start < step_end) {
                const std::size_t after_body = pos_;
                pos_ = step_start;
                reset_temps();
                if (!parse_simple_stmt() || pos_ != step_end) return false;
                pos_ = after_body;
            }
            ir_.push_back({GpuIrOp::jmp, 0, 0, 0, cond_pc});
            const std::uint32_t exit_pc = static_cast<std::uint32_t>(ir_.size());
            if (jz_exit) ir_[*jz_exit].imm = exit_pc;
            for (const auto bi : loop_ctx.break_jmps) ir_[bi].imm = exit_pc;
            local_vars_ = saved_vars;
            return true;
        }
        if (peek().kind == Tok::Kind::ident && is_type_keyword(peek().text)) {
            return parse_var_decl(true);
        }
        if (!parse_simple_stmt()) return false;
        return match(";");
    }

    bool parse_var_decl(bool expect_semi) {
        if (match("const")) { /* optional */ }
        const std::string t = consume().text;
        if (!vs_out_struct_type_.empty() && t == vs_out_struct_type_) {
            if (peek().kind != Tok::Kind::ident) return false;
            const std::string var = consume().text;
            VsOutRegs regs{};
            regs.pos_reg = alloc_var_freg(4U);
            regs.col_reg = alloc_var_freg(4U);
            regs.uv_reg = alloc_var_freg(2U);
            for (std::uint8_t c = 0U; c < 4U; ++c) {
                ir_.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(regs.pos_reg + c),
                    static_cast<std::uint8_t>(in_pos_reg_ + c), 0, 0});
                ir_.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(regs.col_reg + c),
                    static_cast<std::uint8_t>(in_col_reg_ + c), 0, 0});
            }
            for (std::uint8_t c = 0U; c < 2U; ++c) {
                ir_.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(regs.uv_reg + c),
                    static_cast<std::uint8_t>(in_uv_reg_ + c), 0, 0});
            }
            const auto idx = static_cast<std::uint8_t>(vs_out_vars_.size());
            vs_out_vars_.push_back(regs);
            local_vars_[var] = {ValKind::vs_out, idx};
            return !expect_semi || match(";");
        }

        ValKind vk = ValKind::f32;
        if (t == "uint" || t == "uint32_t") vk = ValKind::u32;
        else if (t == "int" || t == "int32_t") vk = ValKind::i32;
        else if (t == "float2" || t == "half2") vk = ValKind::vec2;
        else if (t == "float3" || t == "half3") vk = ValKind::vec3;
        else if (t == "float4" || t == "half4") vk = ValKind::vec4;
        else if (t == "uint2") vk = ValKind::uvec2;
        else if (t == "float" || t == "half") vk = ValKind::f32;
        else return false;

        if (peek().kind != Tok::Kind::ident) return false;
        const std::string var = consume().text;
        std::uint8_t reg = 0U;
        if (is_fvec_kind(vk)) reg = alloc_var_freg(fvec_len(vk));
        else if (vk == ValKind::f32) reg = alloc_var_freg(1U);
        else if (vk == ValKind::uvec2) reg = alloc_var_ureg(2U);
        else reg = alloc_var_ureg(1U);

        if (match("=")) {
            Val rhs{};
            if (!parse_expr(rhs)) return false;
            emit_store_to_var({vk, reg}, rhs);
        } else {
            if (is_fvec_kind(vk)) {
                for (std::uint8_t c = 0U; c < fvec_len(vk); ++c) {
                    ir_.push_back({GpuIrOp::mov_imm_f32, static_cast<std::uint8_t>(reg + c), 0, 0, 0U});
                }
            } else if (vk == ValKind::f32) {
                ir_.push_back({GpuIrOp::mov_imm_f32, reg, 0, 0, 0U});
            } else if (vk == ValKind::uvec2) {
                ir_.push_back({GpuIrOp::mov_imm_u32, reg, 0, 0, 0U});
                ir_.push_back({GpuIrOp::mov_imm_u32, static_cast<std::uint8_t>(reg + 1U), 0, 0, 0U});
            } else {
                ir_.push_back({GpuIrOp::mov_imm_u32, reg, 0, 0, 0U});
            }
        }
        local_vars_[var] = {vk, reg};
        return !expect_semi || match(";");
    }

    void emit_store_to_var(Val dst_var, Val rhs) {
        if (is_fvec_kind(dst_var.kind)) {
            const std::uint8_t n = fvec_len(dst_var.kind);
            const std::uint8_t src = to_fvec(rhs, n);
            for (std::uint8_t c = 0U; c < n; ++c) {
                ir_.push_back({GpuIrOp::mov_f32,
                    static_cast<std::uint8_t>(dst_var.reg + c),
                    static_cast<std::uint8_t>(src + c), 0, 0});
            }
        } else if (dst_var.kind == ValKind::uvec2) {
            const std::uint8_t src = to_uvec2(rhs);
            ir_.push_back({GpuIrOp::mov_u32, dst_var.reg, src, 0, 0});
            ir_.push_back({GpuIrOp::mov_u32, static_cast<std::uint8_t>(dst_var.reg + 1U),
                static_cast<std::uint8_t>(src + 1U), 0, 0});
        } else if (dst_var.kind == ValKind::f32) {
            ir_.push_back({GpuIrOp::mov_f32, dst_var.reg, to_f32(rhs), 0, 0});
        } else if (dst_var.kind == ValKind::i32) {
            ir_.push_back({GpuIrOp::mov_u32, dst_var.reg, to_i32(rhs), 0, 0});
        } else {
            ir_.push_back({GpuIrOp::mov_u32, dst_var.reg, to_u32(rhs), 0, 0});
        }
    }

    void emit_compound_into_var(Val var, std::string_view op, Val rhs) {
        if (is_fvec_kind(var.kind)) {
            const std::uint8_t n = fvec_len(var.kind);
            const std::uint8_t s = to_fvec(rhs, n);
            const GpuIrOp irop = (op == "+=") ? GpuIrOp::add_f32
                               : (op == "-=") ? GpuIrOp::sub_f32
                               : (op == "*=") ? GpuIrOp::mul_f32 : GpuIrOp::div_f32;
            for (std::uint8_t c = 0U; c < n; ++c) {
                const auto r = static_cast<std::uint8_t>(var.reg + c);
                ir_.push_back({irop, r, r, static_cast<std::uint8_t>(s + c), 0});
            }
        } else if (var.kind == ValKind::f32) {
            const std::uint8_t s = to_f32(rhs);
            const GpuIrOp irop = (op == "+=") ? GpuIrOp::add_f32
                               : (op == "-=") ? GpuIrOp::sub_f32
                               : (op == "*=") ? GpuIrOp::mul_f32 : GpuIrOp::div_f32;
            ir_.push_back({irop, var.reg, var.reg, s, 0});
        } else {
            const std::uint8_t s = to_u32(rhs);
            const GpuIrOp irop = (op == "+=") ? GpuIrOp::add_u32
                               : (op == "-=") ? GpuIrOp::sub_u32
                               : (op == "*=") ? GpuIrOp::mul_u32 : GpuIrOp::div_u32;
            ir_.push_back({irop, var.reg, var.reg, s, 0});
        }
    }

    std::uint8_t vector_word_index(const BufInfo& buffer, std::uint8_t index) {
        const auto base = alloc_temp_ureg();
        ir_.push_back({GpuIrOp::mul_u32, base, index, emit_imm_u32(buffer.stride_words), 0});
        return base;
    }

    bool parse_simple_stmt() {
        if (peek().text == "++" || peek().text == "--") {
            const bool inc = (consume().text == "++");
            if (peek().kind != Tok::Kind::ident) return false;
            const auto vit = local_vars_.find(consume().text);
            if (vit == local_vars_.end() || !is_int_kind(vit->second.kind)) return false;
            const std::uint8_t one = emit_imm_u32(1U);
            ir_.push_back({inc ? GpuIrOp::add_u32 : GpuIrOp::sub_u32, vit->second.reg, vit->second.reg, one, 0});
            return true;
        }

        if (peek().kind != Tok::Kind::ident) return false;
        const std::string lhs = consume().text;

        if (const auto wtit = write_tex_slots_.find(lhs); wtit != write_tex_slots_.end() && match(".")) {
            if (!match("write") || !match("(")) return false;
            Val color{}, coord{};
            if (!parse_expr(color) || !match(",") || !parse_expr(coord) || !match(")")) return false;
            const std::uint8_t cbase = to_vec4(color);
            const std::uint8_t xy = to_uvec2(coord);
            ir_.push_back({GpuIrOp::tex_write_2d, xy, static_cast<std::uint8_t>(xy + 1U), cbase, wtit->second});
            return true;
        }

        if (match("[")) {
            const auto bit = buf_slots_.find(lhs);
            if (bit == buf_slots_.end() || bit->second.read_only) return false;
            Val idx_v{};
            if (!parse_expr(idx_v) || !match("]")) return false;
            const std::uint8_t idx = to_u32(idx_v);
            const std::string op = consume().text;
            if (op != "=" && op != "+=" && op != "-=" && op != "*=" && op != "/=") return false;
            Val rhs{};
            if (!parse_expr(rhs)) return false;
            const auto& buffer = bit->second;
            if (buffer.lanes > 1) {
                if (is_fvec_kind(rhs.kind) && fvec_len(rhs.kind) != buffer.lanes) return false;
                const auto first = to_fvec(rhs, buffer.lanes);
                const auto word = vector_word_index(buffer, idx), one = emit_imm_u32(1);
                const auto current = alloc_temp_freg();
                for (unsigned i = 0; i < buffer.lanes; ++i) {
                    if (i) ir_.push_back({GpuIrOp::add_u32, word, word, one, 0});
                    auto value = static_cast<std::uint8_t>(first + i);
                    if (op != "=") {
                        const auto arithmetic = op == "+=" ? GpuIrOp::add_f32 : op == "-=" ? GpuIrOp::sub_f32 :
                                                op == "*=" ? GpuIrOp::mul_f32 : GpuIrOp::div_f32;
                        ir_.push_back({GpuIrOp::load_f32, current, buffer.slot, word, 0});
                        ir_.push_back({arithmetic, current, current, value, 0});
                        value = current;
                    }
                    ir_.push_back({GpuIrOp::store_f32, buffer.slot, word, value, 0});
                }
            } else if (buffer.scalar_type == ScalarType::f32) {
                std::uint8_t val = to_f32(rhs);
                if (op != "=") {
                    const std::uint8_t cur = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::load_f32, cur, bit->second.slot, idx, 0});
                    const GpuIrOp irop = (op == "+=") ? GpuIrOp::add_f32
                                       : (op == "-=") ? GpuIrOp::sub_f32
                                       : (op == "*=") ? GpuIrOp::mul_f32 : GpuIrOp::div_f32;
                    const std::uint8_t upd = alloc_temp_freg();
                    ir_.push_back({irop, upd, cur, val, 0});
                    val = upd;
                }
                ir_.push_back({GpuIrOp::store_f32, bit->second.slot, idx, val, 0});
            } else {
                std::uint8_t val = (bit->second.scalar_type == ScalarType::i32) ? to_i32(rhs) : to_u32(rhs);
                if (op != "=") {
                    const std::uint8_t cur = alloc_temp_ureg();
                    ir_.push_back({GpuIrOp::load_u32, cur, bit->second.slot, idx, 0});
                    const GpuIrOp irop = (op == "+=") ? GpuIrOp::add_u32
                                       : (op == "-=") ? GpuIrOp::sub_u32
                                       : (op == "*=") ? GpuIrOp::mul_u32 : GpuIrOp::div_u32;
                    const std::uint8_t upd = alloc_temp_ureg();
                    ir_.push_back({irop, upd, cur, val, 0});
                    val = upd;
                }
                ir_.push_back({GpuIrOp::store_u32, bit->second.slot, idx, val, 0});
            }
            return true;
        }

        const auto vit = local_vars_.find(lhs);
        if (vit == local_vars_.end()) return false;
        Val target = vit->second;

        // Struct member / swizzle field resolution on LHS (e.g. out.pos, out.pos.y, v.rgb)
        if (target.kind == ValKind::vs_out && match(".")) {
            const std::string field = map_graphics_field(consume().text);
            const auto& o = vs_out_vars_[target.reg];
            if (field == "pos") target = {ValKind::vec4, o.pos_reg};
            else if (field == "col") target = {ValKind::vec4, o.col_reg};
            else if (field == "uv") target = {ValKind::vec2, o.uv_reg};
            else return false;
        }

        if (match(".")) {
            const std::string swiz = consume().text;
            const std::string op = consume().text;
            if (op != "=" && op != "+=" && op != "-=" && op != "*=" && op != "/=") return false;
            Val rhs{};
            if (!parse_expr(rhs)) return false;
            if (swiz.size() == 1U) {
                const int comp = swizzle_char(swiz[0]);
                if (comp < 0) return false;
                if (is_fvec_kind(target.kind) && comp < fvec_len(target.kind)) {
                    Val comp_var{ValKind::f32, static_cast<std::uint8_t>(target.reg + comp)};
                    if (op == "=") emit_store_to_var(comp_var, rhs);
                    else emit_compound_into_var(comp_var, op, rhs);
                    return true;
                }
                if (target.kind == ValKind::uvec2 && comp < 2) {
                    Val comp_var{ValKind::u32, static_cast<std::uint8_t>(target.reg + comp)};
                    if (op == "=") emit_store_to_var(comp_var, rhs);
                    else emit_compound_into_var(comp_var, op, rhs);
                    return true;
                }
                return false;
            }
            if (is_fvec_kind(target.kind) && swiz.size() <= 4U) {
                const auto n = static_cast<std::uint8_t>(swiz.size());
                const std::uint8_t src = to_fvec(rhs, n);
                for (std::uint8_t c = 0U; c < n; ++c) {
                    const int comp = swizzle_char(swiz[c]);
                    if (comp < 0 || comp >= fvec_len(target.kind)) return false;
                    Val comp_var{ValKind::f32, static_cast<std::uint8_t>(target.reg + comp)};
                    Val comp_rhs{ValKind::f32, static_cast<std::uint8_t>(src + c)};
                    if (op == "=") emit_store_to_var(comp_var, comp_rhs);
                    else emit_compound_into_var(comp_var, op, comp_rhs);
                }
                return true;
            }
            return false;
        }

        if (peek().text == "++" || peek().text == "--") {
            const bool inc = (consume().text == "++");
            if (!is_int_kind(target.kind)) return false;
            const std::uint8_t one = emit_imm_u32(1U);
            ir_.push_back({inc ? GpuIrOp::add_u32 : GpuIrOp::sub_u32, target.reg, target.reg, one, 0});
            return true;
        }

        const std::string op = consume().text;
        if (op != "=" && op != "+=" && op != "-=" && op != "*=" && op != "/=") return false;
        Val rhs{};
        if (!parse_expr(rhs)) return false;
        if (op == "=") emit_store_to_var(target, rhs);
        else emit_compound_into_var(target, op, rhs);
        return true;
    }

    // ---------- Expression Hierarchy ----------
    bool parse_expr(Val& out) {
        if (!parse_lor(out)) return false;
        if (match("?")) {
            const std::uint8_t cond = to_bool_u32(out);
            Val tval{}, fval{};
            if (!parse_expr(tval) || !match(":") || !parse_expr(fval)) return false;
            if (is_fvec_kind(tval.kind) || is_fvec_kind(fval.kind)) {
                const std::uint8_t n = std::max(fvec_len(tval.kind), fvec_len(fval.kind));
                const std::uint8_t a = to_fvec(tval, n), b = to_fvec(fval, n);
                const std::uint8_t d = alloc_temp_freg(n);
                for (std::uint8_t c = 0U; c < n; ++c) {
                    ir_.push_back({GpuIrOp::select_f32, static_cast<std::uint8_t>(d + c),
                        static_cast<std::uint8_t>(a + c), static_cast<std::uint8_t>(b + c), cond});
                }
                out = {fvec_kind_for_len(n), d};
            } else if (tval.kind == ValKind::f32 || fval.kind == ValKind::f32) {
                const std::uint8_t d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::select_f32, d, to_f32(tval), to_f32(fval), cond});
                out = {ValKind::f32, d};
            } else {
                const std::uint8_t d = alloc_temp_ureg();
                ir_.push_back({GpuIrOp::select_u32, d, to_u32(tval), to_u32(fval), cond});
                out = {tval.kind == ValKind::i32 || fval.kind == ValKind::i32 ? ValKind::i32 : ValKind::u32, d};
            }
        }
        return true;
    }

    bool parse_lor(Val& out) {
        if (!parse_land(out)) return false;
        while (match("||")) {
            const std::uint8_t a = to_bool_u32(out);
            Val rhs{};
            if (!parse_land(rhs)) return false;
            const std::uint8_t b = to_bool_u32(rhs);
            const std::uint8_t d = alloc_temp_ureg();
            ir_.push_back({GpuIrOp::or_u32, d, a, b, 0});
            out = {ValKind::u32, d};
        }
        return true;
    }

    bool parse_land(Val& out) {
        if (!parse_bitor(out)) return false;
        while (match("&&")) {
            const std::uint8_t a = to_bool_u32(out);
            Val rhs{};
            if (!parse_bitor(rhs)) return false;
            const std::uint8_t b = to_bool_u32(rhs);
            const std::uint8_t d = alloc_temp_ureg();
            ir_.push_back({GpuIrOp::and_u32, d, a, b, 0});
            out = {ValKind::u32, d};
        }
        return true;
    }

    bool parse_bitor(Val& out) {
        if (!parse_bitxor(out)) return false;
        while (match("|")) {
            Val rhs{};
            if (!parse_bitxor(rhs)) return false;
            const std::uint8_t d = alloc_temp_ureg();
            ir_.push_back({GpuIrOp::or_u32, d, to_u32(out), to_u32(rhs), 0});
            out = {ValKind::u32, d};
        }
        return true;
    }

    bool parse_bitxor(Val& out) {
        if (!parse_bitand(out)) return false;
        while (match("^")) {
            Val rhs{};
            if (!parse_bitand(rhs)) return false;
            const std::uint8_t d = alloc_temp_ureg();
            ir_.push_back({GpuIrOp::xor_u32, d, to_u32(out), to_u32(rhs), 0});
            out = {ValKind::u32, d};
        }
        return true;
    }

    bool parse_bitand(Val& out) {
        if (!parse_equality(out)) return false;
        while (match("&")) {
            Val rhs{};
            if (!parse_equality(rhs)) return false;
            const std::uint8_t d = alloc_temp_ureg();
            ir_.push_back({GpuIrOp::and_u32, d, to_u32(out), to_u32(rhs), 0});
            out = {ValKind::u32, d};
        }
        return true;
    }

    bool parse_equality(Val& out) {
        if (!parse_relational(out)) return false;
        while (peek().text == "==" || peek().text == "!=") {
            const std::uint32_t pred = (consume().text == "==") ? 0U : 1U;
            Val rhs{};
            if (!parse_relational(rhs)) return false;
            const std::uint8_t d = alloc_temp_ureg();
            if (out.kind == ValKind::f32 || rhs.kind == ValKind::f32) {
                ir_.push_back({GpuIrOp::cmp_f32, d, to_f32(out), to_f32(rhs), pred});
            } else if (out.kind == ValKind::i32 || rhs.kind == ValKind::i32) {
                ir_.push_back({GpuIrOp::cmp_i32, d, to_i32(out), to_i32(rhs), pred});
            } else {
                ir_.push_back({GpuIrOp::cmp_u32, d, to_u32(out), to_u32(rhs), pred});
            }
            out = {ValKind::u32, d};
        }
        return true;
    }

    bool parse_relational(Val& out) {
        if (!parse_shift(out)) return false;
        while (peek().text == "<" || peek().text == "<=" || peek().text == ">" || peek().text == ">=") {
            const std::string op = consume().text;
            const std::uint32_t pred = (op == "<") ? 2U : (op == "<=" ? 3U : (op == ">" ? 4U : 5U));
            Val rhs{};
            if (!parse_shift(rhs)) return false;
            const std::uint8_t d = alloc_temp_ureg();
            if (out.kind == ValKind::f32 || rhs.kind == ValKind::f32) {
                ir_.push_back({GpuIrOp::cmp_f32, d, to_f32(out), to_f32(rhs), pred});
            } else if (out.kind == ValKind::i32 || rhs.kind == ValKind::i32) {
                ir_.push_back({GpuIrOp::cmp_i32, d, to_i32(out), to_i32(rhs), pred});
            } else {
                ir_.push_back({GpuIrOp::cmp_u32, d, to_u32(out), to_u32(rhs), pred});
            }
            out = {ValKind::u32, d};
        }
        return true;
    }

    bool parse_shift(Val& out) {
        if (!parse_add(out)) return false;
        while (peek().text == "<<" || peek().text == ">>") {
            const bool shl = (consume().text == "<<");
            Val rhs{};
            if (!parse_add(rhs)) return false;
            const std::uint8_t d = alloc_temp_ureg();
            ir_.push_back({shl ? GpuIrOp::shl_u32 : GpuIrOp::shr_u32, d, to_u32(out), to_u32(rhs), 0});
            out = {ValKind::u32, d};
        }
        return true;
    }

    bool parse_add(Val& out) {
        if (!parse_mul(out)) return false;
        while (peek().text == "+" || peek().text == "-") {
            const bool add = (consume().text == "+");
            Val rhs{};
            if (!parse_mul(rhs)) return false;
            if (is_fvec_kind(out.kind) || is_fvec_kind(rhs.kind)) {
                const std::uint8_t n = std::max(fvec_len(out.kind), fvec_len(rhs.kind));
                const std::uint8_t a = to_fvec(out, n), b = to_fvec(rhs, n);
                const std::uint8_t d = alloc_temp_freg(n);
                for (std::uint8_t c = 0U; c < n; ++c) {
                    ir_.push_back({add ? GpuIrOp::add_f32 : GpuIrOp::sub_f32,
                        static_cast<std::uint8_t>(d + c),
                        static_cast<std::uint8_t>(a + c),
                        static_cast<std::uint8_t>(b + c), 0});
                }
                out = {fvec_kind_for_len(n), d};
            } else if (out.kind == ValKind::f32 || rhs.kind == ValKind::f32) {
                const std::uint8_t d = alloc_temp_freg();
                ir_.push_back({add ? GpuIrOp::add_f32 : GpuIrOp::sub_f32, d, to_f32(out), to_f32(rhs), 0});
                out = {ValKind::f32, d};
            } else {
                const std::uint8_t d = alloc_temp_ureg();
                ir_.push_back({add ? GpuIrOp::add_u32 : GpuIrOp::sub_u32, d, to_u32(out), to_u32(rhs), 0});
                out = {(out.kind == ValKind::i32 || rhs.kind == ValKind::i32) ? ValKind::i32 : ValKind::u32, d};
            }
        }
        return true;
    }

    bool parse_mul(Val& out) {
        if (!parse_unary(out)) return false;
        while (peek().text == "*" || peek().text == "/" || peek().text == "%") {
            const std::string op = consume().text;
            Val rhs{};
            if (!parse_unary(rhs)) return false;
            if (op == "*" && out.kind == ValKind::mat4) {
                const std::uint8_t v4 = to_vec4(rhs);
                out = {ValKind::vec4, emit_mvp_mul_vec4(out.reg, v4)};
            } else if (op == "%") {
                const std::uint8_t d = alloc_temp_ureg();
                ir_.push_back({GpuIrOp::mod_u32, d, to_u32(out), to_u32(rhs), 0});
                out = {ValKind::u32, d};
            } else if (is_fvec_kind(out.kind) || is_fvec_kind(rhs.kind)) {
                const std::uint8_t n = std::max(fvec_len(out.kind), fvec_len(rhs.kind));
                const std::uint8_t a = to_fvec(out, n), b = to_fvec(rhs, n);
                const std::uint8_t d = alloc_temp_freg(n);
                for (std::uint8_t c = 0U; c < n; ++c) {
                    ir_.push_back({op == "*" ? GpuIrOp::mul_f32 : GpuIrOp::div_f32,
                        static_cast<std::uint8_t>(d + c),
                        static_cast<std::uint8_t>(a + c),
                        static_cast<std::uint8_t>(b + c), 0});
                }
                out = {fvec_kind_for_len(n), d};
            } else if (out.kind == ValKind::f32 || rhs.kind == ValKind::f32) {
                const std::uint8_t d = alloc_temp_freg();
                ir_.push_back({op == "*" ? GpuIrOp::mul_f32 : GpuIrOp::div_f32, d, to_f32(out), to_f32(rhs), 0});
                out = {ValKind::f32, d};
            } else {
                const std::uint8_t d = alloc_temp_ureg();
                ir_.push_back({op == "*" ? GpuIrOp::mul_u32 : GpuIrOp::div_u32, d, to_u32(out), to_u32(rhs), 0});
                out = {(out.kind == ValKind::i32 || rhs.kind == ValKind::i32) ? ValKind::i32 : ValKind::u32, d};
            }
        }
        return true;
    }

    bool parse_unary(Val& out) {
        if (match("-")) {
            Val inner{};
            if (!parse_unary(inner)) return false;
            if (is_fvec_kind(inner.kind)) {
                const std::uint8_t n = fvec_len(inner.kind);
                const std::uint8_t d = alloc_temp_freg(n);
                for (std::uint8_t c = 0U; c < n; ++c) {
                    ir_.push_back({GpuIrOp::neg_f32, static_cast<std::uint8_t>(d + c),
                        static_cast<std::uint8_t>(inner.reg + c), 0, 0});
                }
                out = {inner.kind, d};
            } else if (inner.kind == ValKind::f32) {
                const std::uint8_t d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::neg_f32, d, inner.reg, 0, 0});
                out = {ValKind::f32, d};
            } else {
                const std::uint8_t z = emit_imm_u32(0U);
                const std::uint8_t d = alloc_temp_ureg();
                ir_.push_back({GpuIrOp::sub_u32, d, z, to_u32(inner), 0});
                out = {ValKind::i32, d};
            }
            return true;
        }
        if (match("!")) {
            Val inner{};
            if (!parse_unary(inner)) return false;
            const std::uint8_t b = to_bool_u32(inner);
            const std::uint8_t z = emit_imm_u32(0U);
            const std::uint8_t d = alloc_temp_ureg();
            ir_.push_back({GpuIrOp::cmp_u32, d, b, z, 0U});
            out = {ValKind::u32, d};
            return true;
        }
        if (match("~")) {
            Val inner{};
            if (!parse_unary(inner)) return false;
            const std::uint8_t all1 = emit_imm_u32(0xffffffffU);
            const std::uint8_t d = alloc_temp_ureg();
            ir_.push_back({GpuIrOp::xor_u32, d, to_u32(inner), all1, 0});
            out = {ValKind::u32, d};
            return true;
        }
        return parse_postfix(out);
    }

    bool parse_postfix(Val& out) {
        if (!parse_primary(out)) return false;
        while (match(".")) {
            const std::string comp = consume().text;
            if (out.kind == ValKind::vs_out) {
                const std::string f = map_graphics_field(comp);
                const auto& o = vs_out_vars_[out.reg];
                if (f == "pos") out = {ValKind::vec4, o.pos_reg};
                else if (f == "col") out = {ValKind::vec4, o.col_reg};
                else if (f == "uv") out = {ValKind::vec2, o.uv_reg};
                else return false;
                continue;
            }
            if (comp.size() == 1U) {
                const int idx = swizzle_char(comp[0]);
                if (idx < 0) return false;
                if (is_fvec_kind(out.kind) && idx < fvec_len(out.kind)) {
                    out = {ValKind::f32, static_cast<std::uint8_t>(out.reg + idx)};
                } else if (out.kind == ValKind::uvec2 && idx < 2) {
                    out = {ValKind::u32, static_cast<std::uint8_t>(out.reg + idx)};
                } else {
                    return false;
                }
            } else if (is_fvec_kind(out.kind) && comp.size() >= 2U && comp.size() <= 4U) {
                const auto n = static_cast<std::uint8_t>(comp.size());
                const std::uint8_t d = alloc_temp_freg(n);
                for (std::uint8_t c = 0U; c < n; ++c) {
                    const int idx = swizzle_char(comp[c]);
                    if (idx < 0 || idx >= fvec_len(out.kind)) return false;
                    ir_.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(d + c),
                        static_cast<std::uint8_t>(out.reg + idx), 0, 0});
                }
                out = {fvec_kind_for_len(n), d};
            } else {
                return false;
            }
        }
        return true;
    }

    bool parse_call_args(std::vector<Val>& args) {
        if (match(")")) return true;
        while (true) {
            Val v{};
            if (!parse_expr(v)) return false;
            args.push_back(v);
            if (match(",")) continue;
            return match(")");
        }
    }

    bool flatten_fvec_args(const std::vector<Val>& args, std::uint8_t target_n, std::uint8_t& out_base) {
        std::vector<std::uint8_t> regs;
        for (const auto& a : args) {
            if (is_fvec_kind(a.kind)) {
                for (std::uint8_t c = 0U; c < fvec_len(a.kind); ++c) {
                    regs.push_back(static_cast<std::uint8_t>(a.reg + c));
                }
            } else {
                regs.push_back(to_f32(a));
            }
        }
        if (regs.size() == 1U) {
            out_base = alloc_temp_freg(target_n);
            for (std::uint8_t c = 0U; c < target_n; ++c) {
                ir_.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(out_base + c), regs[0], 0, 0});
            }
            return true;
        }
        if (regs.size() < target_n) return false;
        out_base = alloc_temp_freg(target_n);
        for (std::uint8_t c = 0U; c < target_n; ++c) {
            ir_.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(out_base + c), regs[c], 0, 0});
        }
        return true;
    }

    bool emit_unary_f32_or_vec(GpuIrOp op, Val arg, Val& out) {
        if (is_fvec_kind(arg.kind)) {
            const std::uint8_t n = fvec_len(arg.kind);
            const std::uint8_t d = alloc_temp_freg(n);
            for (std::uint8_t c = 0U; c < n; ++c) {
                ir_.push_back({op, static_cast<std::uint8_t>(d + c), static_cast<std::uint8_t>(arg.reg + c), 0, 0});
            }
            out = {arg.kind, d};
        } else {
            const std::uint8_t d = alloc_temp_freg();
            ir_.push_back({op, d, to_f32(arg), 0, 0});
            out = {ValKind::f32, d};
        }
        return true;
    }

    std::uint8_t emit_dot_fvec(std::uint8_t a, std::uint8_t b, std::uint8_t n) {
        std::uint8_t acc = alloc_temp_freg();
        ir_.push_back({GpuIrOp::mul_f32, acc, a, b, 0});
        for (std::uint8_t c = 1U; c < n; ++c) {
            const std::uint8_t p = alloc_temp_freg(), sum = alloc_temp_freg();
            ir_.push_back({GpuIrOp::mul_f32, p, static_cast<std::uint8_t>(a + c), static_cast<std::uint8_t>(b + c), 0});
            ir_.push_back({GpuIrOp::add_f32, sum, acc, p, 0});
            acc = sum;
        }
        return acc;
    }

    bool emit_geometry(std::string_view id, const std::vector<Val>& args, Val& out) {
        const bool third = id == "faceforward" || id == "refract";
        if (args.size() != (third ? 3U : 2U) || !is_fvec_kind(args[0].kind) || args[0].kind != args[1].kind) return false;
        const auto n = fvec_len(args[0].kind);
        if ((id == "cross" && n != 3) || (id == "faceforward" && args[2].kind != args[0].kind) ||
            (id == "refract" && args[2].kind != ValKind::f32 && !is_int_kind(args[2].kind))) return false;
        const auto a = args[0].reg, b = args[1].reg, d = alloc_temp_freg(n);
        out = {args[0].kind, d};
        const auto lane = [](std::uint8_t base, unsigned i) { return static_cast<std::uint8_t>(base + i); };
        if (id == "cross") {
            const auto p = alloc_temp_freg(), q = alloc_temp_freg();
            for (unsigned i = 0; i < 3; ++i) {
                const auto j = (i + 1) % 3, k = (i + 2) % 3;
                ir_.push_back({GpuIrOp::mul_f32, p, lane(a, j), lane(b, k), 0});
                ir_.push_back({GpuIrOp::mul_f32, q, lane(a, k), lane(b, j), 0});
                ir_.push_back({GpuIrOp::sub_f32, lane(d, i), p, q, 0});
            }
            return true;
        }
        if (id == "faceforward") {
            const auto dot = emit_dot_fvec(args[2].reg, b, n);
            const auto facing = alloc_temp_ureg(), neg = alloc_temp_freg();
            ir_.push_back({GpuIrOp::cmp_f32, facing, dot, emit_imm_f32(0.0f), 2U}); // dot(Nref,I) < 0
            for (unsigned i = 0; i < n; ++i) {
                ir_.push_back({GpuIrOp::neg_f32, neg, lane(a, i), 0, 0});
                ir_.push_back({GpuIrOp::select_f32, lane(d, i), lane(a, i), neg, facing});
            }
            return true;
        }
        const auto dot = emit_dot_fvec(b, a, n);
        const auto scale = alloc_temp_freg(), prod = alloc_temp_freg();
        if (id == "reflect") {
            ir_.push_back({GpuIrOp::add_f32, scale, dot, dot, 0});
            for (unsigned i = 0; i < n; ++i) {
                ir_.push_back({GpuIrOp::mul_f32, prod, scale, lane(b, i), 0});
                ir_.push_back({GpuIrOp::sub_f32, lane(d, i), lane(a, i), prod, 0});
            }
            return true;
        }
        // k = 1 - eta^2 * (1 - dot(N,I)^2). Total internal reflection
        // returns a zero vector, including the tangential components.
        const auto eta = to_f32(args[2]), one = emit_imm_f32(1.0f), zero = emit_imm_f32(0.0f);
        const auto k = alloc_temp_freg(), valid = alloc_temp_ureg(), incident = alloc_temp_freg();
        ir_.push_back({GpuIrOp::mul_f32, k, dot, dot, 0});
        ir_.push_back({GpuIrOp::sub_f32, k, one, k, 0});
        ir_.push_back({GpuIrOp::mul_f32, prod, eta, eta, 0});
        ir_.push_back({GpuIrOp::mul_f32, k, prod, k, 0});
        ir_.push_back({GpuIrOp::sub_f32, k, one, k, 0});
        ir_.push_back({GpuIrOp::cmp_f32, valid, k, zero, 5U});
        ir_.push_back({GpuIrOp::max_f32, k, k, zero, 0});
        ir_.push_back({GpuIrOp::sqrt_f32, k, k, 0, 0});
        ir_.push_back({GpuIrOp::mul_f32, scale, eta, dot, 0});
        ir_.push_back({GpuIrOp::add_f32, scale, scale, k, 0});
        for (unsigned i = 0; i < n; ++i) {
            ir_.push_back({GpuIrOp::mul_f32, incident, eta, lane(a, i), 0});
            ir_.push_back({GpuIrOp::mul_f32, prod, scale, lane(b, i), 0});
            ir_.push_back({GpuIrOp::sub_f32, incident, incident, prod, 0});
            ir_.push_back({GpuIrOp::select_f32, lane(d, i), incident, zero, valid});
        }
        return true;
    }

    bool emit_step(const std::vector<Val>& args, Val& out) {
        const bool smooth = args.size() == 3;
        const auto n = fvec_len(args.back().kind);
        for (const auto& arg : args) {
            if (!(arg.kind == ValKind::f32 || is_int_kind(arg.kind) ||
                  (is_fvec_kind(arg.kind) && fvec_len(arg.kind) == n))) return false;
        }
        const auto x = to_f32(args.back()), lo = to_f32(args[0]);
        const auto hi = smooth ? to_f32(args[1]) : lo;
        const auto zero = emit_imm_f32(0.0f), one = emit_imm_f32(1.0f);
        const auto d = alloc_temp_freg(n);
        out = {fvec_kind_for_len(n), d};
        // Reuse scratch registers across lanes. A scalar edge applies to every lane.
        const auto cmp = alloc_temp_ureg(), t = alloc_temp_freg(), tmp = alloc_temp_freg();
        const auto three = smooth ? emit_imm_f32(3.0f) : zero;
        for (unsigned i = 0; i < n; ++i) {
            const auto value = static_cast<std::uint8_t>(x + i), dst = static_cast<std::uint8_t>(d + i);
            const auto e0 = static_cast<std::uint8_t>(lo + (is_fvec_kind(args[0].kind) ? i : 0U));
            if (!smooth) {
                ir_.push_back({GpuIrOp::cmp_f32, cmp, value, e0, 5U});
                ir_.push_back({GpuIrOp::select_f32, dst, one, zero, cmp});
                continue;
            }
            const auto e1 = static_cast<std::uint8_t>(hi + (is_fvec_kind(args[1].kind) ? i : 0U));
            ir_.push_back({GpuIrOp::sub_f32, t, value, e0, 0});
            ir_.push_back({GpuIrOp::sub_f32, tmp, e1, e0, 0});
            ir_.push_back({GpuIrOp::div_f32, t, t, tmp, 0});
            ir_.push_back({GpuIrOp::max_f32, t, t, zero, 0});
            ir_.push_back({GpuIrOp::min_f32, t, t, one, 0});
            ir_.push_back({GpuIrOp::add_f32, tmp, t, t, 0});
            ir_.push_back({GpuIrOp::sub_f32, tmp, three, tmp, 0});
            ir_.push_back({GpuIrOp::mul_f32, t, t, t, 0});
            ir_.push_back({GpuIrOp::mul_f32, dst, t, tmp, 0});
        }
        return true;
    }

    bool parse_primary(Val& out) {
        if (match("(")) {
            if (!parse_expr(out)) return false;
            return match(")");
        }
        if (peek().kind == Tok::Kind::number) {
            const std::string num = consume().text;
            const bool is_hex = (num.size() > 2U && num[0] == '0' && (num[1] == 'x' || num[1] == 'X'));
            const bool is_float = !is_hex &&
                (num.find('.') != std::string::npos || num.find('e') != std::string::npos ||
                 num.find('E') != std::string::npos || num.back() == 'f' || num.back() == 'F');
            if (is_float) {
                out = {ValKind::f32, emit_imm_f32(std::strtof(num.c_str(), nullptr))};
            } else {
                out = {ValKind::u32, emit_imm_u32(static_cast<std::uint32_t>(std::strtoul(num.c_str(), nullptr, 0)))};
            }
            return true;
        }
        if (peek().kind != Tok::Kind::ident) return false;
        const std::string id = consume().text;

        // Fragment shader texture sample: tex.sample(samp, uv_expr)
        if (sample_tex_names_.count(id) && match(".")) {
            if (!match("sample") || !match("(")) return false;
            // Skip sampler argument (first arg up to ',')
            int depth = 0;
            while (peek().kind != Tok::Kind::eof && !(peek().text == "," && depth == 0)) {
                if (peek().text == "(") ++depth;
                else if (peek().text == ")") --depth;
                consume();
            }
            if (!match(",")) return false;
            Val uv{};
            if (!parse_expr(uv) || !match(")")) return false;
            const std::uint8_t uv2 = to_vec2(uv);
            const std::uint8_t dst = alloc_temp_freg(4U);
            ir_.push_back({GpuIrOp::sample_2d_rgba, dst, uv2, static_cast<std::uint8_t>(uv2 + 1U), 0});
            out = {ValKind::vec4, dst};
            return true;
        }

        // Compute read texture: inTex.read(coord)
        if (const auto rtit = read_tex_slots_.find(id); rtit != read_tex_slots_.end() && match(".")) {
            if (!match("read") || !match("(")) return false;
            Val coord{};
            if (!parse_expr(coord) || !match(")")) return false;
            const std::uint8_t xy = to_uvec2(coord);
            const std::uint8_t base = alloc_temp_freg(4U);
            ir_.push_back({GpuIrOp::tex_read_2d, base, xy, static_cast<std::uint8_t>(xy + 1U), rtit->second});
            out = {ValKind::vec4, base};
            return true;
        }

        // Stage-in struct field access: in.pos / in.col / in.uv
        if (stage_in_names_.count(id) && match(".")) {
            const std::string field = map_graphics_field(consume().text);
            if (field == "pos" && stage_ == GpuShaderStage::vertex) { out = {ValKind::vec4, in_pos_reg_}; return true; }
            if (field == "col") { out = {ValKind::vec4, in_col_reg_}; return true; }
            if (field == "uv") { out = {ValKind::vec2, in_uv_reg_}; return true; }
            return false;
        }

        // Compute uniform struct field: params.field
        if (stage_ == GpuShaderStage::compute && peek().text == "." && peek(1U).kind == Tok::Kind::ident) {
            const std::string key = id + "." + peek(1U).text;
            if (const auto fit = uniforms_.struct_fields.find(key); fit != uniforms_.struct_fields.end()) {
                consume();
                consume();
                if (fit->second.scalar_type == ScalarType::f32) {
                    const std::uint8_t f = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::load_uniform_f32, f, 0, 0, fit->second.slot});
                    out = {ValKind::f32, f};
                } else {
                    const std::uint8_t r = alloc_temp_ureg();
                    ir_.push_back({GpuIrOp::load_uniform_u32, r, 0, 0, fit->second.slot});
                    out = {fit->second.scalar_type == ScalarType::i32 ? ValKind::i32 : ValKind::u32, r};
                }
                return true;
            }
        }

        // Built-in functions & vector/scalar constructors
        if (match("(")) {
            std::vector<Val> args;
            if (!parse_call_args(args)) return false;
            if ((id == "float" || id == "half") && args.size() == 1U) {
                out = {ValKind::f32, to_f32(args[0])};
                return true;
            }
            if ((id == "uint" || id == "uint32_t") && args.size() == 1U) {
                out = {ValKind::u32, to_u32(args[0])};
                return true;
            }
            if ((id == "int" || id == "int32_t") && args.size() == 1U) {
                out = {ValKind::i32, to_i32(args[0])};
                return true;
            }
            if (id == "uint2" && (args.size() == 1U || args.size() == 2U)) {
                const std::uint8_t base = alloc_temp_ureg(2U);
                const std::uint8_t x = to_u32(args[0]);
                const std::uint8_t y = (args.size() == 2U) ? to_u32(args[1]) : x;
                ir_.push_back({GpuIrOp::mov_u32, base, x, 0, 0});
                ir_.push_back({GpuIrOp::mov_u32, static_cast<std::uint8_t>(base + 1U), y, 0, 0});
                out = {ValKind::uvec2, base};
                return true;
            }
            if ((id == "float2" || id == "half2") && !args.empty()) {
                std::uint8_t base = 0U;
                if (!flatten_fvec_args(args, 2U, base)) return false;
                out = {ValKind::vec2, base};
                return true;
            }
            if ((id == "float3" || id == "half3") && !args.empty()) {
                std::uint8_t base = 0U;
                if (!flatten_fvec_args(args, 3U, base)) return false;
                out = {ValKind::vec3, base};
                return true;
            }
            if ((id == "float4" || id == "half4") && !args.empty()) {
                std::uint8_t base = 0U;
                if (!flatten_fvec_args(args, 4U, base)) return false;
                out = {ValKind::vec4, base};
                return true;
            }
            if (id == "sqrt" && args.size() == 1U) return emit_unary_f32_or_vec(GpuIrOp::sqrt_f32, args[0], out);
            if (id == "rsqrt" && args.size() == 1U) return emit_unary_f32_or_vec(GpuIrOp::rsqrt_f32, args[0], out);
            if ((id == "abs" || id == "fabs") && args.size() == 1U) return emit_unary_f32_or_vec(GpuIrOp::abs_f32, args[0], out);
            if (id == "sin" && args.size() == 1U) return emit_unary_f32_or_vec(GpuIrOp::sin_f32, args[0], out);
            if (id == "cos" && args.size() == 1U) return emit_unary_f32_or_vec(GpuIrOp::cos_f32, args[0], out);
            if (id == "floor" && args.size() == 1U) return emit_unary_f32_or_vec(GpuIrOp::floor_f32, args[0], out);
            if (id == "ceil" && args.size() == 1U) return emit_unary_f32_or_vec(GpuIrOp::ceil_f32, args[0], out);
            if (id == "fract" && args.size() == 1U) return emit_unary_f32_or_vec(GpuIrOp::fract_f32, args[0], out);
            if (id == "exp2" && args.size() == 1U) return emit_unary_f32_or_vec(GpuIrOp::exp2_f32, args[0], out);
            if (id == "log2" && args.size() == 1U) return emit_unary_f32_or_vec(GpuIrOp::log2_f32, args[0], out);
            if (id == "exp" && args.size() == 1U) {
                const std::uint8_t k = emit_imm_f32(1.4426950408889634f);
                if (is_fvec_kind(args[0].kind)) {
                    const std::uint8_t n = fvec_len(args[0].kind), d = alloc_temp_freg(n);
                    for (std::uint8_t c = 0U; c < n; ++c) {
                        const std::uint8_t s = alloc_temp_freg();
                        ir_.push_back({GpuIrOp::mul_f32, s, static_cast<std::uint8_t>(args[0].reg + c), k, 0});
                        ir_.push_back({GpuIrOp::exp2_f32, static_cast<std::uint8_t>(d + c), s, 0, 0});
                    }
                    out = {args[0].kind, d};
                } else {
                    const std::uint8_t s = alloc_temp_freg(), d = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::mul_f32, s, to_f32(args[0]), k, 0});
                    ir_.push_back({GpuIrOp::exp2_f32, d, s, 0, 0});
                    out = {ValKind::f32, d};
                }
                return true;
            }
            if (id == "log" && args.size() == 1U) {
                const std::uint8_t k = emit_imm_f32(0.6931471805599453f);
                const std::uint8_t l2 = alloc_temp_freg(), d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::log2_f32, l2, to_f32(args[0]), 0, 0});
                ir_.push_back({GpuIrOp::mul_f32, d, l2, k, 0});
                out = {ValKind::f32, d};
                return true;
            }
            if (id == "tan" && args.size() == 1U) {
                const std::uint8_t x = to_f32(args[0]);
                const std::uint8_t s = alloc_temp_freg(), c = alloc_temp_freg(), d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::sin_f32, s, x, 0, 0});
                ir_.push_back({GpuIrOp::cos_f32, c, x, 0, 0});
                ir_.push_back({GpuIrOp::div_f32, d, s, c, 0});
                out = {ValKind::f32, d};
                return true;
            }
            if (id == "pow" && args.size() == 2U) {
                if (is_fvec_kind(args[0].kind) || is_fvec_kind(args[1].kind)) {
                    const std::uint8_t n = std::max(fvec_len(args[0].kind), fvec_len(args[1].kind));
                    const std::uint8_t a = to_fvec(args[0], n), b = to_fvec(args[1], n), d = alloc_temp_freg(n);
                    for (std::uint8_t c = 0U; c < n; ++c) {
                        ir_.push_back({GpuIrOp::pow_f32, static_cast<std::uint8_t>(d + c),
                            static_cast<std::uint8_t>(a + c), static_cast<std::uint8_t>(b + c), 0});
                    }
                    out = {fvec_kind_for_len(n), d};
                } else {
                    const std::uint8_t d = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::pow_f32, d, to_f32(args[0]), to_f32(args[1]), 0});
                    out = {ValKind::f32, d};
                }
                return true;
            }
            if ((id == "min" || id == "max") && args.size() == 2U) {
                const bool is_min = (id == "min");
                if (is_fvec_kind(args[0].kind) || is_fvec_kind(args[1].kind)) {
                    const std::uint8_t n = std::max(fvec_len(args[0].kind), fvec_len(args[1].kind));
                    const std::uint8_t a = to_fvec(args[0], n), b = to_fvec(args[1], n), d = alloc_temp_freg(n);
                    for (std::uint8_t c = 0U; c < n; ++c) {
                        ir_.push_back({is_min ? GpuIrOp::min_f32 : GpuIrOp::max_f32,
                            static_cast<std::uint8_t>(d + c),
                            static_cast<std::uint8_t>(a + c),
                            static_cast<std::uint8_t>(b + c), 0});
                    }
                    out = {fvec_kind_for_len(n), d};
                } else if (args[0].kind == ValKind::f32 || args[1].kind == ValKind::f32) {
                    const std::uint8_t d = alloc_temp_freg();
                    ir_.push_back({is_min ? GpuIrOp::min_f32 : GpuIrOp::max_f32, d, to_f32(args[0]), to_f32(args[1]), 0});
                    out = {ValKind::f32, d};
                } else {
                    const bool is_signed = (args[0].kind == ValKind::i32 || args[1].kind == ValKind::i32);
                    const std::uint8_t a = to_u32(args[0]), b = to_u32(args[1]), cmp = alloc_temp_ureg(), d = alloc_temp_ureg();
                    ir_.push_back({is_signed ? GpuIrOp::cmp_i32 : GpuIrOp::cmp_u32, cmp, a, b, is_min ? 2U : 4U});
                    ir_.push_back({GpuIrOp::select_u32, d, a, b, cmp});
                    out = {is_signed ? ValKind::i32 : ValKind::u32, d};
                }
                return true;
            }
            if (id == "fma" && args.size() == 3U) {
                const auto n = fvec_len(args[0].kind);
                if (fvec_len(args[1].kind) != n || fvec_len(args[2].kind) != n) return false;
                const auto a = to_f32(args[0]), b = to_f32(args[1]), c = to_f32(args[2]);
                const auto d = alloc_temp_freg(n);
                for (unsigned i = 0; i < n; ++i) {
                    const auto dst = static_cast<std::uint8_t>(d + i);
                    ir_.push_back({GpuIrOp::mov_f32, dst, static_cast<std::uint8_t>(c + i), 0, 0});
                    ir_.push_back({GpuIrOp::fma_f32, dst, static_cast<std::uint8_t>(a + i), static_cast<std::uint8_t>(b + i), 0});
                }
                out = {fvec_kind_for_len(n), d};
                return true;
            }
            if (id == "clamp" && args.size() == 3U) {
                if (is_fvec_kind(args[0].kind)) {
                    const std::uint8_t n = fvec_len(args[0].kind);
                    const std::uint8_t x = to_fvec(args[0], n), lo = to_fvec(args[1], n), hi = to_fvec(args[2], n);
                    const std::uint8_t d = alloc_temp_freg(n);
                    for (std::uint8_t c = 0U; c < n; ++c) {
                        const std::uint8_t t = alloc_temp_freg();
                        ir_.push_back({GpuIrOp::max_f32, t, static_cast<std::uint8_t>(x + c), static_cast<std::uint8_t>(lo + c), 0});
                        ir_.push_back({GpuIrOp::min_f32, static_cast<std::uint8_t>(d + c), t, static_cast<std::uint8_t>(hi + c), 0});
                    }
                    out = {args[0].kind, d};
                } else if (args[0].kind == ValKind::f32 || args[1].kind == ValKind::f32 || args[2].kind == ValKind::f32) {
                    const std::uint8_t t = alloc_temp_freg(), d = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::max_f32, t, to_f32(args[0]), to_f32(args[1]), 0});
                    ir_.push_back({GpuIrOp::min_f32, d, t, to_f32(args[2]), 0});
                    out = {ValKind::f32, d};
                } else {
                    const bool is_signed = (args[0].kind == ValKind::i32 || args[1].kind == ValKind::i32 || args[2].kind == ValKind::i32);
                    const auto cmp_op = is_signed ? GpuIrOp::cmp_i32 : GpuIrOp::cmp_u32;
                    const std::uint8_t x = to_u32(args[0]), lo = to_u32(args[1]), hi = to_u32(args[2]);
                    const std::uint8_t c1 = alloc_temp_ureg(), t = alloc_temp_ureg();
                    ir_.push_back({cmp_op, c1, x, lo, 4U});
                    ir_.push_back({GpuIrOp::select_u32, t, x, lo, c1});
                    const std::uint8_t c2 = alloc_temp_ureg(), d = alloc_temp_ureg();
                    ir_.push_back({cmp_op, c2, t, hi, 2U});
                    ir_.push_back({GpuIrOp::select_u32, d, t, hi, c2});
                    out = {is_signed ? ValKind::i32 : ValKind::u32, d};
                }
                return true;
            }
            if (id == "saturate" && args.size() == 1U) {
                const std::uint8_t z = emit_imm_f32(0.0f), one = emit_imm_f32(1.0f);
                if (is_fvec_kind(args[0].kind)) {
                    const std::uint8_t n = fvec_len(args[0].kind), d = alloc_temp_freg(n);
                    for (std::uint8_t c = 0U; c < n; ++c) {
                        const std::uint8_t t = alloc_temp_freg();
                        ir_.push_back({GpuIrOp::max_f32, t, static_cast<std::uint8_t>(args[0].reg + c), z, 0});
                        ir_.push_back({GpuIrOp::min_f32, static_cast<std::uint8_t>(d + c), t, one, 0});
                    }
                    out = {args[0].kind, d};
                } else {
                    const std::uint8_t t = alloc_temp_freg(), d = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::max_f32, t, to_f32(args[0]), z, 0});
                    ir_.push_back({GpuIrOp::min_f32, d, t, one, 0});
                    out = {ValKind::f32, d};
                }
                return true;
            }
            if (id == "mix" && args.size() == 3U) {
                if (is_fvec_kind(args[0].kind) || is_fvec_kind(args[1].kind)) {
                    const std::uint8_t n = std::max(fvec_len(args[0].kind), fvec_len(args[1].kind));
                    const std::uint8_t a = to_fvec(args[0], n), b = to_fvec(args[1], n), t = to_fvec(args[2], n);
                    const std::uint8_t d = alloc_temp_freg(n);
                    for (std::uint8_t c = 0U; c < n; ++c) {
                        const std::uint8_t diff = alloc_temp_freg(), prod = alloc_temp_freg();
                        ir_.push_back({GpuIrOp::sub_f32, diff, static_cast<std::uint8_t>(b + c), static_cast<std::uint8_t>(a + c), 0});
                        ir_.push_back({GpuIrOp::mul_f32, prod, diff, static_cast<std::uint8_t>(t + c), 0});
                        ir_.push_back({GpuIrOp::add_f32, static_cast<std::uint8_t>(d + c), static_cast<std::uint8_t>(a + c), prod, 0});
                    }
                    out = {fvec_kind_for_len(n), d};
                } else {
                    const std::uint8_t a = to_f32(args[0]), b = to_f32(args[1]), t = to_f32(args[2]);
                    const std::uint8_t diff = alloc_temp_freg(), prod = alloc_temp_freg(), d = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::sub_f32, diff, b, a, 0});
                    ir_.push_back({GpuIrOp::mul_f32, prod, diff, t, 0});
                    ir_.push_back({GpuIrOp::add_f32, d, a, prod, 0});
                    out = {ValKind::f32, d};
                }
                return true;
            }
            if ((id == "step" && args.size() == 2U) || (id == "smoothstep" && args.size() == 3U)) return emit_step(args, out);
            if (id == "cross" || id == "reflect" || id == "refract" || id == "faceforward") return emit_geometry(id, args, out);
            if (id == "dot" && args.size() == 2U) {
                const std::uint8_t n = std::max(fvec_len(args[0].kind), fvec_len(args[1].kind));
                out = {ValKind::f32, emit_dot_fvec(to_fvec(args[0], n), to_fvec(args[1], n), n)};
                return true;
            }
            if (id == "length" && args.size() == 1U) {
                const std::uint8_t n = fvec_len(args[0].kind);
                const std::uint8_t a = to_fvec(args[0], n);
                const std::uint8_t sq = emit_dot_fvec(a, a, n);
                const std::uint8_t d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::sqrt_f32, d, sq, 0, 0});
                out = {ValKind::f32, d};
                return true;
            }
            if (id == "distance" && args.size() == 2U) {
                const std::uint8_t n = std::max(fvec_len(args[0].kind), fvec_len(args[1].kind));
                const std::uint8_t a = to_fvec(args[0], n), b = to_fvec(args[1], n);
                const std::uint8_t diff = alloc_temp_freg(n);
                for (std::uint8_t c = 0U; c < n; ++c) {
                    ir_.push_back({GpuIrOp::sub_f32, static_cast<std::uint8_t>(diff + c),
                        static_cast<std::uint8_t>(a + c), static_cast<std::uint8_t>(b + c), 0});
                }
                const std::uint8_t sq = emit_dot_fvec(diff, diff, n);
                const std::uint8_t d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::sqrt_f32, d, sq, 0, 0});
                out = {ValKind::f32, d};
                return true;
            }
            if (id == "normalize" && args.size() == 1U && is_fvec_kind(args[0].kind)) {
                const std::uint8_t n = fvec_len(args[0].kind);
                const std::uint8_t sq = emit_dot_fvec(args[0].reg, args[0].reg, n);
                const std::uint8_t inv = alloc_temp_freg();
                ir_.push_back({GpuIrOp::rsqrt_f32, inv, sq, 0, 0});
                const std::uint8_t d = alloc_temp_freg(n);
                for (std::uint8_t c = 0U; c < n; ++c) {
                    ir_.push_back({GpuIrOp::mul_f32, static_cast<std::uint8_t>(d + c),
                        static_cast<std::uint8_t>(args[0].reg + c), inv, 0});
                }
                out = {args[0].kind, d};
                return true;
            }
            return false;
        }

        // Buffer indexed load: buf[idx]
        if (match("[")) {
            const auto bit = buf_slots_.find(id);
            if (bit == buf_slots_.end()) return false;
            Val idx_v{};
            if (!parse_expr(idx_v) || !match("]")) return false;
            const std::uint8_t idx = to_u32(idx_v);
            const auto& buffer = bit->second;
            if (buffer.lanes > 1) {
                const auto word = vector_word_index(buffer, idx), one = emit_imm_u32(1);
                const auto first = alloc_temp_freg(buffer.lanes);
                for (unsigned i = 0; i < buffer.lanes; ++i) {
                    if (i) ir_.push_back({GpuIrOp::add_u32, word, word, one, 0});
                    ir_.push_back({GpuIrOp::load_f32, static_cast<std::uint8_t>(first + i), buffer.slot, word, 0});
                }
                out = {fvec_kind_for_len(buffer.lanes), first};
            } else if (buffer.scalar_type == ScalarType::f32) {
                const std::uint8_t f = alloc_temp_freg();
                ir_.push_back({GpuIrOp::load_f32, f, bit->second.slot, idx, 0});
                out = {ValKind::f32, f};
            } else {
                const std::uint8_t r = alloc_temp_ureg();
                ir_.push_back({GpuIrOp::load_u32, r, bit->second.slot, idx, 0});
                out = {bit->second.scalar_type == ScalarType::i32 ? ValKind::i32 : ValKind::u32, r};
            }
            return true;
        }

        if (stage_ == GpuShaderStage::compute) {
            if (id == tid_name_) {
                if (match(".")) {
                    const std::string c = consume().text;
                    out = {ValKind::u32, static_cast<std::uint8_t>((c == "y") ? 1U : (c == "z" ? 2U : 0U))};
                } else {
                    out = tid_is_vec_ ? Val{ValKind::uvec2, 0U} : Val{ValKind::u32, 0U};
                }
                return true;
            }
            if (id == grid_name_) {
                if (match(".")) {
                    const std::string c = consume().text;
                    out = {ValKind::u32, static_cast<std::uint8_t>((c == "y") ? 4U : (c == "z" ? 5U : 3U))};
                } else {
                    out = grid_is_vec_ ? Val{ValKind::uvec2, 3U} : Val{ValKind::u32, 3U};
                }
                return true;
            }
            if (const auto uit = uniforms_.scalars.find(id); uit != uniforms_.scalars.end()) {
                if (uit->second.scalar_type == ScalarType::f32) {
                    const std::uint8_t f = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::load_uniform_f32, f, 0, 0, uit->second.slot});
                    out = {ValKind::f32, f};
                } else {
                    const std::uint8_t r = alloc_temp_ureg();
                    ir_.push_back({GpuIrOp::load_uniform_u32, r, 0, 0, uit->second.slot});
                    out = {uit->second.scalar_type == ScalarType::i32 ? ValKind::i32 : ValKind::u32, r};
                }
                return true;
            }
        }

        if (const auto lit = local_vars_.find(id); lit != local_vars_.end()) {
            out = lit->second;
            return true;
        }
        return false;
    }

    GpuShaderStage stage_{GpuShaderStage::compute};
    const UniformLayout& uniforms_;
    std::string return_type_;
    bool explicit_mvp_{};
    std::vector<Tok> toks_;
    std::size_t pos_{0U};
    std::string tid_name_;
    bool tid_is_vec_{};
    std::string grid_name_;
    bool grid_is_vec_{};
    std::uint8_t in_pos_reg_{};
    std::uint8_t in_col_reg_{};
    std::uint8_t in_uv_reg_{};
    std::uint8_t in_tint_reg_{};
    std::string vs_out_struct_type_;
    std::vector<VsOutRegs> vs_out_vars_;
    std::unordered_set<std::string> stage_in_names_;
    std::unordered_set<std::string> sample_tex_names_;
    std::unordered_map<std::string, BufInfo> buf_slots_;
    std::unordered_map<std::string, std::uint8_t> read_tex_slots_;
    std::unordered_map<std::string, std::uint8_t> write_tex_slots_;
    std::unordered_map<std::string, Val> local_vars_;
    std::vector<LoopCtx> loops_;
    std::uint8_t next_var_ureg_{kFirstVarUreg};
    std::uint8_t next_var_freg_{kFirstVarFreg};
    std::uint8_t next_temp_ureg_{kFirstTempUreg};
    std::uint8_t next_temp_freg_{kFirstTempFreg};
    bool reg_overflow_{};
    std::vector<GpuIrInstruction> ir_;
};

} // namespace

std::optional<MslTranslatedShader> translate_msl_shader(
    std::string_view msl_source,
    std::string_view entry_name,
    GpuShaderStage stage) {
    if (entry_name.empty()) return std::nullopt;
    MslTranslatedShader res{};
    res.stage = stage;
    res.entry_name = std::string(entry_name);

    if (stage == GpuShaderStage::compute) {
        std::string ret_type, params_str, body_str;
        if (!extract_function(msl_source, entry_name, ret_type, params_str, body_str)) return std::nullopt;
        const auto structs = parse_structs(msl_source);
        const auto params = parse_params(params_str);
        const auto uniforms = build_uniform_layout(params, structs);
        const auto body_toks = tokenize(body_str);

        std::unordered_map<std::string, std::uint32_t> read_texs;
        std::unordered_map<std::string, std::uint32_t> write_texs;

        std::ostringstream hlsl;
        hlsl << "cbuffer _MslUniforms : register(b0) { float4 _u[4]; uint4 _grid; };\n";
        std::string tid_decl;
        std::string grid_decl;
        GraphicsHlslContext compute{};

        for (const auto& p : params) {
            if (p.is_device_ptr && p.buffer_index < 8U) {
                res.bound_buffer_mask |= (1U << p.buffer_index);
                res.buffer_strides[p.buffer_index] = static_cast<std::uint8_t>(4 * p.stride_words);
                auto element = p.base_type;
                if (p.lanes == 3 && p.stride_words == 4) {
                    if (compute.padded_float3_buffers.empty()) hlsl << "struct _MslFloat3 { float3 value; float pad; };\n";
                    compute.padded_float3_buffers.insert(p.name);
                    element = "_MslFloat3";
                } else if (element == "packed_float3") element = "float3";
                hlsl << "RWStructuredBuffer<" << element << "> " << p.name
                     << " : register(u" << p.buffer_index << ");\n";
            } else if (p.is_tex_read && p.texture_index < 4U) {
                res.read_texture_mask |= (1U << p.texture_index);
                read_texs[p.name] = p.texture_index;
                hlsl << "Texture2D<float4> " << p.name << " : register(t" << p.texture_index << ");\n";
            } else if (p.is_tex_write && p.texture_index < 4U) {
                res.write_texture_mask |= (1U << p.texture_index);
                write_texs[p.name] = p.texture_index;
                hlsl << "RWTexture2D<float4> " << p.name << " : register(u" << (4U + p.texture_index) << ");\n";
            } else if (p.is_constant_ref) {
                res.uses_uniform_scalar = true;
            } else if (p.is_tid) {
                if (p.base_type == "uint3") tid_decl = "uint3 " + p.name + " = _dtid;";
                else if (p.base_type == "uint2") tid_decl = "uint2 " + p.name + " = _dtid.xy;";
                else tid_decl = "uint " + p.name + " = _dtid.x;";
            } else if (p.is_grid) {
                if (p.base_type == "uint3") grid_decl = "uint3 " + p.name + " = _grid.xyz;";
                else if (p.base_type == "uint2") grid_decl = "uint2 " + p.name + " = _grid.xy;";
                else grid_decl = "uint " + p.name + " = _grid.x;";
            }
        }

        const std::string body_hlsl = lower_msl_tokens_to_hlsl(
            body_toks, 0U, body_toks.size(), uniforms, read_texs, write_texs, compute);

        hlsl << "[numthreads(1, 1, 1)]\n"
             << "void CSMain(uint3 _dtid : SV_DispatchThreadID) {\n";
        if (!tid_decl.empty()) hlsl << "    " << tid_decl << "\n";
        if (!grid_decl.empty()) hlsl << "    " << grid_decl << "\n";
        hlsl << "    " << body_hlsl << "\n}\n";

        res.hlsl_source = hlsl.str();
        res.hlsl_entry = "CSMain";
        res.hlsl_target = "cs_5_0";

        MslIrCompiler ir_comp(GpuShaderStage::compute, params, uniforms, ret_type, false, body_toks);
        if (ir_comp.compile()) {
            res.portable_compute_ir = ir_comp.take_ir();
        }
        return res;
    }

    if (stage == GpuShaderStage::vertex) {
        res.hlsl_entry = "VSMain";
        res.hlsl_target = "vs_5_0";
        std::string ret_type, params_str, body_str;
        const bool has_fn = extract_function(msl_source, entry_name, ret_type, params_str, body_str);
        if (has_fn) {
            const auto params = parse_params(params_str);
            const auto body_toks = tokenize(body_str);
            GraphicsHlslContext gfx{};
            gfx.stage = GpuShaderStage::vertex;
            gfx.returns_struct = (!ret_type.empty() && ret_type != "float4" && ret_type != "half4" && ret_type != "void");
            if (gfx.returns_struct) gfx.vs_out_struct_type = ret_type;

            for (const auto& p : params) {
                if (p.base_type == "float4x4" || p.name == "mvp") {
                    gfx.mvp_param = p.name;
                    gfx.explicit_mvp = (body_str.find(p.name) != std::string::npos);
                } else if (p.is_stage_in || (p.base_type != "float4" && p.base_type != "float2" &&
                                             !p.is_constant_ref && !p.is_device_ptr)) {
                    gfx.stage_in_structs.insert(p.name);
                } else if (p.name == "pos" || p.name == "position") {
                    gfx.direct_aliases[p.name] = "input.pos";
                } else if (p.name == "col" || p.name == "color") {
                    gfx.direct_aliases[p.name] = "input.col";
                } else if (p.name == "uv" || p.name == "texcoord" || p.base_type == "float2") {
                    gfx.direct_aliases[p.name] = "input.uv";
                }
            }
            if (gfx.returns_struct) {
                for (std::size_t i = 0U; i + 1U < body_toks.size(); ++i) {
                    if (body_toks[i].kind == Tok::Kind::ident && body_toks[i].text == gfx.vs_out_struct_type &&
                        body_toks[i + 1U].kind == Tok::Kind::ident) {
                        gfx.vs_out_vars.insert(body_toks[i + 1U].text);
                    }
                }
            }

            const UniformLayout empty_u{};
            const std::unordered_map<std::string, std::uint32_t> empty_t{};
            const std::string body_hlsl = lower_msl_tokens_to_hlsl(
                body_toks, 0U, body_toks.size(), empty_u, empty_t, empty_t, gfx);

            std::ostringstream vs;
            vs << "cbuffer _MvpBuf : register(b0) { float4x4 _mvp; float4 _tint; };\n"
               << "struct VSIn { float4 pos : POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
               << "struct VSOut { float4 pos : SV_POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
               << "VSOut VSMain(VSIn input) {\n"
               << "    " << body_hlsl << "\n}\n";
            res.hlsl_source = vs.str();

            MslIrCompiler ir_comp(GpuShaderStage::vertex, params, empty_u, ret_type, gfx.explicit_mvp, body_toks);
            if (ir_comp.compile()) {
                res.portable_compute_ir = ir_comp.take_ir();
            }
            return res;
        }
        res.hlsl_source =
            "cbuffer _MvpBuf : register(b0) { float4x4 _mvp; float4 _tint; };\n"
            "struct VSIn { float4 pos : POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
            "struct VSOut { float4 pos : SV_POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
            "VSOut VSMain(VSIn input) {\n"
            "    VSOut o;\n"
            "    o.pos = mul(_mvp, input.pos);\n"
            "    o.col = input.col;\n"
            "    o.uv = input.uv;\n"
            "    return o;\n"
            "}\n";
        return res;
    }

    if (stage == GpuShaderStage::fragment) {
        res.hlsl_entry = "PSMain";
        res.hlsl_target = "ps_5_0";
        std::string ret_type, params_str, body_str;
        const bool has_fn = extract_function(msl_source, entry_name, ret_type, params_str, body_str);
        if (has_fn) {
            const auto params = parse_params(params_str);
            const auto body_toks = tokenize(body_str);
            GraphicsHlslContext gfx{};
            gfx.stage = GpuShaderStage::fragment;
            for (const auto& p : params) {
                if (p.is_tex_read) {
                    gfx.sample_texs.insert(p.name);
                } else if (p.is_sampler) {
                    // handled inside .sample()
                } else if (p.is_stage_in || (p.base_type != "float4" && p.base_type != "float2" &&
                                             p.base_type != "float3" && p.base_type != "float" && !p.is_constant_ref)) {
                    gfx.stage_in_structs.insert(p.name);
                } else if (p.is_constant_ref || p.name == "tint") {
                    gfx.direct_aliases[p.name] = "_tint";
                } else if (p.name == "col" || p.name == "color" || p.base_type == "float4") {
                    gfx.direct_aliases[p.name] = "input.col";
                } else if (p.name == "uv" || p.name == "texcoord" || p.base_type == "float2") {
                    gfx.direct_aliases[p.name] = "input.uv";
                }
            }
            const UniformLayout empty_u{};
            const std::unordered_map<std::string, std::uint32_t> empty_t{};
            const std::string body_hlsl = lower_msl_tokens_to_hlsl(
                body_toks, 0U, body_toks.size(), empty_u, empty_t, empty_t, gfx);

            std::ostringstream ps;
            ps << "cbuffer _MvpBuf : register(b0) { float4x4 _mvp; float4 _tint; };\n"
               << "Texture2D _tex0 : register(t0);\n"
               << "SamplerState _samp0 : register(s0);\n"
               << "struct PSIn { float4 pos : SV_POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
               << "float4 PSMain(PSIn input) : SV_TARGET {\n"
               << "    " << body_hlsl << "\n}\n";
            res.hlsl_source = ps.str();

            MslIrCompiler ir_comp(GpuShaderStage::fragment, params, empty_u, ret_type, false, body_toks);
            if (ir_comp.compile()) {
                res.portable_compute_ir = ir_comp.take_ir();
            }
            return res;
        }
        res.hlsl_source =
            "cbuffer _MvpBuf : register(b0) { float4x4 _mvp; float4 _tint; };\n"
            "Texture2D _tex0 : register(t0);\n"
            "SamplerState _samp0 : register(s0);\n"
            "struct PSIn { float4 pos : SV_POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
            "float4 PSMain(PSIn input) : SV_TARGET { return input.col; }\n";
        return res;
    }

    return std::nullopt;
}

} // namespace macosarm
