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
    std::string base_type; // "float", "uint", "int", "float4", struct name, etc.
    bool is_device_ptr{};
    bool is_const{};
    bool is_constant_ref{};
    bool is_tid{};
    bool is_grid{};
    bool is_tex_read{};
    bool is_tex_write{};
    std::uint32_t buffer_index{};
    std::uint32_t texture_index{};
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
            // Strip any [[...]] attributes inside struct fields.
            while (true) {
                const auto a = decl.find("[[");
                if (a == std::string::npos) break;
                const auto b = decl.find("]]", a + 2U);
                if (b == std::string::npos) break;
                decl.erase(a, b + 2U - a);
            }
            decl = trim(decl);
            if (decl.empty()) continue;
            // Parse "<type> <field_name>"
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
            // Extract trailing identifier as parameter name.
            std::size_t end = head.size();
            while (end > 0U && std::isspace(static_cast<unsigned char>(head[end - 1U]))) --end;
            std::size_t id_start = end;
            while (id_start > 0U && is_ident_char(head[id_start - 1U])) --id_start;
            p.name = head.substr(id_start, end - id_start);

            // Extract type identifier before name (ignoring pointer/ref qualifiers).
            std::string type_part = trim(head.substr(0U, id_start));
            while (!type_part.empty() &&
                   (type_part.back() == '*' || type_part.back() == '&' ||
                    std::isspace(static_cast<unsigned char>(type_part.back())))) {
                type_part.pop_back();
            }
            if (p.is_tex_read || p.is_tex_write) {
                p.base_type = "texture2d";
            } else {
                // Take the last identifier token in type_part as base_type (handles custom struct names too!).
                std::size_t te = type_part.size();
                while (te > 0U && std::isspace(static_cast<unsigned char>(type_part[te - 1U]))) --te;
                std::size_t ts = te;
                while (ts > 0U && is_ident_char(type_part[ts - 1U])) --ts;
                p.base_type = type_part.substr(ts, te - ts);
                if (p.base_type == "half") p.base_type = "float";
                else if (p.base_type == "half4") p.base_type = "float4";
                else if (p.base_type == "half2") p.base_type = "float2";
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
    // key: "param.field"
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

// Token-aware MSL -> HLSL 5.0 compute body translator.
[[nodiscard]] std::string lower_msl_tokens_to_hlsl(
    const std::vector<Tok>& toks,
    std::size_t begin,
    std::size_t end,
    const UniformLayout& uniforms,
    const std::unordered_map<std::string, std::uint32_t>& read_texs,
    const std::unordered_map<std::string, std::uint32_t>& write_texs) {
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

        // tex.read(coord) -> tex.Load(int3(int2(coord), 0))
        if (t.kind == Tok::Kind::ident && read_texs.count(t.text) &&
            i + 3U < end && toks[i + 1U].text == "." && toks[i + 2U].text == "read" && toks[i + 3U].text == "(") {
            const std::size_t close_p = find_close_paren(i + 3U);
            const std::string coord = lower_msl_tokens_to_hlsl(toks, i + 4U, close_p, uniforms, read_texs, write_texs);
            if (prev_alnum) out << ' ';
            out << t.text << ".Load(int3(int2(" << coord << "), 0))";
            i = close_p;
            prev_alnum = false;
            continue;
        }

        // tex.write(val, coord) -> tex[uint2(coord)] = (val)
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
                const std::string val = lower_msl_tokens_to_hlsl(toks, i + 4U, comma, uniforms, read_texs, write_texs);
                const std::string coord = lower_msl_tokens_to_hlsl(toks, comma + 1U, close_p, uniforms, read_texs, write_texs);
                if (prev_alnum) out << ' ';
                out << t.text << "[uint2(" << coord << ")] = (" << val << ")";
                i = close_p;
                prev_alnum = false;
                continue;
            }
        }

        // Uniform struct field access: params.field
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

        // Scalar uniform identifier (not preceded by '.')
        if (t.kind == Tok::Kind::ident && (i == begin || toks[i - 1U].text != ".")) {
            if (const auto sit = uniforms.scalars.find(t.text); sit != uniforms.scalars.end()) {
                if (prev_alnum) out << ' ';
                out << hlsl_uniform_expr(sit->second);
                prev_alnum = true;
                continue;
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
            else if (text == "half4") text = "float4";
        }
        const bool cur_alnum = (t.kind == Tok::Kind::ident || t.kind == Tok::Kind::number);
        if (prev_alnum && cur_alnum) out << ' ';
        out << text;
        prev_alnum = cur_alnum;
    }
    return out.str();
}

// ---------- Structured Portable MSL Compute Compiler -> GpuIrInstruction ----------
class ComputeIrCompiler {
public:
    enum class ValKind : std::uint8_t { f32, u32, i32, vec4, uvec2 };

    struct Val {
        ValKind kind{ValKind::f32};
        std::uint8_t reg{}; // vec4: f[reg..reg+3]; uvec2: r[reg..reg+1]
    };

    struct BufInfo {
        std::uint8_t slot{};
        ScalarType scalar_type{ScalarType::f32};
    };

    struct LoopCtx {
        std::vector<std::size_t> break_jmps;
        std::vector<std::size_t> continue_jmps;
    };

    ComputeIrCompiler(
        const std::vector<MslParam>& params,
        const UniformLayout& uniforms,
        std::vector<Tok> toks)
        : uniforms_(uniforms), toks_(std::move(toks)) {
        // Reserve r0..r2 = tid.xyz, r3..r5 = grid.xyz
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
                buf_slots_[p.name] = {static_cast<std::uint8_t>(p.buffer_index & 7U), st};
            } else if (p.is_tex_read && p.texture_index < 4U) {
                read_tex_slots_[p.name] = static_cast<std::uint8_t>(p.texture_index & 3U);
            } else if (p.is_tex_write && p.texture_index < 4U) {
                write_tex_slots_[p.name] = static_cast<std::uint8_t>(p.texture_index & 3U);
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
        if (next_temp_ureg_ + count - 1U > kMaxTempUreg) {
            next_temp_ureg_ = kFirstTempUreg;
        }
        const std::uint8_t r = next_temp_ureg_;
        next_temp_ureg_ = static_cast<std::uint8_t>(next_temp_ureg_ + count);
        return r;
    }
    std::uint8_t alloc_temp_freg(std::uint8_t count = 1U) noexcept {
        if (next_temp_freg_ + count - 1U > kMaxTempFreg) {
            next_temp_freg_ = kFirstTempFreg;
        }
        const std::uint8_t r = next_temp_freg_;
        next_temp_freg_ = static_cast<std::uint8_t>(next_temp_freg_ + count);
        return r;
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

    static bool is_int_kind(ValKind k) noexcept {
        return k == ValKind::u32 || k == ValKind::i32;
    }

    std::uint8_t to_f32(Val v) {
        if (v.kind == ValKind::f32) return v.reg;
        if (v.kind == ValKind::vec4) return v.reg;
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
    std::uint8_t to_vec4(Val v) {
        if (v.kind == ValKind::vec4) return v.reg;
        const std::uint8_t s = to_f32(v);
        const std::uint8_t base = alloc_temp_freg(4U);
        for (std::uint8_t c = 0U; c < 4U; ++c) {
            ir_.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(base + c), s, 0, 0});
        }
        return base;
    }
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
            ir_.push_back({GpuIrOp::cmp_f32, dst, v.reg, z, 1U}); // != 0
            return dst;
        }
        const std::uint8_t z = emit_imm_u32(0U);
        const std::uint8_t dst = alloc_temp_ureg();
        ir_.push_back({GpuIrOp::cmp_u32, dst, to_u32(v), z, 1U});
        return dst;
    }

    static bool is_type_keyword(std::string_view t) noexcept {
        return t == "const" || t == "float" || t == "half" || t == "uint" || t == "int" ||
               t == "uint32_t" || t == "int32_t" || t == "float4" || t == "half4" || t == "uint2";
    }

    static int swizzle_index(std::string_view comp) noexcept {
        if (comp == "x" || comp == "r") return 0;
        if (comp == "y" || comp == "g") return 1;
        if (comp == "z" || comp == "b") return 2;
        if (comp == "w" || comp == "a") return 3;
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
            if (!match(";")) return false;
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
            // Init clause
            reset_temps();
            if (!match(";")) {
                if (peek().kind == Tok::Kind::ident && is_type_keyword(peek().text)) {
                    if (!parse_var_decl(true)) return false;
                } else {
                    if (!parse_simple_stmt()) return false;
                    if (!match(";")) return false;
                }
            }
            // Condition clause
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
            // Capture step clause token range without executing yet (execute after body!)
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
                if (!parse_simple_stmt()) return false;
                if (pos_ != step_end) return false;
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
        ValKind vk = ValKind::f32;
        if (t == "uint" || t == "uint32_t") vk = ValKind::u32;
        else if (t == "int" || t == "int32_t") vk = ValKind::i32;
        else if (t == "float4" || t == "half4") vk = ValKind::vec4;
        else if (t == "uint2") vk = ValKind::uvec2;
        else if (t == "float" || t == "half") vk = ValKind::f32;
        else return false;

        if (peek().kind != Tok::Kind::ident) return false;
        const std::string var = consume().text;
        std::uint8_t reg = 0U;
        if (vk == ValKind::vec4) reg = alloc_var_freg(4U);
        else if (vk == ValKind::f32) reg = alloc_var_freg(1U);
        else if (vk == ValKind::uvec2) reg = alloc_var_ureg(2U);
        else reg = alloc_var_ureg(1U);

        if (match("=")) {
            Val rhs{};
            if (!parse_expr(rhs)) return false;
            emit_store_to_var({vk, reg}, rhs);
        } else {
            // Default-zero initialize declared variable.
            if (vk == ValKind::vec4) {
                for (std::uint8_t c = 0U; c < 4U; ++c) {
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
        if (dst_var.kind == ValKind::vec4) {
            const std::uint8_t src = to_vec4(rhs);
            for (std::uint8_t c = 0U; c < 4U; ++c) {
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
        if (var.kind == ValKind::vec4) {
            const std::uint8_t s = to_vec4(rhs);
            const GpuIrOp irop = (op == "+=") ? GpuIrOp::add_f32
                               : (op == "-=") ? GpuIrOp::sub_f32
                               : (op == "*=") ? GpuIrOp::mul_f32 : GpuIrOp::div_f32;
            for (std::uint8_t c = 0U; c < 4U; ++c) {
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

    bool parse_simple_stmt() {
        // Prefix ++var / --var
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

        // outTex.write(val_vec4, coord_uvec2)
        if (const auto wtit = write_tex_slots_.find(lhs); wtit != write_tex_slots_.end() && match(".")) {
            if (!match("write") || !match("(")) return false;
            Val color{}, coord{};
            if (!parse_expr(color) || !match(",") || !parse_expr(coord) || !match(")")) return false;
            const std::uint8_t cbase = to_vec4(color);
            const std::uint8_t xy = to_uvec2(coord);
            ir_.push_back({GpuIrOp::tex_write_2d, xy, static_cast<std::uint8_t>(xy + 1U), cbase, wtit->second});
            return true;
        }

        // Buffer store: buf[idx] (= | += | -= | *= | /=) expr
        if (match("[")) {
            const auto bit = buf_slots_.find(lhs);
            if (bit == buf_slots_.end()) return false;
            Val idx_v{};
            if (!parse_expr(idx_v) || !match("]")) return false;
            const std::uint8_t idx = to_u32(idx_v);
            const std::string op = consume().text;
            if (op != "=" && op != "+=" && op != "-=" && op != "*=" && op != "/=") return false;
            Val rhs{};
            if (!parse_expr(rhs)) return false;
            if (bit->second.scalar_type == ScalarType::f32) {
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

        // Local variable component assignment: v.x = expr;
        const auto vit = local_vars_.find(lhs);
        if (vit == local_vars_.end()) return false;
        if (match(".")) {
            const int comp = swizzle_index(consume().text);
            if (comp < 0) return false;
            const std::string op = consume().text;
            if (op != "=" && op != "+=" && op != "-=" && op != "*=" && op != "/=") return false;
            Val rhs{};
            if (!parse_expr(rhs)) return false;
            if (vit->second.kind == ValKind::vec4 && comp < 4) {
                Val comp_var{ValKind::f32, static_cast<std::uint8_t>(vit->second.reg + comp)};
                if (op == "=") emit_store_to_var(comp_var, rhs);
                else emit_compound_into_var(comp_var, op, rhs);
                return true;
            }
            if (vit->second.kind == ValKind::uvec2 && comp < 2) {
                Val comp_var{ValKind::u32, static_cast<std::uint8_t>(vit->second.reg + comp)};
                if (op == "=") emit_store_to_var(comp_var, rhs);
                else emit_compound_into_var(comp_var, op, rhs);
                return true;
            }
            return false;
        }

        // Postfix var++ / var--
        if (peek().text == "++" || peek().text == "--") {
            const bool inc = (consume().text == "++");
            if (!is_int_kind(vit->second.kind)) return false;
            const std::uint8_t one = emit_imm_u32(1U);
            ir_.push_back({inc ? GpuIrOp::add_u32 : GpuIrOp::sub_u32, vit->second.reg, vit->second.reg, one, 0});
            return true;
        }

        // Variable assignment / compound assignment
        const std::string op = consume().text;
        if (op != "=" && op != "+=" && op != "-=" && op != "*=" && op != "/=") return false;
        Val rhs{};
        if (!parse_expr(rhs)) return false;
        if (op == "=") emit_store_to_var(vit->second, rhs);
        else emit_compound_into_var(vit->second, op, rhs);
        return true;
    }

    // ---------- Expression Hierarchy ----------
    bool parse_expr(Val& out) {
        if (!parse_lor(out)) return false;
        if (match("?")) {
            const std::uint8_t cond = to_bool_u32(out);
            Val tval{}, fval{};
            if (!parse_expr(tval) || !match(":") || !parse_expr(fval)) return false;
            if (tval.kind == ValKind::vec4 || fval.kind == ValKind::vec4) {
                const std::uint8_t a = to_vec4(tval), b = to_vec4(fval);
                const std::uint8_t d = alloc_temp_freg(4U);
                for (std::uint8_t c = 0U; c < 4U; ++c) {
                    ir_.push_back({GpuIrOp::select_f32, static_cast<std::uint8_t>(d + c),
                        static_cast<std::uint8_t>(a + c), static_cast<std::uint8_t>(b + c), cond});
                }
                out = {ValKind::vec4, d};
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
            if (out.kind == ValKind::vec4 || rhs.kind == ValKind::vec4) {
                const std::uint8_t a = to_vec4(out), b = to_vec4(rhs);
                const std::uint8_t d = alloc_temp_freg(4U);
                for (std::uint8_t c = 0U; c < 4U; ++c) {
                    ir_.push_back({add ? GpuIrOp::add_f32 : GpuIrOp::sub_f32,
                        static_cast<std::uint8_t>(d + c),
                        static_cast<std::uint8_t>(a + c),
                        static_cast<std::uint8_t>(b + c), 0});
                }
                out = {ValKind::vec4, d};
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
            if (op == "%") {
                const std::uint8_t d = alloc_temp_ureg();
                ir_.push_back({GpuIrOp::mod_u32, d, to_u32(out), to_u32(rhs), 0});
                out = {ValKind::u32, d};
            } else if (out.kind == ValKind::vec4 || rhs.kind == ValKind::vec4) {
                const std::uint8_t a = to_vec4(out), b = to_vec4(rhs);
                const std::uint8_t d = alloc_temp_freg(4U);
                for (std::uint8_t c = 0U; c < 4U; ++c) {
                    ir_.push_back({op == "*" ? GpuIrOp::mul_f32 : GpuIrOp::div_f32,
                        static_cast<std::uint8_t>(d + c),
                        static_cast<std::uint8_t>(a + c),
                        static_cast<std::uint8_t>(b + c), 0});
                }
                out = {ValKind::vec4, d};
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
            if (inner.kind == ValKind::vec4) {
                const std::uint8_t d = alloc_temp_freg(4U);
                for (std::uint8_t c = 0U; c < 4U; ++c) {
                    ir_.push_back({GpuIrOp::neg_f32, static_cast<std::uint8_t>(d + c),
                        static_cast<std::uint8_t>(inner.reg + c), 0, 0});
                }
                out = {ValKind::vec4, d};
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
            ir_.push_back({GpuIrOp::cmp_u32, d, b, z, 0U}); // == 0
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
            const int idx = swizzle_index(comp);
            if (idx < 0) return false;
            if (out.kind == ValKind::vec4 && idx < 4) {
                out = {ValKind::f32, static_cast<std::uint8_t>(out.reg + idx)};
            } else if (out.kind == ValKind::uvec2 && idx < 2) {
                out = {ValKind::u32, static_cast<std::uint8_t>(out.reg + idx)};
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

    bool emit_unary_f32_or_vec4(GpuIrOp op, Val arg, Val& out) {
        if (arg.kind == ValKind::vec4) {
            const std::uint8_t d = alloc_temp_freg(4U);
            for (std::uint8_t c = 0U; c < 4U; ++c) {
                ir_.push_back({op, static_cast<std::uint8_t>(d + c), static_cast<std::uint8_t>(arg.reg + c), 0, 0});
            }
            out = {ValKind::vec4, d};
        } else {
            const std::uint8_t d = alloc_temp_freg();
            ir_.push_back({op, d, to_f32(arg), 0, 0});
            out = {ValKind::f32, d};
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
                const float v = std::strtof(num.c_str(), nullptr);
                out = {ValKind::f32, emit_imm_f32(v)};
            } else {
                const auto v = static_cast<std::uint32_t>(std::strtoul(num.c_str(), nullptr, 0));
                out = {ValKind::u32, emit_imm_u32(v)};
            }
            return true;
        }
        if (peek().kind != Tok::Kind::ident) return false;
        const std::string id = consume().text;

        // Read texture method: inTex.read(coord)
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

        // Uniform struct field: params.field
        if (peek().text == "." && peek(1U).kind == Tok::Kind::ident) {
            const std::string key = id + "." + peek(1U).text;
            if (const auto fit = uniforms_.struct_fields.find(key); fit != uniforms_.struct_fields.end()) {
                consume(); // '.'
                consume(); // field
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
            if ((id == "float4" || id == "half4") && (args.size() == 1U || args.size() == 4U)) {
                if (args.size() == 1U) {
                    out = {ValKind::vec4, to_vec4(args[0])};
                    return true;
                }
                const std::uint8_t base = alloc_temp_freg(4U);
                for (std::uint8_t c = 0U; c < 4U; ++c) {
                    ir_.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(base + c), to_f32(args[c]), 0, 0});
                }
                out = {ValKind::vec4, base};
                return true;
            }
            if (id == "sqrt" && args.size() == 1U) return emit_unary_f32_or_vec4(GpuIrOp::sqrt_f32, args[0], out);
            if (id == "rsqrt" && args.size() == 1U) return emit_unary_f32_or_vec4(GpuIrOp::rsqrt_f32, args[0], out);
            if ((id == "abs" || id == "fabs") && args.size() == 1U) return emit_unary_f32_or_vec4(GpuIrOp::abs_f32, args[0], out);
            if (id == "sin" && args.size() == 1U) return emit_unary_f32_or_vec4(GpuIrOp::sin_f32, args[0], out);
            if (id == "cos" && args.size() == 1U) return emit_unary_f32_or_vec4(GpuIrOp::cos_f32, args[0], out);
            if (id == "floor" && args.size() == 1U) return emit_unary_f32_or_vec4(GpuIrOp::floor_f32, args[0], out);
            if (id == "ceil" && args.size() == 1U) return emit_unary_f32_or_vec4(GpuIrOp::ceil_f32, args[0], out);
            if (id == "fract" && args.size() == 1U) return emit_unary_f32_or_vec4(GpuIrOp::fract_f32, args[0], out);
            if (id == "exp2" && args.size() == 1U) return emit_unary_f32_or_vec4(GpuIrOp::exp2_f32, args[0], out);
            if (id == "log2" && args.size() == 1U) return emit_unary_f32_or_vec4(GpuIrOp::log2_f32, args[0], out);
            if (id == "exp" && args.size() == 1U) {
                const std::uint8_t x = to_f32(args[0]);
                const std::uint8_t k = emit_imm_f32(1.4426950408889634f); // log2(e)
                const std::uint8_t scaled = alloc_temp_freg();
                ir_.push_back({GpuIrOp::mul_f32, scaled, x, k, 0});
                const std::uint8_t d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::exp2_f32, d, scaled, 0, 0});
                out = {ValKind::f32, d};
                return true;
            }
            if (id == "log" && args.size() == 1U) {
                const std::uint8_t x = to_f32(args[0]);
                const std::uint8_t l2 = alloc_temp_freg();
                ir_.push_back({GpuIrOp::log2_f32, l2, x, 0, 0});
                const std::uint8_t k = emit_imm_f32(0.6931471805599453f); // ln(2)
                const std::uint8_t d = alloc_temp_freg();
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
                const std::uint8_t d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::pow_f32, d, to_f32(args[0]), to_f32(args[1]), 0});
                out = {ValKind::f32, d};
                return true;
            }
            if ((id == "min" || id == "max") && args.size() == 2U) {
                const bool is_min = (id == "min");
                if (args[0].kind == ValKind::vec4 || args[1].kind == ValKind::vec4) {
                    const std::uint8_t a = to_vec4(args[0]), b = to_vec4(args[1]);
                    const std::uint8_t d = alloc_temp_freg(4U);
                    for (std::uint8_t c = 0U; c < 4U; ++c) {
                        ir_.push_back({is_min ? GpuIrOp::min_f32 : GpuIrOp::max_f32,
                            static_cast<std::uint8_t>(d + c),
                            static_cast<std::uint8_t>(a + c),
                            static_cast<std::uint8_t>(b + c), 0});
                    }
                    out = {ValKind::vec4, d};
                } else if (args[0].kind == ValKind::f32 || args[1].kind == ValKind::f32) {
                    const std::uint8_t d = alloc_temp_freg();
                    ir_.push_back({is_min ? GpuIrOp::min_f32 : GpuIrOp::max_f32, d, to_f32(args[0]), to_f32(args[1]), 0});
                    out = {ValKind::f32, d};
                } else {
                    const bool is_signed = (args[0].kind == ValKind::i32 || args[1].kind == ValKind::i32);
                    const std::uint8_t a = to_u32(args[0]), b = to_u32(args[1]);
                    const std::uint8_t cmp = alloc_temp_ureg();
                    ir_.push_back({is_signed ? GpuIrOp::cmp_i32 : GpuIrOp::cmp_u32, cmp, a, b, is_min ? 2U : 4U});
                    const std::uint8_t d = alloc_temp_ureg();
                    ir_.push_back({GpuIrOp::select_u32, d, a, b, cmp});
                    out = {is_signed ? ValKind::i32 : ValKind::u32, d};
                }
                return true;
            }
            if (id == "fma" && args.size() == 3U) {
                const std::uint8_t prod = alloc_temp_freg(), d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::mul_f32, prod, to_f32(args[0]), to_f32(args[1]), 0});
                ir_.push_back({GpuIrOp::add_f32, d, prod, to_f32(args[2]), 0});
                out = {ValKind::f32, d};
                return true;
            }
            if (id == "clamp" && args.size() == 3U) {
                if (args[0].kind == ValKind::vec4) {
                    const std::uint8_t x = to_vec4(args[0]), lo = to_vec4(args[1]), hi = to_vec4(args[2]);
                    const std::uint8_t d = alloc_temp_freg(4U);
                    for (std::uint8_t c = 0U; c < 4U; ++c) {
                        const std::uint8_t t = alloc_temp_freg();
                        ir_.push_back({GpuIrOp::max_f32, t, static_cast<std::uint8_t>(x + c), static_cast<std::uint8_t>(lo + c), 0});
                        ir_.push_back({GpuIrOp::min_f32, static_cast<std::uint8_t>(d + c), t, static_cast<std::uint8_t>(hi + c), 0});
                    }
                    out = {ValKind::vec4, d};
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
                if (args[0].kind == ValKind::vec4) {
                    const std::uint8_t d = alloc_temp_freg(4U);
                    for (std::uint8_t c = 0U; c < 4U; ++c) {
                        const std::uint8_t t = alloc_temp_freg();
                        ir_.push_back({GpuIrOp::max_f32, t, static_cast<std::uint8_t>(args[0].reg + c), z, 0});
                        ir_.push_back({GpuIrOp::min_f32, static_cast<std::uint8_t>(d + c), t, one, 0});
                    }
                    out = {ValKind::vec4, d};
                } else {
                    const std::uint8_t t = alloc_temp_freg(), d = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::max_f32, t, to_f32(args[0]), z, 0});
                    ir_.push_back({GpuIrOp::min_f32, d, t, one, 0});
                    out = {ValKind::f32, d};
                }
                return true;
            }
            if (id == "mix" && args.size() == 3U) {
                if (args[0].kind == ValKind::vec4 || args[1].kind == ValKind::vec4) {
                    const std::uint8_t a = to_vec4(args[0]), b = to_vec4(args[1]), t = to_vec4(args[2]);
                    const std::uint8_t d = alloc_temp_freg(4U);
                    for (std::uint8_t c = 0U; c < 4U; ++c) {
                        const std::uint8_t diff = alloc_temp_freg(), prod = alloc_temp_freg();
                        ir_.push_back({GpuIrOp::sub_f32, diff, static_cast<std::uint8_t>(b + c), static_cast<std::uint8_t>(a + c), 0});
                        ir_.push_back({GpuIrOp::mul_f32, prod, diff, static_cast<std::uint8_t>(t + c), 0});
                        ir_.push_back({GpuIrOp::add_f32, static_cast<std::uint8_t>(d + c), static_cast<std::uint8_t>(a + c), prod, 0});
                    }
                    out = {ValKind::vec4, d};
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
            if (id == "step" && args.size() == 2U) {
                const std::uint8_t cmp = alloc_temp_ureg();
                ir_.push_back({GpuIrOp::cmp_f32, cmp, to_f32(args[1]), to_f32(args[0]), 5U}); // x >= edge
                const std::uint8_t d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::select_f32, d, emit_imm_f32(1.0f), emit_imm_f32(0.0f), cmp});
                out = {ValKind::f32, d};
                return true;
            }
            if (id == "smoothstep" && args.size() == 3U) {
                const std::uint8_t e0 = to_f32(args[0]), e1 = to_f32(args[1]), x = to_f32(args[2]);
                const std::uint8_t num = alloc_temp_freg(), den = alloc_temp_freg(), q = alloc_temp_freg();
                ir_.push_back({GpuIrOp::sub_f32, num, x, e0, 0});
                ir_.push_back({GpuIrOp::sub_f32, den, e1, e0, 0});
                ir_.push_back({GpuIrOp::div_f32, q, num, den, 0});
                const std::uint8_t t0 = alloc_temp_freg(), t = alloc_temp_freg();
                ir_.push_back({GpuIrOp::max_f32, t0, q, emit_imm_f32(0.0f), 0});
                ir_.push_back({GpuIrOp::min_f32, t, t0, emit_imm_f32(1.0f), 0});
                // t * t * (3 - 2 * t)
                const std::uint8_t t2 = alloc_temp_freg(), two_t = alloc_temp_freg(), m = alloc_temp_freg(), d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::mul_f32, t2, t, t, 0});
                ir_.push_back({GpuIrOp::mul_f32, two_t, emit_imm_f32(2.0f), t, 0});
                ir_.push_back({GpuIrOp::sub_f32, m, emit_imm_f32(3.0f), two_t, 0});
                ir_.push_back({GpuIrOp::mul_f32, d, t2, m, 0});
                out = {ValKind::f32, d};
                return true;
            }
            if (id == "dot" && args.size() == 2U) {
                const std::uint8_t a = to_vec4(args[0]), b = to_vec4(args[1]);
                std::uint8_t acc = alloc_temp_freg();
                ir_.push_back({GpuIrOp::mul_f32, acc, a, b, 0});
                for (std::uint8_t c = 1U; c < 4U; ++c) {
                    const std::uint8_t p = alloc_temp_freg(), sum = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::mul_f32, p, static_cast<std::uint8_t>(a + c), static_cast<std::uint8_t>(b + c), 0});
                    ir_.push_back({GpuIrOp::add_f32, sum, acc, p, 0});
                    acc = sum;
                }
                out = {ValKind::f32, acc};
                return true;
            }
            if (id == "length" && args.size() == 1U) {
                const std::uint8_t a = to_vec4(args[0]);
                std::uint8_t acc = alloc_temp_freg();
                ir_.push_back({GpuIrOp::mul_f32, acc, a, a, 0});
                for (std::uint8_t c = 1U; c < 4U; ++c) {
                    const std::uint8_t p = alloc_temp_freg(), sum = alloc_temp_freg();
                    ir_.push_back({GpuIrOp::mul_f32, p, static_cast<std::uint8_t>(a + c), static_cast<std::uint8_t>(a + c), 0});
                    ir_.push_back({GpuIrOp::add_f32, sum, acc, p, 0});
                    acc = sum;
                }
                const std::uint8_t d = alloc_temp_freg();
                ir_.push_back({GpuIrOp::sqrt_f32, d, acc, 0, 0});
                out = {ValKind::f32, d};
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
            if (bit->second.scalar_type == ScalarType::f32) {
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

        // Thread position / grid size
        if (id == tid_name_) {
            if (match(".")) {
                const std::string c = consume().text;
                const std::uint8_t r = (c == "y") ? 1U : (c == "z" ? 2U : 0U);
                out = {ValKind::u32, r};
            } else {
                out = tid_is_vec_ ? Val{ValKind::uvec2, 0U} : Val{ValKind::u32, 0U};
            }
            return true;
        }
        if (id == grid_name_) {
            if (match(".")) {
                const std::string c = consume().text;
                const std::uint8_t r = (c == "y") ? 4U : (c == "z" ? 5U : 3U);
                out = {ValKind::u32, r};
            } else {
                out = grid_is_vec_ ? Val{ValKind::uvec2, 3U} : Val{ValKind::u32, 3U};
            }
            return true;
        }

        // Scalar uniform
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

        // Local variable
        if (const auto lit = local_vars_.find(id); lit != local_vars_.end()) {
            out = lit->second;
            return true;
        }
        return false;
    }

    const UniformLayout& uniforms_;
    std::vector<Tok> toks_;
    std::size_t pos_{0U};
    std::string tid_name_;
    bool tid_is_vec_{};
    std::string grid_name_;
    bool grid_is_vec_{};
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
        std::string params_str, body_str;
        if (!extract_function(msl_source, entry_name, params_str, body_str)) return std::nullopt;
        const auto structs = parse_structs(msl_source);
        const auto params = parse_params(params_str);
        const auto uniforms = build_uniform_layout(params, structs);
        const auto body_toks = tokenize(body_str);

        std::unordered_map<std::string, std::uint32_t> read_texs;
        std::unordered_map<std::string, std::uint32_t> write_texs;

        // Emit HLSL Shader Model 5.0 compute shader!
        std::ostringstream hlsl;
        hlsl << "cbuffer _MslUniforms : register(b0) { float4 _u[4]; uint4 _grid; };\n";
        std::string tid_decl;
        std::string grid_decl;

        for (const auto& p : params) {
            if (p.is_device_ptr && p.buffer_index < 8U) {
                res.bound_buffer_mask |= (1U << p.buffer_index);
                hlsl << "RWStructuredBuffer<" << p.base_type << "> " << p.name
                     << " : register(u" << p.buffer_index << ");\n";
            } else if (p.is_tex_read && p.texture_index < 4U) {
                res.read_texture_mask |= (1U << p.texture_index);
                read_texs[p.name] = p.texture_index;
                hlsl << "Texture2D<float4> " << p.name
                     << " : register(t" << p.texture_index << ");\n";
            } else if (p.is_tex_write && p.texture_index < 4U) {
                res.write_texture_mask |= (1U << p.texture_index);
                write_texs[p.name] = p.texture_index;
                hlsl << "RWTexture2D<float4> " << p.name
                     << " : register(u" << (4U + p.texture_index) << ");\n";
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
            body_toks, 0U, body_toks.size(), uniforms, read_texs, write_texs);

        hlsl << "[numthreads(1, 1, 1)]\n"
             << "void CSMain(uint3 _dtid : SV_DispatchThreadID) {\n";
        if (!tid_decl.empty()) hlsl << "    " << tid_decl << "\n";
        if (!grid_decl.empty()) hlsl << "    " << grid_decl << "\n";
        hlsl << "    " << body_hlsl << "\n}\n";

        res.hlsl_source = hlsl.str();
        res.hlsl_entry = "CSMain";
        res.hlsl_target = "cs_5_0";

        // Compile into portable GpuIrInstruction bytecode for software reference backend.
        ComputeIrCompiler ir_comp(params, uniforms, body_toks);
        if (ir_comp.compile()) {
            res.portable_compute_ir = ir_comp.take_ir();
        }
        return res;
    }

    if (stage == GpuShaderStage::vertex) {
        // Emit HLSL 5.0 vertex shader supporting 4x4 MVP matrix, RGBA vertex color, and UV coordinates.
        res.hlsl_entry = "VSMain";
        res.hlsl_target = "vs_5_0";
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
        std::string params_str, body_str;
        const bool has_fn = extract_function(msl_source, entry_name, params_str, body_str);
        const bool uses_tex = (has_fn && (body_str.find(".sample(") != std::string::npos ||
                                          params_str.find("texture2d") != std::string::npos)) ||
                              msl_source.find("texture2d") != std::string::npos;
        const bool uses_tint = has_fn && (body_str.find("tint") != std::string::npos ||
                                          params_str.find("tint") != std::string::npos);
        res.hlsl_entry = "PSMain";
        res.hlsl_target = "ps_5_0";
        std::ostringstream ps;
        ps << "cbuffer _MvpBuf : register(b0) { float4x4 _mvp; float4 _tint; };\n"
           << "Texture2D _tex0 : register(t0);\n"
           << "SamplerState _samp0 : register(s0);\n"
           << "struct PSIn { float4 pos : SV_POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
           << "float4 PSMain(PSIn input) : SV_TARGET {\n";
        if (uses_tex) {
            ps << "    float4 _s = _tex0.Sample(_samp0, input.uv);\n";
            if (uses_tint) {
                ps << "    return _s * input.col * _tint;\n";
            } else {
                ps << "    return _s * input.col;\n";
            }
        } else if (uses_tint) {
            ps << "    return input.col * _tint;\n";
        } else {
            ps << "    return input.col;\n";
        }
        ps << "}\n";
        res.hlsl_source = ps.str();
        return res;
    }

    return std::nullopt;
}

} // namespace macosarm
