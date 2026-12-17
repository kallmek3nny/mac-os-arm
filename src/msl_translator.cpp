#include "macosarm/msl_translator.hpp"

#include <algorithm>
#include <bit>
#include <cctype>
#include <cstdlib>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace macosarm {
namespace {

struct MslParam {
    std::string name;
    std::string base_type; // "float", "uint", "int", "float4", etc.
    bool is_device_ptr{};
    bool is_const{};
    bool is_constant_ref{};
    bool is_tid{};
    bool is_grid{};
    std::uint32_t buffer_index{};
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

// Find matching closing delimiter starting at open_pos.
[[nodiscard]] std::size_t find_matching(std::string_view s, std::size_t open_pos, char open_ch, char close_ch) noexcept {
    int depth = 0;
    for (std::size_t i = open_pos; i < s.size(); ++i) {
        if (s[i] == open_ch) ++depth;
        else if (s[i] == close_ch) {
            if (--depth == 0) return i;
        }
    }
    return std::string_view::npos;
}

// Extract parameter list and body of `stage_kw ... entry_name(params) { body }`.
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
    for (std::size_t i = 0U; i <= param_list.size(); ++i) {
        if (i < param_list.size()) {
            if (param_list[i] == '[' || param_list[i] == '(') ++bracket;
            else if (param_list[i] == ']' || param_list[i] == ')') --bracket;
        }
        if (i == param_list.size() || (param_list[i] == ',' && bracket == 0)) {
            const std::string item = trim(param_list.substr(start, i - start));
            start = i + 1U;
            if (item.empty()) continue;

            MslParam p{};
            std::string decl = item;
            const auto attr_pos = item.find("[[");
            if (attr_pos != std::string::npos) {
                const auto attr_end = item.find("]]", attr_pos);
                const std::string attr = attr_end != std::string::npos
                    ? item.substr(attr_pos + 2U, attr_end - attr_pos - 2U)
                    : std::string{};
                decl = trim(item.substr(0U, attr_pos));
                if (attr.find("thread_position_in_grid") != std::string::npos) {
                    p.is_tid = true;
                } else if (attr.find("threads_per_grid") != std::string::npos) {
                    p.is_grid = true;
                } else if (const auto bp = attr.find("buffer("); bp != std::string::npos) {
                    p.buffer_index = static_cast<std::uint32_t>(std::strtoul(attr.c_str() + bp + 7U, nullptr, 10));
                }
            }
            if (decl.find("device") != std::string::npos || decl.find('*') != std::string::npos) {
                p.is_device_ptr = true;
            }
            if (decl.find("constant") != std::string::npos && !p.is_device_ptr) {
                p.is_constant_ref = true;
            }
            if (decl.find("const") != std::string::npos) {
                p.is_const = true;
            }
            // Extract trailing identifier as parameter name.
            std::size_t end = decl.size();
            while (end > 0U && !is_ident_char(decl[end - 1U])) --end;
            std::size_t beg = end;
            while (beg > 0U && is_ident_char(decl[beg - 1U])) --beg;
            p.name = decl.substr(beg, end - beg);

            if (decl.find("uint3") != std::string::npos) p.base_type = "uint3";
            else if (decl.find("uint2") != std::string::npos) p.base_type = "uint2";
            else if (decl.find("uint") != std::string::npos) p.base_type = "uint";
            else if (decl.find("int") != std::string::npos) p.base_type = "int";
            else if (decl.find("float4") != std::string::npos) p.base_type = "float4";
            else if (decl.find("float3") != std::string::npos) p.base_type = "float3";
            else if (decl.find("float2") != std::string::npos) p.base_type = "float2";
            else p.base_type = "float";

            if (!p.name.empty()) out.push_back(std::move(p));
        }
    }
    return out;
}

// Replace standalone identifier occurrences (not preceded/followed by ident char or '.').
[[nodiscard]] std::string replace_ident(std::string_view text, std::string_view from, std::string_view to) {
    std::string out;
    out.reserve(text.size() + 32U);
    std::size_t i = 0U;
    while (i < text.size()) {
        if (is_ident_start(text[i])) {
            const std::size_t start = i;
            while (i < text.size() && is_ident_char(text[i])) ++i;
            const std::string_view tok = text.substr(start, i - start);
            const bool member = (start > 0U && text[start - 1U] == '.');
            if (!member && tok == from) out.append(to);
            else out.append(tok);
        } else {
            out.push_back(text[i++]);
        }
    }
    return out;
}

// ---------- Portable MSL Compute Expression Compiler -> GpuIrInstruction ----------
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
        if (is_ident_start(s[i])) {
            const std::size_t st = i;
            while (i < s.size() && is_ident_char(s[i])) ++i;
            out.push_back({Tok::Kind::ident, std::string(s.substr(st, i - st))});
        } else if (std::isdigit(static_cast<unsigned char>(s[i])) ||
                   (s[i] == '.' && i + 1U < s.size() && std::isdigit(static_cast<unsigned char>(s[i + 1U])))) {
            const std::size_t st = i;
            while (i < s.size() && (std::isalnum(static_cast<unsigned char>(s[i])) || s[i] == '.')) ++i;
            out.push_back({Tok::Kind::number, std::string(s.substr(st, i - st))});
        } else {
            out.push_back({Tok::Kind::sym, std::string(1U, s[i++])});
        }
    }
    out.push_back({Tok::Kind::eof, {}});
    return out;
}

class ComputeIrCompiler {
public:
    ComputeIrCompiler(const std::vector<MslParam>& params, std::vector<Tok> toks)
        : toks_(std::move(toks)) {
        for (const auto& p : params) {
            if (p.is_tid) {
                tid_name_ = p.name;
                // Reserve r0 = tid.x, r1 = tid.y, r2 = tid.z
                ir_.push_back({GpuIrOp::get_tid_x, 0, 0, 0, 0});
                ir_.push_back({GpuIrOp::get_tid_y, 1, 0, 0, 0});
                ir_.push_back({GpuIrOp::get_tid_z, 2, 0, 0, 0});
            } else if (p.is_grid) {
                grid_name_ = p.name;
                ir_.push_back({GpuIrOp::get_grid_x, 3, 0, 0, 0});
            } else if (p.is_device_ptr) {
                buf_slots_[p.name] = static_cast<std::uint8_t>(p.buffer_index & 7U);
            } else if (p.is_constant_ref) {
                uniform_slots_[p.name] = next_uniform_++;
            }
        }
    }

    [[nodiscard]] bool compile() {
        while (peek().kind != Tok::Kind::eof) {
            if (peek().text == ";") { consume(); continue; }
            if (!parse_stmt()) return false;
        }
        ir_.push_back({GpuIrOp::ret, 0, 0, 0, 0});
        return true;
    }

    [[nodiscard]] std::vector<GpuIrInstruction> take_ir() { return std::move(ir_); }

private:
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
    std::uint8_t alloc_freg() noexcept {
        const std::uint8_t r = next_freg_;
        if (next_freg_ < 31U) ++next_freg_;
        return r;
    }
    std::uint8_t alloc_ureg() noexcept {
        const std::uint8_t r = next_ureg_;
        if (next_ureg_ < 31U) ++next_ureg_;
        return r;
    }

    bool parse_stmt() {
        // Optional type declaration: float v = expr; or uint idx = expr;
        if (peek().kind == Tok::Kind::ident &&
            (peek().text == "float" || peek().text == "const" || peek().text == "uint" || peek().text == "int")) {
            bool is_int = (peek().text == "uint" || peek().text == "int");
            if (peek().text == "const") {
                consume();
                is_int = (peek().text == "uint" || peek().text == "int");
            }
            consume(); // type
            if (peek().kind != Tok::Kind::ident) return false;
            const std::string var = consume().text;
            if (!match("=")) return false;
            if (is_int) {
                std::uint8_t r = 0;
                if (!parse_u32_expr(r)) return false;
                local_uregs_[var] = r;
            } else {
                std::uint8_t f = 0;
                if (!parse_f32_expr(f)) return false;
                local_fregs_[var] = f;
            }
            return match(";");
        }

        // Assignment: buf[idx] = expr; OR local = expr;
        if (peek().kind != Tok::Kind::ident) return false;
        const std::string lhs = consume().text;
        if (match("[")) {
            const auto bit = buf_slots_.find(lhs);
            if (bit == buf_slots_.end()) return false;
            std::uint8_t idx_reg = 0;
            if (!parse_u32_expr(idx_reg)) return false;
            if (!match("]") || !match("=")) return false;
            std::uint8_t val_freg = 0;
            if (!parse_f32_expr(val_freg)) return false;
            ir_.push_back({GpuIrOp::store_f32, bit->second, idx_reg, val_freg, 0});
            return match(";");
        }
        if (match("=")) {
            std::uint8_t val_freg = 0;
            if (!parse_f32_expr(val_freg)) return false;
            local_fregs_[lhs] = val_freg;
            return match(";");
        }
        return false;
    }

    bool parse_u32_expr(std::uint8_t& out_reg) {
        if (!parse_u32_term(out_reg)) return false;
        while (peek().text == "+" || peek().text == "-") {
            const bool add = (consume().text == "+");
            std::uint8_t rhs = 0;
            if (!parse_u32_term(rhs)) return false;
            const std::uint8_t dst = alloc_ureg();
            ir_.push_back({add ? GpuIrOp::add_u32 : GpuIrOp::sub_u32, dst, out_reg, rhs, 0});
            out_reg = dst;
        }
        return true;
    }

    bool parse_u32_term(std::uint8_t& out_reg) {
        if (!parse_u32_primary(out_reg)) return false;
        while (peek().text == "*") {
            consume();
            std::uint8_t rhs = 0;
            if (!parse_u32_primary(rhs)) return false;
            const std::uint8_t dst = alloc_ureg();
            ir_.push_back({GpuIrOp::mul_u32, dst, out_reg, rhs, 0});
            out_reg = dst;
        }
        return true;
    }

    bool parse_u32_primary(std::uint8_t& out_reg) {
        if (match("(")) {
            if (!parse_u32_expr(out_reg)) return false;
            return match(")");
        }
        if (peek().kind == Tok::Kind::number) {
            const auto imm = static_cast<std::uint32_t>(std::strtoul(consume().text.c_str(), nullptr, 0));
            out_reg = alloc_ureg();
            ir_.push_back({GpuIrOp::mov_imm_u32, out_reg, 0, 0, imm});
            return true;
        }
        if (peek().kind == Tok::Kind::ident) {
            const std::string id = consume().text;
            if (id == tid_name_) {
                if (match(".")) {
                    const std::string comp = consume().text;
                    out_reg = (comp == "y") ? 1U : (comp == "z" ? 2U : 0U);
                } else {
                    out_reg = 0U;
                }
                return true;
            }
            if (id == grid_name_) {
                if (match(".")) (void)consume();
                out_reg = 3U;
                return true;
            }
            if (const auto lit = local_uregs_.find(id); lit != local_uregs_.end()) {
                out_reg = lit->second;
                return true;
            }
        }
        return false;
    }

    bool parse_f32_expr(std::uint8_t& out_freg) {
        if (!parse_f32_term(out_freg)) return false;
        while (peek().text == "+" || peek().text == "-") {
            const bool add = (consume().text == "+");
            std::uint8_t rhs = 0;
            if (!parse_f32_term(rhs)) return false;
            const std::uint8_t dst = alloc_freg();
            ir_.push_back({add ? GpuIrOp::add_f32 : GpuIrOp::sub_f32, dst, out_freg, rhs, 0});
            out_freg = dst;
        }
        return true;
    }

    bool parse_f32_term(std::uint8_t& out_freg) {
        if (!parse_f32_unary(out_freg)) return false;
        while (peek().text == "*" || peek().text == "/") {
            const bool mul = (consume().text == "*");
            std::uint8_t rhs = 0;
            if (!parse_f32_unary(rhs)) return false;
            const std::uint8_t dst = alloc_freg();
            ir_.push_back({mul ? GpuIrOp::mul_f32 : GpuIrOp::div_f32, dst, out_freg, rhs, 0});
            out_freg = dst;
        }
        return true;
    }

    bool parse_f32_unary(std::uint8_t& out_freg) {
        if (match("-")) {
            std::uint8_t inner = 0;
            if (!parse_f32_unary(inner)) return false;
            const std::uint8_t zero = alloc_freg();
            ir_.push_back({GpuIrOp::mov_imm_f32, zero, 0, 0, 0U});
            out_freg = alloc_freg();
            ir_.push_back({GpuIrOp::sub_f32, out_freg, zero, inner, 0});
            return true;
        }
        return parse_f32_primary(out_freg);
    }

    bool parse_f32_primary(std::uint8_t& out_freg) {
        if (match("(")) {
            if (!parse_f32_expr(out_freg)) return false;
            return match(")");
        }
        if (peek().kind == Tok::Kind::number) {
            const float val = std::strtof(consume().text.c_str(), nullptr);
            out_freg = alloc_freg();
            ir_.push_back({GpuIrOp::mov_imm_f32, out_freg, 0, 0, std::bit_cast<std::uint32_t>(val)});
            return true;
        }
        if (peek().kind == Tok::Kind::ident) {
            const std::string id = consume().text;
            // Built-in functions: sqrt(x), min(a,b), max(a,b), fma(a,b,c), clamp(x,lo,hi), float(u)
            if (match("(")) {
                if (id == "sqrt") {
                    std::uint8_t a = 0;
                    if (!parse_f32_expr(a) || !match(")")) return false;
                    out_freg = alloc_freg();
                    ir_.push_back({GpuIrOp::sqrt_f32, out_freg, a, 0, 0});
                    return true;
                }
                if (id == "min" || id == "max") {
                    std::uint8_t a = 0, b = 0;
                    if (!parse_f32_expr(a) || !match(",") || !parse_f32_expr(b) || !match(")")) return false;
                    out_freg = alloc_freg();
                    ir_.push_back({id == "min" ? GpuIrOp::min_f32 : GpuIrOp::max_f32, out_freg, a, b, 0});
                    return true;
                }
                if (id == "fma") {
                    std::uint8_t a = 0, b = 0, c = 0;
                    if (!parse_f32_expr(a) || !match(",") || !parse_f32_expr(b) || !match(",") ||
                        !parse_f32_expr(c) || !match(")")) return false;
                    const std::uint8_t prod = alloc_freg();
                    ir_.push_back({GpuIrOp::mul_f32, prod, a, b, 0});
                    out_freg = alloc_freg();
                    ir_.push_back({GpuIrOp::add_f32, out_freg, prod, c, 0});
                    return true;
                }
                if (id == "clamp") {
                    std::uint8_t x = 0, lo = 0, hi = 0;
                    if (!parse_f32_expr(x) || !match(",") || !parse_f32_expr(lo) || !match(",") ||
                        !parse_f32_expr(hi) || !match(")")) return false;
                    const std::uint8_t t = alloc_freg();
                    ir_.push_back({GpuIrOp::max_f32, t, x, lo, 0});
                    out_freg = alloc_freg();
                    ir_.push_back({GpuIrOp::min_f32, out_freg, t, hi, 0});
                    return true;
                }
                if (id == "float") {
                    std::uint8_t u = 0;
                    if (!parse_u32_expr(u) || !match(")")) return false;
                    out_freg = alloc_freg();
                    ir_.push_back({GpuIrOp::u32_to_f32, out_freg, u, 0, 0});
                    return true;
                }
                return false;
            }
            // Buffer indexed load: x[idx]
            if (match("[")) {
                const auto bit = buf_slots_.find(id);
                if (bit == buf_slots_.end()) return false;
                std::uint8_t idx_reg = 0;
                if (!parse_u32_expr(idx_reg) || !match("]")) return false;
                out_freg = alloc_freg();
                ir_.push_back({GpuIrOp::load_f32, out_freg, bit->second, idx_reg, 0});
                return true;
            }
            if (const auto uit = uniform_slots_.find(id); uit != uniform_slots_.end()) {
                out_freg = alloc_freg();
                ir_.push_back({GpuIrOp::load_uniform_f32, out_freg, 0, 0, uit->second});
                return true;
            }
            if (const auto lit = local_fregs_.find(id); lit != local_fregs_.end()) {
                out_freg = lit->second;
                return true;
            }
            if (id == tid_name_) {
                out_freg = alloc_freg();
                ir_.push_back({GpuIrOp::u32_to_f32, out_freg, 0, 0, 0});
                return true;
            }
        }
        return false;
    }

    std::vector<Tok> toks_;
    std::size_t pos_{0U};
    std::string tid_name_;
    std::string grid_name_;
    std::unordered_map<std::string, std::uint8_t> buf_slots_;
    std::unordered_map<std::string, std::uint32_t> uniform_slots_;
    std::unordered_map<std::string, std::uint8_t> local_fregs_;
    std::unordered_map<std::string, std::uint8_t> local_uregs_;
    std::uint32_t next_uniform_{0U};
    std::uint8_t next_freg_{0U};
    std::uint8_t next_ureg_{4U};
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
        const auto params = parse_params(params_str);

        // Emit HLSL Shader Model 5.0 compute shader!
        std::ostringstream hlsl;
        hlsl << "cbuffer _MslUniforms : register(b0) { float4 _u[4]; uint4 _grid; };\n";
        std::uint32_t uniform_idx = 0U;
        std::string tid_decl;
        std::string grid_decl;
        std::string body_hlsl = body_str;
        body_hlsl = replace_ident(body_hlsl, "fma", "mad");
        body_hlsl = replace_ident(body_hlsl, "fract", "frac");
        body_hlsl = replace_ident(body_hlsl, "mix", "lerp");

        for (const auto& p : params) {
            if (p.is_device_ptr && p.buffer_index < 8U) {
                res.bound_buffer_mask |= (1U << p.buffer_index);
                hlsl << "RWStructuredBuffer<" << p.base_type << "> " << p.name
                     << " : register(u" << p.buffer_index << ");\n";
            } else if (p.is_constant_ref && uniform_idx < 16U) {
                res.uses_uniform_scalar = true;
                static constexpr char kSwiz[4] = {'x', 'y', 'z', 'w'};
                const std::string repl = "_u[" + std::to_string(uniform_idx / 4U) + "]." + kSwiz[uniform_idx % 4U];
                body_hlsl = replace_ident(body_hlsl, p.name, repl);
                ++uniform_idx;
            } else if (p.is_tid) {
                if (p.base_type == "uint3") tid_decl = "uint3 " + p.name + " = _dtid;";
                else if (p.base_type == "uint2") tid_decl = "uint2 " + p.name + " = _dtid.xy;";
                else tid_decl = "uint " + p.name + " = _dtid.x;";
            } else if (p.is_grid) {
                if (p.base_type == "uint3") grid_decl = "uint3 " + p.name + " = _grid.xyz;";
                else grid_decl = "uint " + p.name + " = _grid.x;";
            }
        }
        hlsl << "[numthreads(1, 1, 1)]\n"
             << "void CSMain(uint3 _dtid : SV_DispatchThreadID) {\n";
        if (!tid_decl.empty()) hlsl << "    " << tid_decl << "\n";
        if (!grid_decl.empty()) hlsl << "    " << grid_decl << "\n";
        hlsl << "    " << body_hlsl << "\n}\n";

        res.hlsl_source = hlsl.str();
        res.hlsl_entry = "CSMain";
        res.hlsl_target = "cs_5_0";

        // Also compile into portable GpuIrInstruction bytecode for software reference backend.
        ComputeIrCompiler ir_comp(params, tokenize(body_str));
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
