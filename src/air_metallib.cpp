#include "macosarm/air_metallib.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace macosarm {
namespace {

constexpr std::uint32_t kMetallibMagic = 0x424c544dU;       // "MTLB"
constexpr std::uint32_t kBitcodeMagic = 0xdec04342U;        // "BC\xc0\xde"
constexpr std::uint32_t kDarwinBitcodeWrapper = 0x0b17c0deU; // Darwin BC wrapper

[[nodiscard]] std::uint16_t read_u16_le(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 2U > b.size()) return 0U;
    return static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(std::to_integer<unsigned char>(b[off])) |
        (static_cast<std::uint16_t>(std::to_integer<unsigned char>(b[off + 1U])) << 8U));
}

[[nodiscard]] std::uint32_t read_u32_le(std::span<const std::byte> b, std::size_t off) noexcept {
    if (off + 4U > b.size()) return 0U;
    return static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off])) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 1U])) << 8U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 2U])) << 16U) |
        (static_cast<std::uint32_t>(std::to_integer<unsigned char>(b[off + 3U])) << 24U);
}

[[nodiscard]] std::uint64_t read_u64_le(std::span<const std::byte> b, std::size_t off) noexcept {
    return static_cast<std::uint64_t>(read_u32_le(b, off)) |
        (static_cast<std::uint64_t>(read_u32_le(b, off + 4U)) << 32U);
}

void append_u16_le(std::vector<std::byte>& out, std::uint16_t v) {
    out.push_back(static_cast<std::byte>(v & 0xffU));
    out.push_back(static_cast<std::byte>((v >> 8U) & 0xffU));
}

void append_u32_le(std::vector<std::byte>& out, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::byte>((v >> (i * 8)) & 0xffU));
}

void append_u64_le(std::vector<std::byte>& out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<std::byte>((v >> (i * 8)) & 0xffU));
}

void write_u64_le(std::vector<std::byte>& out, std::size_t off, std::uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) {
        out[off + static_cast<std::size_t>(i)] = static_cast<std::byte>((v >> (i * 8)) & 0xffU);
    }
}

[[nodiscard]] std::span<const std::byte> unwrap_bitcode(std::span<const std::byte> raw) noexcept {
    if (raw.size() < 4U) return {};
    const std::uint32_t magic = read_u32_le(raw, 0U);
    if (magic == kDarwinBitcodeWrapper) {
        if (raw.size() < 20U) return {};
        const std::uint32_t off = read_u32_le(raw, 8U);
        const std::uint32_t sz = read_u32_le(raw, 12U);
        if (off > raw.size() || sz > raw.size() - off || sz < 4U) return {};
        raw = raw.subspan(off, sz);
        if (read_u32_le(raw, 0U) != kBitcodeMagic) return {};
        return raw;
    }
    if (magic == kBitcodeMagic) return raw;
    return {};
}

// ---------- Zero-Dependency LLVM Bitstream Reader ----------

struct BitReader {
    std::span<const std::byte> data;
    std::size_t bitpos{0U};
    bool ok{true};

    [[nodiscard]] std::size_t total_bits() const noexcept { return data.size() * 8U; }
    [[nodiscard]] bool at_end() const noexcept { return !ok || bitpos >= total_bits(); }

    [[nodiscard]] std::uint64_t read_bits(std::uint32_t n) noexcept {
        if (!ok || n > 64U || bitpos + n > total_bits()) {
            ok = false;
            return 0U;
        }
        std::uint64_t val = 0U;
        for (std::uint32_t i = 0U; i < n; ++i) {
            const std::uint8_t byte = std::to_integer<std::uint8_t>(data[bitpos >> 3U]);
            val |= static_cast<std::uint64_t>((byte >> (bitpos & 7U)) & 1U) << i;
            ++bitpos;
        }
        return val;
    }

    [[nodiscard]] std::uint64_t read_vbr(std::uint32_t width) noexcept {
        if (!ok || width < 2U || width > 32U) {
            ok = false;
            return 0U;
        }
        std::uint64_t val = 0U;
        std::uint32_t shift = 0U;
        const std::uint64_t mask = (std::uint64_t{1} << (width - 1U)) - 1U;
        const std::uint64_t cont = std::uint64_t{1} << (width - 1U);
        for (int guard = 0; guard < 16 && ok; ++guard) {
            const std::uint64_t chunk = read_bits(width);
            if (shift < 64U) val |= (chunk & mask) << shift;
            if ((chunk & cont) == 0U) return val;
            shift += width - 1U;
        }
        ok = false;
        return 0U;
    }

    void align32() noexcept {
        const std::size_t rem = bitpos & 31U;
        if (rem != 0U) {
            if (bitpos + (32U - rem) > total_bits()) {
                ok = false;
                return;
            }
            bitpos += (32U - rem);
        }
    }
};

struct AbbrevOp {
    enum class Kind : std::uint8_t { literal, fixed, vbr, array, char6, blob };
    Kind kind{Kind::literal};
    std::uint64_t arg{};
};

struct BitRecord {
    std::uint32_t code{};
    std::vector<std::uint64_t> ops;
    std::vector<std::byte> blob;
};

struct BitBlock {
    std::uint32_t id{};
    std::vector<BitRecord> records;
    std::vector<BitBlock> subblocks;
};

constexpr std::string_view kChar6Table =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._";

[[nodiscard]] bool read_abbrev_def(BitReader& br, std::vector<AbbrevOp>& out) {
    const std::uint64_t nops = br.read_vbr(5U);
    if (!br.ok || nops == 0U || nops > 128U) return false;
    out.clear();
    out.reserve(static_cast<std::size_t>(nops));
    for (std::uint64_t i = 0U; i < nops && br.ok; ++i) {
        if (br.read_bits(1U) != 0U) {
            out.push_back({AbbrevOp::Kind::literal, br.read_vbr(8U)});
        } else {
            const auto enc = static_cast<std::uint32_t>(br.read_bits(3U));
            switch (enc) {
            case 1U: out.push_back({AbbrevOp::Kind::fixed, br.read_vbr(5U)}); break;
            case 2U: out.push_back({AbbrevOp::Kind::vbr, br.read_vbr(5U)}); break;
            case 3U: out.push_back({AbbrevOp::Kind::array, 0U}); break;
            case 4U: out.push_back({AbbrevOp::Kind::char6, 0U}); break;
            case 5U: out.push_back({AbbrevOp::Kind::blob, 0U}); break;
            default: br.ok = false; return false;
            }
        }
    }
    return br.ok;
}

[[nodiscard]] std::uint64_t decode_scalar_op(BitReader& br, const AbbrevOp& op) noexcept {
    switch (op.kind) {
    case AbbrevOp::Kind::literal: return op.arg;
    case AbbrevOp::Kind::fixed: return br.read_bits(static_cast<std::uint32_t>(op.arg));
    case AbbrevOp::Kind::vbr: return br.read_vbr(static_cast<std::uint32_t>(op.arg));
    case AbbrevOp::Kind::char6: {
        const auto idx = static_cast<std::size_t>(br.read_bits(6U));
        return idx < kChar6Table.size() ? static_cast<std::uint64_t>(static_cast<unsigned char>(kChar6Table[idx])) : 0U;
    }
    default: br.ok = false; return 0U;
    }
}

[[nodiscard]] bool decode_abbrev_record(BitReader& br, const std::vector<AbbrevOp>& ab, BitRecord& out) {
    std::vector<std::uint64_t> vals;
    out.blob.clear();
    for (std::size_t i = 0U; i < ab.size() && br.ok; ++i) {
        const auto& op = ab[i];
        if (op.kind == AbbrevOp::Kind::array) {
            if (i + 1U >= ab.size()) { br.ok = false; return false; }
            const std::uint64_t count = br.read_vbr(6U);
            if (!br.ok || count > 1U * 1024U * 1024U) { br.ok = false; return false; }
            const auto& elem = ab[++i];
            for (std::uint64_t k = 0U; k < count && br.ok; ++k) {
                vals.push_back(decode_scalar_op(br, elem));
            }
        } else if (op.kind == AbbrevOp::Kind::blob) {
            const std::uint64_t count = br.read_vbr(6U);
            br.align32();
            const std::size_t byte_off = br.bitpos >> 3U;
            if (!br.ok || count > 8U * 1024U * 1024U || byte_off + count > br.data.size()) {
                br.ok = false;
                return false;
            }
            out.blob.assign(
                br.data.begin() + static_cast<std::ptrdiff_t>(byte_off),
                br.data.begin() + static_cast<std::ptrdiff_t>(byte_off + static_cast<std::size_t>(count)));
            br.bitpos += static_cast<std::size_t>(count) * 8U;
            br.align32();
        } else {
            vals.push_back(decode_scalar_op(br, op));
        }
    }
    if (!br.ok || vals.empty()) return false;
    out.code = static_cast<std::uint32_t>(vals[0]);
    out.ops.assign(vals.begin() + 1, vals.end());
    return true;
}

[[nodiscard]] bool parse_bitstream_block(
    BitReader& br,
    std::uint32_t block_id,
    std::uint32_t abbrev_width,
    std::size_t end_bit,
    std::unordered_map<std::uint32_t, std::vector<std::vector<AbbrevOp>>>& blockinfo,
    BitBlock& out_block,
    int depth) {
    if (depth > 16 || abbrev_width == 0U || abbrev_width > 32U) return false;
    out_block.id = block_id;
    std::vector<std::vector<AbbrevOp>> abbrevs;
    if (const auto it = blockinfo.find(block_id); it != blockinfo.end()) {
        abbrevs = it->second;
    }
    std::optional<std::uint32_t> cur_bi_target;

    while (br.ok && br.bitpos < end_bit) {
        const std::uint64_t aid = br.read_bits(abbrev_width);
        if (!br.ok) return false;
        if (aid == 0U) { // END_BLOCK
            br.align32();
            return br.ok;
        }
        if (aid == 1U) { // ENTER_SUBBLOCK
            const auto sub_id = static_cast<std::uint32_t>(br.read_vbr(8U));
            const auto new_w = static_cast<std::uint32_t>(br.read_vbr(4U));
            br.align32();
            const std::uint64_t len_words = br.read_bits(32U);
            if (!br.ok) return false;
            const std::size_t sub_end = br.bitpos + static_cast<std::size_t>(len_words) * 32U;
            if (sub_end > end_bit || sub_end > br.total_bits()) return false;
            // Only recurse into blocks we care about (BLOCKINFO, MODULE, TYPE, CONSTANTS, FUNCTION, SYMTAB, STRTAB).
            const bool interesting =
                sub_id == 0U || sub_id == 8U || sub_id == 11U || sub_id == 12U ||
                sub_id == 14U || sub_id == 17U || sub_id == 23U;
            if (interesting) {
                BitBlock child{};
                if (!parse_bitstream_block(br, sub_id, new_w, sub_end, blockinfo, child, depth + 1)) {
                    return false;
                }
                if (sub_id != 0U) out_block.subblocks.push_back(std::move(child));
            }
            br.bitpos = sub_end;
        } else if (aid == 2U) { // DEFINE_ABBREV
            std::vector<AbbrevOp> ab;
            if (!read_abbrev_def(br, ab)) return false;
            if (block_id == 0U && cur_bi_target) {
                blockinfo[*cur_bi_target].push_back(std::move(ab));
            } else {
                abbrevs.push_back(std::move(ab));
            }
        } else if (aid == 3U) { // UNABBREV_RECORD
            BitRecord rec{};
            rec.code = static_cast<std::uint32_t>(br.read_vbr(6U));
            const std::uint64_t nops = br.read_vbr(6U);
            if (!br.ok || nops > 65536U) return false;
            rec.ops.reserve(static_cast<std::size_t>(nops));
            for (std::uint64_t k = 0U; k < nops && br.ok; ++k) {
                rec.ops.push_back(br.read_vbr(6U));
            }
            if (!br.ok) return false;
            if (block_id == 0U && rec.code == 1U && !rec.ops.empty()) {
                cur_bi_target = static_cast<std::uint32_t>(rec.ops[0]);
            } else if (block_id != 0U) {
                out_block.records.push_back(std::move(rec));
            }
        } else {
            const std::size_t idx = static_cast<std::size_t>(aid - 4U);
            if (idx >= abbrevs.size()) return false;
            BitRecord rec{};
            if (!decode_abbrev_record(br, abbrevs[idx], rec)) return false;
            if (block_id == 0U && rec.code == 1U && !rec.ops.empty()) {
                cur_bi_target = static_cast<std::uint32_t>(rec.ops[0]);
            } else if (block_id != 0U) {
                out_block.records.push_back(std::move(rec));
            }
        }
    }
    return br.ok;
}

// ---------- LLVM IR / AIR SSA Model ----------

struct AirType {
    enum class Kind : std::uint8_t { other, void_ty, half_ty, float_ty, double_ty, int_ty, ptr_ty, func_ty, vec_ty };
    Kind kind{Kind::other};
    std::uint32_t bit_width{};
    std::uint32_t addr_space{};
    std::uint32_t ret_type{};
    std::uint32_t elem_type{};
    std::uint32_t vec_len{1U};
    std::vector<std::uint32_t> param_types;

    [[nodiscard]] bool is_fp() const noexcept {
        return kind == Kind::half_ty || kind == Kind::float_ty || kind == Kind::double_ty;
    }
};

struct AirValue {
    enum class Kind : std::uint8_t {
        unknown,
        func,
        arg_ptr,     // pointer argument -> buffer slot `buf_slot`
        arg_tid,     // integer thread index argument
        const_int,
        const_f32,
        gep_ptr,     // pointer to buf_slot[idx_expr]
        ssa_f32,     // computed float32 SSA value
        ssa_int,     // computed integer SSA value
        ssa_bool,    // computed boolean (fcmp/icmp) SSA value
        vec_f32,     // SIMD <N x float> (N <= 4)
        vec_int,     // SIMD <N x i32> (e.g. shufflevector masks)
    };
    Kind kind{Kind::unknown};
    std::uint32_t type_id{};
    std::string name;
    std::string hlsl_expr;
    std::uint32_t buf_slot{};
    std::int64_t int_val{};
    float f32_val{};
    std::uint8_t ir_reg{255U}; // f[reg] for ssa_f32/const_f32, r[reg] for ssa_int/ssa_bool/arg_tid
    std::uint8_t idx_reg{255U};
    std::string idx_hlsl;
    std::uint32_t vec_len{1U};
    std::array<std::string, 4> lane_hlsl{};
    std::array<float, 4> lane_f32{};
    std::array<std::int64_t, 4> lane_int{};
    std::array<std::uint8_t, 4> lane_ir{255U, 255U, 255U, 255U};
};

[[nodiscard]] std::int64_t decode_signed_vbr(std::uint64_t v) noexcept {
    if ((v & 1U) != 0U) {
        if (v == 1U) return std::numeric_limits<std::int64_t>::min();
        return -static_cast<std::int64_t>(v >> 1U);
    }
    return static_cast<std::int64_t>(v >> 1U);
}

[[nodiscard]] std::string format_hlsl_f32(float v) {
    if (!std::isfinite(v)) return "0.0";
    std::ostringstream os;
    os << std::setprecision(9) << v;
    std::string s = os.str();
    if (s.find('.') == std::string::npos && s.find('e') == std::string::npos && s.find('E') == std::string::npos) {
        s += ".0";
    }
    return s;
}

[[nodiscard]] std::uint8_t map_fcmp_to_ir_pred(std::uint32_t pred) noexcept {
    // Portable GpuIrOp::cmp_f32 predicate codes:
    // 0=eq, 1=ne, 2=lt, 3=le, 4=gt, 5=ge
    switch (pred) {
    case 1U: case 9U:  return 0U; // OEQ / UEQ
    case 6U: case 14U: return 1U; // ONE / UNE
    case 4U: case 12U: return 2U; // OLT / ULT
    case 5U: case 13U: return 3U; // OLE / ULE
    case 2U: case 10U: return 4U; // OGT / UGT
    case 3U: case 11U: return 5U; // OGE / UGE
    default: return 1U;
    }
}

[[nodiscard]] std::uint8_t map_icmp_to_ir_pred(std::uint32_t pred, bool& out_is_signed) noexcept {
    out_is_signed = (pred >= 38U && pred <= 41U);
    switch (pred) {
    case 32U: return 0U; // EQ
    case 33U: return 1U; // NE
    case 36U: case 40U: return 2U; // ULT / SLT
    case 37U: case 41U: return 3U; // ULE / SLE
    case 34U: case 38U: return 4U; // UGT / SGT
    case 35U: case 39U: return 5U; // UGE / SGE
    default: return 1U;
    }
}

[[nodiscard]] std::string_view hlsl_cmp_op(std::uint32_t pred, bool is_fp) noexcept {
    if (is_fp) {
        switch (pred) {
        case 1U: case 9U:  return "==";
        case 6U: case 14U: return "!=";
        case 2U: case 10U: return ">";
        case 3U: case 11U: return ">=";
        case 4U: case 12U: return "<";
        case 5U: case 13U: return "<=";
        default: return "!=";
        }
    }
    switch (pred) {
    case 32U: return "==";
    case 33U: return "!=";
    case 34U: case 38U: return ">";
    case 35U: case 39U: return ">=";
    case 36U: case 40U: return "<";
    case 37U: case 41U: return "<=";
    default: return "!=";
    }
}

void parse_constants_block(
    const BitBlock& cblock,
    const std::vector<AirType>& types,
    std::vector<AirValue>& values) {
    std::uint32_t cur_ty = 0U;
    for (const auto& rec : cblock.records) {
        if (rec.code == 1U) { // CST_CODE_SETTYPE
            if (!rec.ops.empty()) cur_ty = static_cast<std::uint32_t>(rec.ops[0]);
            continue;
        }
        AirValue val{};
        val.type_id = cur_ty;
        const bool is_vec = cur_ty < types.size() && types[cur_ty].kind == AirType::Kind::vec_ty;
        const std::uint32_t elem_ty = is_vec ? types[cur_ty].elem_type : cur_ty;
        const bool is_fp = elem_ty < types.size() && types[elem_ty].is_fp();
        const std::uint32_t vlen = is_vec ? std::min<std::uint32_t>(types[cur_ty].vec_len, 4U) : 1U;
        if (rec.code == 2U || rec.code == 3U || rec.code == 26U) { // NULL / UNDEF / POISON
            if (is_vec) {
                val.kind = is_fp ? AirValue::Kind::vec_f32 : AirValue::Kind::vec_int;
                val.vec_len = vlen;
                for (std::uint32_t l = 0U; l < vlen; ++l) {
                    val.lane_f32[l] = 0.0f;
                    val.lane_int[l] = 0;
                    val.lane_hlsl[l] = is_fp ? "0.0" : "0";
                }
            } else if (is_fp) {
                val.kind = AirValue::Kind::const_f32;
                val.f32_val = 0.0f;
                val.hlsl_expr = "0.0";
            } else {
                val.kind = AirValue::Kind::const_int;
                val.int_val = 0;
                val.hlsl_expr = "0";
            }
        } else if (rec.code == 4U && !rec.ops.empty()) { // CST_CODE_INTEGER
            val.kind = AirValue::Kind::const_int;
            val.int_val = decode_signed_vbr(rec.ops[0]);
            val.hlsl_expr = std::to_string(val.int_val);
        } else if (rec.code == 6U && !rec.ops.empty()) { // CST_CODE_FLOAT
            val.kind = AirValue::Kind::const_f32;
            if (cur_ty < types.size() && types[cur_ty].kind == AirType::Kind::double_ty) {
                val.f32_val = static_cast<float>(std::bit_cast<double>(rec.ops[0]));
            } else {
                val.f32_val = std::bit_cast<float>(static_cast<std::uint32_t>(rec.ops[0]));
            }
            val.hlsl_expr = format_hlsl_f32(val.f32_val);
        } else if (rec.code == 7U && is_vec) { // CST_CODE_AGGREGATE
            val.kind = is_fp ? AirValue::Kind::vec_f32 : AirValue::Kind::vec_int;
            val.vec_len = std::min<std::uint32_t>(vlen, static_cast<std::uint32_t>(rec.ops.size()));
            for (std::uint32_t l = 0U; l < val.vec_len; ++l) {
                const auto vid = static_cast<std::size_t>(rec.ops[l]);
                if (vid < values.size()) {
                    val.lane_f32[l] = values[vid].f32_val;
                    val.lane_int[l] = values[vid].int_val;
                    val.lane_hlsl[l] = values[vid].hlsl_expr;
                }
            }
        } else if (rec.code == 22U && is_vec) { // CST_CODE_DATA
            val.kind = is_fp ? AirValue::Kind::vec_f32 : AirValue::Kind::vec_int;
            val.vec_len = std::min<std::uint32_t>(vlen, static_cast<std::uint32_t>(rec.ops.size()));
            for (std::uint32_t l = 0U; l < val.vec_len; ++l) {
                if (is_fp) {
                    const float fv = std::bit_cast<float>(static_cast<std::uint32_t>(rec.ops[l]));
                    val.lane_f32[l] = fv;
                    val.lane_hlsl[l] = format_hlsl_f32(fv);
                } else {
                    val.lane_int[l] = static_cast<std::int64_t>(static_cast<std::int32_t>(rec.ops[l]));
                    val.lane_hlsl[l] = std::to_string(val.lane_int[l]);
                }
            }
        }
        values.push_back(std::move(val));
    }
}

} // namespace

std::optional<MetallibArchive> parse_metallib(std::span<const std::byte> bytes) {
    if (bytes.size() < 4U) return std::nullopt;
    const std::uint32_t magic = read_u32_le(bytes, 0U);

    // Standalone LLVM/AIR bitcode payload (raw or Darwin wrapper).
    if (magic == kBitcodeMagic || magic == kDarwinBitcodeWrapper) {
        const auto unwrapped = unwrap_bitcode(bytes);
        if (unwrapped.empty()) return std::nullopt;
        MetallibArchive arch{};
        arch.version_major = 2U;
        arch.version_minor = 0U;
        MetallibFunctionInfo fn{};
        fn.stage = GpuShaderStage::compute;
        fn.bitcode.assign(bytes.begin(), bytes.end());
        arch.functions.push_back(std::move(fn));
        return arch;
    }

    // Apple .metallib ("MTLB") 88-byte container header.
    if (magic != kMetallibMagic || bytes.size() < 88U) return std::nullopt;
    const std::uint16_t ver_major = read_u16_le(bytes, 6U);
    const std::uint16_t ver_minor = read_u16_le(bytes, 8U);
    const std::uint64_t flist_off = read_u64_le(bytes, 24U);
    const std::uint64_t flist_size = read_u64_le(bytes, 32U);
    const std::uint64_t bc_base_off = read_u64_le(bytes, 72U);
    const std::uint64_t bc_total_size = read_u64_le(bytes, 80U);
    if (flist_off > bytes.size() || flist_size > bytes.size() - flist_off || flist_size < 4U) {
        return std::nullopt;
    }
    if (bc_base_off > bytes.size() || bc_total_size > bytes.size() - bc_base_off) {
        return std::nullopt;
    }

    MetallibArchive arch{};
    arch.version_major = ver_major;
    arch.version_minor = ver_minor;

    std::size_t pos = static_cast<std::size_t>(flist_off);
    const std::size_t end = pos + static_cast<std::size_t>(flist_size);
    const std::uint32_t fn_count = read_u32_le(bytes, pos);
    pos += 4U;

    for (std::uint32_t fi = 0U; fi < fn_count && pos + 4U <= end; ++fi) {
        const std::uint32_t group_sz = read_u32_le(bytes, pos);
        if (group_sz < 8U || pos + group_sz > end) return std::nullopt;
        const std::size_t group_end = pos + group_sz;
        std::size_t tpos = pos + 4U;

        MetallibFunctionInfo info{};
        std::uint64_t fn_bc_sub_off = 0U;
        std::uint64_t fn_bc_size = 0U;
        while (tpos + 4U <= group_end) {
            const std::uint32_t tag = read_u32_le(bytes, tpos);
            tpos += 4U;
            if (tag == 0x54444e45U) break; // "ENDT"
            if (tpos + 2U > group_end) return std::nullopt;
            const std::uint16_t tlen = read_u16_le(bytes, tpos);
            tpos += 2U;
            if (tpos + tlen > group_end) return std::nullopt;
            if (tag == 0x454d414eU) { // "NAME"
                std::size_t n = tlen;
                while (n > 0U && bytes[tpos + n - 1U] == std::byte{0}) --n;
                info.name.assign(reinterpret_cast<const char*>(bytes.data() + tpos), n);
            } else if (tag == 0x45505954U && tlen >= 1U) { // "TYPE"
                const auto ftype = std::to_integer<std::uint8_t>(bytes[tpos]);
                if (ftype == 0U) info.stage = GpuShaderStage::vertex;
                else if (ftype == 1U) info.stage = GpuShaderStage::fragment;
                else info.stage = GpuShaderStage::compute;
            } else if (tag == 0x5a53444dU && tlen >= 8U) { // "MDSZ"
                fn_bc_size = read_u64_le(bytes, tpos);
            } else if (tag == 0x5446464fU && tlen >= 24U) { // "OFFT"
                fn_bc_sub_off = read_u64_le(bytes, tpos + 16U);
            }
            tpos += tlen;
        }
        if (fn_bc_size > 0U && fn_bc_sub_off <= bc_total_size && fn_bc_size <= bc_total_size - fn_bc_sub_off) {
            const std::size_t abs_off = static_cast<std::size_t>(bc_base_off + fn_bc_sub_off);
            info.bitcode.assign(
                bytes.begin() + static_cast<std::ptrdiff_t>(abs_off),
                bytes.begin() + static_cast<std::ptrdiff_t>(abs_off + static_cast<std::size_t>(fn_bc_size)));
        }
        arch.functions.push_back(std::move(info));
        pos = group_end;
    }
    return arch;
}

std::vector<std::byte> build_metallib(std::span<const MetallibFunctionInfo> functions) {
    // 88-byte Apple MTLB header + function list + concatenated bitcode payloads.
    std::vector<std::byte> flist;
    append_u32_le(flist, static_cast<std::uint32_t>(functions.size()));
    std::vector<std::byte> bc_blob;

    const auto append_tag = [](std::vector<std::byte>& dst, const char tag[4], std::span<const std::byte> payload) {
        for (int i = 0; i < 4; ++i) dst.push_back(static_cast<std::byte>(tag[i]));
        append_u16_le(dst, static_cast<std::uint16_t>(payload.size()));
        dst.insert(dst.end(), payload.begin(), payload.end());
    };

    for (const auto& fn : functions) {
        const std::uint64_t sub_off = bc_blob.size();
        const std::uint64_t sub_sz = fn.bitcode.size();
        bc_blob.insert(bc_blob.end(), fn.bitcode.begin(), fn.bitcode.end());

        std::vector<std::byte> group;
        append_u32_le(group, 0U); // patched with total group size
        {
            std::vector<std::byte> name_bytes(fn.name.size() + 1U, std::byte{0});
            std::memcpy(name_bytes.data(), fn.name.data(), fn.name.size());
            append_tag(group, "NAME", name_bytes);
        }
        {
            const std::uint8_t ty = (fn.stage == GpuShaderStage::vertex) ? 0U
                : (fn.stage == GpuShaderStage::fragment ? 1U : 2U);
            const std::array<std::byte, 1> tb{static_cast<std::byte>(ty)};
            append_tag(group, "TYPE", tb);
        }
        {
            std::vector<std::byte> mdsz;
            append_u64_le(mdsz, sub_sz);
            append_tag(group, "MDSZ", mdsz);
        }
        {
            std::vector<std::byte> offt;
            append_u64_le(offt, 0U);
            append_u64_le(offt, 0U);
            append_u64_le(offt, sub_off);
            append_tag(group, "OFFT", offt);
        }
        for (char c : std::string_view{"ENDT"}) group.push_back(static_cast<std::byte>(c));
        const auto gsz = static_cast<std::uint32_t>(group.size());
        for (int i = 0; i < 4; ++i) group[static_cast<std::size_t>(i)] = static_cast<std::byte>((gsz >> (i * 8)) & 0xffU);
        flist.insert(flist.end(), group.begin(), group.end());
    }

    std::vector<std::byte> out(88U, std::byte{0});
    out[0] = std::byte{'M'}; out[1] = std::byte{'T'}; out[2] = std::byte{'L'}; out[3] = std::byte{'B'};
    out[4] = std::byte{0x00}; out[5] = std::byte{0x80}; // macOS flag
    out[6] = std::byte{2}; out[7] = std::byte{0};       // version 2.7
    out[8] = std::byte{7}; out[9] = std::byte{0};
    out[11] = std::byte{1};                             // macOS
    const std::uint64_t flist_off = 88U;
    const std::uint64_t bc_off = flist_off + flist.size();
    const std::uint64_t total_sz = bc_off + bc_blob.size();
    write_u64_le(out, 16U, total_sz);
    write_u64_le(out, 24U, flist_off);
    write_u64_le(out, 32U, flist.size());
    write_u64_le(out, 72U, bc_off);
    write_u64_le(out, 80U, bc_blob.size());
    out.insert(out.end(), flist.begin(), flist.end());
    out.insert(out.end(), bc_blob.begin(), bc_blob.end());
    return out;
}

std::optional<MslTranslatedShader> translate_air_bitcode(
    std::span<const std::byte> bitcode,
    std::string_view entry_name,
    GpuShaderStage stage) {
    const auto bc = unwrap_bitcode(bitcode);
    if (bc.size() < 8U) return std::nullopt;

    BitReader br{bc.subspan(4U), 0U, true};
    std::unordered_map<std::uint32_t, std::vector<std::vector<AbbrevOp>>> blockinfo;
    BitBlock top{};
    if (!parse_bitstream_block(br, 0xffffffffU, 2U, br.total_bits(), blockinfo, top, 0)) {
        return std::nullopt;
    }

    // Locate MODULE_BLOCK (id=8) and optional top-level STRTAB_BLOCK (id=23).
    const BitBlock* mod_block = nullptr;
    std::string strtab;
    for (const auto& sub : top.subblocks) {
        if (sub.id == 8U && mod_block == nullptr) mod_block = &sub;
        if (sub.id == 23U && !sub.records.empty() && !sub.records[0].blob.empty()) {
            const auto& b = sub.records[0].blob;
            strtab.assign(reinterpret_cast<const char*>(b.data()), b.size());
        }
    }
    if (mod_block == nullptr) return std::nullopt;
    if (strtab.empty()) {
        for (const auto& sub : mod_block->subblocks) {
            if (sub.id == 23U && !sub.records.empty() && !sub.records[0].blob.empty()) {
                const auto& b = sub.records[0].blob;
                strtab.assign(reinterpret_cast<const char*>(b.data()), b.size());
                break;
            }
        }
    }

    // 1. Parse TYPE_BLOCK_ID_NEW (id=17).
    std::vector<AirType> types;
    for (const auto& sub : mod_block->subblocks) {
        if (sub.id != 17U) continue;
        for (const auto& rec : sub.records) {
            if (rec.code == 1U || rec.code == 19U) continue; // NUMENTRY / STRUCT_NAME
            AirType t{};
            switch (rec.code) {
            case 2U:  t.kind = AirType::Kind::void_ty; break;
            case 3U:  t.kind = AirType::Kind::float_ty; t.bit_width = 32U; break;
            case 4U:  t.kind = AirType::Kind::double_ty; t.bit_width = 64U; break;
            case 10U: t.kind = AirType::Kind::half_ty; t.bit_width = 16U; break;
            case 12U: // TYPE_CODE_VECTOR: [numelts, eltty]
                t.kind = AirType::Kind::vec_ty;
                t.vec_len = rec.ops.size() >= 1U ? static_cast<std::uint32_t>(rec.ops[0]) : 1U;
                t.elem_type = rec.ops.size() >= 2U ? static_cast<std::uint32_t>(rec.ops[1]) : 0U;
                break;
            case 7U:  t.kind = AirType::Kind::int_ty; t.bit_width = rec.ops.empty() ? 32U : static_cast<std::uint32_t>(rec.ops[0]); break;
            case 8U:  t.kind = AirType::Kind::ptr_ty; t.addr_space = rec.ops.size() >= 2U ? static_cast<std::uint32_t>(rec.ops[1]) : 0U; break;
            case 25U: t.kind = AirType::Kind::ptr_ty; t.addr_space = rec.ops.empty() ? 0U : static_cast<std::uint32_t>(rec.ops[0]); break;
            case 21U: // FUNCTION: [isvararg, rettype, param0, ...]
                t.kind = AirType::Kind::func_ty;
                if (rec.ops.size() >= 2U) {
                    t.ret_type = static_cast<std::uint32_t>(rec.ops[1]);
                    for (std::size_t k = 2U; k < rec.ops.size(); ++k) {
                        t.param_types.push_back(static_cast<std::uint32_t>(rec.ops[k]));
                    }
                }
                break;
            default: break;
            }
            types.push_back(std::move(t));
        }
    }

    // 2. Collect module value table (globals, functions, aliases, module constants).
    struct ModuleFuncDecl {
        std::string name;
        std::uint32_t type_id{};
        bool is_proto{};
        std::size_t value_index{};
    };
    const bool has_strtab = !strtab.empty();
    std::vector<AirValue> module_values;
    std::vector<ModuleFuncDecl> func_decls;

    for (const auto& rec : mod_block->records) {
        if (rec.code == 7U || rec.code == 9U || rec.code == 14U) {
            // GLOBALVAR / ALIAS / IFUNC occupies a module value slot.
            module_values.push_back(AirValue{});
        } else if (rec.code == 8U) { // MODULE_CODE_FUNCTION
            ModuleFuncDecl decl{};
            if (has_strtab && rec.ops.size() >= 5U) {
                const auto off = static_cast<std::size_t>(rec.ops[0]);
                const auto len = static_cast<std::size_t>(rec.ops[1]);
                if (off <= strtab.size() && len <= strtab.size() - off) {
                    decl.name = strtab.substr(off, len);
                }
                decl.type_id = static_cast<std::uint32_t>(rec.ops[2]);
                decl.is_proto = (rec.ops[4] != 0U);
            } else if (!has_strtab && rec.ops.size() >= 3U) {
                decl.type_id = static_cast<std::uint32_t>(rec.ops[0]);
                decl.is_proto = (rec.ops[2] != 0U);
            }
            decl.value_index = module_values.size();
            AirValue fv{};
            fv.kind = AirValue::Kind::func;
            fv.type_id = decl.type_id;
            fv.name = decl.name;
            module_values.push_back(std::move(fv));
            func_decls.push_back(std::move(decl));
        }
    }

    // Legacy VALUE_SYMTAB_BLOCK (id=14) fallback for pre-strtab AIR bitcode.
    if (!has_strtab) {
        for (const auto& sub : mod_block->subblocks) {
            if (sub.id != 14U) continue;
            for (const auto& rec : sub.records) {
                if ((rec.code == 1U || rec.code == 4U) && rec.ops.size() >= 2U) {
                    const auto vid = static_cast<std::size_t>(rec.ops[0]);
                    const std::size_t start_op = (rec.code == 4U) ? 2U : 1U;
                    std::string s;
                    for (std::size_t k = start_op; k < rec.ops.size(); ++k) {
                        s.push_back(static_cast<char>(rec.ops[k] & 0xffU));
                    }
                    if (vid < module_values.size()) module_values[vid].name = s;
                    for (auto& d : func_decls) {
                        if (d.value_index == vid) d.name = s;
                    }
                }
            }
        }
    }

    // Append module-level CONSTANTS_BLOCK (id=11) to module_values.
    for (const auto& sub : mod_block->subblocks) {
        if (sub.id == 11U) parse_constants_block(sub, types, module_values);
    }

    // 3. Match FUNCTION_BLOCKs (id=12) to defined (non-proto) functions and locate `entry_name`.
    const BitBlock* target_fn_block = nullptr;
    const ModuleFuncDecl* target_decl = nullptr;
    std::size_t def_cursor = 0U;
    std::vector<const ModuleFuncDecl*> defined_funcs;
    for (const auto& d : func_decls) {
        if (!d.is_proto) defined_funcs.push_back(&d);
    }
    for (const auto& sub : mod_block->subblocks) {
        if (sub.id != 12U) continue;
        if (def_cursor >= defined_funcs.size()) break;
        const ModuleFuncDecl* decl = defined_funcs[def_cursor++];
        if (entry_name.empty() || decl->name == entry_name) {
            target_fn_block = &sub;
            target_decl = decl;
            break;
        }
    }
    if (target_fn_block == nullptr || target_decl == nullptr || target_decl->type_id >= types.size()) {
        return std::nullopt;
    }

    const AirType& fn_ty = types[target_decl->type_id];
    if (fn_ty.kind != AirType::Kind::func_ty) return std::nullopt;

    // 4. Lower function arguments + function-level constants + multi-block SSA CFG!
    std::vector<AirValue> values = module_values;
    std::vector<GpuIrInstruction> prologue_ir;
    std::vector<GpuIrInstruction> body_ir;
    std::uint8_t next_freg = 0U;
    std::uint8_t next_rreg = 2U; // r[0] reserved for tid.x, r[1] reserved for tid.y
    // f[120..126] and r[120..126] reserved as scratch for parallel PHI edge copies.
    constexpr std::uint8_t kRegAllocLimit = 120U;
    bool ir_valid = true;
    const auto alloc_freg = [&]() -> std::uint8_t {
        if (next_freg < kRegAllocLimit) return next_freg++;
        ir_valid = false;
        return 127U;
    };
    const auto alloc_freg4 = [&]() -> std::uint8_t {
        if (next_freg + 4U <= kRegAllocLimit) {
            const std::uint8_t base = next_freg;
            next_freg = static_cast<std::uint8_t>(next_freg + 4U);
            return base;
        }
        ir_valid = false;
        return 123U;
    };
    const auto alloc_rreg = [&]() -> std::uint8_t {
        if (next_rreg < kRegAllocLimit) return next_rreg++;
        ir_valid = false;
        return 127U;
    };
    std::unordered_map<std::uint32_t, std::uint8_t> const_rregs;
    const auto get_const_rreg = [&](std::uint32_t v) -> std::uint8_t {
        if (const auto it = const_rregs.find(v); it != const_rregs.end()) return it->second;
        const std::uint8_t reg = alloc_rreg();
        prologue_ir.push_back({GpuIrOp::mov_imm_u32, reg, 0U, 0U, v});
        const_rregs[v] = reg;
        return reg;
    };
    std::unordered_map<std::uint32_t, std::uint8_t> const_fregs;
    const auto get_const_freg = [&](float v) -> std::uint8_t {
        const std::uint32_t bits = std::bit_cast<std::uint32_t>(v);
        if (const auto it = const_fregs.find(bits); it != const_fregs.end()) return it->second;
        const std::uint8_t reg = alloc_freg();
        prologue_ir.push_back({GpuIrOp::mov_imm_f32, reg, 0U, 0U, bits});
        const_fregs[bits] = reg;
        return reg;
    };
    prologue_ir.push_back({GpuIrOp::get_tid_x, 0U, 0U, 0U, 0U});
    prologue_ir.push_back({GpuIrOp::get_tid_y, 1U, 0U, 0U, 0U});

    std::uint32_t bound_buf_mask = 0U;
    std::uint32_t read_tex_mask = 0U;
    std::uint32_t write_tex_mask = 0U;
    std::uint32_t next_buf_slot = 0U;
    std::uint32_t next_tid_dim = 0U;
    for (const std::uint32_t pty_id : fn_ty.param_types) {
        AirValue av{};
        av.type_id = pty_id;
        if (pty_id < types.size() && types[pty_id].kind == AirType::Kind::ptr_ty) {
            const std::uint32_t slot = next_buf_slot++;
            av.kind = AirValue::Kind::arg_ptr;
            av.buf_slot = slot;
            if (slot < 8U) bound_buf_mask |= (1U << slot);
            av.hlsl_expr = "buf" + std::to_string(slot);
        } else {
            av.kind = AirValue::Kind::arg_tid;
            if (next_tid_dim == 0U) {
                av.hlsl_expr = "_tid";
                av.ir_reg = 0U; // r[0] == tid.x
            } else {
                av.hlsl_expr = "_tid_y";
                av.ir_reg = 1U; // r[1] == tid.y
            }
            ++next_tid_dim;
        }
        values.push_back(std::move(av));
    }

    for (const auto& sub : target_fn_block->subblocks) {
        if (sub.id == 11U) parse_constants_block(sub, types, values);
    }

    const auto ensure_freg = [&](AirValue& v) -> std::uint8_t {
        if (v.ir_reg != 255U) return v.ir_reg;
        if (v.kind == AirValue::Kind::const_f32) {
            v.ir_reg = get_const_freg(v.f32_val);
            return v.ir_reg;
        }
        return 0U;
    };
    const auto ensure_lane_freg = [&](AirValue& v, std::uint32_t lane) -> std::uint8_t {
        if (v.kind != AirValue::Kind::vec_f32) return ensure_freg(v);
        if (lane >= 4U) return 0U;
        if (v.lane_ir[lane] != 255U) return v.lane_ir[lane];
        v.lane_ir[lane] = get_const_freg(v.lane_f32[lane]);
        return v.lane_ir[lane];
    };
    const auto lane_hlsl_expr = [](const AirValue& v, std::uint32_t lane) -> const std::string& {
        return (v.kind == AirValue::Kind::vec_f32 && lane < 4U) ? v.lane_hlsl[lane] : v.hlsl_expr;
    };
    const auto ensure_rreg = [&](AirValue& v) -> std::uint8_t {
        if (v.ir_reg != 255U) return v.ir_reg;
        if (v.kind == AirValue::Kind::const_int) {
            v.ir_reg = get_const_rreg(static_cast<std::uint32_t>(v.int_val));
            return v.ir_reg;
        }
        return 0U;
    };

    // Pass 0: Partition function records into basic blocks & pre-assign SSA value IDs.
    struct InstEntry {
        const BitRecord* rec{nullptr};
        std::uint32_t bb{0U};
        std::size_t val_id{0U};
        bool produces_value{false};
    };
    std::vector<InstEntry> insts;
    insts.reserve(target_fn_block->records.size());
    std::uint32_t cur_bb = 0U;
    std::uint32_t num_blocks = 1U;
    bool has_branch_or_phi = false;
    for (const auto& rec : target_fn_block->records) {
        if (rec.code == 1U) { // FUNC_CODE_DECLAREBLOCKS
            if (!rec.ops.empty() && rec.ops[0] > 0U && rec.ops[0] <= 256U) {
                num_blocks = static_cast<std::uint32_t>(rec.ops[0]);
            }
            continue;
        }
        if (rec.code == 33U || rec.code == 35U || rec.code == 47U) continue; // debug / bundle tags
        const bool is_term = (rec.code == 10U || rec.code == 11U);
        const bool is_store = (rec.code == 24U || rec.code == 44U);
        bool is_void_call = false;
        if (rec.code == 34U && rec.ops.size() >= 3U) {
            const bool explicit_ty = (rec.ops[1] & (1ULL << 15U)) != 0U;
            std::uint32_t call_fty = UINT32_MAX;
            if (explicit_ty) {
                call_fty = static_cast<std::uint32_t>(rec.ops[2]);
            } else {
                const auto rel32 = static_cast<std::int32_t>(static_cast<std::uint32_t>(rec.ops[2]));
                const std::int64_t cid = static_cast<std::int64_t>(values.size()) - static_cast<std::int64_t>(rel32);
                if (cid >= 0 && static_cast<std::size_t>(cid) < values.size()) {
                    call_fty = values[static_cast<std::size_t>(cid)].type_id;
                }
            }
            if (call_fty < types.size() && types[call_fty].kind == AirType::Kind::func_ty &&
                types[call_fty].ret_type < types.size() &&
                types[types[call_fty].ret_type].kind == AirType::Kind::void_ty) {
                is_void_call = true;
            }
        }
        const bool prod = !is_term && !is_store && !is_void_call;
        if (rec.code == 11U || rec.code == 16U) has_branch_or_phi = true;
        const std::size_t vid = values.size();
        if (prod) values.push_back(AirValue{});
        insts.push_back({&rec, cur_bb, vid, prod});
        if (cur_bb + 1U > num_blocks) num_blocks = cur_bb + 1U;
        if (is_term) ++cur_bb;
    }
    const bool is_multi_block = (num_blocks > 1U) || has_branch_or_phi;
    if (num_blocks > 256U) return std::nullopt;

    // Decode relative SSA operand, handling LLVM forward references (rel32 <= 0 + trailing type_id).
    const auto consume_rel_val = [&](std::size_t cur_id, const BitRecord& rec, std::size_t& op_i)
        -> std::optional<std::size_t> {
        if (op_i >= rec.ops.size()) return std::nullopt;
        const auto rel32 = static_cast<std::int32_t>(static_cast<std::uint32_t>(rec.ops[op_i++]));
        const std::int64_t idx64 = static_cast<std::int64_t>(cur_id) - static_cast<std::int64_t>(rel32);
        if (rel32 <= 0 && op_i < rec.ops.size()) {
            ++op_i; // forward-reference type_id
        }
        if (idx64 < 0 || static_cast<std::size_t>(idx64) >= values.size()) return std::nullopt;
        return static_cast<std::size_t>(idx64);
    };

    // Pass 0b: Infer SSA value kinds across all blocks and collect PHI incoming edge copies.
    struct PhiCopy {
        std::size_t phi_id;
        std::size_t src_id;
    };
    std::unordered_map<std::uint64_t, std::vector<PhiCopy>> edge_phis;
    const auto edge_key = [](std::uint32_t pred, std::uint32_t succ) noexcept -> std::uint64_t {
        return (static_cast<std::uint64_t>(pred) << 32U) | static_cast<std::uint64_t>(succ);
    };

    const auto set_kind_from_type = [&](AirValue& v, std::uint32_t tid) {
        v.type_id = tid;
        if (tid >= types.size()) {
            v.kind = AirValue::Kind::ssa_f32;
            return;
        }
        const AirType& t = types[tid];
        if (t.kind == AirType::Kind::vec_ty && t.vec_len >= 2U && t.vec_len <= 4U) {
            v.kind = AirValue::Kind::vec_f32;
            v.vec_len = t.vec_len;
        } else if (t.kind == AirType::Kind::int_ty) {
            v.kind = (t.bit_width == 1U) ? AirValue::Kind::ssa_bool : AirValue::Kind::ssa_int;
        } else {
            v.kind = AirValue::Kind::ssa_f32;
        }
    };

    for (const auto& ie : insts) {
        if (!ie.produces_value) continue;
        const BitRecord& rec = *ie.rec;
        AirValue& slot = values[ie.val_id];
        if (rec.code == 16U && rec.ops.size() >= 3U) { // PHI: [ty, val0_svbr, bb0, ...]
            set_kind_from_type(slot, static_cast<std::uint32_t>(rec.ops[0]));
            for (std::size_t k = 1U; k + 1U < rec.ops.size(); k += 2U) {
                const std::int64_t delta = decode_signed_vbr(rec.ops[k]);
                const std::int64_t src64 = static_cast<std::int64_t>(ie.val_id) - delta;
                const auto pred_bb = static_cast<std::uint32_t>(rec.ops[k + 1U]);
                if (src64 < 0 || static_cast<std::size_t>(src64) >= values.size()) return std::nullopt;
                edge_phis[edge_key(pred_bb, ie.bb)].push_back({ie.val_id, static_cast<std::size_t>(src64)});
            }
        } else if (rec.code == 3U && rec.ops.size() >= 3U) { // CAST
            std::size_t oi = 0U;
            (void)consume_rel_val(ie.val_id, rec, oi);
            if (oi + 1U < rec.ops.size()) {
                const auto dest_ty = static_cast<std::uint32_t>(rec.ops[oi]);
                const auto opc = static_cast<std::uint32_t>(rec.ops[oi + 1U]);
                slot.type_id = dest_ty;
                if (opc == 5U || opc == 6U) slot.kind = AirValue::Kind::ssa_f32;
                else if (opc == 0U || opc == 1U || opc == 2U || opc == 3U || opc == 4U) slot.kind = AirValue::Kind::ssa_int;
                else set_kind_from_type(slot, dest_ty);
            }
        } else if (rec.code == 43U || rec.code == 4U) { // GEP
            slot.kind = AirValue::Kind::gep_ptr;
        } else if (rec.code == 20U && rec.ops.size() >= 2U) { // LOAD
            std::size_t oi = 0U;
            (void)consume_rel_val(ie.val_id, rec, oi);
            const std::uint32_t load_ty = (oi < rec.ops.size()) ? static_cast<std::uint32_t>(rec.ops[oi]) : 0U;
            set_kind_from_type(slot, load_ty);
        } else if (rec.code == 28U) { // CMP2
            slot.kind = AirValue::Kind::ssa_bool;
        } else if (rec.code == 6U) { // EXTRACTELT
            slot.kind = AirValue::Kind::ssa_f32;
        }
    }
    for (int pass = 0; pass < 4; ++pass) {
        for (const auto& ie : insts) {
            if (!ie.produces_value) continue;
            const BitRecord& rec = *ie.rec;
            AirValue& slot = values[ie.val_id];
            if (slot.kind != AirValue::Kind::unknown) continue;
            std::size_t oi = 0U;
            if (rec.code == 2U && rec.ops.size() >= 3U) { // BINOP
                const auto lhs_id = consume_rel_val(ie.val_id, rec, oi);
                const auto rhs_id = consume_rel_val(ie.val_id, rec, oi);
                if (!lhs_id || !rhs_id) continue;
                const AirValue& lhs = values[*lhs_id];
                const AirValue& rhs = values[*rhs_id];
                if (lhs.kind == AirValue::Kind::vec_f32 || rhs.kind == AirValue::Kind::vec_f32) {
                    slot.kind = AirValue::Kind::vec_f32;
                    slot.vec_len = lhs.kind == AirValue::Kind::vec_f32 ? lhs.vec_len : rhs.vec_len;
                    slot.type_id = lhs.type_id;
                } else if (lhs.kind != AirValue::Kind::unknown) {
                    const bool is_fp = (lhs.kind == AirValue::Kind::ssa_f32 || lhs.kind == AirValue::Kind::const_f32 ||
                                        (lhs.type_id < types.size() && types[lhs.type_id].is_fp()));
                    slot.kind = is_fp ? AirValue::Kind::ssa_f32 : AirValue::Kind::ssa_int;
                    slot.type_id = lhs.type_id;
                }
            } else if (rec.code == 56U && rec.ops.size() >= 2U) { // UNOP
                const auto src_id = consume_rel_val(ie.val_id, rec, oi);
                if (src_id && values[*src_id].kind != AirValue::Kind::unknown) {
                    slot.kind = (values[*src_id].kind == AirValue::Kind::vec_f32)
                        ? AirValue::Kind::vec_f32 : AirValue::Kind::ssa_f32;
                    slot.vec_len = values[*src_id].vec_len;
                    slot.type_id = values[*src_id].type_id;
                }
            } else if ((rec.code == 5U || rec.code == 29U) && rec.ops.size() >= 3U) { // SELECT / VSELECT
                const auto tv_id = consume_rel_val(ie.val_id, rec, oi);
                if (tv_id && values[*tv_id].kind != AirValue::Kind::unknown) {
                    const AirValue& tv = values[*tv_id];
                    if (tv.kind == AirValue::Kind::const_f32 || tv.kind == AirValue::Kind::ssa_f32) {
                        slot.kind = AirValue::Kind::ssa_f32;
                    } else if (tv.kind == AirValue::Kind::vec_f32) {
                        slot.kind = AirValue::Kind::vec_f32;
                        slot.vec_len = tv.vec_len;
                    } else if (tv.kind == AirValue::Kind::ssa_bool) {
                        slot.kind = AirValue::Kind::ssa_bool;
                    } else {
                        slot.kind = AirValue::Kind::ssa_int;
                    }
                    slot.type_id = tv.type_id;
                }
            } else if (rec.code == 7U && rec.ops.size() >= 3U) { // INSERTELT
                const auto vec_id = consume_rel_val(ie.val_id, rec, oi);
                if (vec_id && values[*vec_id].kind == AirValue::Kind::vec_f32) {
                    slot.kind = AirValue::Kind::vec_f32;
                    slot.vec_len = values[*vec_id].vec_len;
                }
            } else if ((rec.code == 8U && rec.ops.size() >= 3U) || (rec.code == 39U && rec.ops.size() >= 4U)) {
                oi = (rec.code == 39U) ? 1U : 0U;
                (void)consume_rel_val(ie.val_id, rec, oi);
                (void)consume_rel_val(ie.val_id, rec, oi);
                const auto mask_id = consume_rel_val(ie.val_id, rec, oi);
                if (mask_id && values[*mask_id].kind == AirValue::Kind::vec_int) {
                    slot.kind = AirValue::Kind::vec_f32;
                    slot.vec_len = std::min<std::uint32_t>(4U, values[*mask_id].vec_len);
                }
            } else if (rec.code == 34U && rec.ops.size() >= 3U) { // CALL
                const bool explicit_ty = (rec.ops[1] & (1ULL << 15U)) != 0U;
                oi = explicit_ty ? 3U : 2U;
                const auto callee_id = consume_rel_val(ie.val_id, rec, oi);
                if (!callee_id) continue;
                const std::string_view fname = values[*callee_id].name;
                if (fname.find("sample_texture_2d") != std::string_view::npos ||
                    fname.find("sample2d") != std::string_view::npos ||
                    fname.find("read_texture_2d") != std::string_view::npos) {
                    slot.kind = AirValue::Kind::vec_f32;
                    slot.vec_len = 4U;
                } else if (fname.find("dot") != std::string_view::npos) {
                    slot.kind = AirValue::Kind::ssa_f32;
                } else {
                    const auto arg0_id = consume_rel_val(ie.val_id, rec, oi);
                    if (arg0_id && values[*arg0_id].kind == AirValue::Kind::vec_f32) {
                        slot.kind = AirValue::Kind::vec_f32;
                        slot.vec_len = values[*arg0_id].vec_len;
                    } else {
                        slot.kind = AirValue::Kind::ssa_f32;
                    }
                }
            }
        }
    }

    // Pre-declare HLSL variables & IR registers for all multi-block SSA values so forward references resolve!
    std::ostringstream hlsl_decls;
    if (is_multi_block) {
        for (const auto& ie : insts) {
            if (!ie.produces_value) continue;
            AirValue& v = values[ie.val_id];
            if (v.kind == AirValue::Kind::gep_ptr || v.kind == AirValue::Kind::unknown) continue;
            const std::string vname = "_v" + std::to_string(ie.val_id);
            if (v.kind == AirValue::Kind::vec_f32) {
                const std::uint32_t vlen = std::clamp<std::uint32_t>(v.vec_len, 1U, 4U);
                v.vec_len = vlen;
                for (std::uint32_t l = 0U; l < vlen; ++l) {
                    v.lane_hlsl[l] = vname + "_" + std::to_string(l);
                    hlsl_decls << "    float " << v.lane_hlsl[l] << " = 0.0;\n";
                    if (ir_valid) v.lane_ir[l] = alloc_freg();
                }
            } else if (v.kind == AirValue::Kind::ssa_f32) {
                v.hlsl_expr = vname;
                hlsl_decls << "    float " << vname << " = 0.0;\n";
                if (ir_valid) v.ir_reg = alloc_freg();
            } else if (v.kind == AirValue::Kind::ssa_bool) {
                v.hlsl_expr = vname;
                hlsl_decls << "    bool " << vname << " = false;\n";
                if (ir_valid) v.ir_reg = alloc_rreg();
            } else {
                v.hlsl_expr = vname;
                hlsl_decls << "    uint " << vname << " = 0u;\n";
                if (ir_valid) v.ir_reg = alloc_rreg();
            }
        }
    }

    std::uint32_t temp_id = 0U;
    bool emitted_store = false;
    std::vector<std::ostringstream> bb_hlsl(num_blocks);
    std::vector<std::size_t> bb_start_pc(num_blocks, 0U);
    struct BranchPatch {
        std::size_t ir_idx;
        std::uint32_t target_bb;
    };
    std::vector<BranchPatch> patches;

    const auto emit_phi_edge = [&](std::uint32_t pred_bb, std::uint32_t succ_bb,
                                   std::ostringstream& hout, std::string_view indent) {
        const auto it = edge_phis.find(edge_key(pred_bb, succ_bb));
        if (it == edge_phis.end() || it->second.empty()) return;
        const auto& copies = it->second;
        struct Staged {
            std::size_t phi_id;
            std::string tmp_hlsl[4];
            std::uint8_t tmp_reg[4]{255U, 255U, 255U, 255U};
        };
        std::vector<Staged> staged;
        staged.reserve(copies.size());
        std::uint8_t scratch_f = 120U;
        std::uint8_t scratch_r = 120U;
        for (const auto& cp : copies) {
            AirValue& dst = values[cp.phi_id];
            AirValue& src = values[cp.src_id];
            Staged st{};
            st.phi_id = cp.phi_id;
            if (dst.kind == AirValue::Kind::vec_f32) {
                for (std::uint32_t l = 0U; l < dst.vec_len; ++l) {
                    st.tmp_hlsl[l] = "_p" + std::to_string(++temp_id);
                    hout << indent << "float " << st.tmp_hlsl[l] << " = " << lane_hlsl_expr(src, l) << ";\n";
                    if (ir_valid) {
                        const std::uint8_t sreg = ensure_lane_freg(src, l);
                        const std::uint8_t treg = (scratch_f < 127U) ? scratch_f++ : alloc_freg();
                        st.tmp_reg[l] = treg;
                        body_ir.push_back({GpuIrOp::mov_f32, treg, sreg, 0U, 0U});
                    }
                }
            } else if (dst.kind == AirValue::Kind::ssa_f32) {
                st.tmp_hlsl[0] = "_p" + std::to_string(++temp_id);
                hout << indent << "float " << st.tmp_hlsl[0] << " = " << src.hlsl_expr << ";\n";
                if (ir_valid) {
                    const std::uint8_t sreg = ensure_freg(src);
                    const std::uint8_t treg = (scratch_f < 127U) ? scratch_f++ : alloc_freg();
                    st.tmp_reg[0] = treg;
                    body_ir.push_back({GpuIrOp::mov_f32, treg, sreg, 0U, 0U});
                }
            } else if (dst.kind == AirValue::Kind::ssa_bool) {
                st.tmp_hlsl[0] = "_p" + std::to_string(++temp_id);
                hout << indent << "bool " << st.tmp_hlsl[0] << " = " << src.hlsl_expr << ";\n";
                if (ir_valid) {
                    const std::uint8_t sreg = ensure_rreg(src);
                    const std::uint8_t treg = (scratch_r < 127U) ? scratch_r++ : alloc_rreg();
                    st.tmp_reg[0] = treg;
                    body_ir.push_back({GpuIrOp::mov_u32, treg, sreg, 0U, 0U});
                }
            } else {
                st.tmp_hlsl[0] = "_p" + std::to_string(++temp_id);
                hout << indent << "uint " << st.tmp_hlsl[0] << " = " << src.hlsl_expr << ";\n";
                if (ir_valid) {
                    const std::uint8_t sreg = ensure_rreg(src);
                    const std::uint8_t treg = (scratch_r < 127U) ? scratch_r++ : alloc_rreg();
                    st.tmp_reg[0] = treg;
                    body_ir.push_back({GpuIrOp::mov_u32, treg, sreg, 0U, 0U});
                }
            }
            staged.push_back(std::move(st));
        }
        for (const auto& st : staged) {
            const AirValue& dst = values[st.phi_id];
            if (dst.kind == AirValue::Kind::vec_f32) {
                for (std::uint32_t l = 0U; l < dst.vec_len; ++l) {
                    hout << indent << dst.lane_hlsl[l] << " = " << st.tmp_hlsl[l] << ";\n";
                    if (ir_valid) body_ir.push_back({GpuIrOp::mov_f32, dst.lane_ir[l], st.tmp_reg[l], 0U, 0U});
                }
            } else if (dst.kind == AirValue::Kind::ssa_f32) {
                hout << indent << dst.hlsl_expr << " = " << st.tmp_hlsl[0] << ";\n";
                if (ir_valid) body_ir.push_back({GpuIrOp::mov_f32, dst.ir_reg, st.tmp_reg[0], 0U, 0U});
            } else {
                hout << indent << dst.hlsl_expr << " = " << st.tmp_hlsl[0] << ";\n";
                if (ir_valid) body_ir.push_back({GpuIrOp::mov_u32, dst.ir_reg, st.tmp_reg[0], 0U, 0U});
            }
        }
    };

    // Pass 1: Emit HLSL & Portable IR block by block.
    std::uint32_t last_started_bb = UINT32_MAX;
    const std::string ind = is_multi_block ? "            " : "    ";

    for (const auto& ie : insts) {
        if (ie.bb != last_started_bb) {
            last_started_bb = ie.bb;
            if (ie.bb < num_blocks) bb_start_pc[ie.bb] = body_ir.size();
        }
        const BitRecord& rec = *ie.rec;
        const std::size_t cur_id = ie.val_id;
        std::ostringstream& hlsl_body = bb_hlsl[ie.bb];

        if (rec.code == 16U) { // PHI: materialized via predecessor edge copies
            continue;
        }
        if (rec.code == 10U) { // RET
            if (is_multi_block) {
                hlsl_body << ind << "break;\n";
            }
            if (ir_valid) body_ir.push_back({GpuIrOp::ret, 0U, 0U, 0U, 0U});
            continue;
        }
        if (rec.code == 11U) { // BR: [target_bb] or [true_bb, false_bb, rel_cond]
            if (rec.ops.size() == 1U) {
                const auto target_bb = static_cast<std::uint32_t>(rec.ops[0]);
                if (target_bb >= num_blocks) return std::nullopt;
                hlsl_body << ind << "{\n";
                emit_phi_edge(ie.bb, target_bb, hlsl_body, "                ");
                hlsl_body << "                _bb = " << target_bb << "u;\n"
                          << ind << "}\n";
                if (ir_valid) {
                    patches.push_back({body_ir.size(), target_bb});
                    body_ir.push_back({GpuIrOp::jmp, 0U, 0U, 0U, 0U});
                }
            } else if (rec.ops.size() >= 3U) {
                const auto true_bb = static_cast<std::uint32_t>(rec.ops[0]);
                const auto false_bb = static_cast<std::uint32_t>(rec.ops[1]);
                if (true_bb >= num_blocks || false_bb >= num_blocks) return std::nullopt;
                std::size_t oi = 2U;
                const auto cond_id = consume_rel_val(cur_id, rec, oi);
                if (!cond_id) return std::nullopt;
                AirValue& cv = values[*cond_id];
                const bool has_true_phi = edge_phis.contains(edge_key(ie.bb, true_bb));
                const bool has_false_phi = edge_phis.contains(edge_key(ie.bb, false_bb));
                hlsl_body << ind << "if (" << cv.hlsl_expr << ") {\n";
                if (ir_valid) {
                    const std::uint8_t creg = ensure_rreg(cv);
                    if (!has_true_phi && !has_false_phi) {
                        hlsl_body << "                _bb = " << true_bb << "u;\n"
                                  << ind << "} else {\n"
                                  << "                _bb = " << false_bb << "u;\n"
                                  << ind << "}\n";
                        patches.push_back({body_ir.size(), true_bb});
                        body_ir.push_back({GpuIrOp::jmp_if_nz, 0U, creg, 0U, 0U});
                        patches.push_back({body_ir.size(), false_bb});
                        body_ir.push_back({GpuIrOp::jmp, 0U, 0U, 0U, 0U});
                    } else {
                        const std::size_t jnz_idx = body_ir.size();
                        body_ir.push_back({GpuIrOp::jmp_if_nz, 0U, creg, 0U, 0U});
                        std::ostringstream false_hlsl;
                        emit_phi_edge(ie.bb, false_bb, false_hlsl, "                ");
                        patches.push_back({body_ir.size(), false_bb});
                        body_ir.push_back({GpuIrOp::jmp, 0U, 0U, 0U, 0U});
                        body_ir[jnz_idx].imm = static_cast<std::uint32_t>(body_ir.size());
                        patches.push_back({jnz_idx, UINT32_MAX});
                        emit_phi_edge(ie.bb, true_bb, hlsl_body, "                ");
                        patches.push_back({body_ir.size(), true_bb});
                        body_ir.push_back({GpuIrOp::jmp, 0U, 0U, 0U, 0U});
                        hlsl_body << "                _bb = " << true_bb << "u;\n"
                                  << ind << "} else {\n"
                                  << false_hlsl.str()
                                  << "                _bb = " << false_bb << "u;\n"
                                  << ind << "}\n";
                    }
                } else {
                    emit_phi_edge(ie.bb, true_bb, hlsl_body, "                ");
                    hlsl_body << "                _bb = " << true_bb << "u;\n"
                              << ind << "} else {\n";
                    emit_phi_edge(ie.bb, false_bb, hlsl_body, "                ");
                    hlsl_body << "                _bb = " << false_bb << "u;\n"
                              << ind << "}\n";
                }
            } else {
                return std::nullopt;
            }
            continue;
        }
        if (rec.code == 24U || rec.code == 44U) { // STORE / STORE_ATOMIC
            if (rec.ops.size() < 2U) return std::nullopt;
            std::size_t oi = 0U;
            const auto ptr_id = consume_rel_val(cur_id, rec, oi);
            const auto val_id = consume_rel_val(cur_id, rec, oi);
            if (!ptr_id || !val_id) return std::nullopt;
            AirValue* ptr_v = &values[*ptr_id];
            AirValue* val_v = &values[*val_id];
            const std::uint32_t slot = ptr_v->buf_slot;
            if (slot >= 8U) return std::nullopt;
            const std::string idx_h = (ptr_v->kind == AirValue::Kind::gep_ptr && !ptr_v->idx_hlsl.empty())
                ? ptr_v->idx_hlsl : "0";
            if (val_v->kind == AirValue::Kind::vec_f32 && val_v->vec_len > 1U && val_v->vec_len <= 4U) {
                std::uint8_t base_reg = ptr_v->idx_reg;
                if (ir_valid && base_reg == 255U) base_reg = get_const_rreg(0U);
                for (std::uint32_t lane = 0U; lane < val_v->vec_len; ++lane) {
                    const std::string lidx = lane == 0U ? idx_h : ("(" + idx_h + " + " + std::to_string(lane) + ")");
                    hlsl_body << ind << "buf" << slot << "[" << lidx << "] = " << val_v->lane_hlsl[lane] << ";\n";
                    if (ir_valid) {
                        std::uint8_t ireg = base_reg;
                        if (lane != 0U) {
                            ireg = alloc_rreg();
                            body_ir.push_back({GpuIrOp::add_u32, ireg, base_reg, get_const_rreg(lane), 0U});
                        }
                        const std::uint8_t vreg = ensure_lane_freg(*val_v, lane);
                        body_ir.push_back({GpuIrOp::store_f32, static_cast<std::uint8_t>(slot), ireg, vreg, 0U});
                    }
                }
            } else {
                const bool is_int_store = (val_v->kind == AirValue::Kind::ssa_int || val_v->kind == AirValue::Kind::const_int);
                if (is_int_store) {
                    hlsl_body << ind << "buf" << slot << "[" << idx_h << "] = asfloat(" << val_v->hlsl_expr << ");\n";
                } else {
                    hlsl_body << ind << "buf" << slot << "[" << idx_h << "] = " << val_v->hlsl_expr << ";\n";
                }
                if (ir_valid) {
                    std::uint8_t ireg = ptr_v->idx_reg;
                    if (ireg == 255U) ireg = get_const_rreg(0U);
                    if (is_int_store) {
                        const std::uint8_t vreg = ensure_rreg(*val_v);
                        body_ir.push_back({GpuIrOp::store_u32, static_cast<std::uint8_t>(slot), ireg, vreg, 0U});
                    } else {
                        const std::uint8_t vreg = ensure_freg(*val_v);
                        body_ir.push_back({GpuIrOp::store_f32, static_cast<std::uint8_t>(slot), ireg, vreg, 0U});
                    }
                }
            }
            emitted_store = true;
            continue;
        }
        if (rec.code == 34U && !ie.produces_value && rec.ops.size() >= 3U) { // Void CALL (e.g. write_texture_2d)
            const bool explicit_ty = (rec.ops[1] & (1ULL << 15U)) != 0U;
            std::size_t op_i = explicit_ty ? 3U : 2U;
            const auto callee_id = consume_rel_val(cur_id, rec, op_i);
            if (!callee_id) return std::nullopt;
            const std::string_view fname = values[*callee_id].name;
            std::vector<AirValue*> args;
            while (op_i < rec.ops.size()) {
                const auto av_id = consume_rel_val(cur_id, rec, op_i);
                if (!av_id) return std::nullopt;
                args.push_back(&values[*av_id]);
            }
            if (fname.find("write_texture_2d") != std::string_view::npos && args.size() >= 3U) {
                // Accepts (slot_or_ptr, x, y, float4 color) or (x, y, float4 color).
                std::uint32_t tslot = 0U;
                std::size_t ai = 0U;
                if (args.size() >= 4U) {
                    if (args[0]->kind == AirValue::Kind::const_int) {
                        tslot = static_cast<std::uint32_t>(args[0]->int_val) & 3U;
                    } else if (args[0]->kind == AirValue::Kind::arg_ptr) {
                        tslot = args[0]->buf_slot & 3U;
                    }
                    ai = 1U;
                }
                AirValue* xv = args[ai + 0U];
                AirValue* yv = args[ai + 1U];
                AirValue* cv = args[ai + 2U];
                write_tex_mask |= (1U << tslot);
                hlsl_body << ind << "_rwtex" << tslot << "[uint2(" << xv->hlsl_expr << ", " << yv->hlsl_expr
                          << ")] = float4(" << lane_hlsl_expr(*cv, 0U) << ", " << lane_hlsl_expr(*cv, 1U)
                          << ", " << lane_hlsl_expr(*cv, 2U) << ", " << lane_hlsl_expr(*cv, 3U) << ");\n";
                if (ir_valid) {
                    const std::uint8_t rx = ensure_rreg(*xv);
                    const std::uint8_t ry = ensure_rreg(*yv);
                    const std::uint8_t base = alloc_freg4();
                    for (std::uint32_t l = 0U; l < 4U; ++l) {
                        const std::uint8_t src_r = ensure_lane_freg(*cv, l);
                        body_ir.push_back({GpuIrOp::mov_f32, static_cast<std::uint8_t>(base + l), src_r, 0U, 0U});
                    }
                    body_ir.push_back({GpuIrOp::tex_write_2d, rx, ry, base, tslot});
                }
                emitted_store = true;
                continue;
            }
            return std::nullopt;
        }

        AirValue& out_val = values[cur_id];
        const auto assign_scalar_hlsl = [&](std::string_view ty, std::string_view rhs_expr) {
            if (is_multi_block && !out_val.hlsl_expr.empty()) {
                hlsl_body << ind << out_val.hlsl_expr << " = " << rhs_expr << ";\n";
            } else {
                const std::string tname = (ty == "bool" ? "_c" : "_t") + std::to_string(++temp_id);
                hlsl_body << ind << ty << " " << tname << " = " << rhs_expr << ";\n";
                out_val.hlsl_expr = tname;
            }
        };
        const auto assign_lane_hlsl = [&](std::uint32_t lane, std::string_view rhs_expr) {
            if (is_multi_block && !out_val.lane_hlsl[lane].empty()) {
                hlsl_body << ind << out_val.lane_hlsl[lane] << " = " << rhs_expr << ";\n";
            } else {
                const std::string tname = "_t" + std::to_string(++temp_id);
                hlsl_body << ind << "float " << tname << " = " << rhs_expr << ";\n";
                out_val.lane_hlsl[lane] = tname;
            }
        };
        const auto dst_freg = [&]() -> std::uint8_t {
            if (out_val.ir_reg == 255U) out_val.ir_reg = alloc_freg();
            return out_val.ir_reg;
        };
        const auto dst_rreg = [&]() -> std::uint8_t {
            if (out_val.ir_reg == 255U) out_val.ir_reg = alloc_rreg();
            return out_val.ir_reg;
        };
        const auto dst_lane_freg = [&](std::uint32_t lane) -> std::uint8_t {
            if (out_val.lane_ir[lane] == 255U) out_val.lane_ir[lane] = alloc_freg();
            return out_val.lane_ir[lane];
        };

        if (rec.code == 3U && rec.ops.size() >= 3U) { // CAST: [val, dest_ty, opc]
            std::size_t oi = 0U;
            const auto src_id = consume_rel_val(cur_id, rec, oi);
            if (!src_id || oi + 1U >= rec.ops.size()) return std::nullopt;
            AirValue* src = &values[*src_id];
            const auto dest_ty = static_cast<std::uint32_t>(rec.ops[oi]);
            const auto opc = static_cast<std::uint32_t>(rec.ops[oi + 1U]);
            out_val.type_id = dest_ty;
            if (opc == 0U || opc == 1U || opc == 2U) { // TRUNC / ZEXT / SEXT
                if (is_multi_block && !out_val.hlsl_expr.empty()) {
                    hlsl_body << ind << out_val.hlsl_expr << " = " << src->hlsl_expr << ";\n";
                    if (ir_valid) {
                        const std::uint8_t sr = ensure_rreg(*src);
                        body_ir.push_back({GpuIrOp::mov_u32, dst_rreg(), sr, 0U, 0U});
                    }
                } else {
                    out_val.kind = src->kind == AirValue::Kind::arg_tid ? AirValue::Kind::arg_tid : AirValue::Kind::ssa_int;
                    out_val.hlsl_expr = src->hlsl_expr;
                    out_val.ir_reg = src->ir_reg;
                }
            } else if (opc == 5U || opc == 6U) { // UITOFP / SITOFP
                const std::string expr = (opc == 6U)
                    ? ("(float)((int)(" + src->hlsl_expr + "))")
                    : ("(float)(" + src->hlsl_expr + ")");
                out_val.kind = AirValue::Kind::ssa_f32;
                assign_scalar_hlsl("float", expr);
                if (ir_valid) {
                    const std::uint8_t sr = ensure_rreg(*src);
                    body_ir.push_back({GpuIrOp::u32_to_f32, dst_freg(), sr, 0U, 0U});
                }
            } else if (opc == 3U || opc == 4U) { // FPTOUI / FPTOSI
                out_val.kind = AirValue::Kind::ssa_int;
                assign_scalar_hlsl("uint", "(uint)(" + src->hlsl_expr + ")");
                if (ir_valid) {
                    const std::uint8_t sf = ensure_freg(*src);
                    body_ir.push_back({GpuIrOp::f32_to_u32, dst_rreg(), sf, 0U, 0U});
                }
            } else { // FPEXT / FPTRUNC / BITCAST / ADDRSPACECAST
                if (is_multi_block && !out_val.hlsl_expr.empty()) {
                    hlsl_body << ind << out_val.hlsl_expr << " = " << src->hlsl_expr << ";\n";
                    if (ir_valid) {
                        if (out_val.kind == AirValue::Kind::ssa_f32) {
                            body_ir.push_back({GpuIrOp::mov_f32, dst_freg(), ensure_freg(*src), 0U, 0U});
                        } else {
                            body_ir.push_back({GpuIrOp::mov_u32, dst_rreg(), ensure_rreg(*src), 0U, 0U});
                        }
                    }
                } else {
                    out_val = *src;
                    out_val.type_id = dest_ty;
                }
            }
        } else if ((rec.code == 43U && rec.ops.size() >= 4U) || (rec.code == 4U && rec.ops.size() >= 2U)) { // GEP
            const bool modern = (rec.code == 43U);
            const bool byte_gep = modern && rec.ops[1] < types.size() &&
                types[rec.ops[1]].kind == AirType::Kind::int_ty && types[rec.ops[1]].bit_width == 8U;
            const std::uint32_t vec_stride = (modern && rec.ops[1] < types.size() &&
                types[rec.ops[1]].kind == AirType::Kind::vec_ty && types[rec.ops[1]].vec_len > 1U)
                ? types[rec.ops[1]].vec_len : 1U;
            std::size_t oi = modern ? 2U : 0U;
            const auto ptr_id = consume_rel_val(cur_id, rec, oi);
            const auto idx_id = consume_rel_val(cur_id, rec, oi);
            if (!ptr_id || !idx_id) return std::nullopt;
            AirValue* ptr_v = &values[*ptr_id];
            AirValue* idx_v = &values[*idx_id];
            out_val.kind = AirValue::Kind::gep_ptr;
            out_val.buf_slot = ptr_v->buf_slot;
            out_val.hlsl_expr = ptr_v->hlsl_expr;
            if (byte_gep) {
                if (idx_v->kind == AirValue::Kind::const_int) {
                    const auto elem_idx = static_cast<std::uint32_t>(idx_v->int_val / 4);
                    out_val.idx_hlsl = std::to_string(elem_idx);
                    out_val.idx_reg = get_const_rreg(elem_idx);
                } else {
                    out_val.idx_hlsl = "((" + idx_v->hlsl_expr + ") >> 2)";
                    const std::uint8_t sr = ensure_rreg(*idx_v);
                    const std::uint8_t sh = get_const_rreg(2U);
                    out_val.idx_reg = alloc_rreg();
                    body_ir.push_back({GpuIrOp::shr_u32, out_val.idx_reg, sr, sh, 0U});
                }
            } else if (vec_stride > 1U) {
                out_val.idx_hlsl = "((" + idx_v->hlsl_expr + ") * " + std::to_string(vec_stride) + ")";
                const std::uint8_t sr = ensure_rreg(*idx_v);
                out_val.idx_reg = alloc_rreg();
                body_ir.push_back({GpuIrOp::mul_u32, out_val.idx_reg, sr, get_const_rreg(vec_stride), 0U});
            } else {
                out_val.idx_hlsl = idx_v->hlsl_expr;
                out_val.idx_reg = ensure_rreg(*idx_v);
            }
        } else if (rec.code == 20U && rec.ops.size() >= 2U) { // LOAD: [ptr, ty, align, vol]
            std::size_t oi = 0U;
            const auto ptr_id = consume_rel_val(cur_id, rec, oi);
            if (!ptr_id) return std::nullopt;
            AirValue* ptr_v = &values[*ptr_id];
            const std::uint32_t slot = ptr_v->buf_slot;
            if (slot >= 8U) return std::nullopt;
            const std::uint32_t load_ty = (oi < rec.ops.size()) ? static_cast<std::uint32_t>(rec.ops[oi]) : 0U;
            const bool is_vec_load = load_ty < types.size() && types[load_ty].kind == AirType::Kind::vec_ty &&
                types[load_ty].vec_len >= 2U && types[load_ty].vec_len <= 4U;
            const bool is_int = load_ty < types.size() && types[load_ty].kind == AirType::Kind::int_ty;
            const std::string idx_h = (ptr_v->kind == AirValue::Kind::gep_ptr && !ptr_v->idx_hlsl.empty())
                ? ptr_v->idx_hlsl : "0";
            out_val.type_id = load_ty;
            if (is_vec_load) {
                const std::uint32_t vlen = types[load_ty].vec_len;
                out_val.kind = AirValue::Kind::vec_f32;
                out_val.vec_len = vlen;
                std::uint8_t base_reg = ptr_v->idx_reg;
                if (ir_valid && base_reg == 255U) base_reg = get_const_rreg(0U);
                for (std::uint32_t lane = 0U; lane < vlen; ++lane) {
                    const std::string lidx = lane == 0U ? idx_h : ("(" + idx_h + " + " + std::to_string(lane) + ")");
                    assign_lane_hlsl(lane, "buf" + std::to_string(slot) + "[" + lidx + "]");
                    if (ir_valid) {
                        std::uint8_t ireg = base_reg;
                        if (lane != 0U) {
                            ireg = alloc_rreg();
                            body_ir.push_back({GpuIrOp::add_u32, ireg, base_reg, get_const_rreg(lane), 0U});
                        }
                        body_ir.push_back({GpuIrOp::load_f32, dst_lane_freg(lane), static_cast<std::uint8_t>(slot), ireg, 0U});
                    }
                }
            } else if (is_int) {
                out_val.kind = AirValue::Kind::ssa_int;
                assign_scalar_hlsl("uint", "asuint(buf" + std::to_string(slot) + "[" + idx_h + "])");
                if (ir_valid) {
                    std::uint8_t ireg = ptr_v->idx_reg;
                    if (ireg == 255U) ireg = get_const_rreg(0U);
                    body_ir.push_back({GpuIrOp::load_u32, dst_rreg(), static_cast<std::uint8_t>(slot), ireg, 0U});
                }
            } else {
                out_val.kind = AirValue::Kind::ssa_f32;
                assign_scalar_hlsl("float", "buf" + std::to_string(slot) + "[" + idx_h + "]");
                if (ir_valid) {
                    std::uint8_t ireg = ptr_v->idx_reg;
                    if (ireg == 255U) ireg = get_const_rreg(0U);
                    body_ir.push_back({GpuIrOp::load_f32, dst_freg(), static_cast<std::uint8_t>(slot), ireg, 0U});
                }
            }
        } else if (rec.code == 6U && rec.ops.size() >= 2U) { // EXTRACTELT: [vec, idx]
            std::size_t oi = 0U;
            const auto vec_id = consume_rel_val(cur_id, rec, oi);
            const auto idx_id = consume_rel_val(cur_id, rec, oi);
            if (!vec_id || !idx_id || values[*vec_id].kind != AirValue::Kind::vec_f32) return std::nullopt;
            AirValue* vec_v = &values[*vec_id];
            const auto lane = static_cast<std::uint32_t>(std::clamp<std::int64_t>(values[*idx_id].int_val, 0, 3));
            out_val.kind = AirValue::Kind::ssa_f32;
            if (is_multi_block && !out_val.hlsl_expr.empty()) {
                hlsl_body << ind << out_val.hlsl_expr << " = " << vec_v->lane_hlsl[lane] << ";\n";
                if (ir_valid) body_ir.push_back({GpuIrOp::mov_f32, dst_freg(), ensure_lane_freg(*vec_v, lane), 0U, 0U});
            } else {
                out_val.hlsl_expr = vec_v->lane_hlsl[lane];
                out_val.ir_reg = ensure_lane_freg(*vec_v, lane);
            }
        } else if (rec.code == 7U && rec.ops.size() >= 3U) { // INSERTELT: [vec, elt, idx]
            std::size_t oi = 0U;
            const auto vec_id = consume_rel_val(cur_id, rec, oi);
            const auto elt_id = consume_rel_val(cur_id, rec, oi);
            const auto idx_id = consume_rel_val(cur_id, rec, oi);
            if (!vec_id || !elt_id || !idx_id || values[*vec_id].kind != AirValue::Kind::vec_f32) return std::nullopt;
            AirValue* vec_v = &values[*vec_id];
            AirValue* elt_v = &values[*elt_id];
            const auto lane = static_cast<std::uint32_t>(std::clamp<std::int64_t>(values[*idx_id].int_val, 0, 3));
            if (is_multi_block) {
                out_val.kind = AirValue::Kind::vec_f32;
                out_val.vec_len = vec_v->vec_len;
                for (std::uint32_t l = 0U; l < vec_v->vec_len; ++l) {
                    const std::string& expr = (l == lane) ? elt_v->hlsl_expr : vec_v->lane_hlsl[l];
                    assign_lane_hlsl(l, expr);
                    if (ir_valid) {
                        const std::uint8_t sreg = (l == lane) ? ensure_freg(*elt_v) : ensure_lane_freg(*vec_v, l);
                        body_ir.push_back({GpuIrOp::mov_f32, dst_lane_freg(l), sreg, 0U, 0U});
                    }
                }
            } else {
                out_val = *vec_v;
                out_val.lane_hlsl[lane] = elt_v->hlsl_expr;
                out_val.lane_ir[lane] = ensure_freg(*elt_v);
            }
        } else if ((rec.code == 8U && rec.ops.size() >= 3U) || (rec.code == 39U && rec.ops.size() >= 4U)) { // SHUFFLEVEC
            std::size_t oi = (rec.code == 39U) ? 1U : 0U;
            const auto id1 = consume_rel_val(cur_id, rec, oi);
            const auto id2 = consume_rel_val(cur_id, rec, oi);
            const auto idm = consume_rel_val(cur_id, rec, oi);
            if (!id1 || !id2 || !idm || values[*id1].kind != AirValue::Kind::vec_f32 ||
                values[*idm].kind != AirValue::Kind::vec_int) {
                return std::nullopt;
            }
            AirValue* v1 = &values[*id1];
            AirValue* v2 = &values[*id2];
            AirValue* mask = &values[*idm];
            const std::uint32_t in_len = std::max<std::uint32_t>(1U, v1->vec_len);
            const std::uint32_t out_len = std::min<std::uint32_t>(4U, mask->vec_len);
            out_val.kind = AirValue::Kind::vec_f32;
            out_val.vec_len = out_len;
            for (std::uint32_t l = 0U; l < out_len; ++l) {
                const std::int64_t m = mask->lane_int[l];
                std::string expr = "0.0";
                std::uint8_t sreg = get_const_freg(0.0f);
                if (m >= 0 && static_cast<std::uint32_t>(m) < in_len) {
                    const auto src_l = static_cast<std::uint32_t>(m);
                    expr = v1->lane_hlsl[src_l];
                    sreg = ensure_lane_freg(*v1, src_l);
                } else if (m >= static_cast<std::int64_t>(in_len) && static_cast<std::uint32_t>(m) < in_len * 2U) {
                    const auto src_l = static_cast<std::uint32_t>(m) - in_len;
                    expr = v2->lane_hlsl[src_l];
                    sreg = ensure_lane_freg(*v2, src_l);
                }
                if (is_multi_block) {
                    assign_lane_hlsl(l, expr);
                    if (ir_valid) body_ir.push_back({GpuIrOp::mov_f32, dst_lane_freg(l), sreg, 0U, 0U});
                } else {
                    out_val.lane_hlsl[l] = expr;
                    out_val.lane_ir[l] = sreg;
                }
            }
        } else if (rec.code == 2U && rec.ops.size() >= 3U) { // BINOP: [lhs, rhs, opc]
            std::size_t oi = 0U;
            const auto lhs_id = consume_rel_val(cur_id, rec, oi);
            const auto rhs_id = consume_rel_val(cur_id, rec, oi);
            if (!lhs_id || !rhs_id || oi >= rec.ops.size()) return std::nullopt;
            AirValue* lhs = &values[*lhs_id];
            AirValue* rhs = &values[*rhs_id];
            const auto opc = static_cast<std::uint32_t>(rec.ops[oi]);
            out_val.type_id = lhs->type_id;
            if (lhs->kind == AirValue::Kind::vec_f32 || rhs->kind == AirValue::Kind::vec_f32) {
                const std::uint32_t vlen = lhs->kind == AirValue::Kind::vec_f32 ? lhs->vec_len : rhs->vec_len;
                std::string_view op_str = "+";
                GpuIrOp ir_op = GpuIrOp::add_f32;
                switch (opc) {
                case 0U: op_str = "+"; ir_op = GpuIrOp::add_f32; break;
                case 1U: op_str = "-"; ir_op = GpuIrOp::sub_f32; break;
                case 2U: op_str = "*"; ir_op = GpuIrOp::mul_f32; break;
                case 4U: op_str = "/"; ir_op = GpuIrOp::div_f32; break;
                default: return std::nullopt;
                }
                out_val.kind = AirValue::Kind::vec_f32;
                out_val.vec_len = vlen;
                for (std::uint32_t lane = 0U; lane < vlen; ++lane) {
                    assign_lane_hlsl(lane, "(" + lane_hlsl_expr(*lhs, lane) + " " + std::string(op_str) +
                                           " " + lane_hlsl_expr(*rhs, lane) + ")");
                    if (ir_valid) {
                        const std::uint8_t r1 = ensure_lane_freg(*lhs, lane);
                        const std::uint8_t r2 = ensure_lane_freg(*rhs, lane);
                        body_ir.push_back({ir_op, dst_lane_freg(lane), r1, r2, 0U});
                    }
                }
            } else {
                const bool is_fp = (lhs->kind == AirValue::Kind::ssa_f32 || lhs->kind == AirValue::Kind::const_f32 ||
                                    (lhs->type_id < types.size() && types[lhs->type_id].is_fp()));
                if (is_fp) {
                    std::string_view op_str = "+";
                    GpuIrOp ir_op = GpuIrOp::add_f32;
                    switch (opc) {
                    case 0U: op_str = "+"; ir_op = GpuIrOp::add_f32; break;
                    case 1U: op_str = "-"; ir_op = GpuIrOp::sub_f32; break;
                    case 2U: op_str = "*"; ir_op = GpuIrOp::mul_f32; break;
                    case 4U: op_str = "/"; ir_op = GpuIrOp::div_f32; break;
                    default: return std::nullopt;
                    }
                    out_val.kind = AirValue::Kind::ssa_f32;
                    assign_scalar_hlsl("float", "(" + lhs->hlsl_expr + " " + std::string(op_str) + " " + rhs->hlsl_expr + ")");
                    if (ir_valid) {
                        const std::uint8_t r1 = ensure_freg(*lhs);
                        const std::uint8_t r2 = ensure_freg(*rhs);
                        body_ir.push_back({ir_op, dst_freg(), r1, r2, 0U});
                    }
                } else {
                    std::string_view op_str = "+";
                    GpuIrOp ir_op = GpuIrOp::add_u32;
                    switch (opc) {
                    case 0U: op_str = "+"; ir_op = GpuIrOp::add_u32; break;
                    case 1U: op_str = "-"; ir_op = GpuIrOp::sub_u32; break;
                    case 2U: op_str = "*"; ir_op = GpuIrOp::mul_u32; break;
                    case 7U: op_str = "<<"; ir_op = GpuIrOp::shl_u32; break;
                    case 8U:
                    case 9U: op_str = ">>"; ir_op = GpuIrOp::shr_u32; break;
                    case 10U: op_str = "&"; ir_op = GpuIrOp::and_u32; break;
                    case 11U: op_str = "|"; ir_op = GpuIrOp::or_u32; break;
                    case 12U: op_str = "^"; ir_op = GpuIrOp::xor_u32; break;
                    default: ir_valid = false; op_str = "+"; break;
                    }
                    out_val.kind = AirValue::Kind::ssa_int;
                    assign_scalar_hlsl("uint", "(" + lhs->hlsl_expr + " " + std::string(op_str) + " " + rhs->hlsl_expr + ")");
                    if (ir_valid) {
                        const std::uint8_t r1 = ensure_rreg(*lhs);
                        const std::uint8_t r2 = ensure_rreg(*rhs);
                        body_ir.push_back({ir_op, dst_rreg(), r1, r2, 0U});
                    }
                }
            }
        } else if (rec.code == 56U && rec.ops.size() >= 2U) { // UNOP: [val, opc] (0 = FNEG)
            std::size_t oi = 0U;
            const auto src_id = consume_rel_val(cur_id, rec, oi);
            if (!src_id) return std::nullopt;
            AirValue* src = &values[*src_id];
            out_val.type_id = src->type_id;
            if (src->kind == AirValue::Kind::vec_f32) {
                out_val.kind = AirValue::Kind::vec_f32;
                out_val.vec_len = src->vec_len;
                for (std::uint32_t lane = 0U; lane < src->vec_len; ++lane) {
                    assign_lane_hlsl(lane, "-(" + lane_hlsl_expr(*src, lane) + ")");
                    if (ir_valid) {
                        const std::uint8_t r1 = ensure_lane_freg(*src, lane);
                        body_ir.push_back({GpuIrOp::neg_f32, dst_lane_freg(lane), r1, 0U, 0U});
                    }
                }
            } else {
                out_val.kind = AirValue::Kind::ssa_f32;
                assign_scalar_hlsl("float", "-(" + src->hlsl_expr + ")");
                if (ir_valid) {
                    const std::uint8_t r1 = ensure_freg(*src);
                    body_ir.push_back({GpuIrOp::neg_f32, dst_freg(), r1, 0U, 0U});
                }
            }
        } else if (rec.code == 28U && rec.ops.size() >= 3U) { // CMP2: [lhs, rhs, pred]
            std::size_t oi = 0U;
            const auto lhs_id = consume_rel_val(cur_id, rec, oi);
            const auto rhs_id = consume_rel_val(cur_id, rec, oi);
            if (!lhs_id || !rhs_id || oi >= rec.ops.size()) return std::nullopt;
            AirValue* lhs = &values[*lhs_id];
            AirValue* rhs = &values[*rhs_id];
            const auto pred = static_cast<std::uint32_t>(rec.ops[oi]);
            const bool is_fp = pred < 32U;
            bool is_signed = false;
            const std::uint8_t ir_pred = is_fp ? map_fcmp_to_ir_pred(pred) : map_icmp_to_ir_pred(pred, is_signed);
            const std::string lhs_e = (!is_fp && is_signed) ? ("(int)(" + lhs->hlsl_expr + ")") : lhs->hlsl_expr;
            const std::string rhs_e = (!is_fp && is_signed) ? ("(int)(" + rhs->hlsl_expr + ")") : rhs->hlsl_expr;
            out_val.kind = AirValue::Kind::ssa_bool;
            assign_scalar_hlsl("bool", "(" + lhs_e + " " + std::string(hlsl_cmp_op(pred, is_fp)) + " " + rhs_e + ")");
            if (ir_valid) {
                if (is_fp) {
                    const std::uint8_t r1 = ensure_freg(*lhs);
                    const std::uint8_t r2 = ensure_freg(*rhs);
                    body_ir.push_back({GpuIrOp::cmp_f32, dst_rreg(), r1, r2, ir_pred});
                } else {
                    const std::uint8_t r1 = ensure_rreg(*lhs);
                    const std::uint8_t r2 = ensure_rreg(*rhs);
                    body_ir.push_back({is_signed ? GpuIrOp::cmp_i32 : GpuIrOp::cmp_u32, dst_rreg(), r1, r2, ir_pred});
                }
            }
        } else if ((rec.code == 5U || rec.code == 29U) && rec.ops.size() >= 3U) { // SELECT / VSELECT: [t, f, cond]
            std::size_t oi = 0U;
            const auto tv_id = consume_rel_val(cur_id, rec, oi);
            const auto fv_id = consume_rel_val(cur_id, rec, oi);
            const auto cv_id = consume_rel_val(cur_id, rec, oi);
            if (!tv_id || !fv_id || !cv_id) return std::nullopt;
            AirValue* tv = &values[*tv_id];
            AirValue* fv = &values[*fv_id];
            AirValue* cv = &values[*cv_id];
            out_val.type_id = tv->type_id;
            const bool is_int_sel = (tv->kind == AirValue::Kind::ssa_int || tv->kind == AirValue::Kind::const_int);
            if (is_int_sel) {
                out_val.kind = AirValue::Kind::ssa_int;
                assign_scalar_hlsl("uint", "(" + cv->hlsl_expr + " ? " + tv->hlsl_expr + " : " + fv->hlsl_expr + ")");
                if (ir_valid && cv->ir_reg != 255U) {
                    const std::uint8_t rt = ensure_rreg(*tv);
                    const std::uint8_t rf = ensure_rreg(*fv);
                    body_ir.push_back({GpuIrOp::select_u32, dst_rreg(), rt, rf, cv->ir_reg});
                } else {
                    ir_valid = false;
                }
            } else {
                out_val.kind = AirValue::Kind::ssa_f32;
                assign_scalar_hlsl("float", "(" + cv->hlsl_expr + " ? " + tv->hlsl_expr + " : " + fv->hlsl_expr + ")");
                if (ir_valid && cv->ir_reg != 255U) {
                    const std::uint8_t rt = ensure_freg(*tv);
                    const std::uint8_t rf = ensure_freg(*fv);
                    body_ir.push_back({GpuIrOp::select_f32, dst_freg(), rt, rf, cv->ir_reg});
                } else {
                    ir_valid = false;
                }
            }
        } else if (rec.code == 34U && rec.ops.size() >= 3U) { // CALL
            const std::uint64_t ccinfo = rec.ops[1];
            const bool explicit_ty = (ccinfo & (1ULL << 15U)) != 0U;
            std::size_t op_i = 2U;
            if (explicit_ty) ++op_i;
            const auto callee_id = consume_rel_val(cur_id, rec, op_i);
            if (!callee_id) return std::nullopt;
            const std::string_view fname = values[*callee_id].name;
            std::vector<AirValue*> args;
            while (op_i < rec.ops.size()) {
                const auto av_id = consume_rel_val(cur_id, rec, op_i);
                if (!av_id) return std::nullopt;
                args.push_back(&values[*av_id]);
            }
            const bool is_vec_call = !args.empty() && args[0]->kind == AirValue::Kind::vec_f32;
            const std::uint32_t call_lanes = is_vec_call ? args[0]->vec_len : 1U;
            out_val.kind = is_vec_call ? AirValue::Kind::vec_f32 : AirValue::Kind::ssa_f32;
            out_val.vec_len = call_lanes;

            const auto emit_unary_call = [&](std::string_view hlsl_fn, GpuIrOp ir_op) {
                for (std::uint32_t l = 0U; l < call_lanes; ++l) {
                    const std::string expr = std::string(hlsl_fn) + "(" + lane_hlsl_expr(*args[0], l) + ")";
                    if (is_vec_call) assign_lane_hlsl(l, expr);
                    else assign_scalar_hlsl("float", expr);
                    if (ir_valid) {
                        const std::uint8_t r0 = ensure_lane_freg(*args[0], l);
                        const std::uint8_t dr = is_vec_call ? dst_lane_freg(l) : dst_freg();
                        body_ir.push_back({ir_op, dr, r0, 0U, 0U});
                    }
                }
            };
            const auto emit_binary_call = [&](std::string_view hlsl_fn, GpuIrOp ir_op) {
                for (std::uint32_t l = 0U; l < call_lanes; ++l) {
                    const std::string expr = std::string(hlsl_fn) + "(" + lane_hlsl_expr(*args[0], l) +
                                             ", " + lane_hlsl_expr(*args[1], l) + ")";
                    if (is_vec_call) assign_lane_hlsl(l, expr);
                    else assign_scalar_hlsl("float", expr);
                    if (ir_valid) {
                        const std::uint8_t r0 = ensure_lane_freg(*args[0], l);
                        const std::uint8_t r1 = ensure_lane_freg(*args[1], l);
                        const std::uint8_t dr = is_vec_call ? dst_lane_freg(l) : dst_freg();
                        body_ir.push_back({ir_op, dr, r0, r1, 0U});
                    }
                }
            };

            if (fname.find("read_texture_2d") != std::string_view::npos && args.size() >= 2U) {
                std::uint32_t tslot = 0U;
                std::size_t ai = 0U;
                if (args.size() >= 3U) {
                    if (args[0]->kind == AirValue::Kind::const_int) {
                        tslot = static_cast<std::uint32_t>(args[0]->int_val) & 3U;
                    } else if (args[0]->kind == AirValue::Kind::arg_ptr) {
                        tslot = args[0]->buf_slot & 3U;
                    }
                    ai = 1U;
                }
                AirValue* xv = args[ai + 0U];
                AirValue* yv = args[ai + 1U];
                read_tex_mask |= (1U << tslot);
                const std::string tname = "_tx" + std::to_string(++temp_id);
                hlsl_body << ind << "float4 " << tname << " = _ctex" << tslot << ".Load(int3("
                          << xv->hlsl_expr << ", " << yv->hlsl_expr << ", 0));\n";
                out_val.kind = AirValue::Kind::vec_f32;
                out_val.vec_len = 4U;
                const char comps[4] = {'x', 'y', 'z', 'w'};
                if (ir_valid) {
                    const std::uint8_t rx = ensure_rreg(*xv);
                    const std::uint8_t ry = ensure_rreg(*yv);
                    const std::uint8_t base = alloc_freg4();
                    body_ir.push_back({GpuIrOp::tex_read_2d, base, rx, ry, tslot});
                    for (std::uint32_t l = 0U; l < 4U; ++l) {
                        if (is_multi_block) {
                            assign_lane_hlsl(l, tname + "." + comps[l]);
                            body_ir.push_back({GpuIrOp::mov_f32, dst_lane_freg(l), static_cast<std::uint8_t>(base + l), 0U, 0U});
                        } else {
                            out_val.lane_hlsl[l] = tname + "." + comps[l];
                            out_val.lane_ir[l] = static_cast<std::uint8_t>(base + l);
                        }
                    }
                } else {
                    for (std::uint32_t l = 0U; l < 4U; ++l) {
                        if (is_multi_block) assign_lane_hlsl(l, tname + "." + comps[l]);
                        else out_val.lane_hlsl[l] = tname + "." + comps[l];
                    }
                }
            } else if (fname.find("sample_texture_2d") != std::string_view::npos ||
                fname.find("sample2d") != std::string_view::npos) {
                std::string u_hlsl, v_hlsl;
                std::uint8_t u_reg = 0U, v_reg = 0U;
                bool found_uv = false;
                for (std::size_t ai = 0U; ai < args.size(); ++ai) {
                    if (args[ai]->kind == AirValue::Kind::vec_f32 && args[ai]->vec_len >= 2U) {
                        u_hlsl = lane_hlsl_expr(*args[ai], 0U);
                        v_hlsl = lane_hlsl_expr(*args[ai], 1U);
                        if (ir_valid) {
                            u_reg = ensure_lane_freg(*args[ai], 0U);
                            v_reg = ensure_lane_freg(*args[ai], 1U);
                        }
                        found_uv = true;
                        break;
                    }
                    if ((args[ai]->kind == AirValue::Kind::ssa_f32 || args[ai]->kind == AirValue::Kind::const_f32) &&
                        ai + 1U < args.size() &&
                        (args[ai + 1U]->kind == AirValue::Kind::ssa_f32 || args[ai + 1U]->kind == AirValue::Kind::const_f32)) {
                        u_hlsl = args[ai]->hlsl_expr;
                        v_hlsl = args[ai + 1U]->hlsl_expr;
                        if (ir_valid) {
                            u_reg = ensure_freg(*args[ai]);
                            v_reg = ensure_freg(*args[ai + 1U]);
                        }
                        found_uv = true;
                        break;
                    }
                }
                if (!found_uv) return std::nullopt;
                const std::string tname = "_tx" + std::to_string(++temp_id);
                hlsl_body << ind << "float4 " << tname << " = _tex0.Sample(_samp0, float2("
                          << u_hlsl << ", " << v_hlsl << "));\n";
                out_val.kind = AirValue::Kind::vec_f32;
                out_val.vec_len = 4U;
                const char comps[4] = {'x', 'y', 'z', 'w'};
                if (ir_valid) {
                    const std::uint8_t base = alloc_freg4();
                    body_ir.push_back({GpuIrOp::sample_2d_rgba, base, u_reg, v_reg, 0U});
                    for (std::uint32_t l = 0U; l < 4U; ++l) {
                        if (is_multi_block) {
                            assign_lane_hlsl(l, tname + "." + comps[l]);
                            body_ir.push_back({GpuIrOp::mov_f32, dst_lane_freg(l), static_cast<std::uint8_t>(base + l), 0U, 0U});
                        } else {
                            out_val.lane_hlsl[l] = tname + "." + comps[l];
                            out_val.lane_ir[l] = static_cast<std::uint8_t>(base + l);
                        }
                    }
                } else {
                    for (std::uint32_t l = 0U; l < 4U; ++l) {
                        if (is_multi_block) assign_lane_hlsl(l, tname + "." + comps[l]);
                        else out_val.lane_hlsl[l] = tname + "." + comps[l];
                    }
                }
            } else if ((fname.find("rsqrt") != std::string_view::npos) && args.size() == 1U) {
                emit_unary_call("rsqrt", GpuIrOp::rsqrt_f32);
            } else if ((fname.find("sqrt") != std::string_view::npos) && args.size() == 1U) {
                emit_unary_call("sqrt", GpuIrOp::sqrt_f32);
            } else if ((fname.find("fmuladd") != std::string_view::npos || fname.find("fma") != std::string_view::npos) &&
                       args.size() == 3U) {
                for (std::uint32_t l = 0U; l < call_lanes; ++l) {
                    const std::string expr = "mad(" + lane_hlsl_expr(*args[0], l) + ", " +
                                             lane_hlsl_expr(*args[1], l) + ", " +
                                             lane_hlsl_expr(*args[2], l) + ")";
                    if (is_vec_call) assign_lane_hlsl(l, expr);
                    else assign_scalar_hlsl("float", expr);
                    if (ir_valid) {
                        const std::uint8_t r0 = ensure_lane_freg(*args[0], l);
                        const std::uint8_t r1 = ensure_lane_freg(*args[1], l);
                        const std::uint8_t r2 = ensure_lane_freg(*args[2], l);
                        const std::uint8_t prod = alloc_freg();
                        body_ir.push_back({GpuIrOp::mul_f32, prod, r0, r1, 0U});
                        const std::uint8_t dr = is_vec_call ? dst_lane_freg(l) : dst_freg();
                        body_ir.push_back({GpuIrOp::add_f32, dr, prod, r2, 0U});
                    }
                }
            } else if ((fname.find("clamp") != std::string_view::npos) && args.size() == 3U) {
                for (std::uint32_t l = 0U; l < call_lanes; ++l) {
                    const std::string expr = "clamp(" + lane_hlsl_expr(*args[0], l) + ", " +
                                             lane_hlsl_expr(*args[1], l) + ", " +
                                             lane_hlsl_expr(*args[2], l) + ")";
                    if (is_vec_call) assign_lane_hlsl(l, expr);
                    else assign_scalar_hlsl("float", expr);
                    if (ir_valid) {
                        const std::uint8_t rx = ensure_lane_freg(*args[0], l);
                        const std::uint8_t rlo = ensure_lane_freg(*args[1], l);
                        const std::uint8_t rhi = ensure_lane_freg(*args[2], l);
                        const std::uint8_t m = alloc_freg();
                        body_ir.push_back({GpuIrOp::max_f32, m, rx, rlo, 0U});
                        const std::uint8_t dr = is_vec_call ? dst_lane_freg(l) : dst_freg();
                        body_ir.push_back({GpuIrOp::min_f32, dr, m, rhi, 0U});
                    }
                }
            } else if ((fname.find("saturate") != std::string_view::npos) && args.size() == 1U) {
                for (std::uint32_t l = 0U; l < call_lanes; ++l) {
                    const std::string expr = "saturate(" + lane_hlsl_expr(*args[0], l) + ")";
                    if (is_vec_call) assign_lane_hlsl(l, expr);
                    else assign_scalar_hlsl("float", expr);
                    if (ir_valid) {
                        const std::uint8_t rx = ensure_lane_freg(*args[0], l);
                        const std::uint8_t m = alloc_freg();
                        body_ir.push_back({GpuIrOp::max_f32, m, rx, get_const_freg(0.0f), 0U});
                        const std::uint8_t dr = is_vec_call ? dst_lane_freg(l) : dst_freg();
                        body_ir.push_back({GpuIrOp::min_f32, dr, m, get_const_freg(1.0f), 0U});
                    }
                }
            } else if ((fname.find("dot") != std::string_view::npos) && args.size() == 2U && is_vec_call) {
                std::ostringstream dexpr;
                dexpr << "(";
                for (std::uint32_t l = 0U; l < call_lanes; ++l) {
                    if (l != 0U) dexpr << " + ";
                    dexpr << "(" << lane_hlsl_expr(*args[0], l) << " * " << lane_hlsl_expr(*args[1], l) << ")";
                }
                dexpr << ")";
                out_val.kind = AirValue::Kind::ssa_f32;
                out_val.vec_len = 1U;
                assign_scalar_hlsl("float", dexpr.str());
                if (ir_valid) {
                    std::uint8_t acc = alloc_freg();
                    body_ir.push_back({GpuIrOp::mul_f32, acc, ensure_lane_freg(*args[0], 0U), ensure_lane_freg(*args[1], 0U), 0U});
                    for (std::uint32_t l = 1U; l < call_lanes; ++l) {
                        const std::uint8_t prod = alloc_freg();
                        body_ir.push_back({GpuIrOp::mul_f32, prod, ensure_lane_freg(*args[0], l), ensure_lane_freg(*args[1], l), 0U});
                        const std::uint8_t next_acc = (l + 1U == call_lanes) ? dst_freg() : alloc_freg();
                        body_ir.push_back({GpuIrOp::add_f32, next_acc, acc, prod, 0U});
                        acc = next_acc;
                    }
                    if (call_lanes == 1U && out_val.ir_reg != 255U && out_val.ir_reg != acc) {
                        body_ir.push_back({GpuIrOp::mov_f32, out_val.ir_reg, acc, 0U, 0U});
                    } else if (out_val.ir_reg == 255U) {
                        out_val.ir_reg = acc;
                    }
                }
            } else if ((fname.find("fabs") != std::string_view::npos) && args.size() == 1U) {
                emit_unary_call("abs", GpuIrOp::abs_f32);
            } else if ((fname.find("exp2") != std::string_view::npos) && args.size() == 1U) {
                emit_unary_call("exp2", GpuIrOp::exp2_f32);
            } else if ((fname.find("log2") != std::string_view::npos) && args.size() == 1U) {
                emit_unary_call("log2", GpuIrOp::log2_f32);
            } else if ((fname.find("pow") != std::string_view::npos) && args.size() == 2U) {
                emit_binary_call("pow", GpuIrOp::pow_f32);
            } else if ((fname.find("fract") != std::string_view::npos) && args.size() == 1U) {
                emit_unary_call("frac", GpuIrOp::fract_f32);
            } else if ((fname.find("minnum") != std::string_view::npos || fname.find("fmin") != std::string_view::npos) &&
                       args.size() == 2U) {
                emit_binary_call("min", GpuIrOp::min_f32);
            } else if ((fname.find("maxnum") != std::string_view::npos || fname.find("fmax") != std::string_view::npos) &&
                       args.size() == 2U) {
                emit_binary_call("max", GpuIrOp::max_f32);
            } else if ((fname.find("sin") != std::string_view::npos) && args.size() == 1U) {
                emit_unary_call("sin", GpuIrOp::sin_f32);
            } else if ((fname.find("cos") != std::string_view::npos) && args.size() == 1U) {
                emit_unary_call("cos", GpuIrOp::cos_f32);
            } else if ((fname.find("floor") != std::string_view::npos) && args.size() == 1U) {
                emit_unary_call("floor", GpuIrOp::floor_f32);
            } else if ((fname.find("ceil") != std::string_view::npos) && args.size() == 1U) {
                emit_unary_call("ceil", GpuIrOp::ceil_f32);
            } else {
                return std::nullopt;
            }
        } else {
            return std::nullopt;
        }
    }

    if (!emitted_store) return std::nullopt;

    // Assemble final HLSL body (single-block linear OR multi-block structured CFG loop).
    // Note: initialize _bb from a runtime-zero cbuffer expression so D3D11 FXC's
    // LEVEL1 optimizer cannot miscompile the state-machine loop by assuming _bb==0 is invariant.
    const std::string bb_init = (stage == GpuShaderStage::compute)
        ? "_grid.w"
        : "((_tint.w < -1e30) ? 1u : 0u)";
    std::ostringstream hlsl_assembled;
    if (!is_multi_block) {
        hlsl_assembled << bb_hlsl[0].str();
    } else {
        hlsl_assembled << hlsl_decls.str()
                       << "    uint _bb = " << bb_init << ";\n"
                       << "    [loop] for (uint _cfg_step = 0u; _cfg_step < 65536u; ++_cfg_step) {\n";
        for (std::uint32_t b = 0U; b < num_blocks; ++b) {
            hlsl_assembled << (b == 0U ? "        if (_bb == 0u) {\n"
                                       : ("        else if (_bb == " + std::to_string(b) + "u) {\n"))
                           << bb_hlsl[b].str()
                           << "        }\n";
        }
        hlsl_assembled << "        else { break; }\n"
                       << "    }\n";
    }

    std::ostringstream hlsl;
    MslTranslatedShader res{};
    res.stage = stage;
    res.entry_name = target_decl->name;
    res.bound_buffer_mask = bound_buf_mask;
    res.read_texture_mask = read_tex_mask;
    res.write_texture_mask = write_tex_mask;

    if (stage == GpuShaderStage::vertex) {
        // AIR vertex shader lowering -> HLSL vs_5_0 matching D3D11GpuBackend's VSIn/VSOut/_MvpBuf ABI.
        // Slot convention: buf0=in_pos[4], buf1=in_col[4], buf2=in_uv[2], buf3=mvp[16],
        //                  buf4=out_pos[4], buf5=out_col[4], buf6=out_uv[2].
        hlsl << "cbuffer _MvpBuf : register(b0) { float4 _m0; float4 _m1; float4 _m2; float4 _m3; float4 _tint; };\n"
             << "struct VSIn { float4 pos : POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
             << "struct VSOut { float4 pos : SV_POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
             << "VSOut VSMain(VSIn input) {\n"
             << "    float buf0[4] = { input.pos.x, input.pos.y, input.pos.z, input.pos.w };\n"
             << "    float buf1[4] = { input.col.x, input.col.y, input.col.z, input.col.w };\n"
             << "    float buf2[2] = { input.uv.x, input.uv.y };\n"
             << "    float buf3[16] = { _m0.x, _m0.y, _m0.z, _m0.w, _m1.x, _m1.y, _m1.z, _m1.w,\n"
             << "                       _m2.x, _m2.y, _m2.z, _m2.w, _m3.x, _m3.y, _m3.z, _m3.w };\n"
             << "    float buf4[4] = { input.pos.x, input.pos.y, input.pos.z, input.pos.w };\n"
             << "    float buf5[4] = { input.col.x, input.col.y, input.col.z, input.col.w };\n"
             << "    float buf6[2] = { input.uv.x, input.uv.y };\n"
             << hlsl_assembled.str()
             << "    VSOut _out;\n"
             << "    _out.pos = float4(buf4[0], buf4[1], buf4[2], buf4[3]);\n"
             << "    _out.col = float4(buf5[0], buf5[1], buf5[2], buf5[3]);\n"
             << "    _out.uv = float2(buf6[0], buf6[1]);\n"
             << "    return _out;\n"
             << "}\n";
        res.hlsl_entry = "VSMain";
        res.hlsl_target = "vs_5_0";
    } else if (stage == GpuShaderStage::fragment) {
        // AIR fragment shader lowering -> HLSL ps_5_0 matching D3D11GpuBackend's PSIn/_MvpBuf ABI.
        // Slot convention: buf0=in_col[4], buf1=in_uv[2], buf2=tint[4], buf3=out_col[4].
        hlsl << "cbuffer _MvpBuf : register(b0) { float4 _m0; float4 _m1; float4 _m2; float4 _m3; float4 _tint; };\n"
             << "Texture2D _tex0 : register(t0);\n"
             << "SamplerState _samp0 : register(s0);\n"
             << "struct PSIn { float4 pos : SV_POSITION; float4 col : COLOR; float2 uv : TEXCOORD0; };\n"
             << "float4 PSMain(PSIn input) : SV_TARGET {\n"
             << "    float buf0[4] = { input.col.x, input.col.y, input.col.z, input.col.w };\n"
             << "    float buf1[2] = { input.uv.x, input.uv.y };\n"
             << "    float buf2[4] = { _tint.x, _tint.y, _tint.z, _tint.w };\n"
             << "    float buf3[4] = { input.col.x, input.col.y, input.col.z, input.col.w };\n"
             << hlsl_assembled.str()
             << "    return float4(buf3[0], buf3[1], buf3[2], buf3[3]);\n"
             << "}\n";
        res.hlsl_entry = "PSMain";
        res.hlsl_target = "ps_5_0";
    } else {
        hlsl << "cbuffer _MslUniforms : register(b0) { float4 _u[4]; uint4 _grid; };\n";
        for (std::uint32_t slot = 0U; slot < 8U; ++slot) {
            if ((bound_buf_mask & (1U << slot)) != 0U) {
                hlsl << "RWStructuredBuffer<float> buf" << slot << " : register(u" << slot << ");\n";
            }
        }
        for (std::uint32_t slot = 0U; slot < 4U; ++slot) {
            if ((read_tex_mask & (1U << slot)) != 0U) {
                hlsl << "Texture2D<float4> _ctex" << slot << " : register(t" << slot << ");\n";
            }
            if ((write_tex_mask & (1U << slot)) != 0U) {
                hlsl << "RWTexture2D<float4> _rwtex" << slot << " : register(u" << (4U + slot) << ");\n";
            }
        }
        hlsl << "[numthreads(1, 1, 1)]\n"
             << "void CSMain(uint3 _dtid : SV_DispatchThreadID) {\n"
             << "    uint _tid = _dtid.x;\n"
             << "    uint _tid_y = _dtid.y;\n"
             << hlsl_assembled.str()
             << "}\n";
        res.hlsl_entry = "CSMain";
        res.hlsl_target = "cs_5_0";
    }

    res.hlsl_source = hlsl.str();
    if (ir_valid) {
        const std::size_t pro_len = prologue_ir.size();
        std::vector<GpuIrInstruction> ir;
        ir.reserve(pro_len + body_ir.size() + 1U);
        ir.insert(ir.end(), prologue_ir.begin(), prologue_ir.end());
        ir.insert(ir.end(), body_ir.begin(), body_ir.end());
        for (const auto& p : patches) {
            const std::size_t idx = pro_len + p.ir_idx;
            if (p.target_bb == UINT32_MAX) {
                ir[idx].imm = static_cast<std::uint32_t>(pro_len + ir[idx].imm);
            } else if (p.target_bb < num_blocks) {
                ir[idx].imm = static_cast<std::uint32_t>(pro_len + bb_start_pc[p.target_bb]);
            }
        }
        ir.push_back({GpuIrOp::ret, 0U, 0U, 0U, 0U});
        res.portable_compute_ir = std::move(ir);
    }
    return res;
}

std::optional<MslTranslatedShader> translate_metallib_shader(
    std::span<const std::byte> metallib_bytes,
    std::string_view entry_name) {
    const auto arch = parse_metallib(metallib_bytes);
    if (!arch) return std::nullopt;
    for (const auto& fn : arch->functions) {
        if (fn.name == entry_name || fn.name.empty()) {
            if (auto compiled = translate_air_bitcode(fn.bitcode, entry_name, fn.stage)) {
                return compiled;
            }
        }
    }
    return std::nullopt;
}

} // namespace macosarm
