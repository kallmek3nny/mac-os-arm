#pragma once

#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>

namespace macosarm::dyld::opcode_detail {

class Cursor {
public:
    explicit Cursor(std::span<const std::byte> bytes) : bytes_(bytes) {}

    [[nodiscard]] bool empty() const noexcept { return bytes_.empty(); }

    unsigned next() noexcept {
        const auto value = std::to_integer<unsigned>(bytes_.front());
        bytes_ = bytes_.subspan(1);
        return value;
    }

    [[nodiscard]] bool read_uleb(std::uint64_t& value) noexcept {
        return read_leb(value, false);
    }

    [[nodiscard]] bool read_sleb(std::int64_t& value) noexcept {
        std::uint64_t bits = 0;
        if (!read_leb(bits, true)) {
            return false;
        }
        value = std::bit_cast<std::int64_t>(bits);
        return true;
    }

    [[nodiscard]] bool read_symbol(std::string_view& symbol, std::size_t max_length) noexcept {
        if (empty()) {
            return false;
        }
        const std::string_view remaining(reinterpret_cast<const char*>(bytes_.data()), bytes_.size());
        const auto end = remaining.substr(0, max_length + 1).find('\0');
        if (end == 0 || end == std::string_view::npos) {
            return false;
        }
        symbol = remaining.substr(0, end);
        bytes_ = bytes_.subspan(end + 1);
        return true;
    }

    [[nodiscard]] bool has_only_padding() const noexcept {
        if (bytes_.size() > 15) {
            return false;
        }
        for (const auto byte : bytes_) {
            if (byte != std::byte{0}) {
                return false;
            }
        }
        return true;
    }

private:
    [[nodiscard]] bool read_leb(std::uint64_t& value, bool signed_operand) noexcept {
        value = 0;
        for (unsigned shift = 0; shift < 64 && !empty(); shift += 7) {
            const unsigned byte = next();
            const unsigned payload = byte & 0x7fU;
            if (shift == 63 && (signed_operand ? payload != 0 && payload != 0x7fU : payload > 1)) {
                return false;
            }
            value |= std::uint64_t{payload} << shift;
            if ((byte & 0x80U) == 0) {
                if (signed_operand && (byte & 0x40U) != 0 && shift < 63) {
                    value |= std::numeric_limits<std::uint64_t>::max() << (shift + 7);
                }
                return true;
            }
        }
        return false;
    }

    std::span<const std::byte> bytes_;
};

class Location {
public:
    static constexpr std::uint64_t pointer_size = sizeof(std::uint64_t);

    explicit Location(std::size_t segment_count) : segment_(segment_count), segment_count_(segment_count) {}

    [[nodiscard]] bool select(std::size_t segment, Cursor& cursor) noexcept {
        segment_ = segment;
        return segment_ < segment_count_ && cursor.read_uleb(offset_);
    }

    [[nodiscard]] bool advance(std::uint64_t bytes) noexcept {
        if (segment_ >= segment_count_ || bytes > std::numeric_limits<std::uint64_t>::max() - offset_) {
            return false;
        }
        offset_ += bytes;
        return true;
    }

    // The callback rejects slots beyond the graph's shared fixup budget.
    [[nodiscard]] bool repeat(std::uint64_t count, std::uint64_t skip, auto&& emit) {
        if (segment_ >= segment_count_ || skip > std::numeric_limits<std::uint64_t>::max() - pointer_size) {
            return false;
        }
        for (std::uint64_t index = 0; index < count; ++index) {
            if (!emit(segment_, offset_) || !advance(pointer_size + skip)) {
                return false;
            }
        }
        return true;
    }

private:
    std::size_t segment_;
    std::size_t segment_count_;
    std::uint64_t offset_{};
};

[[nodiscard]] inline bool for_each_pointer_rebase(
    std::span<const std::byte> opcodes, std::size_t segment_count, auto&& emit) {
    Cursor cursor(opcodes);
    Location location(segment_count);
    bool pointer_type = false;
    while (!cursor.empty()) {
        const unsigned byte = cursor.next();
        const unsigned opcode = byte & 0xf0U;
        const unsigned immediate = byte & 0x0fU;
        std::uint64_t count = 0;
        std::uint64_t skip = 0;
        switch (opcode) {
        case 0x00: // DONE
            return immediate == 0 && cursor.has_only_padding();
        case 0x10: // SET_TYPE_IMM
            if (immediate != 1) {
                return false;
            }
            pointer_type = true;
            break;
        case 0x20: // SET_SEGMENT_AND_OFFSET_ULEB
            if (!location.select(immediate, cursor)) {
                return false;
            }
            break;
        case 0x30: // ADD_ADDR_ULEB
            if (!cursor.read_uleb(skip) || !location.advance(skip)) {
                return false;
            }
            break;
        case 0x40: // ADD_ADDR_IMM_SCALED
            if (!location.advance(immediate * Location::pointer_size)) {
                return false;
            }
            break;
        case 0x50: // DO_REBASE_IMM_TIMES
            count = immediate;
            break;
        case 0x60: // DO_REBASE_ULEB_TIMES
            if (!cursor.read_uleb(count)) {
                return false;
            }
            break;
        case 0x70: // DO_REBASE_ADD_ADDR_ULEB
            count = 1;
            if (!cursor.read_uleb(skip)) {
                return false;
            }
            break;
        case 0x80: // DO_REBASE_ULEB_TIMES_SKIPPING_ULEB
            if (!cursor.read_uleb(count) || !cursor.read_uleb(skip)) {
                return false;
            }
            break;
        default:
            return false;
        }
        if (opcode >= 0x50 && (!pointer_type || !location.repeat(count, skip, emit))) {
            return false;
        }
    }
    return false;
}

struct BindTarget {
    std::int32_t ordinal{};
    std::int64_t addend{};
    std::string_view symbol;
    bool weak_import{};
};

[[nodiscard]] inline bool for_each_pointer_bind(
    std::span<const std::byte> opcodes, std::size_t segment_count, std::size_t max_symbol_length, auto&& emit) {
    Cursor cursor(opcodes);
    Location location(segment_count);
    BindTarget target;
    bool pointer_type = false;
    bool ordinal_set = false;
    const auto bind = [&](std::size_t segment, std::uint64_t offset) {
        return emit(segment, offset, target);
    };
    while (!cursor.empty()) {
        const unsigned byte = cursor.next();
        const unsigned opcode = byte & 0xf0U;
        const unsigned immediate = byte & 0x0fU;
        std::uint64_t count = 1;
        std::uint64_t skip = 0;
        switch (opcode) {
        case 0x00: // DONE
            return immediate == 0 && cursor.has_only_padding();
        case 0x10: // SET_DYLIB_ORDINAL_IMM
            target.ordinal = static_cast<std::int32_t>(immediate);
            ordinal_set = true;
            break;
        case 0x20: { // SET_DYLIB_ORDINAL_ULEB
            std::uint64_t ordinal = 0;
            if (!cursor.read_uleb(ordinal) || ordinal > std::numeric_limits<std::int32_t>::max()) {
                return false;
            }
            target.ordinal = static_cast<std::int32_t>(ordinal);
            ordinal_set = true;
            break;
        }
        case 0x30: // SET_DYLIB_SPECIAL_IMM
            target.ordinal = immediate == 0 ? 0 : static_cast<std::int32_t>(immediate) - 16;
            ordinal_set = true;
            break;
        case 0x40: // SET_SYMBOL_TRAILING_FLAGS_IMM
            if ((immediate & ~1U) != 0 || !cursor.read_symbol(target.symbol, max_symbol_length)) {
                return false;
            }
            target.weak_import = (immediate & 1U) != 0;
            break;
        case 0x50: // SET_TYPE_IMM
            if (immediate != 1) {
                return false;
            }
            pointer_type = true;
            break;
        case 0x60: // SET_ADDEND_SLEB
            if (!cursor.read_sleb(target.addend)) {
                return false;
            }
            break;
        case 0x70: // SET_SEGMENT_AND_OFFSET_ULEB
            if (!location.select(immediate, cursor)) {
                return false;
            }
            break;
        case 0x80: // ADD_ADDR_ULEB
            if (!cursor.read_uleb(skip) || !location.advance(skip)) {
                return false;
            }
            break;
        case 0x90: // DO_BIND
            break;
        case 0xa0: // DO_BIND_ADD_ADDR_ULEB
            if (!cursor.read_uleb(skip)) {
                return false;
            }
            break;
        case 0xb0: // DO_BIND_ADD_ADDR_IMM_SCALED
            skip = immediate * Location::pointer_size;
            break;
        case 0xc0: // DO_BIND_ULEB_TIMES_SKIPPING_ULEB
            if (!cursor.read_uleb(count) || !cursor.read_uleb(skip)) {
                return false;
            }
            break;
        default:
            return false;
        }
        if (opcode >= 0x90 && (!pointer_type || !ordinal_set || target.symbol.empty() ||
                !location.repeat(count, skip, bind))) {
            return false;
        }
    }
    return false;
}

} // namespace macosarm::dyld::opcode_detail
