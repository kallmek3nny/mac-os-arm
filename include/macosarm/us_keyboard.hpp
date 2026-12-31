#pragma once

#include <cstdint>
#include <optional>

namespace macosarm::us_keyboard {

// US ANSI virtual key codes. The virtual UCKeyboardLayout and the CLI's
// inverse lookup must agree on both the physical key and its Shift state.
struct Key {
    std::uint8_t code, plain, shifted;
    [[nodiscard]] constexpr std::uint8_t caps() const noexcept {
        return plain >= 'a' && plain <= 'z' ? shifted : plain;
    }
};

inline constexpr Key keys[] = {
    {0x00, 'a', 'A'}, {0x01, 's', 'S'}, {0x02, 'd', 'D'}, {0x03, 'f', 'F'},
    {0x04, 'h', 'H'}, {0x05, 'g', 'G'}, {0x06, 'z', 'Z'}, {0x07, 'x', 'X'},
    {0x08, 'c', 'C'}, {0x09, 'v', 'V'}, {0x0b, 'b', 'B'}, {0x0c, 'q', 'Q'},
    {0x0d, 'w', 'W'}, {0x0e, 'e', 'E'}, {0x0f, 'r', 'R'}, {0x10, 'y', 'Y'},
    {0x11, 't', 'T'}, {0x12, '1', '!'}, {0x13, '2', '@'}, {0x14, '3', '#'},
    {0x15, '4', '$'}, {0x16, '6', '^'}, {0x17, '5', '%'}, {0x18, '=', '+'},
    {0x19, '9', '('}, {0x1a, '7', '&'}, {0x1b, '-', '_'}, {0x1c, '8', '*'},
    {0x1d, '0', ')'}, {0x1e, ']', '}'}, {0x1f, 'o', 'O'}, {0x20, 'u', 'U'},
    {0x21, '[', '{'}, {0x22, 'i', 'I'}, {0x23, 'p', 'P'}, {0x24, '\r', '\r'},
    {0x25, 'l', 'L'}, {0x26, 'j', 'J'}, {0x27, '\'', '"'}, {0x28, 'k', 'K'},
    {0x29, ';', ':'}, {0x2a, '\\', '|'}, {0x2b, ',', '<'}, {0x2c, '/', '?'},
    {0x2d, 'n', 'N'}, {0x2e, 'm', 'M'}, {0x2f, '.', '>'}, {0x30, '\t', '\t'},
    {0x31, ' ', ' '}, {0x32, '`', '~'}, {0x33, '\b', '\b'}, {0x35, 0x1b, 0x1b},
    {0x7b, 0x1c, 0x1c}, {0x7c, 0x1d, 0x1d}, {0x7d, 0x1f, 0x1f}, {0x7e, 0x1e, 0x1e},
};

struct Stroke {
    std::uint32_t code, modifiers, character;
};

[[nodiscard]] constexpr std::optional<Stroke> stroke(unsigned char ch, bool command) noexcept {
    // Preserve --inject-cmd-key C as an alias for Cmd+C, without Shift.
    if (command && ch >= 'A' && ch <= 'Z') ch = static_cast<unsigned char>(ch - 'A' + 'a');
    const auto lookup = ch == '\n' ? '\r' : ch == 0x7f ? '\b' : ch;
    constexpr std::uint32_t shift = 1U << 17, left_command = 0x00100008U;
    for (const auto key : keys) {
        if (key.plain != lookup && key.shifted != lookup) continue;
        const auto modifiers = (command ? left_command : 0U) | (key.plain == lookup ? 0U : shift);
        return Stroke{key.code, modifiers, ch};
    }
    return std::nullopt;
}

} // namespace macosarm::us_keyboard
