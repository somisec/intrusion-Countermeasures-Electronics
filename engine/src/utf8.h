// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace ice {

// Adds a character to a text in UTF-8. If there is no such character, it becomes U+FFFD, the sign
// for something that nobody can read.
inline void append_utf8(std::string& text, char32_t code)
{
    if ((code >= 0xD800 && code < 0xE000) || code > 0x10FFFF) {
        code = 0xFFFD;
    }
    const auto add = [&text](char32_t byte) { text += static_cast<char>(byte); };
    if (code < 0x80) {
        add(code);
    } else if (code < 0x800) {
        add(0xC0 | code >> 6);
        add(0x80 | (code & 0x3F));
    } else if (code < 0x10000) {
        add(0xE0 | code >> 12);
        add(0x80 | (code >> 6 & 0x3F));
        add(0x80 | (code & 0x3F));
    } else {
        add(0xF0 | code >> 18);
        add(0x80 | (code >> 12 & 0x3F));
        add(0x80 | (code >> 6 & 0x3F));
        add(0x80 | (code & 0x3F));
    }
}

enum class AtAZero { stop, go_on };

// Windows stores most texts as UTF-16, with the lowest byte of every number first. Most of them end
// at the first zero.
inline std::string utf8_from_utf16(std::span<const std::uint8_t> bytes,
                                   AtAZero at_a_zero = AtAZero::stop)
{
    const auto number_at = [bytes](std::size_t place) -> char32_t {
        return place + 1 < bytes.size()
                   ? static_cast<char32_t>(bytes[place] | bytes[place + 1] << 8)
                   : 0;
    };
    std::string text;
    for (std::size_t i = 0; i + 1 < bytes.size(); i += 2) {
        char32_t code = number_at(i);
        if (code == 0 && at_a_zero == AtAZero::stop) {
            break;
        }
        // Two numbers belong together for a character that doesn't fit in one.
        const char32_t next = number_at(i + 2);
        if (code >= 0xD800 && code < 0xDC00 && next >= 0xDC00 && next < 0xE000) {
            code = 0x10000 + ((code - 0xD800) << 10) + (next - 0xDC00);
            i += 2;
        }
        append_utf8(text, code);
    }
    return text;
}

} // namespace ice
