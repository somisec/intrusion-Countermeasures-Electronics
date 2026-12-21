// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/sha256.h"

#include <cstddef>

namespace ice {
namespace {

// The value of one hex character, or nothing if it isn't one.
std::optional<std::uint8_t> hex_value(char character)
{
    if (character >= '0' && character <= '9') {
        return static_cast<std::uint8_t>(character - '0');
    }
    if (character >= 'a' && character <= 'f') {
        return static_cast<std::uint8_t>(character - 'a' + 10);
    }
    if (character >= 'A' && character <= 'F') {
        return static_cast<std::uint8_t>(character - 'A' + 10);
    }
    return std::nullopt;
}

} // namespace

std::string to_hex(const Sha256Digest& digest)
{
    constexpr char digits[] = "0123456789abcdef";

    std::string text;
    text.reserve(digest.size() * 2);
    for (const std::uint8_t byte : digest) {
        text += digits[byte >> 4];
        text += digits[byte & 0x0F];
    }
    return text;
}

std::optional<Sha256Digest> parse_sha256(std::string_view text)
{
    Sha256Digest digest{};
    if (text.size() != digest.size() * 2) {
        return std::nullopt;
    }

    for (std::size_t i = 0; i < digest.size(); ++i) {
        // Two hex characters make one byte.
        const auto high = hex_value(text[2 * i]);
        const auto low = hex_value(text[2 * i + 1]);
        if (!high || !low) {
            return std::nullopt;
        }
        digest[i] = static_cast<std::uint8_t>(*high * 16 + *low);
    }
    return digest;
}

} // namespace ice
