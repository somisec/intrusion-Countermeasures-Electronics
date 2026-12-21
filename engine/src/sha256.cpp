// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/sha256.h"

namespace ice {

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

} // namespace ice
