// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <vector>

namespace ice {

// One byte of a pattern. The mask says which bits have to be the same:
//
//   4D      value 4D, mask FF   only 4D
//   4?      value 40, mask F0   everything from 40 to 4F
//   ??      value 00, mask 00   any byte
//   a or A  value 41, mask DF   these two letters differ in a single bit
struct PatternByte {
    std::uint8_t value = 0;
    std::uint8_t mask = 0;

    [[nodiscard]] constexpr bool fits(std::uint8_t byte) const noexcept
    {
        return (byte & mask) == value;
    }
};

// Something to look for in a file.
struct Pattern {
    std::vector<PatternByte> bytes;
    bool whole_word = false; // only without a letter or digit right next to it
    bool wide = false;       // text with two bytes for every letter, as Windows uses it
};

} // namespace ice
