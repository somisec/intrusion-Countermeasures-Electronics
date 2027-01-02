// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <string_view>

namespace ice {

// A few letters to look for. With more than one or two of them, this is much faster than
// find_first_of() of a text, because it doesn't compare each letter with all of them.
class Letters {
public:
    explicit constexpr Letters(std::string_view letters)
    {
        for (const char letter : letters) {
            table_[static_cast<unsigned char>(letter)] = true;
        }
    }

    [[nodiscard]] constexpr bool contain(char letter) const
    {
        return table_[static_cast<unsigned char>(letter)];
    }

    // How many letters come before the first one of these, or before the end of the text.
    [[nodiscard]] constexpr std::size_t before_first_in(std::string_view text) const
    {
        std::size_t count = 0;
        while (count < text.size() && !contain(text[count])) {
            ++count;
        }
        return count;
    }

    // The same, but for the first one that isn't any of these.
    [[nodiscard]] constexpr std::size_t at_start_of(std::string_view text) const
    {
        std::size_t count = 0;
        while (count < text.size() && contain(text[count])) {
            ++count;
        }
        return count;
    }

private:
    std::array<bool, 256> table_{};
};

} // namespace ice
