// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <algorithm>
#include <string>
#include <string_view>

namespace ice {

// Names in a Windows program.

inline std::string in_small_letters(std::string_view text)
{
    std::string result(text);
    std::ranges::transform(result, result.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    });
    return result;
}

// Windows has two versions of every function with a text in it, such as CreateProcessA and
// CreateProcessW. This gives the name without that letter.
inline std::string_view without_last_letter(std::string_view function)
{
    const bool has_two_versions =
        function.size() > 2 && (function.back() == 'A' || function.back() == 'W') &&
        function[function.size() - 2] >= 'a' && function[function.size() - 2] <= 'z';
    return has_two_versions ? function.substr(0, function.size() - 1) : function;
}

// Whether a section has a name that no compiler would choose, such as "\x00\x90". The parser
// writes everything like this that isn't a normal character.
inline bool is_strange(std::string_view section)
{
    return section.find("\\x") != std::string_view::npos ||
           section.find_first_not_of(' ') == std::string_view::npos;
}

} // namespace ice
