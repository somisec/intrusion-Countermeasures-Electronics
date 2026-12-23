// SPDX-License-Identifier: GPL-3.0-or-later
#include "arguments.h"

#include "ice/platform/text.h"

#include <charconv>
#include <system_error>

// PowerShell likes to end a folder with \ and Windows reads \" as a quote that
// belongs to the path. So "C:\My files\" reaches us as C:\My files"
std::filesystem::path to_path(std::wstring_view word)
{
    if (word.ends_with(L'"')) {
        word.remove_suffix(1);
    }
    if (word.find(L'"') != std::wstring_view::npos) {
        throw WrongUsage("leave out the \\ at the end of the folder and try again");
    }
    return word;
}

std::optional<unsigned> to_number(std::wstring_view word)
{
    const std::string text = ice::platform::to_utf8(word);
    const char* const end = text.data() + text.size();

    unsigned number = 0;
    const auto [stopped_at, error] = std::from_chars(text.data(), end, number);
    if (error != std::errc{} || stopped_at != end) {
        return std::nullopt;
    }
    return number;
}
