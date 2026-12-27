// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/text.h"

#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <stdexcept>
#include <utility>

namespace ice::platform {
namespace {

// Windows wants the length as an int.
template <typename Text> int length_of(const Text& text)
{
    if (!std::in_range<int>(text.size())) {
        throw std::length_error("this text is too long to convert");
    }
    return static_cast<int>(text.size());
}

// Characters that change how the text around them looks, or control the console.
bool is_invisible(wchar_t character)
{
    return character < 0x20 ||                             // line breaks, escape codes
           (character >= 0x7F && character <= 0x9F) ||     // more control codes
           character == 0x061C ||                          // the rest switches between
           character == 0x200E || character == 0x200F ||   // left-to-right and
           (character >= 0x202A && character <= 0x202E) || // right-to-left text
           (character >= 0x2066 && character <= 0x2069);
}

} // namespace

std::string to_utf8(std::wstring_view text)
{
    if (text.empty()) {
        return {};
    }
    // The first call only asks how many bytes the result needs.
    const int length = length_of(text);
    const int size =
        WideCharToMultiByte(CP_UTF8, 0, text.data(), length, nullptr, 0, nullptr, nullptr);

    std::string result(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), length, result.data(), size, nullptr, nullptr);
    return result;
}

std::string to_safe_utf8(std::wstring text)
{
    std::ranges::replace_if(text, is_invisible, static_cast<wchar_t>(0xFFFD));
    return to_utf8(text);
}

std::wstring to_utf16(std::string_view text)
{
    if (text.empty()) {
        return {};
    }
    const int length = length_of(text);
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), length, nullptr, 0);

    std::wstring result(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), length, result.data(), size);
    return result;
}

} // namespace ice::platform
