// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/text.h"

#include <windows.h>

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
