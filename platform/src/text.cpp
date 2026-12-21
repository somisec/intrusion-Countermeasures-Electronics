// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/text.h"

#include <windows.h>

#include <cstddef>
#include <stdexcept>
#include <utility>

namespace ice::platform {

std::string to_utf8(std::wstring_view text)
{
    if (text.empty()) {
        return {};
    }
    if (!std::in_range<int>(text.size())) {
        throw std::length_error("text is too long to convert to UTF-8");
    }

    // The first call only asks how many bytes the result needs.
    const int length = static_cast<int>(text.size());
    const int size =
        WideCharToMultiByte(CP_UTF8, 0, text.data(), length, nullptr, 0, nullptr, nullptr);

    std::string result(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), length, result.data(), size, nullptr, nullptr);
    return result;
}

} // namespace ice::platform
