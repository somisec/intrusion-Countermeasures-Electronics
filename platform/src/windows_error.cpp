// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/windows_error.h"

#include "ice/platform/text.h"

#include <windows.h>

#include <array>
#include <format>
#include <string>
#include <string_view>

namespace ice::platform {
namespace {

// The text Windows has for an error code, in the language of the PC.
std::string message_for(std::uint32_t code)
{
    std::array<wchar_t, 512> buffer{};
    const DWORD length = FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK,
        nullptr, code, 0, buffer.data(), static_cast<DWORD>(buffer.size()), nullptr);

    std::wstring_view text(buffer.data(), length);
    while (text.ends_with(L' ')) {
        text.remove_suffix(1);
    }
    return text.empty() ? "unknown error" : to_utf8(text);
}

} // namespace

WindowsError::WindowsError(std::string_view action, std::uint32_t code)
    : std::runtime_error(std::format("{}: {} (error {})", action, message_for(code), code)),
      code_(code)
{
}

} // namespace ice::platform
