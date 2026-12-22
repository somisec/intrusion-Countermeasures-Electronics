// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/paths.h"

#include "ice/platform/text.h"
#include "ice/platform/windows_error.h"

#include <windows.h>
// This one only works after windows.h.
#include <shlobj.h>

#include <algorithm>
#include <format>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace ice::platform {
namespace {

constexpr std::wstring_view long_prefix = LR"(\\?\)";
constexpr std::wstring_view long_network_prefix = LR"(\\?\UNC\)";
constexpr std::wstring_view network_prefix = LR"(\\)";
constexpr std::wstring_view device_prefix = LR"(\\.\)";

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

std::filesystem::path to_long_path(const std::filesystem::path& path)
{
    // Windows makes the path complete and cleans up things like "..", which a
    // \\?\ path doesn't allow. The first call only asks how long the result is.
    const DWORD size = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    std::wstring full(size, L'\0');
    const DWORD length = GetFullPathNameW(path.c_str(), size, full.data(), nullptr);
    if (length == 0 || length >= size) {
        const DWORD code = GetLastError();
        throw WindowsError(std::format("can't use the path {}", to_display(path)), code);
    }
    full.resize(length);

    if (full.starts_with(long_prefix) || full.starts_with(device_prefix)) {
        return full;
    }
    if (full.starts_with(network_prefix)) {
        return std::wstring(long_network_prefix) + full.substr(network_prefix.size());
    }
    return std::wstring(long_prefix) + full;
}

std::string to_display(const std::filesystem::path& path)
{
    std::wstring text = path.wstring();
    if (text.starts_with(long_network_prefix)) {
        text.replace(0, long_network_prefix.size(), network_prefix);
    } else if (text.starts_with(long_prefix)) {
        text.erase(0, long_prefix.size());
    }

    std::replace_if(text.begin(), text.end(), is_invisible, static_cast<wchar_t>(0xFFFD));
    return to_utf8(text);
}

std::filesystem::path user_data_folder()
{
    PWSTR text = nullptr;
    const HRESULT result =
        SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DEFAULT, nullptr, &text);
    const std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> owner(text, &CoTaskMemFree);
    if (FAILED(result)) {
        throw std::runtime_error("Windows can't tell where your app data folder is");
    }
    return std::filesystem::path(text) / L"ICE";
}

} // namespace ice::platform
