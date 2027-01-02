// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <windows.h>

#include <array>
#include <filesystem>
#include <string>

[[nodiscard]] inline std::u16string letters(const std::wstring& text)
{
    return {text.begin(), text.end()};
}

// The core of Windows has names of its own for the drives: \Device\HarddiskVolume3\a.exe instead
// of C:\a.exe.
[[nodiscard]] inline std::u16string as_in_the_core(const std::filesystem::path& path)
{
    std::wstring file = path.native();
    if (file.starts_with(LR"(\\?\)")) {
        file.erase(0, 4);
    }
    std::array<wchar_t, 1000> device{};
    QueryDosDeviceW(file.substr(0, 2).c_str(), device.data(), static_cast<DWORD>(device.size()));
    return letters(device.data() + file.substr(2));
}
