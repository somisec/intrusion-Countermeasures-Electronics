// SPDX-License-Identifier: GPL-3.0-or-later
#include "drive_names.h"

#include <array>

namespace ice::platform {
namespace {

// Somebody can plug in a new drive at any time. But nobody can make ICE look for it all the time.
constexpr ULONGLONG time_between_readings = 1'000; // in milliseconds

bool starts_with(std::wstring_view path, std::wstring_view start)
{
    return path.size() >= start.size() &&
           CompareStringOrdinal(path.data(), static_cast<int>(start.size()), start.data(),
                                static_cast<int>(start.size()), TRUE) == CSTR_EQUAL;
}

} // namespace

std::filesystem::path DriveNames::path_of(std::wstring_view file)
{
    // For a folder on another computer, there can be some parts in front of the real path that
    // start with a semicolon: \Device\Mup\;LanmanRedirector\;Z:0000000000012345\server\folder\a.exe
    constexpr std::wstring_view other_computers = L"\\Device\\Mup\\";
    if (starts_with(file, other_computers)) {
        file.remove_prefix(other_computers.size());
        while (file.starts_with(L';') && file.find(L'\\') != std::wstring_view::npos) {
            file.remove_prefix(file.find(L'\\') + 1);
        }
        return L"\\\\" + std::wstring(file);
    }
    std::wstring path = find(file);
    if (path.empty() && GetTickCount64() >= next_reading_) {
        read_again();
        path = find(file);
    }
    return path.empty() ? L"\\\\?\\GLOBALROOT" + std::wstring(file) : path;
}

// Empty if there is no such drive.
std::wstring DriveNames::find(std::wstring_view file) const
{
    for (const auto& [name, letter] : drives_) {
        if (starts_with(file, name)) {
            return letter + std::wstring(file.substr(name.size()));
        }
    }
    return {};
}

void DriveNames::read_again()
{
    next_reading_ = GetTickCount64() + time_between_readings;
    drives_.clear();
    const DWORD drives = GetLogicalDrives(); // one bit for every letter
    for (int i = 0; i < 26; ++i) {
        if ((drives & (1U << i)) == 0) {
            continue;
        }
        const std::wstring letter = {static_cast<wchar_t>(L'A' + i), L':'};
        std::array<wchar_t, 1000> name{};
        // A letter can also stand for a folder on another drive, and then it starts with \??\.
        if (QueryDosDeviceW(letter.c_str(), name.data(), static_cast<DWORD>(name.size())) != 0 &&
            starts_with(name.data(), L"\\Device\\")) {
            drives_.emplace_back(std::wstring(name.data()) + L'\\', letter + L'\\');
        }
    }
}

} // namespace ice::platform
