// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <windows.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ice::platform {

// The core of Windows has names of its own for the drives, such as \Device\HarddiskVolume3 for C:.
// This gives the path that everybody knows.
class DriveNames {
public:
    // Every program can open the result, also if the drive has no letter. Then it starts with
    // \\?\GLOBALROOT\Device\.
    [[nodiscard]] std::filesystem::path path_of(std::wstring_view file);

private:
    [[nodiscard]] std::wstring find(std::wstring_view file) const;
    void read_again();

    std::vector<std::pair<std::wstring, std::wstring>> drives_; // such as \Device\...\ and C:\ .
    ULONGLONG next_reading_ = 0;
};

} // namespace ice::platform
