// SPDX-License-Identifier: GPL-3.0-or-later
#include "findings_file.h"

#include "wording.h"

#include "ice/platform/clock.h"

#include <cstdint>
#include <format>
#include <fstream>
#include <system_error>
#include <utility>

namespace {

// Nobody reads more than this.
constexpr std::uintmax_t largest_size = 1024 * 1024;

} // namespace

FindingsFile::FindingsFile(std::filesystem::path path) : path_(std::move(path))
{
    std::error_code ignored;
    std::filesystem::create_directories(path_.parent_path(), ignored);
    if (std::filesystem::file_size(path_, ignored) > largest_size && !ignored) {
        std::filesystem::path old = path_;
        std::filesystem::rename(path_, old.replace_filename(L"findings-old.txt"), ignored);
    }
}

void FindingsFile::add(std::string_view text)
{
    const std::scoped_lock lock(mutex_);
    std::ofstream(path_, std::ios::app)
        << std::format("{}\n{}\n\n", local_time(ice::platform::windows_time()), text);
}
