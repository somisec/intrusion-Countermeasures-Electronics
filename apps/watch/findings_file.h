// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <filesystem>
#include <mutex>
#include <string_view>

// A text file with everything that ICE has found in the background. Messages on the
// screen disappear, and this stays.
class FindingsFile {
public:
    explicit FindingsFile(std::filesystem::path path);

    // Puts something at the end of the file, together with the time. Every thread can do
    // this. If it doesn't work, for example because the disk is full, nothing happens.
    void add(std::string_view text);

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
    std::filesystem::path path_;
    std::mutex mutex_;
};
