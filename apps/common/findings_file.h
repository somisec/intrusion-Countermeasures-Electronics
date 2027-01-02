// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>

// A text file with everything that ICE has found in the background. Messages on the
// screen disappear, and this stays.
class FindingsFile {
public:
    explicit FindingsFile(std::filesystem::path path);

    // Puts something at the end of the file, together with the time. Every thread can do
    // this. If another program has the file open, this waits for a moment. If that doesn't help,
    // the text comes together with the next one.
    void add(std::string_view text);

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
    std::filesystem::path path_;
    std::mutex mutex_;
    std::string waiting_; // isn't in the file yet
};
