// SPDX-License-Identifier: GPL-3.0-or-later
#include "findings_file.h"

#include "wording.h"

#include "ice/platform/clock.h"

#include <chrono>
#include <cstdint>
#include <format>
#include <fstream>
#include <system_error>
#include <thread>
#include <utility>

namespace {

// Nobody reads more than this.
constexpr std::uintmax_t largest_size = 1024 * 1024;

// ICE itself keeps everybody from writing to a file while it checks the signature. That doesn't
// take long, and this file can have the words of an attack in it, so it happens here as well.
constexpr std::chrono::milliseconds longest_wait{3'000};
constexpr std::chrono::milliseconds time_between_tries{20};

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
    using Clock = std::chrono::steady_clock;
    const std::scoped_lock lock(mutex_);
    // If it didn't work the last time, most likely it can't work at all. Then nobody has to wait
    // again for each of a thousand findings.
    const auto patience = waiting_.empty() ? longest_wait : std::chrono::milliseconds(0);
    waiting_ += std::format("{}\n{}\n\n", local_time(ice::platform::windows_time()), text);

    const Clock::time_point start = Clock::now();
    std::ofstream file(path_, std::ios::app);
    while (!file && Clock::now() - start < patience) {
        std::this_thread::sleep_for(time_between_tries);
        file.clear();
        file.open(path_, std::ios::app);
    }
    if (file) {
        file << waiting_;
    }
    if (file || waiting_.size() > largest_size) {
        waiting_.clear();
    }
}
