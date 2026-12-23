// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/platform/trusted_files.h"
#include "ice/verdict.h"

#include <filesystem>
#include <map>
#include <mutex>
#include <string>
#include <utility>

// Decides which results the user needs to hear about. While ICE watches a folder, the
// same file can turn up again and again, for example when a log file grows.
class FindingFilter {
public:
    explicit FindingFilter(ice::platform::TrustedFiles trusted) : trusted_(std::move(trusted)) {}

    // Gives false for a harmless file, and for a finding that came up before. The user
    // may trust a file while ICE runs, so this always reads the newest list.
    [[nodiscard]] bool is_news(const std::filesystem::path& path, const ice::ScanResult& result);

    // Call this when a file goes to quarantine. If it comes back, that's news again.
    void forget(const std::filesystem::path& path);

private:
    ice::platform::TrustedFiles trusted_;
    std::mutex mutex_;
    std::map<std::filesystem::path, std::string> told_; // what the user knows about each file
};
