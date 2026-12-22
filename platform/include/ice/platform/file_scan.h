// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/knowledge.h"
#include "ice/platform/file_hash.h"
#include "ice/rule_engine.h"

#include <filesystem>
#include <memory>

namespace ice::platform {

// Scans one file after another. Every thread needs its own.
class FileScanner {
public:
    // The knowledge has to stay in memory as long as the scanner is in use.
    explicit FileScanner(const Knowledge& knowledge);

    // If the file can't be read, or the rules don't get through it in time, the
    // result says "error" with the reason, so nobody mistakes it for a clean file.
    // If there is a finding in a genuine part of Windows, it is dismissed.
    [[nodiscard]] ScanResult scan(const std::filesystem::path& path);

private:
    const Knowledge& knowledge_;
    FileHasher hasher_;
    std::unique_ptr<RuleScan> rules_;
};

} // namespace ice::platform
