// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/knowledge.h"
#include "ice/rule_engine.h"
#include "ice/sha256.h"
#include "ice/verdict.h"

#include <cstdint>
#include <filesystem>
#include <limits>
#include <memory>
#include <vector>

namespace ice::platform {

// Scans one file after another. Every thread needs its own.
class FileScanner {
public:
    // The knowledge has to stay in memory as long as the scanner is in use.
    explicit FileScanner(const Knowledge& knowledge);

    // If the file can't be read, or the rules don't get through it in time, the
    // result says "error" with the reason, so nobody mistakes it for a clean file.
    // If there is a finding in a genuine part of Windows, it is dismissed.
    //
    // It gives up on files over `largest_size`. A file can also grow over this size in the
    // meantime: malware could write to a file faster than ICE reads it, and keep it busy
    // forever.
    [[nodiscard]] ScanResult
    scan(const std::filesystem::path& path,
         std::uint64_t largest_size = std::numeric_limits<std::uint64_t>::max());

private:
    // Gives the hash. The rules get the contents at the same time.
    [[nodiscard]] Sha256Digest read(const std::filesystem::path& path, std::uint64_t largest_size);

    const Knowledge& knowledge_;
    std::unique_ptr<RuleScan> rules_;
    std::vector<std::uint8_t> block_; // the part of the file that was just read
};

} // namespace ice::platform
