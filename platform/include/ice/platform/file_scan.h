// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/checked_files.h"
#include "ice/knowledge.h"
#include "ice/rule_engine.h"
#include "ice/verdict.h"

#include <cstdint>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace ice::platform {

class WindowsError;

// What a scan says about a file that Windows doesn't let ICE read. Mostly, that's an
// error. But if another antivirus blocks the file, that's a finding: ICE must not call it
// a file that couldn't be checked, and leave it at that.
//
// The result has no hash, so nobody can move this file to quarantine or trust it.
[[nodiscard]] ScanResult result_without_contents(const WindowsError& error);

// Scans one file after another. Every thread needs its own.
class FileScanner {
public:
    // The knowledge has to stay in memory as long as the scanner is in use, and so does
    // `checked`. With that, scan() doesn't read files again that were clean and haven't
    // changed since then. It also adds new clean files.
    explicit FileScanner(const Knowledge& knowledge, CheckedFiles* checked = nullptr);
    ~FileScanner();

    FileScanner(const FileScanner&) = delete;
    FileScanner& operator=(const FileScanner&) = delete;

    // If the file can't be read, the result says "error" with the reason, so nobody mistakes
    // it for a clean file. A file that another antivirus blocks is malicious. If there is a
    // finding in a genuine part of Windows, it is dismissed.
    //
    // It gives up on files over `largest_size`. A file can also grow over this size in the
    // meantime: malware could write to a file faster than ICE reads it, and keep it busy
    // forever.
    [[nodiscard]] ScanResult
    scan(const std::filesystem::path& path,
         std::uint64_t largest_size = std::numeric_limits<std::uint64_t>::max());

    // Scans a large file in small steps, so there is time for other work in between. The
    // file is closed then, so other programs hardly ever have to wait for ICE. Call start()
    // once, and then go_on() until it gives the result.
    //
    // If somebody changes the file in the meantime, the result can be wrong. So this is only
    // for a caller who notices that, and then scans the file again.
    void start(const std::filesystem::path& path);
    [[nodiscard]] std::optional<ScanResult> go_on();

private:
    class Contents;
    class Steps;

    [[nodiscard]] const CheckedFiles::File* find_unchanged(const std::filesystem::path& path) const;

    const Knowledge& knowledge_;
    CheckedFiles* checked_;
    std::vector<std::uint8_t> block_;    // the part of a file that was just read
    std::unique_ptr<Contents> contents_; // what ICE already knows about the current file
    std::unique_ptr<Steps> steps_;       // only while a scan in steps is going on
};

} // namespace ice::platform
