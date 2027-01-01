// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"
#include "ice/verdict.h"

#include <filesystem>
#include <string>
#include <vector>

// A malicious or suspicious file. The hash belongs to the contents that ICE has seen, so
// nobody can swap the file before it goes to quarantine.
struct Finding {
    std::filesystem::path path;
    ice::Verdict verdict = ice::Verdict::suspicious;
    ice::Sha256Digest sha256{};
    std::string reason; // the worst one, in plain words

    // Whether the reason is a file in this one. ICE can't take it out of there.
    bool is_archive = false;
};

// Another antivirus blocks this file. ICE knows that it's bad, but can't read or move it.
[[nodiscard]] bool is_blocked(const ice::ScanResult& result);

// Whether ICE has only found commands from attacks, in files that can't run. Write-ups about
// hacking are full of them, and so are the saved pages of a browser. Only call this if there is a
// finding.
[[nodiscard]] bool is_only_a_text(const std::filesystem::path& path, const ice::ScanResult& result);

// Throws std::logic_error if there is no finding in the result, or if the file is blocked.
[[nodiscard]] Finding to_finding(const std::filesystem::path& path, const ice::ScanResult& result);

// What the user should know before these go to quarantine, with a blank at the end. Empty if there
// is nothing special about them.
[[nodiscard]] std::string warning_about_archives(const std::vector<Finding>& findings);
