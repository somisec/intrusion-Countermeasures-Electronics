// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"
#include "ice/verdict.h"

#include <filesystem>
#include <string>

// A malicious or suspicious file. The hash belongs to the contents that ICE has seen, so
// nobody can swap the file before it goes to quarantine.
struct Finding {
    std::filesystem::path path;
    ice::Verdict verdict = ice::Verdict::suspicious;
    ice::Sha256Digest sha256{};
    std::string reason; // the worst one, in plain words
};

// Throws std::logic_error if there is no finding in the result.
[[nodiscard]] Finding to_finding(const std::filesystem::path& path, const ice::ScanResult& result);
