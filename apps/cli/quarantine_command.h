// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "cli.h"

#include "ice/sha256.h"

#include <filesystem>
#include <span>
#include <string>
#include <vector>

// A malicious file from a scan.
struct Finding {
    std::filesystem::path path;
    ice::Sha256Digest sha256{};
    std::string reason;
};

// Asks whether these files may go to quarantine, and moves them if the answer is
// yes. Does nothing if there are none.
void offer_quarantine(const std::vector<Finding>& findings);

// ice quarantine
// ice quarantine restore <number>
// `args` holds everything after the word "quarantine".
[[nodiscard]] ExitCode quarantine_command(std::span<wchar_t*> args);
