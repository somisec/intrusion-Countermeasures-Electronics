// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "wording.h"

#include <io.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <format>
#include <string>

// Shows how far the scan is, on one line that keeps changing. It stays quiet
// when the output goes to a file instead of a window.
class ProgressLine {
public:
    void show(std::uint64_t files)
    {
        const Clock::time_point now = Clock::now();
        if (!in_window_ || now < next_update_) {
            return;
        }
        next_update_ = now + std::chrono::milliseconds(200);
        const std::string text = std::format("\rChecked {} files so far", with_commas(files));
        std::fwrite(text.data(), 1, text.size(), stderr);
        visible_ = true;
    }

    // Wipes the line, so other text can take its place.
    void clear()
    {
        if (visible_) {
            const std::string blanks = '\r' + std::string(50, ' ') + '\r';
            std::fwrite(blanks.data(), 1, blanks.size(), stderr);
            visible_ = false;
        }
    }

private:
    using Clock = std::chrono::steady_clock;

    bool in_window_ = _isatty(_fileno(stderr)) != 0;
    bool visible_ = false;
    Clock::time_point next_update_{};
};
