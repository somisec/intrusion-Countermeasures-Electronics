// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/platform/script_service.h"
#include "ice/sha256.h"

#include <chrono>
#include <map>
#include <string>

// What ICE has found in a script, in a few lines without a line break at the end.
[[nodiscard]] std::string describe(const ice::platform::FoundScript& script);

// The worst thing that ICE has found in it, in plain words.
[[nodiscard]] std::string reason_for(const ice::platform::FoundScript& script);

// Where the script comes from, for the user and for the list of trusted files.
[[nodiscard]] std::string name_of(const ice::platform::FoundScript& script);

// Decides which scripts the user needs to hear about. Some programs start the same one over and
// over again.
class ScriptFilter {
public:
    using Clock = std::chrono::steady_clock;

    // If ICE has blocked a script, and somebody tries it again later, they should find out why it
    // doesn't run. But a script that only looks suspicious is no news the second time.
    [[nodiscard]] bool is_news(const ice::platform::FoundScript& script, Clock::time_point now);

private:
    std::map<ice::Sha256Digest, Clock::time_point> told_;
};
