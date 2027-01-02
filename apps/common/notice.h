// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/sha256.h"

#include <chrono>
#include <map>
#include <string>

// What ICE tells the user about something that isn't a file, such as a script or a command. Nobody
// can move that to quarantine. But the user can say that it's fine.
struct Notice {
    bool is_malicious = false; // or only suspicious

    // The short message next to the clock.
    std::string title;
    std::string message;

    // The window that opens after a click on it, with its two buttons.
    std::string headline;
    std::string explanation;
    std::string trust_it;
    std::string leave_it;

    // What goes on the list of trusted files after a click on the first button, and the name for
    // it.
    ice::Sha256Digest to_trust{};
    std::string name;
};

// Decides which of them the user needs to hear about. Some programs do the same thing over and over
// again.
class RepeatFilter {
public:
    using Clock = std::chrono::steady_clock;

    // If ICE has blocked something, and somebody tries it again later, they should find out why it
    // doesn't work. But something that only looks suspicious is no news the second time.
    [[nodiscard]] bool is_news(const ice::Sha256Digest& id, bool was_blocked,
                               Clock::time_point now);

private:
    std::map<ice::Sha256Digest, Clock::time_point> told_;
};
