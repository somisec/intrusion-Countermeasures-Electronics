// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ice {

// What a shortcut (.lnk) opens. All texts are in UTF-8.
struct ShortcutInfo {
    // A shortcut can say this in up to three places, and Windows goes from one to the next.
    // Normally, they agree, so there is one target here. Somebody who wants to fool people can
    // write something else in each of them, and then ICE wants to know about all of them.
    std::vector<std::string> targets{};

    std::string relative_target{}; // the same, but seen from the folder of the shortcut
    std::string arguments{};       // for the target

    // How much there is after the end of the shortcut. Windows doesn't put anything there.
    std::uint64_t extra_bytes = 0;

    bool operator==(const ShortcutInfo&) const = default;
};

} // namespace ice
