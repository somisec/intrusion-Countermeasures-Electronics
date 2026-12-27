// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/signature_info.h"
#include "ice/signs.h"
#include "ice/verdict.h"

#include <span>
#include <string>
#include <vector>

namespace ice {

// How suspicious a program is. Every sign gives it points, and a genuine signature takes some
// away. From warning_from on, ICE warns the user about it.
//
// Signs of the same kind often come together: a packer leaves several of them at once. So
// there is a maximum for every kind, and none of them is enough for a warning on its own.
struct Score {
    struct Part {
        int points = 0; // below 0 if it speaks for the program
        std::string what;
        std::vector<std::string> details;
    };

    int points = 0; // never below 0
    std::vector<Part> parts;
};

inline constexpr int warning_from = 100;

[[nodiscard]] Score score_of(std::span<const FoundSign> signs, const SignatureInfo& signature);

// Whether the signature can decide about a warning. Asking Windows for it takes a while, and
// for nearly all programs, it doesn't matter.
[[nodiscard]] bool signature_matters(std::span<const FoundSign> signs);

// What the user gets to read about it.
[[nodiscard]] Reason to_reason(const Score& score);

} // namespace ice
