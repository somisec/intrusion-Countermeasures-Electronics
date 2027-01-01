// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/verdict.h"

#include <cstddef>
#include <string>

namespace ice {

// What the rest of ICE has to know about rules. Only one program really runs them, and that
// is ice-worker.exe. See rule_engine.h.

// Two engines can run rules.
enum class Engine {
    ice,    // our own one, which knows the most common part of the YARA language
    yara_x, // YARA-X, which knows all of it. The released version uses this one
};

// Building YARA-X needs Rust, so it can be left out: -D ICE_YARA_X=OFF
#ifdef ICE_YARA_X
inline constexpr bool has_yara_x = true;
#else
inline constexpr bool has_yara_x = false;
#endif
inline constexpr Engine default_engine = has_yara_x ? Engine::yara_x : Engine::ice;

// A file with rules in the YARA language.
struct RuleFile {
    std::string name; // for messages, such as "my-rules.yar"
    std::string text;
};

// What the user gets to know about a rule.
struct RuleInfo {
    std::string name;
    std::string description; // from its "meta" part, in plain words
    Verdict verdict = Verdict::suspicious;
    std::size_t file = 0; // which of the files it comes from

    // It finds commands or code that only do something in a script. In a text, such as a write-up
    // about hacking, they are only words.
    bool is_about_scripts = false;

    bool operator==(const RuleInfo&) const = default;
};

} // namespace ice
