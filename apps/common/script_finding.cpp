// SPDX-License-Identifier: GPL-3.0-or-later
#include "script_finding.h"

#include "wording.h"

#include "ice/verdict.h"

#include <algorithm>
#include <cstddef>
#include <format>

using ice::platform::FoundScript;

namespace {

constexpr auto time_until_it_is_news_again = std::chrono::minutes(1);

// After that, ICE starts to repeat itself, but it doesn't fill the memory.
constexpr std::size_t most_scripts = 10'000;

} // namespace

std::string describe(const FoundScript& script)
{
    std::string text = std::format(
        "{}: {} {}", script.was_blocked ? "blocked" : ice::to_string(script.result.verdict()),
        script.is_program ? "a program in the memory of" : "a script in", script.program);
    for (const ice::Reason& reason : script.result.reasons()) {
        text += '\n' + describe_reason(reason);
    }
    if (!script.name.empty()) {
        text += std::format("\n    file: {}", script.name);
    }
    if (!script.is_program) {
        text += std::format("\n    script: {}", script.start);
    }
    return text;
}

std::string reason_for(const FoundScript& script)
{
    return std::ranges::max_element(script.result.reasons(), {}, &ice::Reason::verdict)->detail;
}

std::string name_of(const FoundScript& script)
{
    if (!script.name.empty()) {
        return script.name;
    }
    return script.is_program ? "a program in the memory of " + script.program
                             : script.program + ": " + script.start;
}

bool ScriptFilter::is_news(const FoundScript& script, Clock::time_point now)
{
    if (told_.size() >= most_scripts) {
        told_.clear();
    }
    const auto [told, is_new] = told_.try_emplace(script.to_trust, now);
    const bool is_soon = now - told->second < time_until_it_is_news_again;
    if (!is_new && (!script.was_blocked || is_soon)) {
        return false;
    }
    told->second = now;
    return true;
}
