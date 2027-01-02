// SPDX-License-Identifier: GPL-3.0-or-later
#include "script_finding.h"

#include "wording.h"

#include "ice/verdict.h"

#include <format>

using ice::platform::FoundScript;

namespace {

// Where the script comes from.
std::string name_of(const FoundScript& script)
{
    if (!script.name.empty()) {
        return script.name;
    }
    return script.is_program ? "a program in the memory of " + script.program
                             : script.program + ": " + script.start;
}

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

Notice to_notice(const FoundScript& script)
{
    const std::string what = script.is_program ? "program" : "script";
    const std::string reason = worst_reason(script.result);
    const std::string name = name_of(script);
    const bool blocked = script.was_blocked;
    return {
        .is_malicious = blocked,
        .title = (blocked ? "ICE has blocked a " : "ICE found a suspicious ") + what,
        .message = std::format("{}: {}", script.program, reason),
        .headline = (blocked ? "ICE has blocked this " : "ICE isn't sure about this ") + what,
        .explanation = std::format(
            "{}\n\n{}\n\n{}", name, reason,
            blocked ? "If you know it and trust it, you can allow it, and start it again."
                    : "This can be a false alarm, so ICE has let it run."),
        .trust_it = blocked ? "Allow it" : "I trust it",
        .leave_it = blocked ? "Keep blocking it" : "OK",
        .to_trust = script.to_trust,
        .name = name,
    };
}
