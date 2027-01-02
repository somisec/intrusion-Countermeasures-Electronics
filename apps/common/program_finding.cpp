// SPDX-License-Identifier: GPL-3.0-or-later
#include "program_finding.h"

#include "wording.h"

#include "ice/verdict.h"

#include <cstddef>
#include <format>
#include <string_view>

using ice::platform::FoundProgram;
using State = ice::platform::FoundProgram::State;

namespace {

// Nobody reads a longer command, and the start says enough.
constexpr std::size_t longest_command = 300;

// So many suspicious programs of the same kind are enough for the next ten minutes.
constexpr std::size_t most_of_a_kind = 3;
constexpr auto time_for_a_kind = std::chrono::minutes(10);

// After that, ICE starts to repeat itself, but it doesn't fill the memory.
constexpr std::size_t most_kinds = 10'000;

std::string start_of(const std::string& command)
{
    if (command.size() <= longest_command) {
        return command;
    }
    std::size_t end = longest_command;
    while ((static_cast<unsigned char>(command[end]) & 0xC0) == 0x80) {
        --end; // not in the middle of a character
    }
    return command.substr(0, end) + "...";
}

// What ICE did, and what the user can do now.
struct Wording {
    std::string_view title;
    std::string_view headline;
    std::string_view advice;
};
Wording wording_for(State state)
{
    switch (state) {
    case State::was_ended:
        return {"ICE has stopped a program", "ICE has stopped this program",
                "If you know it and trust it, you can allow it, and start it again."};
    case State::was_over:
        return {"ICE found an attack", "This program was faster than ICE",
                "It had done its work before ICE could stop it. If you don't know what that was, "
                "scan your PC, and look at the program that has started it."};
    case State::out_of_reach:
        return {"ICE can't stop a program", "ICE can't stop this program",
                "It runs with the rights of an administrator, and ICE doesn't have them. If you "
                "don't know it, end it in Task Manager."};
    case State::runs:
        break;
    }
    return {"ICE found a suspicious program", "ICE isn't sure about this program",
            "This can be a false alarm, so ICE has let it run."};
}

} // namespace

std::string describe(const FoundProgram& program)
{
    std::string text = std::format(
        "{}: {}, when it started",
        program.state == State::was_ended ? "stopped" : ice::to_string(program.result.verdict()),
        program.name);
    for (const ice::Reason& reason : program.result.reasons()) {
        text += '\n' + describe_reason(reason);
    }
    text += std::format("\n    command: {}", start_of(program.command));
    if (!program.started_by.empty()) {
        text += std::format("\n    started by: {}", program.started_by);
    }
    if (program.state == State::was_over) {
        text += "\n    It had ended before ICE could stop it.";
    } else if (program.state == State::out_of_reach) {
        text += "\n    It has the rights of an administrator, so ICE couldn't stop it.";
    }
    return text;
}

Notice to_notice(const FoundProgram& program)
{
    const Wording wording = wording_for(program.state);
    const std::string reason = worst_reason(program.result);
    const std::string command = start_of(program.command);
    const bool was_ended = program.state == State::was_ended;
    return {
        .is_malicious = program.state != State::runs,
        .title = std::string(wording.title),
        .message = std::format("{}: {}", program.name, reason),
        .headline = std::string(wording.headline),
        .explanation = std::format(
            "{}\n\n{}{}\n\n{}", command, reason,
            program.started_by.empty() ? "" : std::format("\n\nStarted by: {}", program.started_by),
            wording.advice),
        .trust_it = was_ended ? "Allow it" : "I trust it",
        .leave_it = was_ended ? "Keep blocking it" : "OK",
        .to_trust = program.to_trust,
        .name = command,
    };
}

bool ProgramFilter::is_news(const FoundProgram& program, Clock::time_point now)
{
    if (program.state != State::runs) {
        return commands_.is_news(program.to_trust, true, now);
    }
    if (told_.size() >= most_kinds) {
        told_.clear();
    }
    std::deque<Clock::time_point>& times = told_[program.name + worst_reason(program.result)];
    while (!times.empty() && now - times.front() >= time_for_a_kind) {
        times.pop_front();
    }
    if (times.size() >= most_of_a_kind || !commands_.is_news(program.to_trust, false, now)) {
        return false;
    }
    times.push_back(now);
    return true;
}
