// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "notice.h"

#include "ice/platform/program_watch.h"

#include <deque>
#include <map>
#include <string>

// What ICE has found out about a program that has just started, in a few lines without a line break
// at the end.
[[nodiscard]] std::string describe(const ice::platform::FoundProgram& program);

[[nodiscard]] Notice to_notice(const ice::platform::FoundProgram& program);

// Decides which programs the user needs to hear about. A script for cleaning up can start the same
// program hundreds of times, always with another command.
class ProgramFilter {
public:
    using Clock = RepeatFilter::Clock;

    [[nodiscard]] bool is_news(const ice::platform::FoundProgram& program, Clock::time_point now);

private:
    RepeatFilter commands_;
    std::map<std::string, std::deque<Clock::time_point>> told_; // about programs that look alike
};
