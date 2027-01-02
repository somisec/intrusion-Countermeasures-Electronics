// SPDX-License-Identifier: GPL-3.0-or-later
#include "program_finding.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>

namespace {

using ice::Verdict;
using ice::platform::FoundProgram;
using State = ice::platform::FoundProgram::State;
using namespace std::chrono_literals;

FoundProgram found(State state, std::uint8_t hash = 1)
{
    FoundProgram program{.name = "tool.exe",
                         .command = "tool.exe do evil things",
                         .started_by = "C:\\a.exe",
                         .result = {},
                         .state = state,
                         .to_trust = {hash}};
    program.result.add({Verdict::suspicious, "rule", "it looks strange (strange)"});
    if (state != State::runs) {
        program.result.add({Verdict::malicious, "rule", "it is evil (evil)"});
    }
    return program;
}

TEST(ProgramFinding, SaysWhatItIs)
{
    EXPECT_EQ(describe(found(State::was_ended)), "stopped: tool.exe, when it started\n"
                                                 "    rule: it looks strange (strange)\n"
                                                 "    rule: it is evil (evil)\n"
                                                 "    command: tool.exe do evil things\n"
                                                 "    started by: C:\\a.exe");
    FoundProgram program = found(State::runs);
    program.started_by.clear();
    EXPECT_EQ(describe(program), "suspicious: tool.exe, when it started\n"
                                 "    rule: it looks strange (strange)\n"
                                 "    command: tool.exe do evil things");
    EXPECT_TRUE(describe(found(State::was_over)).ends_with("before ICE could stop it."));
    EXPECT_TRUE(describe(found(State::out_of_reach)).ends_with("so ICE couldn't stop it."));
}

TEST(ProgramFinding, TellsTheUserWhatToDo)
{
    const Notice stopped = to_notice(found(State::was_ended, 7));
    EXPECT_TRUE(stopped.is_malicious);
    EXPECT_EQ(stopped.title, "ICE has stopped a program");
    EXPECT_EQ(stopped.message, "tool.exe: it is evil (evil)");
    EXPECT_EQ(stopped.trust_it, "Allow it");
    EXPECT_EQ(stopped.to_trust, (ice::Sha256Digest{7}));
    EXPECT_EQ(stopped.name, "tool.exe do evil things");
    EXPECT_NE(stopped.explanation.find("Started by: C:\\a.exe"), std::string::npos);

    EXPECT_FALSE(to_notice(found(State::runs)).is_malicious);
    EXPECT_TRUE(to_notice(found(State::was_over)).is_malicious);
    EXPECT_NE(to_notice(found(State::out_of_reach)).explanation.find("Task Manager"),
              std::string::npos);
}

// The user has to be able to read it, and a command can have 32,767 letters.
TEST(ProgramFinding, CutsALongCommand)
{
    FoundProgram program = found(State::runs);
    program.command = std::string(299, 'a') + "\u6C34" + std::string(5'000, 'b');
    const Notice notice = to_notice(program);
    EXPECT_EQ(notice.name, std::string(299, 'a') + "...");
    EXPECT_LT(describe(program).size(), 600U);
}

TEST(ProgramFilter, DoesNotRepeatItselfAllTheTime)
{
    ProgramFilter filter;
    const ProgramFilter::Clock::time_point start = ProgramFilter::Clock::now();
    EXPECT_TRUE(filter.is_news(found(State::was_ended), start));
    EXPECT_FALSE(filter.is_news(found(State::was_ended), start + 1s));
    EXPECT_TRUE(filter.is_news(found(State::was_ended), start + 61s));
}

// For example, one that deletes one event log after the other.
TEST(ProgramFilter, OnlyNamesAFewProgramsOfTheSameKind)
{
    ProgramFilter filter;
    const ProgramFilter::Clock::time_point start = ProgramFilter::Clock::now();
    int news = 0;
    for (std::uint8_t i = 0; i < 200; ++i) {
        news += filter.is_news(found(State::runs, i), start + i * 1s) ? 1 : 0;
    }
    EXPECT_EQ(news, 3);
    EXPECT_TRUE(filter.is_news(found(State::was_ended, 250), start + 200s)) << "that's worse";
    EXPECT_TRUE(filter.is_news(found(State::runs, 251), start + 11min));

    FoundProgram other = found(State::runs, 252);
    other.name = "other.exe";
    EXPECT_TRUE(filter.is_news(other, start + 200s));
}

} // namespace
