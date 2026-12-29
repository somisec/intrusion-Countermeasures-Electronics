// SPDX-License-Identifier: GPL-3.0-or-later
//
// These tests use the small model in models/good.txt, so they can work out every result by
// hand. For the real one, compare-with-pefile.py does this.
#include "ice/learned_model.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <string>
#include <vector>

namespace {

using ice::Evidence;
using ice::LearnedScore;
using ice::Topic;

ice::ProgramInfo program(double entropy, std::size_t sections, bool uses_sleep, bool uses_internet)
{
    ice::ProgramInfo program;
    ice::ProgramSection code;
    code.name = ".text";
    code.in_file = {1024, 10'000};
    code.can_run = true;
    code.entropy = entropy;
    program.sections.resize(sections);
    program.sections.front() = code;
    if (uses_sleep) {
        program.imports.push_back({"KERNEL32.dll", false, {{"Sleep", 0}}});
    }
    if (uses_internet) {
        program.imports.push_back({"WININET.dll", false, {{"InternetOpenW", 0}}});
    }
    return program;
}

int points(double entropy, std::size_t sections, bool uses_sleep, bool uses_internet)
{
    return ask_model(program(entropy, sections, uses_sleep, uses_internet)).points;
}

TEST(LearnedModel, GoesThroughEveryTree)
{
    // 50 - 20, and 150 - 20. 200 is worth 100 points.
    EXPECT_EQ(points(7.5, 2, false, false), 15);
    EXPECT_EQ(points(7.5, 2, true, false), 65);
    EXPECT_EQ(points(7.5, 4, true, false), 100); // 150 + 50
    EXPECT_EQ(points(6.0, 4, true, false), -25); // -100 + 50
}

TEST(LearnedModel, CountsTheLimitAsASmallNumber)
{
    EXPECT_LT(points(7.0, 2, false, false), 0);
    EXPECT_GT(points(7.0001, 2, false, false), 0);
    EXPECT_LT(points(7.0 + 1e-9, 2, false, false), 0) << "it hasn't learned from such small steps";
    EXPECT_EQ(points(7.5, 3, false, false), points(7.5, 1, false, false));
    EXPECT_GT(points(7.5, 4, false, false), points(7.5, 3, false, false));
}

// Otherwise, somebody could use them to make a program look harmless.
TEST(LearnedModel, OnlyTakesExtraTreesThatSpeakAgainstTheProgram)
{
    EXPECT_EQ(points(7.5, 2, false, false), 15) << "the extra tree says -30";
    EXPECT_EQ(points(7.5, 2, false, true), 35) << "here, it says 40";
}

TEST(LearnedModel, ExplainsEveryPoint)
{
    const LearnedScore score = ask_model(program(7.5, 4, true, true));
    EXPECT_EQ(score.points, 120); // 150 + 50 + 40
    EXPECT_EQ(score.evidence, (std::vector<Evidence>{
                                  {Topic::randomness, 32, ".text: 7.50 of 8"}, // 60 + 5
                                  {Topic::functions, 68, "Sleep"},             // 90 + 45
                                  {Topic::form, 20, "4 sections"},             // 40
                              }));
}

TEST(LearnedModel, LeavesOutTheExtraTreesFromTheExplanationToo)
{
    const LearnedScore score = ask_model(program(7.5, 2, false, false));
    EXPECT_EQ(score.points, 15);
    EXPECT_EQ(score.evidence, (std::vector<Evidence>{
                                  {Topic::randomness, 35, ".text: 7.50 of 8"},  // 60 + 10
                                  {Topic::functions, -5, "0 from 0 libraries"}, // -10
                                  {Topic::form, -15, "2 sections"},             // -30
                              }));
}

// Sleep alone speaks against the program, but both together speak for it.
TEST(LearnedModel, OnlyNamesFunctionsIfTheySpeakAgainstTheProgram)
{
    ice::ProgramInfo both = program(7.5, 4, true, false);
    both.imports.front().functions.push_back({"Beep", 0});
    const LearnedScore score = ask_model(both);
    EXPECT_EQ(score.points, 40); // 150 + 50 - 120
    EXPECT_EQ(score.evidence, (std::vector<Evidence>{
                                  {Topic::randomness, 35, ".text: 7.50 of 8"}, // 60 + 10
                                  {Topic::functions, -15, "2 from 1 library"}, // 90 - 120
                                  {Topic::form, 20, "4 sections"},             // 40
                              }));
}

TEST(LearnedModel, NamesTheMostImportantFunctionsFirst)
{
    ice::ProgramInfo info = program(7.5, 4, true, false);
    std::vector<ice::ImportedFunction>& functions = info.imports.front().functions;
    functions = {{"recv", 0}, {"send", 0}, {"BlockInput", 0}, {"WinExec", 0}, {"Sleep", 0}};
    LearnedScore score = ask_model(info);
    ASSERT_GE(score.evidence.size(), 2U);
    EXPECT_EQ(score.evidence[1].detail, "Sleep, WinExec, send"); // 90, 40 and 30

    // Without GetProcAddress, recv counts more. But the program doesn't use that one. And
    // BlockInput speaks for it.
    functions = {{"send", 0}, {"BlockInput", 0}, {"recv", 0}};
    score = ask_model(info);
    ASSERT_GE(score.evidence.size(), 2U);
    EXPECT_EQ(score.evidence[1], (Evidence{Topic::functions, 15, "send, recv"})); // 30 - 10 + 10
}

TEST(LearnedModel, KnowsThatOneSectionIsNoSections)
{
    const LearnedScore score = ask_model(program(7.5, 1, true, false));
    ASSERT_FALSE(score.evidence.empty());
    EXPECT_EQ(score.evidence.back().detail, "1 section");
}

TEST(LearnedModel, NamesTheMostRandomParts)
{
    const auto section = [](const char* name, double entropy) {
        ice::ProgramSection result;
        result.name = name;
        result.in_file = {1024, 10'000};
        result.entropy = entropy;
        return result;
    };
    const auto detail = [](const ice::ProgramInfo& info) {
        const LearnedScore score = ask_model(info);
        return score.evidence.empty() ? "" : score.evidence.front().detail;
    };
    ice::ProgramInfo info = program(7.6, 1, true, false);
    info.sections[0].address = 0x1000; // it also starts here
    info.sections[0].memory_size = 0x1000;
    info.entry_point = 0x1000;
    info.sections.push_back(section(".data", 6.99));
    EXPECT_EQ(detail(info), ".text: 7.60 of 8");
    info.sections[1].entropy = 7;
    EXPECT_EQ(detail(info), ".text: 7.60 of 8, .data: 7.00 of 8");
    info.sections.push_back(section(".rsrc", 7.9));
    info.sections.push_back(section(".boot", 7.7));
    info.sections.back().address = 0x5000;
    info.sections.back().memory_size = 0x1000;
    info.entry_point = 0x5000;
    EXPECT_EQ(detail(info), ".rsrc: 7.90 of 8, .boot: 7.70 of 8, .text: 7.60 of 8");
    info.overlay_entropy = 7.95;
    EXPECT_EQ(detail(info), "after the end: 7.95 of 8, .rsrc: 7.90 of 8, .boot: 7.70 of 8");
}

TEST(LearnedModel, HasNothingToExplainForAHarmlessProgram)
{
    EXPECT_TRUE(ask_model(program(5.0, 2, true, true)).evidence.empty());

    ice::ProgramInfo neither = program(7.5, 2, true, false);
    neither.imports.front().functions = {{"Sleep", 0}, {"Beep", 0}, {"BlockInput", 0}};
    const LearnedScore score = ask_model(neither);
    EXPECT_EQ(score.points, 0); // 150 - 20 - 120 - 10
    EXPECT_TRUE(score.evidence.empty());
}

} // namespace
