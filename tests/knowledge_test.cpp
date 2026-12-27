// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/knowledge.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <span>
#include <vector>

namespace {

using ice::Verdict;

class Judge : public testing::Test {
protected:
    // What ICE says about a file with this hash that matches the first rules.
    [[nodiscard]] ice::ScanResult judge(const ice::Sha256Digest& hash, std::size_t matches = 0,
                                        int points = 0) const
    {
        ice::Score score;
        score.points = points;
        return ice::judge(hash, std::span(rules_).first(matches), score, knowledge_);
    }

    ice::Sha256Digest bad_{1};
    ice::Sha256Digest unknown_{2};
    std::vector<ice::RuleInfo> rules_{{"odd", "Looks odd", Verdict::suspicious},
                                      {"bad", "", Verdict::malicious}};
    ice::Knowledge knowledge_{{ice::HashList("empty", {}),
                               ice::HashList("first", {ice::start_of(bad_)}),
                               ice::HashList("second", {ice::start_of(bad_)})}};
};

TEST_F(Judge, FindsNothingInAnUnknownFile)
{
    const ice::ScanResult result = judge(unknown_);

    EXPECT_EQ(result.verdict(), Verdict::clean);
    EXPECT_EQ(result.sha256(), unknown_);
}

TEST_F(Judge, NamesEveryListTheFileIsOn)
{
    const ice::ScanResult result = judge(bad_);

    EXPECT_EQ(result.verdict(), Verdict::malicious);
    ASSERT_EQ(result.reasons().size(), 2U);
    EXPECT_EQ(result.reasons()[0].source, "hash list");
    EXPECT_EQ(result.reasons()[0].detail, "found on the list: first");
}

TEST_F(Judge, TakesTheWorstRule)
{
    EXPECT_EQ(judge(unknown_, 1).verdict(), Verdict::suspicious);

    const ice::ScanResult result = judge(unknown_, 2);
    EXPECT_EQ(result.verdict(), Verdict::malicious);
    ASSERT_EQ(result.reasons().size(), 2U);
    EXPECT_EQ(result.reasons()[0].source, "rule");
    EXPECT_EQ(result.reasons()[0].detail, "Looks odd (odd)");
    EXPECT_EQ(result.reasons()[1].detail, "bad");
}

TEST_F(Judge, WarnsAboutAHighScore)
{
    EXPECT_EQ(judge(unknown_, 0, ice::warning_from - 1).verdict(), Verdict::clean);

    const ice::ScanResult result = judge(unknown_, 0, ice::warning_from);
    EXPECT_EQ(result.verdict(), Verdict::suspicious);
    ASSERT_EQ(result.reasons().size(), 1U);
    EXPECT_EQ(result.reasons()[0].source, "score");
}

TEST_F(Judge, DismissesEveryFindingInATrustedFile)
{
    knowledge_.trusted = ice::HashList("trusted", {ice::start_of(bad_)});

    const ice::ScanResult trusted = judge(bad_, 2, ice::warning_from);
    EXPECT_EQ(trusted.verdict(), Verdict::clean);
    EXPECT_EQ(trusted.dismissed_because(), "you trust this file");
    EXPECT_EQ(trusted.reasons().size(), 5U);

    EXPECT_EQ(judge(unknown_, 2).verdict(), Verdict::malicious);
}

// Trusting a file without a finding changes nothing, so there is nothing to show.
TEST_F(Judge, SaysNothingAboutATrustedFileWithoutAFinding)
{
    knowledge_.trusted = ice::HashList("trusted", {ice::start_of(unknown_)});

    EXPECT_TRUE(judge(unknown_).dismissed_because().empty());
}

} // namespace
