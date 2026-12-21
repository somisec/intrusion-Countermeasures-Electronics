// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/verdict.h"

#include <gtest/gtest.h>

#include <stdexcept>

namespace {

using ice::ScanResult;
using ice::Verdict;

TEST(ScanResult, StartsCleanWithoutReasons)
{
    const ScanResult result;

    EXPECT_EQ(result.verdict(), Verdict::clean);
    EXPECT_TRUE(result.reasons().empty());
}

TEST(ScanResult, WorstVerdictWinsAndEveryReasonIsKept)
{
    ScanResult result;
    result.add({Verdict::malicious, "hash list", "known malware"});
    result.add({Verdict::suspicious, "file analysis", "odd section name"});

    EXPECT_EQ(result.verdict(), Verdict::malicious);
    ASSERT_EQ(result.reasons().size(), 2U);
    EXPECT_EQ(result.reasons()[0].source, "hash list");
    EXPECT_EQ(result.reasons()[1].source, "file analysis");
}

TEST(ScanResult, FailedScanIsNotClean)
{
    ScanResult result;
    result.add({Verdict::error, "file reader", "the file is locked"});

    EXPECT_EQ(result.verdict(), Verdict::error);
}

TEST(ScanResult, RefusesAFindingWithoutAnExplanation)
{
    ScanResult result;

    EXPECT_THROW(result.add({Verdict::malicious, "", "known malware"}), std::invalid_argument);
    EXPECT_THROW(result.add({Verdict::malicious, "hash list", ""}), std::invalid_argument);
    EXPECT_THROW(result.add({Verdict::clean, "hash list", "nothing found"}), std::invalid_argument);
    EXPECT_EQ(result.verdict(), Verdict::clean);
}

TEST(Verdict, HasANameForTheUser)
{
    EXPECT_EQ(ice::to_string(Verdict::clean), "clean");
    EXPECT_EQ(ice::to_string(Verdict::error), "error");
    EXPECT_EQ(ice::to_string(Verdict::suspicious), "suspicious");
    EXPECT_EQ(ice::to_string(Verdict::malicious), "malicious");
}

} // namespace
