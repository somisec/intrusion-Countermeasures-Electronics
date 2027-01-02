// SPDX-License-Identifier: GPL-3.0-or-later
#include "notice.h"

#include <gtest/gtest.h>

#include <cstdint>

namespace {

using namespace std::chrono_literals;

// A program can start the same script every second.
TEST(RepeatFilter, DoesNotRepeatItselfAllTheTime)
{
    RepeatFilter filter;
    const RepeatFilter::Clock::time_point start = RepeatFilter::Clock::now();
    EXPECT_TRUE(filter.is_news({1}, true, start));
    EXPECT_FALSE(filter.is_news({1}, true, start + 1s));
    EXPECT_TRUE(filter.is_news({2}, true, start + 1s));
    EXPECT_FALSE(filter.is_news({1}, true, start + 59s));
    // Somebody tries it again, and wants to know why it doesn't run.
    EXPECT_TRUE(filter.is_news({1}, true, start + 60s));
    EXPECT_FALSE(filter.is_news({1}, true, start + 61s));

    EXPECT_TRUE(filter.is_news({3}, false, start));
    EXPECT_FALSE(filter.is_news({3}, false, start + 1h));
    EXPECT_TRUE(filter.is_news({3}, true, start + 2h)) << "that's worse";
}

TEST(RepeatFilter, DoesNotFillTheMemory)
{
    RepeatFilter filter;
    const RepeatFilter::Clock::time_point now = RepeatFilter::Clock::now();
    ice::Sha256Digest id{};
    for (int i = 0; i < 10'000; ++i) {
        id[1] = static_cast<std::uint8_t>(i & 0xFF);
        id[2] = static_cast<std::uint8_t>(i >> 8);
        ASSERT_TRUE(filter.is_news(id, false, now));
    }
    ASSERT_TRUE(filter.is_news(id, false, now)) << "it has forgotten everything by now";
    ASSERT_FALSE(filter.is_news(id, false, now));
}

} // namespace
