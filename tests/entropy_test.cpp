// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/entropy.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <optional>
#include <vector>

namespace {

std::optional<double> entropy_of(const std::vector<std::uint8_t>& bytes)
{
    ice::Entropy entropy;
    entropy.add(bytes);
    return entropy.result();
}

} // namespace

TEST(Entropy, HasNoAnswerWithoutBytes)
{
    EXPECT_EQ(entropy_of({}), std::nullopt);
}

TEST(Entropy, IsZeroIfAllBytesAreTheSame)
{
    EXPECT_EQ(entropy_of(std::vector<std::uint8_t>(1000, 7)), 0.0);
}

TEST(Entropy, GrowsByOneIfThereAreTwiceAsManyValues)
{
    EXPECT_DOUBLE_EQ(entropy_of({1, 2}).value(), 1);
    EXPECT_DOUBLE_EQ(entropy_of({1, 2, 3, 4}).value(), 2);
    EXPECT_DOUBLE_EQ(entropy_of({1, 2, 3, 4, 5, 6, 7, 8}).value(), 3);
}

TEST(Entropy, IsEightIfEveryValueOccursEquallyOften)
{
    std::vector<std::uint8_t> bytes;
    for (int i = 0; i < 256 * 5; ++i) {
        bytes.push_back(static_cast<std::uint8_t>(i));
    }
    EXPECT_DOUBLE_EQ(entropy_of(bytes).value(), 8);
}

// The bytes can come in pieces of any size.
TEST(Entropy, CountsAllPiecesTogether)
{
    ice::Entropy entropy;
    entropy.add(std::vector<std::uint8_t>{1, 1, 1});
    entropy.add({});
    entropy.add(std::vector<std::uint8_t>{2, 2, 2});
    EXPECT_DOUBLE_EQ(entropy.result().value(), 1);
}

// Three values out of four are the same here, and one is different. Then it's
// 3/4 * log2(4/3) + 1/4 * log2(4).
TEST(Entropy, IsInBetweenIfOneValueOccursMoreOften)
{
    EXPECT_NEAR(entropy_of({9, 9, 9, 1}).value(), 0.811278, 0.000001);
}
