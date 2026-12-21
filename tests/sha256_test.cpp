// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/sha256.h"

#include <gtest/gtest.h>

#include <string>

namespace {

TEST(ToHex, WritesLowercaseAndKeepsLeadingZeros)
{
    ice::Sha256Digest digest{};
    digest.front() = 0x0A;
    digest.back() = 0xFF;

    EXPECT_EQ(ice::to_hex(digest), "0a" + std::string(60, '0') + "ff");
}

TEST(ParseSha256, ReadsBackWhatToHexWrites)
{
    const std::string text = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    ASSERT_TRUE(ice::parse_sha256(text));
    EXPECT_EQ(ice::to_hex(*ice::parse_sha256(text)), text);
}

TEST(ParseSha256, AcceptsCapitals)
{
    EXPECT_EQ(ice::parse_sha256(std::string(64, 'F')), ice::parse_sha256(std::string(64, 'f')));
}

TEST(ParseSha256, RefusesEverythingElse)
{
    EXPECT_FALSE(ice::parse_sha256(""));
    EXPECT_FALSE(ice::parse_sha256(std::string(63, 'a')));
    EXPECT_FALSE(ice::parse_sha256(std::string(65, 'a')));
    EXPECT_FALSE(ice::parse_sha256(std::string(63, 'a') + "g"));
    EXPECT_FALSE(ice::parse_sha256(" " + std::string(63, 'a')));
}

} // namespace
