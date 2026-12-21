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

} // namespace
