// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/paths.h"

#include <gtest/gtest.h>

#include <string>

namespace {

using ice::platform::to_display;
using ice::platform::to_long_path;

TEST(ToLongPath, AddsThePrefixAndCleansUp)
{
    EXPECT_EQ(to_long_path(LR"(C:\one\..\two/file.txt)").wstring(), LR"(\\?\C:\two\file.txt)");
}

TEST(ToLongPath, KnowsNetworkFolders)
{
    EXPECT_EQ(to_long_path(LR"(\\server\share\file.txt)").wstring(),
              LR"(\\?\UNC\server\share\file.txt)");
}

TEST(ToLongPath, LeavesALongPathAlone)
{
    EXPECT_EQ(to_long_path(LR"(\\?\C:\file.txt)").wstring(), LR"(\\?\C:\file.txt)");
}

TEST(ToDisplay, HidesThePrefix)
{
    EXPECT_EQ(to_display(LR"(\\?\C:\file.txt)"), R"(C:\file.txt)");
    EXPECT_EQ(to_display(LR"(\\?\UNC\server\share)"), R"(\\server\share)");
}

// Without this, the first name would look like "photoexe.jpg", and the second
// could change the colours of the console or hide text.
TEST(ToDisplay, ShowsWhereInvisibleCharactersAre)
{
    EXPECT_EQ(to_display(L"photo\u202Egpj.exe"), "photo\xEF\xBF\xBDgpj.exe");
    EXPECT_EQ(to_display(L"a\x1B[31mb"), "a\xEF\xBF\xBD[31mb");
}

} // namespace
