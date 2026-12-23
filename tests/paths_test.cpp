// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/paths.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace {

using ice::platform::is_inside;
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

TEST(IsInside, ComparesWholeNames)
{
    EXPECT_TRUE(is_inside(L"C:\\Users\\me\\file.txt", L"C:\\Users\\me"));
    EXPECT_TRUE(is_inside(L"c:\\USERS\\me", L"C:\\Users\\me"));
    EXPECT_TRUE(is_inside(L"D:\\file.txt", L"D:\\"));
    EXPECT_FALSE(is_inside(L"C:\\Users\\me2\\file.txt", L"C:\\Users\\me"));
    EXPECT_FALSE(is_inside(L"C:\\Users", L"C:\\Users\\me"));
}

TEST(UserFolders, DoNotContainEachOther)
{
    const std::vector<std::filesystem::path> folders = ice::platform::user_folders();

    ASSERT_FALSE(folders.empty());
    EXPECT_TRUE(is_inside(ice::platform::user_data_folder(), folders[0]));
    for (std::size_t i = 0; i < folders.size(); ++i) {
        EXPECT_TRUE(std::filesystem::is_directory(folders[i]));
        for (std::size_t j = 0; j < i; ++j) {
            EXPECT_FALSE(is_inside(folders[i], folders[j]));
        }
    }
}

} // namespace
