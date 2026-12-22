// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/trusted_files.h"

#include "ice/platform/file_hash.h"
#include "temp_folder.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>

namespace {

using ice::platform::hash_file;
using ice::platform::TrustedFiles;

class TrustedFilesTest : public TempFolder {
protected:
    // ICE makes this folder when it needs it.
    TrustedFiles trusted_{in_folder(L"ICE/trusted.txt")};
};

TEST_F(TrustedFilesTest, StartsEmpty)
{
    EXPECT_EQ(trusted_.read().size(), 0U);
}

TEST_F(TrustedFilesTest, RemembersAFile)
{
    const std::filesystem::path path = write(L"xz.exe", "a harmless tool");

    EXPECT_TRUE(trusted_.add(path));

    EXPECT_TRUE(trusted_.read().contains(hash_file(path)));
    EXPECT_TRUE(trusted_.read().contains(hash_file(write(L"copy.exe", "a harmless tool"))));
}

// Otherwise malware could simply take the place of a trusted file.
TEST_F(TrustedFilesTest, StopsTrustingAFileThatChanges)
{
    const std::filesystem::path path = write(L"xz.exe", "a harmless tool");
    trusted_.add(path);
    write(L"xz.exe", "malware");

    EXPECT_FALSE(trusted_.read().contains(hash_file(path)));
}

TEST_F(TrustedFilesTest, KeepsEveryFileOnce)
{
    EXPECT_TRUE(trusted_.add(write(L"a.txt", "a")));
    EXPECT_TRUE(trusted_.add(write(L"b.txt", "b")));
    EXPECT_FALSE(trusted_.add(in_folder(L"a.txt")));

    EXPECT_EQ(trusted_.read().size(), 2U);
}

// People may open the list in Notepad and delete a file from it.
TEST_F(TrustedFilesTest, SurvivesEditingByHand)
{
    write(L"ICE/trusted.txt", "# I deleted everything myself");
    EXPECT_EQ(trusted_.read().size(), 0U);

    EXPECT_TRUE(trusted_.add(write(L"a.txt", "a")));
    EXPECT_EQ(trusted_.read().size(), 1U);
}

TEST_F(TrustedFilesTest, SaysWhichFileItIs)
{
    trusted_.add(write(L"skärmdump på åäö.txt", "a"));

    std::ifstream file(trusted_.list(), std::ios::binary);
    const std::string text{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    EXPECT_NE(text.find("skärmdump på åäö.txt"), std::string::npos) << text;
    EXPECT_EQ(text.find("\\\\?\\"), std::string::npos) << text;
}

TEST_F(TrustedFilesTest, DoesNotAddAFileThatCannotBeRead)
{
    EXPECT_THROW(trusted_.add(in_folder(L"missing.txt")), std::runtime_error);
    EXPECT_EQ(trusted_.read().size(), 0U);
}

} // namespace
