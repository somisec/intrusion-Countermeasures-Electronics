// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/file_walk.h"

#include "ice/platform/windows_error.h"
#include "temp_folder.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

namespace {

using ice::platform::FileWalker;
using Names = std::vector<std::wstring>;

class FileWalk : public TempFolder {
protected:
    // The names of all files that are left in the walk, in alphabetical order.
    static Names names_from(FileWalker& files)
    {
        Names names;
        while (const auto file = files.next()) {
            names.push_back(file->path.filename().wstring());
        }
        std::sort(names.begin(), names.end());
        return names;
    }

    [[nodiscard]] Names names_in(const std::filesystem::path& start) const
    {
        FileWalker files(start);
        return names_from(files);
    }
};

TEST_F(FileWalk, FindsEveryFileInNestedFolders)
{
    write(L"a.txt", "a");
    write(L"one/b.txt", "b");
    write(L"one/two/c.txt", "c");
    CreateDirectoryW(in_folder(L"empty").c_str(), nullptr);

    EXPECT_EQ(names_in(folder()), (Names{L"a.txt", L"b.txt", L"c.txt"}));
}

TEST_F(FileWalk, TellsHowLargeAFileIs)
{
    FileWalker from_folder(write(L"five.txt", "12345").parent_path());
    FileWalker on_its_own(in_folder(L"five.txt"));

    EXPECT_EQ(from_folder.next()->size, 5U);
    EXPECT_EQ(on_its_own.next()->size, 5U);
}

TEST_F(FileWalk, AcceptsASingleFile)
{
    write(L"other.txt", "not this one");

    EXPECT_EQ(names_in(write(L"a.txt", "a")), Names{L"a.txt"});
}

TEST_F(FileWalk, RefusesAPathThatDoesNotExist)
{
    const std::filesystem::path missing = in_folder(L"missing");

    EXPECT_THROW(FileWalker{missing}, ice::platform::WindowsError);
}

TEST_F(FileWalk, FindsFilesBeyondTheOldLimitOf260Characters)
{
    std::wstring name;
    for (int i = 0; i < 8; ++i) {
        name += std::wstring(50, L'x') + L'/';
    }
    write(name + L"deep.txt", "a");

    EXPECT_EQ(names_in(folder()), Names{L"deep.txt"});
}

// Windows programs normally can't open a name that ends in a dot.
TEST_F(FileWalk, FindsNamesThatWindowsNormallyChanges)
{
    write(L"hidden.", "a");

    EXPECT_EQ(names_in(folder()), Names{L"hidden."});
}

// A junction inside a folder that points back to the folder itself.
TEST_F(FileWalk, DoesNotGoRoundInCircles)
{
    write(L"a.txt", "a");
    const std::filesystem::path plain_folder =
        folder().wstring().substr(4); // without \\?\ in front
    const std::filesystem::path loop = plain_folder / "loop";
    const std::wstring command =
        L"mklink /J \"" + loop.wstring() + L"\" \"" + plain_folder.wstring() + L"\" >nul 2>&1";
    static_cast<void>(_wsystem(command.c_str()));

    const DWORD attributes = GetFileAttributesW(loop.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        GTEST_SKIP() << "this system can't make junctions";
    }

    EXPECT_EQ(names_in(folder()), Names{L"a.txt"});
    RemoveDirectoryW(loop.c_str());
}

TEST_F(FileWalk, CarriesOnWhenAFolderDisappears)
{
    write(L"first.txt", "a");
    write(L"gone/b.txt", "b");
    write(L"kept/c.txt", "c");

    FileWalker files(folder());
    EXPECT_EQ(files.next()->path.filename().wstring(), L"first.txt");
    DeleteFileW(in_folder(L"gone/b.txt").c_str());
    RemoveDirectoryW(in_folder(L"gone").c_str());

    EXPECT_EQ(names_from(files), Names{L"c.txt"});
    ASSERT_EQ(files.unreadable_folders().size(), 1U);
    EXPECT_NE(files.unreadable_folders().front().find("gone"), std::string::npos);
}

} // namespace
