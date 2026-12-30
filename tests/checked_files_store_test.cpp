// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/checked_files_store.h"

#include "ice/byte_io.h"
#include "ice/platform/clock.h"
#include "ice/platform/windows_error.h"
#include "temp_folder.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iterator>

namespace {

using ice::CheckedFiles;
using ice::platform::CheckedFilesStore;

class StoreTest : public TempFolder {
protected:
    [[nodiscard]] CheckedFilesStore store_for(std::uint8_t rules) const
    {
        return {in_folder(L"ICE"), {.rules = ice::Sha256Digest{rules}}};
    }

    static void save_one_file(const CheckedFilesStore& store, std::uint8_t number)
    {
        CheckedFiles files(ice::platform::windows_time());
        files.add({.mark = ice::FileMark{number}});
        store.save(files);
    }

    [[nodiscard]] static bool knows(const CheckedFilesStore& store, std::uint8_t number)
    {
        return store.load().find(ice::FileMark{number}) != nullptr;
    }

    [[nodiscard]] std::ptrdiff_t files_on_disk() const
    {
        return std::distance(std::filesystem::directory_iterator(in_folder(L"ICE")), {});
    }
};

TEST_F(StoreTest, StartsWithNothing)
{
    EXPECT_EQ(store_for(1).load().size(), 0U);
}

TEST_F(StoreTest, KnowsTheFilesNextTime)
{
    save_one_file(store_for(1), 7);
    EXPECT_TRUE(knows(store_for(1), 7));
    EXPECT_FALSE(knows(store_for(1), 8));

    save_one_file(store_for(1), 8);
    EXPECT_TRUE(knows(store_for(1), 8));
    EXPECT_EQ(files_on_disk(), 1);
}

// Somebody who tries out a new rule for a moment shouldn't lose what ICE knows.
TEST_F(StoreTest, KeepsOneMemoryForEachSetOfRules)
{
    for (std::uint8_t rules = 1; rules <= 5; ++rules) {
        save_one_file(store_for(rules), rules);
    }
    EXPECT_EQ(files_on_disk(), 5);
    for (std::uint8_t rules = 1; rules <= 5; ++rules) {
        EXPECT_TRUE(knows(store_for(rules), rules));
        EXPECT_FALSE(knows(store_for(rules), 9));
    }
}

// Every new version of ICE starts with a new one.
TEST_F(StoreTest, RemovesWhatNobodyNeedsAnymore)
{
    make_old(write(L"ICE/trusted.txt", "# mine"));
    make_old(write(L"ICE/checked-files-1", "from an old version"));
    save_one_file(store_for(1), 1);
    EXPECT_EQ(files_on_disk(), 2);
    EXPECT_TRUE(std::filesystem::exists(in_folder(L"ICE/trusted.txt")));

    // These two are new, but together they need too much space.
    resize(write(L"ICE/checked-files-2", ""), 60 * 1024 * 1024);
    resize(write(L"ICE/checked-files-3", ""), 60 * 1024 * 1024);
    save_one_file(store_for(1), 2);
    EXPECT_EQ(files_on_disk(), 3);
    EXPECT_TRUE(knows(store_for(1), 2));
}

TEST_F(StoreTest, NoticesADamagedFile)
{
    save_one_file(store_for(1), 7);
    const std::filesystem::path file =
        std::filesystem::directory_iterator(in_folder(L"ICE"))->path();
    resize(file, std::filesystem::file_size(file) - 1);
    EXPECT_THROW(static_cast<void>(store_for(1).load()), ice::DamagedData);

    // The next scan makes a new one.
    save_one_file(store_for(1), 8);
    EXPECT_TRUE(knows(store_for(1), 8));
}

TEST_F(StoreTest, KeepsTheOldFileIfItCannotWriteANewOne)
{
    save_one_file(store_for(1), 7);
    const std::filesystem::path file =
        std::filesystem::directory_iterator(in_folder(L"ICE"))->path();
    const HANDLE in_use = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                      OPEN_EXISTING, 0, nullptr);
    ASSERT_NE(in_use, INVALID_HANDLE_VALUE);
    EXPECT_THROW(save_one_file(store_for(1), 8), ice::platform::WindowsError);
    CloseHandle(in_use);

    EXPECT_TRUE(knows(store_for(1), 7));
    EXPECT_EQ(files_on_disk(), 1);
}

TEST(BuiltInDrive, IsNotOnAnotherPc)
{
    EXPECT_FALSE(ice::platform::is_on_built_in_drive(L"\\\\localhost\\C$\\Windows"));
    EXPECT_FALSE(ice::platform::is_on_built_in_drive(L"\\\\no-such-pc\\folder"));
}

TEST(BuiltInDrive, HasWindowsOnIt)
{
    if (on_wine()) {
        GTEST_SKIP() << "Wine has no real drives";
    }
    EXPECT_TRUE(ice::platform::is_on_built_in_drive(L"C:\\Windows"));
    EXPECT_TRUE(ice::platform::is_on_built_in_drive(L"C:\\"));
    EXPECT_TRUE(ice::platform::is_on_built_in_drive(L"."));
}

} // namespace
