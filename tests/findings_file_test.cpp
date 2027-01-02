// SPDX-License-Identifier: GPL-3.0-or-later
#include "findings_file.h"

#include "temp_folder.h"

#include <gtest/gtest.h>

#include <windows.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

class FindingsFileTest : public TempFolder {
protected:
    // Everything except for the times.
    static std::vector<std::string> texts_in(const std::filesystem::path& path)
    {
        std::ifstream file(path);
        std::vector<std::string> texts;
        std::string time;
        std::string text;
        std::string empty;
        while (std::getline(file, time) && std::getline(file, text) && std::getline(file, empty)) {
            EXPECT_TRUE(time.starts_with("20")) << time;
            EXPECT_EQ(empty, "");
            texts.push_back(text);
        }
        return texts;
    }

    // As long as this is open, nobody can write to the file.
    [[nodiscard]] HANDLE lock() const
    {
        const HANDLE file = CreateFileW(path_.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                        OPEN_ALWAYS, 0, nullptr);
        EXPECT_NE(file, INVALID_HANDLE_VALUE);
        return file;
    }

    const std::filesystem::path path_ = in_folder(L"ICE/findings.txt");
};

TEST_F(FindingsFileTest, KeepsEverythingInOrder)
{
    FindingsFile(path_).add("one");
    FindingsFile file(path_);
    file.add("two");
    file.add("three");
    EXPECT_EQ(texts_in(path_), (std::vector<std::string>{"one", "two", "three"}));
}

TEST_F(FindingsFileTest, StartsAgainBeforeItGetsTooLong)
{
    write(L"ICE/findings.txt", std::string(1024 * 1024 + 1, 'x'));
    FindingsFile(path_).add("new");
    EXPECT_EQ(texts_in(path_), std::vector<std::string>{"new"});
    EXPECT_EQ(std::filesystem::file_size(in_folder(L"ICE/findings-old.txt")), 1024U * 1024 + 1);
}

// While ICE checks a file, or while there is a backup, nobody else can write to it for a moment.
TEST_F(FindingsFileTest, WaitsWhileSomebodyElseHasIt)
{
    FindingsFile file(path_);
    const HANDLE handle = lock();
    const std::jthread other_program([handle] {
        std::this_thread::sleep_for(300ms);
        CloseHandle(handle);
    });
    file.add("one");
    EXPECT_EQ(texts_in(path_), std::vector<std::string>{"one"});
}

TEST_F(FindingsFileTest, DoesNotWaitForeverAndLosesNothing)
{
    FindingsFile file(path_);
    const HANDLE handle = lock();
    Clock::time_point start = Clock::now();
    file.add("one");
    EXPECT_LT(Clock::now() - start, 5s);

    // There can be thousands of findings, so it's only worth a try once.
    start = Clock::now();
    file.add("two");
    EXPECT_LT(Clock::now() - start, 500ms);
    EXPECT_TRUE(texts_in(path_).empty());

    CloseHandle(handle);
    file.add("three");
    EXPECT_EQ(texts_in(path_), (std::vector<std::string>{"one", "two", "three"}));
}

} // namespace
