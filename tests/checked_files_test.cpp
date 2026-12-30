// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/checked_files.h"

#include "ice/byte_io.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <random>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using CheckedWith = ice::CheckedFiles::CheckedWith;
using File = ice::CheckedFiles::File;

constexpr std::uint64_t now = 134'000'000'000'000'000; // in August 2025
constexpr std::uint64_t day = 24ULL * 60 * 60 * 10'000'000;
constexpr CheckedWith same{.rules = {1, 2, 3}, .lists = {4, 5, 6}};

File file(std::uint32_t number, bool rules_left_out = false)
{
    File file;
    for (std::size_t i = 0; i < 4; ++i) {
        file.mark[i] = static_cast<std::uint8_t>(number >> (8 * i));
        file.hash[i] = static_cast<std::uint8_t>(number >> (8 * i) ^ 0xFF);
    }
    file.type = rules_left_out ? ice::FileType::virtualbox_disk : ice::FileType::unknown;
    file.rules_left_out = rules_left_out;
    return file;
}

std::string written(ice::CheckedFiles& files, const CheckedWith& with = same)
{
    std::string data;
    files.write(
        [&data](std::span<const std::uint8_t> piece) { data.append(piece.begin(), piece.end()); },
        with);
    return data;
}

ice::CheckedFiles read(const std::string& data, const CheckedWith& with = same,
                       std::uint64_t at = now)
{
    std::istringstream input(data);
    return ice::CheckedFiles::read(input, with, at);
}

std::string some_files()
{
    ice::CheckedFiles files(now);
    for (const std::uint32_t number : {7U, 3U, 5U}) {
        files.add(file(number, number == 5));
    }
    return written(files);
}

TEST(CheckedFiles, KnowsFilesFromTheLastScan)
{
    const ice::CheckedFiles files = read(some_files());

    ASSERT_NE(files.find(file(3).mark), nullptr);
    EXPECT_EQ(files.find(file(3).mark)->hash, file(3).hash);
    EXPECT_FALSE(files.find(file(3).mark)->rules_left_out);
    ASSERT_NE(files.find(file(5).mark), nullptr);
    EXPECT_TRUE(files.find(file(5).mark)->rules_left_out);
    EXPECT_EQ(files.find(file(5).mark)->type, ice::FileType::virtualbox_disk);
    EXPECT_NE(files.find(file(7).mark), nullptr);
    EXPECT_EQ(files.find(file(4).mark), nullptr);
    EXPECT_EQ(files.size(), 3U);
    EXPECT_FALSE(files.has_new_files());
    EXPECT_FALSE(files.has_changed());
}

TEST(CheckedFiles, WorksWithNothingInIt)
{
    ice::CheckedFiles nothing(now);
    EXPECT_EQ(nothing.find(file(1).mark), nullptr);

    const ice::CheckedFiles files = read(written(nothing));
    EXPECT_EQ(files.size(), 0U);
    EXPECT_EQ(files.find(file(1).mark), nullptr);
}

// The next scans add to what is already there, and the 30 days start with the first one.
TEST(CheckedFiles, KeepsWhatEarlierScansHaveFound)
{
    ice::CheckedFiles second = read(some_files(), same, now + 20 * day);
    second.add(file(4));
    second.add(file(4)); // a file with two names
    second.add(file(7));
    const std::string data = written(second);

    const ice::CheckedFiles third = read(data, same, now + 29 * day);
    EXPECT_EQ(third.size(), 4U);
    for (const std::uint32_t number : {3U, 4U, 5U, 7U}) {
        EXPECT_NE(third.find(file(number).mark), nullptr) << number;
    }
    EXPECT_EQ(read(data, same, now + 31 * day).size(), 0U);
}

// A file that was clean once can turn out to be malware, for example if an attacker has
// added it to the memory. ICE only sees that with --all, and then the next scan must not
// skip the file again.
TEST(CheckedFiles, ForgetsAFileThatIsNotClean)
{
    ice::CheckedFiles files = read(some_files());
    files.forget(file(3).mark);
    EXPECT_FALSE(files.has_new_files());
    EXPECT_TRUE(files.has_changed());

    // The same file can also be there under two names, and only one of them is a problem.
    files.add(file(8));
    files.forget(file(8).mark);
    files.forget(file(9).mark);
    files.add(file(9));

    const ice::CheckedFiles again = read(written(files));
    EXPECT_EQ(again.size(), 2U);
    EXPECT_NE(again.find(file(5).mark), nullptr);
    EXPECT_NE(again.find(file(7).mark), nullptr);
}

TEST(CheckedFiles, HasNotChangedIfItNeverKnewAFile)
{
    ice::CheckedFiles files = read(some_files());
    files.forget(file(4).mark);
    EXPECT_FALSE(files.has_changed());
}

TEST(CheckedFiles, StartsAgainWithNewRulesOrAWrongClock)
{
    EXPECT_EQ(read(some_files(), {.rules = {1, 2, 4}, .lists = same.lists}).size(), 0U);
    EXPECT_EQ(read(some_files(), same, now - 1).size(), 0U);
    EXPECT_EQ(read(some_files(), same, now + ice::CheckedFiles::longest_time).size(), 3U);
}

// ICE knows the hash of a file, but not the hashes of what is in an archive.
TEST(CheckedFiles, ForgetsTheArchivesWithAnotherList)
{
    ice::CheckedFiles files(now);
    files.add(file(1));
    File archive = file(2);
    archive.is_archive = true;
    archive.has_gaps = true;
    files.add(archive);
    const std::string data = written(files);

    const ice::CheckedFiles with_the_same = read(data);
    ASSERT_NE(with_the_same.find(archive.mark), nullptr);
    EXPECT_TRUE(with_the_same.find(archive.mark)->is_archive);
    EXPECT_TRUE(with_the_same.find(archive.mark)->has_gaps);
    EXPECT_FALSE(with_the_same.find(archive.mark)->rules_left_out);
    EXPECT_FALSE(with_the_same.find(file(1).mark)->is_archive);

    const ice::CheckedFiles with_another = read(data, {.rules = same.rules, .lists = {4, 5, 7}});
    EXPECT_NE(with_another.find(file(1).mark), nullptr);
    EXPECT_EQ(with_another.find(archive.mark), nullptr);
}

// The memory is larger than one block here, and the threads add files in any order.
TEST(CheckedFiles, KeepsManyFilesFromManyThreads)
{
    std::mt19937 random(1);
    std::set<std::uint32_t> numbers;
    while (numbers.size() < 100'000) {
        numbers.insert(static_cast<std::uint32_t>(random()));
    }
    const std::vector<std::uint32_t> all(numbers.begin(), numbers.end());

    ice::CheckedFiles files(now);
    {
        std::vector<std::jthread> threads;
        for (std::size_t t = 0; t < 4; ++t) {
            threads.emplace_back([&, t] {
                for (std::size_t i = t; i < all.size(); i += 4) {
                    files.add(file(all[i]));
                }
            });
        }
    }
    const ice::CheckedFiles again = read(written(files));

    EXPECT_EQ(again.size(), all.size());
    for (const std::uint32_t number : all) {
        const File* found = again.find(file(number).mark);
        ASSERT_NE(found, nullptr);
        ASSERT_EQ(found->hash, file(number).hash);
    }
}

// Whatever happens to the data, ICE has to notice it. Otherwise, it could skip a file that
// it has never checked.
TEST(CheckedFiles, NoticesDamage)
{
    const std::string good = some_files();
    for (std::size_t i = 0; i < good.size(); ++i) {
        EXPECT_THROW(static_cast<void>(read(good.substr(0, i))), ice::DamagedData) << i;

        std::string bad = good;
        bad[i] = static_cast<char>(bad[i] ^ 0x10);
        try {
            EXPECT_EQ(read(bad).size(), 0U) << i; // other rules, or a wrong time
        } catch (const ice::DamagedData&) {
            SUCCEED();
        }
    }
    EXPECT_THROW(static_cast<void>(read(good + "x")), ice::DamagedData);
    EXPECT_THROW(static_cast<void>(read("")), ice::DamagedData);
    EXPECT_THROW(static_cast<void>(read(std::string(1000, 'x'))), ice::DamagedData);
}

} // namespace
