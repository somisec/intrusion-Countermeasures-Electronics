// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/unpacked_contents.h"

#include "ice/contents.h"
#include "test_zip.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using ice::Inflater;
using ice::UnpackedContents;

constexpr std::uint64_t no_limit = std::uint64_t{1} << 50;

std::span<const std::uint8_t> bytes_of(std::string_view text)
{
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

std::string read(ice::Contents& contents, std::uint64_t place, std::size_t size)
{
    std::vector<std::uint8_t> bytes(size);
    bytes.resize(contents.read(place, bytes));
    return {bytes.begin(), bytes.end()};
}

// Every part of it is different, so a mistake with a place shows up.
std::string long_text()
{
    std::string text;
    for (int i = 0; text.size() < 700'000; ++i) {
        text += "line " + std::to_string(i) + '\n';
    }
    return text;
}

TEST(UnpackedContents, ReadsAnyPart)
{
    const std::string text = long_text();
    const std::string packed = "in front of it" + deflated(text) + "behind it";
    ice::MemoryContents archive(bytes_of(packed));
    ice::UnpackingWork work(no_limit);
    // With these numbers, it has to throw away some of its bookmarks again and again.
    UnpackedContents contents(archive, 14, Inflater::Kind::deflate, text.size(), work,
                              {.new_bytes = 10'000, .bookmarks = 4});

    EXPECT_TRUE(read(contents, 0, text.size() + 1) == text);
    EXPECT_EQ(contents.size(), text.size());
    EXPECT_EQ(contents.end_in_archive(), packed.size() - 9);
    EXPECT_FALSE(contents.is_damaged());

    std::mt19937 random(1);
    for (int i = 0; i < 300; ++i) {
        const std::size_t place = random() % (text.size() + 10);
        const std::size_t size = random() % 30'000;
        const std::string expected = place < text.size() ? text.substr(place, size) : "";
        ASSERT_TRUE(read(contents, place, size) == expected) << place << ' ' << size;
    }
    EXPECT_EQ(contents.size(), text.size());
}

// The next part comes right after the last one, so it doesn't have to start again.
TEST(UnpackedContents, DoesNotDoThingsTwice)
{
    const std::string text = long_text();
    const std::string packed = deflated(text);
    ice::MemoryContents archive(bytes_of(packed));
    ice::UnpackingWork work(no_limit);
    UnpackedContents contents(archive, 0, Inflater::Kind::deflate, text.size(), work,
                              {.new_bytes = 10'000, .bookmarks = 100});
    for (std::size_t place = 0; place < text.size(); place += 1000) {
        ASSERT_EQ(read(contents, place, 1000), text.substr(place, 1000));
    }
    EXPECT_LT(work.done(), text.size() + 5000);

    // With a bookmark, it only has to unpack a small part again.
    const std::uint64_t before = work.done();
    EXPECT_EQ(read(contents, 400'000, 10), text.substr(400'000, 10));
    EXPECT_EQ(read(contents, 200'000, 10), text.substr(200'000, 10));
    EXPECT_LT(work.done() - before, 60'000U);
}

// There is only room for a few bookmarks. In a long file, they are further apart, but nowhere is
// there a large gap.
TEST(UnpackedContents, SpreadsItsBookmarksOverALongFile)
{
    const std::string text = long_text();
    const std::string packed = deflated(text);
    ice::MemoryContents archive(bytes_of(packed));
    ice::UnpackingWork work(no_limit);
    UnpackedContents contents(archive, 0, Inflater::Kind::deflate, text.size(), work,
                              {.new_bytes = 10'000, .bookmarks = 8});
    ASSERT_TRUE(read(contents, 0, text.size() + 1) == text);
    for (std::size_t place = text.size() - 10; place > 20'000; place -= 20'000) {
        const std::uint64_t before = work.done();
        ASSERT_EQ(read(contents, place, 10), text.substr(place, 10));
        EXPECT_LT(work.done() - before, text.size() / 4) << place;
    }
}

// An archive can say anything about the size of a file.
TEST(UnpackedContents, DoesNotBelieveTheSize)
{
    const std::string text(100'000, 'x');
    const std::string packed = deflated(text);
    ice::MemoryContents archive(bytes_of(packed));
    ice::UnpackingWork work(no_limit);
    for (const std::uint64_t size : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{99'999},
                                     std::uint64_t{100'001}, no_limit}) {
        UnpackedContents contents(archive, 0, Inflater::Kind::deflate, size, work);
        EXPECT_TRUE(read(contents, 0, 200'000) == text) << size;
        EXPECT_EQ(contents.size(), text.size());
        EXPECT_FALSE(contents.is_damaged());
    }
}

TEST(UnpackedContents, KeepsWhatComesBeforeTheDamage)
{
    const std::string packed = deflated("before the damage");
    ice::MemoryContents archive(bytes_of(packed).first(10));
    ice::UnpackingWork work(no_limit);
    UnpackedContents contents(archive, 0, Inflater::Kind::deflate, 17, work);
    const std::string text = read(contents, 0, 100);

    EXPECT_TRUE(contents.is_damaged());
    EXPECT_GT(text.size(), 5U);
    EXPECT_TRUE(std::string_view("before the damage").starts_with(text)) << text;
    EXPECT_EQ(contents.size(), text.size());
    EXPECT_EQ(contents.end_in_archive(), 10U);
    EXPECT_EQ(read(contents, 0, 3), "bef");
}

TEST(UnpackedContents, StopsAtTheLimit)
{
    const std::string packed = deflated_run('0', 50'000'000);
    EXPECT_LT(packed.size(), 400'000U);
    ice::MemoryContents archive(bytes_of(packed));
    ice::UnpackingWork work(20'000'000);
    UnpackedContents contents(archive, 0, Inflater::Kind::deflate, 1000, work);
    std::vector<std::uint8_t> block(1'000'000);
    std::uint64_t place = 0;
    const auto read_all = [&] {
        while (const std::size_t count = contents.read(place, block)) {
            place += count;
        }
    };
    EXPECT_THROW(read_all(), ice::TooMuchToUnpack);
    EXPECT_GT(place, 18'000'000U);
    EXPECT_LE(place, 20'000'000U);
}

TEST(StoredContents, AreAPartOfTheArchive)
{
    const std::string text = "[contents]";
    ice::MemoryContents archive(bytes_of(text));
    ice::UnpackingWork work(no_limit);
    ice::StoredContents contents(archive, 1, 8, work);
    EXPECT_EQ(contents.size(), 8U);
    EXPECT_EQ(read(contents, 0, 100), "contents");
    EXPECT_EQ(read(contents, 3, 2), "te");
    EXPECT_EQ(read(contents, 8, 1), "");
    EXPECT_EQ(read(contents, ~std::uint64_t{0}, 1), "");
    EXPECT_FALSE(contents.is_damaged());
    EXPECT_EQ(contents.end_in_archive(), 9U);
    EXPECT_EQ(work.done(), 10U);

    // The archive says that there is more than it has.
    for (const std::uint64_t size : {std::uint64_t{10}, no_limit}) {
        ice::StoredContents too_large(archive, 1, size, work);
        EXPECT_EQ(too_large.size(), 9U);
        EXPECT_EQ(read(too_large, 0, 100), "contents]");
        EXPECT_TRUE(too_large.is_damaged());
    }
}

} // namespace
