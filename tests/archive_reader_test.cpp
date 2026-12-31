// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/archive_reader.h"

#include "ice/contents.h"
#include "test_zip.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using ice::ArchiveReader;
using State = ice::FileInside::State;
using Lines = std::vector<std::string>;

struct Result {
    Lines files; // name, size and contents, or why there are none
    bool is_too_deep = false;
    bool is_too_much = false;
    bool has_large_old_file = false;
    std::uint64_t work = 0;
};

Result read(std::string_view archive, const ice::ArchiveLimits& limits = {})
{
    ice::MemoryContents contents(
        {reinterpret_cast<const std::uint8_t*>(archive.data()), archive.size()});
    const std::unique_ptr<ArchiveReader> reader = ArchiveReader::open(contents, "test.bin", limits);
    Result result;
    if (!reader) {
        result.files = {"no archive"};
        return result;
    }
    std::vector<std::uint8_t> block(100'000);
    try {
        while (const ice::ArchivedFile* const file = reader->next()) {
            std::string line = (file->is_listed ? "" : "hidden ") + file->name;
            for (const std::string& name : file->other_names) {
                line += " or " + name;
            }
            line += ": ";
            if (!file->contents) {
                line += file->state == State::missing          ? "missing"
                        : file->state == State::needs_password ? "needs a password"
                        : file->state == State::unknown_method ? "unknown method"
                                                               : "nobody knows why";
                result.files.push_back(line + ", " + std::to_string(file->size) + " bytes");
                continue;
            }
            std::uint64_t size = 0;
            std::string start;
            while (const std::size_t count = file->contents->read(size, block)) {
                start.append(block.begin(),
                             block.begin() + (size == 0 && count < 20
                                                  ? static_cast<std::ptrdiff_t>(count)
                                                  : 0));
                size += count;
            }
            result.files.push_back(line +
                                   (start.empty() || start.starts_with("PK")
                                        ? std::to_string(size) + " bytes"
                                        : start) +
                                   (file->contents->is_damaged() ? " (damaged)" : ""));
            reader->enter();
        }
    } catch (const ice::TooMuchToUnpack&) {
        result.is_too_much = true;
    }
    result.is_too_deep = reader->is_too_deep();
    result.has_large_old_file = reader->has_large_old_file();
    result.work = reader->work();
    return result;
}

TEST(ArchiveReader, UnpacksAllFiles)
{
    TestZip zip;
    zip.add("stored.txt", "one");
    zip.add("folder/", "");
    zip.add_deflated("folder/packed.txt", "two");
    zip.add_deflated("empty.txt", "");
    zip.add("nothing.txt", "", TestZip::deflate, 0); // some programs don't even pack nothing
    zip.add("large file", deflated("three"), TestZip::deflate64, 5);
    EXPECT_EQ(read(zip.build()).files,
              (Lines{"stored.txt: one", "folder/packed.txt: two", "empty.txt: 0 bytes",
                     "nothing.txt: 0 bytes", "large file: three"}));
    EXPECT_EQ(read("just a text").files, (Lines{"no archive"}));
}

TEST(ArchiveReader, LooksIntoArchivesInArchives)
{
    TestZip inner;
    inner.add_deflated("setup.exe", "evil").own.name = "setup.pdf";
    TestZip middle;
    middle.add("readme.txt", "hello");
    middle.add("inner.zip", inner.build());
    TestZip outer;
    outer.add_deflated("a/middle.jar", middle.build());
    outer.add("last.txt", "bye");

    const auto size = [](const TestZip& zip) { return std::to_string(zip.build().size()); };
    EXPECT_EQ(read(outer.build()).files,
              (Lines{"a/middle.jar: " + size(middle) + " bytes", "a/middle.jar > readme.txt: hello",
                     "a/middle.jar > inner.zip: " + size(inner) + " bytes",
                     "a/middle.jar > inner.zip > setup.exe or a/middle.jar > inner.zip > "
                     "setup.pdf: evil",
                     "last.txt: bye"}));
}

// If an archive isn't packed, its files are in plain sight in the one around it. ICE already knows
// them from the archive in there, so it doesn't have to find them again.
TEST(ArchiveReader, DoesNotFindAFileTwice)
{
    TestZip inner;
    inner.add("a.txt", "one");
    const std::string archive = inner.build();
    TestDeflate not_packed;
    not_packed.block(TestDeflate::stored)
        .size_of_stored_block(static_cast<unsigned>(archive.size()));

    TestZip outer;
    outer.add("1.zip", archive);
    outer.add("2.zip", not_packed.bytes() + archive, TestZip::deflate, archive.size());
    outer.add("3.zip", not_packed.bytes() + archive, TestZip::deflate, archive.size())
        .times_on_list = 0;
    outer.add("last.txt", "bye");
    const std::string size = std::to_string(archive.size()) + " bytes";
    EXPECT_EQ(read(outer.build()).files,
              (Lines{"1.zip: " + size, "1.zip > a.txt: one", "2.zip: " + size, "2.zip > a.txt: one",
                     "hidden 3.zip: " + size, "3.zip > a.txt: one", "last.txt: bye"}));
}

// Programs don't agree on where the first file ends, so there can be another one in it.
TEST(ArchiveReader, LooksBehindAFileThatClaimsTheNextOne)
{
    TestZip zip;
    zip.add("large.txt", "12345").on_list.packed_size = 47;
    zip.add("evil.exe", "evil").times_on_list = 0;
    zip.add("last.txt", "bye");
    EXPECT_EQ(read(zip.build()).files, (Lines{"large.txt: 47 bytes", "large.txt: 12345",
                                              "hidden evil.exe: evil", "last.txt: bye"}));
}

TEST(ArchiveReader, SaysWhyItCanNotUnpackAFile)
{
    TestZip zip;
    zip.add_with_password("secret.txt");
    zip.add("lzma.txt", "12345", 14, 5);
    zip.add("gone.txt", "12345").wrong_by = 1'000'000;
    zip.add("damaged.txt", "\x07 no packed data starts like this", TestZip::deflate, 1000);
    EXPECT_EQ(read(zip.build()).files,
              (Lines{"secret.txt: needs a password, 6 bytes", "lzma.txt: unknown method, 5 bytes",
                     "hidden gone.txt: 12345", "damaged.txt: 0 bytes (damaged)",
                     "gone.txt: missing, 5 bytes"}));

    // The archive ends before the file does.
    TestZip too_short;
    TestZip::File& file = too_short.add("a.txt", "12345");
    file.own.packed_size = file.on_list.packed_size = 5000;
    EXPECT_TRUE(read(too_short.build()).files.at(0).ends_with(" bytes (damaged)"));
}

// Nobody has used these methods since 1993, but Explorer still unpacks them.
TEST(ArchiveReader, KnowsTheOldMethods)
{
    TestZip zip;
    zip.add("shrink", shrunk("one"), TestZip::shrink, 3);
    zip.add("reduce", reduced("two"), TestZip::reduce_4, 3);
    zip.add("implode", imploded("three"), TestZip::implode, 5);
    zip.add("damaged", "no lengths of codes start like this", TestZip::implode, 5);
    // Without the right size, nobody knows where the data ends.
    zip.add("size", shrunk("four"), TestZip::shrink, 4).on_list.size = 1;
    zip.add_deflated("last.txt", "five");
    EXPECT_EQ(read(zip.build()).files,
              (Lines{"shrink: one", "reduce: two", "implode: three", "damaged: 0 bytes (damaged)",
                     "size: f", "size: four", "last.txt: five"}));
}

// ICE would need memory for all of it at once. In 1993, no file was that large.
TEST(ArchiveReader, LeavesOutALargeFileWithAnOldMethod)
{
    TestZip zip;
    zip.add("a", shrunk("one"), TestZip::shrink, 3);
    EXPECT_FALSE(read(zip.build()).has_large_old_file);
    zip.add("b", shrunk("two"), TestZip::shrink, 3);
    zip.files[1].own.size = zip.files[1].on_list.size = ice::ArchiveLimits().bytes_of_old_file + 1;
    const Result result = read(zip.build());
    EXPECT_EQ(result.files, (Lines{"a: one", "b: unknown method, 8388609 bytes"}));
    EXPECT_TRUE(result.has_large_old_file);
}

// Some programs unpack these files without asking for a password. So ICE looks at them too.
TEST(ArchiveReader, DoesNotBelieveThatAFileNeedsAPassword)
{
    TestZip zip;
    zip.add("stored.txt", "one");
    zip.add_deflated("packed.txt", "two");
    zip.add_with_password("really.txt");
    zip.add("random.txt", "\x03 this isn't packed data", TestZip::deflate, 1000);
    for (TestZip::File& file : zip.files) {
        file.own.flags = file.on_list.flags = TestZip::with_password;
    }
    EXPECT_EQ(read(zip.build()).files,
              (Lines{"stored.txt: one", "packed.txt: two", "really.txt: needs a password, 6 bytes",
                     "random.txt: needs a password, 1000 bytes"}));
}

// A ZIP file can have itself in it, so it never ends. Here, it's just very deep.
TEST(ArchiveReader, StopsIfThereIsNoEnd)
{
    std::string archive = "evil";
    for (int i = 0; i < 20; ++i) {
        TestZip zip;
        zip.add_deflated("next.zip", archive);
        zip.add("text.txt", "text");
        archive = zip.build();
    }
    const Result result = read(archive);
    EXPECT_TRUE(result.is_too_deep);
    // In every archive that it opens, it still sees both files.
    EXPECT_EQ(result.files.size(), 2 * ice::ArchiveLimits().depth);
    EXPECT_EQ(result.files.back(), "text.txt: text");
}

// The famous one has 42 KB and ends up with more than any disk can hold. In there are 16 archives,
// each of them has 16 more, and so on.
TEST(ArchiveReader, StopsAZipBomb)
{
    TestZip bottom;
    bottom.add("0", deflated_run('0', 10'000'000), TestZip::deflate, 10'000'000);
    std::string archive = bottom.build();
    for (int level = 0; level < 5; ++level) {
        TestZip zip;
        zip.add("lib.zip", archive).times_on_list = 16;
        archive = zip.build();
    }
    EXPECT_LT(archive.size(), 100'000U);
    const ice::ArchiveLimits limits{.bytes = 100'000'000, .bytes_per_byte = 1};
    const Result result = read(archive, limits);

    EXPECT_TRUE(result.is_too_much);
    EXPECT_GT(result.work, limits.bytes);
    EXPECT_LT(result.work, limits.bytes + 5'000'000);
}

// This kind doesn't need archives in archives.
TEST(ArchiveReader, StopsAZipBombWithTheSameFileAgainAndAgain)
{
    TestZip zip;
    zip.add("0", deflated_run('0', 10'000'000), TestZip::deflate, 10'000'000).times_on_list = 1000;
    const std::string archive = zip.build();
    EXPECT_LT(archive.size(), 200'000U);
    const Result result = read(archive, {.bytes = 100'000'000, .bytes_per_byte = 0});
    EXPECT_TRUE(result.is_too_much);
    EXPECT_EQ(result.files.size(), 9U);
}

// Every file takes some time, even an empty one.
TEST(ArchiveReader, StopsIfThereAreFarTooManyFiles)
{
    TestZip zip;
    for (int i = 0; i < 1000; ++i) {
        zip.add("x", "");
    }
    EXPECT_FALSE(read(zip.build()).is_too_much);
    const Result result =
        read(zip.build(), {.bytes = 200'000, .bytes_per_byte = 0, .bytes_per_file = 1000});
    EXPECT_TRUE(result.is_too_much);
    EXPECT_EQ(result.files.size(), 200U);
}

// An archive can be full of things that look important, and turn out to be nothing. If ICE took a
// closer look at each of them, a small archive could keep it busy for hours.
TEST(ArchiveReader, IsNotSlowedDownByFakes)
{
    std::string ends;
    std::string headers;
    for (int i = 0; i < 10'000; ++i) {
        ends += "PK\x05\x06" + to_bytes_of(static_cast<std::uint32_t>(i) * 7919, 4);
        headers += "PK\x03\x04";
    }
    TestZip zip;
    zip.add("headers.zip", "PK\x03\x04" + std::string(26, 'x') + headers);
    for (int i = 0; i < 200; ++i) {
        zip.add("ends.bin", ends);
    }
    const auto start = std::chrono::steady_clock::now();
    EXPECT_EQ(read(zip.build()).files.size(), 201U);
    EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(20));
}

TEST(ArchiveReader, ShortensLongNames)
{
    TestZip zip;
    const std::string name = std::string(60'000, 'x') + "/setup.exe";
    zip.add(name, "evil");
    const Lines files = read(zip.build()).files;
    ASSERT_EQ(files.size(), 1U);
    EXPECT_EQ(files[0], "..." + name.substr(name.size() - 1000) + ": evil");
}

// A large archive may have a lot in it.
TEST(ArchiveReader, AllowsMoreForALargeArchive)
{
    TestZip zip;
    zip.add("numbers.csv", deflated_run('0', 3'000'000), TestZip::deflate, 3'000'000);
    const ice::ArchiveLimits limits{.bytes = 1'000'000, .bytes_per_byte = 200};
    EXPECT_FALSE(read(zip.build(), limits).is_too_much);
}

} // namespace
