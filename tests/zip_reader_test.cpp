// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/zip_reader.h"

#include "ice/contents.h"
#include "test_zip.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using ice::ZipEntry;
using ice::ZipReader;
using Names = std::vector<std::string>;

// What a test wants to know about a whole archive.
struct Found {
    bool is_archive = false;
    bool is_list_damaged = false;
    std::vector<ZipEntry> entries;

    [[nodiscard]] Names names() const
    {
        Names all;
        for (const ZipEntry& entry : entries) {
            all.push_back((entry.is_listed ? "" : "hidden ") + entry.name);
        }
        return all;
    }
};

// Whoever uses a ZipReader has to say what it has looked at. This looks at everything that isn't
// packed, and at the packed data as far as the archive says.
Found find_files(std::string_view archive, std::string_view name = "test.bin")
{
    ice::MemoryContents contents(
        {reinterpret_cast<const std::uint8_t*>(archive.data()), archive.size()});
    const std::unique_ptr<ZipReader> reader = ZipReader::open(contents, name);
    Found found;
    if (!reader) {
        return found;
    }
    found.is_archive = true;
    while (std::optional<ZipEntry> entry = reader->next()) {
        if (entry->start && entry->is_size_confirmed) {
            reader->seen_until(*entry->start + entry->packed_size);
        }
        found.entries.push_back(std::move(*entry));
    }
    found.is_list_damaged = reader->is_list_damaged();
    return found;
}

std::string contents_of(std::string_view archive, const ZipEntry& entry)
{
    return std::string(archive.substr(entry.start.value(), entry.packed_size));
}

TEST(ReadAhead, GivesTheSameBytes)
{
    std::mt19937 random(1);
    std::vector<std::uint8_t> bytes(300'000);
    for (std::uint8_t& byte : bytes) {
        byte = static_cast<std::uint8_t>(random() % 256);
    }
    ice::MemoryContents contents(bytes);
    ice::ReadAhead ahead(contents);
    EXPECT_EQ(ahead.size(), bytes.size());
    for (int i = 0; i < 3000; ++i) {
        const std::size_t place = random() % (bytes.size() + 100);
        // Everything near 64 KB is special.
        const std::size_t size = random() % (i % 2 == 0 ? 100 : 200) + (i % 2 == 0 ? 0U : 65'450U);
        const auto rest = std::span(bytes).subspan(std::min(place, bytes.size()));
        const auto expected = rest.first(std::min(size, rest.size()));
        std::vector<std::uint8_t> part(size);
        ASSERT_EQ(ahead.read(place, part), expected.size()) << place << ' ' << size;
        ASSERT_TRUE(std::ranges::equal(std::span(part).first(expected.size()), expected));
    }
}

TEST(ZipReader, FindsAllFiles)
{
    TestZip zip;
    zip.add("a.txt", "one");
    zip.add("folder/", "");
    zip.add_deflated("folder/b.txt", "two");
    zip.add("c.txt", "");
    const std::string archive = zip.build();

    const Found found = find_files(archive);
    EXPECT_FALSE(found.is_list_damaged);
    EXPECT_EQ(found.names(), (Names{"a.txt", "folder/", "folder/b.txt", "c.txt"}));
    EXPECT_EQ(contents_of(archive, found.entries[0]), "one");
    EXPECT_EQ(found.entries[0].method, ZipEntry::stored);
    EXPECT_EQ(contents_of(archive, found.entries[2]), deflated("two"));
    EXPECT_EQ(found.entries[2].method, ZipEntry::deflate);
    EXPECT_EQ(found.entries[2].size, 3U);
    EXPECT_FALSE(found.entries[2].needs_password);
}

TEST(ZipReader, FindsAllFilesInALargeArchive)
{
    TestZip zip;
    for (std::size_t i = 0; i < 5000; ++i) {
        zip.add(std::to_string(i), std::string(i % 50, 'x'));
    }
    const std::string archive = zip.build();
    const Found found = find_files(archive);
    ASSERT_EQ(found.entries.size(), zip.files.size());
    for (std::size_t i = 0; i < 5000; ++i) {
        ASSERT_EQ(found.entries[i].name, std::to_string(i));
        ASSERT_EQ(contents_of(archive, found.entries[i]), zip.files[i].packed);
    }
}

TEST(ZipReader, OnlyAcceptsArchives)
{
    EXPECT_FALSE(find_files("").is_archive);
    EXPECT_FALSE(find_files("a text").is_archive);
    EXPECT_FALSE(find_files("PK is also the start of a text").is_archive);
    // The mark of the end can be in any file, but then there's no list.
    EXPECT_FALSE(find_files("a text with PK\x05\x06 in it" + std::string(30, '\0')).is_archive);
    EXPECT_FALSE(find_files("a text with PK\x05\x06 in it" + std::string(30, '\x55')).is_archive);
    EXPECT_FALSE(find_files(TestZip().build()).is_archive); // nothing in it
}

// A program that unpacks itself has the archive at its end. And there can be a comment.
TEST(ZipReader, FindsAnArchiveAtTheEndOfAnotherFile)
{
    TestZip zip;
    zip.add("a.txt", "one");
    zip.add("b.txt", "two");
    zip.before = "MZ a program with a PK\x03\x04 in it" + std::string(100'000, 'x');
    zip.comment = "a comment with a PK\x05\x06 in it" + std::string(60'000, 'x');
    const std::string archive = zip.build();
    const Found found = find_files(archive);
    EXPECT_EQ(found.names(), (Names{"a.txt", "b.txt"}));
    EXPECT_EQ(contents_of(archive, found.entries[0]), "one");

    // Some programs count from the start of the whole file. Then the places are right already.
    zip.files[0].wrong_by = zip.files[1].wrong_by = static_cast<std::int64_t>(zip.before.size());
    EXPECT_EQ(find_files(zip.build()).names(), (Names{"a.txt", "b.txt"}));
}

TEST(ZipReader, ReadsLargeNumbers)
{
    for (const TestZip::Large large : {TestZip::Large::place, TestZip::Large::everything}) {
        TestZip zip;
        zip.add("in front", "");
        TestZip::File& file = zip.add_deflated("a.txt", "one");
        file.on_list.details = to_bytes_of(0x5455, 2) + to_bytes_of(3, 2) + "abc"; // something else
        file.large = large;
        zip.add("last.txt", "two");
        const std::string archive = zip.build();
        const Found found = find_files(archive);
        ASSERT_EQ(found.names(), (Names{"in front", "a.txt", "last.txt"}));
        EXPECT_EQ(found.entries[1].size, 3U);
        EXPECT_EQ(contents_of(archive, found.entries[1]), deflated("one"));
    }
}

// The archive says that there is a large number in the details, but there isn't.
TEST(ZipReader, SurvivesDetailsThatAreTooShort)
{
    TestZip zip;
    zip.add("a.txt", "one").on_list.size = 0xFFFFFFFF;
    zip.files.back().on_list.details = to_bytes_of(1, 2) + to_bytes_of(4, 2) + "1234";
    const Found found = find_files(zip.build());
    ASSERT_EQ(found.names(), (Names{"a.txt"}));
    EXPECT_EQ(found.entries[0].size, 0xFFFFFFFF);
}

TEST(ZipReader, FindsTheListOfALargeArchive)
{
    TestZip zip;
    zip.add("a.txt", "one");
    zip.has_large_end = true;
    const std::string archive = zip.build();
    // With something in front of it, the places are wrong.
    for (const std::string& all : {archive, "in front" + archive}) {
        EXPECT_EQ(find_files(all).names(), (Names{"a.txt"}));
        EXPECT_FALSE(find_files(all).is_list_damaged);
    }

    // The normal end alone doesn't say where the list is.
    for (const char* const mark : {"PK\x06\x06", "PK\x06\x07"}) {
        std::string damaged = archive;
        damaged[archive.find(mark)] = 'X';
        EXPECT_EQ(find_files(damaged).names(), (Names{"hidden a.txt"}));
        EXPECT_TRUE(find_files(damaged).is_list_damaged);
    }
}

// There can be more between the list and the end, such as a signature for the list.
TEST(ZipReader, FindsAListThatIsNotAtTheEnd)
{
    TestZip zip;
    zip.add("a.txt", "one");
    zip.add("b.txt", "two");
    const std::string archive = zip.build();
    const std::size_t end = archive.size() - 22;

    std::string with_more = archive;
    with_more.insert(end, "something else");
    EXPECT_EQ(find_files(with_more).names(), (Names{"a.txt", "b.txt"}));
    EXPECT_FALSE(find_files(with_more).is_list_damaged);

    // This is how the signature starts, and it's a part of the list.
    const std::string signature = "PK\x05\x05\x04" + std::string(5, 'x');
    std::string signed_list = archive;
    put(signed_list, end + 12, number_at(archive, end + 12) + signature.size(), 4);
    signed_list.insert(end, signature);
    EXPECT_EQ(find_files(signed_list).names(), (Names{"a.txt", "b.txt"}));
    EXPECT_FALSE(find_files(signed_list).is_list_damaged);
}

TEST(ZipReader, StopsAtAMillionFiles)
{
    for (const bool is_too_long : {false, true}) {
        TestZip zip;
        zip.add("x", "").times_on_list = ZipReader::most_files + (is_too_long ? 1 : 0);
        const std::string archive = zip.build();
        ice::MemoryContents contents(
            {reinterpret_cast<const std::uint8_t*>(archive.data()), archive.size()});
        const std::unique_ptr<ZipReader> reader = ZipReader::open(contents, "test.bin");
        ASSERT_NE(reader, nullptr);
        EXPECT_EQ(reader->has_too_many_files(), is_too_long);
        EXPECT_FALSE(reader->is_list_damaged());
        std::size_t count = 0;
        while (is_too_long && reader->next()) {
            ++count;
        }
        EXPECT_EQ(count, is_too_long ? ZipReader::most_files : 0);
    }
}

TEST(ZipReader, ReadsNames)
{
    TestZip zip;
    zip.add("l\x84xa.txt", "");
    zip.add("l\xC3\xA4xa.txt", "").on_list.flags = TestZip::utf8;
    // The name in UTF-8 can also be in the details.
    zip.add("l_xa.txt", "").on_list.details =
        to_bytes_of(0x7075, 2) + to_bytes_of(14, 2) + "12345" + "l\xC3\xA4xa.txt";
    zip.add("a.txt", "").on_list.details = to_bytes_of(0x7075, 2) + to_bytes_of(5, 2) + "12345";
    // And the file itself can have another name. This one only turns up in some programs.
    zip.add("invoice.txt", "").own.name = "invoice.exe";
    zip.add("\x80\xB0\xFE\xFF", ""); // the first and the last special letters

    const Found found = find_files(zip.build());
    EXPECT_EQ(found.names(),
              (Names{"l\xC3\xA4xa.txt", "l\xC3\xA4xa.txt", "l\xC3\xA4xa.txt", "a.txt",
                     "invoice.txt", "\xC3\x87\xE2\x96\x91\xE2\x96\xA0\xC2\xA0"}));
    EXPECT_EQ(found.entries[0].other_names, Names{});
    EXPECT_EQ(found.entries[2].other_names, (Names{"l_xa.txt"}));
    EXPECT_EQ(found.entries[3].other_names, Names{});
    EXPECT_EQ(found.entries[4].other_names, (Names{"invoice.exe"}));
}

TEST(ZipReader, SeesWhatNeedsAPassword)
{
    TestZip zip;
    zip.add("\x84.txt", "scrambled").on_list.flags = TestZip::with_password;
    zip.files.back().own.flags = TestZip::with_password;
    // WinZip and 7-Zip have a better method with a number of its own.
    zip.add("b.txt", "scrambled", 99, 9);
    zip.add("c.txt", "not scrambled");
    const Found found = find_files(zip.build());
    ASSERT_EQ(found.names(), (Names{"\xC3\xA4.txt", "b.txt", "c.txt"}));
    EXPECT_TRUE(found.entries[0].needs_password);
    EXPECT_TRUE(found.entries[1].needs_password);
    EXPECT_FALSE(found.entries[2].needs_password);
}

// If the list and the file don't agree, nobody knows which of them a program believes.
TEST(ZipReader, GivesAFileTwiceIfThereAreTwoWaysToReadIt)
{
    TestZip zip;
    zip.add("method.txt", deflated("one"), TestZip::deflate, 3).on_list.method = TestZip::stored;
    zip.add("password.txt", "two").on_list.flags = TestZip::with_password;
    zip.add("size.txt", "three").on_list.packed_size = 1;
    const std::string archive = zip.build();
    const Found found = find_files(archive);

    ASSERT_EQ(found.names(), (Names{"method.txt", "method.txt", "password.txt", "password.txt",
                                    "size.txt", "size.txt"}));
    EXPECT_EQ(found.entries[0].method, ZipEntry::stored);
    EXPECT_EQ(found.entries[1].method, ZipEntry::deflate);
    EXPECT_TRUE(found.entries[2].needs_password);
    EXPECT_FALSE(found.entries[3].needs_password);
    EXPECT_EQ(contents_of(archive, found.entries[4]), "t");
    EXPECT_EQ(contents_of(archive, found.entries[5]), "three");
}

// The size can come after the file. Then its own header has zeros, and that's normal.
TEST(ZipReader, AcceptsASizeThatComesLater)
{
    TestZip zip;
    TestZip::File& file = zip.add_deflated("a.txt", "one");
    file.own.flags = file.on_list.flags = TestZip::size_comes_later;
    file.own.packed_size = file.own.size = 0;
    file.after = "PK\x07\x08" + std::string(12, '1');
    zip.add("b.txt", "two");
    EXPECT_EQ(find_files(zip.build()).names(), (Names{"a.txt", "b.txt"}));
}

// 7-Zip shows the files of the first archive here, and Windows those of the second one.
TEST(ZipReader, FindsEverythingInTwoArchives)
{
    TestZip first;
    first.add("evil.exe", "evil");
    TestZip second;
    second.add("harmless.txt", "harmless");
    const std::string archive = first.build() + second.build();
    const Found found = find_files(archive);

    EXPECT_EQ(found.names(), (Names{"hidden evil.exe", "harmless.txt"}));
    EXPECT_EQ(contents_of(archive, found.entries[0]), "evil");
    EXPECT_FALSE(found.is_list_damaged);
}

TEST(ZipReader, FindsFilesThatAreNotOnTheList)
{
    TestZip zip;
    zip.add("first.txt", "1").times_on_list = 0;
    zip.add("second.txt", "2");
    zip.add("third.txt", "3").times_on_list = 0;
    zip.add("last.txt", "4").times_on_list = 0;
    EXPECT_EQ(find_files(zip.build()).names(),
              (Names{"hidden first.txt", "second.txt", "hidden third.txt", "hidden last.txt"}));
}

// Every program that reads ZIP files has the mark of a file somewhere in its code. But what comes
// after it doesn't make any sense there.
TEST(ZipReader, OnlyBelievesInFilesThatMakeSense)
{
    TestZip zip;
    zip.add("", "no name").times_on_list = 0;
    zip.add(std::string(5000, 'x'), "a very long name").times_on_list = 0;
    for (const int method : {0, 20, 21, 50, 92, 93, 99, 100, 5000}) {
        zip.add(std::to_string(method), "packed", static_cast<std::uint16_t>(method), 6)
            .times_on_list = 0;
    }
    zip.add("details", "").times_on_list = 0;
    zip.files.back().own.details = "some more details";
    zip.add("last.txt", "");
    EXPECT_EQ(find_files(zip.build()).names(), (Names{"hidden 0", "hidden 20", "hidden 93",
                                                      "hidden 99", "hidden details", "last.txt"}));
}

// Then nobody knows where it ends.
TEST(ZipReader, TakesEverythingIfAHiddenFileHasNoSize)
{
    TestZip zip;
    zip.add("a.txt", "one").times_on_list = 0;
    zip.files.back().own.flags = TestZip::size_comes_later;
    zip.files.back().own.packed_size = zip.files.back().own.size = 0;
    zip.add("b.txt", "two");
    const std::string archive = zip.build();
    const Found found = find_files(archive);
    ASSERT_EQ(found.names(), (Names{"hidden a.txt", "b.txt"}));
    EXPECT_EQ(contents_of(archive, found.entries[0]), archive.substr(archive.find("one")));
}

// If a file claims to be very large, there can be others in what it calls its own.
TEST(ZipReader, IsNotFooledByAFileThatClaimsTheOthers)
{
    TestZip zip;
    zip.add("large.txt", "1").on_list.packed_size = 1000;
    zip.add("hidden.exe", "2").times_on_list = 0;
    const Found found = find_files(zip.build());
    EXPECT_EQ(found.names(), (Names{"large.txt", "large.txt", "hidden hidden.exe"}));
}

// Real malware does this: programs give up on the archive, but Windows opens it.
TEST(ZipReader, FindsFilesInADamagedArchive)
{
    TestZip zip;
    zip.add("a.txt", "one");
    zip.add_deflated("b.txt", "two");
    const std::string archive = zip.build();
    const std::size_t list = archive.find("PK\x01\x02");

    // Without the end, without the list, and with a list that breaks off.
    const Found without_end = find_files(archive.substr(0, archive.size() - 22));
    EXPECT_EQ(without_end.names(), (Names{"hidden a.txt", "hidden b.txt"}));
    EXPECT_TRUE(without_end.is_list_damaged);
    const Found without_list = find_files(archive.substr(0, list));
    EXPECT_EQ(without_list.names(), (Names{"hidden a.txt", "hidden b.txt"}));
    std::string bad_list = archive;
    bad_list[archive.rfind("PK\x01\x02")] = 'X';
    EXPECT_EQ(find_files(bad_list).names(), (Names{"a.txt", "hidden b.txt"}));
    EXPECT_TRUE(find_files(bad_list).is_list_damaged);

    // The last two bytes are only the length of the comment.
    const Found short_end = find_files(archive.substr(0, archive.size() - 2));
    EXPECT_EQ(short_end.names(), (Names{"a.txt", "b.txt"}));
    EXPECT_FALSE(short_end.is_list_damaged);
}

// 7-Zip opens an archive with something else at both of its ends. If a file is called .zip,
// somebody will try that.
TEST(ZipReader, SearchesInEverythingThatIsCalledZip)
{
    TestZip zip;
    zip.add("a.txt", "one");
    zip.before = std::string(100'000, 'x');
    zip.comment = std::string(60'000, 'x');
    const std::string archive = zip.build() + std::string(100'000, 'x');
    EXPECT_FALSE(find_files(archive, "picture.png").is_archive);
    EXPECT_FALSE(find_files(archive, "zip").is_archive);
    for (const char* const name : {"a.zip", "A.ZIP", ".zip"}) {
        EXPECT_EQ(find_files(archive, name).names(), (Names{"hidden a.txt"})) << name;
    }

    // It searches in one piece of 64 KB after another, and a file can start near a border.
    zip.comment.clear();
    zip.before.clear();
    const std::string without_end = zip.build().substr(0, zip.build().size() - 22);
    for (std::size_t in_front = 65'500; in_front < 65'540; ++in_front) {
        EXPECT_EQ(find_files(std::string(in_front, 'x') + without_end, "a.zip").names(),
                  (Names{"hidden a.txt"}))
            << in_front;
    }

    // A download that didn't work isn't an archive.
    EXPECT_FALSE(find_files("<html>Not found</html>", "a.zip").is_archive);
}

TEST(ZipReader, NoticesAFileThatIsNotThere)
{
    TestZip zip;
    zip.add("a.txt", "one");
    zip.add("b.txt", "two").wrong_by = 1'000'000;
    const Found found = find_files(zip.build());
    // The list points to nothing, so it finds the file on its own.
    ASSERT_EQ(found.names(), (Names{"a.txt", "hidden b.txt", "b.txt"}));
    EXPECT_FALSE(found.entries[2].start.has_value());
}

TEST(ZipReader, SurvivesEveryPossibleEnd)
{
    TestZip zip;
    zip.before = "in front";
    zip.add("a.txt", "one");
    zip.add_deflated("b.txt", "two");
    zip.comment = "comment";
    const std::string archive = zip.build();
    for (std::size_t size = 0; size < archive.size(); ++size) {
        static_cast<void>(find_files(archive.substr(0, size)));
        static_cast<void>(find_files(archive.substr(size)));
    }
}

} // namespace
