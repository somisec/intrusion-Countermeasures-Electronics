// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/hash_list.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

const std::string hash_a(64, 'a');
const std::string hash_b(64, 'b');

ice::HashList list_from(const std::string& text)
{
    std::istringstream input(text);
    return ice::read_hash_list(input, "test.txt");
}

bool has(const ice::HashList& list, const std::string& hash)
{
    return list.contains(ice::parse_sha256(hash).value());
}

// What read_hash_list complains about, or an empty text if it doesn't.
std::string complaint_about(const std::string& text)
{
    try {
        static_cast<void>(list_from(text));
        return "";
    } catch (const std::runtime_error& error) {
        return error.what();
    }
}

TEST(ReadHashList, ReadsOneHashPerLine)
{
    const ice::HashList list = list_from("# known malware\n\n" + hash_a + "\n  " + hash_b + "\t\n");

    EXPECT_EQ(list.size(), 2U);
    EXPECT_TRUE(has(list, hash_a));
    EXPECT_TRUE(has(list, hash_b));
    EXPECT_FALSE(has(list, std::string(64, 'c')));
}

TEST(ReadHashList, AcceptsWindowsTextFiles)
{
    const ice::HashList list = list_from("\xEF\xBB\xBF" + hash_a + "\r\n" + hash_b + "\r\n");

    EXPECT_EQ(list.size(), 2U);
}

TEST(ReadHashList, CountsTheSameHashOnce)
{
    EXPECT_EQ(list_from(hash_a + "\n" + std::string(64, 'A') + "\n").size(), 1U);
}

TEST(ReadHashList, SaysWhichLineIsDamaged)
{
    EXPECT_EQ(complaint_about(hash_a + "\n" + hash_b.substr(1) + "\n"),
              "test.txt, line 2: this is not a SHA-256 hash");
}

// The > of older PowerShell versions writes UTF-16.
TEST(ReadHashList, ExplainsWhatToDoWithUtf16)
{
    EXPECT_EQ(complaint_about("\xFF\xFE" + hash_a),
              "test.txt is saved as UTF-16. Save it as UTF-8 and try again");
}

// MalwareBazaar offers its list as a zip file.
TEST(ReadHashList, ExplainsWhatToDoWithAZipFile)
{
    EXPECT_EQ(complaint_about("PK\x03\x04 and then the packed list"),
              "test.txt is a zip file. Unpack it and use the text file inside");
}

// After a failed download, a scan would find nothing and look like good news.
TEST(ReadHashList, RefusesAListWithoutHashes)
{
    EXPECT_EQ(complaint_about(""), "test.txt has no hashes in it");
    EXPECT_EQ(complaint_about("# known malware\n# Number of entries: 0\n"),
              "test.txt has no hashes in it");
}

// When a zip file isn't complete, unpacking it can leave a list with the right
// size, but with zeros where the missing part should be.
TEST(ReadHashList, ExplainsWhatToDoWithAHalfUnpackedList)
{
    const std::string zeros(1000, '\0');
    const std::string advice = "test.txt isn't complete. Download and unpack it again";

    EXPECT_EQ(complaint_about(hash_a + "\n" + hash_b.substr(0, 20) + zeros), advice);
    EXPECT_EQ(complaint_about(hash_a + "\n" + zeros), advice);
}

TEST(ReadHashList, IgnoresTheHashOfAnEmptyFile)
{
    const std::string empty_file =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    const ice::HashList list = list_from(empty_file + "\n" + hash_a + "\n");

    EXPECT_EQ(list.size(), 1U);
    EXPECT_FALSE(has(list, empty_file));
}

// Every hash has to be found wherever it is on the list, and no other hash.
TEST(HashList, FindsEveryHashOnALongList)
{
    std::mt19937 random(2026); // always the same numbers, so a failure can be repeated
    const auto random_hash = [&random] {
        ice::Sha256Digest hash{};
        for (std::uint8_t& byte : hash) {
            byte = static_cast<std::uint8_t>(random() % 256);
        }
        return hash;
    };
    std::vector<ice::Sha256Digest> known(10'000);
    std::vector<ice::Sha256Digest> unknown(10'000);
    for (std::size_t i = 0; i < known.size(); ++i) {
        known[i] = random_hash();
        unknown[i] = random_hash();
    }

    const ice::HashList list("long list", known);

    EXPECT_EQ(list.size(), known.size());
    for (std::size_t i = 0; i < known.size(); ++i) {
        ASSERT_TRUE(list.contains(known[i])) << ice::to_hex(known[i]);
        ASSERT_FALSE(list.contains(unknown[i])) << ice::to_hex(unknown[i]);
    }
}

TEST(EicarTestList, KnowsTheEicarTestFile)
{
    const ice::HashList list = ice::eicar_test_list();

    EXPECT_EQ(list.size(), 1U);
    EXPECT_TRUE(has(list, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"));
}

TEST(ReadTrustedList, IsFineWithoutHashes)
{
    std::istringstream input("# everything was removed again\n");

    EXPECT_EQ(ice::read_trusted_list(input, "trusted.txt").size(), 0U);
}

TEST(ReadTrustedList, SaysWhichLineIsDamaged)
{
    std::istringstream input("# C:\\tool.exe\n" + hash_a.substr(1) + "\n");

    EXPECT_THROW(static_cast<void>(ice::read_trusted_list(input, "trusted.txt")),
                 std::runtime_error);
}

TEST(CheckHash, NamesEveryListTheFileIsOn)
{
    ice::KnownFiles known;
    known.malware = {ice::HashList("empty", {}), list_from(hash_a),
                     list_from(hash_a + "\n" + hash_b)};

    const ice::ScanResult result = ice::check_hash(ice::parse_sha256(hash_a).value(), known);

    EXPECT_EQ(result.verdict(), ice::Verdict::malicious);
    ASSERT_EQ(result.reasons().size(), 2U);
    EXPECT_EQ(result.reasons()[0].source, "hash list");
    EXPECT_EQ(result.reasons()[0].detail, "found on the list: test.txt");
}

TEST(CheckHash, FindsNothingForAnUnknownFile)
{
    ice::KnownFiles known;
    known.malware.push_back(list_from(hash_a));

    EXPECT_EQ(ice::check_hash(ice::parse_sha256(hash_b).value(), known).verdict(),
              ice::Verdict::clean);
}

TEST(CheckHash, DismissesATrustedFile)
{
    ice::KnownFiles known;
    known.malware.push_back(list_from(hash_a + "\n" + hash_b));
    known.trusted = list_from(hash_a);

    const ice::ScanResult trusted = ice::check_hash(ice::parse_sha256(hash_a).value(), known);
    EXPECT_EQ(trusted.verdict(), ice::Verdict::clean);
    EXPECT_EQ(trusted.dismissed_because(), "you trust this file");
    EXPECT_EQ(trusted.reasons().size(), 1U);

    const ice::ScanResult other = ice::check_hash(ice::parse_sha256(hash_b).value(), known);
    EXPECT_EQ(other.verdict(), ice::Verdict::malicious);
}

// Trusting a file that no list reports changes nothing, so there is nothing to show.
TEST(CheckHash, SaysNothingAboutATrustedFileWithoutAFinding)
{
    ice::KnownFiles known;
    known.trusted = list_from(hash_a);

    const ice::ScanResult result = ice::check_hash(ice::parse_sha256(hash_a).value(), known);

    EXPECT_EQ(result.verdict(), ice::Verdict::clean);
    EXPECT_TRUE(result.dismissed_because().empty());
}

} // namespace
