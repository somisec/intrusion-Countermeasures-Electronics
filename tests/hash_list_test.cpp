// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/hash_list.h"

#include <gtest/gtest.h>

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

TEST(EicarTestList, KnowsTheEicarTestFile)
{
    const ice::HashList list = ice::eicar_test_list();

    EXPECT_EQ(list.size(), 1U);
    EXPECT_TRUE(has(list, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"));
}

TEST(CheckHash, NamesEveryListTheFileIsOn)
{
    std::vector<ice::HashList> lists(3, ice::HashList("empty"));
    lists[1] = list_from(hash_a);
    lists[2] = list_from(hash_a + "\n" + hash_b);

    const ice::ScanResult result = ice::check_hash(ice::parse_sha256(hash_a).value(), lists);

    EXPECT_EQ(result.verdict(), ice::Verdict::malicious);
    ASSERT_EQ(result.reasons().size(), 2U);
    EXPECT_EQ(result.reasons()[0].source, "hash list");
    EXPECT_EQ(result.reasons()[0].detail, "found on the list: test.txt");
}

TEST(CheckHash, FindsNothingForAnUnknownFile)
{
    const std::vector<ice::HashList> lists{list_from(hash_a)};

    EXPECT_EQ(ice::check_hash(ice::parse_sha256(hash_b).value(), lists).verdict(),
              ice::Verdict::clean);
}

} // namespace
