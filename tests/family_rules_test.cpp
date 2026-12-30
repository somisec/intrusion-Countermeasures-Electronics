// SPDX-License-Identifier: GPL-3.0-or-later
//
// The rules for malware families. No malware is needed to test them: every rule says which
// pieces of code it looks for, so the tests put exactly those into a file. Such a file does
// nothing, and it only exists in the memory of this program.
#include "ice/builtin_rules.h"
#include "ice/yara_x_rules.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

struct Family {
    std::string rule;
    std::vector<std::string> pieces; // of code
};

std::uint8_t digit(char c)
{
    if (c == '?') {
        return 0; // any value is fine, so 0 is as well
    }
    return static_cast<std::uint8_t>(c <= '9' ? c - '0' : (c & ~0x20) - 'A' + 10);
}

// Makes bytes that fit to a hex pattern, for example { 8B ?? [2-4] ( 01 | 02 03 ) }. It takes
// the shortest gap and the first choice.
std::string bytes_for(std::string_view pattern)
{
    std::string bytes;
    for (std::size_t i = 0; i < pattern.size(); ++i) {
        const char c = pattern[i];
        if (c == '[') {
            bytes.append(std::stoul(std::string(pattern.substr(i + 1))), '\0');
            i = pattern.find(']', i);
        } else if (c == '|') {
            i = pattern.find(')', i);
        } else if (std::string_view(" \n\r()").find(c) == std::string_view::npos) {
            bytes += static_cast<char>(digit(c) << 4 | digit(pattern.at(++i)));
        }
    }
    return bytes;
}

// Reads the rules in one of the files. They all look the same, because import.py writes them.
std::vector<Family> read_families(const char* name)
{
    std::ifstream file(std::filesystem::path(ICE_SOURCE_FOLDER) / "third_party/families" / name,
                       std::ios::binary);
    const std::string text{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    std::vector<Family> families;
    for (std::size_t at = text.find("\nrule "); at != std::string::npos;) {
        const std::size_t end = text.find("\nrule ", at + 1);
        const std::string_view rule = std::string_view(text).substr(at, end - at);
        Family family{std::string(rule.substr(6, rule.find(' ', 6) - 6)), {}};
        for (std::size_t start = rule.find("= {"); start != std::string_view::npos;) {
            const std::size_t stop = rule.find('}', start);
            family.pieces.push_back(bytes_for(rule.substr(start + 3, stop - start - 3)));
            start = rule.find("= {", stop);
        }
        families.push_back(std::move(family));
        at = end;
    }
    return families;
}

std::vector<Family> all_families()
{
    std::vector<Family> all = read_families("malpedia.yar");
    std::ranges::move(read_families("reversinglabs.yar"), std::back_inserter(all));
    return all;
}

// A file that starts like a program, with these pieces in it.
std::string file_with(std::span<const std::string> pieces, std::string_view between = "....",
                      std::string_view start = "MZ")
{
    std::string file(start);
    for (const std::string& piece : pieces) {
        file += between;
        file += piece;
    }
    return file;
}

class FamilyRules : public testing::Test {
protected:
    static bool finds(ice::RuleScan& scan, const std::string& name, const std::string& file)
    {
        const std::vector<ice::RuleInfo> found = matches(scan, file);
        return std::ranges::find(found, name, &ice::RuleInfo::name) != found.end();
    }

    static std::vector<ice::RuleInfo> matches(ice::RuleScan& scan, const std::string& file)
    {
        scan.start(file.size());
        scan.add({reinterpret_cast<const std::uint8_t*>(file.data()), file.size()});
        return scan.finish();
    }

    std::vector<Family> families_ = all_families();
    std::unique_ptr<const ice::RuleEngine> rules_ =
        ice::load_rules({}, ice::Engine::yara_x, ice::family_rules());
    std::unique_ptr<ice::RuleScan> scan_ = rules_->new_scan();
};

TEST_F(FamilyRules, FindTheCodeOfEveryFamily)
{
    EXPECT_GT(families_.size(), 1800U);
    for (const Family& family : families_) {
        ASSERT_FALSE(family.pieces.empty()) << family.rule;
        EXPECT_TRUE(finds(*scan_, family.rule, file_with(family.pieces))) << family.rule;
    }
}

// If somebody changes the malware, a part of its code is still the same.
TEST_F(FamilyRules, FindAFamilyThatHasChanged)
{
    for (const Family& family : read_families("malpedia.yar")) {
        const std::span<const std::string> pieces = family.pieces;
        ASSERT_GE(pieces.size(), 7U) << family.rule;
        EXPECT_TRUE(finds(*scan_, family.rule, file_with(pieces.last(7)))) << family.rule;
    }
}

// These rules only run on programs, and a program starts with MZ.
TEST_F(FamilyRules, LeaveOtherFilesAlone)
{
    for (const Family& family : families_) {
        EXPECT_TRUE(matches(*scan_, file_with(family.pieces, "....", "MA")).empty()) << family.rule;
    }
}

// Different programs can have a piece of code in common, for example from the same library. So
// one of the short pieces from Malpedia isn't enough.
TEST_F(FamilyRules, NeedMoreThanOneShortPiece)
{
    for (const Family& family : read_families("malpedia.yar")) {
        for (const std::string& piece : family.pieces) {
            EXPECT_FALSE(finds(*scan_, family.rule, file_with({&piece, 1}))) << family.rule;
        }
    }
}

// An attacker can blow up a program with zeros, and put them between two pieces of code.
TEST_F(FamilyRules, WorkWithHugeFiles)
{
    constexpr std::size_t kilobyte = 1024;
    const ice::YaraXRules in_pieces(
        {},
        {.seconds_per_file = 60, .largest_whole_file = 1000 * kilobyte, .piece = 256 * kilobyte},
        ice::family_rules());
    const std::unique_ptr<ice::RuleScan> scan = in_pieces.new_scan();
    const std::string zeros(300 * kilobyte, '\0');
    for (std::size_t i = 0; i < families_.size(); i += 40) {
        const Family& family = families_[i];
        const std::string file = file_with(family.pieces, zeros);
        ASSERT_GT(file.size(), family.pieces.size() * 300 * kilobyte);
        EXPECT_TRUE(finds(*scan, family.rule, file)) << family.rule;
    }
}

// Every description tells people where to read more, or at least a name to look for.
TEST_F(FamilyRules, ExplainWhatTheyFound)
{
    const auto example = [this](const std::string& rule) {
        const auto family = std::ranges::find(families_, rule, &Family::rule);
        if (family == families_.end()) {
            throw std::runtime_error("there is no rule " + rule);
        }
        return matches(*scan_, file_with(family->pieces)).at(0);
    };
    const ice::RuleInfo stealer = example("win_lumma_auto");
    EXPECT_EQ(stealer.description, "code from the malware Lumma, see "
                                   "https://malpedia.caad.fkie.fraunhofer.de/details/win.lumma");
    EXPECT_EQ(stealer.verdict, ice::Verdict::suspicious);

    const ice::RuleInfo ransomware = example("Win32_Ransomware_LockBit");
    EXPECT_EQ(ransomware.description, "code from the LockBit ransomware");
    EXPECT_EQ(ransomware.verdict, ice::Verdict::malicious);
}

} // namespace
