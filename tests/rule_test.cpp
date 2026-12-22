// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/rule_parser.h"
#include "ice/rule_set.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using ice::Verdict;

// The names of the rules that match a text.
std::vector<std::string> matches(const std::string& rules, std::string_view text)
{
    const ice::RuleSet set(ice::parse_rules(rules, "test.yar"));
    ice::RuleScan scan(set);
    scan.start();
    scan.add(std::vector<std::uint8_t>(text.begin(), text.end()));
    std::vector<std::string> names;
    for (const ice::Rule* const rule : scan.finish()) {
        names.push_back(rule->name);
    }
    return names;
}

// Whether a rule with these strings and this condition matches a text.
bool matches(const std::string& strings, const std::string& condition, std::string_view text)
{
    const std::string part = strings.empty() ? "" : "strings: " + strings;
    return !matches("rule test { " + part + " condition: " + condition + " }", text).empty();
}

// What the parser says about a rule that it can't read.
std::string complaint_about(const std::string& rules)
{
    try {
        static_cast<void>(ice::parse_rules(rules, "test.yar"));
    } catch (const std::runtime_error& error) {
        return error.what();
    }
    return "no complaint";
}

TEST(Rules, ReadsACompleteRule)
{
    const std::vector<ice::Rule> rules = ice::parse_rules(R"(
        /* Finds a very suspicious
           greeting. */
        rule hello : test greeting {
            meta:
                author = "somebody"
                description = "A \"hello\" from malware"
                ice_verdict = "malicious"
                score = 75
                public = true
            strings:
                $text = "hello" nocase // in any form
                $bytes = { 4D 5A ?? 4? [2] 00 }
            condition:
                any of them
        }
        rule second { condition: false })",
                                                          "test.yar");

    ASSERT_EQ(rules.size(), 2U);
    EXPECT_EQ(rules[0].name, "hello");
    EXPECT_EQ(rules[0].description, "A \"hello\" from malware");
    EXPECT_EQ(rules[0].verdict, Verdict::malicious);
    ASSERT_EQ(rules[0].strings.size(), 2U);
    EXPECT_EQ(rules[0].strings[1].patterns[0].bytes.size(), 7U);
    EXPECT_EQ(rules[1].verdict, Verdict::suspicious);
}

TEST(Rules, FindTextInEveryForm)
{
    EXPECT_TRUE(matches("$a = \"abc\"", "$a", "xxabcxx"));
    EXPECT_FALSE(matches("$a = \"abc\"", "$a", "xxABCxx"));
    EXPECT_TRUE(matches("$a = \"abc\" nocase", "$a", "xxAbCxx"));

    const std::string_view wide("a\0b\0c\0", 6);
    EXPECT_FALSE(matches("$a = \"abc\"", "$a", wide));
    EXPECT_TRUE(matches("$a = \"abc\" wide", "$a", wide));
    EXPECT_FALSE(matches("$a = \"abc\" wide", "$a", "abc"));
    EXPECT_TRUE(matches("$a = \"abc\" ascii wide", "$a", "abc"));

    EXPECT_TRUE(matches("$a = \"abc\" fullword", "$a", "(abc)"));
    EXPECT_FALSE(matches("$a = \"abc\" fullword", "$a", "abcd"));
    EXPECT_TRUE(matches("$a = \"\\x61\\\"\\\\\\t\"", "$a", "a\"\\\t"));
}

TEST(Rules, FindHexBytes)
{
    EXPECT_TRUE(matches("$a = { 61 ?? 6? ?4 }", "$a", "axcd"));
    EXPECT_FALSE(matches("$a = { 61 ?? 6? ?4 }", "$a", "ax-d"));
    EXPECT_TRUE(matches("$a = { 61 [3] 62 }", "$a", "a123b"));
    EXPECT_FALSE(matches("$a = { 61 [3] 62 }", "$a", "a12b"));
}

TEST(Rules, UnderstandConditions)
{
    const std::string strings = "$a = \"aaa\" $b = \"bbb\" $b2 = \"ccc\"";
    const auto check = [&](const std::string& condition, std::string_view text) {
        // Every string has to be used somewhere.
        return matches(strings, "(" + condition + ") and (any of them or true)", text);
    };

    EXPECT_TRUE(check("$a and $b", "aaa bbb"));
    EXPECT_FALSE(check("$a and $b", "aaa"));
    EXPECT_TRUE(check("$a or $b", "bbb"));
    EXPECT_TRUE(check("not $a", "bbb"));
    EXPECT_TRUE(check("$b or $a and $b2", "bbb")) << "and binds stronger than or";

    EXPECT_TRUE(check("2 of them", "aaa ccc"));
    EXPECT_FALSE(check("2 of them", "aaa aaa"));
    EXPECT_FALSE(check("all of them", "aaa bbb"));
    EXPECT_TRUE(check("any of ($b*)", "ccc"));
    EXPECT_FALSE(check("any of ($b*)", "aaa"));
    EXPECT_TRUE(check("none of ($b, $b2)", "aaa"));

    EXPECT_TRUE(check("$a at 2", "xxaaa"));
    EXPECT_FALSE(check("$a at 1", "xxaaa"));
    EXPECT_TRUE(check("$a at 1 or $a at 2", "xxaaa"));
    EXPECT_TRUE(check("$b in (0..4)", "xxxxbbb"));
    EXPECT_FALSE(check("$b in (0..3)", "xxxxbbb"));

    EXPECT_TRUE(check("#a == 2", "aaaa"));
    EXPECT_TRUE(check("#b < 2 and #b > 0", "bbb"));
    EXPECT_TRUE(check("filesize == 5", "12345"));
    EXPECT_TRUE(check("filesize < 1KB", "12345"));
    EXPECT_TRUE(check("uint16(0) == 0x5A4D", "MZ"));
    EXPECT_TRUE(check("uint16be(0) == 0x4D5A", "MZ"));
    EXPECT_TRUE(check("uint8(4) >= 0x35", "12345"));
}

// The same as in YARA. A number behind the end of the file is neither equal nor
// different, so a rule for programs never matches an empty file by accident.
TEST(Rules, KnowNothingAboutNumbersBehindTheEnd)
{
    EXPECT_FALSE(matches("", "uint32(0) == 0", "abc"));
    EXPECT_FALSE(matches("", "uint32(0) != 0", "abc"));
    EXPECT_FALSE(matches("", "not uint32(0) == 0", "abc"));
    EXPECT_TRUE(matches("", "uint32(0) == 0 or filesize == 3", "abc"));
    EXPECT_TRUE(matches("", "not (uint32(0) == 0 and true)", "abc"));
}

TEST(Rules, FindAStringOnceAtEveryPlace)
{
    // With two bytes per letter, "a" is also there with one byte per letter.
    EXPECT_TRUE(matches("$a = \"a\" ascii wide", "#a == 1", std::string_view("a\0", 2)));
}

// One RuleScan checks many files, and they must not influence each other.
TEST(RuleScan, ForgetsThePreviousFile)
{
    const ice::RuleSet rules(ice::parse_rules(
        "rule both { strings: $a = \"aaa\" $b = \"bbb\" condition: $a and $b at 0 }", "test.yar"));
    ice::RuleScan scan(rules);
    const auto check = [&scan](std::string_view text) {
        scan.start();
        scan.add(std::vector<std::uint8_t>(text.begin(), text.end()));
        return !scan.finish().empty();
    };

    EXPECT_FALSE(check("bbb"));
    EXPECT_FALSE(check("aaa"));
    EXPECT_TRUE(check("bbbaaa"));
    EXPECT_FALSE(check(""));
}

TEST(RuleScan, SkipsHugeFiles)
{
    const ice::RuleSet rules(
        ice::parse_rules("rule a { strings: $a = \"abc\" condition: $a }", "test.yar"));
    ice::RuleScan scan(rules);
    const auto check = [&scan](std::uint64_t size) {
        const std::vector<std::uint8_t> text{'a', 'b', 'c'};
        const std::vector<std::uint8_t> blanks(1024 * 1024, ' ');
        scan.start();
        scan.add(text);
        for (std::uint64_t left = size - text.size(); left > 0;) {
            const std::uint64_t count = std::min<std::uint64_t>(left, blanks.size());
            scan.add(std::span(blanks).first(static_cast<std::size_t>(count)));
            left -= count;
        }
        return !scan.finish().empty();
    };

    EXPECT_TRUE(check(ice::largest_file_for_rules));
    EXPECT_FALSE(check(ice::largest_file_for_rules + 1));
    EXPECT_TRUE(check(3));
}

TEST(RuleSet, RefusesTwoRulesWithTheSameName)
{
    std::vector<ice::Rule> rules =
        ice::parse_rules("rule a { condition: true } rule a { condition: true }", "test.yar");

    EXPECT_THROW(ice::RuleSet(std::move(rules)), std::invalid_argument);
}

// --- Mistakes and attacks: a rule file can come from anyone ---

TEST(ParseRules, SaysWhereTheMistakeIs)
{
    EXPECT_EQ(complaint_about("rule a {\n  strings:\n    $x = \"abc\n  condition: $x }"),
              "test.yar, line 3: the quote at the end of this text is missing");
    EXPECT_EQ(complaint_about("rule a {\n  strings: $x = \"abc\"\n  condition: $y }"),
              "test.yar, line 3: there is no string $y in this rule");
    EXPECT_EQ(complaint_about("rule a { strings: $x = \"abc\" $y = \"d\" condition: $x }"),
              "test.yar, line 1: the condition of a doesn't use $y");
    EXPECT_EQ(complaint_about("/* rule"), "test.yar, line 1: this comment never ends");
    EXPECT_EQ(complaint_about("rule a { condition: }"),
              "test.yar, line 1: expected a condition here");
}

// Leaving such a rule out without a word would be a hole in the protection.
TEST(ParseRules, SaysWhatItDoesNotSupport)
{
    const auto unsupported = [](const std::string& rules) {
        return complaint_about(rules).find("ICE doesn't support") != std::string::npos ||
               complaint_about(rules).find("ICE only supports") != std::string::npos;
    };

    EXPECT_TRUE(unsupported("import \"pe\" rule a { condition: true }"));
    EXPECT_TRUE(unsupported("private rule a { condition: true }"));
    EXPECT_TRUE(unsupported("rule a { strings: $x = /ab+c/ condition: $x }"));
    EXPECT_TRUE(unsupported("rule a { strings: $x = \"abc\" xor condition: $x }"));
    EXPECT_TRUE(unsupported("rule a { strings: $x = { 61 [2-4] 62 } condition: $x }"));
    EXPECT_TRUE(unsupported("rule a { strings: $x = { 61 (62 | 63) } condition: $x }"));
    EXPECT_TRUE(unsupported("rule a { condition: for any i in (1..3) : (i == 2) }"));
    EXPECT_TRUE(unsupported("rule a { condition: pe.is_dll() }"));
}

TEST(ParseRules, RefusesNonsense)
{
    for (const char* const rules : {
             "hello",
             "rule",
             "rule 1a { condition: true }",
             "rule and { condition: true }",
             "rule a { }",
             "rule a { condition: true",
             "rule a { condition: true } }",
             "rule a { strings: condition: true }",
             "rule a { strings: $x = \"\" condition: $x }",
             "rule a { strings: $x = \"\\q\" condition: $x }",
             "rule a { strings: $x = \"\\x4\" condition: $x }",
             "rule a { strings: $x = { } condition: $x }",
             "rule a { strings: $x = { 4 } condition: $x }",
             "rule a { strings: $x = { [2] 41 } condition: $x }",
             "rule a { strings: $x = { 41 [2] } condition: $x }",
             "rule a { strings: $x = { 41 [2 42 } condition: $x }",
             "rule a { strings: $x = { ?? ?? } condition: $x }",
             "rule a { strings: $x = \"a\" $x = \"b\" condition: $x }",
             "rule a { strings: $x = \"a\" condition: $x at }",
             "rule a { strings: $x = \"a\" condition: $x in (5..2) }",
             "rule a { strings: $x = \"a\" condition: any of ($y*) or $x }",
             "rule a { condition: any of them }",
             "rule a { condition: filesize < }",
             "rule a { condition: filesize }",
             "rule a { condition: filesize < 12abc }",
             "rule a { condition: filesize < 99999999999999999999 }",
             "rule a { condition: filesize < 9223372036854775807MB }",
             "rule a { condition: uint16(4095) == 0 }",
             "rule a { condition: (true }",
             "rule a { meta: ice_verdict = \"terrible\" condition: true }",
         }) {
        EXPECT_NE(complaint_about(rules), "no complaint") << rules;
    }
}

// Without limits, a tiny file could fill the memory or crash the program.
TEST(ParseRules, HasLimits)
{
    const auto repeat = [](const std::string& text, std::size_t times) {
        std::string all;
        for (std::size_t i = 0; i < times; ++i) {
            all += text;
        }
        return all;
    };

    EXPECT_NE(complaint_about("rule a { strings: $x = { 41 [4000000000] 42 } condition: $x }")
                  .find("1000 bytes at most"),
              std::string::npos);
    EXPECT_NE(
        complaint_about("rule a { strings: $x = \"" + repeat("a", 1001) + "\" condition: $x }")
            .find("between 1 and 1000"),
        std::string::npos);
    EXPECT_NE(complaint_about("rule a { condition: " + repeat("(", 100'000)).find("too many parts"),
              std::string::npos);
    EXPECT_NE(
        complaint_about("rule a { condition: " + repeat("not ", 100'000)).find("too many parts"),
        std::string::npos);
    EXPECT_EQ(complaint_about("rule a { condition: true" + repeat(" or true", 100'000) + " }"),
              "no complaint");
}

} // namespace
