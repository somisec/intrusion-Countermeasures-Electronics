// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/rule_engine.h"
#include "ice/rule_parser.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using ice::Verdict;

// The names of the rules that match a text.
std::vector<std::string> matches(ice::RuleScan& scan, std::string_view text)
{
    scan.start(text.size());
    scan.add(std::vector<std::uint8_t>(text.begin(), text.end()));
    std::vector<std::string> names;
    for (const ice::RuleInfo& rule : scan.finish()) {
        names.push_back(rule.name);
    }
    return names;
}

// The same for rules that both engines understand. They have to agree.
std::vector<std::string> matches(const std::string& rules, std::string_view text)
{
    const auto own = ice::load_rules({{"test.yar", rules}}, ice::Engine::ice);
    const std::vector<std::string> names = matches(*own->new_scan(), text);
    if (ice::has_yara_x) {
        const auto yara_x = ice::load_rules({{"test.yar", rules}}, ice::Engine::yara_x);
        EXPECT_EQ(matches(*yara_x->new_scan(), text), names) << rules;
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

// --- What both engines have in common ---

class EveryEngine : public testing::TestWithParam<ice::Engine> {
protected:
    [[nodiscard]] static std::unique_ptr<const ice::RuleEngine>
    load(const std::vector<ice::RuleFile>& files)
    {
        return ice::load_rules(files, GetParam());
    }

    // What the engine says about a file that it can't use.
    [[nodiscard]] static std::string complaint_about(const std::string& text)
    {
        try {
            static_cast<void>(load({{"test.yar", text}}));
        } catch (const std::runtime_error& error) {
            return error.what();
        }
        return "no complaint";
    }
};

INSTANTIATE_TEST_SUITE_P(Rules, EveryEngine,
                         testing::ValuesIn(ice::has_yara_x
                                               ? std::vector{ice::Engine::ice, ice::Engine::yara_x}
                                               : std::vector{ice::Engine::ice}),
                         [](const auto& engine) {
                             return engine.param == ice::Engine::ice ? "Ice" : "YaraX";
                         });

// One scan checks many files, and they must not influence each other.
TEST_P(EveryEngine, ForgetsThePreviousFile)
{
    const auto rules = load({{"test.yar", "rule both { strings: $a = \"aaa\" $b = \"bbb\" "
                                          "condition: $a and $b at 0 }"}});
    const std::unique_ptr<ice::RuleScan> scan = rules->new_scan();
    const std::vector<std::string> found{"both"};
    const std::vector<std::string> nothing;

    EXPECT_EQ(matches(*scan, "bbb"), nothing);
    EXPECT_EQ(matches(*scan, "aaa"), nothing);
    EXPECT_EQ(matches(*scan, "bbbaaa"), found);
    EXPECT_EQ(matches(*scan, ""), nothing);
}

// Attackers fill up a file with useless bytes, and hope that nobody checks large files.
TEST_P(EveryEngine, FindsTextsAnywhereInAHugeFile)
{
    const auto rules = load({{"test.yar", "rule both { strings: $a = \"abc\" $b = \"xyz\" "
                                          "condition: $a and $b }"
                                          "rule start { strings: $a = \"abc\" "
                                          "condition: $a at 0 }"}});
    const std::unique_ptr<ice::RuleScan> scan = rules->new_scan();
    constexpr std::uint64_t megabyte = 1024 * 1024;
    constexpr std::uint64_t size = 70 * megabyte; // YARA-X checks this in pieces

    const auto check = [&](std::uint64_t first, std::uint64_t second, std::uint64_t at_the_start) {
        std::vector<std::uint8_t> file(size, ' ');
        std::ranges::copy(std::string("abc"), file.begin() + static_cast<std::ptrdiff_t>(first));
        std::ranges::copy(std::string("xyz"), file.begin() + static_cast<std::ptrdiff_t>(second));
        scan->start(at_the_start);
        for (std::uint64_t i = 0; i < size; i += megabyte) {
            scan->add(std::span(file).subspan(static_cast<std::size_t>(i), megabyte));
        }
        std::vector<std::string> names;
        for (const ice::RuleInfo& rule : scan->finish()) {
            names.push_back(rule.name);
        }
        return names;
    };
    const std::vector<std::string> both{"both"};
    const std::vector<std::string> both_and_start{"both", "start"};

    EXPECT_EQ(check(0, size - 3, size), both_and_start);
    EXPECT_EQ(check(size - 3, 0, size), both);
    EXPECT_EQ(check(4 * megabyte - 1, 30 * megabyte - 2, size), both);
    // A file can grow while ICE reads it, so the size at the start can be wrong.
    EXPECT_EQ(check(0, size - 3, 5), both_and_start);
    EXPECT_EQ(check(64 * megabyte - 1, 5, 6), both);

    // The next file has nothing to do with this one.
    EXPECT_EQ(matches(*scan, "abc"), std::vector<std::string>{"start"});
    EXPECT_EQ(matches(*scan, "xyz"), std::vector<std::string>{});
}

TEST_P(EveryEngine, KnowsWhatTheRulesSayAboutThemselves)
{
    const auto rules =
        load({{"one.yar", "rule a { meta: description = \"Looks odd\" ice_about = \"scripts\" "
                          "condition: true }"},
              {"two.yar", "rule b { meta: ice_verdict = \"malicious\" author = \"x\" "
                          "score = 5 condition: true }"
                          "rule a { condition: true }"
                          "rule c { meta: ice_when_running = \"clean\" condition: true }"
                          "rule d { meta: ice_in_large_files = \"clean\" condition: true }"}});

    const std::vector<ice::RuleInfo> expected{
        {"a", "Looks odd", Verdict::suspicious, 0, true},
        {"b", "", Verdict::malicious, 1},
        {"a", "", Verdict::suspicious, 1},
        {"c", "", Verdict::suspicious, 1, false, Verdict::clean},
        {"d", "", Verdict::suspicious, 1, false, std::nullopt, true}};
    EXPECT_EQ(rules->rules(), expected);

    const std::unique_ptr<ice::RuleScan> scan = rules->new_scan();
    scan->start(0);
    EXPECT_EQ(scan->finish(), expected);
}

TEST_P(EveryEngine, WorksWithoutAnyRules)
{
    const auto rules = load({});

    EXPECT_TRUE(rules->rules().empty());
    EXPECT_EQ(matches(*rules->new_scan(), "abc"), std::vector<std::string>{});
}

TEST_P(EveryEngine, SaysWhichFileHasAMistake)
{
    for (const char* const text : {
             "rule a {",
             "rule a { condition: true } rule a { condition: true }",
             "rule a { strings: $x = \"abc\" condition: $y }",
             "rule a { meta: ice_verdict = \"terrible\" condition: true }",
             "rule a { meta: ice_verdict = \"clean\" condition: true }",
             "rule a { meta: ice_when_running = \"harmless\" condition: true }",
             "rule a { meta: ice_in_large_files = \"malicious\" condition: true }",
             "rule a { meta: ice_about = \"pictures\" ice_verdict = \"malicious\" condition: true "
             "}",
             "include \"other.yar\"",
             "import \"pe\"",
         }) {
        const std::string complaint = complaint_about(text);
        EXPECT_NE(complaint.find("test.yar"), std::string::npos) << text << '\n' << complaint;
    }
}

TEST_P(EveryEngine, ReadsTheUsualKindsOfTextFiles)
{
    const std::string rule = "rule a { condition: true }";
    EXPECT_EQ(complaint_about(rule), "no complaint");
    EXPECT_EQ(complaint_about("\xEF\xBB\xBF" + rule), "no complaint");
    EXPECT_EQ(complaint_about("// \xC3\xA5\xC3\xA4\xC3\xB6\r\n" + rule + "\r\n"), "no complaint");

    std::string utf_16 = "\xFF\xFE";
    for (const char c : rule) {
        utf_16 += c;
        utf_16 += '\0';
    }
    EXPECT_EQ(complaint_about(utf_16), "test.yar isn't a plain text file. Save it as UTF-8");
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
    EXPECT_EQ(complaint_about("rule a { condition: true }\nrule a { condition: true }"),
              "test.yar, line 2: there are two rules called a");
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
