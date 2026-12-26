// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/yara_x_rules.h"

#include "ice/rule_engine.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

bool matches(ice::RuleScan& scan, std::string_view text)
{
    scan.start(text.size());
    scan.add(std::vector<std::uint8_t>(text.begin(), text.end()));
    return !scan.finish().empty();
}

// Whether a rule with these parts matches a text.
bool matches(const std::string& parts, std::string_view text)
{
    const ice::YaraXRules rules(
        {{"test.yar", "import \"hash\" import \"math\" rule a { " + parts + " }"}});
    return matches(*rules.new_scan(), text);
}

TEST(YaraX, KnowsThePartsOfTheLanguageThatOurOwnEngineDoesNot)
{
    // Regular expressions
    EXPECT_TRUE(matches("strings: $a = /ab+c/ condition: $a", "xabbbcx"));
    EXPECT_FALSE(matches("strings: $a = /ab+c/ condition: $a", "xacx"));

    // Text that is disguised with XOR: every byte here is one higher or lower.
    EXPECT_TRUE(matches("strings: $a = \"secret\" xor condition: $a", "xrdbsdux"));

    // Text in Base64
    EXPECT_TRUE(matches("strings: $a = \"password\" base64 condition: $a", "bXkgcGFzc3dvcmQ="));

    // Choices and gaps between hex bytes
    EXPECT_TRUE(matches("strings: $a = { 61 (62 | 63 64) [1-3] 65 } condition: $a", "acd..e"));

    // Loops
    EXPECT_TRUE(
        matches("strings: $a = \"a\" condition: for all i in (1..#a) : (@a[i] > 2)", "...aa"));
    EXPECT_FALSE(
        matches("strings: $a = \"a\" condition: for all i in (1..#a) : (@a[i] > 2)", "a..aa"));

    // Modules
    EXPECT_TRUE(
        matches("condition: hash.md5(0, filesize) == \"900150983cd24fb0d6963f7d28e17f72\"", "abc"));
    EXPECT_TRUE(matches("condition: math.entropy(0, filesize) < 1", "aaaaaaaa"));
}

// Modules that read the inside of files have to wait for the sandbox in stage 3.
TEST(YaraX, HasNoModulesThatReadFileFormats)
{
    for (const std::string module : {"pe", "elf", "dotnet", "lnk", "macho", "zip"}) {
        EXPECT_THROW(ice::YaraXRules({{"test.yar", "import \"" + module + "\""}}),
                     std::runtime_error)
            << module;
    }
}

// With this, somebody who shares a file with rules could read other files on the PC.
TEST(YaraX, DoesNotIncludeOtherFiles)
{
    EXPECT_THROW(ice::YaraXRules({{"test.yar", "include \"other.yar\""}}), std::runtime_error);
}

// The names of all rules that match. The file comes in parts of this size.
std::vector<std::string> names(ice::RuleScan& scan, std::string_view file, std::size_t part)
{
    const std::vector<std::uint8_t> bytes(file.begin(), file.end());
    scan.start(bytes.size());
    for (std::size_t i = 0; i < bytes.size(); i += part) {
        scan.add(std::span(bytes).subspan(i, std::min(part, bytes.size() - i)));
    }
    std::vector<std::string> names;
    for (const ice::RuleInfo& rule : scan.finish()) {
        names.push_back(rule.name);
    }
    return names;
}

// These numbers are tiny, so a short file has many borders between two pieces.
constexpr ice::YaraXRules::Settings tiny_pieces{
    .seconds_per_file = 60, .largest_whole_file = 60, .piece = 50, .overlap = 20};

TEST(YaraXInPieces, FindsTextsOnEveryBorder)
{
    const ice::YaraXRules rules(
        {{"test.yar", "rule text { strings: $a = \"twenty letters long.\" condition: $a }"
                      "rule pattern { strings: $a = /tw[a-z]+ [a-z]+ l.{2}g/ condition: $a }"
                      "rule once { strings: $a = \"twenty\" condition: #a == 1 }"}},
        tiny_pieces);
    const std::unique_ptr<ice::RuleScan> scan = rules.new_scan();
    const std::vector<std::string> all{"text", "pattern", "once"};

    for (std::size_t place = 0; place < 200; ++place) {
        const std::string file =
            std::string(place, '.') + "twenty letters long." + std::string(200 - place, '.');
        for (const std::size_t part : {1U, 7U, 50U, 64U, 1000U}) {
            ASSERT_EQ(names(*scan, file, part), all) << place << ' ' << part;
        }
    }
}

// Whether a file is checked in pieces or not, the rules have to find the same.
TEST(YaraXInPieces, FindsTheSameAsInOnePiece)
{
    const std::vector<ice::RuleFile> files{
        {"test.yar", "rule every { strings: $a = \"ab\" $b = \"bc\" $c = \"cd\" "
                     "condition: all of them }"
                     "rule order { strings: $a = \"aba\" $b = \"dcd\" condition: @a[1] < @b[1] }"
                     "rule count { strings: $a = \"a\" $b = /b+/ condition: #a > #b + 3 }"
                     "rule gap { strings: $a = { 61 62 [2-9] 63 64 } condition: $a }"
                     "rule place { strings: $a = /c.d/ condition: $a in (80..120) }"}};
    const ice::YaraXRules whole(files);
    const ice::YaraXRules pieces(files, tiny_pieces);
    const std::unique_ptr<ice::RuleScan> scan_whole = whole.new_scan();
    const std::unique_ptr<ice::RuleScan> scan_pieces = pieces.new_scan();

    std::mt19937 random(1);
    std::size_t found = 0;
    for (int i = 0; i < 5000; ++i) {
        std::string file(random() % 250, ' ');
        std::ranges::generate(file, [&random] { return "abcd...."[random() % 8]; });
        const std::vector<std::string> expected = names(*scan_whole, file, 1000);
        ASSERT_EQ(names(*scan_pieces, file, 1 + random() % 90), expected) << file;
        found += expected.size();
    }
    EXPECT_GT(found, 1000U);
    EXPECT_LT(found, 24000U);
}

TEST(YaraXInPieces, ForgetsAFileThatCouldNotBeRead)
{
    const ice::YaraXRules rules(
        {{"test.yar", "rule a { strings: $a = \"abc\" $b = \"xyz\" condition: $a and $b }"}},
        tiny_pieces);
    const std::unique_ptr<ice::RuleScan> scan = rules.new_scan();
    const std::string first = std::string(100, '.') + "abc" + std::string(100, '.');
    const std::string second = std::string(100, '.') + "xyz" + std::string(100, '.');

    // Somebody takes out the USB stick here, so nobody calls finish().
    scan->start(first.size());
    scan->add(std::vector<std::uint8_t>(first.begin(), first.end()));

    EXPECT_FALSE(matches(*scan, second));
    EXPECT_FALSE(matches(*scan, first));
    EXPECT_TRUE(matches(*scan, first + second));
}

// A file must not be able to hide something behind a part that takes forever.
TEST(YaraXInPieces, StillReportsWhatItFoundWhenTheTimeIsUp)
{
    const ice::YaraXRules rules(
        {{"test.yar", "rule slow { strings: $a = /abc(a|b|c){0,2000}x/ condition: $a }"
                      "rule text { strings: $a = \"text\" condition: $a }"}},
        {.seconds_per_file = 1, .largest_whole_file = 1000, .piece = 5000, .overlap = 1000});
    const std::unique_ptr<ice::RuleScan> scan = rules.new_scan();
    std::string slow;
    while (slow.size() < 3'000'000) {
        slow += "abc";
    }

    EXPECT_THROW(static_cast<void>(matches(*scan, slow)), ice::RulesTooSlow);
    EXPECT_TRUE(matches(*scan, "text" + slow));
    EXPECT_FALSE(matches(*scan, "abc")); // the next file gets its own time
}

// Rules that only run on programs. The ones for malware families are so many that ICE compiles
// them long before a scan.
class YaraXForPrograms : public testing::Test {
protected:
    [[nodiscard]] ice::YaraXRules rules(const ice::YaraXRules::Settings& settings = {})
    {
        return ice::YaraXRules({{"test.yar", "rule text { strings: $a = \"text\" condition: $a }"}},
                               settings, [this] {
                                   ++loaded_;
                                   return compiled_;
                               });
    }

    std::vector<std::uint8_t> compiled_ = ice::compile_rules(
        {{"test.yar", "rule family { meta: description = \"a family\" ice_verdict = \"malicious\" "
                      "strings: $a = \"code\" condition: $a }"}});
    int loaded_ = 0;
};

using Names = std::vector<std::string>;

TEST_F(YaraXForPrograms, LoadsTheRulesWhenAProgramNeedsThem)
{
    const ice::YaraXRules engine = rules();
    EXPECT_EQ(engine.rules().size(), 1U); // it knows nothing about the others yet
    {
        const std::unique_ptr<ice::RuleScan> scan = engine.new_scan();
        EXPECT_EQ(names(*scan, "text and code", 100), Names{"text"});
        EXPECT_EQ(names(*scan, "M", 100), Names{});
        EXPECT_EQ(loaded_, 0);

        EXPECT_EQ(names(*scan, "MZ text and code", 100), (Names{"text", "family"}));
        EXPECT_EQ(names(*scan, "MZ code", 1), Names{"family"});
        EXPECT_EQ(names(*scan, "MZ", 100), Names{});
        EXPECT_EQ(names(*engine.new_scan(), "MZ code", 100), Names{"family"});
        EXPECT_EQ(loaded_, 1); // both scans use the same ones
    }
    // Without a scan, they don't need any memory. That matters in the background.
    EXPECT_EQ(names(*engine.new_scan(), "MZ code", 100), Names{"family"});
    EXPECT_EQ(loaded_, 2);
}

TEST_F(YaraXForPrograms, KeepsWhatTheRulesSayAboutThemselves)
{
    const ice::YaraXRules engine = rules();
    const std::unique_ptr<ice::RuleScan> scan = engine.new_scan();
    scan->start(7);
    scan->add(std::vector<std::uint8_t>{'M', 'Z', ' ', 'c', 'o', 'd', 'e'});
    const std::vector<ice::RuleInfo> found = scan->finish();

    ASSERT_EQ(found.size(), 1U);
    EXPECT_EQ(found[0].description, "a family");
    EXPECT_EQ(found[0].verdict, ice::Verdict::malicious);
}

TEST_F(YaraXForPrograms, WorksWithFilesInPieces)
{
    const ice::YaraXRules engine = rules(tiny_pieces);
    const std::unique_ptr<ice::RuleScan> scan = engine.new_scan();
    for (std::size_t place = 2; place < 200; ++place) {
        const std::string rest = std::string(place, '.') + "code" + std::string(200 - place, '.');
        for (const std::size_t part : {1U, 7U, 50U, 1000U}) {
            ASSERT_EQ(names(*scan, "MZ" + rest, part), Names{"family"}) << place << ' ' << part;
            ASSERT_EQ(names(*scan, "ZM" + rest, part), Names{}) << place << ' ' << part;
        }
    }
}

TEST_F(YaraXForPrograms, WorksInManyThreadsAtTheSameTime)
{
    const ice::YaraXRules engine = rules();
    std::atomic<int> right = 0;
    {
        std::vector<std::jthread> threads;
        for (int i = 0; i < 8; ++i) {
            threads.emplace_back([&] {
                for (int k = 0; k < 100; ++k) {
                    // Now and then, nobody has a scan, and the rules have to be loaded again.
                    const std::unique_ptr<ice::RuleScan> scan = engine.new_scan();
                    right += names(*scan, "MZ code", 100) == Names{"family"} ? 1 : 0;
                }
            });
        }
    }
    EXPECT_EQ(right, 8 * 100);
}

// If that ever happens, no program may look clean.
TEST_F(YaraXForPrograms, ReportsRulesThatCannotBeLoaded)
{
    compiled_ = {1, 2, 3};
    const ice::YaraXRules engine = rules();
    const std::unique_ptr<ice::RuleScan> scan = engine.new_scan();
    EXPECT_THROW(static_cast<void>(names(*scan, "MZ code", 100)), std::runtime_error);
    EXPECT_THROW(static_cast<void>(names(*scan, "MZ code", 100)), std::runtime_error);
    EXPECT_EQ(names(*scan, "text", 100), Names{"text"});
}

TEST(YaraX, StopsWhenTheTimeForAFileIsUp)
{
    const ice::YaraXRules rules(
        {{"slow.yar", "rule slow { condition: for any i in (0..filesize) : "
                      "(for any j in (0..filesize) : (uint8(i) + uint8(j) == 1)) }"}},
        {.seconds_per_file = 1});
    const std::unique_ptr<ice::RuleScan> scan = rules.new_scan();

    EXPECT_THROW(static_cast<void>(matches(*scan, std::string(1'000'000, 'a'))), ice::RulesTooSlow);

    // The next file gets its own time.
    EXPECT_TRUE(matches(*scan, std::string_view("\0\1", 2)));
}

TEST(YaraX, WorksInManyThreadsAtTheSameTime)
{
    const ice::YaraXRules rules({{"test.yar", "rule a { strings: $a = /ab+c/ condition: $a }"}});
    std::atomic<int> right = 0;
    {
        std::vector<std::jthread> threads;
        for (int i = 0; i < 8; ++i) {
            threads.emplace_back([&] {
                const std::unique_ptr<ice::RuleScan> scan = rules.new_scan();
                for (int k = 0; k < 500; ++k) {
                    right += matches(*scan, "xabbbc") && !matches(*scan, "xab");
                }
            });
        }
    }
    EXPECT_EQ(right, 8 * 500);
}

// Together, these files are larger than the memory that the threads may use for them.
TEST(YaraX, SharesTheMemoryBetweenThreads)
{
    const ice::YaraXRules rules({{"test.yar", "rule a { strings: $a = /ab+c/ condition: $a }"}});
    std::string large(40 * 1024 * 1024, ' ');
    large.replace(large.size() - 4, 4, "abbc");
    std::atomic<int> right = 0;
    {
        std::vector<std::jthread> threads;
        for (int i = 0; i < 8; ++i) {
            threads.emplace_back([&] {
                const std::unique_ptr<ice::RuleScan> scan = rules.new_scan();
                for (int k = 0; k < 2; ++k) {
                    // If reading a file fails halfway, nobody calls finish().
                    scan->start(large.size());
                    right += matches(*scan, large) && !matches(*scan, "xab");
                }
            });
        }
    }
    EXPECT_EQ(right, 8 * 2);
}

} // namespace
