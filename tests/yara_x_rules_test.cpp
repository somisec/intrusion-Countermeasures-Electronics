// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/yara_x_rules.h"

#include "ice/rule_engine.h"

#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <memory>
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

TEST(YaraX, StopsWhenTheTimeForAFileIsUp)
{
    const ice::YaraXRules rules(
        {{"slow.yar", "rule slow { condition: for any i in (0..filesize) : "
                      "(for any j in (0..filesize) : (uint8(i) + uint8(j) == 1)) }"}},
        1);
    const std::unique_ptr<ice::RuleScan> scan = rules.new_scan();

    EXPECT_THROW(static_cast<void>(matches(*scan, std::string(1'000'000, 'a'))),
                 std::runtime_error);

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
