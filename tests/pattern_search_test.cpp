// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/pattern_search.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using ice::Pattern;
using ice::PatternByte;
using ice::PatternScan;
using ice::PatternSearch;

// All matches: the number of the pattern, and its place in the file.
using Matches = std::vector<std::pair<std::size_t, std::uint64_t>>;

Pattern exactly(std::string_view text)
{
    Pattern pattern;
    for (const char c : text) {
        pattern.bytes.push_back({static_cast<std::uint8_t>(c), 0xFF});
    }
    return pattern;
}

Pattern word(std::string_view text)
{
    Pattern pattern = exactly(text);
    pattern.whole_word = true;
    return pattern;
}

std::vector<std::uint8_t> bytes_of(std::string_view text)
{
    return {text.begin(), text.end()};
}

Matches search(PatternScan& scan, std::span<const std::uint8_t> data, std::size_t piece_size)
{
    Matches matches;
    const auto on_match = [&](std::size_t pattern, std::uint64_t offset) {
        matches.emplace_back(pattern, offset);
    };
    scan.start();
    while (!data.empty()) {
        const std::size_t size = std::min(piece_size, data.size());
        scan.add(data.first(size), on_match);
        data = data.subspan(size);
    }
    scan.finish(on_match);
    std::ranges::sort(matches);
    return matches;
}

Matches search(const std::vector<Pattern>& patterns, std::string_view text)
{
    const PatternSearch search_for(patterns);
    PatternScan scan(search_for);
    return search(scan, bytes_of(text), 1000);
}

TEST(PatternSearch, FindsEveryPlace)
{
    EXPECT_EQ(search({exactly("abc")}, "abc abcabc ab"), (Matches{{0, 0}, {0, 4}, {0, 7}}));
}

TEST(PatternSearch, FindsPatternsInsideEachOther)
{
    EXPECT_EQ(search({exactly("she"), exactly("he"), exactly("hers"), exactly("e")}, "ushers"),
              (Matches{{0, 1}, {1, 2}, {2, 2}, {3, 3}}));
    EXPECT_EQ(search({exactly("aa")}, "aaaa"), (Matches{{0, 0}, {0, 1}, {0, 2}}));
}

TEST(PatternSearch, KnowsWildcards)
{
    const Pattern pattern{{{'M', 0xFF}, {'Z', 0xFF}, {0x00, 0x00}, {0x40, 0xF0}}, false, false};

    EXPECT_EQ(search({pattern}, "MZxA MZxa MZ"), (Matches{{0, 0}}));
}

TEST(PatternSearch, SeesCapitalsOnlyWhereTheyDoNotMatter)
{
    Pattern any_case;
    for (const char c : std::string_view("EVAL")) {
        any_case.bytes.push_back({static_cast<std::uint8_t>(c), 0xDF});
    }

    EXPECT_EQ(search({any_case, exactly("eval")}, "eVaL eval"), (Matches{{0, 0}, {0, 5}, {1, 5}}));
}

TEST(PatternSearch, FindsWholeWordsOnly)
{
    EXPECT_EQ(search({word("exec")}, "exec executor xexec exec"), (Matches{{0, 0}, {0, 20}}));
}

TEST(PatternSearch, FindsNothingWithoutPatterns)
{
    EXPECT_TRUE(search({}, "some text").empty());
    EXPECT_TRUE(search({exactly("abc")}, "").empty());
}

TEST(PatternSearch, RefusesAPatternThatFitsEverywhere)
{
    EXPECT_THROW(PatternSearch({Pattern{{{0, 0}, {0, 0}}, false, false}}), std::invalid_argument);
    EXPECT_THROW(PatternSearch({Pattern{}}), std::invalid_argument);
}

// The slow way that can't go wrong: try every pattern at every place.
Matches search_slowly(const std::vector<Pattern>& patterns, std::span<const std::uint8_t> data)
{
    const auto is_letter_or_digit = [&](std::size_t place) {
        const std::uint8_t c = data[place];
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    };
    Matches matches;
    for (std::size_t i = 0; i < patterns.size(); ++i) {
        const std::vector<PatternByte>& bytes = patterns[i].bytes;
        for (std::size_t start = 0; start + bytes.size() <= data.size(); ++start) {
            const std::size_t end = start + bytes.size();
            bool fits = true;
            for (std::size_t k = 0; k < bytes.size(); ++k) {
                fits = fits && bytes[k].fits(data[start + k]);
            }
            if (fits && patterns[i].whole_word) {
                fits = (start == 0 || !is_letter_or_digit(start - 1)) &&
                       (end == data.size() || !is_letter_or_digit(end));
            }
            if (fits) {
                matches.emplace_back(i, start);
            }
        }
    }
    return matches;
}

// Few different letters, so that the patterns overlap all the time.
TEST(PatternSearch, FindsTheSameAsASlowSearch)
{
    std::mt19937 random(1975); // always the same numbers, so a failure can be repeated
    const auto up_to = [&random](std::size_t most) { return random() % (most + 1); };
    const std::string_view letters = "abAB_ ";

    for (int round = 0; round < 300; ++round) {
        std::vector<Pattern> patterns(1 + up_to(9));
        for (Pattern& pattern : patterns) {
            pattern.bytes.push_back({static_cast<std::uint8_t>(letters[up_to(5)]), 0xFF});
            for (std::size_t more = up_to(6); more > 0; --more) {
                const auto letter = static_cast<std::uint8_t>(letters[up_to(5)]);
                const bool wildcard = up_to(4) == 0;
                pattern.bytes.push_back(wildcard ? PatternByte{} : PatternByte{letter, 0xFF});
            }
            pattern.whole_word = up_to(3) == 0;
        }
        std::vector<std::uint8_t> data(up_to(200));
        for (std::uint8_t& byte : data) {
            byte = static_cast<std::uint8_t>(letters[up_to(5)]);
        }
        const Matches expected = search_slowly(patterns, data);

        // The size of the pieces must not make a difference, and neither may the
        // files that were searched before.
        const PatternSearch search_for(patterns);
        PatternScan scan(search_for);
        for (const std::size_t piece_size : {1U, 2U, 3U, 7U, 50U, 1000U}) {
            ASSERT_EQ(search(scan, data, piece_size), expected)
                << "round " << round << ", pieces of " << piece_size;
        }
    }
}

} // namespace
