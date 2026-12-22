// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/pattern.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <vector>

namespace ice {

// Finds many patterns with a single pass over a file. This is the Aho-Corasick
// algorithm from 1975, which still does the same job in many security tools.
//
// It takes a short piece out of every pattern, the anchor. All anchors together
// become a map. The search follows this map byte by byte, and after every byte
// it knows which anchors have just ended. Only then it compares the rest of the
// pattern. So a file takes about as long with ten patterns as with a thousand.
//
// It never changes after it's made, so every thread can use it.
class PatternSearch {
public:
    // Throws std::invalid_argument if a pattern has no complete byte. It would
    // fit almost everywhere.
    explicit PatternSearch(std::vector<Pattern> patterns);

private:
    friend class PatternScan;

    // The part of a pattern that the map knows about.
    struct Anchor {
        std::size_t pattern = 0;
        std::size_t end = 0; // where it ends inside the pattern
    };

    // A place on the map where at least one anchor ends.
    struct Hit {
        std::size_t first = 0; // the first of its anchors in anchors_
        std::size_t count = 0;
        std::size_t shorter = 0; // the hit for a shorter anchor that also ends here
    };

    std::vector<Pattern> patterns_;
    std::vector<Anchor> anchors_;
    std::vector<Hit> hits_;

    // Bytes that mean the same for the map share a column. That goes for "a" and
    // "A", and for all bytes that aren't in any anchor. It keeps the map small.
    std::array<std::uint8_t, 256> column_{};
    std::size_t columns_ = 1;

    // The map: one row for every place, one column for every kind of byte. It
    // says in which row to go on. All rows with a hit are at the end, so a single
    // comparison tells whether an anchor has just ended.
    std::vector<std::uint32_t> map_;
    std::uint32_t first_hit_ = 0;

    // Whether an anchor can start with these two bytes. Most places in a file can't
    // be the start of anything, and this finds that out much faster than the map.
    std::vector<std::uint8_t> can_start_;

    // How many bytes around the end of an anchor belong to the longest patterns.
    std::size_t look_back_ = 0;
    std::size_t look_ahead_ = 0;
};

// Gets the number of the pattern and its place in the file.
using OnMatch = std::function<void(std::size_t pattern, std::uint64_t offset)>;

// Searches one file after another. Every thread needs its own.
class PatternScan {
public:
    explicit PatternScan(const PatternSearch& search) noexcept : search_(&search) {}

    // Call this before every file. It forgets everything about the last one.
    void start();

    // Takes the next piece of the file. The pieces can have any size: a pattern
    // is also found when it starts in one piece and ends in another.
    void add(std::span<const std::uint8_t> piece, const OnMatch& on_match);

    // Call this at the end of the file, for the matches in the last few bytes.
    void finish(const OnMatch& on_match);

private:
    void search_until(std::size_t end, const OnMatch& on_match);
    void check(std::uint32_t row, std::size_t end, const OnMatch& on_match) const;
    [[nodiscard]] bool is_whole_word(const Pattern& pattern, std::size_t start) const;

    const PatternSearch* search_;

    // The part of the file that can still be part of a match.
    std::vector<std::uint8_t> window_;
    std::uint64_t window_start_ = 0; // where it is in the file
    std::size_t next_ = 0;           // the first byte that the map hasn't seen yet
    std::uint32_t row_ = 0;
};

} // namespace ice
