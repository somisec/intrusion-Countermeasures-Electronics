// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/pattern_search.h"
#include "ice/rule.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace ice {

// Rules only look at files up to this size. Nearly every larger one is a film, a
// backup or a virtual disk. A virtual disk holds thousands of files, so pieces of
// completely unrelated ones could add up to a finding.
inline constexpr std::uint64_t largest_file_for_rules = 64 * 1024 * 1024;

// Rules that are ready to use. It never changes after it's made, so every
// thread can use it at the same time.
class RuleSet {
public:
    // Without rules, nothing ever matches.
    RuleSet() : RuleSet(std::vector<Rule>{}) {}

    // Throws std::invalid_argument if two rules have the same name.
    explicit RuleSet(std::vector<Rule> rules);

    [[nodiscard]] const std::vector<Rule>& rules() const noexcept { return rules_; }

private:
    friend class RuleScan;

    // The strings of all rules get one long row of numbers, and so do the places.
    // This is where the ones of a rule start.
    struct Start {
        std::size_t string = 0;
        std::size_t place = 0;
    };
    struct Place {
        std::size_t number = 0;
        RuleString::Place range;
    };

    std::vector<Rule> rules_;
    std::vector<Start> starts_;                  // for every rule
    std::vector<std::vector<Place>> places_;     // for every string
    std::vector<std::size_t> string_of_pattern_; // for every pattern
    std::size_t place_count_ = 0;
    PatternSearch search_;
};

// Checks one file after another against the rules. Every thread needs its own.
class RuleScan {
public:
    // The rules have to stay in memory as long as this is in use.
    explicit RuleScan(const RuleSet& rules);

    // Call this before every file. It forgets everything about the last one.
    void start();

    // Takes the next piece of the file. The pieces can have any size.
    void add(std::span<const std::uint8_t> piece);

    // Call this at the end of the file. Gives the rules that match it, and none
    // for a file that is too large for rules.
    [[nodiscard]] std::vector<const Rule*> finish();

private:
    void remember(std::size_t pattern, std::uint64_t offset);
    [[nodiscard]] bool matches(std::size_t rule) const;

    const RuleSet* rules_;
    PatternScan scan_;

    // Everything the conditions can ask about.
    std::vector<std::uint64_t> counts_;   // how often every string was found
    std::vector<std::uint64_t> latest_;   // where every string was found last
    std::vector<std::uint8_t> at_place_;  // whether a string was found at a place
    std::vector<std::uint8_t> beginning_; // the first bytes of the file
    std::uint64_t file_size_ = 0;
};

} // namespace ice
