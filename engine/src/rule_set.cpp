// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/rule_set.h"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <variant>

namespace ice {
namespace {

std::vector<Pattern> all_patterns(const std::vector<Rule>& rules)
{
    std::vector<Pattern> patterns;
    for (const Rule& rule : rules) {
        for (const RuleString& string : rule.strings) {
            patterns.insert(patterns.end(), string.patterns.begin(), string.patterns.end());
        }
    }
    return patterns;
}

// What a condition can ask about one file. Only the strings and places of its
// own rule are in here.
struct Facts {
    std::span<const std::uint64_t> counts;
    std::span<const RuleString> strings;
    std::span<const std::uint8_t> at_place;
    std::span<const std::uint8_t> beginning;
    std::uint64_t file_size = 0;
};

// Gives nothing for a number behind the end of the file.
std::optional<std::uint64_t> value_of(const Number& number, const Facts& facts)
{
    switch (number.kind) {
    case Number::Kind::constant:
        return number.value;
    case Number::Kind::file_size:
        return facts.file_size;
    case Number::Kind::count:
        return facts.counts[number.string];
    case Number::Kind::from_file:
        break;
    }
    if (number.value + number.bytes > facts.beginning.size()) {
        return std::nullopt;
    }
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < number.bytes; ++i) {
        const std::size_t place = number.highest_first ? i : number.bytes - 1 - i;
        value = value << 8 | facts.beginning[static_cast<std::size_t>(number.value) + place];
    }
    return value;
}

// Whether a condition is true. Like YARA, it can also give no answer: that is
// what comes out of uint16(0) == 5 for an empty file, and also of the opposite.
// "and" and "or" treat no answer as false.
class Answer {
public:
    explicit Answer(const Facts& facts) : facts_(facts) {}

    [[nodiscard]] std::optional<bool> to(const Condition& condition) const
    {
        return std::visit(*this, condition.what);
    }

    std::optional<bool> operator()(bool constant) const { return constant; }

    std::optional<bool> operator()(const StringFound& found) const
    {
        if (found.place == StringFound::any_place) {
            return facts_.counts[found.string] > 0;
        }
        // The places of the strings before this one come first.
        std::size_t place = found.place;
        for (const RuleString& string : facts_.strings.first(found.string)) {
            place += string.places.size();
        }
        return facts_.at_place[place] != 0;
    }

    std::optional<bool> operator()(const EnoughStrings& enough) const
    {
        const auto found = std::ranges::count_if(
            enough.strings, [&](std::size_t string) { return facts_.counts[string] > 0; });
        const auto number = static_cast<std::uint64_t>(found);
        return enough.least == 0 ? number == 0 : number >= enough.least;
    }

    std::optional<bool> operator()(const Comparison& comparison) const
    {
        const auto left = value_of(comparison.left, facts_);
        const auto right = value_of(comparison.right, facts_);
        if (!left || !right) {
            return std::nullopt;
        }
        switch (comparison.relation) {
        case Comparison::Relation::equal:
            return *left == *right;
        case Comparison::Relation::not_equal:
            return *left != *right;
        case Comparison::Relation::less:
            return *left < *right;
        case Comparison::Relation::less_or_equal:
            return *left <= *right;
        case Comparison::Relation::more:
            return *left > *right;
        case Comparison::Relation::more_or_equal:
            return *left >= *right;
        }
        return std::nullopt;
    }

    std::optional<bool> operator()(const Both& both) const
    {
        return std::ranges::all_of(both.parts,
                                   [&](const Condition& part) { return is_true(part); });
    }

    std::optional<bool> operator()(const Either& either) const
    {
        return std::ranges::any_of(either.parts,
                                   [&](const Condition& part) { return is_true(part); });
    }

    std::optional<bool> operator()(const Opposite& opposite) const
    {
        const std::optional<bool> answer = to(opposite.part.front());
        return answer ? std::optional(!*answer) : std::nullopt;
    }

    [[nodiscard]] bool is_true(const Condition& condition) const
    {
        return to(condition).value_or(false);
    }

private:
    const Facts& facts_;
};

} // namespace

// Checks files with ICE's own engine.
class RuleSet::Scan final : public RuleScan {
public:
    explicit Scan(const RuleSet& rules);

    void start(std::uint64_t size) override;
    void add(std::span<const std::uint8_t> piece) override;
    [[nodiscard]] std::vector<RuleInfo> finish() override;

private:
    void remember(std::size_t pattern, std::uint64_t offset);
    [[nodiscard]] bool matches(std::size_t rule) const;

    const RuleSet& rules_;
    PatternScan scan_;

    // Everything the conditions can ask about.
    std::vector<std::uint64_t> counts_;   // how often every string was found
    std::vector<std::uint64_t> latest_;   // where every string was found last
    std::vector<std::uint8_t> at_place_;  // whether a string was found at a place
    std::vector<std::uint8_t> beginning_; // the first bytes of the file
    std::uint64_t file_size_ = 0;
};

RuleSet::RuleSet(std::vector<Rule> rules) : rules_(std::move(rules)), search_(all_patterns(rules_))
{
    for (const Rule& rule : rules_) {
        infos_.push_back(rule);
        starts_.push_back({places_.size(), place_count_});
        for (const RuleString& string : rule.strings) {
            string_of_pattern_.insert(string_of_pattern_.end(), string.patterns.size(),
                                      places_.size());
            std::vector<Place>& places = places_.emplace_back();
            for (const RuleString::Place& range : string.places) {
                places.push_back({place_count_++, range});
            }
        }
    }
}

std::unique_ptr<RuleScan> RuleSet::new_scan() const
{
    return std::make_unique<Scan>(*this);
}

RuleSet::Scan::Scan(const RuleSet& rules)
    : rules_(rules), scan_(rules.search_), counts_(rules.places_.size()),
      latest_(rules.places_.size()), at_place_(rules.place_count_)
{
}

void RuleSet::Scan::start(std::uint64_t /*size*/) // it never keeps the whole file
{
    scan_.start();
    std::ranges::fill(counts_, 0U);
    std::ranges::fill(at_place_, std::uint8_t{0});
    beginning_.clear();
    file_size_ = 0;
}

void RuleSet::Scan::add(std::span<const std::uint8_t> piece)
{
    if (beginning_.size() < remembered_bytes) {
        const auto start =
            piece.first(std::min(piece.size(), remembered_bytes - beginning_.size()));
        beginning_.insert(beginning_.end(), start.begin(), start.end());
    }
    file_size_ += piece.size();
    if (file_size_ > largest_file_for_rules) {
        return; // finish() ignores this file, so searching it is a waste of time
    }
    scan_.add(piece,
              [this](std::size_t pattern, std::uint64_t offset) { remember(pattern, offset); });
}

std::vector<RuleInfo> RuleSet::Scan::finish()
{
    if (file_size_ > largest_file_for_rules) {
        return {};
    }
    scan_.finish([this](std::size_t pattern, std::uint64_t offset) { remember(pattern, offset); });

    std::vector<RuleInfo> found;
    for (std::size_t i = 0; i < rules_.rules_.size(); ++i) {
        if (matches(i)) {
            found.push_back(rules_.infos_[i]);
        }
    }
    return found;
}

void RuleSet::Scan::remember(std::size_t pattern, std::uint64_t offset)
{
    const std::size_t string = rules_.string_of_pattern_[pattern];
    // With "ascii wide", a single letter can fit in both ways at the same place.
    if (counts_[string] > 0 && latest_[string] == offset) {
        return;
    }
    ++counts_[string];
    latest_[string] = offset;
    for (const Place& place : rules_.places_[string]) {
        if (offset >= place.range.from && offset <= place.range.to) {
            at_place_[place.number] = 1;
        }
    }
}

bool RuleSet::Scan::matches(std::size_t number) const
{
    const Rule& rule = rules_.rules_[number];
    const Start& start = rules_.starts_[number];
    const Facts facts{std::span(counts_).subspan(start.string, rule.strings.size()), rule.strings,
                      std::span(at_place_).subspan(start.place), beginning_, file_size_};
    return Answer(facts).is_true(rule.condition);
}

} // namespace ice
