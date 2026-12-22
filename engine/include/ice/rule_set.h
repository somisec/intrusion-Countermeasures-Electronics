// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/pattern_search.h"
#include "ice/rule.h"
#include "ice/rule_engine.h"

#include <cstddef>
#include <memory>
#include <vector>

namespace ice {

// ICE's own rule engine. It searches for the strings of all rules with one pass over
// a file, and it never needs more than a small piece of the file in memory.
class RuleSet final : public RuleEngine {
public:
    // Without rules, nothing ever matches.
    explicit RuleSet(std::vector<Rule> rules = {});

    [[nodiscard]] const std::vector<RuleInfo>& rules() const noexcept override { return infos_; }
    [[nodiscard]] std::unique_ptr<RuleScan> new_scan() const override;

private:
    class Scan;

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
    std::vector<RuleInfo> infos_;
    std::vector<Start> starts_;                  // for every rule
    std::vector<std::vector<Place>> places_;     // for every string
    std::vector<std::size_t> string_of_pattern_; // for every pattern
    std::size_t place_count_ = 0;
    PatternSearch search_;
};

} // namespace ice
