// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/memory_budget.h"
#include "ice/rule_engine.h"

#include <memory>
#include <vector>

struct YRX_RULES; // YARA-X's own type for rules. C++ code can't see what is in there.

namespace ice {

// Runs rules with YARA-X (https://virustotal.github.io/yara-x), which knows the whole
// YARA language. It is written in Rust, and ICE talks to it through its C API.
//
// YARA-X needs a whole file in memory. Rules only look at files up to
// `largest_file_for_rules`, but with 16 threads that could still be 1 GB. So the
// threads share a budget, and wait for each other when it is used up.
class YaraXRules final : public RuleEngine {
public:
    // Throws std::runtime_error with YARA-X's explanation if a file has a mistake.
    //
    // A rule can be so slow that it would never get through a large file. When the
    // time for a file is up, RuleScan::finish() throws an exception.
    explicit YaraXRules(const std::vector<RuleFile>& files, unsigned seconds_per_file = 60);

    [[nodiscard]] const std::vector<RuleInfo>& rules() const noexcept override { return infos_; }
    [[nodiscard]] std::unique_ptr<RuleScan> new_scan() const override;

private:
    class Scan;

    struct Destroy {
        void operator()(YRX_RULES* rules) const noexcept;
    };
    unsigned seconds_per_file_;
    std::unique_ptr<YRX_RULES, Destroy> rules_;
    std::vector<RuleInfo> infos_;
    mutable MemoryBudget memory_; // locks itself, so all threads can use it
};

} // namespace ice
