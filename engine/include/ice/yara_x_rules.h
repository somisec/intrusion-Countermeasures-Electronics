// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/memory_budget.h"
#include "ice/rule_engine.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

struct YRX_RULES; // YARA-X's own type for rules. C++ code can't see what is in there.

namespace ice {

// Runs rules with YARA-X (https://virustotal.github.io/yara-x), which knows the whole
// YARA language. It is written in Rust, and ICE talks to it through its C API.
//
// YARA-X would like to have a whole file in memory. For most files, that's fine. With 16
// threads, it can still be 1 GB, so the threads share a budget, and wait for each other
// when it is used up.
//
// A large file is checked in pieces that overlap a little. The rules still see all of it:
// one string can be at the start and another one at the end. But some things only work
// with the whole file in memory, and rules/README.md has a list of them.
//
// The rules for malware families only run on Windows programs. They look for code in the
// language of the processor, and with so many of them, a scan is six times slower.
class YaraXRules final : public RuleEngine {
public:
    // Only the tests need other numbers.
    struct Settings {
        // A rule can be so slow that it would never get through a file. When this time is
        // up, RuleScan::finish() throws RulesTooSlow. A file in pieces gets one more second
        // for every 4 MB.
        unsigned seconds_per_file = 60;

        // Files over this size are checked in pieces.
        std::size_t largest_whole_file = 64 * 1024 * 1024;
        std::size_t piece = 4 * 1024 * 1024;

        // Every piece starts with the end of the last one. Without that, nobody would find
        // a string that lies across the border.
        std::size_t overlap = 64 * 1024;
    };

    // Throws std::runtime_error with YARA-X's explanation if a file has a mistake.
    explicit YaraXRules(const std::vector<RuleFile>& files) : YaraXRules(files, Settings()) {}
    YaraXRules(const std::vector<RuleFile>& files, const Settings& settings,
               CompiledRules for_programs = {});

    [[nodiscard]] static std::vector<std::uint8_t> compile(const std::vector<RuleFile>& files);

    [[nodiscard]] const std::vector<RuleInfo>& rules() const noexcept override { return infos_; }
    [[nodiscard]] std::unique_ptr<RuleScan> new_scan() const override;

private:
    class Scanners;
    class Scan;
    using Rules = std::shared_ptr<const YRX_RULES>;

    // Gives nothing if there are none.
    [[nodiscard]] Rules rules_for_programs() const;

    Settings settings_;
    Rules rules_;
    std::vector<RuleInfo> infos_;
    CompiledRules compiled_;

    // The rules for programs need about 15 MB. They are only in the memory while a scan
    // uses them, so they don't cost anything in the background when nothing happens.
    mutable std::mutex mutex_;
    mutable std::weak_ptr<const YRX_RULES> for_programs_;

    mutable MemoryBudget memory_; // locks itself, so all threads can use it
};

} // namespace ice
