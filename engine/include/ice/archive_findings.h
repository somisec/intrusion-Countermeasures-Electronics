// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/knowledge.h"
#include "ice/scan_messages.h"
#include "ice/verdict.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace ice {

// Decides about the files in an archive, one after another. There can be hundreds of thousands of
// them, so this only keeps what the user needs to know.
class ArchiveFindings {
public:
    // Nobody reads a longer list. For more findings, there is only their number.
    static constexpr std::size_t most_findings = 20;

    // `knowledge` has to stay in memory as long as this is in use.
    explicit ArchiveFindings(const Knowledge& knowledge) : knowledge_(knowledge) {}

    void add(const FileInside& file);

    // Whether there is already a finding for this. If a file isn't packed, the rules see it twice:
    // on its own, and as a part of the archive.
    [[nodiscard]] bool has(const RuleInfo& rule) const;

    // Whether the user trusts a file in there that ICE has found something in.
    [[nodiscard]] bool has_trusted_findings() const noexcept { return has_trusted_findings_; }

    // Adds everything to the result for the archive itself. `problems` comes from the worker too,
    // but only at the end.
    void add_to(ScanResult& result, std::span<const ArchiveProblem> problems) const;

private:
    struct Findings {
        std::vector<Reason> reasons;
        std::uint64_t files = 0;       // with one or more reasons
        std::uint64_t files_shown = 0; // these are in `reasons`
    };

    [[nodiscard]] std::uint64_t count_of(FileInside::State state) const noexcept
    {
        return counts_[static_cast<std::size_t>(state)];
    }

    const Knowledge& knowledge_;
    std::uint64_t files_ = 0;
    std::array<std::uint64_t, 5> counts_{}; // for every state
    Findings malicious_;
    Findings suspicious_;
    std::set<std::string> rules_; // that have found something
    std::uint64_t files_with_rule_problem_ = 0;
    std::string rule_problem_; // the first one
    bool has_trusted_findings_ = false;
    bool rules_left_out_ = false;
};

} // namespace ice
