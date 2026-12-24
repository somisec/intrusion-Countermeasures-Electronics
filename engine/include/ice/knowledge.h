// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/hash_list.h"
#include "ice/rule_engine.h"
#include "ice/sha256.h"
#include "ice/verdict.h"

#include <memory>
#include <span>
#include <vector>

namespace ice {

// Everything a scan knows before it starts.
struct Knowledge {
    std::vector<HashList> malware;
    HashList trusted{"trusted files", {}};
    std::unique_ptr<const RuleEngine> rules = load_rules({});

    // Other rules have another one. So somebody who remembers results can see whether they
    // still count.
    Sha256Digest rules_id{};
};

// Decides about a file from its hash and the rules that match it. If the user
// trusts the file, the findings are dismissed.
[[nodiscard]] ScanResult judge(const Sha256Digest& hash, std::span<const RuleInfo> matches,
                               const Knowledge& knowledge);

} // namespace ice
