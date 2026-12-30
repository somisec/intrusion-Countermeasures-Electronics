// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ice/hash_list.h"
#include "ice/rule_info.h"
#include "ice/score.h"
#include "ice/sha256.h"
#include "ice/verdict.h"

#include <span>
#include <vector>

namespace ice {

// What ICE needs to decide about a file, together with the rules that match it.
struct Knowledge {
    std::vector<HashList> malware;
    HashList trusted{"trusted files", {}};
};

// Decides about a file from its hash, the rules that match it and its score. If
// the user trusts the file, the findings are dismissed.
[[nodiscard]] ScanResult judge(const Sha256Digest& hash, std::span<const RuleInfo> matches,
                               const Score& score, const Knowledge& knowledge);

// judge() already does this. Call it again after adding more findings.
void dismiss_if_trusted(ScanResult& result, const Knowledge& knowledge);

} // namespace ice
