// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/knowledge.h"

namespace ice {

ScanResult judge(const Sha256Digest& hash, std::span<const Rule* const> matches,
                 const Knowledge& knowledge)
{
    ScanResult result;
    result.set_sha256(hash);
    for (const HashList& list : knowledge.malware) {
        if (list.contains(hash)) {
            result.add({Verdict::malicious, "hash list", "found on the list: " + list.name()});
        }
    }
    for (const Rule* const rule : matches) {
        // The description says what it means, and the name helps to find the rule.
        result.add(
            {rule->verdict, "rule",
             rule->description.empty() ? rule->name : rule->description + " (" + rule->name + ")"});
    }
    if (result.verdict() != Verdict::clean && knowledge.trusted.contains(hash)) {
        result.dismiss("you trust this file");
    }
    return result;
}

} // namespace ice
